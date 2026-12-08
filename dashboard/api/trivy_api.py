"""
Trivy Vulnerability Scanner Ingestion API

Push-based ingestion endpoint for Trivy JSON vulnerability reports
posted from CI/CD pipelines (Jenkins, GitHub Actions, GitLab CI, etc.).

Flow: CI scan → POST /api/v1/trivy/ingest → normalize → store → UI
"""

import logging
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request, current_app, g
from sqlalchemy import and_, func

from dashboard import cache
from dashboard.models import (
    db, CheckDefinition, ScanExecution, Finding, DedupedFinding,
    RawTrivyResult, compute_fingerprint, generate_uuid,
)
from dashboard.api._helpers import require_ingestion_api_key
from dashboard.executor.trivy_result_parser import TrivyResultParser, _strip_image_tag
from dashboard.services.ownership_resolver import resolve_trivy_finding_ownership
from dashboard.services.audit_helpers import log_audit
from dashboard.rate_limiter import get_limiter

logger = logging.getLogger(__name__)

bp = Blueprint('trivy', __name__)
limiter = get_limiter()

_parser = TrivyResultParser()

def _get_check_cache():
    """Request-scoped cache for CheckDefinition lookups — avoids cross-request ORM leaks."""
    if not hasattr(g, '_check_def_cache'):
        g._check_def_cache = {}
    return g._check_def_cache

_MAX_TIMELINE_ENTRIES = 100


def _compact_build_entry(ci: dict) -> dict:
    """Extract key fields from CI metadata for the build timeline."""
    return {
        'build_number': ci.get('build_number', ''),
        'build_timestamp': ci.get('build_timestamp', ''),
        'build_url': ci.get('build_url', ''),
        'version': ci.get('version', ''),
        'branch': ci.get('branch', ''),
        'git_commit': ci.get('git_commit', ''),
        'git_author': ci.get('git_author', ''),
    }


def _append_to_timeline(details: dict, ci_metadata: dict) -> list:
    """Append a compact build entry to the seen_in_builds timeline.

    Skips if this build_number already recorded. Trims oldest entries
    beyond _MAX_TIMELINE_ENTRIES.
    """
    timeline = list(details.get('seen_in_builds') or [])
    build_num = ci_metadata.get('build_number', '')
    if build_num and any(e.get('build_number') == build_num for e in timeline):
        return timeline
    timeline.append(_compact_build_entry(ci_metadata))
    if len(timeline) > _MAX_TIMELINE_ENTRIES:
        timeline = timeline[-_MAX_TIMELINE_ENTRIES:]
    return timeline



def _get_or_create_check_definition(cve_id: str, severity: str, title: str) -> CheckDefinition:
    """Look up or auto-create a CheckDefinition for a CVE."""
    cache = _get_check_cache()
    if cve_id in cache:
        return cache[cve_id]

    existing = CheckDefinition.query.filter_by(
        scanner_id='trivy', external_id=cve_id
    ).first()

    if existing:
        cache[cve_id] = existing
        return existing

    section_map = {
        'Critical': 'Critical Vulnerabilities',
        'High': 'High Vulnerabilities',
        'Medium': 'Medium Vulnerabilities',
        'Low': 'Low Vulnerabilities',
        'Info': 'Informational',
    }

    check = CheckDefinition(
        id=generate_uuid(),
        scanner_id='trivy',
        external_id=cve_id,
        title=title[:500] if title else f'Vulnerability {cve_id}',
        description=f'{cve_id} detected in container image dependency.',
        section=section_map.get(severity, 'Vulnerabilities'),
        category='Vulnerability Management',
        severity_default=severity,
        level=1,
        script_path=None,
        is_regional=False,
        is_active=True,
    )
    db.session.add(check)
    db.session.flush()
    cache[cve_id] = check
    return check


@bp.route('/v1/trivy/ingest', methods=['POST'])
@limiter.limit("60/minute")
@require_ingestion_api_key
def ingest_trivy_report():
    """Accept a Trivy JSON vulnerability report from CI/CD.

    Request body:
    {
        "image": "registry.example.com/myapp:v1.2.3",
        "git_repo": "...",
        "git_branch": "main",
        "git_commit": "abc123",
        "build_number": "42",
        "build_url": "https://ci.example.com/job/42",
        "trivy_report": { <Trivy SchemaVersion 2 JSON> }
    }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'Request body must be valid JSON'}), 400

    image = data.get('image', '').strip()
    trivy_report = data.get('trivy_report')

    if not image:
        return jsonify({'error': 'Missing required field: image'}), 400
    if not trivy_report or not isinstance(trivy_report, dict):
        return jsonify({'error': 'Missing or invalid field: trivy_report'}), 400

    schema_version = trivy_report.get('SchemaVersion', trivy_report.get('schemaVersion'))
    if schema_version not in (1, 2):
        return jsonify({'error': f'Unsupported Trivy SchemaVersion: {schema_version}'}), 400

    now = datetime.now(timezone.utc)

    ci_metadata = TrivyResultParser.build_ci_metadata(data)
    ci_metadata['artifact_name'] = trivy_report.get('ArtifactName', '')

    try:
        # 1. Create ScanExecution
        ts_raw = ci_metadata.get('build_timestamp', '')
        ci_ts = None
        if ts_raw:
            try:
                ci_ts = datetime.fromisoformat(ts_raw.replace('Z', '+00:00'))
            except (ValueError, TypeError):
                pass

        execution = ScanExecution(
            id=generate_uuid(),
            scanner_id='trivy',
            execution_type='ci',
            status='running',
            triggered_by=data.get('build_url') or data.get('ci_job', 'ci'),
            started_at=now,
            scan_config=ci_metadata,
            ci_image=ci_metadata.get('image', ''),
            ci_branch=ci_metadata.get('branch', ''),
            ci_service=ci_metadata.get('service', ''),
            ci_version=ci_metadata.get('version', ''),
            ci_build_number=ci_metadata.get('build_number', ''),
            ci_build_url=ci_metadata.get('build_url', ''),
            ci_microproduct=ci_metadata.get('microproduct', ''),
            ci_git_repo=ci_metadata.get('git_repo', ''),
            ci_git_commit=ci_metadata.get('git_commit', ''),
            ci_git_author=ci_metadata.get('git_author', ''),
            ci_job_name=ci_metadata.get('job_name', ''),
            ci_build_timestamp=ci_ts,
            ci_triggered_by=ci_metadata.get('triggered_by', ''),
        )
        db.session.add(execution)
        db.session.flush()

        # 2. Parse Trivy JSON into per-CVE findings
        cve_findings = _parser.parse_trivy_json(trivy_report, image)

        # 3. Store raw record (raw-first pattern — never lose source data)
        raw_record = RawTrivyResult(
            id=generate_uuid(),
            scan_execution_id=execution.id,
            raw_json=data,
            image=image,
            ingested_at=now,
        )
        db.session.add(raw_record)
        db.session.flush()

        # 4. Normalize and store findings
        created = updated = reopened = suppressed_seen = 0
        current_fingerprints = set()

        ownership = resolve_trivy_finding_ownership({
            'image': image,
            'ci_job': data.get('build_url') or data.get('ci_job', ''),
            'git_branch': data.get('branch') or data.get('git_branch', ''),
            'service': data.get('service', ''),
            'microproduct': data.get('microproduct', ''),
        })
        logger.info(
            "Ownership resolved: image=%s → product=%s service_id=%s",
            image, ownership.get('product'), ownership.get('service_id'),
        )

        _STATUS_PRIORITY = {'open': 0, 'suppressed': 1, 'wontfix': 2, 'resolved': 3}

        all_fingerprints = []
        for cve_finding in cve_findings:
            cve_id = cve_finding['cve_id']
            resource_info = _parser.extract_resource_info(cve_finding)
            fp = compute_fingerprint('trivy', cve_id, resource_info['resource_id'])
            all_fingerprints.append(fp)

        existing_by_fp: dict = {}
        if all_fingerprints:
            for chunk_start in range(0, len(all_fingerprints), 500):
                chunk = all_fingerprints[chunk_start:chunk_start + 500]
                rows = Finding.query.filter(Finding.fingerprint.in_(chunk)).all()
                for row in rows:
                    existing_by_fp[row.fingerprint] = row

        all_cve_ids = list({cf['cve_id'] for cf in cve_findings})
        if all_cve_ids:
            for chunk_start in range(0, len(all_cve_ids), 500):
                chunk = all_cve_ids[chunk_start:chunk_start + 500]
                check_rows = CheckDefinition.query.filter(
                    CheckDefinition.scanner_id == 'trivy',
                    CheckDefinition.external_id.in_(chunk),
                ).all()
                check_cache = _get_check_cache()
                for cr in check_rows:
                    check_cache[cr.external_id] = cr

        for cve_finding in cve_findings:
            cve_id = cve_finding['cve_id']
            resource_info = _parser.extract_resource_info(cve_finding)
            severity = resource_info['severity']

            check_def = _get_or_create_check_definition(
                cve_id, severity, cve_finding.get('title', '')
            )

            fingerprint = compute_fingerprint(
                'trivy', cve_id, resource_info['resource_id']
            )
            current_fingerprints.add(fingerprint)

            finding_details = _parser.build_finding_details(cve_finding, ci_metadata=ci_metadata)
            finding_details['seen_in_builds'] = [_compact_build_entry(ci_metadata)]

            existing = existing_by_fp.get(fingerprint)

            if existing and existing.status == 'open':
                prev_details = existing.finding_details or {}
                finding_details['discovered_in'] = prev_details.get('discovered_in', ci_metadata)
                finding_details['last_seen_in'] = ci_metadata
                finding_details['seen_in_builds'] = _append_to_timeline(prev_details, ci_metadata)
                finding_details.pop('resolved_in', None)

                existing.scan_execution_id = execution.id
                existing.last_seen_execution_id = execution.id
                existing.raw_result_id = raw_record.id
                existing.severity = severity
                existing.finding_details = finding_details
                existing.deep_link = resource_info.get('deep_link', existing.deep_link)
                existing.service_id = ownership.get('service_id') or existing.service_id
                existing.product = ownership.get('product', existing.product)
                existing.environment = ownership.get('environment', existing.environment)
                updated += 1

            elif existing and existing.status == 'resolved':
                prev_details = existing.finding_details or {}
                finding_details['discovered_in'] = prev_details.get('discovered_in', ci_metadata)
                finding_details['last_seen_in'] = ci_metadata
                finding_details['seen_in_builds'] = _append_to_timeline(prev_details, ci_metadata)
                finding_details.pop('resolved_in', None)

                existing.status = 'open'
                existing.resolved_at = None
                existing.scan_execution_id = execution.id
                existing.last_seen_execution_id = execution.id
                existing.raw_result_id = raw_record.id
                existing.severity = severity
                existing.finding_details = finding_details
                existing.deep_link = resource_info.get('deep_link', existing.deep_link)
                existing.service_id = ownership.get('service_id') or existing.service_id
                existing.product = ownership.get('product', existing.product)
                existing.environment = ownership.get('environment', existing.environment)
                reopened += 1

            elif existing and existing.status in ('suppressed', 'wontfix'):
                prev_details = existing.finding_details or {}
                prev_details['last_seen_in'] = ci_metadata
                prev_details['seen_in_builds'] = _append_to_timeline(prev_details, ci_metadata)
                existing.finding_details = prev_details
                existing.last_seen_execution_id = execution.id
                existing.raw_result_id = raw_record.id
                suppressed_seen += 1

            else:
                finding = Finding(
                    id=generate_uuid(),
                    scan_execution_id=execution.id,
                    check_definition_id=check_def.id,
                    service_id=ownership.get('service_id'),
                    fingerprint=fingerprint,
                    discovered_at=now,
                    resource_id=resource_info['resource_id'],
                    resource_name=resource_info['resource_name'],
                    resource_type=resource_info['resource_type'],
                    compartment_id=resource_info.get('compartment_id'),
                    region=resource_info.get('region'),
                    deep_link=resource_info.get('deep_link'),
                    severity=severity,
                    status='open',
                    raw_result_id=raw_record.id,
                    finding_details=finding_details,
                    product=ownership.get('product'),
                    environment=ownership.get('environment'),
                )
                db.session.add(finding)
                created += 1

        # 5. Image-scoped stale finding resolution
        resolved = _resolve_stale_trivy_findings(
            image, current_fingerprints, execution.id, ci_metadata
        )

        # 6. Finalize execution
        active_count = created + updated + reopened
        execution.status = 'completed'
        execution.completed_at = datetime.now(timezone.utc)
        execution.findings_count = active_count
        execution.total_resources_count = len(cve_findings)
        execution.compliant = (active_count == 0)
        execution.duration_seconds = (
            execution.completed_at - execution.started_at
        ).total_seconds()

        db.session.commit()
        cache.clear()

        # Schedule async MV refresh (non-blocking — fallback is the 10-min scheduler)
        try:
            from dashboard.scheduler.scheduler_config import get_scheduler, refresh_mvs_job
            sched = get_scheduler()
            if sched and sched.running:
                sched.add_job(
                    func=refresh_mvs_job,
                    trigger='date',
                    run_date=datetime.now() + timedelta(seconds=2),
                    id=f'mv_refresh_post_trivy_{execution.id}',
                    replace_existing=True,
                    misfire_grace_time=60,
                )
        except Exception:
            logger.warning("Post-ingestion MV refresh scheduling failed", exc_info=True)

        # Enrich with EPSS + KEV threat intel (3s delay)
        try:
            from dashboard.scheduler.jobs import enrich_vuln_intel_for_cves_job
            from dashboard.scheduler.scheduler_config import get_scheduler as _get_sched
            _sched = _get_sched()
            ingested_cves = {f['cve_id'] for f in cve_findings if f.get('cve_id')}
            if ingested_cves and _sched and _sched.running:
                _sched.add_job(
                    func=enrich_vuln_intel_for_cves_job,
                    trigger='date',
                    run_date=datetime.now() + timedelta(seconds=3),
                    args=[list(ingested_cves)],
                    id=f'enrich_post_ingest_{execution.id}',
                    replace_existing=True,
                    misfire_grace_time=120,
                )
        except Exception:
            logger.warning("Post-ingestion enrichment scheduling failed", exc_info=True)

        log_audit(
            action='trivy.ingestion.completed',
            resource_type='scan_execution',
            resource_id=str(execution.id),
            details={
                'image': image,
                'findings_created': created,
                'findings_updated': updated,
                'findings_reopened': reopened,
                'findings_resolved': resolved,
                'findings_suppressed': suppressed_seen,
                'total_cves': len(cve_findings),
                'build_url': data.get('build_url'),
                'git_commit': data.get('git_commit'),
            },
        )

        logger.info(
            "Trivy ingestion complete for %s: %d created, %d updated, "
            "%d reopened, %d resolved, %d suppressed (execution=%s)",
            image, created, updated, reopened, resolved, suppressed_seen,
            execution.id,
        )

        return jsonify({
            'status': 'accepted',
            'execution_id': execution.id,
            'image': image,
            'ownership': {
                'resolved_product': ownership.get('product'),
                'service_id': ownership.get('service_id'),
                'environment': ownership.get('environment'),
            },
            'summary': {
                'total_cves_in_report': len(cve_findings),
                'findings_created': created,
                'findings_updated': updated,
                'findings_reopened': reopened,
                'findings_resolved': resolved,
                'findings_suppressed': suppressed_seen,
            },
        }), 202

    except Exception as e:
        db.session.rollback()
        logger.error("Trivy ingestion failed for %s: %s", image, e, exc_info=True)
        return jsonify({
            'error': 'Ingestion processing failed',
        }), 500


def _resolve_stale_trivy_findings(
    image: str,
    current_fingerprints: set,
    execution_id: str,
    ci_metadata: dict,
) -> int:
    """Mark open Trivy findings for this image that aren't in the current scan as resolved."""
    if not current_fingerprints:
        return 0

    now = datetime.now(timezone.utc)
    resolved_count = 0
    image_repo = _strip_image_tag(image)

    base_filter = (
        Finding.query
        .join(CheckDefinition, Finding.check_definition_id == CheckDefinition.id)
        .filter(
            CheckDefinition.scanner_id == 'trivy',
            Finding.status == 'open',
            db.or_(
                Finding.finding_details['image'].astext == image_repo,
                Finding.finding_details['image'].astext.like(image_repo + ':%'),
            ),
            ~Finding.fingerprint.in_(current_fingerprints),
        )
    )

    batch_size = 500
    while True:
        stale_batch = base_filter.order_by(Finding.id).limit(batch_size).all()
        if not stale_batch:
            break

        batch_resolved = 0
        for finding in stale_batch:
            finding.status = 'resolved'
            finding.resolved_at = now
            details = dict(finding.finding_details or {})
            details['resolved_in'] = ci_metadata
            details['seen_in_builds'] = _append_to_timeline(details, ci_metadata)
            finding.finding_details = details
            batch_resolved += 1

        db.session.flush()
        resolved_count += batch_resolved

        if batch_resolved < batch_size:
            break

    if resolved_count > 0:
        log_audit(
            action='finding.auto_resolve',
            resource_type='finding',
            details={
                'scanner': 'trivy',
                'image': image,
                'execution_id': execution_id,
                'resolved_count': resolved_count,
            },
        )
        logger.info(
            "Auto-resolved %d stale Trivy findings for image %s",
            resolved_count, image,
        )

    return resolved_count


@bp.route('/v1/trivy/status', methods=['GET'])
@limiter.exempt
def trivy_scanner_status():
    """Health check / status endpoint for the Trivy ingestion pipeline."""
    latest_exec = (
        ScanExecution.query
        .filter_by(scanner_id='trivy')
        .order_by(ScanExecution.completed_at.desc().nullslast())
        .first()
    )

    total_open = (
        db.session.query(db.func.count())
        .select_from(DedupedFinding)
        .join(CheckDefinition, DedupedFinding.check_definition_id == CheckDefinition.id)
        .filter(
            CheckDefinition.scanner_id == 'trivy',
            DedupedFinding.status == 'open',
        )
        .scalar()
    )

    return jsonify({
        'scanner_id': 'trivy',
        'total_open_findings': total_open or 0,
        'last_execution': {
            'id': latest_exec.id,
            'status': latest_exec.status,
            'image': (latest_exec.scan_config or {}).get('image', ''),
            'completed_at': latest_exec.completed_at.isoformat() if latest_exec.completed_at else None,
            'findings_count': latest_exec.findings_count,
        } if latest_exec else None,
    })


@bp.route('/v1/vuln-intel/status', methods=['GET'])
def vuln_intel_status():
    """Threat intelligence enrichment status (KEV catalog + EPSS scores)."""
    from dashboard.services.vuln_intel_service import get_intel_status
    return jsonify(get_intel_status())


@bp.route('/v1/vuln-intel/trigger', methods=['POST'])
def vuln_intel_trigger():
    """Manually trigger KEV sync + EPSS/KEV enrichment (idempotent)."""
    try:
        from dashboard.scheduler.scheduler_config import get_scheduler as _get_sched
        sched = _get_sched()
        if not sched:
            return jsonify({'error': 'Scheduler not running'}), 503
        from dashboard.scheduler.jobs import sync_kev_catalog_job, enrich_vuln_intel_job
        sched.add_job(
            func=sync_kev_catalog_job, id='vuln_intel_manual_kev',
            name='Manual KEV sync', replace_existing=True,
            next_run_time=datetime.now(timezone.utc),
        )
        sched.add_job(
            func=enrich_vuln_intel_job, id='vuln_intel_manual_enrich',
            name='Manual enrichment', replace_existing=True,
            next_run_time=datetime.now(timezone.utc),
        )
        return jsonify({'status': 'triggered', 'jobs': ['sync_kev_catalog', 'enrich_vuln_intel']})
    except Exception as e:
        logger.error('Failed to trigger enrichment: %s', e, exc_info=True)
        return jsonify({'error': 'Failed to trigger enrichment'}), 500
