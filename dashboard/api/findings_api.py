"""
Findings API — CRUD endpoints for vulnerability findings.

Provides listing, detail, lifecycle transitions (suppress, resolve, reopen),
summary statistics, filter options, and export capabilities.
"""

import logging
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from dashboard.models import db, Finding, CheckDefinition, Service, Team
from dashboard.database import execute_with_retry, retry_on_corrupt_connection
from dashboard.api._helpers import safe_route
from dashboard.services.audit_helpers import log_audit

logger = logging.getLogger(__name__)

bp = Blueprint('findings', __name__)

_SCANNER_ID = 'trivy'


@bp.route('/findings', methods=['GET'])
@jwt_required()
@retry_on_corrupt_connection
@safe_route
def list_findings():
    """List vulnerability findings with filtering and pagination."""
    page = max(1, request.args.get('page', 1, type=int))
    per_page = max(1, min(request.args.get('per_page', 50, type=int), 200))
    status = request.args.get('status')
    severity = request.args.get('severity')

    query = (
        Finding.query
        .join(CheckDefinition, Finding.check_definition_id == CheckDefinition.id)
        .filter(CheckDefinition.scanner_id == _SCANNER_ID)
    )

    if status:
        query = query.filter(Finding.status == status)
    if severity:
        query = query.filter(Finding.severity == severity)

    query = query.order_by(Finding.discovered_at.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        'findings': [f.to_dict() for f in pagination.items],
        'total': pagination.total,
        'page': page,
        'per_page': per_page,
        'pages': pagination.pages,
    })


@bp.route('/findings/<finding_id>', methods=['GET'])
@jwt_required()
def get_finding(finding_id):
    """Get a single finding by ID."""
    finding = Finding.query.get_or_404(finding_id)
    return jsonify(finding.to_dict())


@bp.route('/findings/<finding_id>/suppress', methods=['POST'])
@jwt_required()
@safe_route
def suppress_finding(finding_id):
    """Redirect to the suppressions API for proper workflow."""
    return jsonify({
        'error': 'Use POST /api/findings/<id>/suppress on the suppressions blueprint',
        'hint': 'The suppressions API creates a Suppression record with expiry and audit trail.',
    }), 400


@bp.route('/findings/<finding_id>/resolve', methods=['POST'])
@jwt_required()
@safe_route
def resolve_finding(finding_id):
    """Resolve a finding with audit trail."""
    finding = Finding.query.get_or_404(finding_id)
    old_status = finding.status
    finding.status = 'resolved'

    log_audit(
        action='finding.resolve',
        resource_type='finding',
        resource_id=finding.resource_id,
        service_id=finding.service_id,
        details={
            'finding_id': finding_id,
            'previous_status': old_status,
            'fingerprint': finding.fingerprint,
        },
    )

    db.session.commit()
    logger.info('Finding %s resolved', finding_id[:8])
    return jsonify({'status': 'resolved', 'finding_id': finding_id})


@bp.route('/findings/<finding_id>/reopen', methods=['POST'])
@jwt_required()
@safe_route
def reopen_finding(finding_id):
    """Reopen a resolved or suppressed finding with audit trail."""
    finding = Finding.query.get_or_404(finding_id)
    old_status = finding.status
    finding.status = 'open'

    log_audit(
        action='finding.reopen',
        resource_type='finding',
        resource_id=finding.resource_id,
        service_id=finding.service_id,
        details={
            'finding_id': finding_id,
            'previous_status': old_status,
            'fingerprint': finding.fingerprint,
        },
    )

    db.session.commit()
    logger.info('Finding %s reopened', finding_id[:8])
    return jsonify({'status': 'open', 'finding_id': finding_id})


@bp.route('/findings/stats', methods=['GET'])
@jwt_required()
@retry_on_corrupt_connection
@safe_route
def findings_stats():
    """Get finding statistics by severity and status."""
    stats = (
        db.session.query(
            Finding.severity,
            Finding.status,
            db.func.count(Finding.id),
        )
        .join(CheckDefinition, Finding.check_definition_id == CheckDefinition.id)
        .filter(CheckDefinition.scanner_id == _SCANNER_ID)
        .group_by(Finding.severity, Finding.status)
        .all()
    )

    result = {}
    for severity, status, count in stats:
        if severity not in result:
            result[severity] = {}
        result[severity][status] = count

    return jsonify(result)


_SAFE_EPSS = (
    "CASE WHEN f.finding_details->>'epssScore' ~ '^[0-9]+(\\.[0-9]+)?$'"
    " THEN (f.finding_details->>'epssScore')::float ELSE 0 END"
)


@bp.route('/findings/summary', methods=['GET'])
@jwt_required()
@retry_on_corrupt_connection
@safe_route
def findings_summary():
    """Aggregated summary: severity/status counts + totals."""
    sql = f"""
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (WHERE f.status = 'open') AS open_count,
            COUNT(*) FILTER (WHERE f.status = 'resolved') AS resolved_count,
            COUNT(*) FILTER (WHERE f.status = 'suppressed') AS suppressed_count,
            COUNT(*) FILTER (WHERE f.severity = 'Critical') AS critical,
            COUNT(*) FILTER (WHERE f.severity = 'High') AS high,
            COUNT(*) FILTER (WHERE f.severity = 'Medium') AS medium,
            COUNT(*) FILTER (WHERE f.severity = 'Low') AS low,
            COUNT(DISTINCT f.resource_id) AS unique_resources,
            COUNT(DISTINCT f.check_definition_id) AS unique_checks,
            COUNT(*) FILTER (WHERE (f.finding_details->>'kevListed')::boolean = true) AS kev_count,
            COUNT(*) FILTER (WHERE COALESCE({_SAFE_EPSS}, 0) >= 0.5) AS epss_high_count
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = :scanner_id
    """
    row = execute_with_retry(sql, {'scanner_id': _SCANNER_ID}).fetchone()
    if not row:
        return jsonify({})

    m = row._mapping
    return jsonify({
        'total': m['total'],
        'open': m['open_count'],
        'resolved': m['resolved_count'],
        'suppressed': m['suppressed_count'],
        'by_severity': {
            'Critical': m['critical'],
            'High': m['high'],
            'Medium': m['medium'],
            'Low': m['low'],
        },
        'unique_resources': m['unique_resources'],
        'unique_checks': m['unique_checks'],
        'kev_count': m['kev_count'],
        'epss_high_count': m['epss_high_count'],
    })


@bp.route('/findings/filters', methods=['GET'])
@jwt_required()
@retry_on_corrupt_connection
@safe_route
def findings_filters():
    """Distinct filter values from findings — severity, status, teams, services."""
    sql = """
        SELECT 'severity' AS dim, f.severity AS val
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = :sid AND f.severity IS NOT NULL
        GROUP BY 2
        UNION ALL
        SELECT 'status', f.status
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = :sid AND f.status IS NOT NULL
        GROUP BY 2
    """
    rows = db.session.execute(db.text(sql), {'sid': _SCANNER_ID}).fetchall()
    dims = {}
    for row in rows:
        dims.setdefault(row.dim, []).append(row.val)

    teams = Team.query.order_by(Team.slug).all()
    services = (
        db.session.query(Service.slug, Service.name)
        .filter(Service.slug.isnot(None))
        .distinct()
        .order_by(Service.slug, Service.name)
        .all()
    )

    return jsonify({
        'severities': sorted(
            dims.get('severity', []),
            key=lambda s: {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}.get(s, 9),
        ),
        'statuses': sorted(dims.get('status', [])),
        'teams': [{'id': str(t.id), 'name': t.display_name} for t in teams],
        'services': [{'slug': r[0], 'name': r[1]} for r in services],
    })
