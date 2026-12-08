"""
Vulnerability Intelligence Service — CISA KEV + FIRST EPSS enrichment for Trivy findings.

Fetches the CISA Known Exploited Vulnerabilities catalog and FIRST EPSS scores,
then writes enrichment data into finding_details JSONB so existing filter/sort
infrastructure works without schema changes.
"""

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

import requests
from sqlalchemy import text

from dashboard.models import db

logger = logging.getLogger(__name__)

KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_API_URL = 'https://api.first.org/data/v1/epss'
KEV_CACHE_PATH = '/tmp/kev_catalog.json'
EPSS_BATCH_SIZE = 100
ENRICHMENT_BATCH_SIZE = 200
ENRICHMENT_STALE_DAYS = 7
HTTP_TIMEOUT = 30

_kev_cache: Dict[str, Dict[str, Any]] = {}
_kev_catalog_version: Optional[str] = None
_kev_last_synced: Optional[datetime] = None
_epss_last_enriched: Optional[datetime] = None
_epss_findings_enriched: int = 0


def sync_kev_catalog() -> int:
    """Fetch CISA KEV catalog into in-memory dict + filesystem cache."""
    global _kev_cache, _kev_catalog_version, _kev_last_synced

    try:
        resp = requests.get(KEV_FEED_URL, timeout=HTTP_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        logger.exception('Failed to fetch CISA KEV catalog — falling back to disk cache')
        return _load_kev_from_disk()

    catalog = {}
    for v in data.get('vulnerabilities', []):
        cve_id = v.get('cveID', '')
        if not cve_id:
            continue
        catalog[cve_id] = {
            'vendor': v.get('vendorProject', ''),
            'product': v.get('product', ''),
            'vulnName': v.get('vulnerabilityName', ''),
            'dateAdded': v.get('dateAdded', ''),
            'dueDate': v.get('dueDate', ''),
            'ransomwareUse': v.get('knownRansomwareCampaignUse', 'Unknown'),
            'cwes': v.get('cwes', []),
            'description': v.get('shortDescription', ''),
        }

    _kev_cache = catalog
    _kev_catalog_version = data.get('catalogVersion')
    _kev_last_synced = datetime.now(timezone.utc)

    try:
        with open(KEV_CACHE_PATH, 'w') as f:
            json.dump({'catalogVersion': _kev_catalog_version, 'vulnerabilities': catalog}, f)
    except Exception:
        logger.warning('Failed to write KEV cache to disk')

    logger.info('KEV catalog synced: %d entries, version %s', len(catalog), _kev_catalog_version)
    return len(catalog)


def _load_kev_from_disk() -> int:
    global _kev_cache, _kev_catalog_version
    try:
        with open(KEV_CACHE_PATH, 'r') as f:
            data = json.load(f)
        _kev_cache = data.get('vulnerabilities', {})
        _kev_catalog_version = data.get('catalogVersion')
        logger.info('Loaded KEV from disk cache: %d entries', len(_kev_cache))
        return len(_kev_cache)
    except (FileNotFoundError, json.JSONDecodeError):
        logger.warning('No KEV disk cache available')
        return 0


def get_kev_entry(cve_id: str) -> Optional[Dict[str, Any]]:
    if not _kev_cache:
        _load_kev_from_disk()
    return _kev_cache.get(cve_id)


def is_kev_listed(cve_id: str) -> bool:
    return get_kev_entry(cve_id) is not None


def fetch_epss_scores(cve_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Batch-fetch EPSS scores from FIRST.org API."""
    if not cve_ids:
        return {}

    result = {}
    unique_cves = list(set(cve_ids))

    for i in range(0, len(unique_cves), EPSS_BATCH_SIZE):
        chunk = unique_cves[i:i + EPSS_BATCH_SIZE]
        cve_param = ','.join(chunk)
        try:
            resp = requests.get(
                EPSS_API_URL,
                params={'cve': cve_param},
                timeout=15,
            )
            resp.raise_for_status()
            data = resp.json()
            for entry in data.get('data', []):
                cve = entry.get('cve', '')
                if cve:
                    result[cve] = {
                        'epss': float(entry.get('epss', 0)),
                        'percentile': float(entry.get('percentile', 0)),
                        'date': entry.get('date', ''),
                    }
        except Exception:
            logger.exception('EPSS API error for chunk starting at index %d', i)

        if i + EPSS_BATCH_SIZE < len(unique_cves):
            time.sleep(0.5)

    logger.info('Fetched EPSS scores for %d / %d CVEs', len(result), len(unique_cves))
    return result


def enrich_trivy_findings(cve_ids: Optional[Set[str]] = None) -> int:
    """Enrich open Trivy findings with EPSS scores and KEV status."""
    global _epss_last_enriched, _epss_findings_enriched

    if not _kev_cache:
        sync_kev_catalog()

    QUERY_BATCH = 10000
    total_updated = 0

    while True:
        if cve_ids:
            rows = db.session.execute(text("""
                SELECT f.id, cd.external_id AS cve_id
                FROM findings f
                JOIN check_definitions cd ON f.check_definition_id = cd.id
                WHERE cd.scanner_id = 'trivy'
                  AND f.status = 'open'
                  AND cd.external_id = ANY(:cve_ids)
                  AND (f.finding_details->>'epssEnrichedAt' IS NULL
                       OR f.finding_details->>'epssEnrichedAt' < :stale_cutoff)
                LIMIT :lim
            """), {
                'cve_ids': list(cve_ids),
                'stale_cutoff': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'lim': QUERY_BATCH,
            }).fetchall()
        else:
            rows = db.session.execute(text("""
                SELECT f.id, cd.external_id AS cve_id
                FROM findings f
                JOIN check_definitions cd ON f.check_definition_id = cd.id
                WHERE cd.scanner_id = 'trivy'
                  AND f.status = 'open'
                  AND (
                      f.finding_details->>'epssEnrichedAt' IS NULL
                      OR f.finding_details->>'epssEnrichedAt' < :stale_cutoff
                  )
                LIMIT :lim
            """), {
                'stale_cutoff': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'lim': QUERY_BATCH,
            }).fetchall()

        if not rows:
            break

        finding_cves = {str(r.id): r.cve_id for r in rows}
        unique_cves = list(set(finding_cves.values()))
        logger.info('Enriching batch: %d findings across %d unique CVEs', len(rows), len(unique_cves))

        epss_scores = fetch_epss_scores(unique_cves)
        now_iso = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        finding_ids = list(finding_cves.keys())
        for batch_start in range(0, len(finding_ids), ENRICHMENT_BATCH_SIZE):
            batch = finding_ids[batch_start:batch_start + ENRICHMENT_BATCH_SIZE]

            for fid in batch:
                cve_id = finding_cves[fid]
                patch = {'epssEnrichedAt': now_iso}

                epss = epss_scores.get(cve_id)
                if epss:
                    patch['epssScore'] = epss['epss']
                    patch['epssPercentile'] = epss['percentile']
                    patch['epssDate'] = epss['date']
                else:
                    patch['epssScore'] = None
                    patch['epssPercentile'] = None
                    patch['epssDate'] = None

                kev = get_kev_entry(cve_id)
                if kev:
                    patch['kevListed'] = True
                    patch['kevDateAdded'] = kev['dateAdded']
                    patch['kevDueDate'] = kev['dueDate']
                    patch['kevRansomware'] = kev['ransomwareUse']
                    patch['kevVendor'] = kev['vendor']
                    patch['kevProduct'] = kev['product']
                else:
                    patch['kevListed'] = False

                db.session.execute(text("""
                    UPDATE findings
                    SET finding_details = finding_details || :patch::jsonb
                    WHERE id = :fid
                """), {'fid': fid, 'patch': json.dumps(patch)})
                total_updated += 1

            db.session.commit()
            logger.info('Enrichment batch committed: %d/%d in this round',
                        min(batch_start + ENRICHMENT_BATCH_SIZE, len(finding_ids)), len(finding_ids))

    if total_updated == 0:
        logger.info('No Trivy findings to enrich')

    _epss_last_enriched = datetime.now(timezone.utc)
    _epss_findings_enriched = total_updated

    logger.info('Enrichment complete: %d findings updated', total_updated)
    return total_updated


def get_intel_status() -> Dict[str, Any]:
    """Return current threat intel sync status for the status API."""
    pending = 0
    try:
        row = db.session.execute(text("""
            SELECT COUNT(*) FROM findings f
            JOIN check_definitions cd ON f.check_definition_id = cd.id
            WHERE cd.scanner_id = 'trivy'
              AND f.status = 'open'
              AND f.finding_details->>'epssEnrichedAt' IS NULL
        """)).scalar()
        pending = row or 0
    except Exception:
        logger.warning('Failed to query pending enrichment count')

    return {
        'kev': {
            'catalog_version': _kev_catalog_version,
            'count': len(_kev_cache),
            'last_synced': _kev_last_synced.isoformat() if _kev_last_synced else None,
        },
        'epss': {
            'last_enriched': _epss_last_enriched.isoformat() if _epss_last_enriched else None,
            'findings_enriched': _epss_findings_enriched,
            'findings_pending': pending,
        },
    }
