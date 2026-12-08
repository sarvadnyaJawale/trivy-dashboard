"""
Scheduler Jobs — entry points called by the scheduler or manual triggers.

Each function is a thin wrapper that imports the actual service at call time
to avoid circular imports during app initialization.
"""

import logging

logger = logging.getLogger(__name__)


def enrich_vuln_intel_for_cves_job(cve_ids):
    """Enrich a specific set of CVEs (called after ingestion)."""
    try:
        from dashboard.services.vuln_intel_service import enrich_trivy_findings
        return enrich_trivy_findings(cve_ids=cve_ids)
    except Exception:
        logger.exception('CVE enrichment job failed for %d CVEs', len(cve_ids))
        return 0


def sync_kev_catalog_job():
    """Sync the CISA KEV catalog (scheduled daily)."""
    try:
        from dashboard.services.vuln_intel_service import sync_kev_catalog
        return sync_kev_catalog()
    except Exception:
        logger.exception('KEV sync job failed')
        return 0


def enrich_vuln_intel_job():
    """Enrich all un-enriched open findings (scheduled periodically)."""
    try:
        from dashboard.services.vuln_intel_service import enrich_trivy_findings
        return enrich_trivy_findings()
    except Exception:
        logger.exception('Full enrichment job failed')
        return 0


def reopen_expired_suppressions_job():
    """Deactivate expired suppressions and reopen their findings."""
    try:
        from dashboard.services.suppression_lifecycle import reopen_expired_suppressions
        return reopen_expired_suppressions()
    except Exception:
        logger.exception('Expired suppression reopen job failed')
        return 0
