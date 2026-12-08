"""
Scheduler Configuration — APScheduler setup for background jobs.

Provides materialized view refresh, vulnerability enrichment, and
stale execution cleanup on configurable intervals.
"""

import logging
from flask import current_app

logger = logging.getLogger(__name__)

_scheduler = None


def init_scheduler(app):
    """Initialize APScheduler with the Flask app context.

    If APScheduler is not installed, logs a warning and returns gracefully
    so the app can still run without background jobs.
    """
    global _scheduler

    try:
        from apscheduler.schedulers.background import BackgroundScheduler
    except ImportError:
        logger.warning('APScheduler not installed — background jobs disabled')
        return

    _scheduler = BackgroundScheduler()

    _scheduler.add_job(
        refresh_mvs_job,
        'interval',
        minutes=app.config.get('MV_REFRESH_INTERVAL_MINUTES', 15),
        id='refresh_mvs',
        replace_existing=True,
    )

    _scheduler.add_job(
        _enrichment_job,
        'interval',
        hours=app.config.get('ENRICHMENT_INTERVAL_HOURS', 6),
        id='enrich_vuln_intel',
        replace_existing=True,
    )

    _scheduler.add_job(
        _stale_cleanup_job,
        'interval',
        minutes=30,
        id='cleanup_stale',
        replace_existing=True,
    )

    _scheduler.add_job(
        _expired_suppressions_job,
        'interval',
        minutes=app.config.get('SUPPRESSION_EXPIRY_CHECK_MINUTES', 60),
        id='reopen_expired_suppressions',
        replace_existing=True,
    )

    _scheduler.start()
    logger.info('Scheduler started with %d jobs', len(_scheduler.get_jobs()))


def get_scheduler():
    return _scheduler


def refresh_mvs_job():
    """Refresh materialized views used by the dashboard."""
    try:
        from dashboard.database import refresh_materialized_views
        refresh_materialized_views()
    except Exception:
        logger.exception('MV refresh job failed')


def _enrichment_job():
    try:
        from dashboard.services.vuln_intel_service import enrich_trivy_findings
        enrich_trivy_findings()
    except Exception:
        logger.exception('Enrichment job failed')


def _stale_cleanup_job():
    try:
        from dashboard.services.execution_service import cleanup_stale_executions
        cleanup_stale_executions()
    except Exception:
        logger.exception('Stale cleanup job failed')


def _expired_suppressions_job():
    try:
        from dashboard.services.suppression_lifecycle import reopen_expired_suppressions
        reopen_expired_suppressions()
    except Exception:
        logger.exception('Expired suppression reopen job failed')
