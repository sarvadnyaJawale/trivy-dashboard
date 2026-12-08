"""
Scheduler Configuration — APScheduler setup for background jobs.

Provides materialized view refresh, vulnerability enrichment,
stale execution cleanup, and suppression expiry on configurable intervals.
"""

import logging
from functools import wraps

logger = logging.getLogger(__name__)

_scheduler = None
_app = None


def _with_app_context(fn):
    """Wrap a scheduler job so it runs inside the Flask app context
    with proper session cleanup and rollback on failure."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        from dashboard.models import db
        with _app.app_context():
            try:
                return fn(*args, **kwargs)
            except Exception:
                db.session.rollback()
                logger.exception('%s failed', fn.__name__)
            finally:
                db.session.remove()
    return wrapper


def init_scheduler(app):
    """Initialize APScheduler with the Flask app.

    If APScheduler is not installed, logs a warning and returns gracefully
    so the app can still run without background jobs.
    """
    global _scheduler, _app

    if _scheduler is not None:
        return

    try:
        from apscheduler.schedulers.background import BackgroundScheduler
    except ImportError:
        logger.warning('APScheduler not installed — background jobs disabled')
        return

    _app = app
    _scheduler = BackgroundScheduler()

    from dashboard.database import refresh_materialized_views
    from dashboard.services.vuln_intel_service import enrich_trivy_findings
    from dashboard.services.execution_service import cleanup_stale_executions
    from dashboard.services.suppression_lifecycle import reopen_expired_suppressions

    _scheduler.add_job(
        _with_app_context(refresh_materialized_views),
        'interval',
        minutes=app.config.get('MV_REFRESH_INTERVAL_MINUTES', 15),
        id='refresh_mvs',
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    _scheduler.add_job(
        _with_app_context(enrich_trivy_findings),
        'interval',
        hours=app.config.get('ENRICHMENT_INTERVAL_HOURS', 6),
        id='enrich_vuln_intel',
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    _scheduler.add_job(
        _with_app_context(cleanup_stale_executions),
        'interval',
        minutes=30,
        id='cleanup_stale',
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    _scheduler.add_job(
        _with_app_context(reopen_expired_suppressions),
        'interval',
        minutes=app.config.get('SUPPRESSION_EXPIRY_CHECK_MINUTES', 60),
        id='reopen_expired_suppressions',
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    _scheduler.start()
    logger.info('Scheduler started with %d jobs', len(_scheduler.get_jobs()))


def get_scheduler():
    return _scheduler
