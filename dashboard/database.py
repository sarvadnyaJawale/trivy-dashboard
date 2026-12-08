"""
Database Session Management

Provides database session utilities and initialization functions.
"""

import logging
import threading
import time
import urllib.request

from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from dashboard.models import db

logger = logging.getLogger(__name__)

MATERIALIZED_VIEWS = [
    'mv_deduped_findings',
]

_MV_REFRESH_LOCK_ID = 867530918

_RETRYABLE_FRAGMENTS = (
    'PGRES_TUPLES_OK',
    'server closed the connection unexpectedly',
    'connection already closed',
    'SSL SYSCALL error',
    'insufficient data in',
    'lost synchronization with server',
)


def execute_with_retry(sql, params=None, *, max_retries=1):
    """Execute a read query, retrying once on transient connection errors."""
    last_exc = None
    for attempt in range(1 + max_retries):
        try:
            return db.session.execute(text(sql), params or {})
        except DatabaseError as exc:
            err_msg = str(exc)
            if attempt < max_retries and any(f in err_msg for f in _RETRYABLE_FRAGMENTS):
                logger.warning(
                    'Transient DB error (attempt %d/%d), retrying: %s',
                    attempt + 1, max_retries + 1, err_msg[:200],
                )
                last_exc = exc
                try:
                    db.session.rollback()
                except Exception:
                    pass
                db.session.remove()
                time.sleep(0.3)
                continue
            raise
    raise last_exc


def retry_on_corrupt_connection(fn):
    """Decorator: retry a Flask view once if the DB connection is corrupt."""
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            err_msg = str(exc)
            exc_name = type(exc).__name__
            is_corrupt = (any(f in err_msg for f in _RETRYABLE_FRAGMENTS)
                          or exc_name in ('NoSuchColumnError', 'IndexError', 'KeyError'))
            if is_corrupt:
                logger.warning('Corrupt connection in %s, retrying: %s', fn.__name__, err_msg[:200])
                try:
                    db.session.rollback()
                except Exception:
                    pass
                db.session.remove()
                return fn(*args, **kwargs)
            raise
    return wrapper


_WARM_PATHS = [
    '/api/findings/summary',
    '/api/findings?page=1&per_page=50',
    '/api/findings/filters',
    '/api/v1/trivy/status',
]


def _warm_one(path):
    """Hit one endpoint on localhost to fill/refresh its cache entry."""
    try:
        req = urllib.request.Request(
            f'http://127.0.0.1:5000{path}',
            headers={'Authorization': 'internal'},
        )
        with urllib.request.urlopen(req, timeout=90) as resp:
            resp.read()
        logger.debug('Cache warmed: %s → %d', path, resp.status)
    except Exception:
        logger.debug('Cache warm failed: %s', path, exc_info=True)


def _invalidate_and_warm_cache():
    """Pre-fill expensive endpoints after MV refresh."""
    def _warm_all():
        start = time.perf_counter()
        for path in _WARM_PATHS:
            _warm_one(path)
        logger.info('Cache warming done in %.1fs (%d paths)',
                     time.perf_counter() - start, len(_WARM_PATHS))

    t = threading.Thread(target=_warm_all, daemon=True, name='cache-warmer')
    t.start()


def refresh_materialized_views():
    """Refresh all materialized views with advisory lock and extended timeout."""
    acquired = db.session.execute(
        text('SELECT pg_try_advisory_lock(:id)'),
        {'id': _MV_REFRESH_LOCK_ID},
    ).scalar()

    if not acquired:
        logger.info('MV refresh skipped — another process holds the lock')
        return

    total_start = time.perf_counter()
    try:
        for view in MATERIALIZED_VIEWS:
            view_start = time.perf_counter()
            db.session.execute(text("SET LOCAL statement_timeout = '600000'"))
            try:
                db.session.execute(
                    text(f'REFRESH MATERIALIZED VIEW CONCURRENTLY {view}'))
                elapsed = time.perf_counter() - view_start
                logger.info("Refreshed MV %s in %.1fs", view, elapsed)
                if elapsed > 60:
                    logger.warning("SLOW MV refresh: %s took %.1fs", view, elapsed)
            except Exception:
                db.session.rollback()
                view_start = time.perf_counter()
                db.session.execute(text("SET LOCAL statement_timeout = '600000'"))
                try:
                    db.session.execute(
                        text(f'REFRESH MATERIALIZED VIEW {view}'))
                    elapsed = time.perf_counter() - view_start
                    logger.info(
                        "Refreshed MV %s (non-concurrent) in %.1fs", view, elapsed)
                    if elapsed > 60:
                        logger.warning("SLOW MV refresh: %s took %.1fs", view, elapsed)
                except Exception:
                    db.session.rollback()
                    logger.warning(
                        "Could not refresh materialized view %s",
                        view, exc_info=True)

        db.session.commit()
        total = time.perf_counter() - total_start
        logger.info("All MVs refreshed in %.1fs", total)
        _invalidate_and_warm_cache()
    except Exception:
        db.session.rollback()
        raise
    finally:
        try:
            db.session.execute(
                text('SELECT pg_advisory_unlock(:id)'),
                {'id': _MV_REFRESH_LOCK_ID},
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
        db.session.remove()


_PERF_INDEXES = [
    ('ix_mv_deduped_epss',
     'mv_deduped_findings',
     "(COALESCE((finding_details->>'epssScore')::float, 0) DESC)",
     None),
    ('ix_mv_deduped_status_severity',
     'mv_deduped_findings',
     '(status, severity)',
     None),
    ('ix_mv_deduped_service_status',
     'mv_deduped_findings',
     '(service_id, status)',
     None),
    ('ix_mv_deduped_discovered',
     'mv_deduped_findings',
     '(discovered_at DESC)',
     None),
    ('ix_mv_deduped_scan_exec',
     'mv_deduped_findings',
     '(scan_execution_id)',
     None),
    ('ix_mv_deduped_check_def',
     'mv_deduped_findings',
     '(check_definition_id)',
     None),
    ('ix_mv_deduped_check_def_status',
     'mv_deduped_findings',
     '(check_definition_id, status)',
     None),
    ('ix_findings_check_def_status',
     'findings',
     '(check_definition_id, status)',
     None),
    ('ix_se_build_group',
     'scan_executions',
     '(ci_service, ci_microproduct, ci_build_number, ci_branch, ci_image)',
     "WHERE ci_build_number IS NOT NULL AND ci_build_number != ''"),
    ('ix_cd_scanner_id',
     'check_definitions',
     '(scanner_id)',
     None),
    ('ix_mv_deduped_fingerprint',
     'mv_deduped_findings',
     '(fingerprint)',
     "WHERE fingerprint IS NOT NULL"),
    ('ix_findings_scanner_status',
     'findings',
     '(check_definition_id, status, severity)',
     None),
    ('ix_mv_deduped_chkdef_status_disc',
     'mv_deduped_findings',
     '(check_definition_id, status, discovered_at DESC)',
     None),
    ('ix_mv_deduped_status_chkdef_disc',
     'mv_deduped_findings',
     '(status, check_definition_id, discovered_at DESC)',
     None),
]


def _ensure_perf_indexes():
    for name, table, cols, where in _PERF_INDEXES:
        try:
            stmt = f'CREATE INDEX IF NOT EXISTS {name} ON {table} {cols}'
            if where:
                stmt += f' WHERE {where}'
            db.session.execute(text(stmt))
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.debug('Index %s skipped', name)


def init_db(app):
    """Initialize database with Flask app."""
    db.init_app(app)
    with app.app_context():
        db.create_all()
        refresh_materialized_views()
        _ensure_perf_indexes()


def get_db_session():
    """Get database session."""
    return db.session


def commit_db():
    """Commit database session."""
    db.session.commit()


def rollback_db():
    """Rollback database session."""
    db.session.rollback()
