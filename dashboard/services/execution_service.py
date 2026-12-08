"""
Execution Service — scan execution lifecycle helpers.

Handles cleanup of stale (stuck/zombie) executions that never completed.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from dashboard.models import db

logger = logging.getLogger(__name__)

STALE_THRESHOLD_HOURS = 2


def cleanup_stale_executions():
    """Mark executions stuck in 'running' state as 'failed'.

    Runs on app startup and periodically via the scheduler to catch
    executions that crashed without updating their status.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=STALE_THRESHOLD_HOURS)

    try:
        result = db.session.execute(text("""
            UPDATE scan_executions
            SET status = 'failed',
                error_message = 'Marked stale — execution exceeded timeout',
                completed_at = NOW()
            WHERE status = 'running'
              AND started_at < :cutoff
        """), {'cutoff': cutoff})
        count = result.rowcount
        db.session.commit()

        if count > 0:
            logger.info('Cleaned up %d stale executions (older than %dh)', count, STALE_THRESHOLD_HOURS)
        return count
    except Exception:
        db.session.rollback()
        logger.exception('Failed to cleanup stale executions')
        return 0
