"""
Suppression Lifecycle — scheduled job to expire suppressions and reopen findings.
"""

import logging
from datetime import datetime, timezone

from dashboard.models import db, Suppression, Finding
from dashboard.services.audit_helpers import log_audit

logger = logging.getLogger(__name__)


def reopen_expired_suppressions():
    """Find active suppressions past their expiry and deactivate them.

    Returns the count of suppressions expired.
    """
    now = datetime.now(timezone.utc)

    expired = Suppression.query.filter(
        Suppression.is_active == True,
        Suppression.expires_at.isnot(None),
        Suppression.expires_at <= now,
    ).all()

    if not expired:
        return 0

    count = 0
    for s in expired:
        s.is_active = False
        s.deactivated_at = now
        s.deactivated_by = 'system:expiry'
        s.deactivation_reason = 'Automatic expiry'

        reopened = Finding.query.filter(
            Finding.resource_id == s.resource_id,
            Finding.check_definition_id == s.check_definition_id,
            Finding.status == 'suppressed',
        ).update({'status': 'open'}, synchronize_session='fetch')

        log_audit(
            action='suppression.expired',
            resource_type='suppression',
            resource_id=str(s.id),
            service_id=s.service_id,
            details={
                'check_definition_id': str(s.check_definition_id),
                'resource_id': s.resource_id,
                'findings_reopened': reopened,
            },
            actor='system:expiry',
        )
        count += 1

    db.session.commit()
    logger.info('Expired %d suppressions, reopened associated findings', count)
    return count
