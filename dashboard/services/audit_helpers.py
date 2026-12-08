"""
Audit Trail Helpers

Centralized functions for creating AuditLog entries with:
- Automatic JWT identity extraction
- IP address and User-Agent capture from Flask request context
- Before/after diff computation for mutations
- Consistent actor format ('user:X', 'system:X')
"""

import logging
from flask import request, has_request_context
from dashboard.models import db, AuditLog

logger = logging.getLogger(__name__)


def get_current_actor(fallback='system:unknown'):
    """Extract the current actor string from JWT context."""
    if not has_request_context():
        return fallback

    try:
        from flask_jwt_extended import verify_jwt_in_request, get_jwt_identity
        verify_jwt_in_request(optional=True)
        identity = get_jwt_identity()
        if identity:
            return f'user:{identity}'
    except Exception:
        pass
    return fallback


def get_request_context():
    """Extract IP address and User-Agent from Flask request."""
    if not has_request_context():
        return {}
    return {
        'ip_address': request.remote_addr,
        'user_agent': (request.headers.get('User-Agent', '') or '')[:500],
    }


def compute_diff(before, after, fields=None):
    """Compute a before/after diff for changed fields."""
    diff = {}
    keys = fields if fields else after.keys()
    for key in keys:
        old = before.get(key)
        new = after.get(key)
        old_cmp = str(old) if old is not None else None
        new_cmp = str(new) if new is not None else None
        if old_cmp != new_cmp:
            diff[key] = {'before': old_cmp, 'after': new_cmp}
    return diff


def log_audit(action, resource_type, resource_id=None, service_id=None,
              details=None, diff=None, actor=None):
    """Create and add an AuditLog entry to the current session.

    The caller is responsible for committing the session.
    """
    try:
        resolved_actor = actor or get_current_actor()
        ctx = get_request_context()

        entry = AuditLog(
            actor=resolved_actor,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            service_id=str(service_id) if service_id else None,
            details=details,
            diff=diff,
            ip_address=ctx.get('ip_address'),
            user_agent=ctx.get('user_agent'),
        )
        db.session.add(entry)
    except Exception as e:
        logger.error('Failed to create audit entry for %s: %s', action, e, exc_info=True)
