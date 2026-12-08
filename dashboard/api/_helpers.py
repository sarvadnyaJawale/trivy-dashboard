"""
Shared API helpers -- single source of truth for all Blueprint modules.
"""

import hmac
import logging
import re
from datetime import timezone, timedelta
from functools import wraps

from flask import current_app, jsonify, request
from werkzeug.security import check_password_hash

from dashboard.database import db

logger = logging.getLogger(__name__)


def is_good_response(response):
    """Only cache successful (200) non-tuple responses."""
    if isinstance(response, tuple):
        return False
    return response.status_code == 200


SLA_POLICY = {
    'Critical': {'ack_hours': 4,   'fix_days': 7},
    'High':     {'ack_hours': 24,  'fix_days': 30},
    'Medium':   {'ack_hours': 72,  'fix_days': 90},
    'Low':      {'ack_hours': None, 'fix_days': 90},
}

SUPPRESS_SLA_DAYS = {'Critical': 30, 'High': 30, 'Medium': 90, 'Low': 90}


_STATIC_DOMAIN_MAP = {
    'vulnerability': ['trivy'],
}


def get_domain_scanner_ids(domain):
    """Get scanner IDs for a domain, combining static and dynamic scanners."""
    from dashboard.models import Scanner
    static_ids = list(_STATIC_DOMAIN_MAP.get(domain, []))
    dynamic = Scanner.query.filter(
        Scanner.domain == domain,
        Scanner.is_dynamic == True,
        Scanner.is_active == True,
    ).all()
    return static_ids + [s.id for s in dynamic]


def _validate_scanner_api_key(scanner_id, provided):
    """Check provided key against per-scanner keys."""
    from datetime import datetime as dt
    from dashboard.models import ScannerApiKey
    for key_record in ScannerApiKey.query.filter_by(
        scanner_id=scanner_id, is_active=True
    ).all():
        if check_password_hash(key_record.key_hash, provided):
            key_record.last_used_at = dt.now(timezone.utc)
            db.session.commit()
            return True
    return False


def require_ingestion_api_key(f):
    """Validate X-API-Key header (config key or per-scanner key)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        provided = request.headers.get('X-API-Key', '')
        if not provided:
            return jsonify({'error': 'Invalid or missing API key'}), 401

        api_key = current_app.config.get('SCANNER_INGESTION_API_KEY', '')
        if api_key and hmac.compare_digest(provided, api_key):
            return f(*args, **kwargs)

        scanner_id = kwargs.get('scanner_id') or request.view_args.get('scanner_id')
        if scanner_id and _validate_scanner_api_key(scanner_id, provided):
            return f(*args, **kwargs)

        return jsonify({'error': 'Invalid or missing API key'}), 401
    return decorated


_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I
)


def is_valid_uuid(val):
    """Return True if val looks like a UUID4 hex string."""
    return bool(val and _UUID_RE.fullmatch(str(val)))


def get_suppress_expiry(severity):
    """Return suppression expiry timedelta based on severity SLA."""
    days = SUPPRESS_SLA_DAYS.get(severity, 90)
    return timedelta(days=days)


def safe_route(f):
    """Decorator: auto-rollback + 500 on unhandled exception."""
    from werkzeug.exceptions import HTTPException

    @wraps(f)
    def wrapper(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as e:
            db.session.rollback()
            logger.exception('%s failed: %s', f.__name__, e)
            return jsonify({'error': 'Internal server error'}), 500
    return wrapper
