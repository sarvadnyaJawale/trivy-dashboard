"""
Rate Limiting Configuration

Protects API endpoints from abuse using Flask-Limiter.
"""

import logging
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

logger = logging.getLogger(__name__)

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["5000 per day", "1000 per hour", "120 per minute"],
    storage_uri="memory://",
    strategy="moving-window",
)


def init_rate_limiter(app):
    """Initialize rate limiter with Flask application."""
    if not app.config.get('RATE_LIMITING_ENABLED', True):
        logger.info('Rate limiting disabled via config')
        return

    storage_url = app.config.get('RATELIMIT_STORAGE_URL', 'memory://')
    app.config['RATELIMIT_STORAGE_URI'] = storage_url
    app.config['RATELIMIT_HEADERS_ENABLED'] = True
    limiter.init_app(app)

    backend = 'Redis' if storage_url.startswith('redis') else 'in-memory'
    logger.info('Rate limiting initialised (moving-window, %s backend)', backend)


def get_limiter():
    """Return the global Limiter instance."""
    return limiter


def check_execution_limit():
    return "10 per minute"


def bulk_execution_limit():
    return "2 per minute"


def api_read_limit():
    return "600 per minute"


def api_write_limit():
    return "30 per minute"


def auth_limit():
    return "10 per minute"


def ingestion_limit():
    """60 per minute — rate limit for Trivy JSON ingestion."""
    return "60 per minute"
