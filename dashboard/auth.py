"""
Authentication Module

JWT-based authentication for API endpoints.
"""

import hmac
import logging
from datetime import timedelta
from functools import wraps
from flask import request, jsonify, current_app
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    jwt_required,
    get_jwt_identity,
    get_jwt,
)
from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger(__name__)

jwt_ext = JWTManager()


def init_auth(app):
    """Initialize JWT authentication."""
    app.config['JWT_SECRET_KEY'] = app.config.get('JWT_SECRET_KEY', app.config['SECRET_KEY'])
    app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=1)
    app.config['JWT_REFRESH_TOKEN_EXPIRES'] = timedelta(days=30)
    app.config['JWT_TOKEN_LOCATION'] = ['headers']
    app.config['JWT_HEADER_NAME'] = 'Authorization'
    app.config['JWT_HEADER_TYPE'] = 'Bearer'

    jwt_ext.init_app(app)

    @jwt_ext.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({'error': 'Token has expired', 'message': 'Please login again'}), 401

    @jwt_ext.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({'error': 'Invalid token', 'message': 'Authentication failed'}), 401

    @jwt_ext.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({'error': 'Authorization required', 'message': 'Please provide a valid access token'}), 401

    logger.info('JWT authentication initialized')


def authenticate_user(username: str, password: str) -> dict:
    """Authenticate user with username and password."""
    valid_username = current_app.config.get('DASHBOARD_USERNAME', 'admin')
    valid_password_hash = current_app.config.get('DASHBOARD_PASSWORD_HASH')

    if not valid_password_hash:
        valid_password = current_app.config.get('DASHBOARD_PASSWORD', 'changeme')
        if (hmac.compare_digest(username, valid_username)
                and hmac.compare_digest(password, valid_password)):
            return {'username': username, 'role': 'admin'}
        return None

    if hmac.compare_digest(username, valid_username) and check_password_hash(valid_password_hash, password):
        return {'username': username, 'role': 'admin'}

    return None


def generate_tokens(user: dict) -> dict:
    """Generate access and refresh tokens for user."""
    access_token = create_access_token(
        identity=user['username'],
        additional_claims={'role': user['role']},
    )
    refresh_token = create_refresh_token(identity=user['username'])

    return {
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
    }


def require_auth(optional=False):
    """Decorator to require JWT authentication for routes."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if current_app.config.get('DISABLE_AUTH', False):
                logger.warning('AUTHENTICATION IS DISABLED — do not use in production')
                return fn(*args, **kwargs)

            if optional:
                try:
                    jwt_required(optional=True)(lambda: None)()
                except Exception:
                    pass
                return fn(*args, **kwargs)
            else:
                return jwt_required()(fn)(*args, **kwargs)

        return wrapper
    return decorator


def get_current_user():
    """Get current authenticated user from JWT."""
    try:
        identity = get_jwt_identity()
        claims = get_jwt()
        return {
            'username': identity,
            'role': claims.get('role', 'user'),
        }
    except (KeyError, AttributeError):
        return None
    except Exception as e:
        logger.error('Unexpected auth error in get_current_user: %s', e)
        return None


def hash_password(password: str) -> str:
    """Generate password hash."""
    return generate_password_hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify password against hash."""
    return check_password_hash(password_hash, password)
