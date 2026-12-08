"""
Authentication API Blueprint

Login, token refresh, and user info endpoints.
"""

import logging
from flask import Blueprint, jsonify, request, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt

from dashboard.auth import authenticate_user, generate_tokens, get_current_user
from dashboard.rate_limiter import limiter, auth_limit

logger = logging.getLogger(__name__)

bp = Blueprint('auth', __name__)


@bp.route('/auth/login', methods=['POST'])
@limiter.limit(auth_limit)
def login():
    """Authenticate and return JWT tokens."""
    data = request.get_json(silent=True) or {}
    username = data.get('username', '')
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    user = authenticate_user(username, password)
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401

    tokens = generate_tokens(user)
    return jsonify(tokens)


@bp.route('/auth/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh():
    """Refresh an expired access token."""
    from flask_jwt_extended import create_access_token
    identity = get_jwt_identity()
    access_token = create_access_token(identity=identity)
    return jsonify({'access_token': access_token})


@bp.route('/auth/me', methods=['GET'])
@jwt_required()
def me():
    """Return current user info from JWT claims."""
    user = get_current_user()
    if not user:
        return jsonify({'error': 'Not authenticated'}), 401
    return jsonify(user)


@bp.route('/auth/validate', methods=['GET'])
@jwt_required()
def validate():
    """Validate JWT token is still valid."""
    return jsonify({'valid': True, 'username': get_jwt_identity()})
