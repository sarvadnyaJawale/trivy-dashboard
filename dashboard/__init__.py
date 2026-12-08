"""
Flask Application Factory

Creates and configures the Flask application instance.
"""

import os
import signal
import time
import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, abort, g, jsonify, render_template, request as flask_request
from flask_caching import Cache
from flask_compress import Compress
from flask_cors import CORS
from flask_migrate import Migrate
from config import config
from dashboard.models import db

cache = Cache()
compress = Compress()


def create_app(config_name='default'):
    """Create Flask application."""
    app = Flask(__name__)

    app.config.from_object(config[config_name])
    config[config_name].init_app(app)

    # Initialize extensions
    db.init_app(app)
    Migrate(app, db)
    cors_origins = app.config.get('CORS_ORIGINS', '*')
    if cors_origins == '*':
        CORS(app)
    else:
        CORS(app, origins=[o.strip() for o in cors_origins.split(',')])

    compress.init_app(app)

    redis_url = app.config.get('CACHE_REDIS_URL', '')
    if redis_url:
        cache.init_app(app, config={
            'CACHE_TYPE': 'RedisCache',
            'CACHE_REDIS_URL': redis_url,
            'CACHE_DEFAULT_TIMEOUT': app.config.get('CACHE_DEFAULT_TIMEOUT', 120),
        })
    else:
        cache.init_app(app, config={
            'CACHE_TYPE': 'SimpleCache',
            'CACHE_DEFAULT_TIMEOUT': 600,
            'CACHE_THRESHOLD': 500,
        })

    @app.teardown_appcontext
    def _shutdown_session(exception=None):
        db.session.remove()

    @app.errorhandler(404)
    def _not_found(e):
        return jsonify({'error': 'Not found'}), 404

    @app.errorhandler(Exception)
    def _internal_error(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify({'error': e.description}), e.code
        app.logger.exception('Unhandled exception')
        return jsonify({'error': 'Internal server error'}), 500

    # Initialize authentication
    from dashboard.auth import init_auth
    init_auth(app)

    # Initialize rate limiting
    from dashboard.rate_limiter import init_rate_limiter
    init_rate_limiter(app)

    # Request timing middleware
    @app.before_request
    def _start_timer():
        g._start_time = time.perf_counter()

    @app.after_request
    def _add_response_time(response):
        if hasattr(g, '_start_time'):
            elapsed_ms = (time.perf_counter() - g._start_time) * 1000
            response.headers['X-Response-Time'] = f'{elapsed_ms:.1f}ms'
            if elapsed_ms > 2000:
                app.logger.warning(
                    'SLOW %s %s → %d in %.0fms',
                    flask_request.method, flask_request.path,
                    response.status_code, elapsed_ms,
                )
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        return response

    # Setup logging
    setup_logging(app)

    # Register blueprints
    register_blueprints(app)

    # Initialize background scheduler (skip in testing or when disabled)
    if (not app.testing
            and app.config.get('SCHEDULER_ENABLED', True)
            and not app.config.get('IS_WORKER', False)):
        from dashboard.scheduler.scheduler_config import init_scheduler
        with app.app_context():
            init_scheduler(app)

    # Register SIGTERM handler for graceful shutdown
    import threading
    _shutdown_event = threading.Event()

    def _handle_sigterm(signum, frame):
        logging.getLogger(__name__).info('SIGTERM received — initiating graceful shutdown')
        _shutdown_event.set()

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except ValueError:
        pass  # Not on main thread (e.g. gunicorn worker)

    app._shutdown_event = _shutdown_event

    return app


def setup_logging(app):
    """Configure application logging."""
    log_dir = app.config['LOG_FILE'].parent
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass  # Skip file logging in read-only containers

    if not app.debug:
        file_handler = RotatingFileHandler(
            app.config['LOG_FILE'],
            maxBytes=10_000_000,
            backupCount=10,
        )
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s [%(levelname)s] %(name)s: %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S',
        ))
        file_handler.setLevel(getattr(logging, app.config['LOG_LEVEL']))
        app.logger.addHandler(file_handler)

    app.logger.setLevel(getattr(logging, app.config.get('LOG_LEVEL', 'INFO').upper(), logging.INFO))
    app.logger.info('Trivy Dashboard startup')


def register_blueprints(app):
    """Register Flask blueprints."""
    from dashboard.api import trivy_api
    from dashboard.api import findings_api
    from dashboard.api import dashboard_api
    from dashboard.api import suppressions_api
    from dashboard.api import auth as auth_bp

    app.register_blueprint(auth_bp.bp, url_prefix='/api')
    app.register_blueprint(trivy_api.bp, url_prefix='/api')
    app.register_blueprint(findings_api.bp, url_prefix='/api')
    app.register_blueprint(dashboard_api.bp, url_prefix='/api')
    app.register_blueprint(suppressions_api.bp, url_prefix='/api')

    # Health check routes (no auth — used by container probes)
    register_health_routes(app)

    # Main route — serve frontend
    @app.route('/')
    def index():
        return render_template('index.html')

    _VALID_PARTIALS = frozenset([
        'container_sec', 'settings',
    ])

    @app.route('/partials/<section>')
    @cache.cached(timeout=86400, query_string=False)
    def partial(section):
        if section not in _VALID_PARTIALS:
            abort(404)
        return render_template(f'partials/_{section}.html')

    @app.route('/login')
    def login():
        return render_template('login.html')


def register_health_routes(app):
    """Register health check endpoints for liveness/readiness probes."""
    from dashboard.rate_limiter import limiter

    @app.route('/api/health', methods=['GET'])
    @limiter.exempt
    def health():
        return jsonify({'status': 'ok'})

    @app.route('/api/health/live', methods=['GET'])
    @limiter.exempt
    def health_live():
        return jsonify({'status': 'alive'})

    @app.route('/api/health/ready', methods=['GET'])
    @limiter.exempt
    def health_ready():
        try:
            db.session.execute(db.text('SELECT 1'))
            return jsonify({'status': 'ready'})
        except Exception as e:
            app.logger.error('Health ready check failed: %s', e)
            return jsonify({'status': 'unavailable'}), 503
        finally:
            db.session.remove()

    @app.route('/api/health/pool', methods=['GET'])
    @limiter.exempt
    def health_pool():
        """Connection pool diagnostics — requires auth."""
        from flask_jwt_extended import jwt_required as _jwt_req
        @_jwt_req()
        def _inner():
            engine = db.engine
            pool = engine.pool
            try:
                pg_conns = db.session.execute(db.text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database()"
                )).scalar()
            except Exception:
                pg_conns = None
            finally:
                db.session.remove()

            pool_status = pool.status()
            return jsonify({
                'pool_size': pool.size(),
                'checked_in': pool.checkedin(),
                'checked_out': pool.checkedout(),
                'overflow': pool.overflow(),
                'pool_status': pool_status,
                'db_total_connections': pg_conns,
            })
        return _inner()
