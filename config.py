"""
Application Configuration

Loads configuration from environment variables with sensible defaults.
"""

import os
import time
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Base configuration."""

    BASE_DIR = Path(__file__).parent.absolute()

    # Flask
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-me')
    DEBUG = os.environ.get('FLASK_ENV') == 'development'
    SEND_FILE_MAX_AGE_DEFAULT = int(os.environ.get('STATIC_CACHE_MAX_AGE', '31536000'))
    BUILD_VERSION = os.environ.get('BUILD_VERSION', str(int(time.time())))

    # Database — normalize driver so both postgresql:// and
    # postgresql+psycopg2:// work (psycopg2-binary is the installed driver).
    _raw_db_url = os.environ.get(
        'DATABASE_URL',
        'postgresql+psycopg2://trivy:trivy@localhost:5432/trivy_dashboard',
    )
    if _raw_db_url.startswith('postgresql://'):
        _raw_db_url = _raw_db_url.replace('postgresql://', 'postgresql+psycopg2://', 1)
    SQLALCHEMY_DATABASE_URI = _raw_db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {}  # Overridden for PostgreSQL in init_app

    # JWT
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-change-me')
    JWT_ACCESS_TOKEN_EXPIRES = 86400  # 24 hours

    # Cache (Redis optional)
    CACHE_REDIS_URL = os.environ.get('CACHE_REDIS_URL', '')
    CACHE_DEFAULT_TIMEOUT = int(os.environ.get('CACHE_DEFAULT_TIMEOUT', '120'))

    # Scanner ingestion API key
    SCANNER_INGESTION_API_KEY = os.environ.get('SCANNER_INGESTION_API_KEY', '')

    # Scheduler
    SCHEDULER_ENABLED = os.environ.get('SCHEDULER_ENABLED', 'true').lower() == 'true'
    SCHEDULER_API_ENABLED = True

    # Logging
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    LOG_FILE = Path(os.environ.get('LOG_FILE', BASE_DIR / 'logs/app.log'))

    # Authentication
    DASHBOARD_USERNAME = os.environ.get('DASHBOARD_USERNAME', 'admin')
    DASHBOARD_PASSWORD = os.environ.get('DASHBOARD_PASSWORD', 'changeme')
    DASHBOARD_PASSWORD_HASH = os.environ.get('DASHBOARD_PASSWORD_HASH')
    DISABLE_AUTH = os.environ.get('DISABLE_AUTH', 'false').lower() == 'true'

    # SSO Mode — only JWT supported in the open-source edition
    SSO_MODE = 'jwt'

    # CORS
    CORS_ORIGINS = os.environ.get('CORS_ORIGINS', 'http://localhost:5000')

    # Rate limiting
    RATE_LIMITING_ENABLED = os.environ.get('RATE_LIMITING_ENABLED', 'true').lower() == 'true'
    RATELIMIT_STORAGE_URL = os.environ.get('RATELIMIT_STORAGE_URL', 'memory://')

    # Connection pool tuning
    DB_POOL_SIZE = int(os.environ.get('DB_POOL_SIZE', '5'))
    DB_POOL_MAX_OVERFLOW = int(os.environ.get('DB_POOL_MAX_OVERFLOW', '5'))
    DB_POOL_TIMEOUT = int(os.environ.get('DB_POOL_TIMEOUT', '30'))
    DB_POOL_RECYCLE = int(os.environ.get('DB_POOL_RECYCLE', '1800'))

    @classmethod
    def init_app(cls, app):
        db_uri = app.config.get('SQLALCHEMY_DATABASE_URI', '')
        if db_uri.startswith('postgresql'):
            app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
                'pool_size': cls.DB_POOL_SIZE,
                'max_overflow': cls.DB_POOL_MAX_OVERFLOW,
                'pool_timeout': cls.DB_POOL_TIMEOUT,
                'pool_recycle': cls.DB_POOL_RECYCLE,
                'pool_pre_ping': True,
            }


class DevelopmentConfig(Config):
    DEBUG = True
    LOG_LEVEL = 'DEBUG'


class ProductionConfig(Config):
    DEBUG = False

    @classmethod
    def init_app(cls, app):
        super().init_app(app)
        _PLACEHOLDER_SECRETS = {'dev-secret-key-change-me', 'jwt-secret-change-me'}
        if app.config.get('SECRET_KEY') in _PLACEHOLDER_SECRETS:
            raise RuntimeError(
                'SECRET_KEY is still the placeholder default — '
                'set a strong random value via the SECRET_KEY environment variable'
            )
        if app.config.get('JWT_SECRET_KEY') in _PLACEHOLDER_SECRETS:
            raise RuntimeError(
                'JWT_SECRET_KEY is still the placeholder default — '
                'set a strong random value via the JWT_SECRET_KEY environment variable'
            )


config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': Config,
}
