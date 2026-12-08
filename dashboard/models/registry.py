"""
Registry Tables (slow-changing, relational)

Anchor tables that all other layers reference.
Teams, owners, scanners, services, and check definitions.
"""

import time

from sqlalchemy import Column, String, Text, Integer, Boolean, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from ._base import db, TimestampMixin, generate_uuid

_team_cache = None
_team_cache_ts = 0.0
_TEAM_CACHE_TTL = 300


class Team(db.Model, TimestampMixin):
    """Organizational team/group that owns services."""

    __tablename__ = 'teams'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    name = Column(String(100), unique=True, nullable=False)
    slug = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text)
    contact_email = Column(String(255))
    slack_channel = Column(String(100))

    owners = relationship('Owner', back_populates='team', lazy='dynamic')
    services = relationship('Service', back_populates='team', lazy='dynamic')

    @property
    def display_name(self):
        return self.name

    def __repr__(self):
        return f'<Team {self.slug}>'

    @staticmethod
    def _get_team_cache():
        """Build/return cached team map. Single query, 5-min TTL."""
        global _team_cache, _team_cache_ts
        now = time.monotonic()
        if _team_cache is not None and (now - _team_cache_ts) < _TEAM_CACHE_TTL:
            return _team_cache

        try:
            teams = Team.query.order_by(Team.slug).all()
        except Exception:
            db.session.rollback()
            return {'id_to_team': {}, 'options': []}

        id_to_team = {}
        options = []
        for t in teams:
            tid = str(t.id)
            id_to_team[tid] = {tid}
            options.append({'id': tid, 'name': t.display_name})

        _team_cache = {'id_to_team': id_to_team, 'options': options}
        _team_cache_ts = now
        return _team_cache

    @staticmethod
    def team_options(teams=None):
        """Dropdown entries for team selector."""
        if teams is not None:
            return [{'id': str(t.id), 'name': t.display_name} for t in teams]
        return Team._get_team_cache()['options']

    @staticmethod
    def resolve_team_ids(team_value):
        """Resolve a team value to a set of team IDs."""
        cache = Team._get_team_cache()
        ids = cache['id_to_team'].get(team_value)
        if ids is not None:
            return ids
        return {team_value}

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'slug': self.slug,
            'description': self.description,
            'contact_email': self.contact_email,
            'slack_channel': self.slack_channel,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class Owner(db.Model, TimestampMixin):
    """Individual responsible person within a team."""

    __tablename__ = 'owners'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    team_id = Column(UUID(as_uuid=False), ForeignKey('teams.id'), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    role = Column(String(50))

    team = relationship('Team', back_populates='owners')

    def __repr__(self):
        return f'<Owner {self.email}>'

    def to_dict(self):
        return {
            'id': self.id,
            'team_id': self.team_id,
            'name': self.name,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class Scanner(db.Model, TimestampMixin):
    """Registered scanner tool (e.g. trivy)."""

    __tablename__ = 'scanners'

    id = Column(String(50), primary_key=True)
    display_name = Column(String(100), nullable=False)
    scanner_type = Column(String(30), nullable=False)
    version = Column(String(50))
    config_schema = Column(JSONB)
    is_active = Column(Boolean, default=True)

    slug = Column(String(100), unique=True, index=True)
    description = Column(Text)
    icon = Column(String(50))
    color = Column(String(10))
    domain = Column(String(50))
    sort_order = Column(Integer, default=100)
    is_dynamic = Column(Boolean, default=False, index=True)

    check_definitions = relationship('CheckDefinition', back_populates='scanner', lazy='dynamic')
    api_keys = relationship('ScannerApiKey', back_populates='scanner', lazy='dynamic')

    def __repr__(self):
        return f'<Scanner {self.id}>'

    def to_dict(self, include_config=False):
        d = {
            'id': self.id,
            'display_name': self.display_name,
            'scanner_type': self.scanner_type,
            'version': self.version,
            'slug': self.slug,
            'description': self.description,
            'icon': self.icon,
            'color': self.color,
            'domain': self.domain,
            'sort_order': self.sort_order,
            'is_dynamic': self.is_dynamic,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }
        if include_config:
            d['config_schema'] = self.config_schema
        return d


class ScannerApiKey(db.Model, TimestampMixin):
    """API key for scanner push ingestion."""

    __tablename__ = 'scanner_api_keys'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scanner_id = Column(String(50), ForeignKey('scanners.id'), nullable=False, index=True)
    key_hash = Column(String(256), nullable=False)
    key_prefix = Column(String(8), nullable=False)
    label = Column(String(100))
    created_by = Column(String(255))
    is_active = Column(Boolean, default=True)
    last_used_at = Column(DateTime(timezone=True))

    scanner = relationship('Scanner', back_populates='api_keys')

    def __repr__(self):
        return f'<ScannerApiKey {self.key_prefix}...>'

    def to_dict(self):
        return {
            'id': self.id,
            'scanner_id': self.scanner_id,
            'key_prefix': self.key_prefix,
            'label': self.label,
            'created_by': self.created_by,
            'is_active': self.is_active,
            'last_used_at': self.last_used_at.isoformat() if self.last_used_at else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class Service(db.Model, TimestampMixin):
    """Scannable service / asset (container image, registry, cluster, etc.)."""

    __tablename__ = 'services'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    team_id = Column(UUID(as_uuid=False), ForeignKey('teams.id'), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    slug = Column(String(200), nullable=False, index=True)
    service_type = Column(String(50))
    environment = Column(String(30))
    metadata_ = Column('metadata', JSONB)

    __table_args__ = (
        UniqueConstraint('slug', 'environment', name='uq_service_slug_env'),
    )

    team = relationship('Team', back_populates='services')

    def __repr__(self):
        return f'<Service {self.slug}/{self.environment}>'

    def to_dict(self):
        return {
            'id': self.id,
            'team_id': self.team_id,
            'name': self.name,
            'slug': self.slug,
            'service_type': self.service_type,
            'environment': self.environment,
            'metadata': self.metadata_,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class CheckDefinition(db.Model, TimestampMixin):
    """Scanner-specific check/rule definition.

    For Trivy, each CVE becomes its own check definition with scanner_id='trivy'.
    """

    __tablename__ = 'check_definitions'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scanner_id = Column(String(50), ForeignKey('scanners.id'), nullable=False, index=True)
    external_id = Column(String(50), nullable=False)
    recommendation = Column(String(50))
    title = Column(Text, nullable=False)
    description = Column(Text)
    remediation = Column(Text)
    section = Column(String(100))
    category = Column(String(100), index=True)
    severity_default = Column(String(20), default='Medium')
    level = Column(Integer)
    script_path = Column(String(255))
    is_regional = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True, index=True)

    __table_args__ = (
        UniqueConstraint('scanner_id', 'external_id', name='uq_check_scanner_ext_id'),
    )

    scanner = relationship('Scanner', back_populates='check_definitions')

    def __repr__(self):
        return f'<CheckDefinition {self.scanner_id}:{self.external_id}>'

    def to_dict(self):
        return {
            'id': self.id,
            'scanner_id': self.scanner_id,
            'external_id': self.external_id,
            'cis_id': self.external_id,
            'recommendation': self.recommendation,
            'title': self.title,
            'description': self.description,
            'remediation': self.remediation,
            'section': self.section,
            'category': self.category,
            'severity_default': self.severity_default,
            'level': self.level,
            'script_path': self.script_path,
            'is_regional': self.is_regional,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }
