"""
Audit Tables (append-only, immutable)

Every human action and significant system event is logged here.
Records are never modified or deleted.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, String, Text, DateTime, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB

from ._base import db, generate_uuid


class AuditLog(db.Model):
    """Append-only audit log.

    Actor format: 'user:admin', 'system:scheduler', 'api:ci-token'.
    Tracks diffs (before/after) for mutations.
    """

    __tablename__ = 'audit_logs'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    actor = Column(String(200), nullable=False)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(50), index=True)
    resource_id = Column(String(200))
    service_id = Column(UUID(as_uuid=False), index=True)

    details = Column(JSONB)
    diff = Column(JSONB)
    ip_address = Column(String(50))
    user_agent = Column(String(500))

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    __table_args__ = (
        Index('ix_audit_actor_action', 'actor', 'action'),
    )

    def __repr__(self):
        return f'<AuditLog {self.id[:8]}: {self.actor} - {self.action}>'

    def to_dict(self):
        return {
            'id': self.id,
            'actor': self.actor,
            'action': self.action,
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'service_id': self.service_id,
            'details': self.details,
            'diff': self.diff,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }
