"""
Workflow Tables (state machines, human decisions)

Suppression management for vulnerability lifecycle.
"""

from sqlalchemy import (
    Column, String, Text, DateTime, ForeignKey, Index,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from ._base import db, TimestampMixin, SoftDeleteMixin, generate_uuid


class Suppression(db.Model, TimestampMixin, SoftDeleteMixin):
    """Suppression with expiry, approval workflow, and scope.

    - suppression_type: false_positive, accepted_risk, compensating_control, temporary
    - expires_at: automatic re-opening
    - approved_by: approval workflow
    - resource_pattern: bulk suppression via regex
    """

    __tablename__ = 'suppressions'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    check_definition_id = Column(
        UUID(as_uuid=False), ForeignKey('check_definitions.id'), nullable=False, index=True
    )
    service_id = Column(UUID(as_uuid=False), ForeignKey('services.id'), index=True)

    resource_id = Column(String(500), index=True)
    resource_pattern = Column(String(500))
    resource_name = Column(String(500))
    resource_type = Column(String(100))
    deep_link = Column(String(1000))

    reason = Column(Text, nullable=False)
    suppression_type = Column(String(30), nullable=False, default='false_positive')

    created_by = Column(String(100), nullable=False)
    approved_by = Column(String(100))
    approved_at = Column(DateTime(timezone=True))
    expires_at = Column(DateTime(timezone=True), index=True)
    deactivation_reason = Column(Text)

    check_definition = relationship('CheckDefinition')
    service = relationship('Service')

    __table_args__ = (
        Index('ix_supp_check_resource', 'check_definition_id', 'resource_id'),
        Index('ix_supp_active_expiry', 'is_active', 'expires_at'),
    )

    def __repr__(self):
        return f'<Suppression {self.id[:8]}: {self.resource_id}>'

    def to_dict(self):
        check = self.check_definition
        return {
            'id': self.id,
            'check_definition_id': self.check_definition_id,
            'check_id': self.check_definition_id,
            'check_cis_id': check.external_id if check else None,
            'check_title': check.title if check else None,
            'check_category': check.category if check else None,
            'scanner_id': check.scanner_id if check else None,
            'scanner_name': check.scanner.display_name if check and check.scanner else None,
            'service_id': self.service_id,
            'resource_id': self.resource_id,
            'resource_pattern': self.resource_pattern,
            'resource_name': self.resource_name,
            'resource_type': self.resource_type,
            'deep_link': self.deep_link,
            'reason': self.reason,
            'suppression_type': self.suppression_type,
            'created_by': self.created_by,
            'approved_by': self.approved_by,
            'approved_at': self.approved_at.isoformat() if self.approved_at else None,
            'expires_at': self.expires_at.isoformat() if self.expires_at else None,
            'is_active': self.is_active,
            'deactivated_at': self.deactivated_at.isoformat() if self.deactivated_at else None,
            'deactivated_by': self.deactivated_by,
            'deactivation_reason': self.deactivation_reason,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }
