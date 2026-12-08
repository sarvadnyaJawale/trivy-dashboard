"""
Raw Ingestion Tables (scanner-specific, append-only)

Preserves the original Trivy JSON output for debugging,
re-processing, and audit. Data is never modified or deleted.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, String, DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from ._base import db, generate_uuid


class RawTrivyResult(db.Model):
    """Raw Trivy vulnerability scan result — append-only."""

    __tablename__ = 'raw_trivy_results'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scan_execution_id = Column(
        UUID(as_uuid=False), ForeignKey('scan_executions.id'), nullable=False, index=True
    )
    check_definition_id = Column(
        UUID(as_uuid=False), ForeignKey('check_definitions.id'), index=True
    )
    raw_json = Column(JSONB, nullable=False)
    image = Column(String(500))
    ingested_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    finding = relationship(
        'Finding', uselist=False, viewonly=True,
        primaryjoin='RawTrivyResult.id == foreign(Finding.raw_result_id)',
    )

    def __repr__(self):
        return f'<RawTrivyResult {self.id[:8]}>'
