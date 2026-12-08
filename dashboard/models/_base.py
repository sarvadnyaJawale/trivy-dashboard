"""
Shared base classes, mixins, and utilities for all models.
"""

import hashlib
import uuid
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Column, String, Boolean, DateTime

db = SQLAlchemy()


class TimestampMixin:
    """Adds created_at and updated_at columns with timezone-aware timestamps."""

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class SoftDeleteMixin:
    """Adds soft-delete support with audit trail."""

    is_active = Column(Boolean, default=True, nullable=False, index=True)
    deactivated_at = Column(DateTime(timezone=True))
    deactivated_by = Column(String(100))


def generate_uuid():
    """Generate a new UUID4 string for use as a primary key."""
    return str(uuid.uuid4())


def compute_fingerprint(*parts):
    """Compute a deterministic SHA-256 fingerprint from component parts.

    Used for finding deduplication across scan runs.
    Example: compute_fingerprint('trivy', 'CVE-2024-1234', 'nginx:1.25')
    """
    raw = '|'.join(str(p) for p in parts if p is not None)
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()
