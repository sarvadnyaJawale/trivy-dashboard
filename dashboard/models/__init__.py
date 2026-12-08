"""
Database Models Package

All models organized by architectural layer.
Imports are re-exported here so Alembic/Flask-Migrate can discover them
and application code can import from `dashboard.models` directly.
"""

from ._base import db, TimestampMixin, SoftDeleteMixin, compute_fingerprint, generate_uuid

# Layer 2: Registry (anchor tables)
from .registry import Team, Owner, Scanner, ScannerApiKey, Service, CheckDefinition

# Layer 1: Raw Ingestion (append-only Trivy output)
from .raw_ingestion import RawTrivyResult

# Layer 3: Normalized Core
from .core import ScanExecution, Finding, DedupedFinding, ComplianceSnapshot

# Layer 4: Workflow (suppressions)
from .workflow import Suppression

# Layer 5: Analytics (read-only materialized views)
from .analytics import (
    MVTeamRiskHeatmap, MVComplianceTrends,
    MVTopFailingControls, MVFindingLifecycle,
)

# Layer 6: Audit (append-only)
from .audit import AuditLog

# Backward-compatibility aliases
Check = CheckDefinition
Execution = ScanExecution

__all__ = [
    # Infrastructure
    'db', 'TimestampMixin', 'SoftDeleteMixin', 'compute_fingerprint', 'generate_uuid',
    # Layer 2: Registry
    'Team', 'Owner', 'Scanner', 'ScannerApiKey', 'Service', 'CheckDefinition',
    # Layer 1: Raw Ingestion
    'RawTrivyResult',
    # Layer 3: Normalized Core
    'ScanExecution', 'Finding', 'DedupedFinding', 'ComplianceSnapshot',
    # Layer 4: Workflow
    'Suppression',
    # Layer 5: Analytics
    'MVTeamRiskHeatmap', 'MVComplianceTrends',
    'MVTopFailingControls', 'MVFindingLifecycle',
    # Layer 6: Audit
    'AuditLog',
    # Backward-compat aliases
    'Check', 'Execution',
]
