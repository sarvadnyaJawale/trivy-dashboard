"""
Normalized Core (time-series, partitioned)

- scan_executions: every scan run
- findings: every vulnerability, normalized
- compliance_snapshots: point-in-time scores for trend dashboards
"""

from sqlalchemy import (
    Column, String, Text, Integer, Boolean, DateTime, Float,
    ForeignKey, Index,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from ._base import db, TimestampMixin, generate_uuid


class ScanExecution(db.Model, TimestampMixin):
    """Normalized scan execution record.

    PostgreSQL table (optionally TimescaleDB hypertable) partitioned by started_at.
    """

    __tablename__ = 'scan_executions'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scanner_id = Column(String(50), ForeignKey('scanners.id'), nullable=False, index=True)
    service_id = Column(UUID(as_uuid=False), ForeignKey('services.id'), index=True)
    check_definition_id = Column(
        UUID(as_uuid=False), ForeignKey('check_definitions.id'), index=True
    )

    execution_type = Column(String(20), nullable=False)
    status = Column(String(20), nullable=False, index=True)
    triggered_by = Column(String(100))
    started_at = Column(DateTime(timezone=True), nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True))
    duration_seconds = Column(Float)

    compliant = Column(Boolean)
    findings_count = Column(Integer, default=0)
    suppressed_count = Column(Integer, default=0)
    total_resources_count = Column(Integer, default=0)
    error_message = Column(Text)
    csv_output_path = Column(String(500))

    scan_config = Column(JSONB)

    ci_image = Column(String(500), index=True)
    ci_branch = Column(String(200), index=True)
    ci_service = Column(String(200), index=True)
    ci_version = Column(String(100))
    ci_build_number = Column(String(50))
    ci_build_url = Column(String(1000))
    ci_microproduct = Column(String(200), index=True)
    ci_git_repo = Column(String(500))
    ci_git_commit = Column(String(100))
    ci_git_author = Column(String(200))
    ci_job_name = Column(String(500))
    ci_build_timestamp = Column(DateTime(timezone=True))
    ci_triggered_by = Column(String(500))

    findings = relationship(
        'Finding', back_populates='scan_execution',
        lazy='dynamic', cascade='all, delete-orphan',
    )
    scanner = relationship('Scanner')
    service = relationship('Service')
    check_definition = relationship('CheckDefinition')

    def __repr__(self):
        return f'<ScanExecution {self.id[:8]}: {self.scanner_id} - {self.status}>'

    def to_dict(self, include_check=False, include_findings=False):
        result = {
            'id': self.id,
            'scanner_id': self.scanner_id,
            'service_id': self.service_id,
            'check_definition_id': self.check_definition_id,
            'execution_type': self.execution_type,
            'status': self.status,
            'triggered_by': self.triggered_by,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'duration_seconds': self.duration_seconds,
            'compliant': self.compliant,
            'findings_count': self.findings_count,
            'suppressed_count': self.suppressed_count,
            'total_resources_count': self.total_resources_count,
            'total_count': self.total_resources_count,
            'error_message': self.error_message,
            'csv_output_path': self.csv_output_path,
            'scan_config': self.scan_config or {},
            'ci_image': self.ci_image,
            'ci_branch': self.ci_branch,
            'ci_service': self.ci_service,
            'ci_version': self.ci_version,
            'ci_build_number': self.ci_build_number,
            'ci_build_url': self.ci_build_url,
            'ci_microproduct': self.ci_microproduct,
            'ci_git_repo': self.ci_git_repo,
            'ci_git_commit': self.ci_git_commit,
            'ci_git_author': self.ci_git_author,
            'ci_job_name': self.ci_job_name,
            'ci_build_timestamp': self.ci_build_timestamp.isoformat() if self.ci_build_timestamp else None,
            'ci_triggered_by': self.ci_triggered_by,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }

        if include_check and self.check_definition:
            result['check'] = self.check_definition.to_dict()

        if include_findings:
            result['findings'] = [f.to_dict() for f in self.findings.all()]

        return result


class Finding(db.Model):
    """Normalized finding — scanner-agnostic.

    The fingerprint field enables deduplication across scan runs:
    SHA-256(scanner_id | check_external_id | resource_id).
    """

    __tablename__ = 'findings'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scan_execution_id = Column(
        UUID(as_uuid=False), ForeignKey('scan_executions.id'), nullable=False, index=True
    )
    check_definition_id = Column(
        UUID(as_uuid=False), ForeignKey('check_definitions.id'), nullable=False, index=True
    )
    service_id = Column(UUID(as_uuid=False), ForeignKey('services.id'), index=True)

    fingerprint = Column(String(64), nullable=False, index=True)

    resource_id = Column(String(500), index=True)
    resource_name = Column(String(500))
    resource_type = Column(String(100))
    compartment_id = Column(String(500))
    region = Column(String(50))
    deep_link = Column(String(1000))

    discovered_at = Column(DateTime(timezone=True), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default='Medium')
    status = Column(String(20), nullable=False, default='open', index=True)
    resolved_at = Column(DateTime(timezone=True))
    acknowledged_at = Column(DateTime(timezone=True))
    acknowledged_by = Column(String(200))

    product = Column(String(100), nullable=True)
    environment = Column(String(50), nullable=True)
    time_created = Column(DateTime(timezone=True), nullable=True)

    finding_details = Column(JSONB)

    last_seen_execution_id = Column(UUID(as_uuid=False), index=True)
    raw_result_id = Column(UUID(as_uuid=False), index=True)

    scan_execution = relationship('ScanExecution', back_populates='findings')
    check_definition = relationship('CheckDefinition')
    service = relationship('Service')

    __table_args__ = (
        Index('ix_findings_fingerprint_status', 'fingerprint', 'status'),
        Index('ix_findings_check_severity', 'check_definition_id', 'severity'),
        Index('ix_findings_service_status', 'service_id', 'status'),
        Index('ix_findings_status_discovered', 'status', 'discovered_at'),
    )

    def __repr__(self):
        return f'<Finding {self.id[:8]}: {self.resource_id}>'

    def to_dict(self):
        return {
            'id': self.id,
            'scan_execution_id': self.scan_execution_id,
            'check_definition_id': self.check_definition_id,
            'service_id': self.service_id,
            'fingerprint': self.fingerprint,
            'resource_id': self.resource_id,
            'resource_name': self.resource_name,
            'resource_type': self.resource_type,
            'compartment_id': self.compartment_id,
            'region': self.region,
            'deep_link': self.deep_link,
            'discovered_at': self.discovered_at.isoformat() if self.discovered_at else None,
            'severity': self.severity,
            'status': self.status,
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None,
            'acknowledged_at': self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            'acknowledged_by': self.acknowledged_by,
            'product': self.product,
            'environment': self.environment,
            'time_created': self.time_created.isoformat() if self.time_created else None,
            'finding_details': self.finding_details,
            'raw_result_id': self.raw_result_id,
            'last_seen_execution_id': self.last_seen_execution_id,
        }


class DedupedFinding(db.Model):
    """Read-only model mapped to mv_deduped_findings materialized view.

    One row per fingerprint (latest discovered_at wins). Refreshed periodically.
    """

    __tablename__ = 'mv_deduped_findings'

    id = Column(UUID(as_uuid=False), primary_key=True)
    scan_execution_id = Column(UUID(as_uuid=False))
    check_definition_id = Column(UUID(as_uuid=False))
    service_id = Column(UUID(as_uuid=False))
    fingerprint = Column(String(64), nullable=False)
    resource_id = Column(String(500))
    resource_name = Column(String(500))
    resource_type = Column(String(100))
    compartment_id = Column(String(500))
    region = Column(String(50))
    deep_link = Column(String(1000))
    discovered_at = Column(DateTime(timezone=True), nullable=False)
    severity = Column(String(20), nullable=False)
    status = Column(String(20), nullable=False)
    resolved_at = Column(DateTime(timezone=True))
    acknowledged_at = Column(DateTime(timezone=True))
    acknowledged_by = Column(String(200))
    product = Column(String(100))
    environment = Column(String(50))
    time_created = Column(DateTime(timezone=True))
    finding_details = Column(JSONB)
    last_seen_execution_id = Column(UUID(as_uuid=False))
    raw_result_id = Column(UUID(as_uuid=False))

    check_definition = relationship(
        'CheckDefinition',
        primaryjoin='foreign(DedupedFinding.check_definition_id) == CheckDefinition.id',
        viewonly=True, lazy='select',
    )
    service = relationship(
        'Service',
        primaryjoin='foreign(DedupedFinding.service_id) == Service.id',
        viewonly=True, lazy='select',
    )


class ComplianceSnapshot(db.Model):
    """Point-in-time vulnerability posture snapshot.

    One row per service + scanner + point-in-time.
    Powers trend dashboards and summary views.
    """

    __tablename__ = 'compliance_snapshots'

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scanner_id = Column(String(50), ForeignKey('scanners.id'), nullable=False, index=True)
    service_id = Column(UUID(as_uuid=False), ForeignKey('services.id'), nullable=False, index=True)
    snapshot_at = Column(DateTime(timezone=True), nullable=False, index=True)

    total_checks = Column(Integer, nullable=False, default=0)
    passing_checks = Column(Integer, nullable=False, default=0)
    failing_checks = Column(Integer, nullable=False, default=0)
    not_run_checks = Column(Integer, nullable=False, default=0)
    compliance_pct = Column(Float, nullable=False, default=0.0)

    critical_findings = Column(Integer, default=0)
    high_findings = Column(Integer, default=0)
    medium_findings = Column(Integer, default=0)
    low_findings = Column(Integer, default=0)

    details = Column(JSONB)

    __table_args__ = (
        Index('ix_compliance_snap_service_time', 'service_id', 'snapshot_at'),
    )

    def __repr__(self):
        return f'<ComplianceSnapshot {self.service_id[:8]} @ {self.snapshot_at}>'

    def to_dict(self):
        return {
            'id': self.id,
            'scanner_id': self.scanner_id,
            'service_id': self.service_id,
            'snapshot_at': self.snapshot_at.isoformat() if self.snapshot_at else None,
            'total_checks': self.total_checks,
            'passing_checks': self.passing_checks,
            'failing_checks': self.failing_checks,
            'not_run_checks': self.not_run_checks,
            'compliance_pct': self.compliance_pct,
            'critical_findings': self.critical_findings,
            'high_findings': self.high_findings,
            'medium_findings': self.medium_findings,
            'low_findings': self.low_findings,
            'details': self.details,
        }
