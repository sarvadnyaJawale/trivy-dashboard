"""
Analytics (materialized views — read-only ORM models)

These SQLAlchemy models map to PostgreSQL materialized views.
The actual view SQL is defined in the migrations.
"""

from sqlalchemy import Column, String, Integer, Float, DateTime
from sqlalchemy.dialects.postgresql import UUID

from ._base import db


class MVTeamRiskHeatmap(db.Model):
    """Materialized view: team risk heatmap (team x severity counts)."""

    __tablename__ = 'mv_team_risk_heatmap'
    __table_args__ = {'info': {'is_view': True}}

    team_id = Column(UUID(as_uuid=False), primary_key=True)
    team_name = Column(String(100))
    critical_count = Column(Integer)
    high_count = Column(Integer)
    medium_count = Column(Integer)
    low_count = Column(Integer)
    risk_score = Column(Float)
    refreshed_at = Column(DateTime(timezone=True))

    def to_dict(self):
        return {
            'team_id': self.team_id,
            'team_name': self.team_name,
            'critical_count': self.critical_count,
            'high_count': self.high_count,
            'medium_count': self.medium_count,
            'low_count': self.low_count,
            'risk_score': self.risk_score,
            'refreshed_at': self.refreshed_at.isoformat() if self.refreshed_at else None,
        }


class MVComplianceTrends(db.Model):
    """Materialized view: vulnerability trends over time."""

    __tablename__ = 'mv_compliance_trends'
    __table_args__ = {'info': {'is_view': True}}

    id = Column(UUID(as_uuid=False), primary_key=True)
    service_id = Column(UUID(as_uuid=False))
    scanner_id = Column(String(50))
    bucket_date = Column(DateTime(timezone=True))
    compliance_pct = Column(Float)
    total_findings = Column(Integer)
    open_findings = Column(Integer)

    def to_dict(self):
        return {
            'id': self.id,
            'service_id': self.service_id,
            'scanner_id': self.scanner_id,
            'bucket_date': self.bucket_date.isoformat() if self.bucket_date else None,
            'compliance_pct': self.compliance_pct,
            'total_findings': self.total_findings,
            'open_findings': self.open_findings,
        }


class MVTopFailingControls(db.Model):
    """Materialized view: most frequently failing controls."""

    __tablename__ = 'mv_top_failing_controls'
    __table_args__ = {'info': {'is_view': True}}

    check_definition_id = Column(UUID(as_uuid=False), primary_key=True)
    external_id = Column(String(50))
    title = Column(String)
    scanner_id = Column(String(50))
    fail_count = Column(Integer)
    affected_services = Column(Integer)
    severity = Column(String(20))

    def to_dict(self):
        return {
            'check_definition_id': self.check_definition_id,
            'external_id': self.external_id,
            'title': self.title,
            'scanner_id': self.scanner_id,
            'fail_count': self.fail_count,
            'affected_services': self.affected_services,
            'severity': self.severity,
        }


class MVFindingLifecycle(db.Model):
    """Materialized view: finding lifecycle metrics (time-to-resolve, etc.)."""

    __tablename__ = 'mv_finding_lifecycle'
    __table_args__ = {'info': {'is_view': True}}

    id = Column(UUID(as_uuid=False), primary_key=True)
    service_id = Column(UUID(as_uuid=False))
    severity = Column(String(20))
    avg_days_to_resolve = Column(Float)
    median_days_to_resolve = Column(Float)
    sla_breach_pct = Column(Float)
    bucket_month = Column(DateTime(timezone=True))

    def to_dict(self):
        return {
            'id': self.id,
            'service_id': self.service_id,
            'severity': self.severity,
            'avg_days_to_resolve': self.avg_days_to_resolve,
            'median_days_to_resolve': self.median_days_to_resolve,
            'sla_breach_pct': self.sla_breach_pct,
            'bucket_month': self.bucket_month.isoformat() if self.bucket_month else None,
        }
