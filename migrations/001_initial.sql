-- ==========================================================================
-- trivy-dashboard: Consolidated initial migration
--
-- Trivy-only schema with standard PostgreSQL (no TimescaleDB required).
--
-- Source migrations: V001-V007, V009, V014, V022, V030, V031, V042,
--                    V045, V048, V049, V051
-- ==========================================================================

-- Enable pg_trgm for text search
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 2: Registry (anchor tables)
-- ═══════════════════════════════════════════════════════════════════════════

CREATE TABLE teams (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(100) NOT NULL UNIQUE,
    slug            VARCHAR(100) NOT NULL UNIQUE,
    description     TEXT,
    contact_email   VARCHAR(255),
    slack_channel   VARCHAR(100),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX ix_teams_slug ON teams (slug);

CREATE TABLE owners (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id     UUID NOT NULL REFERENCES teams(id),
    name        VARCHAR(200) NOT NULL,
    email       VARCHAR(255) NOT NULL UNIQUE,
    role        VARCHAR(50),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX ix_owners_team_id ON owners (team_id);

CREATE TABLE scanners (
    id              VARCHAR(50) PRIMARY KEY,
    display_name    VARCHAR(100) NOT NULL,
    scanner_type    VARCHAR(30) NOT NULL,
    version         VARCHAR(50),
    config_schema   JSONB,
    is_active       BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE services (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id         UUID NOT NULL REFERENCES teams(id),
    name            VARCHAR(200) NOT NULL,
    slug            VARCHAR(200) NOT NULL,
    service_type    VARCHAR(50),
    environment     VARCHAR(30),
    metadata        JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT uq_service_slug_env UNIQUE (slug, environment)
);
CREATE INDEX ix_services_team_id ON services (team_id);
CREATE INDEX ix_services_slug ON services (slug);

CREATE TABLE check_definitions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner_id          VARCHAR(50) NOT NULL REFERENCES scanners(id),
    external_id         VARCHAR(50) NOT NULL,
    recommendation      VARCHAR(20),
    title               TEXT NOT NULL,
    description         TEXT,
    remediation         TEXT,
    section             VARCHAR(100),
    category            VARCHAR(100),
    severity_default    VARCHAR(20) DEFAULT 'Medium',
    level               INTEGER,
    script_path         VARCHAR(255),
    is_regional         BOOLEAN DEFAULT FALSE,
    is_active           BOOLEAN DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT uq_check_scanner_ext_id UNIQUE (scanner_id, external_id)
);
CREATE INDEX ix_check_defs_scanner_id ON check_definitions (scanner_id);
CREATE INDEX ix_check_defs_category ON check_definitions (category);
CREATE INDEX ix_check_defs_is_active ON check_definitions (is_active);
CREATE INDEX ix_check_defs_scanner_id_covering ON check_definitions (scanner_id, id);
CREATE INDEX ix_check_defs_title_trgm ON check_definitions USING gin (title gin_trgm_ops);
CREATE INDEX ix_check_defs_external_id_trgm ON check_definitions USING gin (external_id gin_trgm_ops);

CREATE TABLE scanner_api_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner_id      VARCHAR(50) NOT NULL REFERENCES scanners(id),
    key_hash        VARCHAR(128) NOT NULL,
    label           VARCHAR(100),
    is_active       BOOLEAN DEFAULT TRUE,
    last_used_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ix_scanner_api_keys_scanner ON scanner_api_keys (scanner_id);

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 3: Normalized Core (time-series tables)
-- Standard PostgreSQL — no TimescaleDB hypertables.
-- ═══════════════════════════════════════════════════════════════════════════

CREATE TABLE scan_executions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner_id              VARCHAR(50) NOT NULL REFERENCES scanners(id),
    service_id              UUID REFERENCES services(id),
    check_definition_id     UUID REFERENCES check_definitions(id),
    execution_type          VARCHAR(20) NOT NULL,
    status                  VARCHAR(20) NOT NULL,
    triggered_by            VARCHAR(100),
    started_at              TIMESTAMPTZ NOT NULL,
    completed_at            TIMESTAMPTZ,
    duration_seconds        DOUBLE PRECISION,
    compliant               BOOLEAN,
    findings_count          INTEGER DEFAULT 0,
    suppressed_count        INTEGER DEFAULT 0,
    total_resources_count   INTEGER DEFAULT 0,
    error_message           TEXT,
    csv_output_path         VARCHAR(500),
    scan_config             JSONB,
    ci_image                VARCHAR(500),
    ci_branch               VARCHAR(200),
    ci_service              VARCHAR(200),
    ci_version              VARCHAR(100),
    ci_build_number         VARCHAR(50),
    ci_build_url            VARCHAR(1000),
    ci_microproduct         VARCHAR(200),
    ci_git_repo             VARCHAR(500),
    ci_git_commit           VARCHAR(100),
    ci_git_author           VARCHAR(200),
    ci_job_name             VARCHAR(500),
    ci_build_timestamp      TIMESTAMPTZ,
    ci_triggered_by         VARCHAR(500),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX ix_scan_exec_scanner_id ON scan_executions (scanner_id);
CREATE INDEX ix_scan_exec_service_id ON scan_executions (service_id);
CREATE INDEX ix_scan_exec_check_def_id ON scan_executions (check_definition_id);
CREATE INDEX ix_scan_exec_status ON scan_executions (status);
CREATE INDEX ix_scan_exec_started_at ON scan_executions (started_at DESC);
CREATE INDEX ix_scan_exec_ci_image ON scan_executions (ci_image);
CREATE INDEX ix_scan_exec_ci_branch ON scan_executions (ci_branch);
CREATE INDEX ix_scan_exec_ci_service ON scan_executions (ci_service);
CREATE INDEX ix_scan_exec_ci_microproduct ON scan_executions (ci_microproduct);
CREATE INDEX ix_exec_check_completed ON scan_executions (check_definition_id, completed_at DESC)
    WHERE compliant IS NOT NULL;
CREATE INDEX ix_exec_scanner_started ON scan_executions (scanner_id, started_at DESC);
CREATE INDEX ix_scan_exec_summary ON scan_executions (scanner_id, check_definition_id, status, started_at DESC)
    WHERE status = 'completed';
CREATE INDEX ix_scan_exec_scanner_ci_branch ON scan_executions (scanner_id, ci_branch)
    WHERE ci_branch IS NOT NULL AND ci_branch != '';

CREATE TABLE findings (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_execution_id       UUID NOT NULL,
    check_definition_id     UUID NOT NULL REFERENCES check_definitions(id),
    service_id              UUID REFERENCES services(id),
    fingerprint             VARCHAR(64) NOT NULL,
    resource_id             VARCHAR(500),
    resource_name           VARCHAR(500),
    resource_type           VARCHAR(100),
    compartment_id          VARCHAR(500),
    region                  VARCHAR(50),
    deep_link               VARCHAR(1000),
    discovered_at           TIMESTAMPTZ NOT NULL,
    severity                VARCHAR(20) NOT NULL DEFAULT 'Medium',
    status                  VARCHAR(20) NOT NULL DEFAULT 'open',
    resolved_at             TIMESTAMPTZ,
    acknowledged_at         TIMESTAMPTZ,
    acknowledged_by         VARCHAR(200),
    finding_details         JSONB,
    raw_result_id           UUID,
    product                 VARCHAR(100),
    environment             VARCHAR(50),
    time_created            TIMESTAMPTZ,
    last_seen_execution_id  UUID
);

CREATE INDEX ix_findings_scan_exec_id ON findings (scan_execution_id);
CREATE INDEX ix_findings_check_def_id ON findings (check_definition_id);
CREATE INDEX ix_findings_service_id ON findings (service_id);
CREATE INDEX ix_findings_fingerprint ON findings (fingerprint);
CREATE INDEX ix_findings_resource_id ON findings (resource_id);
CREATE INDEX ix_findings_status ON findings (status);
CREATE INDEX ix_findings_fingerprint_status ON findings (fingerprint, status);
CREATE INDEX ix_findings_check_severity ON findings (check_definition_id, severity);
CREATE INDEX ix_findings_service_status ON findings (service_id, status);
CREATE INDEX ix_findings_raw_result_id ON findings (raw_result_id) WHERE raw_result_id IS NOT NULL;
CREATE INDEX idx_findings_product ON findings (product) WHERE product IS NOT NULL;
CREATE INDEX idx_findings_environment ON findings (environment) WHERE environment IS NOT NULL;
CREATE INDEX idx_findings_env_severity ON findings (environment, severity)
    WHERE environment IS NOT NULL AND severity IS NOT NULL;
CREATE INDEX ix_findings_last_seen_execution_id ON findings (last_seen_execution_id);
CREATE INDEX ix_findings_open_only ON findings (service_id, severity, discovered_at) WHERE status = 'open';
CREATE INDEX ix_findings_open_check ON findings (check_definition_id, discovered_at) WHERE status = 'open';
CREATE INDEX ix_findings_status_sev_disc ON findings (status, severity, discovered_at DESC);
CREATE INDEX ix_findings_status_service_disc ON findings (status, service_id, discovered_at DESC);
CREATE INDEX ix_findings_fp_status_disc ON findings (fingerprint, status, discovered_at DESC);
CREATE INDEX ix_findings_region ON findings (region) WHERE region IS NOT NULL;
CREATE INDEX ix_findings_open_severity ON findings (severity, discovered_at DESC) WHERE status = 'open';
CREATE INDEX ix_findings_status_check_def ON findings (status, check_definition_id);
CREATE INDEX ix_findings_details_gin ON findings USING GIN (finding_details);

CREATE TABLE compliance_snapshots (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scanner_id          VARCHAR(50) NOT NULL REFERENCES scanners(id),
    service_id          UUID NOT NULL REFERENCES services(id),
    snapshot_at         TIMESTAMPTZ NOT NULL,
    total_checks        INTEGER NOT NULL DEFAULT 0,
    passing_checks      INTEGER NOT NULL DEFAULT 0,
    failing_checks      INTEGER NOT NULL DEFAULT 0,
    not_run_checks      INTEGER NOT NULL DEFAULT 0,
    compliance_pct      DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    critical_findings   INTEGER DEFAULT 0,
    high_findings       INTEGER DEFAULT 0,
    medium_findings     INTEGER DEFAULT 0,
    low_findings        INTEGER DEFAULT 0,
    details             JSONB
);
CREATE INDEX ix_compliance_snap_scanner_id ON compliance_snapshots (scanner_id);
CREATE INDEX ix_compliance_snap_service_id ON compliance_snapshots (service_id);
CREATE INDEX ix_compliance_snap_service_time ON compliance_snapshots (service_id, snapshot_at);

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 1: Raw Ingestion (Trivy only)
-- ═══════════════════════════════════════════════════════════════════════════

CREATE TABLE raw_trivy_results (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_execution_id       UUID NOT NULL,
    check_definition_id     UUID REFERENCES check_definitions(id),
    raw_json                JSONB NOT NULL,
    image                   VARCHAR(500),
    ingested_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ix_raw_trivy_scan_exec_id ON raw_trivy_results (scan_execution_id);
CREATE INDEX ix_raw_trivy_check_def_id ON raw_trivy_results (check_definition_id);
CREATE INDEX ix_raw_trivy_image ON raw_trivy_results (image);

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 4: Workflow (suppressions only)
-- ═══════════════════════════════════════════════════════════════════════════

CREATE TABLE suppressions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    check_definition_id     UUID NOT NULL REFERENCES check_definitions(id),
    service_id              UUID REFERENCES services(id),
    resource_id             VARCHAR(500),
    resource_pattern        VARCHAR(500),
    resource_name           VARCHAR(500),
    resource_type           VARCHAR(100),
    deep_link               VARCHAR(1000),
    reason                  TEXT NOT NULL,
    suppression_type        VARCHAR(30) NOT NULL DEFAULT 'false_positive',
    created_by              VARCHAR(100) NOT NULL,
    approved_by             VARCHAR(100),
    approved_at             TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ,
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    deactivated_at          TIMESTAMPTZ,
    deactivated_by          VARCHAR(100),
    deactivation_reason     TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX ix_supp_check_def_id ON suppressions (check_definition_id);
CREATE INDEX ix_supp_service_id ON suppressions (service_id);
CREATE INDEX ix_supp_resource_id ON suppressions (resource_id);
CREATE INDEX ix_supp_is_active ON suppressions (is_active);
CREATE INDEX ix_supp_check_resource ON suppressions (check_definition_id, resource_id);
CREATE INDEX ix_supp_active_expiry ON suppressions (is_active, expires_at);
CREATE INDEX ix_supp_active_not_expired ON suppressions (check_definition_id, resource_id)
    WHERE is_active = TRUE AND (expires_at IS NULL OR expires_at > NOW());

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 6: Audit (append-only)
-- ═══════════════════════════════════════════════════════════════════════════

CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor           VARCHAR(200) NOT NULL,
    action          VARCHAR(100) NOT NULL,
    resource_type   VARCHAR(50),
    resource_id     VARCHAR(200),
    service_id      UUID,
    details         JSONB,
    diff            JSONB,
    ip_address      VARCHAR(50),
    user_agent      VARCHAR(500),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ix_audit_action ON audit_logs (action);
CREATE INDEX ix_audit_resource_type ON audit_logs (resource_type);
CREATE INDEX ix_audit_service_id ON audit_logs (service_id);
CREATE INDEX ix_audit_created_at ON audit_logs (created_at);
CREATE INDEX ix_audit_actor_action ON audit_logs (actor, action);

-- ═══════════════════════════════════════════════════════════════════════════
-- Layer 5: Materialized Views
-- ═══════════════════════════════════════════════════════════════════════════

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_team_risk_heatmap AS
SELECT
    t.id AS team_id,
    t.name AS team_name,
    COUNT(*) FILTER (WHERE f.severity = 'Critical') AS critical_count,
    COUNT(*) FILTER (WHERE f.severity = 'High') AS high_count,
    COUNT(*) FILTER (WHERE f.severity = 'Medium') AS medium_count,
    COUNT(*) FILTER (WHERE f.severity = 'Low') AS low_count,
    (COUNT(*) FILTER (WHERE f.severity = 'Critical') * 10.0
     + COUNT(*) FILTER (WHERE f.severity = 'High') * 5.0
     + COUNT(*) FILTER (WHERE f.severity = 'Medium') * 2.0
     + COUNT(*) FILTER (WHERE f.severity = 'Low') * 1.0
    ) AS risk_score,
    NOW() AS refreshed_at
FROM teams t
JOIN services s ON s.team_id = t.id
JOIN findings f ON f.service_id = s.id AND f.status = 'open'
GROUP BY t.id, t.name
WITH NO DATA;
CREATE UNIQUE INDEX ix_mv_team_risk_team_id ON mv_team_risk_heatmap (team_id);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_compliance_trends AS
SELECT
    gen_random_uuid() AS id,
    cs.service_id,
    cs.scanner_id,
    date_trunc('day', cs.snapshot_at) AS bucket_date,
    AVG(cs.compliance_pct) AS compliance_pct,
    SUM(cs.critical_findings + cs.high_findings + cs.medium_findings + cs.low_findings)::INTEGER AS total_findings,
    SUM(cs.critical_findings + cs.high_findings)::INTEGER AS open_findings
FROM compliance_snapshots cs
GROUP BY cs.service_id, cs.scanner_id, date_trunc('day', cs.snapshot_at)
WITH NO DATA;
CREATE UNIQUE INDEX ix_mv_compliance_trends_id ON mv_compliance_trends (id);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_top_failing_controls AS
SELECT
    cd.id AS check_definition_id,
    cd.external_id,
    cd.title,
    cd.scanner_id,
    COUNT(f.id) AS fail_count,
    COUNT(DISTINCT f.service_id) AS affected_services,
    cd.severity_default AS severity
FROM check_definitions cd
JOIN findings f ON f.check_definition_id = cd.id AND f.status = 'open'
GROUP BY cd.id, cd.external_id, cd.title, cd.scanner_id, cd.severity_default
ORDER BY fail_count DESC
WITH NO DATA;
CREATE UNIQUE INDEX ix_mv_top_failing_check_id ON mv_top_failing_controls (check_definition_id);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_finding_lifecycle AS
SELECT
    gen_random_uuid() AS id,
    f.service_id,
    f.severity,
    AVG(EXTRACT(EPOCH FROM (f.resolved_at - f.discovered_at)) / 86400.0) AS avg_days_to_resolve,
    PERCENTILE_CONT(0.5) WITHIN GROUP (
        ORDER BY EXTRACT(EPOCH FROM (f.resolved_at - f.discovered_at)) / 86400.0
    ) AS median_days_to_resolve,
    0.0 AS sla_breach_pct,
    date_trunc('month', f.discovered_at) AS bucket_month
FROM findings f
WHERE f.status = 'resolved' AND f.resolved_at IS NOT NULL
GROUP BY f.service_id, f.severity, date_trunc('month', f.discovered_at)
WITH NO DATA;
CREATE UNIQUE INDEX ix_mv_finding_lifecycle_id ON mv_finding_lifecycle (id);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_deduped_findings AS
SELECT DISTINCT ON (fingerprint) *
FROM findings
ORDER BY fingerprint, discovered_at DESC
WITH NO DATA;

CREATE UNIQUE INDEX ix_mv_deduped_fp ON mv_deduped_findings (fingerprint);
CREATE INDEX ix_mv_deduped_status ON mv_deduped_findings (status);
CREATE INDEX ix_mv_deduped_severity ON mv_deduped_findings (severity);
CREATE INDEX ix_mv_deduped_service ON mv_deduped_findings (service_id);
CREATE INDEX ix_mv_deduped_check_def ON mv_deduped_findings (check_definition_id);
CREATE INDEX ix_mv_deduped_scan_exec ON mv_deduped_findings (scan_execution_id);
CREATE INDEX ix_mv_deduped_status_disc ON mv_deduped_findings (status, discovered_at DESC);
CREATE INDEX ix_mv_deduped_status_sev_disc ON mv_deduped_findings (status, severity, discovered_at DESC);
CREATE INDEX ix_mv_deduped_disc ON mv_deduped_findings (discovered_at DESC);
CREATE INDEX ix_mv_deduped_check_status_disc ON mv_deduped_findings (check_definition_id, status, discovered_at DESC);
CREATE INDEX ix_mv_deduped_product_status ON mv_deduped_findings (product, status, discovered_at DESC) WHERE product IS NOT NULL;
CREATE INDEX ix_mv_deduped_region_status ON mv_deduped_findings (region, status, discovered_at DESC) WHERE region IS NOT NULL;
CREATE INDEX ix_mv_deduped_env_status ON mv_deduped_findings (environment, status, discovered_at DESC) WHERE environment IS NOT NULL;
CREATE INDEX ix_mv_deduped_resource_name_trgm ON mv_deduped_findings USING gin (resource_name gin_trgm_ops);
CREATE INDEX ix_mv_deduped_resource_id_trgm ON mv_deduped_findings USING gin (resource_id gin_trgm_ops);
CREATE INDEX ix_mv_deduped_status_chkdef_disc ON mv_deduped_findings (status, check_definition_id, discovered_at DESC);
CREATE INDEX ix_mv_deduped_pkg_name ON mv_deduped_findings ((finding_details->>'pkg_name')) WHERE finding_details->>'pkg_name' IS NOT NULL;
CREATE INDEX ix_mv_deduped_installed_version ON mv_deduped_findings ((finding_details->>'installed_version')) WHERE finding_details->>'installed_version' IS NOT NULL;

-- ═══════════════════════════════════════════════════════════════════════════
-- Seed Data: Trivy scanner + catch-all check definition
-- ═══════════════════════════════════════════════════════════════════════════

INSERT INTO scanners (id, display_name, scanner_type, version, is_active)
VALUES ('trivy', 'Trivy Vulnerability Scanner', 'vulnerability', '0.70.0', TRUE)
ON CONFLICT (id) DO UPDATE SET display_name = EXCLUDED.display_name, is_active = TRUE;

INSERT INTO check_definitions
    (id, scanner_id, external_id, title, description, section, category,
     severity_default, level, script_path, is_regional, is_active)
VALUES
    (gen_random_uuid(), 'trivy', 'TRIVY-IMAGE-SCAN',
     'Container Image Vulnerability Scan',
     'Vulnerability detected in container image dependency by Trivy scanner.',
     'Container Security', 'Vulnerability Management',
     'Medium', 1, NULL, FALSE, TRUE)
ON CONFLICT (scanner_id, external_id) DO NOTHING;
