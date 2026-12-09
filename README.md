# trivy-dashboard

The vulnerability management dashboard Trivy never had.

A self-hosted, open-source dashboard for [Trivy](https://github.com/aquasecurity/trivy) container security findings. Push Trivy JSON reports from any CI/CD pipeline, and get a full vulnerability lifecycle management platform — deduplication, threat intelligence enrichment, suppression workflows, and trend analytics.

## Features

- **Push-based ingestion** — `POST /api/v1/trivy/ingest` accepts Trivy JSON output from Jenkins, GitHub Actions, GitLab CI, or any pipeline
- **CVE lifecycle management** — open → resolved → suppressed → reopened, with fingerprint-based deduplication
- **Threat intelligence enrichment** — automatic EPSS scores (Exploit Prediction Scoring System) and CISA KEV (Known Exploited Vulnerabilities) catalog integration
- **Executive dashboard** — severity breakdown, trend charts, top vulnerable builds, finding timeline
- **Suppression workflows** — false positive, accepted risk, compensating control, and temporary suppressions with approval and expiry
- **Build timeline tracking** — per-finding CI provenance (image, branch, commit, build number)
- **Raw data preservation** — full Trivy JSON stored per scan, audit trail for all state changes
- **Team ownership** — map findings to teams and services for accountability

## Quick Start

```bash
git clone https://github.com/sarvadnyaJawale/trivy-dashboard.git
cd trivy-dashboard
cp .env.example .env
# Edit .env — change SECRET_KEY, JWT_SECRET_KEY, and DASHBOARD_PASSWORD

docker compose up -d
```

The dashboard will be available at `http://localhost:5000`.

Default credentials: `admin` / (whatever you set in `.env`)

### Send your first scan

```bash
# Run a Trivy scan and push results
trivy image --format json nginx:latest > report.json

curl -X POST http://localhost:5000/api/v1/trivy/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key" \
  -d @report.json
```

## Architecture

```
┌─────────────┐     ┌──────────────────────────────────┐
│  CI/CD      │────▶│  Flask API                       │
│  Pipeline   │     │  ├─ /api/v1/trivy/ingest         │
│  (Trivy)    │     │  ├─ /api/dashboard/exec-*        │
└─────────────┘     │  ├─ /api/findings/*              │
                    │  └─ /api/suppressions/*           │
                    └──────────┬───────────────────────┘
                               │
                    ┌──────────▼───────────────────────┐
                    │  PostgreSQL                       │
                    │  ├─ findings (deduplicated)       │
                    │  ├─ scan_executions (CI metadata) │
                    │  ├─ suppressions (lifecycle)      │
                    │  └─ mv_deduped_findings (perf)    │
                    └──────────────────────────────────┘
                               │
                    ┌──────────▼───────────────────────┐
                    │  Background Jobs (APScheduler)    │
                    │  ├─ EPSS + KEV enrichment         │
                    │  ├─ MV refresh (every 15min)      │
                    │  └─ Stale execution cleanup       │
                    └──────────────────────────────────┘
```

## Stack

| Component | Technology |
|-----------|-----------|
| Backend | Flask 3.x, SQLAlchemy, Flask-JWT-Extended |
| Database | PostgreSQL 16 |
| Cache | Redis 7 (optional, falls back to in-memory) |
| Background | APScheduler |
| Frontend | Bootstrap 5, Chart.js, Vanilla JS |
| Deployment | Docker Compose, Gunicorn |

## Configuration

All configuration is via environment variables. See [`.env.example`](.env.example) for the full list.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | Yes | — | PostgreSQL connection string |
| `SECRET_KEY` | Yes | — | Flask session secret (change in production!) |
| `JWT_SECRET_KEY` | Yes | — | JWT signing key (change in production!) |
| `DASHBOARD_USERNAME` | No | `admin` | Login username |
| `DASHBOARD_PASSWORD` | Yes | — | Login password |
| `DISABLE_AUTH` | No | `false` | Disable auth for development |
| `CACHE_REDIS_URL` | No | — | Redis URL for caching |
| `LOG_LEVEL` | No | `INFO` | Logging level |
| `SCHEDULER_ENABLED` | No | `true` | Enable background jobs |
| `MV_REFRESH_INTERVAL_MINUTES` | No | `15` | Materialized view refresh interval |
| `ENRICHMENT_INTERVAL_HOURS` | No | `6` | EPSS/KEV enrichment interval |

## CI/CD Integration

### GitHub Actions

```yaml
- name: Trivy Scan
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: ${{ env.IMAGE }}
    format: json
    output: trivy-report.json

- name: Push to Dashboard
  run: |
    curl -X POST ${{ secrets.TRIVY_DASHBOARD_URL }}/api/v1/trivy/ingest \
      -H "Content-Type: application/json" \
      -H "X-API-Key: ${{ secrets.TRIVY_API_KEY }}" \
      -d @trivy-report.json
```

### Jenkins Pipeline

```groovy
stage('Security Scan') {
    steps {
        sh 'trivy image --format json ${IMAGE} > trivy-report.json'
        sh """
            curl -X POST ${TRIVY_DASHBOARD_URL}/api/v1/trivy/ingest \
              -H 'Content-Type: application/json' \
              -H 'X-API-Key: ${TRIVY_API_KEY}' \
              -d @trivy-report.json
        """
    }
}
```

### GitLab CI

```yaml
trivy-scan:
  script:
    - trivy image --format json $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA > report.json
    - |
      curl -X POST $TRIVY_DASHBOARD_URL/api/v1/trivy/ingest \
        -H "Content-Type: application/json" \
        -H "X-API-Key: $TRIVY_API_KEY" \
        -d @report.json
```

## API Reference

### Ingestion
- `POST /api/v1/trivy/ingest` — Push Trivy JSON report (requires API key)

### Dashboard
- `GET /api/dashboard/exec-summary` — KPI summary (total, open, by severity)
- `GET /api/dashboard/exec-findings` — Paginated findings with filters
- `GET /api/dashboard/exec-filters` — Available filter values
- `GET /api/dashboard/exec-top-builds` — Most vulnerable builds

### Findings
- `GET /api/findings` — List findings (paginated, filterable)
- `GET /api/findings/<id>` — Finding detail
- `POST /api/findings/<id>/resolve` — Resolve a finding
- `POST /api/findings/<id>/reopen` — Reopen a finding

### Suppressions
- `GET /api/suppressions` — List suppressions
- `POST /api/findings/<id>/suppress` — Suppress a finding (requires reason + type)
- `DELETE /api/suppressions/<id>` — Deactivate a suppression
- `POST /api/suppressions/<id>/approve` — Approve a suppression

## Development

```bash
# Without Docker
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Set up PostgreSQL and Redis, then:
cp .env.example .env
# Edit .env with your database credentials

flask run --debug
```

## License

MIT License. See [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
