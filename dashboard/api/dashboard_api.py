"""
Dashboard API Blueprint

Executive vulnerability dashboard endpoints: filters, summary, findings,
and top-builds for the Trivy container security scanner.
"""

import logging
from datetime import datetime, timezone, timedelta

from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required
from dashboard import cache
from dashboard.api._helpers import is_good_response, safe_route, SLA_POLICY, SUPPRESS_SLA_DAYS
from dashboard.database import execute_with_retry, retry_on_corrupt_connection
from dashboard.models import (
    db, Team, Service, Owner,
)
from dashboard.rate_limiter import get_limiter

logger = logging.getLogger(__name__)
bp = Blueprint('dashboard', __name__)
limiter = get_limiter()


_SCANNER_ID = 'trivy'

_EXEC_FROM = """
    FROM mv_deduped_findings f
    LEFT JOIN services s ON f.service_id = s.id
    LEFT JOIN teams t ON s.team_id = t.id
    LEFT JOIN check_definitions cd ON f.check_definition_id = cd.id
    LEFT JOIN scan_executions se ON f.scan_execution_id = se.id
"""

_EXEC_FROM_OWNER = _EXEC_FROM.rstrip() + """
    LEFT JOIN owners o ON o.team_id = t.id
"""

_EXEC_GROUP_MAP = {
    'team':          ('t.id',             't.name'),
    'service':       ('s.slug',           's.name'),
    'environment':   ('s.environment',    's.environment'),
    'check':         ('cd.id',            "cd.external_id || ' - ' || cd.title"),
    'severity':      ('f.severity',       'f.severity'),
    'status':        ('f.status',         'f.status'),
    'resource_type': ('f.resource_type',  'f.resource_type'),
    'category':      ('cd.category',      'cd.category'),
    'build_number':  ("COALESCE(NULLIF(se.ci_build_number,''),'-')",
                      "COALESCE(NULLIF(se.ci_service,''),'') || ' #' || COALESCE(NULLIF(se.ci_build_number,''),'-')"),
    'image':         ("COALESCE(NULLIF(se.ci_image,''),'-')",
                      "COALESCE(NULLIF(se.ci_image,''),'-')"),
    'branch':        ("COALESCE(NULLIF(se.ci_branch,''),'-')",
                      "COALESCE(NULLIF(se.ci_branch,''),'-')"),
}

_SAFE_EPSS = (
    "CASE WHEN f.finding_details->>'epssScore' ~ '^[0-9]+(\\.[0-9]+)?$'"
    " THEN (f.finding_details->>'epssScore')::float ELSE 0 END"
)


def _build_exec_filters(args):
    """Build SQL WHERE clauses + bind params from request args."""
    clauses, params = [], {}

    clauses.append("cd.scanner_id = :scanner_id")
    params['scanner_id'] = _SCANNER_ID

    status_val = args.get('status', '')
    if status_val and status_val != 'all':
        clauses.append('f.status = :fstatus')
        params['fstatus'] = status_val
    elif not status_val:
        clauses.append("f.status = 'open'")

    if args.get('team_id'):
        _tids = Team.resolve_team_ids(args['team_id'])
        _tid_ph = ', '.join(f':_tid_{i}' for i in range(len(_tids)))
        clauses.append(f't.id IN ({_tid_ph})')
        for i, tid in enumerate(_tids):
            params[f'_tid_{i}'] = tid
    if args.get('owner_id'):
        clauses.append('o.id = :owner_id')
        params['owner_id'] = args['owner_id']
    if args.get('service_slug'):
        clauses.append('s.slug = :service_slug')
        params['service_slug'] = args['service_slug']
    if args.get('environment'):
        clauses.append('s.environment = :environment')
        params['environment'] = args['environment']
    if args.get('severity'):
        clauses.append('f.severity = :severity')
        params['severity'] = args['severity']
    if args.get('region'):
        clauses.append('f.region = :region')
        params['region'] = args['region']
    if args.get('category'):
        clauses.append('cd.category = :category')
        params['category'] = args['category']
    if args.get('resource_type'):
        clauses.append('f.resource_type = :resource_type')
        params['resource_type'] = args['resource_type']
    if args.get('check_id'):
        clauses.append('f.check_definition_id = :check_id')
        params['check_id'] = args['check_id']
    if args.get('search'):
        clauses.append(
            "(f.resource_name ILIKE :search OR f.resource_id ILIKE :search"
            " OR cd.external_id ILIKE :search OR cd.title ILIKE :search"
            " OR COALESCE(f.finding_details->>'cve_id','') ILIKE :search"
            " OR COALESCE(f.finding_details->>'pkg_name','') ILIKE :search"
            " OR COALESCE(f.finding_details->>'image','') ILIKE :search)"
        )
        params['search'] = f"%{args['search']}%"

    if args.get('image'):
        clauses.append(
            "(se.ci_image ILIKE :image"
            " OR f.finding_details->>'image' ILIKE :image"
            " OR f.resource_id ILIKE :image)"
        )
        params['image'] = f"%{args['image']}%"
    if args.get('git_repo'):
        clauses.append("se.ci_git_repo ILIKE :git_repo")
        params['git_repo'] = f"%{args['git_repo']}%"
    if args.get('git_branch'):
        clauses.append("se.ci_branch = :git_branch")
        params['git_branch'] = args['git_branch']
    if args.get('git_commit'):
        clauses.append("se.ci_git_commit ILIKE :git_commit")
        params['git_commit'] = f"%{args['git_commit']}%"
    if args.get('build_number'):
        clauses.append("se.ci_build_number = :build_number")
        params['build_number'] = args['build_number']
    if args.get('ci_job'):
        clauses.append("se.ci_job_name ILIKE :ci_job")
        params['ci_job'] = f"%{args['ci_job']}%"
    if args.get('ci_service'):
        clauses.append("se.ci_service = :ci_service")
        params['ci_service'] = args['ci_service']
    if args.get('microproduct'):
        clauses.append("se.ci_microproduct = :microproduct")
        params['microproduct'] = args['microproduct']
    if args.get('ci_version'):
        clauses.append("se.ci_version ILIKE :ci_version")
        params['ci_version'] = f"%{args['ci_version']}%"
    if args.get('git_author'):
        clauses.append("se.ci_git_author ILIKE :git_author")
        params['git_author'] = f"%{args['git_author']}%"
    if args.get('triggered_by'):
        clauses.append("se.ci_triggered_by ILIKE :triggered_by")
        params['triggered_by'] = f"%{args['triggered_by']}%"

    if args.get('cve_id'):
        clauses.append("cd.external_id = :cve_id")
        params['cve_id'] = args['cve_id']
    if args.get('pkg_name'):
        clauses.append("f.finding_details->>'pkg_name' = :pkg_name")
        params['pkg_name'] = args['pkg_name']
    if args.get('pkg_version'):
        clauses.append("f.finding_details->>'installed_version' = :pkg_version")
        params['pkg_version'] = args['pkg_version']

    if args.get('epss_range'):
        _epss_ranges = {
            'critical': (f"{_SAFE_EPSS} >= :epss_lo",
                         {'epss_lo': 0.9}),
            'high': (f"{_SAFE_EPSS} >= :epss_lo AND {_SAFE_EPSS} < :epss_hi",
                     {'epss_lo': 0.5, 'epss_hi': 0.9}),
            'medium': (f"{_SAFE_EPSS} >= :epss_lo AND {_SAFE_EPSS} < :epss_hi",
                       {'epss_lo': 0.1, 'epss_hi': 0.5}),
            'low': (f"{_SAFE_EPSS} < :epss_hi",
                    {'epss_hi': 0.1}),
        }
        _er = _epss_ranges.get(args['epss_range'])
        if _er:
            clauses.append(f"({_er[0]})")
            params.update(_er[1])
    if args.get('kev_listed') == 'yes':
        clauses.append("(f.finding_details->>'kevListed')::boolean = true")
    elif args.get('kev_listed') == 'no':
        clauses.append("((f.finding_details->>'kevListed')::boolean IS NOT TRUE)")

    date_col = 'COALESCE(se.ci_build_timestamp, se.started_at)'
    from_date_str = args.get('from_date', type=str)
    to_date_str = args.get('to_date', type=str)

    if from_date_str and to_date_str:
        try:
            from_dt = datetime.strptime(from_date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
            to_dt = datetime.strptime(to_date_str, '%Y-%m-%d').replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            clauses.append(f'{date_col} >= :from_date')
            clauses.append(f'{date_col} <= :to_date')
            params['from_date'] = from_dt
            params['to_date'] = to_dt
        except ValueError:
            pass
    elif from_date_str:
        try:
            from_dt = datetime.strptime(from_date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
            clauses.append(f'{date_col} >= :from_date')
            params['from_date'] = from_dt
        except ValueError:
            pass
    else:
        days_val = args.get('days', type=int)
        if days_val and days_val > 0:
            clauses.append(f'{date_col} >= :since_date')
            params['since_date'] = datetime.now(timezone.utc) - timedelta(days=days_val)

    where = ' AND '.join(clauses) if clauses else '1=1'
    return where, params


# ── Platform constants ──

@bp.route('/platform/constants', methods=['GET'])
@jwt_required()
@cache.cached(timeout=86400, response_filter=is_good_response)
def get_platform_constants():
    return jsonify({
        'sla_policy': SLA_POLICY,
        'suppress_sla_days': SUPPRESS_SLA_DAYS,
        'severity_order': ['Critical', 'High', 'Medium', 'Low', 'Info'],
    })


# ── Exec Filters ──

@bp.route('/dashboard/exec-filters', methods=['GET'])
@jwt_required()
@cache.cached(timeout=900, query_string=True, response_filter=is_good_response)
@retry_on_corrupt_connection
@safe_route
def get_exec_filters():
    """Filter dropdown options for the executive dashboard."""
    teams = Team.query.order_by(Team.slug).all()
    owners = Owner.query.order_by(Owner.name).all()
    services_deduped = (
        db.session.query(Service.slug, Service.name)
        .filter(Service.slug.isnot(None))
        .distinct()
        .order_by(Service.slug, Service.name)
        .all()
    )

    dim_sql = """
        SELECT 'severity' AS dim, f.severity AS val
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = 'trivy' AND f.severity IS NOT NULL
        GROUP BY 2
        UNION ALL
        SELECT 'status', f.status
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = 'trivy' AND f.status IS NOT NULL
        GROUP BY 2
        UNION ALL
        SELECT 'environment', s.environment
        FROM services s WHERE s.environment IS NOT NULL AND s.environment != ''
        GROUP BY 2
    """
    dim_rows = db.session.execute(db.text(dim_sql)).fetchall()
    _dims = {}
    for row in dim_rows:
        _dims.setdefault(row.dim, []).append(row.val)

    severities = sorted(
        _dims.get('severity', []),
        key=lambda s: {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}.get(s, 9),
    )
    statuses = sorted(_dims.get('status', []))
    environments = sorted(_dims.get('environment', []))

    ci_sql = """
        SELECT 'image' AS dim, se.ci_image AS val
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_image IS NOT NULL AND se.ci_image != ''
        GROUP BY 2
        UNION ALL
        SELECT 'git_repo', se.ci_git_repo
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_git_repo IS NOT NULL AND se.ci_git_repo != ''
        GROUP BY 2
        UNION ALL
        SELECT 'branch', se.ci_branch
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_branch IS NOT NULL AND se.ci_branch != ''
        GROUP BY 2
        UNION ALL
        SELECT 'ci_service', se.ci_service
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_service IS NOT NULL AND se.ci_service != ''
        GROUP BY 2
        UNION ALL
        SELECT 'build_number', se.ci_build_number
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_build_number IS NOT NULL AND se.ci_build_number != ''
        GROUP BY 2
        UNION ALL
        SELECT 'microproduct', se.ci_microproduct
        FROM scan_executions se
        WHERE se.scanner_id = 'trivy'
          AND se.ci_microproduct IS NOT NULL AND se.ci_microproduct != ''
        GROUP BY 2
    """
    ci_rows = db.session.execute(db.text(ci_sql)).fetchall()
    ci_dims = {}
    for row in ci_rows:
        ci_dims.setdefault(row.dim, []).append(row.val)

    vuln_sql = """
        SELECT 'cve' AS dim, cd.external_id AS val
        FROM mv_deduped_findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        WHERE cd.scanner_id = 'trivy'
          AND f.status = 'open'
        GROUP BY 2
        ORDER BY 2
    """
    vuln_rows = db.session.execute(db.text(vuln_sql)).fetchall()

    result = {
        'teams': Team.team_options(teams),
        'services': [{'slug': r[0], 'name': r[1]} for r in services_deduped],
        'owners': [{'id': str(o.id), 'name': o.name, 'email': o.email} for o in owners],
        'environments': environments,
        'severities': severities,
        'statuses': statuses,
        'images': sorted(ci_dims.get('image', [])),
        'git_repos': sorted(ci_dims.get('git_repo', [])),
        'git_branches': sorted(ci_dims.get('branch', [])),
        'ci_services': sorted(ci_dims.get('ci_service', [])),
        'build_numbers': sorted(ci_dims.get('build_number', []), reverse=True)[:200],
        'microproducts': sorted(ci_dims.get('microproduct', [])),
        'cves': [r.val for r in vuln_rows],
    }
    return jsonify(result)


# ── Filter Cascade ──

@bp.route('/filter-cascade', methods=['GET'])
@jwt_required()
@retry_on_corrupt_connection
@safe_route
def filter_cascade():
    """Return teams/services/owners scoped by any selected filter dimension."""
    team_id = request.args.get('team_id', '').strip()
    service_slug = request.args.get('service_slug', '').strip()

    teams = Team.query.order_by(Team.slug).all()
    services_q = db.session.query(Service.slug, Service.name).filter(
        Service.slug.isnot(None)
    ).distinct().order_by(Service.slug, Service.name)

    owners_q = Owner.query.order_by(Owner.name)

    if team_id:
        services_q = services_q.filter(Service.team_id == team_id)
        owners_q = owners_q.filter(Owner.team_id == team_id)
    if service_slug:
        svc_team_ids = [
            r[0] for r in
            db.session.query(Service.team_id).filter(Service.slug == service_slug).distinct().all()
        ]
        if svc_team_ids:
            owners_q = owners_q.filter(Owner.team_id.in_(svc_team_ids))

    services = services_q.all()
    owners = owners_q.all()

    return jsonify({
        'teams': Team.team_options(teams),
        'services': [{'slug': r[0], 'name': r[1]} for r in services],
        'owners': [{'id': str(o.id), 'name': o.name, 'email': o.email} for o in owners],
    })


# ── Exec Summary ──

@bp.route('/dashboard/exec-summary', methods=['GET'])
@jwt_required()
@cache.cached(timeout=300, query_string=True, response_filter=is_good_response)
@retry_on_corrupt_connection
@safe_route
def get_exec_summary():
    """Grouped summary counts for executive bar chart + KPI badges."""
    group_by = request.args.get('group_by', 'team')

    if group_by not in _EXEC_GROUP_MAP:
        return jsonify({'error': f'Invalid group_by: {group_by}'}), 400

    dim_id, dim_label = _EXEC_GROUP_MAP[group_by]
    where_clause, bind_params = _build_exec_filters(request.args)

    needs_owner = group_by == 'owner' or request.args.get('owner_id')
    from_clause = _EXEC_FROM_OWNER if needs_owner else _EXEC_FROM

    group_sql = f"""
        SELECT
            {dim_id} AS dim_id,
            {dim_label} AS dim_label,
            COUNT(f.id) AS total_findings,
            COUNT(f.id) FILTER (WHERE f.status = 'open') AS open_count,
            COUNT(f.id) FILTER (WHERE f.status = 'resolved') AS resolved_count,
            COUNT(f.id) FILTER (WHERE f.status = 'suppressed') AS suppressed_count,
            COUNT(DISTINCT f.resource_id) AS unique_resources
        {from_clause}
        WHERE {where_clause}
        GROUP BY {dim_id}, {dim_label}
        ORDER BY total_findings DESC
    """
    rows = execute_with_retry(group_sql, bind_params).fetchall()
    groups = []
    for r in rows:
        m = r._mapping
        groups.append({
            'id': str(m['dim_id']) if m['dim_id'] else None,
            'label': m['dim_label'] or 'Unknown',
            'total': m['total_findings'],
            'open': m['open_count'],
            'resolved': m['resolved_count'],
            'suppressed': m['suppressed_count'],
            'unique_resources': m['unique_resources'],
        })

    kpi_sql = f"""
        SELECT
            COUNT(f.id) AS total,
            COUNT(f.id) FILTER (WHERE f.status = 'open') AS open_count,
            COUNT(f.id) FILTER (WHERE f.status = 'resolved') AS resolved_count,
            COUNT(DISTINCT f.resource_id) AS unique_resources,
            COUNT(DISTINCT f.check_definition_id) AS unique_checks,
            COUNT(f.id) FILTER (WHERE (f.finding_details->>'kevListed')::boolean = true) AS kev_count,
            COUNT(f.id) FILTER (WHERE COALESCE({_SAFE_EPSS}, 0) >= 0.5) AS epss_high_count,
            AVG(COALESCE({_SAFE_EPSS}, 0)) AS avg_epss
        {from_clause}
        WHERE {where_clause}
    """
    kpi_row = execute_with_retry(kpi_sql, bind_params).fetchone()
    kpi_m = kpi_row._mapping if kpi_row else {}

    return jsonify({
        'group_by': group_by,
        'kpi': {
            'total': kpi_m.get('total', 0) or 0,
            'open': kpi_m.get('open_count', 0) or 0,
            'resolved': kpi_m.get('resolved_count', 0) or 0,
            'unique_resources': kpi_m.get('unique_resources', 0) or 0,
            'unique_checks': kpi_m.get('unique_checks', 0) or 0,
            'kev_count': kpi_m.get('kev_count', 0) or 0,
            'epss_high_count': kpi_m.get('epss_high_count', 0) or 0,
            'avg_epss': round(float(kpi_m.get('avg_epss') or 0), 4),
        },
        'groups': groups,
    })


# ── Exec Top Builds ──

@bp.route('/dashboard/exec-top-builds', methods=['GET'])
@jwt_required()
@cache.cached(timeout=300, query_string=True, response_filter=is_good_response)
@retry_on_corrupt_connection
@safe_route
def get_exec_top_builds():
    """Most vulnerable builds ranked by finding count."""
    limit = min(request.args.get('limit', 20, type=int), 50)
    where_clause, bind_params = _build_exec_filters(request.args)
    from_clause = _EXEC_FROM_OWNER if request.args.get('owner_id') else _EXEC_FROM

    owner_join = (
        '\n            LEFT JOIN owners o ON o.team_id = t.id'
        if request.args.get('owner_id') else ''
    )
    sql = f"""
        SELECT
            COALESCE(NULLIF(se.ci_service, ''),
                     COALESCE(NULLIF(se.ci_microproduct, ''), '-')) AS svc_name,
            COALESCE(NULLIF(se.ci_build_number, ''), '-') AS build_number,
            COALESCE(NULLIF(se.ci_branch, ''), '-') AS branch,
            COALESCE(NULLIF(se.ci_image, ''), '-') AS image,
            MAX(se.ci_build_url) AS build_url,
            MAX(se.ci_build_timestamp) AS build_timestamp,
            COUNT(f.id) AS total,
            COUNT(f.id) FILTER (WHERE f.severity = 'Critical') AS critical,
            COUNT(f.id) FILTER (WHERE f.severity = 'High') AS high,
            COUNT(f.id) FILTER (WHERE f.severity = 'Medium') AS medium,
            COUNT(f.id) FILTER (WHERE f.severity = 'Low') AS low
        FROM scan_executions se
        INNER JOIN mv_deduped_findings f ON f.scan_execution_id = se.id
        LEFT JOIN services s ON f.service_id = s.id
        LEFT JOIN teams t ON s.team_id = t.id
        LEFT JOIN check_definitions cd ON f.check_definition_id = cd.id{owner_join}
        WHERE se.ci_build_number IS NOT NULL
          AND se.ci_build_number != ''
          AND {where_clause}
        GROUP BY se.ci_service, se.ci_microproduct,
                 se.ci_build_number, se.ci_branch, se.ci_image
        ORDER BY total DESC
        LIMIT :lim
    """
    rows = execute_with_retry(sql, {**bind_params, 'lim': limit}).fetchall()

    builds = []
    for r in rows:
        m = r._mapping
        builds.append({
            'service': m['svc_name'],
            'build_number': m['build_number'],
            'branch': m['branch'],
            'image': m['image'],
            'build_url': m['build_url'] or '',
            'build_timestamp': (
                m['build_timestamp'].isoformat() if m['build_timestamp'] else ''
            ),
            'total': m['total'],
            'critical': m['critical'],
            'high': m['high'],
            'medium': m['medium'],
            'low': m['low'],
        })
    return jsonify({'builds': builds})


# ── Exec Findings (paginated) ──

@bp.route('/dashboard/exec-findings', methods=['GET'])
@jwt_required()
@cache.cached(timeout=300, query_string=True, response_filter=is_good_response)
@retry_on_corrupt_connection
@safe_route
def get_exec_findings():
    """Server-side paginated resource-level findings with full metadata."""
    page = max(1, request.args.get('page', 1, type=int))
    is_export = request.args.get('export', '').lower() == 'true'
    max_per_page = 5000 if is_export else 100
    per_page = max(1, min(request.args.get('per_page', 50, type=int), max_per_page))
    sort_by = request.args.get('sort', 'discovered_at')
    sort_dir = request.args.get('dir', 'desc')

    where_clause, bind_params = _build_exec_filters(request.args)
    from_clause = _EXEC_FROM_OWNER if request.args.get('owner_id') else _EXEC_FROM

    sort_map = {
        'discovered_at': 'f.discovered_at',
        'severity': 'f.severity',
        'status': 'f.status',
        'resource_name': 'f.resource_name',
        'region': 'f.region',
        'check': 'cd.external_id',
        'epss_score': f"COALESCE({_SAFE_EPSS}, 0)",
        'resource_type': 'f.resource_type',
    }
    order_col = sort_map.get(sort_by, 'f.discovered_at')
    order_dir = 'ASC' if sort_dir.lower() == 'asc' else 'DESC'

    offset = (page - 1) * per_page

    count_sql = f"""
        SELECT COUNT(*)
        {from_clause}
        WHERE {where_clause}
    """
    total = execute_with_retry(count_sql, bind_params).scalar() or 0

    data_sql = f"""
        SELECT
            f.id, f.fingerprint, f.resource_id, f.resource_name,
            f.resource_type, f.compartment_id, f.region, f.deep_link,
            f.discovered_at, f.severity, f.status, f.resolved_at,
            f.finding_details, f.product,
            cd.external_id AS check_external_id,
            cd.recommendation AS check_recommendation,
            cd.title AS check_title,
            cd.category AS check_category,
            cd.description AS check_description,
            cd.remediation AS check_remediation,
            s.name AS service_name, s.environment,
            t.name AS team_name, t.id AS team_id
        {from_clause}
        WHERE {where_clause}
        ORDER BY {order_col} {order_dir}
        LIMIT :lim OFFSET :off
    """
    rows = execute_with_retry(
        data_sql,
        {**bind_params, 'lim': per_page, 'off': offset},
    ).fetchall()

    return jsonify({
        'findings': [{
            'id': str(r.id),
            'fingerprint': r.fingerprint,
            'resource_id': r.resource_id,
            'resource_name': r.resource_name,
            'resource_type': r.resource_type,
            'compartment_id': r.compartment_id,
            'region': r.region,
            'deep_link': r.deep_link,
            'discovered_at': (
                r.discovered_at.isoformat() if r.discovered_at else None
            ),
            'severity': r.severity,
            'status': r.status,
            'resolved_at': (
                r.resolved_at.isoformat() if r.resolved_at else None
            ),
            'check_external_id': r.check_external_id,
            'check_recommendation': r.check_recommendation,
            'check_title': r.check_title,
            'check_category': r.check_category,
            'check_description': r.check_description,
            'check_remediation': r.check_remediation,
            'service_name': r.service_name,
            'environment': r.environment,
            'team_name': r.team_name,
            'team_id': str(r.team_id) if r.team_id else None,
            'finding_details': r.finding_details if r.finding_details else {},
            'product': r.product,
        } for r in rows],
        'page': page,
        'per_page': per_page,
        'total': total,
        'pages': (total + per_page - 1) // per_page if total > 0 else 0,
    })


# ── Exec Timeline ──

@bp.route('/dashboard/exec-timeline/<fingerprint>', methods=['GET'])
@jwt_required()
@cache.cached(timeout=1800, query_string=True, response_filter=is_good_response)
@retry_on_corrupt_connection
@safe_route
def get_exec_timeline(fingerprint):
    """Resource lifecycle timeline — full audit trail for a fingerprint."""
    sql = """
        SELECT
            f.id, f.status, f.severity, f.discovered_at, f.resolved_at,
            f.resource_name, f.finding_details,
            cd.external_id AS cve_id, cd.title AS check_title,
            s.name AS service_name,
            se.ci_build_number, se.ci_branch, se.ci_image,
            se.started_at AS scan_date
        FROM findings f
        JOIN check_definitions cd ON f.check_definition_id = cd.id
        LEFT JOIN services s ON f.service_id = s.id
        LEFT JOIN scan_executions se ON f.scan_execution_id = se.id
        WHERE f.fingerprint = :fp
        ORDER BY f.discovered_at DESC
        LIMIT 100
    """
    rows = execute_with_retry(sql, {'fp': fingerprint}).fetchall()

    events = []
    for r in rows:
        events.append({
            'id': str(r.id),
            'status': r.status,
            'severity': r.severity,
            'discovered_at': r.discovered_at.isoformat() if r.discovered_at else None,
            'resolved_at': r.resolved_at.isoformat() if r.resolved_at else None,
            'resource_name': r.resource_name,
            'cve_id': r.cve_id,
            'check_title': r.check_title,
            'service_name': r.service_name,
            'build_number': r.ci_build_number,
            'branch': r.ci_branch,
            'image': r.ci_image,
            'scan_date': r.scan_date.isoformat() if r.scan_date else None,
            'finding_details': r.finding_details if r.finding_details else {},
        })

    return jsonify({'fingerprint': fingerprint, 'events': events})
