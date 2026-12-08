"""
Generic Ownership Resolver — maps container images to teams/services.

For custom team mapping, configure TEAM_MAPPING in environment or override
resolve_trivy_finding_ownership() with your organization's logic.
"""

import logging
import re
from typing import Any, Dict

from dashboard.models import db, Service, Team

logger = logging.getLogger(__name__)

_service_cache: Dict[tuple, str] = {}
_CACHE_MAX = 500


def _service_cache_put(key, value):
    if len(_service_cache) >= _CACHE_MAX:
        _service_cache.clear()
    _service_cache[key] = value


def _get_or_create_service(product: str, environment: str, team_slug: str = 'default'):
    """Find or create a Service row for this product + environment."""
    svc = Service.query.filter_by(name=product, environment=environment).first()
    if svc:
        return svc.id

    team = Team.query.filter_by(slug=team_slug).first()
    if not team:
        team = Team.query.filter_by(slug='default').first()
    if not team:
        from dashboard.models import generate_uuid
        team = Team(id=generate_uuid(), name='Default', slug='default')
        db.session.add(team)
        db.session.flush()

    from dashboard.models import generate_uuid
    svc = Service(
        id=generate_uuid(),
        name=product,
        display_name=product,
        environment=environment,
        team_id=team.id,
    )
    db.session.add(svc)
    db.session.flush()
    return svc.id


def resolve_trivy_finding_ownership(finding_data: dict) -> Dict[str, Any]:
    """Resolve ownership from container image path and CI metadata.

    Generic implementation — extracts product name from the last path
    segment of the image, determines environment from git branch.
    Override this for organization-specific team mapping.
    """
    image = finding_data.get('image', '')
    if not image:
        return {'service_id': None, 'team_id': None, 'product': 'unknown', 'environment': 'default'}

    parts = image.split('/')
    if ':' in parts[-1]:
        name_part, _ = parts[-1].rsplit(':', 1)
        parts[-1] = name_part

    product = parts[-1] if parts else 'unknown'

    microproduct = (finding_data.get('microproduct') or '').strip()
    if microproduct:
        product = microproduct
    else:
        ci_service = (finding_data.get('service') or '').strip()
        if ci_service:
            product = ci_service

    product = re.sub(r'-[0-9a-f]{7,}$', '', product)

    git_branch = (finding_data.get('git_branch') or '').strip().lower()
    environment = 'production' if git_branch in ('master', 'main') else 'staging'

    cache_key = (product.lower(), environment.lower())
    if cache_key in _service_cache:
        service_id = _service_cache[cache_key]
    else:
        try:
            service_id = _get_or_create_service(product, environment)
            _service_cache_put(cache_key, service_id)
        except Exception:
            logger.warning('Failed to resolve service for %s/%s', product, environment)
            service_id = None

    team_id = None
    if service_id:
        svc = Service.query.get(service_id)
        if svc:
            team_id = svc.team_id

    return {
        'service_id': service_id,
        'team_id': team_id,
        'product': product,
        'environment': environment,
    }


def clear_cache():
    _service_cache.clear()
