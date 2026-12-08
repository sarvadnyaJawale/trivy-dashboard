"""
Suppressions API — manage false-positive and risk-accepted suppressions.

Endpoints: list, filters, detail, suppress (from finding), deactivate, approve.
All mutations log to the audit trail.
"""

import logging
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required, get_jwt_identity

from dashboard.models import (
    db, Suppression, Finding, CheckDefinition,
)
from dashboard.api._helpers import (
    is_valid_uuid, get_suppress_expiry, safe_route,
)

VALID_SUPPRESSION_TYPES = frozenset([
    'false_positive', 'accepted_risk', 'compensating_control', 'temporary',
])
from dashboard.services.audit_helpers import log_audit

logger = logging.getLogger(__name__)

bp = Blueprint('suppressions', __name__)

_SCANNER_ID = 'trivy'


def _enrich_suppression(s):
    """Add severity context from the latest matching finding."""
    item = s.to_dict()

    latest = (
        Finding.query
        .filter_by(
            check_definition_id=s.check_definition_id,
            resource_id=s.resource_id,
        )
        .order_by(Finding.discovered_at.desc())
        .first()
    )

    if latest:
        item['severity'] = latest.severity
        item['finding_status'] = latest.status
        item['discovered_at'] = (
            latest.discovered_at.isoformat() if latest.discovered_at else None
        )
        item['fingerprint'] = latest.fingerprint
    else:
        item['severity'] = None
        item['finding_status'] = None
        item['discovered_at'] = None
        item['fingerprint'] = None

    return item


@bp.route('/suppressions', methods=['GET'])
@jwt_required()
@safe_route
def list_suppressions():
    """Paginated suppression list with filtering."""
    page = max(1, request.args.get('page', 1, type=int))
    limit = max(1, min(request.args.get('limit', 50, type=int), 200))
    is_active_str = request.args.get('is_active')
    check_id = request.args.get('check_id')
    severity = request.args.get('severity')
    category = request.args.get('category')
    search = request.args.get('search', '').strip()

    query = (
        Suppression.query
        .join(CheckDefinition, Suppression.check_definition_id == CheckDefinition.id)
        .filter(CheckDefinition.scanner_id == _SCANNER_ID)
    )

    if is_active_str is not None:
        query = query.filter(
            Suppression.is_active == (is_active_str.lower() == 'true')
        )

    if check_id:
        query = query.filter(Suppression.check_definition_id == check_id)

    if category:
        query = query.filter(CheckDefinition.category == category)

    if search:
        like = f'%{search}%'
        query = query.filter(
            db.or_(
                Suppression.resource_name.ilike(like),
                Suppression.resource_id.ilike(like),
                CheckDefinition.external_id.ilike(like),
                CheckDefinition.title.ilike(like),
                Suppression.created_by.ilike(like),
            )
        )

    if severity:
        matching = (
            db.session.query(
                db.func.distinct(
                    db.func.concat(
                        Finding.check_definition_id, ':', Finding.resource_id
                    )
                )
            )
            .filter(Finding.severity == severity)
            .subquery()
        )
        query = query.filter(
            db.func.concat(
                Suppression.check_definition_id, ':', Suppression.resource_id
            ).in_(db.session.query(matching))
        )

    query = query.order_by(Suppression.created_at.desc())
    result = query.paginate(page=page, per_page=limit, error_out=False)

    items = [_enrich_suppression(s) for s in result.items]

    if severity:
        items = [i for i in items if i.get('severity') == severity]

    return jsonify({
        'suppressions': items,
        'total': result.total,
        'page': page,
        'pages': result.pages,
    })


@bp.route('/suppressions/filters', methods=['GET'])
@jwt_required()
@safe_route
def get_suppression_filters():
    """Distinct filter values for the suppressions filter bar."""
    categories = (
        db.session.query(CheckDefinition.category)
        .join(Suppression, Suppression.check_definition_id == CheckDefinition.id)
        .filter(
            CheckDefinition.category.isnot(None),
            CheckDefinition.scanner_id == _SCANNER_ID,
        )
        .distinct()
        .order_by(CheckDefinition.category)
        .all()
    )

    severities = (
        db.session.query(db.distinct(Finding.severity))
        .filter(
            Finding.severity.isnot(None),
            db.tuple_(
                Finding.check_definition_id, Finding.resource_id
            ).in_(
                db.session.query(
                    Suppression.check_definition_id, Suppression.resource_id
                )
            ),
        )
        .all()
    )

    sev_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}

    return jsonify({
        'categories': [c[0] for c in categories],
        'severities': sorted(
            [s[0] for s in severities],
            key=lambda s: sev_order.get(s, 9),
        ),
        'suppression_types': [
            'false_positive', 'accepted_risk', 'compensating_control', 'temporary',
        ],
    })


@bp.route('/suppressions/<suppression_id>', methods=['GET'])
@jwt_required()
@safe_route
def get_suppression(suppression_id):
    """Get a single suppression with enrichment."""
    if not is_valid_uuid(suppression_id):
        return jsonify({'error': 'Not found'}), 404
    suppression = Suppression.query.get(suppression_id)
    if not suppression:
        return jsonify({'error': 'Suppression not found'}), 404
    return jsonify(_enrich_suppression(suppression))


@bp.route('/findings/<finding_id>/suppress', methods=['POST'])
@jwt_required()
@safe_route
def suppress_finding(finding_id):
    """Create a suppression from a finding."""
    if not is_valid_uuid(finding_id):
        return jsonify({'error': 'Not found'}), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400

    reason = (data.get('reason') or '').strip()
    suppression_type = data.get('suppression_type', 'false_positive')
    created_by = get_jwt_identity()

    if not reason:
        return jsonify({'error': 'Reason is required'}), 400
    if suppression_type not in VALID_SUPPRESSION_TYPES:
        return jsonify({'error': f'Invalid suppression_type. Must be one of: {", ".join(sorted(VALID_SUPPRESSION_TYPES))}'}), 400

    finding = Finding.query.get(finding_id)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404

    check_definition_id = finding.check_definition_id

    existing = Suppression.query.filter_by(
        check_definition_id=check_definition_id,
        resource_id=finding.resource_id,
        is_active=True,
    ).first()
    if existing:
        return jsonify({
            'error': 'Resource already suppressed for this check',
            'suppression': existing.to_dict(),
        }), 409

    expires_at_str = data.get('expires_at')
    expires_at = None
    if expires_at_str:
        if not isinstance(expires_at_str, str):
            return jsonify({'error': 'expires_at must be an ISO date string'}), 400
        try:
            expires_at = datetime.fromisoformat(
                expires_at_str.replace('Z', '+00:00')
            )
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            return jsonify({'error': 'Invalid expires_at date'}), 400
        if expires_at <= datetime.now(timezone.utc):
            return jsonify({'error': 'expires_at must be in the future'}), 400
    else:
        severity = finding.severity or 'Medium'
        expires_at = datetime.now(timezone.utc) + get_suppress_expiry(severity)

    suppression = Suppression(
        check_definition_id=check_definition_id,
        service_id=finding.service_id,
        resource_id=finding.resource_id,
        resource_name=finding.resource_name,
        resource_type=finding.resource_type,
        deep_link=finding.deep_link,
        reason=reason,
        suppression_type=suppression_type,
        created_by=created_by,
        expires_at=expires_at,
    )
    db.session.add(suppression)

    fingerprint = finding.fingerprint
    if fingerprint:
        Finding.query.filter(
            Finding.fingerprint == fingerprint,
            Finding.status == 'open',
        ).update({'status': 'suppressed'}, synchronize_session='fetch')
    else:
        finding.status = 'suppressed'

    log_audit(
        action='suppression.create',
        resource_type='finding',
        resource_id=finding.resource_id,
        service_id=finding.service_id,
        details={
            'finding_id': finding_id,
            'check_definition_id': str(check_definition_id),
            'resource_name': finding.resource_name,
            'fingerprint': finding.fingerprint,
            'reason': reason,
            'suppression_type': suppression_type,
            'created_by': created_by,
            'expires_at': expires_at.isoformat() if expires_at else 'never',
        },
        actor=f'user:{created_by}',
    )

    db.session.commit()
    logger.info('Suppression %s created for %s', suppression.id[:8], finding.resource_id)

    return jsonify({
        'message': 'Finding suppressed',
        'suppression': suppression.to_dict(),
    }), 201


@bp.route('/suppressions/<suppression_id>', methods=['DELETE'])
@jwt_required()
@safe_route
def deactivate_suppression(suppression_id):
    """Deactivate a suppression, reopening its findings."""
    if not is_valid_uuid(suppression_id):
        return jsonify({'error': 'Not found'}), 404

    data = request.get_json(silent=True) or {}
    deactivated_by = get_jwt_identity()
    deactivation_reason = (data.get('reason') or '').strip()

    suppression = Suppression.query.get(suppression_id)
    if not suppression:
        return jsonify({'error': 'Suppression not found'}), 404

    if not suppression.is_active:
        return jsonify({'error': 'Suppression already inactive'}), 400

    suppression.is_active = False
    suppression.deactivated_at = datetime.now(timezone.utc)
    suppression.deactivated_by = deactivated_by
    suppression.deactivation_reason = deactivation_reason or 'Deactivated by user'

    Finding.query.filter(
        Finding.resource_id == suppression.resource_id,
        Finding.check_definition_id == suppression.check_definition_id,
        Finding.status == 'suppressed',
    ).update({'status': 'open'}, synchronize_session='fetch')

    log_audit(
        action='suppression.revoke',
        resource_type='finding',
        resource_id=suppression.resource_id,
        service_id=suppression.service_id,
        details={
            'suppression_id': suppression_id,
            'check_definition_id': str(suppression.check_definition_id),
            'resource_name': suppression.resource_name,
            'reason': deactivation_reason or 'Deactivated by user',
            'deactivated_by': deactivated_by,
        },
        actor=f'user:{deactivated_by}',
    )

    db.session.commit()
    logger.info('Suppression %s deactivated by %s', suppression_id[:8], deactivated_by)

    return jsonify({
        'message': 'Suppression deactivated',
        'suppression': suppression.to_dict(),
    })


@bp.route('/suppressions/<suppression_id>/approve', methods=['POST'])
@jwt_required()
@safe_route
def approve_suppression(suppression_id):
    """Approve a suppression (risk acceptance workflow)."""
    if not is_valid_uuid(suppression_id):
        return jsonify({'error': 'Not found'}), 404

    approved_by = get_jwt_identity()

    suppression = Suppression.query.get(suppression_id)
    if not suppression:
        return jsonify({'error': 'Suppression not found'}), 404

    if not suppression.is_active:
        return jsonify({'error': 'Cannot approve inactive suppression'}), 400

    if suppression.approved_by:
        return jsonify({'error': 'Suppression already approved'}), 409
    if suppression.created_by == approved_by:
        return jsonify({'error': 'Cannot approve your own suppression'}), 403

    suppression.approved_by = approved_by
    suppression.approved_at = datetime.now(timezone.utc)

    log_audit(
        action='suppression.approve',
        resource_type='suppression',
        resource_id=str(suppression.id),
        service_id=suppression.service_id,
        details={
            'check_definition_id': str(suppression.check_definition_id),
            'resource_id': suppression.resource_id,
            'suppression_type': suppression.suppression_type,
            'approved_by': approved_by,
        },
    )

    db.session.commit()
    return jsonify({
        'message': 'Suppression approved',
        'suppression': _enrich_suppression(suppression),
    })
