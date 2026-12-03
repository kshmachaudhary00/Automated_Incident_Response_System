"""Append-only audit trail query routes."""

from flask import Blueprint, jsonify, request
from models.audit_log import AuditLog
from utils.security import require_auth
from utils.validators import sanitize_text

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit-logs")


@audit_bp.get("")
@require_auth()
def list_audit_logs():
    """Return paginated append-only audit logs with optional filters."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    event_type = sanitize_text(request.args.get("event_type", ""), 80)
    action_status = sanitize_text(request.args.get("action_status", ""), 24)
    search = sanitize_text(request.args.get("q", ""), 120)

    query = AuditLog.query
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if action_status:
        query = query.filter(AuditLog.action_status == action_status)
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (AuditLog.log_code.ilike(like_term))
            | (AuditLog.actor_name.ilike(like_term))
            | (AuditLog.description.ilike(like_term))
            | (AuditLog.event_type.ilike(like_term))
        )

    pagination = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })
