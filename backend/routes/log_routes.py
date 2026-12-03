"""Read access to archived raw log events."""

from flask import Blueprint, current_app, jsonify, request

from models import LogEvent
from utils.security import require_auth
from utils.validators import sanitize_text


logs_bp = Blueprint("logs", __name__, url_prefix="/api/logs")


@logs_bp.get("")
@require_auth()
def list_logs():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 50, type=int)))
    search = sanitize_text(request.args.get("q", ""), 120)
    source = sanitize_text(request.args.get("source", ""), 64)
    security_only = request.args.get("security_only", "false").lower() == "true"

    query = LogEvent.query
    if source:
        query = query.filter(LogEvent.source == source)
    if security_only:
        query = query.filter(LogEvent.is_security_event.is_(True))
    if search:
        like = f"%{search}%"
        query = query.filter(
            LogEvent.message.ilike(like)
            | LogEvent.source_host.ilike(like)
            | LogEvent.source_ip.ilike(like)
        )
    pagination = query.order_by(LogEvent.received_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
        "retention_days": current_app.config.get("LOG_RETENTION_DAYS", 30),
    })
