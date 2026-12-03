"""Notification history and test dispatch routes."""

from flask import Blueprint, g, jsonify, request
from models.notification import Notification
from services.notification_service import dispatch_security_notification
from utils.security import require_auth
from utils.validators import sanitize_text

notifications_bp = Blueprint("notifications", __name__, url_prefix="/api/notifications")


@notifications_bp.get("")
@require_auth()
def list_notifications():
    """List notification history with pagination and channel/status filters."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 20, type=int)))
    channel = sanitize_text(request.args.get("channel", ""), 32)
    status = sanitize_text(request.args.get("status", ""), 24)

    query = Notification.query
    if channel:
        query = query.filter(Notification.channel == channel)
    if status:
        query = query.filter(Notification.status == status)

    pagination = query.order_by(Notification.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })


@notifications_bp.post("/test")
@require_auth(allowed_roles=("admin",))
def send_test_notification():
    """Send a test notification via Telegram (and Gmail if configured)."""
    results = dispatch_security_notification(
        event_type="TEST_NOTIFICATION",
        severity="Medium",
        source_ip="127.0.0.1",
        action_taken="Admin manual notification channel verification",
        extra_note=f"Triggered by {g.current_user.username}",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        commit=True,
    )
    return jsonify({"results": results})
