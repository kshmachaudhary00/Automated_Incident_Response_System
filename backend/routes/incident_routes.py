"""Incident management routes."""

from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, request
from database import db
from models import Incident, ResponseAction, User
from services.audit_service import record_audit
from utils.security import require_auth
from utils.validators import VALID_INCIDENT_STATUSES, sanitize_text

incidents_bp = Blueprint("incidents", __name__, url_prefix="/api/incidents")


@incidents_bp.get("")
@require_auth()
def list_incidents():
    """List incidents with filtering and pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 20, type=int)))
    search = sanitize_text(request.args.get("q", ""), 120)
    severity = sanitize_text(request.args.get("severity", ""), 32)
    status = sanitize_text(request.args.get("status", ""), 32)

    query = Incident.query
    if severity:
        query = query.filter(Incident.severity == severity)
    if status:
        query = query.filter(Incident.status == status)
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (Incident.incident_code.ilike(like_term))
            | (Incident.title.ilike(like_term))
            | (Incident.source_ip.ilike(like_term))
            | (Incident.description.ilike(like_term))
        )

    pagination = query.order_by(Incident.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })


@incidents_bp.get("/<int:incident_id>")
@require_auth()
def get_incident(incident_id: int):
    """Get detailed incident view with related alert and response actions."""
    incident = Incident.query.get_or_404(incident_id)
    actions = incident.response_actions.order_by(ResponseAction.created_at.desc()).all()
    return jsonify({
        "incident": incident.to_dict(),
        "alert": incident.alert.to_dict() if incident.alert else None,
        "response_actions": [act.to_dict() for act in actions],
    })


@incidents_bp.patch("/<int:incident_id>")
@require_auth()
def update_incident(incident_id: int):
    """Update incident status, assigned analyst, or resolution notes."""
    incident = Incident.query.get_or_404(incident_id)
    data = request.get_json(silent=True) or {}

    changes = []
    if "status" in data:
        new_status = sanitize_text(data["status"], 32)
        if new_status not in VALID_INCIDENT_STATUSES:
            return jsonify({
                "error": f"Invalid status. Allowed: {', '.join(sorted(VALID_INCIDENT_STATUSES))}"
            }), 400
        if new_status != incident.status:
            changes.append(f"status: {incident.status} -> {new_status}")
            incident.status = new_status
            if new_status in ("Resolved", "Closed"):
                incident.resolved_at = datetime.now(timezone.utc)

    if "assigned_to" in data:
        assigned_id = data["assigned_to"]
        if assigned_id in (None, "", 0):
            incident.assigned_to = None
            changes.append("assigned_to: unassigned")
        else:
            assignee = User.query.get(int(assigned_id))
            if not assignee:
                return jsonify({"error": "Assigned user not found."}), 404
            incident.assigned_to = assignee.id
            changes.append(f"assigned_to: {assignee.username}")

    if "resolution_notes" in data:
        incident.resolution_notes = sanitize_text(data["resolution_notes"], 4000)
        changes.append("resolution_notes updated")

    if "response_action" in data:
        incident.response_action = sanitize_text(data["response_action"], 120)
        changes.append("response_action updated")

    if changes:
        record_audit(
            event_type="INCIDENT_UPDATED",
            description=f"Incident {incident.incident_code} updated ({'; '.join(changes)}).",
            actor_id=g.current_user.id,
            actor_name=g.current_user.username,
            alert_id=incident.alert_id,
            incident_id=incident.id,
            action_status="info",
        )
        db.session.commit()

    return jsonify({"incident": incident.to_dict()})
