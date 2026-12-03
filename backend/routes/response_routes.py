"""Automated response action workflow, blocked IPs, and host isolation routes."""

from datetime import datetime, timezone
import uuid
from flask import Blueprint, current_app, g, jsonify, request
from actions import host_isolator, ip_blocker
from database import db
from engine.automation_engine import execute_response_action, rollback_response_action
from models import BlockedIP, Host, Incident, ResponseAction
from services.audit_service import record_audit
from services.notification_service import dispatch_security_notification
from utils.security import require_auth
from utils.validators import is_valid_hostname, is_valid_ip, sanitize_text

responses_bp = Blueprint("responses", __name__, url_prefix="/api")


@responses_bp.get("/responses")
@require_auth()
def list_responses():
    """List response actions with filtering and pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 20, type=int)))
    status = sanitize_text(request.args.get("status", ""), 32)
    action_type = sanitize_text(request.args.get("action_type", ""), 32)

    query = ResponseAction.query
    if status:
        query = query.filter(ResponseAction.status == status)
    if action_type:
        query = query.filter(ResponseAction.action_type == action_type)

    pagination = query.order_by(ResponseAction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })


@responses_bp.post("/responses")
@require_auth()
def request_response_action():
    """Submit a new IP block or host isolation request (requires admin approval)."""
    data = request.get_json(silent=True) or {}
    action_type = sanitize_text(data.get("action_type"), 32)
    target = sanitize_text(data.get("target"), 253)
    reason = sanitize_text(data.get("reason") or "Manual SOC containment request", 500)
    incident_id = data.get("incident_id")

    if action_type not in ("ip_block", "host_isolation"):
        return jsonify({"error": "action_type must be 'ip_block' or 'host_isolation'."}), 400

    if action_type == "ip_block" and not is_valid_ip(target):
        return jsonify({"error": "Target must be a valid IPv4 or IPv6 address for ip_block."}), 400
    if action_type == "host_isolation" and not (is_valid_hostname(target) or is_valid_ip(target)):
        return jsonify({"error": "Target must be a valid hostname or IP for host_isolation."}), 400

    incident = Incident.query.get(int(incident_id)) if incident_id else None
    mode = current_app.config.get("RESPONSE_MODE", "simulation")

    action = ResponseAction(
        action_code=f"ACT-{uuid.uuid4().hex[:8].upper()}",
        incident_id=incident.id if incident else None,
        alert_id=incident.alert_id if incident else None,
        action_type=action_type,
        target=target,
        mode=mode,
        status="Pending",
        requested_by=g.current_user.id,
        requires_approval=True,
        reason=reason,
    )
    db.session.add(action)
    db.session.flush()

    if incident:
        incident.status = "Pending Approval"
        incident.response_action = f"{action_type} (pending approval)"

    record_audit(
        event_type="RESPONSE_REQUESTED",
        description=f"User '{g.current_user.username}' requested {action_type} on '{target}' ({action.action_code}).",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        action_status="info",
    )

    dispatch_security_notification(
        event_type="APPROVAL_REQUIRED",
        severity=incident.severity if incident else "High",
        source_ip=target,
        action_taken=f"{action_type} requested by {g.current_user.username}",
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        incident_code=incident.incident_code if incident else None,
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        commit=False,
    )
    db.session.commit()
    return jsonify({"action": action.to_dict()}), 201


@responses_bp.post("/responses/<int:action_id>/approve")
@require_auth(allowed_roles=("admin",))
def approve_response(action_id: int):
    """Approve a pending response action (Admin only)."""
    action = ResponseAction.query.get_or_404(action_id)
    if action.status != "Pending":
        return jsonify({"error": f"Cannot approve action in status '{action.status}'."}), 400

    action.status = "Approved"
    action.approved_by = g.current_user.id
    action.approved_at = datetime.now(timezone.utc)

    record_audit(
        event_type="RESPONSE_APPROVED",
        description=f"Admin '{g.current_user.username}' approved response action {action.action_code} ({action.action_type} on {action.target}).",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        action_status="success",
    )

    data = request.get_json(silent=True) or {}
    if data.get("execute_now"):
        execute_response_action(action, actor_id=g.current_user.id, actor_name=g.current_user.username, auto_commit=True)
    else:
        db.session.commit()

    return jsonify({"action": action.to_dict()})


@responses_bp.post("/responses/<int:action_id>/reject")
@require_auth(allowed_roles=("admin",))
def reject_response(action_id: int):
    """Reject a pending response action (Admin only)."""
    action = ResponseAction.query.get_or_404(action_id)
    if action.status != "Pending":
        return jsonify({"error": f"Cannot reject action in status '{action.status}'."}), 400

    data = request.get_json(silent=True) or {}
    note = sanitize_text(data.get("reason") or "Rejected by administrator.", 500)

    action.status = "Rejected"
    action.approved_by = g.current_user.id
    action.approved_at = datetime.now(timezone.utc)
    action.execution_details = note

    if action.incident and action.incident.status == "Pending Approval":
        action.incident.status = "Investigating"
        action.incident.response_action = f"{action.action_type} (Rejected)"

    record_audit(
        event_type="RESPONSE_REJECTED",
        description=f"Admin '{g.current_user.username}' rejected response action {action.action_code}: {note}",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        action_status="warning",
    )
    db.session.commit()
    return jsonify({"action": action.to_dict()})


@responses_bp.post("/responses/<int:action_id>/execute")
@require_auth(allowed_roles=("admin",))
def execute_response(action_id: int):
    """Execute an approved response action (Admin only)."""
    action = ResponseAction.query.get_or_404(action_id)
    try:
        updated = execute_response_action(
            action,
            actor_id=g.current_user.id,
            actor_name=g.current_user.username,
            auto_commit=True,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"action": updated.to_dict()})


@responses_bp.post("/responses/<int:action_id>/rollback")
@require_auth(allowed_roles=("admin",))
def rollback_response(action_id: int):
    """Safely roll back an executed IP block or host isolation action (Admin only)."""
    action = ResponseAction.query.get_or_404(action_id)
    try:
        updated = rollback_response_action(
            action,
            actor_id=g.current_user.id,
            actor_name=g.current_user.username,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"action": updated.to_dict()})


@responses_bp.get("/blocked-ips")
@require_auth()
def list_blocked_ips():
    """List simulated and real blocked IPs."""
    status = sanitize_text(request.args.get("status", ""), 24)
    query = BlockedIP.query
    if status:
        query = query.filter(BlockedIP.status == status)
    items = query.order_by(BlockedIP.blocked_at.desc()).all()
    return jsonify({"items": [item.to_dict() for item in items]})


@responses_bp.post("/blocked-ips/<int:block_id>/unblock")
@require_auth(allowed_roles=("admin",))
def unblock_ip_route(block_id: int):
    """Unblock an IP address safely (Admin only)."""
    rec = BlockedIP.query.get_or_404(block_id)
    res = ip_blocker.unblock_ip(rec.ip_address, actor_id=g.current_user.id)
    if not res["success"]:
        return jsonify({"error": res["details"]}), 400

    record_audit(
        event_type="IP_UNBLOCKED",
        description=f"Admin '{g.current_user.username}' unblocked IP {rec.ip_address}: {res['details']}",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        incident_id=rec.incident_id,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"message": res["details"], "blocked_ip": rec.to_dict()})


@responses_bp.get("/hosts")
@require_auth()
def list_hosts():
    """List monitored hosts and their isolation states."""
    items = Host.query.order_by(Host.hostname.asc()).all()
    return jsonify({"items": [item.to_dict() for item in items]})


@responses_bp.post("/hosts/<int:host_id>/restore")
@require_auth(allowed_roles=("admin",))
def restore_host_route(host_id: int):
    """Restore an isolated host back to normal connectivity (Admin only)."""
    host = Host.query.get_or_404(host_id)
    res = host_isolator.restore_host(host.hostname)
    if not res["success"]:
        return jsonify({"error": res["details"]}), 400

    record_audit(
        event_type="HOST_RESTORED",
        description=f"Admin '{g.current_user.username}' restored host {host.hostname}: {res['details']}",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        incident_id=host.last_incident_id,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"message": res["details"], "host": host.to_dict()})
