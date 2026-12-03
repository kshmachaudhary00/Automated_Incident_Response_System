"""Alert ingestion, demo generation, log parsing, search, and detail routes."""

import random
from flask import Blueprint, g, jsonify, request
from database import db
from engine.automation_engine import process_incoming_alert
from models import Alert, Incident, ThreatIntelligence
from services.log_ingestion_service import archive_log_line
from services.audit_service import record_audit
from utils.security import require_auth
from utils.validators import sanitize_text

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")

DEMO_SCENARIOS = [
    {
        "alert_type": "Brute force attack",
        "source_ip": "185.220.101.47",
        "destination_ip": "10.0.10.15",
        "target_host": "srv-auth-01.corp.local",
        "failed_attempts": 14,
        "description": "[DEMO] Automated demo: 14 rapid SSH brute-force attempts against root account.",
    },
    {
        "alert_type": "Malware detection",
        "source_ip": "45.155.205.92",
        "destination_ip": "10.0.45.114",
        "target_host": "wks-fin-14.corp.local",
        "failed_attempts": 0,
        "description": "[DEMO] Automated demo: Outbound C2 beacon signature detected on Finance workstation.",
    },
    {
        "alert_type": "Port scanning",
        "source_ip": "91.240.118.172",
        "destination_ip": "10.0.20.42",
        "target_host": "db-prod-02.corp.local",
        "failed_attempts": 0,
        "description": "[DEMO] Automated demo: Aggressive SYN port scan across database ports.",
    },
    {
        "alert_type": "Multiple failed login attempts",
        "source_ip": "103.145.13.88",
        "destination_ip": "10.0.30.18",
        "target_host": "web-edge-03.corp.local",
        "failed_attempts": 6,
        "description": "[DEMO] Automated demo: 6 failed admin console logins within 90 seconds.",
    },
    {
        "alert_type": "Unauthorized access",
        "source_ip": "194.26.135.64",
        "destination_ip": "10.0.20.42",
        "target_host": "db-prod-02.corp.local",
        "failed_attempts": 4,
        "description": "[DEMO] Automated demo: Unauthorized privilege escalation attempt on database host.",
    },
    {
        "alert_type": "Suspicious IP connection",
        "source_ip": "198.51.100.77",
        "destination_ip": "10.0.30.18",
        "target_host": "web-edge-03.corp.local",
        "failed_attempts": 2,
        "description": "[DEMO] Automated demo: Inbound connection from external watchlist IP.",
    },
]

@alerts_bp.get("")
@require_auth()
def list_alerts():
    """List alerts with search, severity, status, and pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 20, type=int)))
    search = sanitize_text(request.args.get("q", ""), 120)
    severity = sanitize_text(request.args.get("severity", ""), 32)
    status = sanitize_text(request.args.get("status", ""), 32)

    query = Alert.query
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (Alert.alert_code.ilike(like_term))
            | (Alert.source_ip.ilike(like_term))
            | (Alert.alert_type.ilike(like_term))
            | (Alert.description.ilike(like_term))
            | (Alert.target_host.ilike(like_term))
        )

    pagination = query.order_by(Alert.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })


@alerts_bp.post("")
@require_auth()
def create_alert():
    """Ingest a manual or REST API security alert and execute the automation pipeline."""
    payload = request.get_json(silent=True) or {}
    if "source" not in payload:
        payload["source"] = "REST API"

    result = process_incoming_alert(
        payload=payload,
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
    )
    if not result["valid"]:
        return jsonify({"error": "Alert validation failed.", "details": result["errors"]}), 400
    return jsonify(result), 201


@alerts_bp.post("/demo")
@require_auth()
def generate_demo_alert():
    """Generate a realistic DEMO alert and run full classification, incident, and response pipeline."""
    data = request.get_json(silent=True) or {}
    scenario_index = data.get("scenario_index")
    if isinstance(scenario_index, int) and 0 <= scenario_index < len(DEMO_SCENARIOS):
        scenario = dict(DEMO_SCENARIOS[scenario_index])
    else:
        scenario = dict(random.choice(DEMO_SCENARIOS))

    scenario["source"] = "Simulated"
    scenario["is_demo"] = True
    scenario["raw_payload"] = {"generator": "demo_button", "scenario": scenario["alert_type"]}

    result = process_incoming_alert(
        payload=scenario,
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
    )
    return jsonify(result), 201


@alerts_bp.post("/ingest-logs")
@require_auth()
def ingest_logs():
    """Archive raw log lines and promote recognized events to security alerts."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required."}), 400
    raw_logs = sanitize_text(data.get("logs", ""), 10000)
    if not raw_logs:
        return jsonify({"error": "Provide non-empty 'logs' text to ingest."}), 400

    lines = [line.strip() for line in raw_logs.splitlines() if line.strip()]
    if len(lines) > 50:
        return jsonify({"error": "Maximum batch size is 50 log events."}), 413
    results = [
        archive_log_line(
            line=line,
            source="Dashboard Log Upload",
            actor_id=g.current_user.id,
            actor_name=g.current_user.username,
        )
        for line in lines
    ]
    promoted = [
        item["alert_result"]["alert"]
        for item in results
        if item.get("alert_result", {}).get("valid")
    ]
    processing_errors = sum(
        1 for item in results
        if item.get("alert_result") is not None and not item.get("alert_result", {}).get("valid")
    )
    ignored = sum(1 for item in results if item.get("alert_result") is None)
    return jsonify({
        "received_count": len(results),
        "archived_count": len(results),
        "ingested_count": len(promoted),
        "security_event_count": sum(1 for item in results if item.get("log", {}).get("is_security_event")),
        "processing_error_count": processing_errors,
        "ignored_as_non_security": ignored,
        "ingested": promoted,
        "logs": [item["log"] for item in results],
    }), 201


@alerts_bp.get("/<int:alert_id>")
@require_auth()
def get_alert(alert_id: int):
    """Retrieve detailed alert record with threat intel and linked incidents."""
    alert = Alert.query.get_or_404(alert_id)
    intel_records = (
        ThreatIntelligence.query.filter_by(indicator=alert.source_ip)
        .order_by(ThreatIntelligence.checked_at.desc())
        .limit(6)
        .all()
    )
    linked_incidents = alert.incidents.order_by(Incident.created_at.desc()).all()

    return jsonify({
        "alert": alert.to_dict(),
        "threat_intelligence": [ti.to_dict() for ti in intel_records],
        "incidents": [inc.to_dict() for inc in linked_incidents],
    })


@alerts_bp.patch("/<int:alert_id>")
@require_auth()
def update_alert(alert_id: int):
    """Update alert triage status."""
    alert = Alert.query.get_or_404(alert_id)
    data = request.get_json(silent=True) or {}
    new_status = sanitize_text(data.get("status"), 32)
    allowed = {"New", "Validated", "Investigating", "Escalated", "Resolved", "Dismissed"}
    if new_status not in allowed:
        return jsonify({"error": f"Invalid status. Allowed: {', '.join(sorted(allowed))}"}), 400

    old_status = alert.status
    alert.status = new_status
    record_audit(
        event_type="ALERT_UPDATED",
        description=f"Alert {alert.alert_code} status changed from {old_status} to {new_status}.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        alert_id=alert.id,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"alert": alert.to_dict()})
