"""External API integration status and live probe routes."""

import os
from dotenv import set_key
from flask import Blueprint, current_app, g, jsonify, request
from config import ENV_PATH
from integrations import abuseipdb, alienvault, gmail, telegram, virustotal
from services import ai_triage_service
from services.audit_service import record_audit
from services.threat_intel_service import get_all_integrations_status
from utils.security import require_auth
from utils.validators import sanitize_text

integrations_bp = Blueprint("integrations", __name__, url_prefix="/api/integrations")

ALLOWED_INTEGRATION_KEYS = {
    "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "OTX_API_KEY",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "GMAIL_ACCESS_TOKEN",
    "GMAIL_SENDER_EMAIL",
    "GMAIL_RECIPIENT_EMAIL",
    "OPENAI_API_KEY",
    "INGEST_API_TOKEN",
}


@integrations_bp.get("/status")
@require_auth()
def integrations_status():
    """Return status of all external API integrations without exposing secret keys."""
    live = request.args.get("live", "false").lower() == "true"
    if live and g.current_user.role != "admin":
        live = False
    statuses = get_all_integrations_status(live_probe=live)
    ingest_token = current_app.config.get("INGEST_API_TOKEN", "")
    ingest_ready = bool(ingest_token) and (len(ingest_token) >= 32 or current_app.config.get("TESTING"))
    return jsonify({
        "integrations": statuses,
        "ai_triage": {
            "provider": "openai",
            "name": "OpenAI AI Triage",
            "configured": bool(current_app.config.get("OPENAI_API_KEY")),
            "mode": "live" if current_app.config.get("OPENAI_API_KEY") else "disabled",
            "status": (
                f"Ready for {current_app.config.get('AI_TRIAGE_MIN_SEVERITY', 'Medium').lower()}+ alerts"
                if current_app.config.get("OPENAI_API_KEY") else "Add a key to enable"
            ),
            "endpoint": "https://api.openai.com/v1/responses",
            "model": current_app.config.get("OPENAI_MODEL", "gpt-4.1-mini"),
            "minimum_severity": current_app.config.get("AI_TRIAGE_MIN_SEVERITY", "Medium"),
        },
        "ingestion": {
            "response_mode": current_app.config.get("RESPONSE_MODE", "simulation"),
            "http_enabled": ingest_ready,
            "http_endpoint": "/api/ingest/alerts and /api/ingest/logs",
            "syslog_bind_host": current_app.config.get("SYSLOG_BIND_HOST", "127.0.0.1"),
            "syslog_port": current_app.config.get("SYSLOG_PORT", 5514),
            "syslog_allowed_networks": list(current_app.config.get("SYSLOG_ALLOWED_NETWORKS", ())),
            "syslog_receiver": "Start with python backend/syslog_receiver.py",
            "maintenance_worker": "Run python backend/maintenance_worker.py to expire response blocks",
            "log_retention_days": current_app.config.get("LOG_RETENTION_DAYS", 30),
            "real_ip_block_auto_execution": bool(current_app.config.get("AUTO_EXECUTE_REAL_IP_BLOCKS", False)),
        },
    })


@integrations_bp.post("/test/<string:provider>")
@require_auth(allowed_roles=("admin",))
def test_integration(provider: str):
    """Run a live connectivity test for a specific provider (Admin only)."""
    providers = {
        "abuseipdb": abuseipdb.check_connection,
        "virustotal": virustotal.check_connection,
        "alienvault": alienvault.check_connection,
        "telegram": telegram.check_connection,
        "gmail": gmail.check_connection,
        "openai": ai_triage_service.check_connection,
    }
    fn = providers.get(provider.lower())
    if not fn:
        return jsonify({"error": f"Unknown provider '{provider}'."}), 404

    result = fn()
    record_audit(
        event_type="INTEGRATION_TEST",
        description=f"Admin '{g.current_user.username}' tested integration '{provider}': {result.get('status')}",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="info",
        commit=True,
    )
    return jsonify({"integration": result})


@integrations_bp.post("/configure")
@require_auth(allowed_roles=("admin",))
def configure_integrations():
    """Write-only update of external API credentials in backend/.env and runtime config (Admin only)."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required."}), 400
    proposed_ingest_token = sanitize_text(data.get("INGEST_API_TOKEN"), 512)
    if proposed_ingest_token and len(proposed_ingest_token) < 32:
        return jsonify({"error": "Machine ingestion tokens must be at least 32 characters long."}), 400
    updated_keys = []

    for key in sorted(ALLOWED_INTEGRATION_KEYS):
        if key not in data:
            continue
        raw_val = data.get(key)
        if raw_val is None:
            continue
        val = sanitize_text(raw_val, 512)
        if not val:
            continue

        current_app.config[key] = val
        os.environ[key] = val
        if not current_app.config.get("TESTING"):
            if not ENV_PATH.exists():
                ENV_PATH.touch()
            set_key(str(ENV_PATH), key, val, quote_mode="auto")
        updated_keys.append(key)

    if not updated_keys:
        return jsonify({"error": "Enter at least one non-empty API key or token to save."}), 400

    record_audit(
        event_type="CONFIG_CHANGE",
        description=f"Admin '{g.current_user.username}' updated API integration credentials ({', '.join(updated_keys)}).",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="success",
        metadata={"updated_keys": updated_keys},
        commit=True,
    )

    return jsonify({
        "message": f"Saved {len(updated_keys)} credential(s) on the server in backend/.env.",
        "updated_keys": updated_keys,
        "integrations": get_all_integrations_status(live_probe=False),
    })
