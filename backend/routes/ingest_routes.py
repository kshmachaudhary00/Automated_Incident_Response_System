"""Shared-token machine intake endpoints for alerts and raw log batches."""

import hmac
import json
from functools import wraps

from flask import Blueprint, current_app, jsonify, request

from database import db
from engine.automation_engine import process_incoming_alert
from services.log_ingestion_service import archive_log_line


ingest_bp = Blueprint("machine_ingest", __name__, url_prefix="/api/ingest")
MAX_BATCH_ITEMS = 50


def require_ingest_token(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        expected = current_app.config.get("INGEST_API_TOKEN", "")
        if not expected or (len(expected) < 32 and not current_app.config.get("TESTING")):
            return jsonify({"error": "Machine ingestion is disabled. Configure an INGEST_API_TOKEN of at least 32 characters."}), 503
        supplied = request.headers.get("X-AIRS-INGEST-TOKEN", "")
        if not supplied or not hmac.compare_digest(supplied, expected):
            return jsonify({"error": "Invalid or missing X-AIRS-INGEST-TOKEN."}), 401
        return fn(*args, **kwargs)
    return wrapper


@ingest_bp.post("/alerts")
@require_ingest_token
def ingest_alerts():
    """Ingest one alert or an array of alerts from EDR, SIEM, or custom agents."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object required."}), 400
    items = body.get("alerts") if isinstance(body.get("alerts"), list) else [body]
    if not items or len(items) > MAX_BATCH_ITEMS:
        return jsonify({"error": f"Provide between 1 and {MAX_BATCH_ITEMS} alerts."}), 400

    results = []
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            results.append({"index": index, "valid": False, "errors": ["Each alert must be a JSON object."]})
            continue
        payload = dict(item)
        source_product = payload.pop("source_product", None)
        payload["source"] = "REST API"
        raw_payload = dict(payload.get("raw_payload") or {}) if isinstance(payload.get("raw_payload"), dict) else {}
        if source_product:
            raw_payload["source_product"] = str(source_product)[:120]
        payload["raw_payload"] = raw_payload
        try:
            result = process_incoming_alert(payload, actor_name="Ingestion API")
            results.append({"index": index, **result})
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Machine alert ingestion failed for batch item %s", index)
            results.append({"index": index, "valid": False, "errors": ["Pipeline processing failed; the event was not accepted."]})

    accepted = sum(1 for item in results if item.get("valid"))
    return jsonify({
        "received_count": len(items),
        "accepted_count": accepted,
        "rejected_count": len(items) - accepted,
        "results": results,
    }), 201 if accepted else 400


@ingest_bp.post("/logs")
@require_ingest_token
def ingest_logs():
    """Archive newline-delimited or array-based logs; promote detected threats to alerts."""
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object required."}), 400
    events = body.get("events")
    if isinstance(events, list):
        lines = events[:MAX_BATCH_ITEMS]
        if len(events) > MAX_BATCH_ITEMS:
            return jsonify({"error": f"Maximum batch size is {MAX_BATCH_ITEMS} log events."}), 413
    elif isinstance(body.get("logs"), str):
        lines = [line for line in body["logs"].splitlines() if line.strip()]
        if len(lines) > MAX_BATCH_ITEMS:
            return jsonify({"error": f"Maximum batch size is {MAX_BATCH_ITEMS} log events."}), 413
    else:
        return jsonify({"error": "Provide 'logs' text or an 'events' array."}), 400
    if not lines:
        return jsonify({"error": "No non-empty log events were provided."}), 400

    archived = []
    for index, entry in enumerate(lines, start=1):
        if isinstance(entry, dict):
            message = entry.get("message") or entry.get("log") or json.dumps(entry, ensure_ascii=False)
            source_host = entry.get("host") or entry.get("hostname")
            payload = entry
        else:
            message = entry
            source_host = body.get("host")
            payload = None
        try:
            archived.append(archive_log_line(
                line=str(message),
                source="HTTP Webhook",
                source_host=str(source_host)[:253] if source_host else None,
                payload=payload,
                actor_name="Ingestion API",
            ))
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Machine log ingestion failed for batch item %s", index)
            archived.append({"error": "Log event could not be archived."})

    promoted = sum(1 for item in archived if item.get("alert_result", {}).get("valid"))
    processing_errors = sum(
        1 for item in archived
        if item.get("alert_result") is not None and not item.get("alert_result", {}).get("valid")
    )
    ignored = sum(1 for item in archived if item.get("alert_result") is None)
    failed = sum(1 for item in archived if "error" in item)
    return jsonify({
        "received_count": len(lines),
        "archived_count": len(lines) - failed,
        "security_event_count": sum(1 for item in archived if item.get("log", {}).get("is_security_event")),
        "security_alert_count": promoted,
        "processing_error_count": processing_errors + failed,
        "ignored_as_non_security": ignored,
        "results": archived,
    }), 201 if len(lines) > failed else 500
