"""Normalize raw security logs, archive them, and promote recognized events to alerts."""

import ipaddress
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from flask import current_app
from database import db
from models import LogEvent
from utils.validators import is_valid_hostname, sanitize_text


IP_TOKEN_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:.]{3,45})(?![0-9A-Fa-f:.])")
MAX_LOG_LINE_LENGTH = 16000
SOURCE_PATTERNS = (
    re.compile(r"(?:from|src(?:_ip)?|source(?:_ip)?|client(?:_ip)?|remote_addr|ip)[\s=:]+[\[\"']?([0-9A-Fa-f:.]{3,45})", re.I),
    re.compile(r"[\[\(]([0-9]{1,3}(?:\.[0-9]{1,3}){3})[\]\)]"),
)
SYSLOG_HOST_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?:\d+\s+)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,252})\s+"
)
_prune_lock = threading.Lock()
_prune_counter = 0


def _valid_ip(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().strip("[]()'\";,.")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _nested_values(data: Any, names: set) -> list:
    found = []
    if isinstance(data, dict):
        for key, value in data.items():
            normalized = str(key).lower()
            if normalized in names and isinstance(value, (str, int, float)):
                found.append(str(value))
            found.extend(_nested_values(value, names))
    elif isinstance(data, list):
        for value in data[:50]:
            found.extend(_nested_values(value, names))
    return found


def _parse_json_line(line: str) -> Optional[Dict[str, Any]]:
    try:
        parsed = json.loads(line)
        return parsed if isinstance(parsed, dict) else None
    except (TypeError, ValueError):
        return None


def _extract_ip(line: str, data: Optional[Dict[str, Any]]) -> Optional[str]:
    if data:
        candidates = _nested_values(data, {
            "source_ip", "src_ip", "client_ip", "remote_addr", "ip_address", "ip",
            "ipaddress", "sourcenetworkaddress", "remoteip", "srcip", "src_addr", "sourceaddress",
        })
        for candidate in candidates:
            value = _valid_ip(candidate)
            if value:
                return value
    for pattern in SOURCE_PATTERNS:
        match = pattern.search(line)
        if match:
            value = _valid_ip(match.group(1))
            if value:
                return value
    for candidate in IP_TOKEN_RE.findall(line):
        value = _valid_ip(candidate)
        if value:
            return value
    return None


def _extract_host(data: Optional[Dict[str, Any]]) -> Optional[str]:
    if not data:
        return None
    for candidate in _nested_values(data, {"hostname", "host_name", "computer", "device_name", "host"}):
        if candidate and len(candidate) <= 253 and (is_valid_hostname(candidate) or _valid_ip(candidate)):
            return sanitize_text(candidate, 253)
    return None


def _extract_syslog_host(line: str) -> Optional[str]:
    match = SYSLOG_HOST_RE.search(line)
    candidate = match.group(1) if match else ""
    return candidate if candidate and is_valid_hostname(candidate) else None


def _detect_event(line: str, data: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    text = line.lower()
    event_labels = " ".join(_nested_values(data or {}, {
        "event_type", "event_name", "signature", "category", "rule_name", "threat_name",
    })).lower()
    text = f"{text} {event_labels}"

    if any(term in text for term in ("brute force", "bruteforce", "password spray", "credential stuffing")):
        alert_type = "Brute force attack"
    elif any(term in text for term in ("failed password", "authentication failure", "login failed", "logon failure", "4625")):
        alert_type = "Multiple failed login attempts"
    elif any(term in text for term in ("malware", "trojan", "ransomware", "command-and-control", "c2 beacon")):
        alert_type = "Malware detection"
    elif any(term in text for term in ("port scan", "portscan", "nmap", "syn scan", "network scan")):
        alert_type = "Port scanning"
    elif any(term in text for term in ("unauthorized", "privilege escalation", "access denied", "permission denied")):
        alert_type = "Unauthorized access"
    elif any(term in text for term in ("suspicious ip", "threat indicator", "ioc match", "known malicious")):
        alert_type = "Suspicious IP connection"
    else:
        return None

    count = 0
    if data:
        for raw_count in _nested_values(data, {"failed_attempts", "attempt_count", "event_count", "count"}):
            try:
                count = max(count, min(100000, int(raw_count)))
            except (TypeError, ValueError):
                continue
    count_match = re.search(r"\b(\d{1,5})\s+(?:failed|invalid)\s+(?:password|login|authentication|attempt)", line, re.I)
    if count_match:
        count = max(count, int(count_match.group(1)))
    if alert_type in {"Brute force attack", "Multiple failed login attempts"}:
        count = max(1, count or (10 if alert_type == "Brute force attack" else 1))
        if alert_type == "Multiple failed login attempts" and any(term in text for term in ("repeated", "multiple failures", "password spray")):
            count = max(count, 6)
    return {"alert_type": alert_type, "failed_attempts": count}


def parse_security_log(line: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Return (normalized alert payload, parsed JSON) for recognizable security events."""
    raw = sanitize_text(line, MAX_LOG_LINE_LENGTH)
    if not raw:
        return None, None
    data = _parse_json_line(raw)
    source_ip = _extract_ip(raw, data)
    detected = _detect_event(raw, data)
    if not source_ip or not detected:
        return None, data
    destination_ip = None
    if data:
        for candidate in _nested_values(data, {"destination_ip", "dest_ip", "server_ip", "dstip", "dst_addr", "destinationaddress"}):
            destination_ip = _valid_ip(candidate)
            if destination_ip:
                break
    host = _extract_host(data) or _extract_syslog_host(raw)
    timestamp = None
    severity = None
    if data:
        for value in _nested_values(data, {"timestamp", "@timestamp", "event_timestamp", "eventtime", "datetime"}):
            try:
                timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
        levels = _nested_values(data, {"severity", "level", "priority"})
        if levels:
            severity = sanitize_text(levels[0], 24)
    return {
        "alert_type": detected["alert_type"],
        "source_ip": source_ip,
        "destination_ip": destination_ip or "",
        "target_host": host or "",
        "description": f"[Log Ingestion] {raw[:1800]}",
        "source": "Log Ingestion",
        "failed_attempts": detected["failed_attempts"],
        "event_timestamp": timestamp,
        "severity": severity,
        "raw_payload": {"log_line": raw, "parsed_event": data or {}},
    }, data


def archive_log_line(
    line: str,
    source: str,
    source_host: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
) -> Dict[str, Any]:
    """Archive every received line and run the alert pipeline for recognized events."""
    from engine.automation_engine import process_incoming_alert

    raw = sanitize_text(line, MAX_LOG_LINE_LENGTH)
    alert_payload, parsed = parse_security_log(raw)
    source_ip = _extract_ip(raw, parsed)
    host = _extract_host(parsed) or _extract_syslog_host(raw) or (sanitize_text(source_host, 253) if source_host else None)
    event = LogEvent(
        source=sanitize_text(source, 64) or "Log Ingestion",
        source_host=host,
        source_ip=source_ip,
        event_timestamp=alert_payload.get("event_timestamp") if alert_payload else None,
        severity=alert_payload.get("severity") if alert_payload else None,
        message=raw,
        payload=payload or parsed or {},
        is_security_event=bool(alert_payload),
    )
    db.session.add(event)
    db.session.flush()
    # Commit the raw record before enrichment and classification so a temporary
    # provider or rule-pipeline failure cannot discard the received evidence.
    db.session.commit()
    if alert_payload:
        try:
            result = process_incoming_alert(alert_payload, actor_id=actor_id, actor_name=actor_name)
            if result.get("valid"):
                event.alert_id = result["alert"]["id"]
                db.session.commit()
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Raw log was archived, but alert processing failed.")
            event = db.session.get(LogEvent, event.id)
            result = {"valid": False, "errors": ["Raw event archived; alert processing failed."]}
        _prune_expired_logs()
        return {"log": event.to_dict(), "alert_result": result}
    _prune_expired_logs()
    return {"log": event.to_dict(), "alert_result": None}


def _prune_expired_logs() -> None:
    """Apply configured retention periodically so sustained intake stays bounded."""
    global _prune_counter
    with _prune_lock:
        _prune_counter += 1
        if _prune_counter % 100:
            return
    days = max(1, int(current_app.config.get("LOG_RETENTION_DAYS", 30)))
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        LogEvent.query.filter(LogEvent.received_at < cutoff).delete(synchronize_session=False)
        db.session.commit()
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Log retention cleanup failed; intake remains available.")
