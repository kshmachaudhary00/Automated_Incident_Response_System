"""Input validation and sanitization helpers for AIRS."""

import ipaddress
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

VALID_ALERT_TYPES = {
    "Multiple failed login attempts",
    "Suspicious IP connection",
    "Port scanning",
    "Unauthorized access",
    "Malware detection",
    "Brute force attack",
}

VALID_ALERT_SOURCES = {
    "Simulated",
    "Manual",
    "REST API",
    "Log Ingestion",
}

VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}

VALID_INCIDENT_STATUSES = {
    "Open",
    "Investigating",
    "Pending Approval",
    "Responding",
    "Resolved",
    "Closed",
}

HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    if not value or not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    """Return True if value is a globally routable IP address."""
    if not is_valid_ip(value):
        return False
    ip_obj = ipaddress.ip_address(value.strip())
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    )


def is_valid_hostname(value: str) -> bool:
    """Validate hostname strictly to prevent command injection."""
    if not value or not isinstance(value, str):
        return False
    cleaned = value.strip()
    return bool(HOSTNAME_REGEX.match(cleaned))


def is_valid_url(value: str) -> bool:
    """Validate HTTP/HTTPS URL format."""
    if not value or not isinstance(value, str):
        return False
    try:
        parsed = urlparse(value.strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def sanitize_text(value: Any, max_length: int = 1000) -> str:
    """Normalize string input by removing control characters and clamping length."""
    if value is None:
        return ""
    text = str(value).strip()
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text[:max_length]


def validate_alert_payload(payload: Dict[str, Any]) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Validate an incoming alert payload against security and schema rules.
    Returns (is_valid, errors, normalized_data).
    """
    errors: List[str] = []
    if not isinstance(payload, dict):
        return False, ["Request payload must be a JSON object."], {}

    alert_type = sanitize_text(payload.get("alert_type"), 120)
    source_ip = sanitize_text(payload.get("source_ip"), 64)
    destination_ip = sanitize_text(payload.get("destination_ip"), 64)
    target_host = sanitize_text(payload.get("target_host"), 253)
    description = sanitize_text(payload.get("description"), 2000)
    source = sanitize_text(payload.get("source") or "REST API", 64)

    if not alert_type:
        errors.append("alert_type is required.")
    elif alert_type not in VALID_ALERT_TYPES:
        errors.append(
            f"Unsupported alert_type '{alert_type}'. Allowed: {', '.join(sorted(VALID_ALERT_TYPES))}."
        )

    if not source_ip:
        errors.append("source_ip is required.")
    elif not is_valid_ip(source_ip):
        errors.append(f"Invalid source_ip '{source_ip}'. Must be a valid IPv4 or IPv6 address.")

    if destination_ip and not is_valid_ip(destination_ip):
        errors.append(f"Invalid destination_ip '{destination_ip}'. Must be a valid IPv4 or IPv6 address.")

    if target_host and not (is_valid_hostname(target_host) or is_valid_ip(target_host)):
        errors.append(f"Invalid target_host '{target_host}'. Must be a valid hostname or IP.")

    if not description or len(description) < 5:
        errors.append("description is required and must be at least 5 characters.")

    if source not in VALID_ALERT_SOURCES:
        errors.append(f"Invalid source '{source}'. Allowed: {', '.join(sorted(VALID_ALERT_SOURCES))}.")

    failed_attempts_raw = payload.get("failed_attempts", 0)
    try:
        failed_attempts = int(failed_attempts_raw)
        if failed_attempts < 0 or failed_attempts > 100000:
            errors.append("failed_attempts must be between 0 and 100000.")
    except (TypeError, ValueError):
        errors.append("failed_attempts must be an integer.")
        failed_attempts = 0

    normalized = {
        "alert_type": alert_type,
        "source_ip": source_ip,
        "destination_ip": destination_ip or None,
        "target_host": target_host or None,
        "description": description,
        "source": source,
        "failed_attempts": failed_attempts,
        "is_demo": bool(payload.get("is_demo", False)),
        "raw_payload": payload.get("raw_payload") if isinstance(payload.get("raw_payload"), dict) else {},
    }

    return len(errors) == 0, errors, normalized
