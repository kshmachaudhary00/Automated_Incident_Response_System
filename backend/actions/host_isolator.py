"""Safe Host Isolation and Restoration action executor (simulation by default)."""

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from flask import current_app
from database import db
from models.host import Host
from utils.validators import is_valid_hostname, is_valid_ip


def execute_host_isolation(
    target_host: str,
    incident_id: Optional[int] = None,
    is_approved: bool = False,
) -> Dict[str, Any]:
    """
    Isolate a host in simulation mode (default) or authorized real mode.
    Requires explicit administrator approval and valid hostname/IP.
    """
    target_host = (target_host or "").strip()
    if not (is_valid_hostname(target_host) or is_valid_ip(target_host)):
        return {
            "success": False,
            "mode": "simulation",
            "details": f"Rejected host isolation: invalid host identifier '{target_host}'.",
        }

    if not is_approved:
        return {
            "success": False,
            "mode": current_app.config.get("RESPONSE_MODE", "simulation"),
            "details": "Host isolation requires explicit administrator approval.",
        }

    mode = current_app.config.get("RESPONSE_MODE", "simulation")
    if mode not in ("simulation", "real"):
        mode = "simulation"

    host = Host.query.filter(
        (Host.hostname == target_host) | (Host.ip_address == target_host)
    ).first()

    if not host:
        host = Host(
            hostname=target_host if is_valid_hostname(target_host) else f"host-{target_host.replace('.', '-')}",
            ip_address=target_host if is_valid_ip(target_host) else "10.0.99.99",
            os_type="Managed Endpoint",
            department="Discovered",
            criticality="High",
            isolation_status="normal",
        )
        db.session.add(host)

    now = datetime.now(timezone.utc)
    if mode == "real":
        # Safe boundary: without an external EDR API configured, never run destructive OS commands
        return {
            "success": False,
            "mode": "real",
            "details": "Real host isolation requires an authorized EDR/NAC integration endpoint; switch RESPONSE_MODE=simulation for safe demonstration.",
        }

    host.isolation_status = "isolated_simulated"
    host.last_incident_id = incident_id
    host.isolated_at = now
    db.session.flush()

    return {
        "success": True,
        "mode": "simulation",
        "host_id": host.id,
        "details": f"[SIMULATION] Host '{host.hostname}' ({host.ip_address}) marked isolated in AIRS virtual containment state. No real host network interface was modified.",
    }


def restore_host(target_host: str) -> Dict[str, Any]:
    """Restore a simulated or isolated host back to normal connectivity state."""
    target_host = (target_host or "").strip()
    host = Host.query.filter(
        (Host.hostname == target_host) | (Host.ip_address == target_host)
    ).first()
    if not host:
        return {"success": False, "details": f"Host '{target_host}' not found."}

    if host.isolation_status == "normal":
        return {"success": False, "details": f"Host '{host.hostname}' is already in normal state."}

    host.isolation_status = "normal"
    host.restored_at = datetime.now(timezone.utc)
    db.session.flush()
    return {
        "success": True,
        "details": f"[SIMULATION] Host '{host.hostname}' restored to normal network status.",
    }
