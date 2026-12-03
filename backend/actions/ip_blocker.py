"""Safe IP blocking and unblocking action executor (simulation by default)."""

from datetime import datetime, timedelta, timezone
import platform
import subprocess
from typing import Any, Dict, Optional

from flask import current_app
from database import db
from models.blocked_ip import BlockedIP
from utils.validators import is_public_ip, is_valid_ip


def execute_ip_block(
    ip_address: str,
    reason: str,
    incident_id: Optional[int] = None,
    response_action_id: Optional[int] = None,
    actor_id: Optional[int] = None,
    duration_minutes: int = 360,
    is_approved: bool = False,
) -> Dict[str, Any]:
    """
    Block an IP address in simulation mode (default) or authorized real mode.
    Never executes OS commands from unvalidated inputs or without explicit admin approval.
    """
    ip_address = (ip_address or "").strip()
    if not is_valid_ip(ip_address):
        return {
            "success": False,
            "mode": "simulation",
            "details": f"Rejected IP block: '{ip_address}' is not a valid IP address.",
        }

    mode = current_app.config.get("RESPONSE_MODE", "simulation")
    if mode not in ("simulation", "real"):
        mode = "simulation"

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=max(5, int(duration_minutes or 360)))

    if mode == "real":
        if not is_approved:
            return {
                "success": False,
                "mode": "real",
                "details": "Real IP blocking requires explicit administrator approval.",
            }
        if not is_public_ip(ip_address):
            return {
                "success": False,
                "mode": "real",
                "details": f"Safety guard blocked real firewall rule on non-public IP {ip_address}.",
            }
        try:
            system_os = platform.system().lower()
            if system_os == "windows":
                rule_name = f"AIRS_BLOCK_{ip_address.replace(':', '_')}"
                cmd = [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=in",
                    "action=block",
                    f"remoteip={ip_address}",
                ]
            else:
                cmd = ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
            if proc.returncode != 0:
                return {
                    "success": False,
                    "mode": "real",
                    "details": f"OS firewall command failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
                }
            exec_msg = f"[REAL EXECUTION] Applied OS firewall block rule for {ip_address}."
        except Exception as exc:
            return {
                "success": False,
                "mode": "real",
                "details": f"Real IP block execution error: {exc}",
            }
    else:
        exec_msg = (
            f"[SIMULATION] Virtual firewall block recorded for {ip_address} "
            f"(expires {expires_at.strftime('%Y-%m-%d %H:%M UTC')}). No OS firewall rules were modified."
        )

    existing = BlockedIP.query.filter_by(ip_address=ip_address, status="active").first()
    if existing:
        existing.reason = reason
        existing.incident_id = incident_id or existing.incident_id
        existing.response_action_id = response_action_id or existing.response_action_id
        existing.mode = mode
        existing.expires_at = expires_at
        blocked_rec = existing
    else:
        blocked_rec = BlockedIP(
            ip_address=ip_address,
            reason=reason,
            incident_id=incident_id,
            response_action_id=response_action_id,
            mode=mode,
            status="active",
            blocked_by=actor_id,
            blocked_at=now,
            expires_at=expires_at,
        )
        db.session.add(blocked_rec)

    db.session.flush()
    return {
        "success": True,
        "mode": mode,
        "blocked_ip_id": blocked_rec.id,
        "details": exec_msg,
    }


def unblock_ip(ip_address: str, actor_id: Optional[int] = None) -> Dict[str, Any]:
    """Safely roll back an active simulated or real IP block."""
    ip_address = (ip_address or "").strip()
    if not is_valid_ip(ip_address):
        return {"success": False, "details": "Invalid IP address."}

    active_records = BlockedIP.query.filter_by(ip_address=ip_address, status="active").all()
    if not active_records:
        return {"success": False, "details": f"No active block record found for {ip_address}."}

    now = datetime.now(timezone.utc)
    rolled_modes = set()
    for rec in active_records:
        rolled_modes.add(rec.mode)
        if rec.mode == "real" and is_public_ip(ip_address):
            system_os = platform.system().lower()
            if system_os == "windows":
                rule_name = f"AIRS_BLOCK_{ip_address.replace(':', '_')}"
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
            else:
                cmd = ["iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
            if proc.returncode != 0:
                return {
                    "success": False,
                    "details": f"Failed to remove real firewall rule for {ip_address}: {proc.stderr.strip()}",
                }
        rec.status = "unblocked"
        rec.unblocked_at = now
        rec.unblocked_by = actor_id

    db.session.flush()
    mode_label = "REAL" if "real" in rolled_modes else "SIMULATION"
    return {
        "success": True,
        "details": f"[{mode_label}] Unblocked IP {ip_address} safely.",
    }
