"""Verification helper for executed response actions."""

from typing import Any, Dict
from models.blocked_ip import BlockedIP
from models.host import Host
from models.response_action import ResponseAction


def verify_action(action: ResponseAction) -> Dict[str, Any]:
    """Verify post-execution containment state in the database."""
    if action.action_type == "ip_block":
        active = BlockedIP.query.filter_by(ip_address=action.target, status="active").first()
        if active:
            return {
                "verified": True,
                "message": f"Verified active {active.mode} block record (#{active.id}) for IP {action.target}.",
            }
        return {
            "verified": False,
            "message": f"Verification failed: no active block record found for {action.target}.",
        }

    if action.action_type == "host_isolation":
        host = Host.query.filter(
            (Host.hostname == action.target) | (Host.ip_address == action.target)
        ).first()
        if host and host.isolation_status != "normal":
            return {
                "verified": True,
                "message": f"Verified host '{host.hostname}' state is '{host.isolation_status}'.",
            }
        return {
            "verified": False,
            "message": f"Verification failed: host '{action.target}' is not in isolated state.",
        }

    return {"verified": False, "message": f"Unsupported action_type '{action.action_type}'."}
