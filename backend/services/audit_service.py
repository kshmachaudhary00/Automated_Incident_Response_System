"""Append-only audit logging service for AIRS."""

import uuid
from typing import Any, Dict, Optional

from database import db
from models.audit_log import AuditLog


def record_audit(
    event_type: str,
    description: str,
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
    alert_id: Optional[int] = None,
    incident_id: Optional[int] = None,
    action_status: str = "info",
    metadata: Optional[Dict[str, Any]] = None,
    commit: bool = False,
) -> AuditLog:
    """Create and persist an append-only audit log entry."""
    log_entry = AuditLog(
        log_code=f"LOG-{uuid.uuid4().hex[:8].upper()}",
        actor_id=actor_id,
        actor_name=actor_name or "SYSTEM",
        event_type=event_type,
        description=description,
        alert_id=alert_id,
        incident_id=incident_id,
        action_status=action_status,
        metadata_json=metadata or {},
    )
    db.session.add(log_entry)
    if commit:
        db.session.commit()
    return log_entry
