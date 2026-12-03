"""Notification dispatch service for Telegram Bot API and optional Gmail API."""

from datetime import datetime, timezone
from html import escape
from typing import Any, Dict, List, Optional

from database import db
from integrations import gmail, telegram
from models.notification import Notification
from services.audit_service import record_audit


def dispatch_security_notification(
    event_type: str,
    severity: str,
    source_ip: str,
    action_taken: str,
    alert_id: Optional[int] = None,
    alert_code: Optional[str] = None,
    incident_id: Optional[int] = None,
    incident_code: Optional[str] = None,
    extra_note: Optional[str] = None,
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
    commit: bool = True,
) -> List[Dict[str, Any]]:
    """Send structured security notifications to Telegram and optionally Gmail."""
    timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    tg_lines = [
        f"<b>[AIRS SECURITY NOTIFICATION]</b>",
        f"<b>Event:</b> {escape(event_type)}",
        f"<b>Severity:</b> {escape(severity or 'N/A')}",
        f"<b>Alert ID:</b> {escape(alert_code or str(alert_id or 'N/A'))}",
        f"<b>Incident ID:</b> {escape(incident_code or str(incident_id or 'N/A'))}",
        f"<b>Source IP:</b> <code>{escape(source_ip or 'N/A')}</code>",
        f"<b>Action:</b> {escape(action_taken)}",
        f"<b>Timestamp:</b> {timestamp_str}",
    ]
    if extra_note:
        tg_lines.append(f"<b>Details:</b> {escape(extra_note)}")
    tg_message = "\n".join(tg_lines)

    plain_summary = (
        f"[{event_type}] Severity={severity} | Alert={alert_code or alert_id or 'N/A'} | "
        f"Incident={incident_code or incident_id or 'N/A'} | IP={source_ip or 'N/A'} | "
        f"Action={action_taken} | Time={timestamp_str}"
    )

    results: List[Dict[str, Any]] = []

    # 1. Telegram notification
    tg_res = telegram.send_message(tg_message)
    tg_notif = Notification(
        channel="telegram",
        event_type=event_type,
        alert_id=alert_id,
        incident_id=incident_id,
        severity=severity,
        source_ip=source_ip,
        action_taken=action_taken,
        message=plain_summary,
        status=tg_res["status"],
        error_message=tg_res.get("error_message"),
    )
    db.session.add(tg_notif)
    db.session.flush()
    results.append(tg_notif.to_dict())

    record_audit(
        event_type="NOTIFICATION_DISPATCH",
        description=f"Telegram notification ({event_type}) status: {tg_res['status']}.",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert_id,
        incident_id=incident_id,
        action_status="failure" if tg_res["status"] == "failed" else "success",
        metadata={"channel": "telegram", "status": tg_res["status"], "error": tg_res.get("error_message")},
    )

    # 2. Optional Gmail notification (only recorded if configured or attempted)
    gmail_res = gmail.send_email(
        subject=f"[AIRS {severity}] {event_type} - {incident_code or alert_code or source_ip}",
        body=plain_summary + (f"\n\nDetails: {extra_note}" if extra_note else ""),
    )
    if gmail_res["status"] != "skipped":
        gm_notif = Notification(
            channel="gmail",
            event_type=event_type,
            alert_id=alert_id,
            incident_id=incident_id,
            severity=severity,
            source_ip=source_ip,
            action_taken=action_taken,
            message=plain_summary,
            status=gmail_res["status"],
            error_message=gmail_res.get("error_message"),
        )
        db.session.add(gm_notif)
        db.session.flush()
        results.append(gm_notif.to_dict())

    if commit:
        db.session.commit()

    return results
