"""Optional Gmail API integration client for administrator email notifications."""

import base64
from email.message import EmailMessage
from typing import Any, Dict
import requests
from flask import current_app


GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"


def send_email(subject: str, body: str) -> Dict[str, Any]:
    """Send an email via Gmail REST API when OAuth access token and addresses are configured."""
    token = current_app.config.get("GMAIL_ACCESS_TOKEN", "").strip()
    sender = current_app.config.get("GMAIL_SENDER_EMAIL", "").strip()
    recipient = current_app.config.get("GMAIL_RECIPIENT_EMAIL", "").strip()

    if not token or not sender or not recipient:
        return {
            "channel": "gmail",
            "status": "skipped",
            "is_demo_mode": True,
            "error_message": None,
            "detail": "Optional Gmail API not configured.",
        }

    msg = EmailMessage()
    msg["To"] = recipient
    msg["From"] = sender
    msg["Subject"] = subject
    msg.set_content(body)
    raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("utf-8")

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    try:
        resp = requests.post(
            GMAIL_SEND_URL,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={"raw": raw_b64},
            timeout=timeout,
        )
        if not resp.ok:
            return {
                "channel": "gmail",
                "status": "failed",
                "is_demo_mode": False,
                "error_message": f"Gmail API HTTP {resp.status_code}: {resp.text[:200]}",
            }
        return {
            "channel": "gmail",
            "status": "sent",
            "is_demo_mode": False,
            "error_message": None,
        }
    except requests.RequestException as exc:
        return {
            "channel": "gmail",
            "status": "failed",
            "is_demo_mode": False,
            "error_message": f"Gmail API error: {exc}",
        }


def check_connection() -> Dict[str, Any]:
    """Return Gmail API optional integration status."""
    token = current_app.config.get("GMAIL_ACCESS_TOKEN", "").strip()
    sender = current_app.config.get("GMAIL_SENDER_EMAIL", "").strip()
    recipient = current_app.config.get("GMAIL_RECIPIENT_EMAIL", "").strip()
    configured = bool(token and sender and recipient)
    return {
        "provider": "gmail",
        "name": "Gmail API (Optional)",
        "configured": configured,
        "mode": "live" if configured else "optional_disabled",
        "status": "Configured" if configured else "Optional / Not Configured",
        "endpoint": GMAIL_SEND_URL,
    }
