"""Telegram Bot API integration client for real-time SOC notifications."""

from typing import Any, Dict
import requests
from flask import current_app


TELEGRAM_API_BASE = "https://api.telegram.org/bot{token}/{method}"


def send_message(text: str) -> Dict[str, Any]:
    """Send a Telegram alert message via Bot API sendMessage endpoint."""
    token = current_app.config.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = current_app.config.get("TELEGRAM_CHAT_ID", "").strip()

    if not token or not chat_id:
        return {
            "channel": "telegram",
            "status": "simulated",
            "is_demo_mode": True,
            "error_message": None,
            "detail": "Telegram credentials not configured; notification logged in simulation mode.",
        }

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    url = TELEGRAM_API_BASE.format(token=token, method="sendMessage")

    try:
        resp = requests.post(
            url,
            json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=timeout,
        )
        if resp.status_code == 429:
            return {
                "channel": "telegram",
                "status": "failed",
                "is_demo_mode": False,
                "error_message": "Telegram rate limit exceeded (HTTP 429).",
            }
        data = resp.json() if resp.content else {}
        if not resp.ok or not data.get("ok"):
            return {
                "channel": "telegram",
                "status": "failed",
                "is_demo_mode": False,
                "error_message": data.get("description") or f"Telegram API HTTP {resp.status_code}",
            }
        return {
            "channel": "telegram",
            "status": "sent",
            "is_demo_mode": False,
            "error_message": None,
            "message_id": data.get("result", {}).get("message_id"),
        }
    except requests.Timeout:
        return {
            "channel": "telegram",
            "status": "failed",
            "is_demo_mode": False,
            "error_message": "Telegram Bot API timed out.",
        }
    except (requests.RequestException, ValueError) as exc:
        return {
            "channel": "telegram",
            "status": "failed",
            "is_demo_mode": False,
            "error_message": f"Telegram error: {exc}",
        }


def check_connection() -> Dict[str, Any]:
    """Check Telegram Bot API connectivity using /getMe."""
    token = current_app.config.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = current_app.config.get("TELEGRAM_CHAT_ID", "").strip()

    if not token or not chat_id:
        return {
            "provider": "telegram",
            "name": "Telegram Bot API",
            "configured": False,
            "mode": "demo",
            "status": "Simulation Mode (Token/Chat ID not set)",
            "endpoint": "https://api.telegram.org/bot<token>/sendMessage",
        }

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    url = TELEGRAM_API_BASE.format(token=token, method="getMe")
    try:
        resp = requests.get(url, timeout=timeout)
        data = resp.json() if resp.content else {}
        ok = resp.ok and data.get("ok")
        bot_name = data.get("result", {}).get("username", "unknown")
        return {
            "provider": "telegram",
            "name": "Telegram Bot API",
            "configured": True,
            "mode": "live",
            "status": f"Connected (@{bot_name})" if ok else f"Error: {data.get('description', resp.status_code)}",
            "endpoint": "https://api.telegram.org/bot<token>/sendMessage",
        }
    except requests.RequestException as exc:
        return {
            "provider": "telegram",
            "name": "Telegram Bot API",
            "configured": True,
            "mode": "live",
            "status": f"Unavailable: {exc}",
            "endpoint": "https://api.telegram.org/bot<token>/sendMessage",
        }
