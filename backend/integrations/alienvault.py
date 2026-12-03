"""AlienVault OTX API v1 integration client."""

import hashlib
import ipaddress
from typing import Any, Dict
from urllib.parse import quote
import requests
from flask import current_app
from utils.validators import is_public_ip, is_valid_ip, is_valid_url


OTX_IPV4_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
OTX_IPV6_URL = "https://otx.alienvault.com/api/v1/indicators/IPv6/{ip}/general"
OTX_URL_ENDPOINT = "https://otx.alienvault.com/api/v1/indicators/url/{url}/general"


def _demo_otx_result(indicator: str, indicator_type: str) -> Dict[str, Any]:
    digest = int(hashlib.sha256(indicator.encode("utf-8")).hexdigest()[:4], 16)
    if indicator_type == "ip" and not is_public_ip(indicator):
        pulses = 0
    elif indicator in ("185.220.101.47", "45.155.205.92"):
        pulses = 14
    else:
        pulses = digest % 9

    return {
        "provider": "alienvault",
        "indicator": indicator,
        "indicator_type": indicator_type,
        "is_demo_mode": True,
        "status": "demo",
        "pulse_count": pulses,
        "country_code": "DEMO",
        "threat_summary": f"[DEMO MODE] Simulated AlienVault OTX: {pulses} threat pulses associated. Add OTX_API_KEY for live lookup.",
        "raw_response": {"demo": True, "indicator": indicator, "pulse_info": {"count": pulses}},
        "error_message": None,
    }


def _query_otx(endpoint: str, indicator: str, indicator_type: str) -> Dict[str, Any]:
    api_key = current_app.config.get("OTX_API_KEY", "").strip()
    if not api_key:
        return _demo_otx_result(indicator, indicator_type)

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    headers = {
        "X-OTX-API-KEY": api_key,
        "Accept": "application/json",
    }

    try:
        resp = requests.get(endpoint, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {
                "provider": "alienvault",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "is_demo_mode": False,
                "status": "unavailable",
                "error_message": "AlienVault OTX rate limit exceeded (HTTP 429).",
                "threat_summary": "AlienVault OTX rate limit reached.",
                "raw_response": {},
            }
        if resp.status_code in (401, 403):
            return {
                "provider": "alienvault",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "is_demo_mode": False,
                "status": "error",
                "error_message": f"AlienVault OTX authentication failed (HTTP {resp.status_code}).",
                "threat_summary": "AlienVault OTX authentication failed. Verify OTX_API_KEY.",
                "raw_response": {},
            }
        resp.raise_for_status()
        payload = resp.json()
        pulse_count = int(payload.get("pulse_info", {}).get("count", 0))
        cc = payload.get("country_code")

        return {
            "provider": "alienvault",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "success",
            "pulse_count": pulse_count,
            "country_code": cc,
            "threat_summary": f"AlienVault OTX: {pulse_count} threat intelligence pulses found.",
            "raw_response": payload,
            "error_message": None,
        }
    except requests.Timeout:
        return {
            "provider": "alienvault",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "unavailable",
            "error_message": "AlienVault OTX request timed out.",
            "threat_summary": "AlienVault OTX timed out.",
            "raw_response": {},
        }
    except (requests.RequestException, ValueError) as exc:
        return {
            "provider": "alienvault",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "error",
            "error_message": f"AlienVault OTX error: {exc}",
            "threat_summary": f"AlienVault OTX lookup error: {exc}",
            "raw_response": {},
        }


def check_indicator(indicator: str, indicator_type: str = "ip") -> Dict[str, Any]:
    """Query AlienVault OTX for an IPv4/IPv6 or URL indicator."""
    if indicator_type == "ip":
        if not is_valid_ip(indicator):
            return {
                "provider": "alienvault",
                "indicator": indicator,
                "indicator_type": "ip",
                "is_demo_mode": False,
                "status": "error",
                "error_message": "Invalid IP address format.",
                "threat_summary": "AlienVault OTX skipped: invalid IP.",
                "raw_response": {},
            }
        ip_obj = ipaddress.ip_address(indicator.strip())
        endpoint = OTX_IPV6_URL.format(ip=indicator) if ip_obj.version == 6 else OTX_IPV4_URL.format(ip=indicator)
        return _query_otx(endpoint, indicator, "ip")

    if not is_valid_url(indicator):
        return {
            "provider": "alienvault",
            "indicator": indicator,
            "indicator_type": "url",
            "is_demo_mode": False,
            "status": "error",
            "error_message": "Invalid URL format.",
            "threat_summary": "AlienVault OTX skipped: invalid URL.",
            "raw_response": {},
        }
    return _query_otx(OTX_URL_ENDPOINT.format(url=quote(indicator, safe="")), indicator, "url")


def check_connection() -> Dict[str, Any]:
    """Return AlienVault OTX integration status."""
    api_key = current_app.config.get("OTX_API_KEY", "").strip()
    if not api_key:
        return {
            "provider": "alienvault",
            "name": "AlienVault OTX",
            "configured": False,
            "mode": "demo",
            "status": "Demo Mode (No API Key)",
            "endpoint": "https://otx.alienvault.com/api/v1/",
        }
    res = check_indicator("8.8.8.8", "ip")
    return {
        "provider": "alienvault",
        "name": "AlienVault OTX",
        "configured": True,
        "mode": "live",
        "status": "Connected" if res["status"] == "success" else f"Error: {res.get('error_message')}",
        "endpoint": "https://otx.alienvault.com/api/v1/",
    }
