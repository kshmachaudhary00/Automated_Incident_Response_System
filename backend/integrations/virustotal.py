"""VirusTotal API v3 integration client for IP addresses and URLs."""

import base64
import hashlib
from typing import Any, Dict
import requests
from flask import current_app
from utils.validators import is_public_ip, is_valid_ip, is_valid_url


VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
VT_URL_LOOKUP = "https://www.virustotal.com/api/v3/urls/{url_id}"


def _demo_vt_result(indicator: str, indicator_type: str) -> Dict[str, Any]:
    digest = int(hashlib.sha256(indicator.encode("utf-8")).hexdigest()[:4], 16)
    if indicator_type == "ip" and not is_public_ip(indicator):
        malicious, suspicious, harmless = (0, 0, 65)
    elif indicator == "185.220.101.47":
        malicious, suspicious, harmless = (11, 3, 56)
    elif indicator == "45.155.205.92":
        malicious, suspicious, harmless = (9, 4, 58)
    else:
        malicious = digest % 12
        suspicious = digest % 5
        harmless = 60 - malicious

    return {
        "provider": "virustotal",
        "indicator": indicator,
        "indicator_type": indicator_type,
        "is_demo_mode": True,
        "status": "demo",
        "malicious_count": malicious,
        "suspicious_count": suspicious,
        "harmless_count": harmless,
        "country_code": "DEMO",
        "threat_summary": f"[DEMO MODE] Simulated VirusTotal: {malicious} malicious, {suspicious} suspicious, {harmless} harmless. Add VIRUSTOTAL_API_KEY for live scan.",
        "raw_response": {
            "demo": True,
            "indicator": indicator,
            "last_analysis_stats": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
            },
        },
        "error_message": None,
    }


def _query_virustotal(url: str, indicator: str, indicator_type: str) -> Dict[str, Any]:
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return _demo_vt_result(indicator, indicator_type)

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {
                "provider": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "is_demo_mode": False,
                "status": "unavailable",
                "error_message": "VirusTotal rate limit exceeded (HTTP 429).",
                "threat_summary": "VirusTotal free-tier rate limit reached.",
                "raw_response": {},
            }
        if resp.status_code in (401, 403):
            return {
                "provider": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "is_demo_mode": False,
                "status": "error",
                "error_message": f"VirusTotal authentication failed (HTTP {resp.status_code}).",
                "threat_summary": "VirusTotal authentication failed. Verify VIRUSTOTAL_API_KEY.",
                "raw_response": {},
            }
        if resp.status_code == 404:
            return {
                "provider": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "is_demo_mode": False,
                "status": "success",
                "malicious_count": 0,
                "suspicious_count": 0,
                "harmless_count": 0,
                "threat_summary": "Indicator not currently indexed in VirusTotal.",
                "raw_response": {"status": 404},
                "error_message": None,
            }
        resp.raise_for_status()
        payload = resp.json()
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))

        return {
            "provider": "virustotal",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "success",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "country_code": attrs.get("country"),
            "threat_summary": f"VirusTotal detections: {malicious} malicious, {suspicious} suspicious, {harmless} harmless.",
            "raw_response": payload,
            "error_message": None,
        }
    except requests.Timeout:
        return {
            "provider": "virustotal",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "unavailable",
            "error_message": "VirusTotal request timed out.",
            "threat_summary": "VirusTotal timed out.",
            "raw_response": {},
        }
    except (requests.RequestException, ValueError) as exc:
        return {
            "provider": "virustotal",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_demo_mode": False,
            "status": "error",
            "error_message": f"VirusTotal error: {exc}",
            "threat_summary": f"VirusTotal lookup error: {exc}",
            "raw_response": {},
        }


def check_ip(ip_address: str) -> Dict[str, Any]:
    """Analyze an IP address using VirusTotal v3."""
    if not is_valid_ip(ip_address):
        return {
            "provider": "virustotal",
            "indicator": ip_address,
            "indicator_type": "ip",
            "is_demo_mode": False,
            "status": "error",
            "error_message": "Invalid IP address format.",
            "threat_summary": "VirusTotal skipped: invalid IP format.",
            "raw_response": {},
        }
    return _query_virustotal(VT_IP_URL.format(ip=ip_address), ip_address, "ip")


def check_url(target_url: str) -> Dict[str, Any]:
    """Analyze a URL using VirusTotal v3 base64url identifier."""
    if not is_valid_url(target_url):
        return {
            "provider": "virustotal",
            "indicator": target_url,
            "indicator_type": "url",
            "is_demo_mode": False,
            "status": "error",
            "error_message": "Invalid URL format (must begin with http:// or https://).",
            "threat_summary": "VirusTotal URL check skipped: invalid URL.",
            "raw_response": {},
        }
    url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("utf-8").strip("=")
    return _query_virustotal(VT_URL_LOOKUP.format(url_id=url_id), target_url, "url")


def check_connection() -> Dict[str, Any]:
    """Return VirusTotal integration status."""
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "provider": "virustotal",
            "name": "VirusTotal API v3",
            "configured": False,
            "mode": "demo",
            "status": "Demo Mode (No API Key)",
            "endpoint": "https://www.virustotal.com/api/v3/",
        }
    res = check_ip("8.8.8.8")
    return {
        "provider": "virustotal",
        "name": "VirusTotal API v3",
        "configured": True,
        "mode": "live",
        "status": "Connected" if res["status"] == "success" else f"Error: {res.get('error_message')}",
        "endpoint": "https://www.virustotal.com/api/v3/",
    }
