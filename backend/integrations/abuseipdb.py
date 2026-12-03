"""AbuseIPDB API v2 integration client."""

import hashlib
from typing import Any, Dict
import requests
from flask import current_app
from utils.validators import is_public_ip, is_valid_ip


ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def _demo_abuseipdb_result(ip_address: str) -> Dict[str, Any]:
    """Deterministic clearly-labeled DEMO response when API key is not configured."""
    digest = int(hashlib.sha256(ip_address.encode("utf-8")).hexdigest()[:4], 16)
    known_demo_scores = {
        "185.220.101.47": (88, "DE", "Data Center/Web Hosting/Transit", "Tor Exit Relay (Demo)"),
        "45.155.205.92": (82, "NL", "Data Center/Web Hosting/Transit", "Bulletproof Hosting (Demo)"),
        "91.240.118.172": (64, "RU", "Data Center/Web Hosting/Transit", "Scanner Network (Demo)"),
        "103.145.13.88": (55, "SG", "Commercial", "Cloud VPS (Demo)"),
        "198.51.100.77": (30, "US", "ISP/Residential", "Documentation Test Net (Demo)"),
        "203.0.113.41": (10, "US", "ISP/Residential", "Documentation Test Net (Demo)"),
    }
    if not is_public_ip(ip_address):
        score, cc, usage, isp = (0, "LOCAL", "Private/Reserved Network", "Internal RFC1918/Loopback")
    elif ip_address in known_demo_scores:
        score, cc, usage, isp = known_demo_scores[ip_address]
    else:
        score = (digest % 75) + 10
        cc = ["US", "DE", "NL", "SG", "GB", "FR"][digest % 6]
        usage = "Data Center/Web Hosting" if score >= 50 else "Fixed Line ISP"
        isp = "Demo Simulated ASN"

    return {
        "provider": "abuseipdb",
        "indicator": ip_address,
        "indicator_type": "ip",
        "is_demo_mode": True,
        "status": "demo",
        "abuse_confidence_score": score,
        "country_code": cc,
        "usage_type": usage,
        "isp": isp,
        "total_reports": max(0, score // 4),
        "threat_summary": f"[DEMO MODE] Simulated AbuseIPDB score {score}/100 ({cc}). Add ABUSEIPDB_API_KEY for live lookup.",
        "raw_response": {
            "demo": True,
            "ipAddress": ip_address,
            "abuseConfidenceScore": score,
            "countryCode": cc,
            "usageType": usage,
            "isp": isp,
        },
        "error_message": None,
    }


def check_ip(ip_address: str) -> Dict[str, Any]:
    """Query AbuseIPDB /api/v2/check for an IP address."""
    if not is_valid_ip(ip_address):
        return {
            "provider": "abuseipdb",
            "indicator": ip_address,
            "indicator_type": "ip",
            "is_demo_mode": False,
            "status": "error",
            "error_message": "Invalid IP address format.",
            "threat_summary": "AbuseIPDB skipped: invalid IP format.",
            "raw_response": {},
        }

    api_key = current_app.config.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return _demo_abuseipdb_result(ip_address)

    timeout = int(current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8))
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": "90",
        "verbose": "",
    }

    try:
        resp = requests.get(ABUSEIPDB_CHECK_URL, headers=headers, params=params, timeout=timeout)
        if resp.status_code == 429:
            return {
                "provider": "abuseipdb",
                "indicator": ip_address,
                "indicator_type": "ip",
                "is_demo_mode": False,
                "status": "unavailable",
                "error_message": "AbuseIPDB rate limit exceeded (HTTP 429).",
                "threat_summary": "AbuseIPDB rate limit reached; continuing with remaining providers.",
                "raw_response": {},
            }
        if resp.status_code in (401, 403):
            return {
                "provider": "abuseipdb",
                "indicator": ip_address,
                "indicator_type": "ip",
                "is_demo_mode": False,
                "status": "error",
                "error_message": f"AbuseIPDB authentication failed (HTTP {resp.status_code}).",
                "threat_summary": "AbuseIPDB authentication failed. Verify ABUSEIPDB_API_KEY.",
                "raw_response": {},
            }
        resp.raise_for_status()
        payload = resp.json()
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ValueError("Missing 'data' object in AbuseIPDB response.")

        score = int(data.get("abuseConfidenceScore", 0))
        cc = data.get("countryCode") or "UNK"
        usage = data.get("usageType") or "Unknown"
        isp = data.get("isp") or "Unknown"
        total_reports = int(data.get("totalReports", 0))

        return {
            "provider": "abuseipdb",
            "indicator": ip_address,
            "indicator_type": "ip",
            "is_demo_mode": False,
            "status": "success",
            "abuse_confidence_score": score,
            "country_code": cc,
            "usage_type": usage,
            "isp": isp,
            "total_reports": total_reports,
            "threat_summary": f"AbuseIPDB confidence {score}% | Country: {cc} | Reports: {total_reports}",
            "raw_response": payload,
            "error_message": None,
        }
    except requests.Timeout:
        return {
            "provider": "abuseipdb",
            "indicator": ip_address,
            "indicator_type": "ip",
            "is_demo_mode": False,
            "status": "unavailable",
            "error_message": "AbuseIPDB request timed out.",
            "threat_summary": "AbuseIPDB timed out.",
            "raw_response": {},
        }
    except (requests.RequestException, ValueError) as exc:
        return {
            "provider": "abuseipdb",
            "indicator": ip_address,
            "indicator_type": "ip",
            "is_demo_mode": False,
            "status": "error",
            "error_message": f"AbuseIPDB error: {exc}",
            "threat_summary": f"AbuseIPDB lookup error: {exc}",
            "raw_response": {},
        }


def check_connection() -> Dict[str, Any]:
    """Return AbuseIPDB configuration and connectivity status without exposing keys."""
    api_key = current_app.config.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return {
            "provider": "abuseipdb",
            "name": "AbuseIPDB v2",
            "configured": False,
            "mode": "demo",
            "status": "Demo Mode (No API Key)",
            "endpoint": ABUSEIPDB_CHECK_URL,
        }
    res = check_ip("8.8.8.8")
    return {
        "provider": "abuseipdb",
        "name": "AbuseIPDB v2",
        "configured": True,
        "mode": "live",
        "status": "Connected" if res["status"] == "success" else f"Error: {res.get('error_message')}",
        "endpoint": ABUSEIPDB_CHECK_URL,
    }
