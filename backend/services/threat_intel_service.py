"""Threat intelligence aggregation service across AbuseIPDB, VirusTotal, and AlienVault OTX."""

from typing import Any, Dict, List, Optional
from database import db
from integrations import abuseipdb, alienvault, virustotal
from models.threat_intelligence import ThreatIntelligence
from services.audit_service import record_audit
from utils.validators import is_valid_ip, is_valid_url


def analyze_indicator(
    indicator: str,
    indicator_type: str = "ip",
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
    alert_id: Optional[int] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """
    Run threat intelligence checks across configured providers.
    Continues gracefully if any individual provider fails or times out.
    Returns aggregated threat score (0-100) and per-provider records.
    """
    indicator = (indicator or "").strip()
    if indicator_type == "ip" and not is_valid_ip(indicator):
        raise ValueError(f"Invalid IP indicator: {indicator}")
    if indicator_type == "url" and not is_valid_url(indicator):
        raise ValueError(f"Invalid URL indicator: {indicator}")

    provider_results: List[Dict[str, Any]] = []

    if indicator_type == "ip":
        provider_results.append(abuseipdb.check_ip(indicator))
        provider_results.append(virustotal.check_ip(indicator))
        provider_results.append(alienvault.check_indicator(indicator, "ip"))
    else:
        provider_results.append(virustotal.check_url(indicator))
        provider_results.append(alienvault.check_indicator(indicator, "url"))

    stored_records: List[Dict[str, Any]] = []
    score_components: List[int] = []
    any_demo = False

    for res in provider_results:
        if res.get("is_demo_mode"):
            any_demo = True

        record = ThreatIntelligence(
            indicator=indicator,
            indicator_type=indicator_type,
            provider=res["provider"],
            is_demo_mode=bool(res.get("is_demo_mode", False)),
            abuse_confidence_score=res.get("abuse_confidence_score"),
            country_code=res.get("country_code"),
            usage_type=res.get("usage_type"),
            isp=res.get("isp"),
            malicious_count=res.get("malicious_count"),
            suspicious_count=res.get("suspicious_count"),
            harmless_count=res.get("harmless_count"),
            pulse_count=res.get("pulse_count"),
            threat_summary=res.get("threat_summary"),
            raw_response=res.get("raw_response") or {},
            status=res.get("status", "error"),
            error_message=res.get("error_message"),
        )
        db.session.add(record)
        db.session.flush()
        stored_records.append(record.to_dict())

        status = res.get("status")
        if status in ("error", "unavailable"):
            record_audit(
                event_type="API_FAILURE",
                description=f"Threat intel provider '{res['provider']}' failed for {indicator}: {res.get('error_message')}",
                actor_id=actor_id,
                actor_name=actor_name,
                alert_id=alert_id,
                action_status="failure",
                metadata={"provider": res["provider"], "indicator": indicator},
            )
        else:
            if res["provider"] == "abuseipdb" and res.get("abuse_confidence_score") is not None:
                score_components.append(int(res["abuse_confidence_score"]))
            elif res["provider"] == "virustotal":
                mal = int(res.get("malicious_count") or 0)
                susp = int(res.get("suspicious_count") or 0)
                vt_score = min(100, mal * 8 + susp * 4)
                score_components.append(vt_score)
            elif res["provider"] == "alienvault":
                pulses = int(res.get("pulse_count") or 0)
                otx_score = min(100, pulses * 6)
                score_components.append(otx_score)

    aggregated_score = int(round(sum(score_components) / len(score_components))) if score_components else 0

    record_audit(
        event_type="THREAT_INTEL_CHECK",
        description=f"Threat intelligence check completed for {indicator_type.upper()} {indicator} (score={aggregated_score}, demo_mode={any_demo}).",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert_id,
        action_status="success",
        metadata={
            "indicator": indicator,
            "aggregated_score": aggregated_score,
            "demo_mode": any_demo,
            "providers_checked": [r["provider"] for r in provider_results],
        },
    )

    if commit:
        db.session.commit()

    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "aggregated_threat_score": aggregated_score,
        "is_demo_mode": any_demo,
        "results": stored_records,
    }


def get_all_integrations_status(live_probe: bool = False) -> List[Dict[str, Any]]:
    """Return connection and configuration status for all external API integrations."""
    if live_probe:
        return [
            abuseipdb.check_connection(),
            virustotal.check_connection(),
            alienvault.check_connection(),
            __import__("integrations.telegram", fromlist=["check_connection"]).check_connection(),
            __import__("integrations.gmail", fromlist=["check_connection"]).check_connection(),
        ]

    from flask import current_app

    return [
        {
            "provider": "abuseipdb",
            "name": "AbuseIPDB v2",
            "configured": bool(current_app.config.get("ABUSEIPDB_API_KEY")),
            "mode": "live" if current_app.config.get("ABUSEIPDB_API_KEY") else "demo",
            "status": "Configured (Ready)" if current_app.config.get("ABUSEIPDB_API_KEY") else "Demo Mode (No API Key)",
            "endpoint": "https://api.abuseipdb.com/api/v2/check",
        },
        {
            "provider": "virustotal",
            "name": "VirusTotal API v3",
            "configured": bool(current_app.config.get("VIRUSTOTAL_API_KEY")),
            "mode": "live" if current_app.config.get("VIRUSTOTAL_API_KEY") else "demo",
            "status": "Configured (Ready)" if current_app.config.get("VIRUSTOTAL_API_KEY") else "Demo Mode (No API Key)",
            "endpoint": "https://www.virustotal.com/api/v3/",
        },
        {
            "provider": "alienvault",
            "name": "AlienVault OTX",
            "configured": bool(current_app.config.get("OTX_API_KEY")),
            "mode": "live" if current_app.config.get("OTX_API_KEY") else "demo",
            "status": "Configured (Ready)" if current_app.config.get("OTX_API_KEY") else "Demo Mode (No API Key)",
            "endpoint": "https://otx.alienvault.com/api/v1/",
        },
        {
            "provider": "telegram",
            "name": "Telegram Bot API",
            "configured": bool(current_app.config.get("TELEGRAM_BOT_TOKEN") and current_app.config.get("TELEGRAM_CHAT_ID")),
            "mode": "live" if (current_app.config.get("TELEGRAM_BOT_TOKEN") and current_app.config.get("TELEGRAM_CHAT_ID")) else "demo",
            "status": "Configured (Ready)" if (current_app.config.get("TELEGRAM_BOT_TOKEN") and current_app.config.get("TELEGRAM_CHAT_ID")) else "Simulation Mode (No Token/Chat ID)",
            "endpoint": "https://api.telegram.org/bot<token>/sendMessage",
        },
        {
            "provider": "gmail",
            "name": "Gmail API (Optional)",
            "configured": bool(current_app.config.get("GMAIL_ACCESS_TOKEN") and current_app.config.get("GMAIL_RECIPIENT_EMAIL")),
            "mode": "live" if (current_app.config.get("GMAIL_ACCESS_TOKEN") and current_app.config.get("GMAIL_RECIPIENT_EMAIL")) else "optional_disabled",
            "status": "Configured (Ready)" if (current_app.config.get("GMAIL_ACCESS_TOKEN") and current_app.config.get("GMAIL_RECIPIENT_EMAIL")) else "Optional / Not Configured",
            "endpoint": "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        },
    ]
