"""Threat intelligence lookup and history routes."""

from flask import Blueprint, g, jsonify, request
from models.threat_intelligence import ThreatIntelligence
from services.threat_intel_service import analyze_indicator
from utils.security import require_auth
from utils.validators import is_valid_ip, is_valid_url, sanitize_text

threat_bp = Blueprint("threat", __name__, url_prefix="/api/threat")


@threat_bp.post("/check")
@require_auth()
def check_threat():
    """Analyze an IP address or URL across AbuseIPDB, VirusTotal, and AlienVault OTX."""
    data = request.get_json(silent=True) or {}
    indicator = sanitize_text(data.get("indicator") or data.get("ip") or data.get("url"), 512)
    indicator_type = sanitize_text(data.get("indicator_type") or "", 16).lower()

    if not indicator:
        return jsonify({"error": "Please provide an IP address or URL in 'indicator'."}), 400

    if not indicator_type:
        if is_valid_ip(indicator):
            indicator_type = "ip"
        elif is_valid_url(indicator):
            indicator_type = "url"
        else:
            return jsonify({"error": "Indicator must be a valid IPv4/IPv6 address or http(s) URL."}), 400

    try:
        result = analyze_indicator(
            indicator=indicator,
            indicator_type=indicator_type,
            actor_id=g.current_user.id,
            actor_name=g.current_user.username,
            commit=True,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result)


@threat_bp.get("/history")
@require_auth()
def threat_history():
    """List recent threat intelligence lookup records."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 20, type=int)))
    indicator = sanitize_text(request.args.get("indicator", ""), 256)

    query = ThreatIntelligence.query
    if indicator:
        query = query.filter(ThreatIntelligence.indicator.ilike(f"%{indicator}%"))

    pagination = query.order_by(ThreatIntelligence.checked_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "items": [item.to_dict() for item in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "pages": pagination.pages,
    })
