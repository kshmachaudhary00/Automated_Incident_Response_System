"""Decision Engine combining validated conditions, rule score, and threat intel."""

from typing import Any, Dict


SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def classify_severity(
    validation_passed: bool,
    rule_evaluation: Dict[str, Any],
    threat_score: int,
    alert_type: str,
) -> Dict[str, Any]:
    """
    Combine local rule score (65% weight) and external threat intel score (35% weight).
    Never assigns severity solely from an external API score.
    """
    if not validation_passed:
        return {
            "severity": "Low",
            "combined_score": 0,
            "should_create_incident": False,
            "summary": "Alert failed validation checks; quarantined from automated escalation.",
        }

    rule_score = int(rule_evaluation.get("rule_score", 0))
    rule_severity = rule_evaluation.get("rule_severity", "Low")
    bounded_threat = max(0, min(100, int(threat_score or 0)))

    # Weighted fusion: local rules carry primary authority (65%), threat intel enriches (35%)
    combined_score = int(round((rule_score * 0.65) + (bounded_threat * 0.35)))

    # Threat intelligence alone cannot push a benign Low rule score directly to Critical
    if combined_score >= 78 or (rule_severity == "Critical" and combined_score >= 65):
        final_severity = "Critical"
    elif combined_score >= 55 or (rule_severity == "High" and combined_score >= 40):
        final_severity = "High"
    elif combined_score >= 32 or rule_severity == "Medium":
        final_severity = "Medium"
    else:
        final_severity = "Low"

    # Prevent external API alone from turning a low-attempt login failure into Critical
    if rule_severity == "Low" and final_severity == "Critical":
        final_severity = "High"

    should_create_incident = final_severity in ("High", "Critical")

    reasons = "; ".join(rule_evaluation.get("reasons", []))
    summary = (
        f"Classified as {final_severity} (combined={combined_score}/100: "
        f"rule={rule_score}, threat_intel={bounded_threat}). Factors: {reasons}"
    )

    return {
        "severity": final_severity,
        "combined_score": combined_score,
        "should_create_incident": should_create_incident,
        "summary": summary,
    }
