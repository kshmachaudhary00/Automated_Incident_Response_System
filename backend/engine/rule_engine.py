"""Configurable Rule Engine for alert evaluation and base severity scoring."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from flask import current_app
from sqlalchemy import func
from models.alert import Alert


BASE_TYPE_SCORES = {
    "Malware detection": 72,
    "Brute force attack": 65,
    "Unauthorized access": 62,
    "Port scanning": 50,
    "Suspicious IP connection": 38,
    "Multiple failed login attempts": 25,
}


def evaluate_alert(
    alert_type: str,
    source_ip: str,
    failed_attempts: int = 0,
    recent_window_minutes: int = 60,
    current_alert_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Evaluate an alert against configurable thresholds, alert type risk,
    and repeated activity from the same source IP.
    """
    low_max = int(current_app.config.get("RULE_FAILED_LOGIN_LOW_MAX", 2))
    med_max = int(current_app.config.get("RULE_FAILED_LOGIN_MEDIUM_MAX", 4))
    high_max = int(current_app.config.get("RULE_FAILED_LOGIN_HIGH_MAX", 9))
    crit_min = int(current_app.config.get("RULE_FAILED_LOGIN_CRITICAL_MIN", 10))

    reasons: List[str] = []
    score = BASE_TYPE_SCORES.get(alert_type, 30)
    reasons.append(f"Alert type '{alert_type}' base score={score}")

    # Aggregate failed-login events by source over the correlation window so
    # one-line auth logs can reach the same policy thresholds as SIEM alerts.
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=recent_window_minutes)
    recent_query = Alert.query.filter(
        Alert.source_ip == source_ip,
        Alert.created_at >= cutoff,
    )
    if current_alert_id is not None:
        recent_query = recent_query.filter(Alert.id != current_alert_id)
    recent_count = recent_query.count()

    failed_types = ("Multiple failed login attempts", "Brute force attack")
    prior_failed_attempts = (
        recent_query.filter(Alert.alert_type.in_(failed_types))
        .with_entities(func.coalesce(func.sum(Alert.failed_attempts), 0))
        .scalar()
    )
    total_failed_attempts = 0
    if alert_type in failed_types:
        total_failed_attempts = min(100000, int(failed_attempts or 0) + int(prior_failed_attempts or 0))

    # Failed login thresholds aggregate individual syslog/auth events.
    attempt_severity = None
    if total_failed_attempts > 0:
        if total_failed_attempts >= crit_min:
            score = max(score, 100)
            attempt_severity = "Critical"
            reasons.append(
                f"{total_failed_attempts} failed attempts >= {crit_min} within {recent_window_minutes}m (Critical threshold)"
            )
        elif total_failed_attempts > med_max and total_failed_attempts <= high_max:
            score = max(score, 75)
            attempt_severity = "High"
            reasons.append(
                f"{total_failed_attempts} failed attempts in {med_max + 1}-{high_max} within {recent_window_minutes}m (High threshold)"
            )
        elif total_failed_attempts > low_max and total_failed_attempts <= med_max:
            score = max(score, 45)
            attempt_severity = "Medium"
            reasons.append(
                f"{total_failed_attempts} failed attempts in {low_max + 1}-{med_max} within {recent_window_minutes}m (Medium threshold)"
            )
        else:
            score = min(max(score, 20), 34)
            attempt_severity = "Low"
            reasons.append(
                f"{total_failed_attempts} failed attempts in 1-{low_max} within {recent_window_minutes}m (Low threshold)"
            )

    # Check repeated suspicious activity in database within recent window
    if recent_count >= 5:
        score = min(100, score + 15)
        reasons.append(f"Repeated activity: {recent_count} prior alerts from {source_ip} in last {recent_window_minutes}m (+15)")
    elif recent_count >= 2:
        score = min(100, score + 8)
        reasons.append(f"Repeated activity: {recent_count} prior alerts from {source_ip} in last {recent_window_minutes}m (+8)")

    if score >= 80:
        rule_severity = "Critical"
    elif score >= 60:
        rule_severity = "High"
    elif score >= 35:
        rule_severity = "Medium"
    else:
        rule_severity = "Low"

    if attempt_severity and attempt_severity == "Critical":
        rule_severity = "Critical"

    return {
        "rule_score": score,
        "rule_severity": rule_severity,
        "recent_alert_count": recent_count,
        "recent_failed_attempts": total_failed_attempts,
        "reasons": reasons,
    }
