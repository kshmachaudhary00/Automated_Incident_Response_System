"""Dashboard metrics, chart aggregations, and recent activity routes."""

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from flask import Blueprint, current_app, jsonify
from sqlalchemy import func
from database import db
from models import Alert, BlockedIP, Host, Incident, LogEvent, ResponseAction
from utils.security import require_auth

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@dashboard_bp.get("/stats")
@require_auth()
def get_stats():
    """Return live database-backed dashboard KPIs, charts, and recent activity."""
    total_alerts = Alert.query.count()
    critical_alerts = Alert.query.filter_by(severity="Critical").count()
    high_alerts = Alert.query.filter_by(severity="High").count()
    medium_alerts = Alert.query.filter_by(severity="Medium").count()
    low_alerts = Alert.query.filter_by(severity="Low").count()

    active_incidents = Incident.query.filter(
        Incident.status.notin_(["Resolved", "Closed"])
    ).count()
    total_incidents = Incident.query.count()
    blocked_ips = BlockedIP.query.filter_by(status="active").count()
    isolated_hosts = Host.query.filter(Host.isolation_status != "normal").count()
    successful_actions = ResponseAction.query.filter_by(status="Successful").count()
    pending_approvals = ResponseAction.query.filter_by(status="Pending").count()

    # Alerts over last 7 days
    now = datetime.now(timezone.utc)
    day_buckets = OrderedDict()
    for offset in range(6, -1, -1):
        day_str = (now - timedelta(days=offset)).strftime("%Y-%m-%d")
        day_buckets[day_str] = 0

    recent_alerts_for_chart = Alert.query.filter(
        Alert.timestamp >= now - timedelta(days=7)
    ).all()
    for a in recent_alerts_for_chart:
        if a.timestamp:
            key = a.timestamp.strftime("%Y-%m-%d")
            if key in day_buckets:
                day_buckets[key] += 1

    # Incident status distribution
    inc_status_rows = (
        db.session.query(Incident.status, func.count(Incident.id))
        .group_by(Incident.status)
        .all()
    )
    incident_status_dist = {
        status: count for status, count in inc_status_rows
    }

    # Response action statistics
    action_stat_rows = (
        db.session.query(ResponseAction.status, func.count(ResponseAction.id))
        .group_by(ResponseAction.status)
        .all()
    )
    response_action_stats = {
        status: count for status, count in action_stat_rows
    }

    # Recent activity table (latest 10 alerts with related incident/action)
    latest_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(10).all()
    recent_activity = []
    for a in latest_alerts:
        inc = a.incidents.order_by(Incident.created_at.desc()).first()
        act = ResponseAction.query.filter_by(alert_id=a.id).order_by(ResponseAction.created_at.desc()).first()
        recent_activity.append({
            "id": a.id,
            "alert_code": a.alert_code,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "source_ip": a.source_ip,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "status": a.status,
            "action": (
                f"{act.action_type} ({act.status})"
                if act
                else (inc.response_action if inc and inc.response_action else "Monitored")
            ),
            "incident_code": inc.incident_code if inc else None,
            "is_demo": a.is_demo,
        })

    return jsonify({
        "response_mode": current_app.config.get("RESPONSE_MODE", "simulation"),
        "kpis": {
            "total_alerts": total_alerts,
            "total_log_events": LogEvent.query.count(),
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "medium_alerts": medium_alerts,
            "low_alerts": low_alerts,
            "active_incidents": active_incidents,
            "total_incidents": total_incidents,
            "blocked_ips": blocked_ips,
            "isolated_hosts": isolated_hosts,
            "successful_response_actions": successful_actions,
            "pending_approvals": pending_approvals,
        },
        "charts": {
            "alerts_by_severity": {
                "Critical": critical_alerts,
                "High": high_alerts,
                "Medium": medium_alerts,
                "Low": low_alerts,
            },
            "alerts_over_time": {
                "labels": list(day_buckets.keys()),
                "counts": list(day_buckets.values()),
            },
            "incident_status_distribution": incident_status_dist,
            "response_action_statistics": response_action_stats,
        },
        "recent_activity": recent_activity,
    })
