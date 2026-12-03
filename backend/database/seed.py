"""Database seeding and initial administrator bootstrap for AIRS."""

from datetime import datetime, timedelta, timezone
import os
import sys
import uuid

from database import db
from models import (
    Alert,
    BlockedIP,
    Host,
    Incident,
    Notification,
    ResponseAction,
    ResponsePolicy,
    ThreatIntelligence,
    User,
)
from services.audit_service import record_audit
from utils.security import hash_password


def ensure_default_policies() -> None:
    """Create default configurable response policies if none exist."""
    if ResponsePolicy.query.count() > 0:
        # Defaults can auto-run safe simulated IP blocks. Preserve any policy an
        # administrator has edited (updated_by is populated).
        simulation_defaults = {
            "Critical Threat Auto-Block (Requires Approval)": ("Critical Threat Auto-Block (Simulation)", "Critical"),
            "High Severity IP Containment": ("High Severity IP Containment", "High"),
        }
        changed = False
        for name, (display_name, severity) in simulation_defaults.items():
            policy = ResponsePolicy.query.filter_by(name=name, updated_by=None).first()
            if policy and policy.severity_trigger == severity and policy.action_type == "ip_block":
                new_name_taken = ResponsePolicy.query.filter_by(name=display_name).first() if display_name != name else None
                if not new_name_taken:
                    policy.name = display_name
                policy.auto_execute = True
                policy.require_approval = False
                policy.description = (
                    f"Automatically records a simulated IP block for {severity} alerts. "
                    "RESPONSE_MODE=real always requires administrator approval before containment."
                )
                changed = True
        if changed:
            db.session.commit()
        return

    policies = [
        ResponsePolicy(
            name="Critical Threat Auto-Block (Simulation)",
            description="Automatically records a simulated IP block for Critical alerts. Real containment requires administrator approval.",
            severity_trigger="Critical",
            action_type="ip_block",
            auto_execute=True,
            require_approval=False,
            block_duration_minutes=1440,
            is_enabled=True,
        ),
        ResponsePolicy(
            name="Critical Host Isolation Policy",
            description="Creates a host isolation request for Critical malware or unauthorized access incidents.",
            severity_trigger="Critical",
            action_type="host_isolation",
            auto_execute=False,
            require_approval=True,
            block_duration_minutes=720,
            is_enabled=True,
        ),
        ResponsePolicy(
            name="High Severity IP Containment",
            description="Automatically records a simulated IP block for High alerts. Real containment requires administrator approval.",
            severity_trigger="High",
            action_type="ip_block",
            auto_execute=True,
            require_approval=False,
            block_duration_minutes=360,
            is_enabled=True,
        ),
        ResponsePolicy(
            name="Medium Severity Watchlist Policy",
            description="Logs recommendation for Medium severity repeated connection alerts without auto-blocking.",
            severity_trigger="Medium",
            action_type="ip_block",
            auto_execute=False,
            require_approval=True,
            block_duration_minutes=60,
            is_enabled=False,
        ),
    ]
    db.session.add_all(policies)
    db.session.commit()


def ensure_default_hosts() -> None:
    """Seed realistic monitored enterprise host inventory."""
    if Host.query.count() > 0:
        return

    hosts = [
        Host(
            hostname="srv-auth-01.corp.local",
            ip_address="10.0.10.15",
            os_type="Ubuntu 22.04 LTS",
            department="Identity & Access",
            criticality="Critical",
            isolation_status="normal",
        ),
        Host(
            hostname="db-prod-02.corp.local",
            ip_address="10.0.20.42",
            os_type="RHEL 9.3",
            department="Core Database",
            criticality="Critical",
            isolation_status="normal",
        ),
        Host(
            hostname="web-edge-03.corp.local",
            ip_address="10.0.30.18",
            os_type="Debian 12",
            department="DMZ Web Tier",
            criticality="High",
            isolation_status="normal",
        ),
        Host(
            hostname="wks-fin-14.corp.local",
            ip_address="10.0.45.114",
            os_type="Windows 11 Enterprise",
            department="Finance",
            criticality="Medium",
            isolation_status="normal",
        ),
    ]
    db.session.add_all(hosts)
    db.session.commit()


def bootstrap_initial_admin_from_env() -> bool:
    """Create initial admin if zero users exist and INITIAL_ADMIN_PASSWORD is set."""
    if User.query.count() > 0:
        return False

    password = os.getenv("INITIAL_ADMIN_PASSWORD", "").strip()
    if not password:
        return False

    username = os.getenv("INITIAL_ADMIN_USERNAME", "admin").strip() or "admin"
    email = os.getenv("INITIAL_ADMIN_EMAIL", "admin@airs.local").strip() or "admin@airs.local"
    admin = User(
        username=username,
        email=email,
        full_name="SOC Administrator",
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
    )
    db.session.add(admin)
    db.session.flush()
    record_audit(
        event_type="ADMIN_BOOTSTRAP",
        description=f"Initial administrator account '{username}' created via environment bootstrap.",
        actor_id=admin.id,
        actor_name=username,
        action_status="success",
    )
    db.session.commit()
    return True


def seed_demo_data() -> dict:
    """
    Seed clearly labeled DEMO alerts, incidents, threat intel, response actions,
    blocked IPs, notifications, and audit logs when the database has no alerts yet.
    """
    ensure_default_policies()
    ensure_default_hosts()

    if Alert.query.count() > 0:
        return {"seeded": False, "reason": "Alerts already exist in database."}

    now = datetime.now(timezone.utc)
    admin_user = User.query.filter_by(role="admin").first()
    analyst_user = User.query.filter_by(role="analyst").first()

    demo_alerts_spec = [
        {
            "alert_code": "ALT-DEMO-1001",
            "alert_type": "Brute force attack",
            "source_ip": "185.220.101.47",
            "destination_ip": "10.0.10.15",
            "target_host": "srv-auth-01.corp.local",
            "timestamp": now - timedelta(hours=6),
            "description": "[DEMO] 18 rapid SSH authentication failures against root on srv-auth-01.",
            "source": "Simulated",
            "failed_attempts": 18,
            "severity": "Critical",
            "status": "Escalated",
            "rule_score": 85,
            "threat_score": 88,
            "combined_score": 86,
            "decision_summary": "[DEMO] Critical threshold (>=10 failed attempts) + high demo threat reputation.",
        },
        {
            "alert_code": "ALT-DEMO-1002",
            "alert_type": "Malware detection",
            "source_ip": "45.155.205.92",
            "destination_ip": "10.0.45.114",
            "target_host": "wks-fin-14.corp.local",
            "timestamp": now - timedelta(hours=4),
            "description": "[DEMO] Endpoint agent detected suspicious PowerShell dropper beacon.",
            "source": "Simulated",
            "failed_attempts": 0,
            "severity": "Critical",
            "status": "Escalated",
            "rule_score": 80,
            "threat_score": 82,
            "combined_score": 81,
            "decision_summary": "[DEMO] Malware execution pattern corroborated with threat intel indicators.",
        },
        {
            "alert_code": "ALT-DEMO-1003",
            "alert_type": "Multiple failed login attempts",
            "source_ip": "103.145.13.88",
            "destination_ip": "10.0.30.18",
            "target_host": "web-edge-03.corp.local",
            "timestamp": now - timedelta(hours=3),
            "description": "[DEMO] 7 failed admin portal logins within 2 minutes.",
            "source": "Simulated",
            "failed_attempts": 7,
            "severity": "High",
            "status": "Investigating",
            "rule_score": 65,
            "threat_score": 55,
            "combined_score": 61,
            "decision_summary": "[DEMO] 5-9 failed login attempts classified as High severity.",
        },
        {
            "alert_code": "ALT-DEMO-1004",
            "alert_type": "Port scanning",
            "source_ip": "91.240.118.172",
            "destination_ip": "10.0.20.42",
            "target_host": "db-prod-02.corp.local",
            "timestamp": now - timedelta(hours=2),
            "description": "[DEMO] Sequential TCP SYN scan across ports 22, 80, 443, 3306, 5432.",
            "source": "Simulated",
            "failed_attempts": 0,
            "severity": "High",
            "status": "Escalated",
            "rule_score": 62,
            "threat_score": 64,
            "combined_score": 63,
            "decision_summary": "[DEMO] Reconnaissance targeting critical database segment.",
        },
        {
            "alert_code": "ALT-DEMO-1005",
            "alert_type": "Suspicious IP connection",
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.30.18",
            "target_host": "web-edge-03.corp.local",
            "timestamp": now - timedelta(hours=1, minutes=20),
            "description": "[DEMO] Outbound connection attempt to watchlist IP on non-standard port.",
            "source": "Simulated",
            "failed_attempts": 3,
            "severity": "Medium",
            "status": "Validated",
            "rule_score": 45,
            "threat_score": 30,
            "combined_score": 39,
            "decision_summary": "[DEMO] Medium severity monitoring threshold triggered.",
        },
        {
            "alert_code": "ALT-DEMO-1006",
            "alert_type": "Multiple failed login attempts",
            "source_ip": "203.0.113.41",
            "destination_ip": "10.0.10.15",
            "target_host": "srv-auth-01.corp.local",
            "timestamp": now - timedelta(minutes=35),
            "description": "[DEMO] 2 failed SSO login attempts from external branch IP.",
            "source": "Simulated",
            "failed_attempts": 2,
            "severity": "Low",
            "status": "Resolved",
            "rule_score": 20,
            "threat_score": 10,
            "combined_score": 16,
            "decision_summary": "[DEMO] 1-2 failed attempts classified as Low severity.",
        },
    ]

    alerts = []
    for item in demo_alerts_spec:
        alert = Alert(
            **item,
            validation_passed=True,
            validation_notes="Validated schema, IP format, and timestamp (DEMO).",
            is_demo=True,
            created_by=admin_user.id if admin_user else None,
        )
        db.session.add(alert)
        alerts.append(alert)
    db.session.flush()

    inc1 = Incident(
        incident_code="INC-DEMO-2001",
        alert_id=alerts[0].id,
        title="[DEMO] Critical SSH Brute Force on srv-auth-01",
        description="[DEMO] Automated incident created for Critical brute force attack from 185.220.101.47.",
        severity="Critical",
        source_ip=alerts[0].source_ip,
        target_host=alerts[0].target_host,
        assigned_to=analyst_user.id if analyst_user else (admin_user.id if admin_user else None),
        status="Responding",
        response_action="ip_block (simulation)",
        is_demo=True,
        created_at=now - timedelta(hours=5, minutes=58),
    )
    inc2 = Incident(
        incident_code="INC-DEMO-2002",
        alert_id=alerts[1].id,
        title="[DEMO] Critical Malware Beacon on wks-fin-14",
        description="[DEMO] Automated incident created for suspicious PowerShell dropper on wks-fin-14.",
        severity="Critical",
        source_ip=alerts[1].source_ip,
        target_host=alerts[1].target_host,
        assigned_to=analyst_user.id if analyst_user else None,
        status="Pending Approval",
        response_action="host_isolation (awaiting approval)",
        is_demo=True,
        created_at=now - timedelta(hours=3, minutes=55),
    )
    inc3 = Incident(
        incident_code="INC-DEMO-2003",
        alert_id=alerts[2].id,
        title="[DEMO] High Severity Portal Login Failures",
        description="[DEMO] Multiple failed authentication attempts against web-edge-03.",
        severity="High",
        source_ip=alerts[2].source_ip,
        target_host=alerts[2].target_host,
        assigned_to=analyst_user.id if analyst_user else None,
        status="Investigating",
        response_action="Pending review",
        is_demo=True,
        created_at=now - timedelta(hours=2, minutes=58),
    )
    inc4 = Incident(
        incident_code="INC-DEMO-2004",
        alert_id=alerts[3].id,
        title="[DEMO] High Severity Port Scan Against db-prod-02",
        description="[DEMO] Port scanning detected from 91.240.118.172 targeting PostgreSQL and SSH ports.",
        severity="High",
        source_ip=alerts[3].source_ip,
        target_host=alerts[3].target_host,
        assigned_to=admin_user.id if admin_user else None,
        status="Resolved",
        response_action="ip_block (simulation)",
        resolution_notes="[DEMO] Simulated IP block verified and monitoring continued.",
        is_demo=True,
        created_at=now - timedelta(hours=1, minutes=55),
        resolved_at=now - timedelta(hours=1),
    )
    db.session.add_all([inc1, inc2, inc3, inc4])
    db.session.flush()

    policy_crit_block = ResponsePolicy.query.filter_by(severity_trigger="Critical", action_type="ip_block").first()
    policy_crit_iso = ResponsePolicy.query.filter_by(severity_trigger="Critical", action_type="host_isolation").first()

    act1 = ResponseAction(
        action_code="ACT-DEMO-3001",
        incident_id=inc1.id,
        alert_id=alerts[0].id,
        action_type="ip_block",
        target=alerts[0].source_ip,
        mode="simulation",
        status="Successful",
        requested_by=analyst_user.id if analyst_user else None,
        approved_by=admin_user.id if admin_user else None,
        policy_id=policy_crit_block.id if policy_crit_block else None,
        requires_approval=True,
        reason="[DEMO] High abuse score brute-force attacker IP.",
        execution_details="[SIMULATION] Firewall rule simulated: DENY INBOUND FROM 185.220.101.47. No OS firewall modified.",
        verification_result="Simulated rule verified in AIRS virtual blocklist.",
        is_demo=True,
        created_at=now - timedelta(hours=5, minutes=50),
        approved_at=now - timedelta(hours=5, minutes=45),
        executed_at=now - timedelta(hours=5, minutes=44),
    )
    act2 = ResponseAction(
        action_code="ACT-DEMO-3002",
        incident_id=inc2.id,
        alert_id=alerts[1].id,
        action_type="host_isolation",
        target="wks-fin-14.corp.local",
        mode="simulation",
        status="Pending",
        requested_by=analyst_user.id if analyst_user else None,
        policy_id=policy_crit_iso.id if policy_crit_iso else None,
        requires_approval=True,
        reason="[DEMO] Suspected malware beacon requires host quarantine approval.",
        is_demo=True,
        created_at=now - timedelta(hours=3, minutes=50),
    )
    act3 = ResponseAction(
        action_code="ACT-DEMO-3003",
        incident_id=inc4.id,
        alert_id=alerts[3].id,
        action_type="ip_block",
        target=alerts[3].source_ip,
        mode="simulation",
        status="Successful",
        requested_by=admin_user.id if admin_user else None,
        approved_by=admin_user.id if admin_user else None,
        requires_approval=True,
        reason="[DEMO] Database port scan source containment.",
        execution_details="[SIMULATION] Simulated IP block applied for 91.240.118.172.",
        verification_result="Verified in AIRS virtual blocklist.",
        is_demo=True,
        created_at=now - timedelta(hours=1, minutes=50),
        approved_at=now - timedelta(hours=1, minutes=48),
        executed_at=now - timedelta(hours=1, minutes=47),
    )
    db.session.add_all([act1, act2, act3])
    db.session.flush()

    blocked1 = BlockedIP(
        ip_address=alerts[0].source_ip,
        reason="[DEMO] SSH brute force attack on srv-auth-01",
        incident_id=inc1.id,
        response_action_id=act1.id,
        mode="simulation",
        status="active",
        blocked_by=admin_user.id if admin_user else None,
        blocked_at=now - timedelta(hours=5, minutes=44),
        expires_at=now + timedelta(hours=18),
    )
    blocked2 = BlockedIP(
        ip_address=alerts[3].source_ip,
        reason="[DEMO] Port scanning targeting db-prod-02",
        incident_id=inc4.id,
        response_action_id=act3.id,
        mode="simulation",
        status="active",
        blocked_by=admin_user.id if admin_user else None,
        blocked_at=now - timedelta(hours=1, minutes=47),
        expires_at=now + timedelta(hours=4),
    )
    db.session.add_all([blocked1, blocked2])

    ti1 = ThreatIntelligence(
        indicator="185.220.101.47",
        indicator_type="ip",
        provider="abuseipdb",
        is_demo_mode=True,
        abuse_confidence_score=88,
        country_code="DE",
        usage_type="Data Center/Web Hosting/Transit",
        isp="Demo Threat Intel Provider",
        threat_summary="[DEMO] Simulated AbuseIPDB response (configure ABUSEIPDB_API_KEY for live lookup).",
        raw_response={"demo": True, "abuseConfidenceScore": 88, "countryCode": "DE"},
        status="demo",
        checked_at=now - timedelta(hours=5, minutes=59),
    )
    ti2 = ThreatIntelligence(
        indicator="45.155.205.92",
        indicator_type="ip",
        provider="virustotal",
        is_demo_mode=True,
        malicious_count=9,
        suspicious_count=4,
        harmless_count=58,
        threat_summary="[DEMO] Simulated VirusTotal response (configure VIRUSTOTAL_API_KEY for live lookup).",
        raw_response={"demo": True, "malicious": 9, "suspicious": 4, "harmless": 58},
        status="demo",
        checked_at=now - timedelta(hours=3, minutes=59),
    )
    db.session.add_all([ti1, ti2])

    notif1 = Notification(
        channel="telegram",
        event_type="CRITICAL_ALERT",
        alert_id=alerts[0].id,
        incident_id=inc1.id,
        severity="Critical",
        source_ip=alerts[0].source_ip,
        action_taken="Incident created & IP block simulated",
        message="[DEMO] CRITICAL Alert ALT-DEMO-1001 from 185.220.101.47 -> Incident INC-DEMO-2001",
        status="simulated",
        created_at=now - timedelta(hours=5, minutes=57),
    )
    notif2 = Notification(
        channel="telegram",
        event_type="APPROVAL_REQUIRED",
        alert_id=alerts[1].id,
        incident_id=inc2.id,
        severity="Critical",
        source_ip=alerts[1].source_ip,
        action_taken="Host isolation pending admin approval",
        message="[DEMO] Approval required for Host Isolation on wks-fin-14.corp.local (INC-DEMO-2002)",
        status="simulated",
        created_at=now - timedelta(hours=3, minutes=50),
    )
    db.session.add_all([notif1, notif2])

    record_audit(
        event_type="DEMO_SEED",
        description="[DEMO] Seeded initial demonstration alerts, incidents, policies, and simulated responses.",
        actor_id=admin_user.id if admin_user else None,
        actor_name=admin_user.username if admin_user else "SYSTEM",
        alert_id=alerts[0].id,
        incident_id=inc1.id,
        action_status="info",
        metadata={"demo": True, "alerts_seeded": len(alerts)},
    )
    db.session.commit()
    return {"seeded": True, "alerts": len(alerts), "incidents": 4}
