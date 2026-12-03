"""End-to-end Automation Engine orchestrating alert ingestion, classification, incidents, responses, and notifications."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import uuid

from flask import current_app
from actions import action_verifier, host_isolator, ip_blocker
from database import db
from engine import decision_engine, rule_engine
from models import Alert, Incident, ResponseAction, ResponsePolicy
from services.audit_service import record_audit
from services.ai_triage_service import triage_alert
from services.notification_service import dispatch_security_notification
from services.threat_intel_service import analyze_indicator
from utils.validators import validate_alert_payload


def process_incoming_alert(
    payload: Dict[str, Any],
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
) -> Dict[str, Any]:
    """
    Execute the complete automated incident response pipeline for a new alert:
    1. Validate payload
    2. Persist Alert & audit receipt/validation
    3. Query threat intelligence APIs (or demo mode)
    4. Evaluate Rule Engine + Decision Engine
    5. Automatically create/correlate Incident for High/Critical alerts
    6. Evaluate Response Policies and create/execute Response Actions
    7. Dispatch notifications & write append-only audit trail
    """
    is_valid, errors, normalized = validate_alert_payload(payload)
    if not is_valid:
        record_audit(
            event_type="ALERT_VALIDATION_FAILED",
            description=f"Incoming alert rejected validation: {'; '.join(errors)}",
            actor_id=actor_id,
            actor_name=actor_name,
            action_status="failure",
            metadata={"errors": errors, "raw_source_ip": payload.get("source_ip") if isinstance(payload, dict) else None},
            commit=True,
        )
        return {"valid": False, "errors": errors}

    alert_code = f"ALT-{uuid.uuid4().hex[:8].upper()}"
    alert = Alert(
        alert_code=alert_code,
        alert_type=normalized["alert_type"],
        source_ip=normalized["source_ip"],
        destination_ip=normalized["destination_ip"],
        target_host=normalized["target_host"],
        description=normalized["description"],
        source=normalized["source"],
        failed_attempts=normalized["failed_attempts"],
        severity="Low",
        status="Validated",
        validation_passed=True,
        validation_notes="Passed schema, IP address, hostname, and security input validation.",
        raw_payload=normalized["raw_payload"],
        is_demo=normalized["is_demo"],
        created_by=actor_id,
    )
    db.session.add(alert)
    db.session.flush()

    record_audit(
        event_type="ALERT_RECEIVED",
        description=f"Alert {alert.alert_code} received from {alert.source} (type={alert.alert_type}, source_ip={alert.source_ip}).",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert.id,
        action_status="success",
    )
    record_audit(
        event_type="ALERT_VALIDATION",
        description=f"Alert {alert.alert_code} passed validation checks.",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert.id,
        action_status="success",
    )

    # Threat Intelligence enrichment
    intel_result = analyze_indicator(
        indicator=alert.source_ip,
        indicator_type="ip",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert.id,
        commit=False,
    )
    threat_score = intel_result["aggregated_threat_score"]

    # Rule Engine + Decision Engine
    rule_eval = rule_engine.evaluate_alert(
        alert_type=alert.alert_type,
        source_ip=alert.source_ip,
        failed_attempts=alert.failed_attempts,
        current_alert_id=alert.id,
    )
    decision = decision_engine.classify_severity(
        validation_passed=True,
        rule_evaluation=rule_eval,
        threat_score=threat_score,
        alert_type=alert.alert_type,
    )

    alert.rule_score = rule_eval["rule_score"]
    alert.threat_score = threat_score
    alert.combined_score = decision["combined_score"]
    alert.severity = decision["severity"]
    alert.decision_summary = decision["summary"]
    alert.status = "Escalated" if decision["should_create_incident"] else "Validated"

    # AI is an optional advisor. The deterministic decision above remains authoritative.
    alert.raw_payload = dict(alert.raw_payload or {})
    alert.raw_payload["ai_triage"] = triage_alert(
        {
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "target_host": alert.target_host,
            "failed_attempts": alert.failed_attempts,
            "description": alert.description,
        },
        rule_eval,
    )

    record_audit(
        event_type="SEVERITY_CLASSIFIED",
        description=f"Alert {alert.alert_code} classified as {alert.severity} (combined={alert.combined_score}).",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=alert.id,
        action_status="info",
        metadata={
            "severity": alert.severity,
            "rule_score": alert.rule_score,
            "threat_score": alert.threat_score,
            "combined_score": alert.combined_score,
        },
    )

    incident = None
    created_actions: List[Dict[str, Any]] = []
    notifications: List[Dict[str, Any]] = []

    if decision["should_create_incident"]:
        # Prevent duplicate active incidents for same source IP + alert type within 30 minutes
        dedup_cutoff = datetime.now(timezone.utc) - timedelta(minutes=30)
        existing_inc = (
            Incident.query.join(Alert, Incident.alert_id == Alert.id)
            .filter(
                Incident.source_ip == alert.source_ip,
                Alert.alert_type == alert.alert_type,
                Incident.status.in_(["Open", "Investigating", "Pending Approval", "Responding"]),
                Incident.created_at >= dedup_cutoff,
            )
            .first()
        )

        if existing_inc:
            existing_inc.occurrence_count += 1
            if alert.severity == "Critical" and existing_inc.severity != "Critical":
                existing_inc.severity = "Critical"
            existing_inc.description = (
                f"{existing_inc.description}\n[Correlated {alert.alert_code}] {alert.description}"
            )
            incident = existing_inc
            record_audit(
                event_type="INCIDENT_CORRELATED",
                description=f"Alert {alert.alert_code} correlated into existing incident {incident.incident_code} (occurrences={incident.occurrence_count}).",
                actor_id=actor_id,
                actor_name=actor_name,
                alert_id=alert.id,
                incident_id=incident.id,
                action_status="info",
            )
        else:
            incident = Incident(
                incident_code=f"INC-{uuid.uuid4().hex[:8].upper()}",
                alert_id=alert.id,
                title=f"{alert.severity} {alert.alert_type} from {alert.source_ip}",
                description=alert.description,
                severity=alert.severity,
                source_ip=alert.source_ip,
                target_host=alert.target_host,
                status="Open",
                response_action="Evaluating response policies",
                is_demo=alert.is_demo,
            )
            db.session.add(incident)
            db.session.flush()

            record_audit(
                event_type="INCIDENT_CREATED",
                description=f"Automatically created {incident.severity} incident {incident.incident_code} from alert {alert.alert_code}.",
                actor_id=actor_id,
                actor_name=actor_name,
                alert_id=alert.id,
                incident_id=incident.id,
                action_status="success",
            )

            # Evaluate enabled policies matching this severity
            matching_policies = ResponsePolicy.query.filter_by(
                severity_trigger=alert.severity,
                is_enabled=True,
            ).all()

            mode = current_app.config.get("RESPONSE_MODE", "simulation")
            for policy in matching_policies:
                target = alert.source_ip if policy.action_type == "ip_block" else (alert.target_host or alert.destination_ip)
                if not target:
                    record_audit(
                        event_type="RESPONSE_SKIPPED_NO_TARGET",
                        description=f"Policy '{policy.name}' was skipped because alert {alert.alert_code} has no host or destination target.",
                        actor_id=actor_id,
                        actor_name="Automation Engine",
                        alert_id=alert.id,
                        incident_id=incident.id,
                        action_status="info",
                    )
                    continue
                # Avoid duplicate pending/successful actions for same incident and action_type
                dup_action = ResponseAction.query.filter_by(
                    incident_id=incident.id,
                    action_type=policy.action_type,
                    target=target,
                ).filter(ResponseAction.status.in_(["Pending", "Approved", "Successful"])).first()
                if dup_action:
                    continue

                real_auto_ip_enabled = bool(current_app.config.get("AUTO_EXECUTE_REAL_IP_BLOCKS", False))
                requires_approval = bool(
                    policy.require_approval
                    or not policy.auto_execute
                    or policy.action_type == "host_isolation"
                    or (mode == "real" and not real_auto_ip_enabled)
                )
                action = ResponseAction(
                    action_code=f"ACT-{uuid.uuid4().hex[:8].upper()}",
                    incident_id=incident.id,
                    alert_id=alert.id,
                    action_type=policy.action_type,
                    target=target,
                    mode=mode,
                    status="Pending" if requires_approval else "Approved",
                    requested_by=actor_id,
                    policy_id=policy.id,
                    requires_approval=requires_approval,
                    reason=f"Policy '{policy.name}' triggered by {alert.severity} alert {alert.alert_code}.",
                    is_demo=alert.is_demo,
                )
                db.session.add(action)
                db.session.flush()

                may_auto_execute = (
                    mode == "simulation"
                    or (mode == "real" and real_auto_ip_enabled and policy.action_type == "ip_block")
                )
                if not requires_approval and policy.auto_execute and may_auto_execute:
                    exec_out = execute_response_action(action, actor_id=actor_id, actor_name="Automation Engine", auto_commit=False)
                    created_actions.append(exec_out.to_dict())
                else:
                    incident.status = "Pending Approval"
                    incident.response_action = f"{policy.action_type} (pending approval)"
                    created_actions.append(action.to_dict())
                    notifications.extend(
                        dispatch_security_notification(
                            event_type="APPROVAL_REQUIRED",
                            severity=alert.severity,
                            source_ip=alert.source_ip,
                            action_taken=f"{policy.action_type} on {target} awaiting admin approval",
                            alert_id=alert.id,
                            alert_code=alert.alert_code,
                            incident_id=incident.id,
                            incident_code=incident.incident_code,
                            actor_id=actor_id,
                            actor_name=actor_name,
                            commit=False,
                        )
                    )

            # Dispatch Critical alert / High incident notifications
            notif_event = "CRITICAL_ALERT" if alert.severity == "Critical" else "HIGH_INCIDENT"
            notifications.extend(
                dispatch_security_notification(
                    event_type=notif_event,
                    severity=alert.severity,
                    source_ip=alert.source_ip,
                    action_taken=incident.response_action or "Incident created",
                    alert_id=alert.id,
                    alert_code=alert.alert_code,
                    incident_id=incident.id,
                    incident_code=incident.incident_code,
                    extra_note=alert.description[:180],
                    actor_id=actor_id,
                    actor_name=actor_name,
                    commit=False,
                )
            )

    db.session.commit()
    return {
        "valid": True,
        "alert": alert.to_dict(),
        "threat_intelligence": intel_result,
        "rule_evaluation": rule_eval,
        "decision": decision,
        "incident": incident.to_dict() if incident else None,
        "response_actions": created_actions,
        "notifications": notifications,
    }


def execute_response_action(
    action: ResponseAction,
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
    auto_commit: bool = True,
) -> ResponseAction:
    """Execute an approved (or auto-approved simulation) response action and verify outcome."""
    if action.requires_approval and action.status != "Approved":
        raise ValueError("Response action must be approved by an administrator before execution.")

    action.status = "Executing"
    db.session.flush()

    duration = 360
    if action.policy_id:
        policy = ResponsePolicy.query.get(action.policy_id)
        if policy:
            duration = policy.block_duration_minutes

    if action.action_type == "ip_block":
        result = ip_blocker.execute_ip_block(
            ip_address=action.target,
            reason=action.reason or f"Response action {action.action_code}",
            incident_id=action.incident_id,
            response_action_id=action.id,
            actor_id=actor_id,
            duration_minutes=duration,
            is_approved=bool(action.approved_by or not action.requires_approval),
        )
    elif action.action_type == "host_isolation":
        result = host_isolator.execute_host_isolation(
            target_host=action.target,
            incident_id=action.incident_id,
            is_approved=bool(action.approved_by),
        )
    else:
        result = {"success": False, "mode": action.mode, "details": f"Unknown action type: {action.action_type}"}

    action.mode = result.get("mode", action.mode)
    action.executed_at = datetime.now(timezone.utc)
    action.execution_details = result.get("details")

    if result.get("success"):
        verification = action_verifier.verify_action(action)
        action.verification_result = verification["message"]
        action.status = "Successful" if verification["verified"] else "Failed"
    else:
        action.verification_result = "Execution failed prior to verification."
        action.status = "Failed"

    if action.incident:
        action.incident.response_action = f"{action.action_type} ({action.mode}: {action.status})"
        if action.status == "Successful":
            action.incident.status = "Responding"

    record_audit(
        event_type=f"RESPONSE_{action.action_type.upper()}",
        description=f"Response action {action.action_code} ({action.action_type} on {action.target}, mode={action.mode}) finished with status {action.status}.",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        action_status="success" if action.status == "Successful" else "failure",
        metadata={"mode": action.mode, "details": action.execution_details},
    )

    dispatch_security_notification(
        event_type="RESPONSE_SUCCESS" if action.status == "Successful" else "RESPONSE_FAILURE",
        severity=action.incident.severity if action.incident else "High",
        source_ip=action.target,
        action_taken=f"{action.action_type} ({action.mode}) -> {action.status}",
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        incident_code=action.incident.incident_code if action.incident else None,
        extra_note=action.execution_details,
        actor_id=actor_id,
        actor_name=actor_name,
        commit=False,
    )

    if auto_commit:
        db.session.commit()
    return action


def rollback_response_action(
    action: ResponseAction,
    actor_id: Optional[int] = None,
    actor_name: str = "SYSTEM",
) -> ResponseAction:
    """Safely roll back an executed IP block or host isolation action."""
    if action.status != "Successful":
        raise ValueError("Only Successful response actions can be rolled back.")

    if action.action_type == "ip_block":
        rb = ip_blocker.unblock_ip(action.target, actor_id=actor_id)
    elif action.action_type == "host_isolation":
        rb = host_isolator.restore_host(action.target)
    else:
        rb = {"success": False, "details": "Unsupported action type for rollback."}

    if not rb.get("success"):
        raise ValueError(rb.get("details", "Rollback failed."))

    action.status = "Rolled Back"
    action.rolled_back_at = datetime.now(timezone.utc)
    action.rollback_details = rb.get("details")

    if action.incident:
        action.incident.response_action = f"{action.action_type} (Rolled Back)"

    record_audit(
        event_type="RESPONSE_ROLLBACK",
        description=f"Response action {action.action_code} rolled back: {action.rollback_details}",
        actor_id=actor_id,
        actor_name=actor_name,
        alert_id=action.alert_id,
        incident_id=action.incident_id,
        action_status="info",
    )
    db.session.commit()
    return action
