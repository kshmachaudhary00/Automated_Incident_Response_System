"""ResponseAction model tracking IP blocking and host isolation workflows."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class ResponseAction(db.Model):
    __tablename__ = "response_actions"

    id = db.Column(db.Integer, primary_key=True)
    action_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type = db.Column(db.String(32), nullable=False, index=True)
    target = db.Column(db.String(253), nullable=False, index=True)
    mode = db.Column(db.String(24), nullable=False, default="simulation")
    status = db.Column(db.String(24), nullable=False, default="Pending", index=True)
    requested_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    policy_id = db.Column(db.Integer, db.ForeignKey("response_policies.id", ondelete="SET NULL"), nullable=True)
    requires_approval = db.Column(db.Boolean, nullable=False, default=True)
    reason = db.Column(db.Text, nullable=True)
    execution_details = db.Column(db.Text, nullable=True)
    verification_result = db.Column(db.Text, nullable=True)
    rollback_details = db.Column(db.Text, nullable=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    approved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    executed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    rolled_back_at = db.Column(db.DateTime(timezone=True), nullable=True)

    incident = db.relationship("Incident", back_populates="response_actions")
    requester = db.relationship("User", foreign_keys=[requested_by])
    approver = db.relationship("User", foreign_keys=[approved_by])

    __table_args__ = (
        db.CheckConstraint(
            "action_type IN ('ip_block', 'host_isolation')",
            name="ck_actions_valid_type",
        ),
        db.CheckConstraint(
            "mode IN ('simulation', 'real')",
            name="ck_actions_valid_mode",
        ),
        db.CheckConstraint(
            "status IN ('Pending', 'Approved', 'Rejected', 'Executing', 'Successful', 'Failed', 'Rolled Back')",
            name="ck_actions_valid_status",
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "action_code": self.action_code,
            "incident_id": self.incident_id,
            "incident_code": self.incident.incident_code if self.incident else None,
            "alert_id": self.alert_id,
            "action_type": self.action_type,
            "target": self.target,
            "mode": self.mode,
            "status": self.status,
            "requested_by": self.requested_by,
            "requester_name": self.requester.username if self.requester else "System Automation",
            "approved_by": self.approved_by,
            "approver_name": self.approver.username if self.approver else None,
            "policy_id": self.policy_id,
            "requires_approval": self.requires_approval,
            "reason": self.reason,
            "execution_details": self.execution_details,
            "verification_result": self.verification_result,
            "rollback_details": self.rollback_details,
            "is_demo": self.is_demo,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "executed_at": self.executed_at.isoformat() if self.executed_at else None,
            "rolled_back_at": self.rolled_back_at.isoformat() if self.rolled_back_at else None,
        }
