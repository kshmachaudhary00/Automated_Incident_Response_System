"""ResponsePolicy model defining configurable automated containment rules."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class ResponsePolicy(db.Model):
    __tablename__ = "response_policies"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)
    description = db.Column(db.Text, nullable=True)
    severity_trigger = db.Column(db.String(24), nullable=False, index=True)
    action_type = db.Column(db.String(32), nullable=False)
    auto_execute = db.Column(db.Boolean, nullable=False, default=False)
    require_approval = db.Column(db.Boolean, nullable=False, default=True)
    block_duration_minutes = db.Column(db.Integer, nullable=False, default=60)
    is_enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        db.CheckConstraint(
            "severity_trigger IN ('Low', 'Medium', 'High', 'Critical')",
            name="ck_policies_valid_severity",
        ),
        db.CheckConstraint(
            "action_type IN ('ip_block', 'host_isolation')",
            name="ck_policies_valid_action_type",
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity_trigger": self.severity_trigger,
            "action_type": self.action_type,
            "auto_execute": self.auto_execute,
            "require_approval": self.require_approval,
            "block_duration_minutes": self.block_duration_minutes,
            "is_enabled": self.is_enabled,
            "updated_by": self.updated_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
