"""Incident model automatically generated for High and Critical alerts."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(24), nullable=False, index=True)
    source_ip = db.Column(db.String(64), nullable=False, index=True)
    target_host = db.Column(db.String(253), nullable=True)
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status = db.Column(db.String(32), nullable=False, default="Open", index=True)
    response_action = db.Column(db.String(120), nullable=True)
    resolution_notes = db.Column(db.Text, nullable=True)
    occurrence_count = db.Column(db.Integer, nullable=False, default=1)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)

    alert = db.relationship("Alert", back_populates="incidents")
    assignee = db.relationship("User", foreign_keys=[assigned_to])
    response_actions = db.relationship("ResponseAction", back_populates="incident", lazy="dynamic")

    __table_args__ = (
        db.CheckConstraint(
            "status IN ('Open', 'Investigating', 'Pending Approval', 'Responding', 'Resolved', 'Closed')",
            name="ck_incidents_valid_status",
        ),
        db.CheckConstraint(
            "severity IN ('Low', 'Medium', 'High', 'Critical')",
            name="ck_incidents_valid_severity",
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "incident_code": self.incident_code,
            "alert_id": self.alert_id,
            "alert_code": self.alert.alert_code if self.alert else None,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "target_host": self.target_host,
            "assigned_to": self.assigned_to,
            "assigned_analyst": self.assignee.username if self.assignee else None,
            "status": self.status,
            "response_action": self.response_action,
            "resolution_notes": self.resolution_notes,
            "occurrence_count": self.occurrence_count,
            "is_demo": self.is_demo,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }
