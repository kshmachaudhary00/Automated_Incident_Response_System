"""Notification model storing Telegram, Gmail, and system alert dispatches."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class Notification(db.Model):
    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    channel = db.Column(db.String(32), nullable=False, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    severity = db.Column(db.String(24), nullable=True)
    source_ip = db.Column(db.String(64), nullable=True)
    action_taken = db.Column(db.String(120), nullable=True)
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(24), nullable=False, default="sent", index=True)
    error_message = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    alert = db.relationship("Alert", foreign_keys=[alert_id])
    incident = db.relationship("Incident", foreign_keys=[incident_id])

    def to_dict(self):
        return {
            "id": self.id,
            "channel": self.channel,
            "event_type": self.event_type,
            "alert_id": self.alert_id,
            "alert_code": self.alert.alert_code if self.alert else None,
            "incident_id": self.incident_id,
            "incident_code": self.incident.incident_code if self.incident else None,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "action_taken": self.action_taken,
            "message": self.message,
            "status": self.status,
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
