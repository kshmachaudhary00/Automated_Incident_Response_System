"""Raw security log records received from agents, webhooks, and syslog."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class LogEvent(db.Model):
    __tablename__ = "log_events"

    id = db.Column(db.Integer, primary_key=True)
    received_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    event_timestamp = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    source = db.Column(db.String(64), nullable=False, index=True)
    source_host = db.Column(db.String(253), nullable=True, index=True)
    source_ip = db.Column(db.String(64), nullable=True, index=True)
    severity = db.Column(db.String(24), nullable=True, index=True)
    message = db.Column(db.Text, nullable=False)
    payload = db.Column(db.JSON, nullable=True)
    is_security_event = db.Column(db.Boolean, nullable=False, default=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)

    alert = db.relationship("Alert", lazy="joined")

    def to_dict(self):
        return {
            "id": self.id,
            "received_at": self.received_at.isoformat() if self.received_at else None,
            "event_timestamp": self.event_timestamp.isoformat() if self.event_timestamp else None,
            "source": self.source,
            "source_host": self.source_host,
            "source_ip": self.source_ip,
            "severity": self.severity,
            "message": self.message,
            "payload": self.payload or {},
            "is_security_event": self.is_security_event,
            "alert_id": self.alert_id,
            "alert_code": self.alert.alert_code if self.alert else None,
        }
