"""Append-only AuditLog model for complete security traceability."""

from datetime import datetime, timezone
from sqlalchemy import event
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    log_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_name = db.Column(db.String(80), nullable=False, default="SYSTEM")
    event_type = db.Column(db.String(80), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    action_status = db.Column(db.String(24), nullable=False, default="info", index=True)
    metadata_json = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    alert = db.relationship("Alert", foreign_keys=[alert_id])
    incident = db.relationship("Incident", foreign_keys=[incident_id])

    def to_dict(self):
        return {
            "id": self.id,
            "log_code": self.log_code,
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "event_type": self.event_type,
            "description": self.description,
            "alert_id": self.alert_id,
            "alert_code": self.alert.alert_code if self.alert else None,
            "incident_id": self.incident_id,
            "incident_code": self.incident.incident_code if self.incident else None,
            "action_status": self.action_status,
            "metadata": self.metadata_json or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_update(mapper, connection, target):
    raise PermissionError("Audit logs are append-only and cannot be modified.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_delete(mapper, connection, target):
    raise PermissionError("Audit logs are append-only and cannot be deleted.")
