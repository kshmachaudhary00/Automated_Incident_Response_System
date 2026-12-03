"""Alert model representing ingested and validated security alerts."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    alert_type = db.Column(db.String(120), nullable=False, index=True)
    source_ip = db.Column(db.String(64), nullable=False, index=True)
    destination_ip = db.Column(db.String(64), nullable=True)
    target_host = db.Column(db.String(253), nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    description = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(64), nullable=False, default="REST API", index=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    severity = db.Column(db.String(24), nullable=False, default="Low", index=True)
    status = db.Column(db.String(32), nullable=False, default="New", index=True)
    validation_passed = db.Column(db.Boolean, nullable=False, default=True)
    validation_notes = db.Column(db.Text, nullable=True)
    rule_score = db.Column(db.Integer, nullable=False, default=0)
    threat_score = db.Column(db.Integer, nullable=False, default=0)
    combined_score = db.Column(db.Integer, nullable=False, default=0)
    decision_summary = db.Column(db.Text, nullable=True)
    raw_payload = db.Column(db.JSON, nullable=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    incidents = db.relationship("Incident", back_populates="alert", lazy="dynamic")

    __table_args__ = (
        db.CheckConstraint(
            "severity IN ('Low', 'Medium', 'High', 'Critical')",
            name="ck_alerts_valid_severity",
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "alert_code": self.alert_code,
            "alert_type": self.alert_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "target_host": self.target_host,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "description": self.description,
            "source": self.source,
            "failed_attempts": self.failed_attempts,
            "severity": self.severity,
            "status": self.status,
            "validation_passed": self.validation_passed,
            "validation_notes": self.validation_notes,
            "rule_score": self.rule_score,
            "threat_score": self.threat_score,
            "combined_score": self.combined_score,
            "decision_summary": self.decision_summary,
            "raw_payload": self.raw_payload or {},
            "ai_triage": (self.raw_payload or {}).get("ai_triage"),
            "is_demo": self.is_demo,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
