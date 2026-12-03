"""BlockedIP model tracking active and rolled-back IP blocks."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class BlockedIP(db.Model):
    __tablename__ = "blocked_ips"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), nullable=False, index=True)
    reason = db.Column(db.Text, nullable=False)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    response_action_id = db.Column(db.Integer, db.ForeignKey("response_actions.id", ondelete="SET NULL"), nullable=True)
    mode = db.Column(db.String(24), nullable=False, default="simulation")
    status = db.Column(db.String(24), nullable=False, default="active", index=True)
    blocked_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    blocked_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    unblocked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    unblocked_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    __table_args__ = (
        db.CheckConstraint("mode IN ('simulation', 'real')", name="ck_blocked_ips_valid_mode"),
        db.CheckConstraint("status IN ('active', 'unblocked')", name="ck_blocked_ips_valid_status"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "reason": self.reason,
            "incident_id": self.incident_id,
            "response_action_id": self.response_action_id,
            "mode": self.mode,
            "status": self.status,
            "blocked_by": self.blocked_by,
            "blocked_at": self.blocked_at.isoformat() if self.blocked_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "unblocked_at": self.unblocked_at.isoformat() if self.unblocked_at else None,
            "unblocked_by": self.unblocked_by,
        }
