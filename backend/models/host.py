"""Host model representing monitored endpoints and their isolation state."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class Host(db.Model):
    __tablename__ = "hosts"

    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(253), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=False, index=True)
    os_type = db.Column(db.String(64), nullable=False, default="Ubuntu 22.04 LTS")
    department = db.Column(db.String(80), nullable=False, default="Infrastructure")
    criticality = db.Column(db.String(24), nullable=False, default="High")
    isolation_status = db.Column(db.String(32), nullable=False, default="normal", index=True)
    last_incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    isolated_at = db.Column(db.DateTime(timezone=True), nullable=True)
    restored_at = db.Column(db.DateTime(timezone=True), nullable=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        db.CheckConstraint(
            "isolation_status IN ('normal', 'isolated_simulated', 'isolated_real')",
            name="ck_hosts_valid_isolation_status",
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "os_type": self.os_type,
            "department": self.department,
            "criticality": self.criticality,
            "isolation_status": self.isolation_status,
            "last_incident_id": self.last_incident_id,
            "isolated_at": self.isolated_at.isoformat() if self.isolated_at else None,
            "restored_at": self.restored_at.isoformat() if self.restored_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
