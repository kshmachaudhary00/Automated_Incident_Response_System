"""Threat intelligence lookup records from AbuseIPDB, VirusTotal, and AlienVault OTX."""

from datetime import datetime, timezone
from database import db


def utcnow():
    return datetime.now(timezone.utc)


class ThreatIntelligence(db.Model):
    __tablename__ = "threat_intelligence"

    id = db.Column(db.Integer, primary_key=True)
    indicator = db.Column(db.String(512), nullable=False, index=True)
    indicator_type = db.Column(db.String(16), nullable=False, default="ip")
    provider = db.Column(db.String(32), nullable=False, index=True)
    is_demo_mode = db.Column(db.Boolean, nullable=False, default=True)
    abuse_confidence_score = db.Column(db.Integer, nullable=True)
    country_code = db.Column(db.String(16), nullable=True)
    usage_type = db.Column(db.String(120), nullable=True)
    isp = db.Column(db.String(180), nullable=True)
    malicious_count = db.Column(db.Integer, nullable=True)
    suspicious_count = db.Column(db.Integer, nullable=True)
    harmless_count = db.Column(db.Integer, nullable=True)
    pulse_count = db.Column(db.Integer, nullable=True)
    threat_summary = db.Column(db.Text, nullable=True)
    raw_response = db.Column(db.JSON, nullable=True)
    status = db.Column(db.String(24), nullable=False, default="success")
    error_message = db.Column(db.Text, nullable=True)
    checked_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "provider": self.provider,
            "is_demo_mode": self.is_demo_mode,
            "abuse_confidence_score": self.abuse_confidence_score,
            "country_code": self.country_code,
            "usage_type": self.usage_type,
            "isp": self.isp,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "harmless_count": self.harmless_count,
            "pulse_count": self.pulse_count,
            "threat_summary": self.threat_summary,
            "raw_response": self.raw_response or {},
            "status": self.status,
            "error_message": self.error_message,
            "checked_at": self.checked_at.isoformat() if self.checked_at else None,
        }
