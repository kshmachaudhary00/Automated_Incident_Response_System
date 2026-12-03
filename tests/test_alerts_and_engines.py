"""Tests for alert validation, rule/decision engines, incident creation, and deduplication."""

from conftest import auth_headers
from models import Incident


def test_alert_validation_rejects_invalid_ip_and_type(client, seeded_users):
    headers = auth_headers(client, "soc_analyst", "AnalystPass123!")

    bad_ip = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "Port scanning",
            "source_ip": "999.999.999.999; rm -rf /",
            "description": "Invalid IP injection test",
        },
    )
    assert bad_ip.status_code == 400
    assert "validation" in bad_ip.get_json()["error"].lower()

    bad_type = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "Unknown Attack Type",
            "source_ip": "198.51.100.25",
            "description": "Unsupported alert type test",
        },
    )
    assert bad_type.status_code == 400


def test_severity_classification_thresholds_and_incident_creation(app, client, seeded_users):
    headers = auth_headers(client, "soc_analyst", "AnalystPass123!")

    # Low alert (1-2 failed attempts on private/clean IP) -> No incident
    low_resp = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "Multiple failed login attempts",
            "source_ip": "10.0.50.12",
            "failed_attempts": 2,
            "description": "Two failed login attempts from internal subnet.",
        },
    )
    assert low_resp.status_code == 201
    low_data = low_resp.get_json()
    assert low_data["alert"]["severity"] == "Low"
    assert low_data["incident"] is None

    # Critical alert (10+ failed attempts) -> Automatic Incident + Response Action
    crit_resp = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "Brute force attack",
            "source_ip": "185.220.101.47",
            "failed_attempts": 15,
            "description": "15 SSH brute-force attempts detected.",
        },
    )
    assert crit_resp.status_code == 201
    crit_data = crit_resp.get_json()
    assert crit_data["alert"]["severity"] == "Critical"
    assert crit_data["incident"] is not None
    assert crit_data["incident"]["severity"] == "Critical"
    assert len(crit_data["response_actions"]) >= 1

    # Duplicate identical high/critical alert correlates instead of duplicating incident
    dup_resp = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "Brute force attack",
            "source_ip": "185.220.101.47",
            "failed_attempts": 12,
            "description": "Continued SSH brute-force attempts from same source.",
        },
    )
    assert dup_resp.status_code == 201
    assert dup_resp.get_json()["incident"]["occurrence_count"] == 2
    with app.app_context():
        assert Incident.query.filter_by(source_ip="185.220.101.47").count() == 1


def test_demo_alert_and_log_ingestion(client, seeded_users):
    headers = auth_headers(client, "soc_analyst", "AnalystPass123!")

    demo = client.post("/api/alerts/demo", headers=headers, json={"scenario_index": 0})
    assert demo.status_code == 201
    assert demo.get_json()["alert"]["is_demo"] is True

    logs = client.post(
        "/api/alerts/ingest-logs",
        headers=headers,
        json={
            "logs": "Dec 03 01:40:12 srv-auth-01 sshd: Failed password for admin from 203.0.113.99 port 22"
        },
    )
    assert logs.status_code == 201
    assert logs.get_json()["ingested_count"] == 1
