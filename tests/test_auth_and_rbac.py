"""Tests for authentication, initial setup, JWT revocation, RBAC, and append-only audit logs."""

import pytest
from conftest import auth_headers
from database import db
from models import AuditLog


def test_initial_admin_setup_flow(client):
    status = client.get("/api/auth/setup-status")
    assert status.status_code == 200
    assert status.get_json()["needs_setup"] is True

    resp = client.post(
        "/api/auth/setup",
        json={
            "username": "firstadmin",
            "email": "first@airs.local",
            "full_name": "First Admin",
            "password": "StrongPassword123",
        },
    )
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["user"]["role"] == "admin"
    assert "token" in data

    # Second setup attempt must be forbidden
    second = client.post(
        "/api/auth/setup",
        json={
            "username": "attacker",
            "email": "atk@airs.local",
            "password": "StrongPassword123",
        },
    )
    assert second.status_code == 403


def test_login_logout_and_token_revocation(client, seeded_users):
    bad = client.post("/api/auth/login", json={"username": "soc_admin", "password": "wrong"})
    assert bad.status_code == 401

    headers = auth_headers(client, "soc_admin", "AdminPass123!")
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.get_json()["user"]["username"] == "soc_admin"

    logout = client.post("/api/auth/logout", headers=headers)
    assert logout.status_code == 200

    # Revoked token should no longer work
    me_after = client.get("/api/auth/me", headers=headers)
    assert me_after.status_code == 401


def test_rbac_analyst_cannot_access_admin_endpoints(client, seeded_users):
    analyst_headers = auth_headers(client, "soc_analyst", "AnalystPass123!")

    users_resp = client.get("/api/users", headers=analyst_headers)
    assert users_resp.status_code == 403

    settings_resp = client.patch(
        "/api/settings",
        headers=analyst_headers,
        json={"rule_thresholds": {"low_max": 1, "medium_max": 3, "high_max": 6, "critical_min": 8}},
    )
    assert settings_resp.status_code == 403


def test_audit_logs_are_append_only(app, client, seeded_users):
    headers = auth_headers(client, "soc_admin", "AdminPass123!")
    logs_resp = client.get("/api/audit-logs", headers=headers)
    assert logs_resp.status_code == 200
    assert logs_resp.get_json()["total"] >= 1

    with app.app_context():
        log_entry = AuditLog.query.first()
        log_entry.description = "Tampered description"
        with pytest.raises(PermissionError):
            db.session.commit()
        db.session.rollback()

        log_entry = AuditLog.query.first()
        db.session.delete(log_entry)
        with pytest.raises(PermissionError):
            db.session.commit()
        db.session.rollback()
