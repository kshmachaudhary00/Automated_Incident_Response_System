"""Pytest fixtures for Automated Incident Response System (AIRS)."""

from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from config import TestingConfig
from database import db
from database.seed import ensure_default_hosts, ensure_default_policies
from models import User
from utils.security import clear_revoked_tokens, hash_password


@pytest.fixture()
def app():
    clear_revoked_tokens()
    flask_app = create_app(TestingConfig)
    with flask_app.app_context():
        db.create_all()
        ensure_default_policies()
        ensure_default_hosts()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def seeded_users(app):
    admin = User(
        username="soc_admin",
        email="admin@airs.local",
        full_name="SOC Admin",
        password_hash=hash_password("AdminPass123!"),
        role="admin",
        is_active=True,
    )
    analyst = User(
        username="soc_analyst",
        email="analyst@airs.local",
        full_name="SOC Analyst",
        password_hash=hash_password("AnalystPass123!"),
        role="analyst",
        is_active=True,
    )
    db.session.add_all([admin, analyst])
    db.session.commit()
    return {"admin": admin, "analyst": analyst}


def auth_headers(client, username: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.get_json()
    token = resp.get_json()["token"]
    return {"Authorization": f"Bearer {token}"}
