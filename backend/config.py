"""Configuration module for Automated Incident Response System (AIRS)."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
ENV_PATH = BASE_DIR / ".env"

if ENV_PATH.exists():
    load_dotenv(dotenv_path=ENV_PATH)


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class Config:
    """Base application configuration loaded from environment variables."""

    SECRET_KEY = os.getenv("SECRET_KEY") or "dev-insecure-fallback-change-in-env"
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRATION_HOURS = _int_env("JWT_EXPIRATION_HOURS", 12)

    _raw_db_url = os.getenv(
        "DATABASE_URL",
        "postgresql://postgres:postgres@localhost:5432/airs_db",
    )
    if _raw_db_url.startswith("postgresql://"):
        _raw_db_url = _raw_db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
    elif _raw_db_url.startswith("postgres://"):
        _raw_db_url = _raw_db_url.replace("postgres://", "postgresql+psycopg2://", 1)

    SQLALCHEMY_DATABASE_URI = _raw_db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }

    # Safety: Default response mode MUST be simulation
    RESPONSE_MODE = (os.getenv("RESPONSE_MODE") or "simulation").strip().lower()
    if RESPONSE_MODE not in ("simulation", "real"):
        RESPONSE_MODE = "simulation"
    AUTO_EXECUTE_REAL_IP_BLOCKS = os.getenv("AUTO_EXECUTE_REAL_IP_BLOCKS", "false").strip().lower() in {"1", "true", "yes", "on"}

    # External API keys (never exposed to frontend)
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
    TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    GMAIL_ACCESS_TOKEN = os.getenv("GMAIL_ACCESS_TOKEN", "").strip()
    GMAIL_SENDER_EMAIL = os.getenv("GMAIL_SENDER_EMAIL", "").strip()
    GMAIL_RECIPIENT_EMAIL = os.getenv("GMAIL_RECIPIENT_EMAIL", "").strip()

    # Optional AI triage. Event details are sent to OpenAI only when a key is set.
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
    OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini").strip() or "gpt-4.1-mini"
    AI_TRIAGE_MIN_SEVERITY = os.getenv("AI_TRIAGE_MIN_SEVERITY", "Medium").strip().title()
    if AI_TRIAGE_MIN_SEVERITY not in {"Low", "Medium", "High", "Critical"}:
        AI_TRIAGE_MIN_SEVERITY = "Medium"

    # Machine-to-machine intake uses a separate shared token from dashboard JWTs.
    INGEST_API_TOKEN = os.getenv("INGEST_API_TOKEN", "").strip()
    SYSLOG_BIND_HOST = os.getenv("SYSLOG_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    SYSLOG_PORT = _int_env("SYSLOG_PORT", 5514)
    SYSLOG_ALLOWED_NETWORKS = tuple(
        item.strip()
        for item in os.getenv("SYSLOG_ALLOWED_NETWORKS", "127.0.0.1/32,::1/128").split(",")
        if item.strip()
    )
    MAX_CONTENT_LENGTH = 131072
    LOG_RETENTION_DAYS = _int_env("LOG_RETENTION_DAYS", 30)

    API_REQUEST_TIMEOUT_SECONDS = _int_env("API_REQUEST_TIMEOUT_SECONDS", 8)

    # Configurable failed-login thresholds used by production intake and demos.
    RULE_FAILED_LOGIN_LOW_MAX = _int_env("RULE_FAILED_LOGIN_LOW_MAX", 2)
    RULE_FAILED_LOGIN_MEDIUM_MAX = _int_env("RULE_FAILED_LOGIN_MEDIUM_MAX", 4)
    RULE_FAILED_LOGIN_HIGH_MAX = _int_env("RULE_FAILED_LOGIN_HIGH_MAX", 9)
    RULE_FAILED_LOGIN_CRITICAL_MIN = _int_env("RULE_FAILED_LOGIN_CRITICAL_MIN", 10)

    # Initial admin bootstrap settings
    INITIAL_ADMIN_USERNAME = os.getenv("INITIAL_ADMIN_USERNAME", "admin").strip()
    INITIAL_ADMIN_EMAIL = os.getenv("INITIAL_ADMIN_EMAIL", "admin@airs.local").strip()
    INITIAL_ADMIN_PASSWORD = os.getenv("INITIAL_ADMIN_PASSWORD", "").strip()

    FRONTEND_DIR = str(PROJECT_ROOT / "frontend")
    JSON_SORT_KEYS = False


class TestingConfig(Config):
    """Testing configuration using isolated in-memory or test database."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = os.getenv("TEST_DATABASE_URL", "sqlite:///:memory:")
    SECRET_KEY = "test-secret-key-for-unit-tests-exceeding-32-bytes-hmac-sha256"
    RESPONSE_MODE = "simulation"
    ABUSEIPDB_API_KEY = ""
    VIRUSTOTAL_API_KEY = ""
    OTX_API_KEY = ""
    TELEGRAM_BOT_TOKEN = ""
    TELEGRAM_CHAT_ID = ""
    GMAIL_ACCESS_TOKEN = ""
    OPENAI_API_KEY = ""
    INGEST_API_TOKEN = "test-ingest-token-for-airs-tests-1234"
    SYSLOG_BIND_HOST = "127.0.0.1"
    SYSLOG_PORT = 5514
    SYSLOG_ALLOWED_NETWORKS = ("127.0.0.1/32", "::1/128")
