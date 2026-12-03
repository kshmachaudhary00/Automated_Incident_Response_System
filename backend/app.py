"""Flask application entry point for Automated Incident Response System (AIRS)."""

import os
from pathlib import Path
import sys

# Ensure backend directory is on sys.path whether run from root or backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from config import Config
from database import db, migrate
from database.seed import bootstrap_initial_admin_from_env, ensure_default_hosts, ensure_default_policies
import models  # noqa: F401 - register all SQLAlchemy models
from routes.admin_routes import admin_bp
from routes.alert_routes import alerts_bp
from routes.audit_routes import audit_bp
from routes.auth_routes import auth_bp
from routes.dashboard_routes import dashboard_bp
from routes.incident_routes import incidents_bp
from routes.integration_routes import integrations_bp
from routes.ingest_routes import ingest_bp
from routes.log_routes import logs_bp
from routes.notification_routes import notifications_bp
from routes.response_routes import responses_bp
from routes.threat_routes import threat_bp


def create_app(config_object=Config) -> Flask:
    """Application factory creating configured Flask instance."""
    app = Flask(
        __name__,
        static_folder=config_object.FRONTEND_DIR,
        static_url_path="",
    )
    app.config.from_object(config_object)

    CORS(app, resources={r"/api/*": {"origins": "*"}})

    db.init_app(app)
    migrate.init_app(app, db, directory=str(BACKEND_DIR / "migrations"))

    # Register REST API blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(threat_bp)
    app.register_blueprint(responses_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(integrations_bp)
    app.register_blueprint(ingest_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(admin_bp)

    @app.get("/api/health")
    def health():
        db.session.execute(text("SELECT 1"))
        return jsonify({
            "status": "ok",
            "service": "Automated Incident Response System (AIRS)",
            "response_mode": app.config.get("RESPONSE_MODE", "simulation"),
            "checks": {"database": "ready"},
        })

    # Serve frontend pages cleanly
    @app.get("/")
    def serve_index():
        return send_from_directory(app.config["FRONTEND_DIR"], "index.html")

    @app.get("/<path:filename>")
    def serve_frontend(filename: str):
        if filename.startswith("api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        full_path = Path(app.config["FRONTEND_DIR"]) / filename
        if full_path.is_file():
            return send_from_directory(app.config["FRONTEND_DIR"], filename)
        return send_from_directory(app.config["FRONTEND_DIR"], "index.html")

    @app.errorhandler(404)
    def not_found(err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(413)
    def request_too_large(err):
        return jsonify({"error": "Request exceeds the 128 KB intake limit."}), 413

    @app.errorhandler(OperationalError)
    def db_connection_error(err):
        db.session.rollback()
        return jsonify({
            "error": "Database connection failed. Verify DATABASE_URL password in backend/.env and ensure PostgreSQL is running."
        }), 503

    @app.errorhandler(500)
    def internal_error(err):
        db.session.rollback()
        return jsonify({"error": "Internal server error."}), 500

    with app.app_context():
        if not app.config.get("TESTING"):
            try:
                db.create_all()
                ensure_default_policies()
                ensure_default_hosts()
                bootstrap_initial_admin_from_env()
            except Exception as exc:
                app.logger.warning("Database initialization deferred: %s", exc)

    return app


if "pytest" not in sys.modules:
    app = create_app()


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
