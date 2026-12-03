"""Authentication and initial admin setup routes."""

from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, request
from database import db
from models.user import User
from services.audit_service import record_audit
from utils.security import (
    generate_jwt_token,
    hash_password,
    require_auth,
    revoke_token_jti,
    verify_password,
)
from utils.validators import sanitize_text

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.get("/setup-status")
def setup_status():
    """Indicate whether initial administrator account setup is required."""
    user_count = User.query.count()
    return jsonify({"needs_setup": user_count == 0, "user_count": user_count})


@auth_bp.post("/setup")
def initial_admin_setup():
    """Secure one-time initial administrator creation when no users exist."""
    if User.query.count() > 0:
        return jsonify({"error": "Initial setup already completed. Please log in."}), 403

    data = request.get_json(silent=True) or {}
    username = sanitize_text(data.get("username"), 80)
    email = sanitize_text(data.get("email"), 160)
    full_name = sanitize_text(data.get("full_name") or "SOC Administrator", 120)
    password = data.get("password") or ""

    if not username or len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if not email or "@" not in email:
        return jsonify({"error": "A valid email address is required."}), 400
    if len(password) < 8:
        return jsonify({"error": "Admin password must be at least 8 characters long."}), 400

    admin = User(
        username=username,
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
    )
    db.session.add(admin)
    db.session.flush()

    record_audit(
        event_type="ADMIN_SETUP",
        description=f"Initial administrator '{username}' registered via secure setup.",
        actor_id=admin.id,
        actor_name=username,
        action_status="success",
    )
    db.session.commit()

    token, _, expires_at = generate_jwt_token(admin.id, admin.username, admin.role)
    return jsonify({
        "message": "Initial administrator created successfully.",
        "token": token,
        "expires_at": expires_at.isoformat(),
        "user": admin.to_dict(),
    }), 201


@auth_bp.post("/login")
def login():
    """Authenticate user with bcrypt password check and return JWT."""
    data = request.get_json(silent=True) or {}
    username = sanitize_text(data.get("username"), 160)
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = User.query.filter(
        (User.username == username) | (User.email == username)
    ).first()

    if not user or not verify_password(password, user.password_hash):
        record_audit(
            event_type="USER_LOGIN_FAILED",
            description=f"Failed login attempt for username '{username}'.",
            actor_name=username or "UNKNOWN",
            action_status="failure",
            commit=True,
        )
        return jsonify({"error": "Invalid username or password."}), 401

    if not user.is_active:
        return jsonify({"error": "Account is disabled. Contact an administrator."}), 403

    user.last_login_at = datetime.now(timezone.utc)
    token, _, expires_at = generate_jwt_token(user.id, user.username, user.role)

    record_audit(
        event_type="USER_LOGIN",
        description=f"User '{user.username}' ({user.role}) logged in.",
        actor_id=user.id,
        actor_name=user.username,
        action_status="success",
    )
    db.session.commit()

    return jsonify({
        "token": token,
        "expires_at": expires_at.isoformat(),
        "user": user.to_dict(),
    })


@auth_bp.post("/logout")
@require_auth()
def logout():
    """Revoke current JWT session token and log audit event."""
    jti = g.jwt_payload.get("jti")
    revoke_token_jti(jti)
    record_audit(
        event_type="USER_LOGOUT",
        description=f"User '{g.current_user.username}' logged out.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="success",
        commit=True,
    )
    return jsonify({"message": "Logged out successfully."})


@auth_bp.get("/me")
@require_auth()
def me():
    """Return authenticated user profile."""
    return jsonify({"user": g.current_user.to_dict()})


@auth_bp.post("/change-password")
@require_auth()
def change_password():
    """Change current user's password."""
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if not verify_password(current_password, g.current_user.password_hash):
        return jsonify({"error": "Current password is incorrect."}), 400
    if len(new_password) < 8:
        return jsonify({"error": "New password must be at least 8 characters long."}), 400

    g.current_user.password_hash = hash_password(new_password)
    g.current_user.must_change_password = False
    record_audit(
        event_type="PASSWORD_CHANGED",
        description=f"User '{g.current_user.username}' updated their password.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="success",
    )
    db.session.commit()
    return jsonify({"message": "Password updated successfully."})
