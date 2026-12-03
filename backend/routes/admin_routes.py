"""Admin routes for response policies, user management, settings, and demo seeding."""

from flask import Blueprint, current_app, g, jsonify, request
from database import db
from database.seed import seed_demo_data
from models import ResponsePolicy, User
from services.audit_service import record_audit
from utils.security import hash_password, require_auth
from utils.validators import sanitize_text

admin_bp = Blueprint("admin", __name__, url_prefix="/api")


# --- Response Policies ---

@admin_bp.get("/policies")
@require_auth()
def list_policies():
    """List all response policies."""
    policies = ResponsePolicy.query.order_by(ResponsePolicy.id.asc()).all()
    return jsonify({"items": [p.to_dict() for p in policies]})


@admin_bp.post("/policies")
@require_auth(allowed_roles=("admin",))
def create_policy():
    """Create a new response policy (Admin only)."""
    data = request.get_json(silent=True) or {}
    name = sanitize_text(data.get("name"), 120)
    severity_trigger = sanitize_text(data.get("severity_trigger"), 24)
    action_type = sanitize_text(data.get("action_type"), 32)
    description = sanitize_text(data.get("description"), 500)

    if not name or severity_trigger not in ("Low", "Medium", "High", "Critical") or action_type not in ("ip_block", "host_isolation"):
        return jsonify({"error": "Invalid policy fields. Check name, severity_trigger, and action_type."}), 400
    if ResponsePolicy.query.filter_by(name=name).first():
        return jsonify({"error": "Policy with this name already exists."}), 409

    policy = ResponsePolicy(
        name=name,
        description=description,
        severity_trigger=severity_trigger,
        action_type=action_type,
        auto_execute=bool(data.get("auto_execute", False)),
        require_approval=bool(data.get("require_approval", True)),
        block_duration_minutes=max(5, int(data.get("block_duration_minutes", 360))),
        is_enabled=bool(data.get("is_enabled", True)),
        updated_by=g.current_user.id,
    )
    db.session.add(policy)
    db.session.flush()
    record_audit(
        event_type="POLICY_CREATED",
        description=f"Admin '{g.current_user.username}' created response policy '{policy.name}'.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"policy": policy.to_dict()}), 201


@admin_bp.patch("/policies/<int:policy_id>")
@require_auth(allowed_roles=("admin",))
def update_policy(policy_id: int):
    """Update response policy configuration (Admin only)."""
    policy = ResponsePolicy.query.get_or_404(policy_id)
    data = request.get_json(silent=True) or {}

    if "is_enabled" in data:
        policy.is_enabled = bool(data["is_enabled"])
    if "auto_execute" in data:
        policy.auto_execute = bool(data["auto_execute"])
    if "require_approval" in data:
        policy.require_approval = bool(data["require_approval"])
    if "block_duration_minutes" in data:
        policy.block_duration_minutes = max(5, int(data["block_duration_minutes"]))
    if "description" in data:
        policy.description = sanitize_text(data["description"], 500)

    policy.updated_by = g.current_user.id
    record_audit(
        event_type="CONFIG_CHANGE",
        description=f"Admin '{g.current_user.username}' updated policy '{policy.name}' (enabled={policy.is_enabled}, require_approval={policy.require_approval}, auto_execute={policy.auto_execute}).",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"policy": policy.to_dict()})


# --- User Management ---

@admin_bp.get("/users/analysts")
@require_auth()
def list_assignable_users():
    """Return active users for incident assignment dropdown."""
    users = User.query.filter_by(is_active=True).order_by(User.username.asc()).all()
    return jsonify({
        "items": [{"id": u.id, "username": u.username, "full_name": u.full_name, "role": u.role} for u in users]
    })


@admin_bp.get("/users")
@require_auth(allowed_roles=("admin",))
def list_users():
    """List all system users (Admin only)."""
    users = User.query.order_by(User.created_at.desc()).all()
    return jsonify({"items": [u.to_dict() for u in users]})


@admin_bp.post("/users")
@require_auth(allowed_roles=("admin",))
def create_user():
    """Create a new Admin or Security Analyst user (Admin only)."""
    data = request.get_json(silent=True) or {}
    username = sanitize_text(data.get("username"), 80)
    email = sanitize_text(data.get("email"), 160)
    full_name = sanitize_text(data.get("full_name") or username, 120)
    role = sanitize_text(data.get("role") or "analyst", 32).lower()
    password = data.get("password") or ""

    if not username or len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if not email or "@" not in email:
        return jsonify({"error": "Valid email is required."}), 400
    if role not in ("admin", "analyst"):
        return jsonify({"error": "Role must be 'admin' or 'analyst'."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400
    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email already exists."}), 409

    user = User(
        username=username,
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    db.session.add(user)
    db.session.flush()
    record_audit(
        event_type="USER_CREATED",
        description=f"Admin '{g.current_user.username}' created user '{username}' with role '{role}'.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="success",
    )
    db.session.commit()
    return jsonify({"user": user.to_dict()}), 201


@admin_bp.patch("/users/<int:user_id>")
@require_auth(allowed_roles=("admin",))
def update_user(user_id: int):
    """Update user role or active status (Admin only)."""
    user = User.query.get_or_404(user_id)
    data = request.get_json(silent=True) or {}

    if "role" in data:
        new_role = sanitize_text(data["role"], 32).lower()
        if new_role not in ("admin", "analyst"):
            return jsonify({"error": "Role must be 'admin' or 'analyst'."}), 400
        if user.id == g.current_user.id and new_role != "admin":
            return jsonify({"error": "You cannot demote your own active admin session."}), 400
        user.role = new_role

    if "is_active" in data:
        is_active = bool(data["is_active"])
        if user.id == g.current_user.id and not is_active:
            return jsonify({"error": "You cannot deactivate your own active admin account."}), 400
        user.is_active = is_active

    if "full_name" in data:
        user.full_name = sanitize_text(data["full_name"], 120)

    record_audit(
        event_type="USER_UPDATED",
        description=f"Admin '{g.current_user.username}' updated user '{user.username}' (role={user.role}, active={user.is_active}).",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="info",
    )
    db.session.commit()
    return jsonify({"user": user.to_dict()})


# --- Settings & Rule Thresholds ---

@admin_bp.get("/settings")
@require_auth()
def get_settings():
    """Return current runtime security settings (never exposes API keys)."""
    return jsonify({
        "response_mode": current_app.config.get("RESPONSE_MODE", "simulation"),
        "rule_thresholds": {
            "low_max": current_app.config.get("RULE_FAILED_LOGIN_LOW_MAX", 2),
            "medium_max": current_app.config.get("RULE_FAILED_LOGIN_MEDIUM_MAX", 4),
            "high_max": current_app.config.get("RULE_FAILED_LOGIN_HIGH_MAX", 9),
            "critical_min": current_app.config.get("RULE_FAILED_LOGIN_CRITICAL_MIN", 10),
        },
        "api_timeout_seconds": current_app.config.get("API_REQUEST_TIMEOUT_SECONDS", 8),
    })


@admin_bp.patch("/settings")
@require_auth(allowed_roles=("admin",))
def update_settings():
    """Update configurable rule engine thresholds at runtime (Admin only)."""
    data = request.get_json(silent=True) or {}
    thresholds = data.get("rule_thresholds") or {}

    try:
        low_max = int(thresholds.get("low_max", current_app.config["RULE_FAILED_LOGIN_LOW_MAX"]))
        med_max = int(thresholds.get("medium_max", current_app.config["RULE_FAILED_LOGIN_MEDIUM_MAX"]))
        high_max = int(thresholds.get("high_max", current_app.config["RULE_FAILED_LOGIN_HIGH_MAX"]))
        crit_min = int(thresholds.get("critical_min", current_app.config["RULE_FAILED_LOGIN_CRITICAL_MIN"]))
    except (TypeError, ValueError):
        return jsonify({"error": "Thresholds must be valid integers."}), 400

    if not (1 <= low_max < med_max < high_max < crit_min):
        return jsonify({
            "error": "Thresholds must satisfy 1 <= low_max < medium_max < high_max < critical_min."
        }), 400

    current_app.config["RULE_FAILED_LOGIN_LOW_MAX"] = low_max
    current_app.config["RULE_FAILED_LOGIN_MEDIUM_MAX"] = med_max
    current_app.config["RULE_FAILED_LOGIN_HIGH_MAX"] = high_max
    current_app.config["RULE_FAILED_LOGIN_CRITICAL_MIN"] = crit_min

    record_audit(
        event_type="CONFIG_CHANGE",
        description=f"Admin '{g.current_user.username}' updated rule thresholds: low<={low_max}, med<={med_max}, high<={high_max}, crit>={crit_min}.",
        actor_id=g.current_user.id,
        actor_name=g.current_user.username,
        action_status="info",
        commit=True,
    )
    return jsonify({
        "message": "Rule thresholds updated.",
        "rule_thresholds": {
            "low_max": low_max,
            "medium_max": med_max,
            "high_max": high_max,
            "critical_min": crit_min,
        },
    })


@admin_bp.post("/demo/seed")
@require_auth(allowed_roles=("admin",))
def trigger_demo_seed():
    """Seed initial demo records if alerts table is empty."""
    result = seed_demo_data()
    return jsonify(result)
