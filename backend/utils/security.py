"""Authentication, bcrypt hashing, JWT, and RBAC helpers for AIRS."""

from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable, Dict, Optional, Set, Tuple
import uuid

import bcrypt
import jwt
from flask import current_app, g, jsonify, request

# In-memory token revocation list for logout support (also persisted via audit log)
_REVOKED_JTIS: Set[str] = set()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    if not plain_password or len(plain_password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify plaintext password against stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except Exception:
        return False


def generate_jwt_token(user_id: int, username: str, role: str) -> Tuple[str, str, datetime]:
    """Create a signed HS256 JWT token with jti for revocation support."""
    now = datetime.now(timezone.utc)
    hours = int(current_app.config.get("JWT_EXPIRATION_HOURS", 12))
    expires_at = now + timedelta(hours=hours)
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(
        payload,
        current_app.config["SECRET_KEY"],
        algorithm=current_app.config.get("JWT_ALGORITHM", "HS256"),
    )
    return token, jti, expires_at


def decode_jwt_token(token: str) -> Dict[str, Any]:
    """Decode and validate JWT token, checking revocation list."""
    payload = jwt.decode(
        token,
        current_app.config["SECRET_KEY"],
        algorithms=[current_app.config.get("JWT_ALGORITHM", "HS256")],
    )
    jti = payload.get("jti")
    if jti and jti in _REVOKED_JTIS:
        raise jwt.InvalidTokenError("Token has been revoked.")
    return payload


def revoke_token_jti(jti: Optional[str]) -> None:
    """Add a JWT ID to the revocation set."""
    if jti:
        _REVOKED_JTIS.add(jti)


def clear_revoked_tokens() -> None:
    """Clear revoked tokens (useful in test isolation)."""
    _REVOKED_JTIS.clear()


def extract_bearer_token() -> Optional[str]:
    """Extract Bearer token from Authorization header."""
    auth_header = request.headers.get("Authorization", "").strip()
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header[7:].strip()
    return token or None


def require_auth(allowed_roles: Optional[Tuple[str, ...]] = None) -> Callable:
    """Decorator protecting routes with JWT verification and optional role checks."""
    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            from database import db
            from models.user import User

            token = extract_bearer_token()
            if not token:
                return jsonify({"error": "Authentication required. Missing Bearer token."}), 401

            try:
                payload = decode_jwt_token(token)
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Session expired. Please log in again."}), 401
            except jwt.InvalidTokenError as exc:
                return jsonify({"error": f"Invalid authentication token: {exc}"}), 401

            user_id = payload.get("sub")
            user = db.session.get(User, int(user_id)) if user_id and str(user_id).isdigit() else None
            if not user or not user.is_active:
                return jsonify({"error": "User account not found or deactivated."}), 401

            if allowed_roles and user.role not in allowed_roles:
                return jsonify({
                    "error": "Forbidden. Insufficient role permissions.",
                    "required_roles": list(allowed_roles),
                    "current_role": user.role,
                }), 403

            g.current_user = user
            g.jwt_payload = payload
            return fn(*args, **kwargs)

        return wrapper
    return decorator
