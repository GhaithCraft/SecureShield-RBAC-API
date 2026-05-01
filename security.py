from __future__ import annotations

from datetime import datetime, timezone
from functools import wraps
from typing import Callable, Iterable, Optional
from uuid import uuid4

import jwt
from flask import current_app, g, jsonify, request
from flask_bcrypt import Bcrypt

from database import get_user_by_id, is_token_blacklisted


bcrypt = Bcrypt()


def hash_password(password: str) -> str:
    """Hash a password with bcrypt. Bcrypt automatically generates a salt."""
    return bcrypt.generate_password_hash(password).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.check_password_hash(password_hash, password)


def create_access_token(user) -> tuple[str, datetime]:
    now = datetime.now(timezone.utc)
    exp = now + current_app.config["JWT_EXPIRES_DELTA"]

    payload = {
        "sub": str(user["id"]),
        "username": user["username"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": str(uuid4()),
    }
    token = jwt.encode(
        payload,
        current_app.config["JWT_SECRET"],
        algorithm=current_app.config["JWT_ALGORITHM"],
    )
    return token, exp


def get_bearer_token() -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header.replace("Bearer ", "", 1).strip()
    return token or None


def decode_token(token: str) -> dict:
    return jwt.decode(
        token,
        current_app.config["JWT_SECRET"],
        algorithms=[current_app.config["JWT_ALGORITHM"]],
    )


def auth_required(allowed_roles: Optional[Iterable[str]] = None) -> Callable:
    """Protect a route and optionally restrict it to specific roles."""

    def decorator(route_function: Callable) -> Callable:
        @wraps(route_function)
        def wrapper(*args, **kwargs):
            token = get_bearer_token()
            if token is None:
                return jsonify({"error": "Missing Bearer token in Authorization header."}), 401

            try:
                payload = decode_token(token)
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token has expired. Please log in again."}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid or tampered token. Signature verification failed."}), 401

            jti = payload.get("jti")
            if not jti or is_token_blacklisted(jti):
                return jsonify({"error": "Token has been revoked. Please log in again."}), 401

            user_id = payload.get("sub")
            if not user_id or not str(user_id).isdigit():
                return jsonify({"error": "Invalid token subject."}), 401

            user = get_user_by_id(int(user_id))
            if user is None:
                return jsonify({"error": "Token belongs to a user that no longer exists."}), 401

            g.current_user = user
            g.jwt_payload = payload
            g.current_token = token

            if allowed_roles is not None and user["role"] not in set(allowed_roles):
                return jsonify(
                    {
                        "error": "Forbidden: your role does not have permission to perform this action.",
                        "required_roles": list(allowed_roles),
                        "your_role": user["role"],
                    }
                ), 403

            return route_function(*args, **kwargs)

        return wrapper

    return decorator
