from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, g, jsonify, request

from config import Config
from database import (
    blacklist_token,
    cleanup_expired_blacklist_tokens,
    close_db,
    create_user,
    delete_user_by_id,
    get_user_by_username,
    init_db,
)
from security import auth_required, bcrypt, create_access_token, hash_password, verify_password


def configure_security_logger(app: Flask) -> None:
    log_path = Path(app.config["SECURITY_LOG_FILE"])
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("secureshield.security")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not any(isinstance(handler, logging.FileHandler) and handler.baseFilename == str(log_path) for handler in logger.handlers):
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s UTC | %(levelname)s | %(message)s"))
        logger.addHandler(file_handler)

    app.security_logger = logger  # type: ignore[attr-defined]


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)

    bcrypt.init_app(app)
    app.teardown_appcontext(close_db)
    configure_security_logger(app)

    with app.app_context():
        init_db()
        cleanup_expired_blacklist_tokens()

    @app.after_request
    def log_forbidden_attempts(response):
        """Defensive logging middleware for every 403 Forbidden response."""
        if response.status_code == 403:
            user = getattr(g, "current_user", None)
            username = user["username"] if user is not None else "anonymous"
            role = user["role"] if user is not None else "unknown"
            action = f"{request.method} {request.path}"
            app.security_logger.info(  # type: ignore[attr-defined]
                "403 Forbidden | user=%s | role=%s | action=%s | ip=%s | endpoint=%s",
                username,
                role,
                action,
                request.remote_addr,
                request.endpoint,
            )
        return response

    @app.get("/")
    def home():
        return jsonify(
            {
                "project": "SecureShield - RBAC API",
                "status": "running",
                "available_endpoints": ["POST /register", "POST /login", "GET /profile", "DELETE /user/<id>", "POST /logout"],
            }
        )

    @app.post("/register")
    def register():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))

        if len(username) < 3:
            return jsonify({"error": "Username must contain at least 3 characters."}), 400
        if len(password) < 8:
            return jsonify({"error": "Password must contain at least 8 characters."}), 400

        try:
            user_id = create_user(username=username, password_hash=hash_password(password), role="user")
        except sqlite3.IntegrityError:
            return jsonify({"error": "Username already exists."}), 409

        return jsonify({"message": "User registered successfully.", "id": user_id, "username": username, "role": "user"}), 201

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))

        user = get_user_by_username(username)
        if user is None or not verify_password(password, user["password_hash"]):
            return jsonify({"error": "Invalid username or password."}), 401

        token, expires_at = create_access_token(user)
        return jsonify(
            {
                "message": "Login successful.",
                "token_type": "Bearer",
                "access_token": token,
                "expires_at_utc": expires_at.isoformat(),
                "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
            }
        )

    @app.get("/profile")
    @auth_required(allowed_roles={"user", "admin"})
    def profile():
        user = g.current_user
        return jsonify(
            {
                "message": "Profile access granted.",
                "profile": {"id": user["id"], "username": user["username"], "role": user["role"], "created_at": user["created_at"]},
            }
        )

    @app.delete("/user/<int:user_id>")
    @auth_required(allowed_roles={"admin"})
    def delete_user(user_id: int):
        current_user = g.current_user
        if int(current_user["id"]) == int(user_id):
            return jsonify({"error": "Admins cannot delete their own account from this endpoint."}), 400

        deleted = delete_user_by_id(user_id)
        if not deleted:
            return jsonify({"error": "User not found."}), 404

        return jsonify({"message": "User deleted successfully.", "deleted_user_id": user_id})

    @app.post("/logout")
    @auth_required(allowed_roles={"user", "admin"})
    def logout():
        payload = g.jwt_payload
        token = g.current_token
        exp_timestamp = int(payload["exp"])
        expires_at = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc).isoformat()
        blacklist_token(jti=payload["jti"], token=token, expires_at=expires_at)
        return jsonify({"message": "Logout successful. Token has been revoked."})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
