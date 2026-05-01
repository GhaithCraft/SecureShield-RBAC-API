import sqlite3
from datetime import datetime, timezone
from typing import Optional

from flask import current_app, g


VALID_ROLES = {"user", "admin"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DB_PATH"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_: Optional[BaseException] = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Create the required tables if they do not already exist."""
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('user', 'admin')) DEFAULT 'user',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS token_blacklist (
            jti TEXT PRIMARY KEY,
            token TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
        CREATE INDEX IF NOT EXISTS idx_blacklist_expires_at ON token_blacklist(expires_at);
        """
    )
    db.commit()


def create_user(username: str, password_hash: str, role: str = "user") -> int:
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")

    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO users (username, password_hash, role, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (username, password_hash, role, utc_now_iso()),
    )
    db.commit()
    return int(cursor.lastrowid)


def get_user_by_username(username: str) -> Optional[sqlite3.Row]:
    return get_db().execute(
        "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def get_user_by_id(user_id: int) -> Optional[sqlite3.Row]:
    return get_db().execute(
        "SELECT id, username, password_hash, role, created_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


def delete_user_by_id(user_id: int) -> bool:
    db = get_db()
    cursor = db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return cursor.rowcount > 0


def blacklist_token(jti: str, token: str, expires_at: str) -> None:
    db = get_db()
    db.execute(
        """
        INSERT OR IGNORE INTO token_blacklist (jti, token, expires_at, revoked_at)
        VALUES (?, ?, ?, ?)
        """,
        (jti, token, expires_at, utc_now_iso()),
    )
    db.commit()


def is_token_blacklisted(jti: str) -> bool:
    row = get_db().execute(
        "SELECT 1 FROM token_blacklist WHERE jti = ? LIMIT 1",
        (jti,),
    ).fetchone()
    return row is not None


def cleanup_expired_blacklist_tokens() -> int:
    db = get_db()
    cursor = db.execute(
        "DELETE FROM token_blacklist WHERE expires_at < ?",
        (utc_now_iso(),),
    )
    db.commit()
    return int(cursor.rowcount)
