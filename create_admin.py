import argparse
import sqlite3
from getpass import getpass

from app import create_app
from database import create_user, get_user_by_username
from security import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a SecureShield admin user.")
    parser.add_argument("username", help="Admin username")
    parser.add_argument("password", nargs="?", help="Admin password. If omitted, you will be prompted securely.")
    args = parser.parse_args()

    password = args.password or getpass("Admin password: ")
    if len(password) < 8:
        raise SystemExit("Admin password must contain at least 8 characters.")

    app = create_app()
    with app.app_context():
        username = args.username.strip().lower()
        if get_user_by_username(username) is not None:
            raise SystemExit(f"User '{username}' already exists.")
        try:
            user_id = create_user(username=username, password_hash=hash_password(password), role="admin")
        except sqlite3.IntegrityError as exc:
            raise SystemExit(str(exc)) from exc

    print(f"Admin created successfully: id={user_id}, username={username}, role=admin")


if __name__ == "__main__":
    main()
