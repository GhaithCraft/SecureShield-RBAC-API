from pathlib import Path

import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SECURESHIELD_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("SECURITY_LOG_FILE", str(tmp_path / "security.log"))
    monkeypatch.setenv("JWT_SECRET", "test-secret-key")

    app = create_app()
    app.config.update(TESTING=True)

    with app.test_client() as client:
        yield client


def test_user_cannot_access_admin_delete_route(client):
    register = client.post("/register", json={"username": "normaluser", "password": "UserPass123!"})
    assert register.status_code == 201

    login = client.post("/login", json={"username": "normaluser", "password": "UserPass123!"})
    assert login.status_code == 200
    token = login.get_json()["access_token"]

    denied = client.delete("/user/1", headers={"Authorization": f"Bearer {token}"})
    assert denied.status_code == 403


def test_logout_revokes_token(client):
    client.post("/register", json={"username": "logoutuser", "password": "UserPass123!"})
    login = client.post("/login", json={"username": "logoutuser", "password": "UserPass123!"})
    token = login.get_json()["access_token"]

    logout = client.post("/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout.status_code == 200

    profile = client.get("/profile", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 401
