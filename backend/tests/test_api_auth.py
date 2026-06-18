"""API tests for authentication endpoints."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.database import get_db
from app.models import User
from app.services.auth_service import hash_password


def _make_user(db, username="apiuser", password="ApiPass123!", role="analyst", active=True):
    u = User(
        username=username,
        email=f"{username}@example.com",
        password_hash=hash_password(password),
        role=role,
        is_active=active,
        must_change_password=False,
    )
    db.add(u)
    db.flush()
    return u


def _raw_client(db) -> TestClient:
    """Client with DB override but no auth headers."""
    def _override():
        yield db
    fastapi_app.dependency_overrides[get_db] = _override
    c = TestClient(fastapi_app, raise_server_exceptions=True)
    return c


def test_login_success(db):
    _make_user(db, username="loginuser", password="LoginPass123!")
    c = _raw_client(db)
    try:
        r = c.post("/api/auth/login", json={"username": "loginuser", "password": "LoginPass123!"})
        assert r.status_code == 200
        body = r.json()
        assert body["user"]["username"] == "loginuser"
        assert "csrf_token" in body
        assert "cve_session" in r.cookies
    finally:
        fastapi_app.dependency_overrides.clear()


def test_login_wrong_password(db):
    _make_user(db, username="wrongpw", password="RealPass123!")
    c = _raw_client(db)
    try:
        r = c.post("/api/auth/login", json={"username": "wrongpw", "password": "WrongPass123!"})
        assert r.status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()


def test_login_unknown_user(db):
    c = _raw_client(db)
    try:
        r = c.post("/api/auth/login", json={"username": "nobody", "password": "SomePass123!"})
        assert r.status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()


def test_login_inactive_user(db):
    _make_user(db, username="inactive", password="InactPass123!", active=False)
    c = _raw_client(db)
    try:
        r = c.post("/api/auth/login", json={"username": "inactive", "password": "InactPass123!"})
        assert r.status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()


def test_me_with_valid_token(client):
    r = client.get("/api/auth/me")
    assert r.status_code == 200
    assert r.json()["username"] == "testadmin"
    assert r.json()["role"] == "superadmin"


def test_me_unauthenticated(db):
    c = _raw_client(db)
    try:
        r = c.get("/api/auth/me")
        assert r.status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()
