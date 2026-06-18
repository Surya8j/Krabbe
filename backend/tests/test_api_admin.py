"""API tests for admin user-management endpoints."""
from __future__ import annotations

import uuid

from app.models import User
from app.models.session import UserSession
from app.services.auth_service import create_access_token, hash_password


def test_list_users_includes_self(client):
    r = client.get("/api/admin/users")
    assert r.status_code == 200
    usernames = [u["username"] for u in r.json()]
    assert "testadmin" in usernames


def test_list_users_response_fields(client):
    r = client.get("/api/admin/users")
    assert r.status_code == 200
    user = r.json()[0]
    for field in ("id", "username", "role", "is_active", "must_change_password"):
        assert field in user


def test_create_user_returns_temp_password(client):
    r = client.post("/api/admin/users", json={
        "username": "newanalyst42",
        "email": "newanalyst42@example.com",
        "role": "analyst",
    })
    assert r.status_code == 201
    body = r.json()
    assert body["user"]["username"] == "newanalyst42"
    assert body["user"]["role"] == "analyst"
    assert "temp_password" in body
    assert len(body["temp_password"]) >= 8


def test_create_duplicate_user_conflicts(client):
    client.post("/api/admin/users", json={"username": "dup-admin-user", "role": "analyst"})
    r = client.post("/api/admin/users", json={"username": "dup-admin-user", "role": "analyst"})
    assert r.status_code == 409


def test_create_superadmin_forbidden(client):
    r = client.post("/api/admin/users", json={
        "username": "evil-superadmin",
        "role": "superadmin",
    })
    assert r.status_code == 403


def test_analyst_cannot_list_users(client, db):
    """Non-admin role must get 403."""
    u = User(
        username="plain-analyst-99",
        email="analyst99@example.com",
        password_hash=hash_password("Pass123!abcdef"),
        role="analyst",
        is_active=True,
        must_change_password=False,
    )
    db.add(u)
    db.flush()

    jti = str(uuid.uuid4())
    db.add(UserSession(jti=jti, user_id=u.id, ip_address="127.0.0.1", user_agent="pytest"))
    db.flush()

    token = create_access_token(u, jti=jti)
    r = client.get("/api/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
