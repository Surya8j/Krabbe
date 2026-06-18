"""Tests for session management endpoints: /api/sessions/mine, /api/sessions/revoke, /api/sessions/all."""
from __future__ import annotations

import uuid

import pytest

from app.models import User
from app.models.session import UserSession
from app.services.auth_service import create_access_token, hash_password


# ── List own sessions ─────────────────────────────────────────────────────────

@pytest.mark.api
def test_list_my_sessions_includes_current(client, test_user):
    _, jti = test_user
    r = client.get("/api/sessions/mine")
    assert r.status_code == 200
    sessions = r.json()
    assert isinstance(sessions, list)
    assert len(sessions) >= 1
    assert any(s["jti"] == jti for s in sessions)


@pytest.mark.api
def test_list_my_sessions_shape(client):
    r = client.get("/api/sessions/mine")
    assert r.status_code == 200
    for s in r.json():
        assert "id" in s
        assert "jti" in s
        assert "ip_address" in s
        assert "is_active" in s


# ── Revoke session ────────────────────────────────────────────────────────────

@pytest.mark.api
def test_revoke_own_extra_session(client, test_user, db):
    """Revoking a second session for the same user should succeed."""
    user, _ = test_user
    extra = UserSession(
        jti=str(uuid.uuid4()), user_id=user.id,
        ip_address="127.0.0.1", user_agent="pytest-extra",
    )
    db.add(extra)
    db.flush()

    r = client.post(f"/api/sessions/revoke/{extra.id}")
    assert r.status_code == 200
    assert r.json()["ok"] is True

    db.refresh(extra)
    assert extra.revoked_at is not None


@pytest.mark.api
def test_revoke_nonexistent_session_returns_404(client):
    r = client.post("/api/sessions/revoke/999999")
    assert r.status_code == 404


@pytest.mark.api
def test_non_admin_cannot_revoke_other_users_session(db, test_user):
    """A viewer-role user must get 403 when trying to revoke another user's session."""
    from fastapi.testclient import TestClient
    from app.main import app as fastapi_app
    from app.database import get_db

    # Create viewer user + session
    viewer = User(
        username=f"viewer_{uuid.uuid4().hex[:8]}",
        email="viewer@example.com",
        password_hash=hash_password("ViewerPass1!"),
        role="viewer", is_active=True, must_change_password=False,
    )
    db.add(viewer)
    db.flush()
    viewer_jti = str(uuid.uuid4())
    db.add(UserSession(jti=viewer_jti, user_id=viewer.id,
                       ip_address="127.0.0.1", user_agent="pytest"))
    db.flush()

    # Get the admin's session to try to revoke it
    admin_user, admin_jti = test_user
    admin_sess = db.query(UserSession).filter(UserSession.jti == admin_jti).one()

    viewer_token = create_access_token(viewer, jti=viewer_jti)

    fastapi_app.dependency_overrides[get_db] = lambda: db
    with TestClient(fastapi_app, raise_server_exceptions=False) as c:
        c.headers.update({"Authorization": f"Bearer {viewer_token}"})
        r = c.post(f"/api/sessions/revoke/{admin_sess.id}")
    fastapi_app.dependency_overrides.clear()

    assert r.status_code == 403


# ── Admin list all sessions ───────────────────────────────────────────────────

@pytest.mark.api
def test_admin_can_list_all_sessions(client, test_user):
    r = client.get("/api/sessions/all")
    assert r.status_code == 200
    sessions = r.json()
    assert isinstance(sessions, list)
    for s in sessions:
        assert "username" in s
        assert "jti" in s
