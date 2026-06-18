"""Regression tests for the Slice 1 security fixes.

Each test pins a specific behaviour from CODE_REVIEW_REMAINING.txt §A so a
future refactor can't silently regress it. If one of these breaks, check the
linked finding first — the test is the contract, not the implementation."""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.api.deps import COOKIE_NAME
from app.database import get_db
from app.main import app as fastapi_app
from app.models import User
from app.models.session import UserSession
from app.models.watchlist import UserIgnoredCVE, UserWatchlistKeyword
from app.services.auth_service import create_access_token, hash_password


def _make_user(db, username: str, role: str = "analyst") -> tuple[User, str]:
    """Create a user + active session; return (user, jti)."""
    u = User(
        username=username,
        password_hash=hash_password("TestPass123!"),
        role=role,
        is_active=True,
        must_change_password=False,
    )
    db.add(u); db.flush()
    jti = str(uuid.uuid4())
    db.add(UserSession(jti=jti, user_id=u.id, ip_address="127.0.0.1", user_agent="pytest"))
    db.flush()
    return u, jti


def _client_for(db, user_jti: tuple[User, str]) -> TestClient:
    """TestClient authenticated as a specific user via Bearer token (skips CSRF)."""
    user, jti = user_jti
    token = create_access_token(user, jti=jti)

    def _override_db():
        yield db
    fastapi_app.dependency_overrides[get_db] = _override_db
    c = TestClient(fastapi_app, raise_server_exceptions=False)
    c.headers.update({"Authorization": f"Bearer {token}"})
    return c


def _cleanup_overrides():
    fastapi_app.dependency_overrides.clear()


# ── A1: Watchlist cross-user isolation ─────────────────────────────────────

@pytest.mark.api
def test_a1_watchlist_user_cannot_list_other_users_keywords(db):
    """Each user sees only their own watchlist keywords — never anyone else's."""
    alice = _make_user(db, "wl_alice")
    bob = _make_user(db, "wl_bob")
    db.add_all([
        UserWatchlistKeyword(user_id=alice[0].id, keyword="alice-only"),
        UserWatchlistKeyword(user_id=bob[0].id, keyword="bob-only"),
    ])
    db.flush()

    try:
        c_alice = _client_for(db, alice)
        r = c_alice.get("/api/watchlist")
        assert r.status_code == 200
        kws = [k["keyword"] for k in r.json()]
        assert "alice-only" in kws
        assert "bob-only" not in kws
    finally:
        _cleanup_overrides()


@pytest.mark.api
def test_a1_watchlist_user_cannot_delete_other_users_keyword(db):
    """DELETE /api/watchlist/{id} must reject IDs belonging to another user."""
    alice = _make_user(db, "wl_alice2")
    bob = _make_user(db, "wl_bob2")
    bob_kw = UserWatchlistKeyword(user_id=bob[0].id, keyword="bob-secret")
    db.add(bob_kw); db.flush()

    try:
        c_alice = _client_for(db, alice)
        r = c_alice.delete(f"/api/watchlist/{bob_kw.id}")
        assert r.status_code == 404, "Alice must not be able to delete Bob's keyword"

        # Sanity: keyword still exists
        still_there = db.query(UserWatchlistKeyword).filter(
            UserWatchlistKeyword.id == bob_kw.id
        ).one_or_none()
        assert still_there is not None
    finally:
        _cleanup_overrides()


@pytest.mark.api
def test_a1_watchlist_add_dedup_is_per_user(db):
    """Two users can independently add the same keyword string."""
    alice = _make_user(db, "wl_alice3")
    bob = _make_user(db, "wl_bob3")

    try:
        for user_jti in (alice, bob):
            c = _client_for(db, user_jti)
            r = c.post("/api/watchlist", json={"keyword": "shared"})
            assert r.status_code == 201
            _cleanup_overrides()

        rows = db.query(UserWatchlistKeyword).filter(
            UserWatchlistKeyword.keyword == "shared"
        ).all()
        owners = {r.user_id for r in rows}
        assert owners == {alice[0].id, bob[0].id}
    finally:
        _cleanup_overrides()


# ── A2: admin → superadmin escalation blocked ──────────────────────────────

@pytest.mark.api
def test_a2_non_superadmin_admin_cannot_grant_superadmin_role(db):
    """An admin (not superadmin) cannot use PUT /api/admin/users/{id} to
    promote anyone to superadmin."""
    admin = _make_user(db, "esc_admin", role="admin")
    victim = _make_user(db, "esc_victim", role="analyst")

    try:
        c = _client_for(db, admin)
        r = c.put(f"/api/admin/users/{victim[0].id}",
                  json={"role": "superadmin"})
        assert r.status_code == 403, r.text
        db.refresh(victim[0])
        assert victim[0].role == "analyst"
    finally:
        _cleanup_overrides()


@pytest.mark.api
def test_a2_superadmin_can_grant_superadmin_role(db):
    """Counter-test: superadmin still can promote, so the guard is scoped."""
    sa = _make_user(db, "esc_sa", role="superadmin")
    target = _make_user(db, "esc_target", role="analyst")

    try:
        c = _client_for(db, sa)
        r = c.put(f"/api/admin/users/{target[0].id}",
                  json={"role": "superadmin"})
        assert r.status_code == 200, r.text
    finally:
        _cleanup_overrides()


# ── A3: jobs/run admin-gated ───────────────────────────────────────────────

@pytest.mark.api
def test_a3_analyst_cannot_trigger_run_job(db):
    """POST /api/jobs/run/{name} requires admin — analysts get 403."""
    analyst = _make_user(db, "jobs_analyst", role="analyst")
    try:
        c = _client_for(db, analyst)
        r = c.post("/api/jobs/run/cve_fetch")
        assert r.status_code == 403, r.text
    finally:
        _cleanup_overrides()


# ── A4: ai-analysis CSRF required ──────────────────────────────────────────

@pytest.mark.api
def test_a4_ai_analysis_requires_csrf_for_cookie_auth(db):
    """POST /api/cves/{id}/ai-analysis with a session cookie but no CSRF
    header must be rejected with 403."""
    user, jti = _make_user(db, "csrf_user")
    token = create_access_token(user, jti=jti)

    def _override_db():
        yield db
    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        c = TestClient(fastapi_app, raise_server_exceptions=False)
        c.cookies.set("cve_session", token)
        c.cookies.set("cve_csrf", "client-side-token")
        # No X-CSRF-Token header → fails the double-submit check.
        r = c.post("/api/cves/CVE-2099-X001/ai-analysis")
        assert r.status_code == 403, r.text
    finally:
        _cleanup_overrides()


# ── A5: Page-route session revocation ──────────────────────────────────────

@pytest.mark.api
def test_a5_revoked_session_redirects_html_routes_to_login(db):
    """An HTML page route must redirect a revoked-session cookie to /login,
    not render the shell."""
    from datetime import datetime, timezone
    user, jti = _make_user(db, "page_revoked")
    token = create_access_token(user, jti=jti)

    # Revoke the session.
    db.query(UserSession).filter(UserSession.jti == jti).update({
        "revoked_at": datetime.now(timezone.utc).replace(tzinfo=None)
    })
    db.flush()

    def _override_db():
        yield db
    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        c = TestClient(fastapi_app, follow_redirects=False, raise_server_exceptions=False)
        c.cookies.set(COOKIE_NAME, token)
        r = c.get("/dashboard")
        assert r.status_code == 303
        assert r.headers["location"].startswith("/login")
    finally:
        _cleanup_overrides()


@pytest.mark.api
def test_a5_admin_pages_also_redirect_on_revoked_session(db):
    """Same contract for /admin/* routes — revoked = no HTML shell, even
    before the API would 401."""
    from datetime import datetime, timezone
    user, jti = _make_user(db, "admin_revoked", role="admin")
    token = create_access_token(user, jti=jti)
    db.query(UserSession).filter(UserSession.jti == jti).update({
        "revoked_at": datetime.now(timezone.utc).replace(tzinfo=None)
    })
    db.flush()

    def _override_db():
        yield db
    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        c = TestClient(fastapi_app, follow_redirects=False, raise_server_exceptions=False)
        c.cookies.set(COOKIE_NAME, token)
        r = c.get("/admin/users")
        assert r.status_code == 303
        assert r.headers["location"].startswith("/login")
    finally:
        _cleanup_overrides()


# ── A8: decrypt_value raises rather than returning "" ──────────────────────

@pytest.mark.unit
def test_a8_decrypt_value_raises_on_invalid_ciphertext():
    """A corrupted ciphertext must raise SecretDecryptError — never return ""
    silently, which would let the app run with an empty NVD/Groq key."""
    from app.services.encryption import SecretDecryptError, decrypt_value, encrypt_value

    # Round-trip should still succeed for a valid value.
    assert decrypt_value(encrypt_value("hello")) == "hello"

    # Empty in → empty out (documented contract — no token to validate).
    assert decrypt_value("") == ""

    # Corrupted token raises.
    with pytest.raises(SecretDecryptError):
        decrypt_value("gAAAAA-this-is-not-a-valid-fernet-token-AAAAA")


# ── §9: persist_outcomes preserves user-triaged statuses ───────────────────

@pytest.mark.integration
def test_persist_outcomes_preserves_user_triaged_status(db, cve_factory, asset_factory):
    """A match the user moved to `mitigated` / `wip` / `false_positive` /
    `accepted_risk` must not be overwritten by a subsequent scan, even when
    the matcher would otherwise re-create the row as `open`. Documented in
    architecture.md §9 'persist_outcomes' as a load-bearing invariant."""
    from app.models import AssetCVEMatch
    from app.services.matcher import MatchOutcome, persist_outcomes

    asset = asset_factory()
    cve = cve_factory("CVE-2099-PRES1")
    # User has already triaged this match — moved off "open".
    existing = AssetCVEMatch(
        asset_id=asset.id, cve_id=cve.cve_id,
        match_type="cpe_match", match_confidence="high",
        status="mitigated", mitigated_by="ops",
    )
    db.add(existing); db.flush()

    # Now the scanner re-detects the same CVE as a fresh open match.
    outcome = MatchOutcome(
        cve_id=cve.cve_id,
        match_type="cpe_match",
        confidence="high",
        status="open",
        reason=None,
    )
    persist_outcomes(asset, [outcome], db)
    db.flush()

    refreshed = db.query(AssetCVEMatch).filter(
        AssetCVEMatch.asset_id == asset.id,
        AssetCVEMatch.cve_id == cve.cve_id,
    ).one()
    assert refreshed.status == "mitigated", (
        "persist_outcomes must not overwrite user-triaged statuses"
    )
    assert refreshed.mitigated_by == "ops"
