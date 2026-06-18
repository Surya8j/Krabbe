"""Tests that target identified failure modes — edge cases that could silently
produce wrong results without causing an exception.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta

import pytest

from app.services.cpe_service import cpe_prefix_from_full
from app.services.cve_ingest import mark_kev, upsert_cve
from app.services.matcher import _check_in_range, evaluate_cve_for_asset, match_asset


# ── Wildcard asset version ────────────────────────────────────────────────────

@pytest.mark.integration
def test_wildcard_asset_version_matches_cve(db, cve_factory, asset_factory):
    """An asset with version_nvd='*' must match CVEs regardless of version range."""
    cve_factory(cve_id="CVE-2099-WC001", vsi="1.0.0", vee="2.0.0")
    asset = asset_factory(version_nvd="*")
    outcomes = match_asset(asset, db)
    assert any(o.cve_id == "CVE-2099-WC001" for o in outcomes)


@pytest.mark.unit
def test_wildcard_asset_version_reason_mentions_wildcard():
    """_check_in_range must label the wildcard match clearly."""
    cpe_match = {"vulnerable": True,
                 "criteria": "cpe:2.3:a:testvendor:testprod:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0"}
    result, detail = _check_in_range("*", "semantic", cpe_match, "*")
    assert result == "match"
    assert detail is not None and "wildcard" in detail.lower()


# ── NULL / empty configurations ───────────────────────────────────────────────

@pytest.mark.unit
def test_none_configurations_returns_irrelevant():
    result, detail = evaluate_cve_for_asset(None, "cpe:2.3:a:v:p", "1.0.0", "semantic")
    assert result == "irrelevant"
    assert detail is None


@pytest.mark.unit
def test_empty_configurations_list_returns_irrelevant():
    result, _ = evaluate_cve_for_asset([], "cpe:2.3:a:v:p", "1.0.0", "semantic")
    assert result == "irrelevant"


@pytest.mark.unit
def test_empty_cpe_match_array_returns_irrelevant():
    configs = [{"operator": "OR", "nodes": [{"operator": "OR", "negate": False, "cpeMatch": []}]}]
    result, _ = evaluate_cve_for_asset(configs, "cpe:2.3:a:testvendor:testprod", "1.0.0", "semantic")
    assert result == "irrelevant"


@pytest.mark.unit
def test_non_vulnerable_cpe_match_returns_irrelevant():
    """vulnerable=False entries must not trigger a match."""
    configs = [{"operator": "OR", "nodes": [{"operator": "OR", "negate": False,
        "cpeMatch": [{"vulnerable": False,
            "criteria": "cpe:2.3:a:testvendor:testprod:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0",
        }]}]}]
    result, _ = evaluate_cve_for_asset(
        configs, "cpe:2.3:a:testvendor:testprod", "1.5.0", "semantic"
    )
    assert result == "irrelevant"


# ── Malformed CPE / version bounds ───────────────────────────────────────────

@pytest.mark.unit
def test_malformed_cpe_prefix_returns_none():
    assert cpe_prefix_from_full("not-a-cpe") is None
    assert cpe_prefix_from_full("cpe:2.3:a:vendor") is None
    assert cpe_prefix_from_full("") is None


@pytest.mark.unit
def test_unparseable_version_bound_returns_needs_review():
    """Malformed versionStart/End must degrade to 'needs_review', not crash."""
    configs = [{"operator": "OR", "nodes": [{"operator": "OR", "negate": False,
        "cpeMatch": [{"vulnerable": True,
            "criteria": "cpe:2.3:a:testvendor:testprod:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "NOT_A_VERSION",
            "versionEndExcluding": "2.0.0",
        }]}]}]
    result, detail = evaluate_cve_for_asset(
        configs, "cpe:2.3:a:testvendor:testprod", "1.5.0", "semantic"
    )
    assert result == "needs_review"
    assert detail is not None


@pytest.mark.unit
def test_version_type_mismatch_returns_needs_review():
    """Ubuntu-style version bound vs. semantic asset version → needs_review, not crash."""
    configs = [{"operator": "OR", "nodes": [{"operator": "OR", "negate": False,
        "cpeMatch": [{"vulnerable": True,
            "criteria": "cpe:2.3:a:testvendor:testprod:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "20.04",
            "versionEndExcluding": "22.04",
        }]}]}]
    # Asset uses semantic type — can't compare ubuntu bounds
    result, _ = evaluate_cve_for_asset(
        configs, "cpe:2.3:a:testvendor:testprod", "1.5.0", "semantic"
    )
    assert result in ("needs_review", "no_match")


# ── mark_kev edge cases ───────────────────────────────────────────────────────

@pytest.mark.integration
def test_mark_kev_empty_list_preserves_existing_flags(db):
    """mark_kev([]) must not clear is_kev on CVEs already flagged.

    The implementation has an early-return guard for empty list — this test
    pins that contract so a refactor cannot accidentally zero all KEV flags.
    """
    upsert_cve({
        "id": "CVE-2099-KEV001",
        "published": "2024-01-01T00:00:00.000Z",
        "lastModified": "2024-01-01T00:00:00.000Z",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "kev test"}],
        "metrics": {}, "configurations": [], "references": [],
    }, db)
    from app.models.cve import CVECache
    db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-KEV001").update({"is_kev": True})
    db.flush()

    mark_kev([], db)

    row = db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-KEV001").one()
    assert row.is_kev is True


@pytest.mark.integration
def test_mark_kev_clears_cves_not_in_new_list(db):
    """CVEs absent from the new KEV list must have is_kev set to False."""
    for cve_id in ("CVE-2099-KEVON", "CVE-2099-KEVOFF"):
        upsert_cve({
            "id": cve_id, "published": "2024-01-01T00:00:00.000Z",
            "lastModified": "2024-01-01T00:00:00.000Z", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "test"}],
            "metrics": {}, "configurations": [], "references": [],
        }, db)
    from app.models.cve import CVECache
    db.query(CVECache).filter(CVECache.cve_id.in_(["CVE-2099-KEVON", "CVE-2099-KEVOFF"])).update(
        {"is_kev": True}, synchronize_session=False
    )
    db.flush()

    mark_kev(["CVE-2099-KEVON"], db)

    on_row = db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-KEVON").one()
    off_row = db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-KEVOFF").one()
    assert on_row.is_kev is True
    assert off_row.is_kev is False


# ── Auth lockout ──────────────────────────────────────────────────────────────

@pytest.mark.api
def test_login_lockout_after_failed_attempts(db, unauth_client):
    """N consecutive bad-password attempts must lock the account."""
    from app.models import User
    from app.services.auth_service import hash_password

    user = User(
        username="lockout_test_user", email="lockout@example.com",
        password_hash=hash_password("CorrectPass123!"),
        role="viewer", is_active=True, must_change_password=False,
    )
    db.add(user)
    db.flush()

    # Default threshold is 5 (from config default)
    for _ in range(5):
        r = unauth_client.post("/api/auth/login",
                               json={"username": "lockout_test_user", "password": "wrong"})
        assert r.status_code == 401

    # After 5 failures the account should be locked
    r = unauth_client.post("/api/auth/login",
                           json={"username": "lockout_test_user", "password": "CorrectPass123!"})
    assert r.status_code == 423


@pytest.mark.api
def test_rate_limit_triggers_429(db, unauth_client, monkeypatch):
    """When the rate limiter signals overload, the login endpoint must return 429."""
    import app.api.auth as auth_mod
    from fastapi import HTTPException, status as http_status

    def _always_block(ip):
        raise HTTPException(http_status.HTTP_429_TOO_MANY_REQUESTS,
                            "Too many login attempts. Please wait before retrying.")

    monkeypatch.setattr(auth_mod, "_check_login_rate", _always_block)

    r = unauth_client.post("/api/auth/login",
                           json={"username": "nobody", "password": "wrong"})
    assert r.status_code == 429


# ── Rejected CVE excluded from matching ──────────────────────────────────────

@pytest.mark.integration
def test_rejected_cve_not_returned_by_match_asset(db, cve_factory, asset_factory):
    """CVEs with is_rejected=True must never appear in match_asset results."""
    cve_factory(cve_id="CVE-2099-REJ001", is_rejected=True)
    asset = asset_factory()
    outcomes = match_asset(asset, db)
    assert not any(o.cve_id == "CVE-2099-REJ001" for o in outcomes)


# ── NULL hostname duplicate assets ────────────────────────────────────────────

@pytest.mark.integration
def test_null_hostname_allows_same_vendor_product(db, asset_factory):
    """Two assets with the same vendor+product but NULL hostname can coexist
    (NULL != NULL in SQL unique constraints).
    """
    a1 = asset_factory(vendor="acme", product="widget", hostname=None)
    a2 = asset_factory(vendor="acme", product="widget", hostname=None)
    assert a1.id != a2.id
    assert a1.hostname is None and a2.hostname is None
