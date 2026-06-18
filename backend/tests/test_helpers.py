"""Unit tests for the shared helpers added in slices 2 & 3.

Each helper is small enough that the tests serve as the contract — change
the helper, expect a test to break.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import pytest

from app.api._filters import apply_text_search, ignored_cves_subquery
from app.models import CVECache, User
from app.models.watchlist import UserIgnoredCVE
from app.services._cached import CachedSingleton
from app.utils.time import utc_naive_now

from tests.conftest import make_nvd_cve_dict


# ── app/utils/time.utc_naive_now ────────────────────────────────────────────

@pytest.mark.unit
def test_utc_naive_now_is_naive():
    now = utc_naive_now()
    assert now.tzinfo is None


@pytest.mark.unit
def test_utc_naive_now_close_to_real_utc():
    naive = utc_naive_now()
    aware = datetime.now(timezone.utc).replace(tzinfo=None)
    # Within a couple of seconds — generous for slow CI machines.
    assert abs((aware - naive).total_seconds()) < 2


# ── app/api/_filters.apply_text_search ──────────────────────────────────────

@pytest.mark.api
def test_apply_text_search_none_query_is_noop(db, cve_factory):
    cve_factory("CVE-2099-TS001")
    qry = db.query(CVECache)
    out = apply_text_search(qry, [CVECache.cve_id, CVECache.description], None)
    assert {r.cve_id for r in out.all()} == {"CVE-2099-TS001"}


@pytest.mark.api
def test_apply_text_search_matches_any_column(db):
    from app.services.cve_ingest import upsert_cve
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS002",
                                  description="needle in description"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-NEEDLE",
                                  description="other body"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS003",
                                  description="totally unrelated"), db)
    db.flush()

    qry = db.query(CVECache)
    out = apply_text_search(qry, [CVECache.cve_id, CVECache.description], "needle")
    hits = {r.cve_id for r in out.all()}
    assert hits == {"CVE-2099-TS002", "CVE-2099-NEEDLE"}


@pytest.mark.api
def test_apply_text_search_or_across_terms(db):
    from app.services.cve_ingest import upsert_cve
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS010", description="alpha"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS011", description="beta"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS012", description="gamma"), db)
    db.flush()

    qry = db.query(CVECache)
    out = apply_text_search(qry, [CVECache.description], "alpha;beta")
    hits = {r.cve_id for r in out.all()}
    assert hits == {"CVE-2099-TS010", "CVE-2099-TS011"}


@pytest.mark.api
def test_apply_text_search_custom_separator(db):
    from app.services.cve_ingest import upsert_cve
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS020", description="apache"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-TS021", description="nginx"), db)
    db.flush()

    qry = db.query(CVECache)
    out = apply_text_search(qry, [CVECache.description], "apache,nginx", sep=",")
    hits = {r.cve_id for r in out.all()}
    assert hits == {"CVE-2099-TS020", "CVE-2099-TS021"}


@pytest.mark.unit
def test_apply_text_search_empty_columns_is_noop(db):
    qry = db.query(CVECache)
    # Should pass through unmodified even with a non-empty query.
    out = apply_text_search(qry, [], "whatever")
    # Equivalent in terms of compiled SQL — no extra filter.
    assert str(qry) == str(out)


# ── app/api/_filters.ignored_cves_subquery ──────────────────────────────────

@pytest.mark.api
def test_ignored_cves_subquery_isolates_user(db):
    u1 = User(username="ign_u1", password_hash="x", role="analyst", is_active=True)
    u2 = User(username="ign_u2", password_hash="x", role="analyst", is_active=True)
    db.add_all([u1, u2]); db.flush()
    db.add_all([
        UserIgnoredCVE(user_id=u1.id, cve_id="CVE-2099-IGN001"),
        UserIgnoredCVE(user_id=u2.id, cve_id="CVE-2099-IGN002"),
    ])
    db.flush()

    sub1 = ignored_cves_subquery(u1, db)
    rows1 = [r[0] for r in db.execute(sub1.select()).fetchall()]
    assert rows1 == ["CVE-2099-IGN001"]

    sub2 = ignored_cves_subquery(u2, db)
    rows2 = [r[0] for r in db.execute(sub2.select()).fetchall()]
    assert rows2 == ["CVE-2099-IGN002"]


# ── app/services/_cached.CachedSingleton ────────────────────────────────────

class _SpyCache(CachedSingleton):
    """Minimal CachedSingleton subclass for testing."""
    CACHE_TTL = timedelta(milliseconds=100)

    def __init__(self) -> None:
        super().__init__()
        self.reload_calls = 0
        self.payload = "initial"

    def _reload(self, db: Optional[object] = None) -> None:
        self.reload_calls += 1
        self.payload = f"reload-{self.reload_calls}"

    def get(self) -> str:
        self._ensure_fresh()
        return self.payload


@pytest.mark.unit
def test_cached_singleton_loads_lazily_once():
    cache = _SpyCache()
    assert cache.reload_calls == 0
    cache.get()
    assert cache.reload_calls == 1
    cache.get()
    cache.get()
    assert cache.reload_calls == 1  # TTL not expired


@pytest.mark.unit
def test_cached_singleton_reloads_after_ttl():
    cache = _SpyCache()
    cache.get()
    assert cache.reload_calls == 1
    time.sleep(0.12)  # > 100 ms TTL
    cache.get()
    assert cache.reload_calls == 2


@pytest.mark.unit
def test_cached_singleton_invalidate_forces_reload():
    cache = _SpyCache()
    cache.get()
    assert cache.reload_calls == 1
    cache._invalidate()
    cache.get()
    assert cache.reload_calls == 2


# ── tests/conftest.make_nvd_cve_dict ────────────────────────────────────────

@pytest.mark.unit
def test_make_nvd_cve_dict_defaults_round_trip():
    """Sanity-check the shape — the keys upsert_cve actually reads."""
    d = make_nvd_cve_dict("CVE-2099-RT001")
    assert d["id"] == "CVE-2099-RT001"
    assert d["descriptions"][0]["lang"] == "en"
    assert d["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"] == "HIGH"
    assert d["configurations"] == []


# ── app/api/_intel.build_intel_query ───────────────────────────────────────
# Locks the contract that /api/news and /api/export/intel produce the same
# row set for the same filter params. The B10 fix removed a real drift —
# don't let it grow back.

@pytest.mark.api
def test_intel_query_matches_changed_only_window(db):
    """changed_only must filter on any_field_changed_at >= now-7d on BOTH
    news and export. Used to be missing from export entirely."""
    from datetime import timedelta
    from app.models import CVECache
    from app.services.cve_ingest import upsert_cve
    from app.api._intel import IntelFilterParams, build_intel_query

    user = User(username="intel_u", password_hash="x", role="analyst", is_active=True)
    db.add(user); db.flush()

    upsert_cve(make_nvd_cve_dict("CVE-2099-OLD"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-NEW"), db)
    db.flush()
    # Stamp the "new" one as recently-changed and the "old" one as ancient.
    now = utc_naive_now()
    db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-NEW").update(
        {"any_field_changed_at": now - timedelta(days=1)}
    )
    db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-OLD").update(
        {"any_field_changed_at": now - timedelta(days=30)}
    )
    db.flush()

    params = IntelFilterParams(changed_only=True)
    qry, _ = build_intel_query(db, user, params)
    hits = {r.cve_id for r in qry.all()}
    assert "CVE-2099-NEW" in hits
    assert "CVE-2099-OLD" not in hits


@pytest.mark.api
def test_intel_query_watchlist_skips_date_window(db):
    """A watchlist-or-q query should ignore the default 90d window so users
    searching for 'log4j' find matches regardless of when published."""
    from datetime import datetime, timedelta
    from app.models import CVECache
    from app.services.cve_ingest import upsert_cve
    from app.api._intel import IntelFilterParams, build_intel_query

    user = User(username="intel_u2", password_hash="x", role="analyst", is_active=True)
    db.add(user); db.flush()

    # Published 5 years ago — well outside the default window.
    long_ago = (datetime.now() - timedelta(days=5 * 365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    upsert_cve(make_nvd_cve_dict(
        "CVE-2099-LOG4J", description="log4j shenanigans",
        published=long_ago, last_modified=long_ago,
    ), db)
    db.flush()

    # With a non-empty q, the date window should be skipped.
    qry, since = build_intel_query(db, user, IntelFilterParams(q="log4j"))
    assert since is None
    assert "CVE-2099-LOG4J" in {r.cve_id for r in qry.all()}


# ── tracked._write_scan_notification window ───────────────────────────────
# Locks the contract that the inter-run window for new_intel / escalated /
# new_kev spans from the previous notification — not just the current run's
# started_at. Without this, CVEs cached during a previously-failed scan
# fall through the gap and never show up in the notification stream.

@pytest.mark.integration
def test_notification_window_spans_previous_notification(db):
    """A CVE cached between the previous notification and the current scan
    run must be counted in the new notification's new_intel."""
    from datetime import timedelta
    from app.jobs.tracked import _write_scan_notification
    from app.models import JobRun, CVECache
    from app.models.notification import ScanNotification
    from app.models.watchlist import UserWatchlistKeyword
    from app.services.cve_ingest import upsert_cve

    # Watchlist keyword that will match our test CVE.
    db.add(User(username="notif_u", password_hash="x", role="analyst", is_active=True))
    db.flush()
    user_id = db.query(User).filter(User.username == "notif_u").one().id
    db.add(UserWatchlistKeyword(user_id=user_id, keyword="gitlab"))
    db.flush()

    # Previous notification 18 h ago — long enough that the new run's
    # started_at alone wouldn't catch CVEs cached in between.
    long_ago = utc_naive_now() - timedelta(hours=18)
    prev_run = JobRun(job_name="manual_scan", status="success",
                      started_at=long_ago - timedelta(minutes=1),
                      completed_at=long_ago)
    db.add(prev_run); db.flush()
    from sqlalchemy import text as _sql_text
    prev_notif = ScanNotification(
        job_run_id=prev_run.id, job_name="manual_scan",
        new_vulnerabilities=0, new_intel=0,
        escalated_vulnerabilities=0, new_kev_matches=0,
    )
    db.add(prev_notif)
    db.flush()
    # Server default for ScanNotification.created_at is now() — override it
    # to long_ago so the fixture represents a notification from the past.
    db.execute(
        _sql_text("UPDATE scan_notifications SET created_at = :ts WHERE id = :id"),
        {"ts": long_ago, "id": prev_notif.id},
    )
    db.flush()
    db.expire(prev_notif)

    # CVE cached BETWEEN prev notification and the current scan's start
    # (e.g. during an intermediate failed manual_scan that never wrote
    # a notification).
    upsert_cve(make_nvd_cve_dict(
        "CVE-2099-GITLAB", description="GitLab privilege escalation",
    ), db)
    db.flush()
    mid_window_ts = utc_naive_now() - timedelta(hours=10)
    db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-GITLAB").update(
        {"first_cached_at": mid_window_ts}
    )
    db.flush()

    # The current run starts AFTER the gitlab CVE was cached. Without the
    # fix, the notification window [run.started_at, run.completed_at]
    # excludes the CVE and new_intel == 0.
    now = utc_naive_now()
    run = JobRun(job_name="manual_scan", status="success",
                 started_at=now - timedelta(seconds=10),
                 completed_at=now)
    db.add(run); db.flush()

    _write_scan_notification(db, run)
    new_notif = (
        db.query(ScanNotification)
        .filter(ScanNotification.job_run_id == run.id)
        .one_or_none()
    )
    # Sanity: confirm the CVE actually exists at the time we expected.
    cached_at = db.query(CVECache.first_cached_at).filter(
        CVECache.cve_id == "CVE-2099-GITLAB"
    ).scalar()
    assert cached_at is not None and cached_at < now and cached_at > long_ago, (
        f"test setup: gitlab CVE first_cached_at={cached_at}, expected in window "
        f"({long_ago}, {now})"
    )
    assert new_notif is not None, (
        f"notification should be written; window_start should pick up CVE "
        f"at {cached_at}"
    )
    assert new_notif.new_intel >= 1, (
        f"gitlab CVE cached between notifications must count; got new_intel={new_notif.new_intel}"
    )


# ── app/services/github_client._parse_next_link ───────────────────────────
# Locks the contract that we follow GitHub's cursor pagination via the Link
# header. ``page=N`` is silently ignored by the /advisories endpoint, so if
# this parser regresses we'd be paginating against ourselves — fetching the
# same first 100 advisories on every "page".

@pytest.mark.unit
def test_parse_next_link_extracts_next_url():
    from app.services.github_client import _parse_next_link
    h = (
        '<https://api.github.com/advisories?after=ABC&per_page=100>; rel="next", '
        '<https://api.github.com/advisories?before=XYZ&per_page=100>; rel="prev"'
    )
    assert _parse_next_link(h) == "https://api.github.com/advisories?after=ABC&per_page=100"


@pytest.mark.unit
def test_parse_next_link_no_next_returns_none():
    from app.services.github_client import _parse_next_link
    h = '<https://api.github.com/advisories?before=XYZ>; rel="prev"'
    assert _parse_next_link(h) is None


@pytest.mark.unit
def test_parse_next_link_handles_none_and_empty():
    from app.services.github_client import _parse_next_link
    assert _parse_next_link(None) is None
    assert _parse_next_link("") is None


# ── app/services/_http.is_dns_failure ──────────────────────────────────────

@pytest.mark.unit
def test_is_dns_failure_direct_gaierror():
    import socket
    from app.services._http import is_dns_failure
    assert is_dns_failure(socket.gaierror(-3, "Temporary failure in name resolution"))


@pytest.mark.unit
def test_is_dns_failure_wrapped_via_cause():
    import socket
    from app.services._http import is_dns_failure
    inner = socket.gaierror(-3, "Temporary failure in name resolution")
    try:
        try:
            raise inner
        except socket.gaierror as e:
            raise RuntimeError("outer") from e
    except RuntimeError as e:
        assert is_dns_failure(e)


@pytest.mark.unit
def test_is_dns_failure_negative_for_other_errors():
    from app.services._http import is_dns_failure
    assert not is_dns_failure(ValueError("nope"))
    assert not is_dns_failure(ConnectionResetError("nope"))
    assert not is_dns_failure(None)


@pytest.mark.api
def test_make_nvd_cve_dict_works_with_upsert(db):
    from app.services.cve_ingest import upsert_cve
    row = upsert_cve(make_nvd_cve_dict("CVE-2099-RT002", severity="LOW", score=3.1), db)
    assert row is not None
    assert row.cve_id == "CVE-2099-RT002"
    assert row.severity == "LOW"
    assert float(row.cvss_v3_score) == 3.1
