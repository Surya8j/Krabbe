"""Tests for the watchlist_fetch job — NVD HTTP calls are intercepted via respx."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.jobs.tracked import create_job_run
from app.jobs.watchlist_fetch import watchlist_fetch
from app.models.cve import CVECache
from app.models.watchlist import UserWatchlistKeyword

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_CONFIG_DEFAULTS = {
    "nvd.cve_api_url": NVD_URL,
    "nvd.results_per_page": 100,
    "nvd.max_date_window_days": 9999,
    "nvd.request_timeout_seconds": 5,
    "nvd.retry_attempts": 1,
    "nvd.retry_backoff_seconds": 0,
    "nvd.rate_limit_per_30s_no_key": 100,
    "nvd.rate_limit_per_30s_with_key": 100,
    "nvd.api_key": "",
    "nvd.watchlist_start_date": "2024-01-01",
    "nvd.historical_start_date": "2024-01-01",
}


def _nvd_cve(cve_id: str, severity: str = "HIGH") -> dict:
    return {
        "id": cve_id,
        "published": "2024-06-01T00:00:00.000Z",
        "lastModified": "2024-06-01T00:00:00.000Z",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"Job test CVE {cve_id}"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": 7.5, "baseSeverity": severity,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        }, "type": "Primary"}]},
        "configurations": [],
        "references": [],
    }


def _nvd_response(*cve_dicts: dict) -> dict:
    return {
        "totalResults": len(cve_dicts),
        "resultsPerPage": 100,
        "startIndex": 0,
        "vulnerabilities": [{"cve": c} for c in cve_dicts],
    }


_EMPTY_NVD = {"totalResults": 0, "resultsPerPage": 100, "startIndex": 0, "vulnerabilities": []}


@pytest.fixture(autouse=False)
def nvd_config(monkeypatch):
    """Patch config.get so NVD client uses known defaults in all job tests."""
    import app.services.config_service as cs
    original = cs.config.get

    def _patched(key, default=None):
        return _CONFIG_DEFAULTS.get(key, original(key, default))

    monkeypatch.setattr(cs.config, "get", _patched)


def _run_inner(db, **kwargs):
    """Helper: create a JobRun row and call the inner watchlist_fetch function."""
    run = create_job_run(db, job_name="watchlist_fetch", triggered_by="test")
    return watchlist_fetch.__wrapped__(db=db, run_id=run.id, **kwargs)


# ── Tests ─────────────────────────────────────────────────────────────────────

@pytest.mark.jobs
@pytest.mark.integration
def test_no_keywords_skips_nvd_and_returns_zero(db, nvd_mock, nvd_config):
    """When there are no watchlist keywords, NVD should never be called."""
    nvd_mock.get(NVD_URL).mock(return_value=httpx.Response(200, json=_EMPTY_NVD))

    result = _run_inner(db)

    assert result["items_processed"] == 0
    assert result["keywords"] == 0
    assert not nvd_mock.calls  # NVD was never hit


@pytest.mark.jobs
@pytest.mark.integration
def test_fetch_imports_cves_for_keyword(db, nvd_mock, nvd_config, test_user):
    """A keyword fetch should upsert returned CVEs into CVECache."""
    user, _ = test_user
    kw = UserWatchlistKeyword(user_id=user.id, keyword="testlib")
    db.add(kw)
    db.flush()

    nvd_mock.get(NVD_URL).mock(
        return_value=httpx.Response(200, json=_nvd_response(_nvd_cve("CVE-2099-JOB001")))
    )

    result = _run_inner(db)

    assert result["items_processed"] >= 1
    db.flush()
    cve = db.query(CVECache).filter(CVECache.cve_id == "CVE-2099-JOB001").one_or_none()
    assert cve is not None


@pytest.mark.jobs
@pytest.mark.integration
def test_fetch_updates_last_fetched_at(db, nvd_mock, nvd_config, test_user):
    """After a successful fetch, last_fetched_at should be set on the keyword row."""
    user, _ = test_user
    kw = UserWatchlistKeyword(user_id=user.id, keyword="apache")
    db.add(kw)
    db.flush()
    assert kw.last_fetched_at is None

    nvd_mock.get(NVD_URL).mock(return_value=httpx.Response(200, json=_EMPTY_NVD))
    _run_inner(db)

    db.refresh(kw)
    assert kw.last_fetched_at is not None


@pytest.mark.jobs
@pytest.mark.integration
def test_incremental_fetch_uses_last_fetched_at(db, nvd_mock, nvd_config, test_user):
    """Second fetch should use last_fetched_at as pub_start (minus 1 day overlap)."""
    user, _ = test_user
    yesterday = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=2)
    kw = UserWatchlistKeyword(user_id=user.id, keyword="nginx", last_fetched_at=yesterday)
    db.add(kw)
    db.flush()

    route = nvd_mock.get(NVD_URL).mock(
        return_value=httpx.Response(200, json=_EMPTY_NVD)
    )
    _run_inner(db)

    assert route.called
    # Verify pubStartDate param reflects yesterday - 1 day overlap
    request = route.calls[0].request
    query = str(request.url)
    expected_date = (yesterday - timedelta(days=1)).strftime("%Y-%m-%d")
    assert expected_date in query


@pytest.mark.jobs
@pytest.mark.integration
def test_fetched_count_reflects_all_upserted_cves(db, nvd_mock, nvd_config, test_user):
    """fetched_count must equal total CVEs upserted, including unscored ones."""
    user, _ = test_user
    kw = UserWatchlistKeyword(user_id=user.id, keyword="openssl")
    db.add(kw)
    db.flush()

    # 2 scored CVEs + 1 with no severity metrics (unscored)
    unscored = _nvd_cve("CVE-2099-JOB-S3")
    unscored["metrics"] = {}  # no CVSS → severity=None after upsert

    nvd_mock.get(NVD_URL).mock(return_value=httpx.Response(200, json=_nvd_response(
        _nvd_cve("CVE-2099-JOB-S1"),
        _nvd_cve("CVE-2099-JOB-S2"),
        unscored,
    )))
    _run_inner(db)

    db.refresh(kw)
    assert kw.fetched_count == 3


@pytest.mark.jobs
@pytest.mark.integration
def test_nvd_error_does_not_crash_job(db, nvd_mock, nvd_config, test_user):
    """An NVD HTTP 500 should be caught; the job should complete (not raise)."""
    user, _ = test_user
    kw = UserWatchlistKeyword(user_id=user.id, keyword="curl")
    db.add(kw)
    db.flush()

    nvd_mock.get(NVD_URL).mock(return_value=httpx.Response(500))

    # Should not raise — job handles per-keyword errors internally
    result = _run_inner(db)
    assert "items_processed" in result
