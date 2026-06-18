"""API tests for news/intel feed endpoints."""
from __future__ import annotations

from app.services.cve_ingest import upsert_cve

from tests.conftest import make_nvd_cve_dict


def _cve(db, cve_id, severity="HIGH"):
    return upsert_cve(make_nvd_cve_dict(cve_id, severity=severity,
                                        description="News test CVE"), db)


def test_news_stats_no_data(client):
    r = client.get("/api/news/stats?all_time=true")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 0
    assert body["critical"] == 0
    assert body["kev"] == 0


def test_news_list_empty(client):
    r = client.get("/api/news?all_time=true")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 0
    assert body["items"] == []


def test_news_list_returns_cves(client, db):
    _cve(db, "CVE-2025-61001", "CRITICAL")
    _cve(db, "CVE-2025-61002", "HIGH")
    db.flush()

    r = client.get("/api/news?all_time=true")
    assert r.status_code == 200
    assert r.json()["total"] >= 2


def test_news_stats_counts_by_severity(client, db):
    _cve(db, "CVE-2025-62001", "CRITICAL")
    _cve(db, "CVE-2025-62002", "MEDIUM")
    db.flush()

    r = client.get("/api/news/stats?all_time=true")
    assert r.status_code == 200
    body = r.json()
    assert body["critical"] >= 1
    assert body["medium"] >= 1


def test_news_list_filter_severity(client, db):
    _cve(db, "CVE-2025-63001", "CRITICAL")
    _cve(db, "CVE-2025-63002", "LOW")
    db.flush()

    r = client.get("/api/news?all_time=true&severity=CRITICAL")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) >= 1
    assert all(i["severity"] == "CRITICAL" for i in items)


def test_news_list_pagination(client, db):
    for i in range(5):
        _cve(db, f"CVE-2025-6400{i}", "HIGH")
    db.flush()

    r = client.get("/api/news?all_time=true&page_size=2")
    assert r.status_code == 200
    body = r.json()
    assert len(body["items"]) <= 2
