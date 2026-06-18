"""API tests for CVE list/search/detail endpoints."""
from __future__ import annotations

from app.services.cve_ingest import upsert_cve

from tests.conftest import make_nvd_cve_dict


def _nvd(cve_id, severity="HIGH", score=7.5, desc="Test vulnerability"):
    return make_nvd_cve_dict(
        cve_id, severity=severity, score=score, description=desc,
        published="2025-01-15T00:00:00Z",
    )


def test_list_cves_empty(client):
    r = client.get("/api/cves")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 0
    assert body["items"] == []


def test_list_cves_returns_inserted(client, db):
    upsert_cve(_nvd("CVE-2025-20001"), db)
    db.flush()
    r = client.get("/api/cves")
    assert r.status_code == 200
    assert r.json()["total"] >= 1


def test_list_cves_filter_severity(client, db):
    upsert_cve(_nvd("CVE-2025-30001", severity="CRITICAL", score=9.8), db)
    upsert_cve(_nvd("CVE-2025-30002", severity="LOW", score=2.0), db)
    db.flush()
    r = client.get("/api/cves?severity=CRITICAL")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) >= 1
    assert all(i["severity"] == "CRITICAL" for i in items)


def test_list_cves_search_by_description(client, db):
    upsert_cve(_nvd("CVE-2025-40001", desc="uniquexyzzy-marker-42 remote code exec"), db)
    db.flush()
    r = client.get("/api/cves?q=uniquexyzzy-marker-42")
    assert r.status_code == 200
    assert r.json()["total"] >= 1
    assert any("uniquexyzzy" in (i.get("description") or "") for i in r.json()["items"])


def test_list_cves_search_by_cve_id(client, db):
    upsert_cve(_nvd("CVE-2025-50099"), db)
    db.flush()
    r = client.get("/api/cves?q=CVE-2025-50099")
    assert r.status_code == 200
    assert any(i["cve_id"] == "CVE-2025-50099" for i in r.json()["items"])


def test_get_cve_detail(client, db):
    upsert_cve(_nvd("CVE-2025-50001"), db)
    db.flush()
    r = client.get("/api/cves/CVE-2025-50001")
    assert r.status_code == 200
    body = r.json()
    assert body["cve_id"] == "CVE-2025-50001"
    assert body["severity"] == "HIGH"
    assert "cvss_v3_vector" in body
    assert "cwe_ids" in body


def test_get_cve_not_found(client):
    r = client.get("/api/cves/CVE-9999-99999")
    assert r.status_code == 404


def test_list_cves_pagination(client, db):
    for i in range(5):
        upsert_cve(_nvd(f"CVE-2025-6000{i}"), db)
    db.flush()
    r = client.get("/api/cves?page=1&page_size=2")
    assert r.status_code == 200
    body = r.json()
    assert len(body["items"]) <= 2
    assert body["page"] == 1
    assert body["page_size"] == 2
