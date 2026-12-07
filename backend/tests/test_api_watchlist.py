"""API tests for watchlist keyword and CVE ignore-list endpoints."""
from __future__ import annotations


def test_list_keywords_empty(client):
    r = client.get("/api/watchlist")
    assert r.status_code == 200
    assert r.json() == []


def test_add_keyword(client):
    r = client.post("/api/watchlist", json={"keyword": "apache log4j"})
    assert r.status_code == 201
    body = r.json()
    assert body["keyword"] == "apache log4j"
    assert isinstance(body["id"], int)


def test_add_duplicate_keyword_is_idempotent(client):
    client.post("/api/watchlist", json={"keyword": "openssl"})
    r = client.post("/api/watchlist", json={"keyword": "openssl"})
    assert r.status_code == 201
    assert r.json()["keyword"] == "openssl"

    # Verify no duplicates in list
    all_kw = client.get("/api/watchlist").json()
    assert sum(1 for k in all_kw if k["keyword"] == "openssl") == 1


def test_delete_keyword(client):
    r = client.post("/api/watchlist", json={"keyword": "to-delete-kw"})
    assert r.status_code == 201
    kw_id = r.json()["id"]

    r2 = client.delete(f"/api/watchlist/{kw_id}")
    assert r2.status_code == 204

    remaining = client.get("/api/watchlist").json()
    assert all(k["keyword"] != "to-delete-kw" for k in remaining)


def test_delete_nonexistent_keyword(client):
    r = client.delete("/api/watchlist/999999")
    assert r.status_code == 404


def test_list_ignored_empty(client):
    r = client.get("/api/watchlist/ignored")
    assert r.status_code == 200
    assert r.json() == []


def test_ignore_cve(client):
    r = client.post("/api/watchlist/ignore", json={"cve_id": "CVE-2025-99991"})
    assert r.status_code == 204

    ignored = client.get("/api/watchlist/ignored").json()
    assert "CVE-2025-99991" in ignored


def test_unignore_cve(client):
    client.post("/api/watchlist/ignore", json={"cve_id": "CVE-2025-88881"})
    r = client.delete("/api/watchlist/ignore/CVE-2025-88881")
    assert r.status_code == 204

    ignored = client.get("/api/watchlist/ignored").json()
    assert "CVE-2025-88881" not in ignored


def test_bulk_ignore_cves(client):
    r = client.post("/api/watchlist/ignore/bulk", json={
        "cve_ids": ["CVE-2025-77771", "CVE-2025-77772"],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ignored"] == 2
    assert body["already_ignored"] == 0

    # Re-bulk the same IDs — all already ignored
    r2 = client.post("/api/watchlist/ignore/bulk", json={
        "cve_ids": ["CVE-2025-77771", "CVE-2025-77772"],
    })
    assert r2.status_code == 200
    assert r2.json()["already_ignored"] == 2
    assert r2.json()["ignored"] == 0


def test_delete_keyword_purges_orphaned_cve_and_ghsa_rows(client, db):
    from app.models.cve import CVECache
    from app.models.ghsa import GHSACache
    from app.services.cve_ingest import upsert_cve
    from app.services.ghsa_ingest import upsert_ghsa
    from tests.conftest import make_nvd_cve_dict

    r_rm = client.post("/api/watchlist", json={"keyword": "orphanpkg"})
    r_keep = client.post("/api/watchlist", json={"keyword": "sharedpkg"})
    assert r_rm.status_code == 201 and r_keep.status_code == 201
    rm_id = r_rm.json()["id"]

    upsert_cve(make_nvd_cve_dict("CVE-2099-ORPHAN", description="Vuln in orphanpkg daemon"), db)
    upsert_cve(make_nvd_cve_dict("CVE-2099-SHARED", description="Vuln in orphanpkg and sharedpkg"), db)
    upsert_ghsa({
        "ghsa_id": "GHSA-0000-0000-0001",
        "summary": "orphanpkg issue",
        "severity": "HIGH",
        "published_at": "2026-11-01T00:00:00Z",
        "updated_at": "2026-11-01T00:00:00Z",
        "vulnerabilities": [{"package": {"ecosystem": "go", "name": "orphanpkg"}}],
    }, db)
    upsert_ghsa({
        "ghsa_id": "GHSA-0000-0000-0002",
        "summary": "orphanpkg and sharedpkg issue",
        "severity": "HIGH",
        "published_at": "2026-11-01T00:00:00Z",
        "updated_at": "2026-11-01T00:00:00Z",
        "vulnerabilities": [{"package": {"ecosystem": "go", "name": "sharedpkg"}}],
    }, db)
    db.commit()

    del_resp = client.delete(f"/api/watchlist/{rm_id}")
    assert del_resp.status_code == 204

    assert db.query(CVECache).filter_by(cve_id="CVE-2099-ORPHAN").one_or_none() is None
    assert db.query(CVECache).filter_by(cve_id="CVE-2099-SHARED").one_or_none() is not None
    assert db.query(GHSACache).filter_by(ghsa_id="GHSA-0000-0000-0001").one_or_none() is None
    assert db.query(GHSACache).filter_by(ghsa_id="GHSA-0000-0000-0002").one_or_none() is not None

    # Verify remaining keyword reports independent CVE (1) vs GHSA (2) counts
    upsert_ghsa({
        "ghsa_id": "GHSA-0000-0000-0003",
        "summary": "another sharedpkg advisory",
        "severity": "MEDIUM",
        "published_at": "2026-11-02T00:00:00Z",
        "updated_at": "2026-11-02T00:00:00Z",
        "vulnerabilities": [{"package": {"ecosystem": "go", "name": "sharedpkg"}}],
    }, db)
    db.commit()

    kw_list = client.get("/api/watchlist").json()
    shared_entry = next(k for k in kw_list if k["keyword"] == "sharedpkg")
    assert shared_entry["fetched_count"] == 1
    assert shared_entry["ghsa_count"] == 2
