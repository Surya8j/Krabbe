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
