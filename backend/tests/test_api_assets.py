"""API tests for asset CRUD endpoints."""
from __future__ import annotations


def test_list_assets_empty(client):
    r = client.get("/api/assets")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 0
    assert body["items"] == []


def test_create_asset(client):
    payload = {
        "vendor": "apache",
        "product": "http_server",
        "version_friendly": "2.4.49",
        "version_nvd": "2.4.49",
        "version_type": "semantic",
        "cpe_string": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "hostname": "web01.example.com",
        "status": "active",
    }
    r = client.post("/api/assets", json=payload,
                    headers={"X-CSRF-Token": "skip"})
    # Bearer auth skips CSRF, so no X-CSRF-Token needed — but include it anyway to
    # guard against future changes
    assert r.status_code == 201
    body = r.json()
    assert body["vendor"] == "apache"
    assert body["product"] == "http_server"
    assert isinstance(body["id"], int)


def test_get_asset(client):
    create = client.post("/api/assets", json={
        "vendor": "nginx", "product": "nginx",
        "version_friendly": "1.24.0", "version_nvd": "1.24.0",
        "version_type": "semantic",
        "cpe_string": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        "status": "active",
    })
    assert create.status_code == 201
    asset_id = create.json()["id"]

    r = client.get(f"/api/assets/{asset_id}")
    assert r.status_code == 200
    assert r.json()["vendor"] == "nginx"
    assert r.json()["id"] == asset_id


def test_get_asset_not_found(client):
    r = client.get("/api/assets/999999")
    assert r.status_code == 404


def test_update_asset_status(client):
    create = client.post("/api/assets", json={
        "vendor": "openssl", "product": "openssl",
        "version_friendly": "1.0.2", "version_nvd": "1.0.2",
        "version_type": "semantic", "status": "active",
    })
    assert create.status_code == 201
    asset_id = create.json()["id"]

    r = client.put(f"/api/assets/{asset_id}", json={"status": "decommissioned"})
    assert r.status_code == 200
    assert r.json()["status"] == "decommissioned"


def test_list_assets_after_create(client):
    client.post("/api/assets", json={
        "vendor": "curl", "product": "curl",
        "version_friendly": "7.88.0", "version_nvd": "7.88.0",
        "version_type": "semantic", "status": "active",
    })
    r = client.get("/api/assets")
    assert r.status_code == 200
    assert r.json()["total"] >= 1
