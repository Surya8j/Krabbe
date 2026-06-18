"""API tests for global search endpoint."""
from __future__ import annotations

from app.models import Asset
from app.services.cve_ingest import upsert_cve


def test_search_empty_query(client):
    r = client.get("/api/search?q=")
    assert r.status_code == 200
    body = r.json()
    assert body["assets"] == []
    assert body["cves"] == []


def test_search_short_query(client):
    r = client.get("/api/search?q=a")
    assert r.status_code == 200
    body = r.json()
    assert body["assets"] == []
    assert body["cves"] == []


def test_search_finds_asset_by_vendor(client, db):
    a = Asset(
        vendor="zerosearchvendor", product="searchwidget",
        version_friendly="3.0.0", version_nvd="3.0.0",
        version_type="semantic", status="active",
        cpe_string="cpe:2.3:a:zerosearchvendor:searchwidget:3.0.0:*:*:*:*:*:*:*",
    )
    db.add(a)
    db.flush()

    r = client.get("/api/search?q=zerosearchvendor")
    assert r.status_code == 200
    body = r.json()
    assert any(item["id"] == a.id for item in body["assets"])
    assert "href" in body["assets"][0]


def test_search_finds_cve(client, db):
    from tests.conftest import make_nvd_cve_dict
    upsert_cve(make_nvd_cve_dict(
        "CVE-2025-70001",
        description="uniq-srchtest-xray vulnerability in libfoo",
        published="2025-01-01T00:00:00Z",
    ), db)
    db.flush()

    r = client.get("/api/search?q=uniq-srchtest-xray")
    assert r.status_code == 200
    body = r.json()
    assert any(c["id"] == "CVE-2025-70001" for c in body["cves"])


def test_search_inactive_assets_excluded(client, db):
    a = Asset(
        vendor="decommissioned-vendor", product="retired",
        version_friendly="1.0.0", version_nvd="1.0.0",
        version_type="semantic", status="decommissioned",
        cpe_string="cpe:2.3:a:decommissioned-vendor:retired:1.0.0:*:*:*:*:*:*:*",
    )
    db.add(a)
    db.flush()

    r = client.get("/api/search?q=decommissioned-vendor")
    assert r.status_code == 200
    assert r.json()["assets"] == []
