"""API tests for dashboard endpoints."""
from __future__ import annotations

from app.models import Asset, AssetCVEMatch
from app.services.cve_ingest import upsert_cve

from tests.conftest import make_nvd_cve_dict


def _insert_asset(db, vendor="apache", product="http_server", version="2.4.49"):
    a = Asset(
        vendor=vendor, product=product,
        version_friendly=version, version_nvd=version,
        version_type="semantic", status="active",
        cpe_string=f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*",
    )
    db.add(a)
    db.flush()
    return a


def _insert_cve(db, cve_id="CVE-2024-77001", severity="HIGH"):
    return upsert_cve(make_nvd_cve_dict(
        cve_id, severity=severity, description="Dashboard test CVE",
        published="2024-04-01T00:00:00Z",
    ), db)


def test_overview_no_data(client):
    r = client.get("/api/dashboard/overview")
    assert r.status_code == 200
    body = r.json()
    assert body["total_assets"] == 0
    assert body["open_matches"] == 0
    assert body["kev_open"] == 0


def test_overview_counts_assets(client, db):
    _insert_asset(db)
    r = client.get("/api/dashboard/overview")
    assert r.status_code == 200
    assert r.json()["total_assets"] == 1


def test_overview_counts_open_matches(client, db):
    asset = _insert_asset(db)
    cve = _insert_cve(db)
    db.add(AssetCVEMatch(
        asset_id=asset.id, cve_id=cve.cve_id,
        match_type="cpe_match", match_confidence="high", status="open",
    ))
    db.flush()

    r = client.get("/api/dashboard/overview")
    assert r.status_code == 200
    body = r.json()
    assert body["open_matches"] >= 1
    assert body["by_severity"].get("HIGH", 0) >= 1


def test_overview_severity_breakdown(client, db):
    asset = _insert_asset(db)
    for sev in ("CRITICAL", "HIGH", "MEDIUM"):
        cid = f"CVE-2024-8800{sev[0]}"
        cve = _insert_cve(db, cve_id=cid, severity=sev)
        db.add(AssetCVEMatch(
            asset_id=asset.id, cve_id=cve.cve_id,
            match_type="cpe_match", match_confidence="high", status="open",
        ))
    db.flush()

    r = client.get("/api/dashboard/overview")
    assert r.status_code == 200
    by_sev = r.json()["by_severity"]
    assert by_sev.get("CRITICAL", 0) >= 1
    assert by_sev.get("HIGH", 0) >= 1
    assert by_sev.get("MEDIUM", 0) >= 1


def test_timeline_returns_list(client):
    r = client.get("/api/dashboard/timeline?days=7")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_cve_publish_timeline_empty(client):
    r = client.get("/api/dashboard/cve-publish-timeline")
    assert r.status_code == 200
    assert r.json() == []


def test_cve_publish_timeline_with_match(client, db):
    asset = _insert_asset(db)
    cve = _insert_cve(db)
    db.add(AssetCVEMatch(
        asset_id=asset.id, cve_id=cve.cve_id,
        match_type="cpe_match", match_confidence="high", status="open",
    ))
    db.flush()

    r = client.get("/api/dashboard/cve-publish-timeline")
    assert r.status_code == 200
    data = r.json()
    assert len(data) >= 1
    assert "month" in data[0]
    assert "severity" in data[0]
    assert "count" in data[0]
    assert data[0]["count"] >= 1
