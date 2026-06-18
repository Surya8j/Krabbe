"""API tests for match list/filter/update endpoints."""
from __future__ import annotations

from app.models import Asset, AssetCVEMatch
from app.services.cve_ingest import upsert_cve

from tests.conftest import make_nvd_cve_dict


def _asset(db, product="widget", vendor="testco", version="1.0.0"):
    a = Asset(
        vendor=vendor, product=product,
        version_friendly=version, version_nvd=version,
        version_type="semantic", status="active",
        cpe_string=f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*",
    )
    db.add(a)
    db.flush()
    return a


def _cve(db, cve_id, severity="HIGH"):
    return upsert_cve(make_nvd_cve_dict(
        cve_id, severity=severity, description="Match test CVE",
        published="2025-01-01T00:00:00Z",
    ), db)


def _match(db, asset, cve, status="open"):
    m = AssetCVEMatch(
        asset_id=asset.id, cve_id=cve.cve_id,
        match_type="cpe_match", match_confidence="high", status=status,
    )
    db.add(m)
    db.flush()
    return m


def test_list_matches_empty(client):
    r = client.get("/api/matches")
    assert r.status_code == 200
    assert r.json()["total"] == 0


def test_list_matches_with_data(client, db):
    asset = _asset(db)
    cve = _cve(db, "CVE-2025-91001")
    _match(db, asset, cve)
    r = client.get("/api/matches")
    assert r.status_code == 200
    assert r.json()["total"] >= 1


def test_list_matches_filter_by_asset_id(client, db):
    a1 = _asset(db, product="widget1")
    a2 = _asset(db, product="widget2")
    c1 = _cve(db, "CVE-2025-91002")
    c2 = _cve(db, "CVE-2025-91003")
    _match(db, a1, c1)
    _match(db, a2, c2)

    r = client.get(f"/api/matches?asset_id={a1.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["asset_id"] == a1.id


def test_list_matches_filter_by_status(client, db):
    asset = _asset(db)
    c1 = _cve(db, "CVE-2025-91010")
    c2 = _cve(db, "CVE-2025-91011")
    _match(db, asset, c1, status="open")
    _match(db, asset, c2, status="mitigated")

    r = client.get("/api/matches?status=open")
    assert r.status_code == 200
    assert all(i["status"] == "open" for i in r.json()["items"])


def test_list_matches_by_cve(client, db):
    asset = _asset(db)
    cve = _cve(db, "CVE-2025-91004")
    _match(db, asset, cve)

    r = client.get("/api/matches/by-cve")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] >= 1
    row = body["items"][0]
    assert "asset_count" in row
    assert row["asset_count"] >= 1
    assert "match_ids" in row


def test_update_match_status(client, db):
    asset = _asset(db)
    cve = _cve(db, "CVE-2025-91005")
    m = _match(db, asset, cve)

    r = client.put(f"/api/matches/{m.id}", json={"status": "wip", "notes": "investigating"})
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_update_match_not_found(client):
    r = client.put("/api/matches/999999", json={"status": "wip"})
    assert r.status_code == 404


def test_bulk_update_matches(client, db):
    asset = _asset(db)
    c1 = _cve(db, "CVE-2025-91006")
    c2 = _cve(db, "CVE-2025-91007")
    m1 = _match(db, asset, c1)
    m2 = _match(db, asset, c2)

    r = client.post("/api/matches/bulk-update", json={
        "ids": [m1.id, m2.id],
        "status": "mitigated",
        "notes": "bulk close",
    })
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_bulk_update_invalid_status(client):
    r = client.post("/api/matches/bulk-update", json={
        "ids": [1],
        "status": "not_a_real_status",
    })
    assert r.status_code == 422
