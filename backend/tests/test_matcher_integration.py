"""Integration tests for the matcher pipeline against a real PostgreSQL DB."""
from __future__ import annotations

from app.models import Asset, AssetCVEMatch, CVECache
from app.services.cve_ingest import upsert_cve
from app.services.matcher import match_asset, persist_outcomes, scan_all_assets


def _make_cve(db, cve_id="CVE-2024-55001", vsi="2.4.0", vee="2.4.50",
              cpe_prefix="cpe:2.3:a:apache:http_server"):
    cve = {
        "id": cve_id,
        "published": "2024-03-01T00:00:00Z",
        "lastModified": "2024-03-01T00:00:00Z",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Test CVE"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "baseSeverity": "HIGH",
        }}]},
        "configurations": [{"operator": "OR", "nodes": [{"operator": "OR", "negate": False,
            "cpeMatch": [{"vulnerable": True,
                          "criteria": f"{cpe_prefix}:*:*:*:*:*:*:*:*",
                          "versionStartIncluding": vsi,
                          "versionEndExcluding": vee}]}]}],
    }
    return upsert_cve(cve, db)


def _make_asset(db, cpe_string="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                version_nvd="2.4.49", vendor="apache", product="http_server"):
    a = Asset(
        vendor=vendor, product=product,
        version_friendly="2.4.49", version_nvd=version_nvd,
        version_type="semantic", cpe_string=cpe_string,
        hostname="web01.example.com", status="active",
    )
    db.add(a)
    db.flush()
    return a


# ── match_asset ──────────────────────────────────────────────────────────────

def test_match_asset_version_in_range(db):
    _make_cve(db)
    asset = _make_asset(db)  # version 2.4.49, range 2.4.0–2.4.50
    outcomes = match_asset(asset, db)
    assert any(o.cve_id == "CVE-2024-55001" and o.status == "open" for o in outcomes)


def test_match_asset_version_out_of_range(db):
    _make_cve(db)
    asset = _make_asset(db,
        cpe_string="cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*",
        version_nvd="2.4.51")
    outcomes = match_asset(asset, db)
    assert not any(o.cve_id == "CVE-2024-55001" for o in outcomes)


def test_match_asset_vendor_product_fallback(db):
    """Asset without CPE string falls back to vendor/product lookup."""
    _make_cve(db)
    a = Asset(
        vendor="apache", product="http_server",
        version_friendly="2.4.49", version_nvd="2.4.49",
        version_type="semantic", cpe_string=None,
        status="active",
    )
    db.add(a)
    db.flush()
    outcomes = match_asset(a, db)
    # vendor_product_match is medium confidence but should still surface the CVE
    assert any(o.cve_id == "CVE-2024-55001" for o in outcomes)


# ── persist_outcomes ─────────────────────────────────────────────────────────

def test_persist_outcomes_inserts_match(db):
    _make_cve(db)
    asset = _make_asset(db)
    outcomes = match_asset(asset, db)
    inserted = persist_outcomes(asset, outcomes, db)
    db.flush()

    assert inserted >= 1
    match = (
        db.query(AssetCVEMatch)
        .filter(AssetCVEMatch.asset_id == asset.id,
                AssetCVEMatch.cve_id == "CVE-2024-55001")
        .one_or_none()
    )
    assert match is not None
    assert match.status == "open"
    assert match.match_confidence == "high"


def test_persist_outcomes_no_duplicate(db):
    """Running persist_outcomes twice does not create duplicate rows."""
    _make_cve(db)
    asset = _make_asset(db)
    outcomes = match_asset(asset, db)
    persist_outcomes(asset, outcomes, db)
    db.flush()
    inserted_again = persist_outcomes(asset, outcomes, db)
    assert inserted_again == 0


# ── scan_all_assets ──────────────────────────────────────────────────────────

def test_scan_all_assets_end_to_end(db):
    _make_cve(db)
    _make_asset(db)
    result = scan_all_assets(db)
    assert result["assets_scanned"] == 1
    assert result["matches_inserted"] >= 1


def test_scan_all_assets_skips_inactive(db):
    _make_cve(db)
    a = _make_asset(db)
    a.status = "decommissioned"
    db.flush()
    result = scan_all_assets(db)
    assert result["assets_scanned"] == 0


def test_scan_all_assets_idempotent(db):
    _make_cve(db)
    _make_asset(db)
    scan_all_assets(db)
    result2 = scan_all_assets(db)
    assert result2["matches_inserted"] == 0


def test_persist_outcomes_does_not_overwrite_triaged_status(db):
    _make_cve(db)
    asset = _make_asset(db)
    outcomes = match_asset(asset, db)
    persist_outcomes(asset, outcomes, db)
    db.flush()

    match = (
        db.query(AssetCVEMatch)
        .filter(AssetCVEMatch.asset_id == asset.id,
                AssetCVEMatch.cve_id == "CVE-2024-55001")
        .one()
    )
    match.status = "resolved"
    match.match_reason = "Manually patched"
    db.flush()

    # Re-running persist_outcomes should not clobber resolved match_reason or status
    persist_outcomes(asset, outcomes, db)
    db.flush()

    assert match.status == "resolved"
    assert match.match_reason == "Manually patched"

