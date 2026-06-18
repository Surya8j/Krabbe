"""Tests for CSV export endpoints: /api/export/intel, /api/export/vulnerabilities, /api/export/assets."""
from __future__ import annotations

import pytest

from tests.conftest import make_nvd_cve_dict


def _nvd(cve_id: str, severity: str = "HIGH") -> dict:
    return make_nvd_cve_dict(
        cve_id, severity=severity, description=f"Test CVE {cve_id}",
        published="2024-01-15T00:00:00.000Z",
    )


# ── Intel (CVE) export ────────────────────────────────────────────────────────

@pytest.mark.api
def test_export_intel_returns_csv_content_type(client):
    r = client.get("/api/export/intel")
    assert r.status_code == 200
    assert "text/csv" in r.headers.get("content-type", "")


@pytest.mark.api
def test_export_intel_empty_has_header_row(client):
    r = client.get("/api/export/intel?all_time=true")
    assert r.status_code == 200
    lines = [l for l in r.text.splitlines() if l]
    assert len(lines) >= 1  # at least header row
    header = lines[0].lower()
    assert "cve" in header


@pytest.mark.api
def test_export_intel_with_cve_includes_data_row(client, db):
    from app.services.cve_ingest import upsert_cve
    upsert_cve(_nvd("CVE-2099-EX001"), db)
    db.flush()

    r = client.get("/api/export/intel?all_time=true&exclude_unknown=false")
    assert r.status_code == 200
    assert "CVE-2099-EX001" in r.text


@pytest.mark.api
def test_export_intel_requires_auth(unauth_client):
    r = unauth_client.get("/api/export/intel")
    assert r.status_code == 401


# ── Vulnerability (match) export ─────────────────────────────────────────────

@pytest.mark.api
def test_export_vulns_returns_csv_content_type(client):
    r = client.get("/api/export/vulnerabilities")
    assert r.status_code == 200
    assert "text/csv" in r.headers.get("content-type", "")


@pytest.mark.api
def test_export_vulns_empty_has_header_row(client):
    r = client.get("/api/export/vulnerabilities")
    lines = [l for l in r.text.splitlines() if l]
    assert len(lines) >= 1
    header = lines[0].lower()
    assert "cve" in header or "asset" in header


@pytest.mark.api
def test_export_vulns_with_match_includes_data_row(client, db):
    from app.services.cve_ingest import upsert_cve
    from app.models.asset import Asset
    from app.models.match import AssetCVEMatch

    upsert_cve(_nvd("CVE-2099-EX002", severity="CRITICAL"), db)
    asset = Asset(vendor="exvendor", product="exprod", version_friendly="1.0",
                  version_nvd="1.0", version_type="semantic", status="active")
    db.add(asset)
    db.flush()
    match = AssetCVEMatch(asset_id=asset.id, cve_id="CVE-2099-EX002",
                          match_type="cpe_match", match_confidence="high", status="open")
    db.add(match)
    db.flush()

    r = client.get("/api/export/vulnerabilities")
    assert r.status_code == 200
    assert "CVE-2099-EX002" in r.text


# ── Asset export ─────────────────────────────────────────────────────────────

@pytest.mark.api
def test_export_assets_returns_csv(client):
    r = client.get("/api/export/assets")
    assert r.status_code == 200
    assert "text/csv" in r.headers.get("content-type", "")
