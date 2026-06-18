"""Integration tests for cve_ingest — upsert and KEV flagging."""
from __future__ import annotations

from sqlalchemy import text

from app.models import CVECache, CVEAffectedProduct
from app.services.cve_ingest import mark_kev, upsert_cve


def _nvd_cve(
    cve_id="CVE-2024-99001",
    description="A test vulnerability.",
    score=9.8,
    severity="CRITICAL",
    cpe_prefix="cpe:2.3:a:apache:http_server",
    vsi="2.4.0",
    vee="2.4.50",
):
    return {
        "id": cve_id,
        "published": "2024-01-15T00:00:00Z",
        "lastModified": "2024-01-16T00:00:00Z",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "baseScore": score,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseSeverity": severity,
                }
            }]
        },
        "weaknesses": [{"description": [{"value": "CWE-787"}]}],
        "configurations": [{
            "operator": "OR",
            "nodes": [{
                "operator": "OR",
                "negate": False,
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": f"{cpe_prefix}:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": vsi,
                    "versionEndExcluding": vee,
                }],
            }],
        }],
    }


def test_upsert_cve_stores_fields(db):
    cve = _nvd_cve()
    row = upsert_cve(cve, db)
    db.flush()

    assert row.cve_id == "CVE-2024-99001"
    assert row.severity == "CRITICAL"
    assert float(row.cvss_v3_score) == 9.8
    assert "test vulnerability" in (row.description or "")
    assert row.is_rejected is False
    assert row.cwe_ids == ["CWE-787"]


def test_upsert_cve_is_idempotent(db):
    cve = _nvd_cve(score=7.5, severity="HIGH")
    upsert_cve(cve, db)
    db.flush()

    # Re-upsert with updated score
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 9.8
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"] = "CRITICAL"
    upsert_cve(cve, db)
    db.flush()

    count = db.query(CVECache).filter(CVECache.cve_id == "CVE-2024-99001").count()
    assert count == 1

    row = db.query(CVECache).filter(CVECache.cve_id == "CVE-2024-99001").one()
    assert float(row.cvss_v3_score) == 9.8
    assert row.severity == "CRITICAL"


def test_upsert_cve_populates_inverted_index(db):
    cve = _nvd_cve(cpe_prefix="cpe:2.3:a:nginx:nginx")
    upsert_cve(cve, db)
    db.flush()

    rows = (
        db.query(CVEAffectedProduct)
        .filter(CVEAffectedProduct.cve_id == "CVE-2024-99001")
        .all()
    )
    assert len(rows) == 1
    assert rows[0].vendor == "nginx"
    assert rows[0].product == "nginx"
    assert rows[0].cpe_prefix == "cpe:2.3:a:nginx:nginx"


def test_upsert_cve_rejected_status(db):
    cve = _nvd_cve()
    cve["vulnStatus"] = "Rejected"
    row = upsert_cve(cve, db)
    db.flush()
    assert row.is_rejected is True


def test_mark_kev_sets_and_clears_flags(db):
    upsert_cve(_nvd_cve("CVE-2024-10001"), db)
    upsert_cve(_nvd_cve("CVE-2024-10002"), db)
    upsert_cve(_nvd_cve("CVE-2024-10003"), db)
    db.flush()

    count = mark_kev(["CVE-2024-10001", "CVE-2024-10002"], db)
    assert count == 2

    r1 = db.query(CVECache).filter(CVECache.cve_id == "CVE-2024-10001").one()
    r2 = db.query(CVECache).filter(CVECache.cve_id == "CVE-2024-10002").one()
    r3 = db.query(CVECache).filter(CVECache.cve_id == "CVE-2024-10003").one()
    assert r1.is_kev is True
    assert r2.is_kev is True
    assert r3.is_kev is False


def test_mark_kev_empty_list(db):
    upsert_cve(_nvd_cve("CVE-2024-20001"), db)
    db.flush()
    # mark_kev([]) is a no-op: early-returns 0 without running any UPDATEs,
    # so existing is_kev flags are preserved (see test_failure_modes for the
    # preservation contract).
    count = mark_kev([], db)
    assert count == 0
