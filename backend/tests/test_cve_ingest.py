"""Integration tests for cve_ingest — upsert and KEV flagging."""
from __future__ import annotations

from sqlalchemy import text

from app.models import CVECache, CVEAffectedProduct, CVEChangeLog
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


def test_upsert_cve_refreshes_session_and_avoids_spurious_changelog(db):
    cve = _nvd_cve("CVE-2024-30001", score=8.0, severity="HIGH")
    first_row = upsert_cve(cve, db)
    db.flush()
    assert float(first_row.cvss_v3_score) == 8.0
    assert first_row.severity_changed_at is None

    # Re-upserting identical CVE should not create any CVEChangeLog rows
    second_row = upsert_cve(cve, db)
    db.flush()
    logs = db.query(CVEChangeLog).filter(CVEChangeLog.cve_id == "CVE-2024-30001").all()
    assert logs == []

    # Escalating HIGH -> CRITICAL sets severity_changed_at and returns fresh object
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 9.8
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"] = "CRITICAL"
    third_row = upsert_cve(cve, db)
    db.flush()
    assert third_row.severity == "CRITICAL"
    assert float(third_row.cvss_v3_score) == 9.8
    assert third_row.severity_changed_at is not None


def test_cvss_v3_prefers_primary_metric(db):
    cve = _nvd_cve("CVE-2024-30002")
    cve["metrics"]["cvssMetricV31"] = [
        {
            "type": "Secondary",
            "cvssData": {
                "baseScore": 5.0,
                "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "baseSeverity": "MEDIUM",
            },
        },
        {
            "type": "Primary",
            "cvssData": {
                "baseScore": 9.8,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseSeverity": "CRITICAL",
            },
        },
    ]
    row = upsert_cve(cve, db)
    db.flush()
    assert float(row.cvss_v3_score) == 9.8
    assert row.severity == "CRITICAL"


def test_cvss_v4_long_vector_exceeding_100_chars(db):
    cve = _nvd_cve("CVE-2026-44939")
    long_v4_vector = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/"
        "E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/"
        "MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X"
    )
    assert len(long_v4_vector) > 100
    cve["metrics"] = {
        "cvssMetricV40": [
            {
                "type": "Primary",
                "cvssData": {
                    "baseScore": 9.3,
                    "vectorString": long_v4_vector,
                    "baseSeverity": "CRITICAL",
                },
            }
        ]
    }
    row = upsert_cve(cve, db)
    db.flush()
    assert row.cvss_v3_vector == long_v4_vector
    assert float(row.cvss_v3_score) == 9.3
    assert row.severity == "CRITICAL"


