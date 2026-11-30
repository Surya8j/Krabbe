"""Regression tests for GitHub Advisory scanner (Global + Repository Security Advisories)."""
from __future__ import annotations

import pytest

from app.jobs.ghsa_fetch import _discover_unfetched_cve_ref_advisories, _matches_keywords
from app.models.ghsa import GHSAAffected, GHSACache
from app.services.cve_ingest import upsert_cve
from app.services.ghsa_ingest import upsert_ghsa
from app.services.github_client import extract_explicit_repo_slug
from tests.conftest import make_nvd_cve_dict


@pytest.mark.unit
def test_extract_explicit_repo_slug():
    assert extract_explicit_repo_slug("netbirdio/netbird") == "netbirdio/netbird"
    assert extract_explicit_repo_slug("https://github.com/netbirdio/netbird/security/advisories") == "netbirdio/netbird"
    assert extract_explicit_repo_slug("netbird") is None


@pytest.mark.unit
def test_matches_keywords_repo_advisory_via_package_and_url():
    # Exact shape returned by /repos/netbirdio/netbird/security-advisories/GHSA-v5w2-pqxj-6r94
    advisory = {
        "ghsa_id": "GHSA-v5w2-pqxj-6r94",
        "cve_id": "CVE-2026-105430",
        "html_url": "https://github.com/netbirdio/netbird/security/advisories/GHSA-v5w2-pqxj-6r94",
        "summary": "[H16] Relay server gob-decoded unauthenticated Hello handshake bytes",
        "description": "Unauthenticated handshake bytes passed to gob decoder.",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "go", "name": "github.com/netbirdio/netbird"},
                "vulnerable_version_range": ">= 0.29.0, < 0.75.0",
                "patched_versions": "0.75.0",
            }
        ],
    }
    assert _matches_keywords(advisory, ["netbird"])
    # Even if vulnerabilities array is empty on a repo advisory, html_url carries owner/repo
    advisory_no_pkg = {**advisory, "vulnerabilities": []}
    assert _matches_keywords(advisory_no_pkg, ["netbird"])
    assert not _matches_keywords(advisory_no_pkg, ["unrelated_vendor"])


@pytest.mark.integration
def test_upsert_ghsa_normalizes_repo_advisory_patched_versions(db):
    repo_advisory = {
        "ghsa_id": "GHSA-v5w2-pqxj-6r94",
        "cve_id": "CVE-2026-105430",
        "html_url": "https://github.com/netbirdio/netbird/security/advisories/GHSA-v5w2-pqxj-6r94",
        "summary": "[H16] Relay server gob-decoded unauthenticated Hello handshake bytes",
        "description": "Detailed description",
        "severity": None,  # Repo advisories with CVSS v4 may omit top-level severity
        "cvss_severities": {"cvss_v4": {"score": 6.3, "vector_string": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N"}},
        "published_at": "2026-08-31T14:38:58Z",
        "updated_at": "2026-10-05T12:54:53Z",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "go", "name": "github.com/netbirdio/netbird"},
                "vulnerable_version_range": ">= 0.29.0, < 0.75.0",
                "patched_versions": "0.75.0",
            }
        ],
    }
    upsert_ghsa(repo_advisory, db)
    db.flush()

    row = db.query(GHSACache).filter(GHSACache.ghsa_id == "GHSA-v5w2-pqxj-6r94").one()
    assert row.cve_id == "CVE-2026-105430"
    assert row.severity == "MEDIUM"
    assert float(row.cvss_score) == 6.3

    aff = db.query(GHSAAffected).filter(GHSAAffected.ghsa_id == "GHSA-v5w2-pqxj-6r94").one()
    assert aff.ecosystem == "go"
    assert aff.package_name == "github.com/netbirdio/netbird"
    assert aff.first_patched_version == "0.75.0"


@pytest.mark.integration
def test_discover_unfetched_cve_ref_advisories(db):
    cve = make_nvd_cve_dict("CVE-2026-105430", description="NetBird relay server issue")
    cve["references"] = [
        {"url": "https://github.com/netbirdio/netbird/security/advisories/GHSA-v5w2-pqxj-6r94"}
    ]
    upsert_cve(cve, db)
    db.flush()

    targets = _discover_unfetched_cve_ref_advisories(db, ["netbird"])
    assert ("netbirdio/netbird", "GHSA-v5w2-pqxj-6r94") in targets
