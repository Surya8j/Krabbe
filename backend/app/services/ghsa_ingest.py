"""Persist GitHub Advisory (GHSA) objects to ghsa_cache + ghsa_affected."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.config import settings
from app.models.ghsa import GHSAAffected, GHSACache

_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
MIN_INCEPTION_DATE = datetime(2026, 5, 7)


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except (ValueError, AttributeError):
        return None


def _derive_severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0.0:
        return "LOW"
    return "UNKNOWN"


def upsert_ghsa(
    advisory: dict,
    db: Session,
    *,
    allow_historical: bool = False,
) -> bool:
    """Insert or update one GHSA advisory (Global or Repository Security Advisory).

    Skips advisories published before ``MIN_INCEPTION_DATE`` (2026-05-07)
    outside of test/CI environments unless ``allow_historical=True``.
    Returns True if persisted, False if skipped."""
    ghsa_id = advisory.get("ghsa_id")
    if not ghsa_id:
        return False

    pub_dt = _parse_dt(advisory.get("published_at"))
    enforce_floor = not allow_historical and settings.environment.lower() not in ("test", "ci")
    if enforce_floor and (pub_dt is None or pub_dt < MIN_INCEPTION_DATE):
        return False

    cvss = advisory.get("cvss") or {}
    cvss_severities = advisory.get("cvss_severities") or {}
    cvss_v3 = cvss_severities.get("cvss_v3") or {}
    cvss_v4 = cvss_severities.get("cvss_v4") or {}

    cvss_score = None
    cvss_vector = None
    for block in (cvss, cvss_v3, cvss_v4):
        raw_score = block.get("score")
        raw_vec = block.get("vector_string")
        if raw_score is not None and (float(raw_score) > 0.0 or raw_vec):
            cvss_score = float(raw_score)
            cvss_vector = raw_vec
            break
    if cvss_score is None:
        for block in (cvss_v3, cvss_v4, cvss):
            if block.get("score") is not None:
                cvss_score = float(block["score"])
                break
    if not cvss_vector:
        cvss_vector = cvss.get("vector_string") or cvss_v3.get("vector_string") or cvss_v4.get("vector_string")
    if cvss_vector:
        cvss_vector = str(cvss_vector)[:255]

    raw_sev = (advisory.get("severity") or "unknown").upper()
    if raw_sev == "MODERATE":
        raw_sev = "MEDIUM"
    severity = raw_sev if raw_sev in _VALID_SEVERITIES else _derive_severity_from_score(cvss_score)

    raw_refs = advisory.get("references") or []
    refs: list[str] = []
    for r in raw_refs:
        if isinstance(r, dict) and r.get("url"):
            refs.append(str(r["url"]))
        elif isinstance(r, str) and r:
            refs.append(r)

    html_url = advisory.get("html_url")
    if html_url:
        html_url = str(html_url)[:200]

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    values = {
        "ghsa_id":      str(ghsa_id)[:30],
        "cve_id":       (str(advisory["cve_id"])[:20] if advisory.get("cve_id") else None),
        "summary":      advisory.get("summary"),
        "description":  advisory.get("description"),
        "severity":     severity,
        "cvss_score":   cvss_score,
        "cvss_vector":  cvss_vector,
        "published_at": _parse_dt(advisory.get("published_at")),
        "updated_at":   _parse_dt(advisory.get("updated_at")),
        "html_url":     html_url,
        "references":   refs,
        "fetched_at":   now,
    }
    stmt = pg_insert(GHSACache).values(**values)
    update_cols = {k: stmt.excluded[k] for k in values if k not in ("ghsa_id", "fetched_at")}
    stmt = stmt.on_conflict_do_update(index_elements=["ghsa_id"], set_=update_cols)
    db.execute(stmt)

    # Rebuild the per-advisory affected rows. GHSAAffected has its own
    # autoincrement PK so we just clear and re-insert.
    db.query(GHSAAffected).filter(GHSAAffected.ghsa_id == ghsa_id).delete()
    affected_rows = []
    for vuln in (advisory.get("vulnerabilities") or []):
        pkg = vuln.get("package") or {}
        ecosystem = (pkg.get("ecosystem") or "").lower().strip()[:20]
        package_name = (pkg.get("name") or "").strip()[:200]
        if not ecosystem or not package_name:
            continue
        # Global API uses `first_patched_version` (str or {"identifier": str});
        # Repository Security Advisories API uses `patched_versions` (str).
        raw_patched = vuln.get("first_patched_version")
        if isinstance(raw_patched, dict):
            raw_patched = raw_patched.get("identifier")
        if not raw_patched:
            raw_patched = vuln.get("patched_versions")
        patched_str = str(raw_patched).strip()[:100] if raw_patched else None
        vuln_range = vuln.get("vulnerable_version_range")
        vuln_range_str = str(vuln_range).strip()[:200] if vuln_range else None
        affected_rows.append({
            "ghsa_id": str(ghsa_id)[:30],
            "ecosystem": ecosystem,
            "package_name": package_name,
            "vulnerable_version_range": vuln_range_str,
            "first_patched_version": patched_str,
        })
    if affected_rows:
        db.execute(pg_insert(GHSAAffected), affected_rows)
    return True
