"""Persist GitHub Advisory (GHSA) objects to ghsa_cache + ghsa_affected."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.ghsa import GHSAAffected, GHSACache

_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)
    except (ValueError, AttributeError):
        return None


def upsert_ghsa(advisory: dict, db: Session) -> None:
    """Insert or update one GHSA advisory.

    Uses PostgreSQL ``INSERT ... ON CONFLICT (ghsa_id) DO UPDATE`` so two
    concurrent workers don't race into a unique-violation. No return value:
    the previous ``existed_before`` boolean required an extra SELECT per
    advisory and no caller used it."""
    ghsa_id = advisory.get("ghsa_id")
    if not ghsa_id:
        return

    raw_sev = (advisory.get("severity") or "unknown").upper()
    severity = raw_sev if raw_sev in _VALID_SEVERITIES else "UNKNOWN"

    cvss = advisory.get("cvss") or {}
    cvss_score = cvss.get("score")
    cvss_vector = cvss.get("vector_string")

    refs = advisory.get("references") or []
    if refs and isinstance(refs[0], dict):
        refs = [r.get("url", "") for r in refs if r.get("url")]

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    values = {
        "ghsa_id":      ghsa_id,
        "cve_id":       advisory.get("cve_id") or None,
        "summary":      advisory.get("summary"),
        "description":  advisory.get("description"),
        "severity":     severity,
        "cvss_score":   cvss_score,
        "cvss_vector":  cvss_vector,
        "published_at": _parse_dt(advisory.get("published_at")),
        "updated_at":   _parse_dt(advisory.get("updated_at")),
        "html_url":     advisory.get("html_url"),
        "references":   refs,
        "fetched_at":   now,
    }
    stmt = pg_insert(GHSACache).values(**values)
    update_cols = {k: stmt.excluded[k] for k in values if k != "ghsa_id"}
    stmt = stmt.on_conflict_do_update(index_elements=["ghsa_id"], set_=update_cols)
    db.execute(stmt)

    # Rebuild the per-advisory affected rows. GHSAAffected has its own
    # autoincrement PK so we just clear and re-insert.
    db.query(GHSAAffected).filter(GHSAAffected.ghsa_id == ghsa_id).delete()
    affected_rows = []
    for vuln in (advisory.get("vulnerabilities") or []):
        pkg = vuln.get("package") or {}
        ecosystem = (pkg.get("ecosystem") or "").lower()
        package_name = (pkg.get("name") or "").strip()
        if not ecosystem or not package_name:
            continue
        affected_rows.append({
            "ghsa_id": ghsa_id,
            "ecosystem": ecosystem,
            "package_name": package_name,
            "vulnerable_version_range": vuln.get("vulnerable_version_range"),
            "first_patched_version": vuln.get("first_patched_version"),
        })
    if affected_rows:
        db.execute(pg_insert(GHSAAffected), affected_rows)
