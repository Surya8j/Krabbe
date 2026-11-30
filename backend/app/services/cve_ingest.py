"""Persist NVD CVE objects to cve_cache + cve_affected_products (inverted index).

The inverted index is the matcher's primary pre-filter — for each CVE we
extract every (vendor, product, cpe_prefix) reachable from any cpeMatch in
the configurations tree, regardless of AND/OR operator. The full tree stays
in `cve_cache.configurations` so the matcher can later evaluate boolean
semantics correctly.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Iterable

from sqlalchemy import and_, case, or_, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from loguru import logger

from app.config import settings
from app.models import CVEAffectedProduct, CVECache, CVEChangeLog
from app.services.cpe_service import cpe_prefix_from_full, parse_cpe_prefix

_TRACKED_FIELDS = ("cvss_v3_score", "severity", "cvss_v3_vector", "cwe_ids")
MIN_INCEPTION_DATE = datetime(2026, 5, 7)


def _walk_node_matches(node: dict) -> Iterable[dict]:
    for m in node.get("cpeMatch", []) or []:
        yield m
    for child in node.get("children", []) or []:
        yield from _walk_node_matches(child)


def _walk_cpe_matches(configurations: list[dict] | None) -> Iterable[dict]:
    """Yield every cpeMatch in the configurations tree (regardless of AND/OR)."""
    if not configurations:
        return
    for config in configurations:
        for node in config.get("nodes", []) or []:
            yield from _walk_node_matches(node)


def _extract_affected_products(cve_id: str, configurations: list[dict] | None) -> list[dict]:
    seen: set[tuple[str, str, str]] = set()
    rows: list[dict] = []
    for m in _walk_cpe_matches(configurations):
        if not m.get("vulnerable", False):
            continue
        criteria = m.get("criteria", "")
        prefix = cpe_prefix_from_full(criteria)
        if not prefix:
            continue
        parsed = parse_cpe_prefix(prefix)
        if not parsed:
            continue
        vendor, product = parsed
        vendor = vendor.lower()
        product = product.lower()
        prefix = prefix.lower()
        key = (vendor, product, prefix)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product,
            "cpe_prefix": prefix,
        })
    return rows


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def _english_description(cve: dict) -> str | None:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value")
    return None


def _cvss_v3(cve: dict) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics", {})
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        arr = metrics.get(k, [])
        if not arr:
            continue
        chosen = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = chosen.get("cvssData", {})
        return (
            data.get("baseScore"),
            data.get("vectorString"),
            data.get("baseSeverity"),
        )
    return None, None, None


def _extract_cwe_ids(cve: dict) -> list[str]:
    ids = []
    for wk in cve.get("weaknesses", []):
        for d in wk.get("description", []):
            val = d.get("value", "")
            if val and val.startswith("CWE-"):
                ids.append(val)
    return ids or None


def _field_str(val) -> str | None:
    """Normalise a field value to a comparable string (None stays None)."""
    if val is None:
        return None
    if isinstance(val, (Decimal, float, int)) and not isinstance(val, bool):
        return f"{float(val):.1f}"
    if isinstance(val, list):
        return json.dumps(sorted(str(v) for v in val))
    return str(val)


def _severity_rank(col):
    return case(
        (col == "LOW", 1),
        (col == "MEDIUM", 2),
        (col == "HIGH", 3),
        (col == "CRITICAL", 4),
        else_=0,
    )


def upsert_cve(
    cve: dict,
    db: Session,
    *,
    return_row: bool = True,
    allow_historical: bool = False,
) -> CVECache | None:
    """Upsert one CVE into ``cve_cache`` + ``cve_affected_products``.

    ``return_row=False`` skips the final ``SELECT`` — for bulk ingest paths
    (``cve_fetch``, ``scan_now``, ``watchlist_fetch``, ``assets/{id}/rescan``)
    that ignore the return value, this saves one round-trip per CVE.
    CVEs published prior to ``MIN_INCEPTION_DATE`` (2026-05-07) are skipped
    unless ``allow_historical=True``.
    """
    pub_dt = _parse_dt(cve.get("published"))
    enforce_floor = not allow_historical and settings.environment.lower() not in ("test", "ci")
    if enforce_floor and (pub_dt is None or pub_dt < MIN_INCEPTION_DATE):
        return None

    cve_id = cve["id"]
    score, vector, severity = _cvss_v3(cve)
    is_rejected = cve.get("vulnStatus", "").lower() == "rejected"
    new_cwe_ids = _extract_cwe_ids(cve)

    # Snapshot existing field values before the upsert so we can diff them
    existing = db.get(CVECache, cve_id)
    old_vals = {
        "cvss_v3_score":  _field_str(existing.cvss_v3_score)  if existing else None,
        "severity":       _field_str(existing.severity)       if existing else None,
        "cvss_v3_vector": _field_str(existing.cvss_v3_vector) if existing else None,
        "cwe_ids":        _field_str(existing.cwe_ids)        if existing else None,
    } if existing else None

    stmt = insert(CVECache).values(
        cve_id=cve_id,
        description=_english_description(cve),
        published_date=_parse_dt(cve.get("published")),
        last_modified_date=_parse_dt(cve.get("lastModified")),
        cvss_v3_score=score,
        cvss_v3_vector=vector,
        severity=severity,
        configurations=cve.get("configurations"),
        refs=cve.get("references"),
        cwe_ids=new_cwe_ids,
        is_rejected=is_rejected,
        first_cached_at=text("CURRENT_TIMESTAMP"),
    )
    old_sev_rank = _severity_rank(CVECache.severity)
    new_sev_rank = _severity_rank(stmt.excluded.severity)
    stmt = stmt.on_conflict_do_update(
        index_elements=["cve_id"],
        set_={
            "description": stmt.excluded.description,
            "published_date": stmt.excluded.published_date,
            "last_modified_date": stmt.excluded.last_modified_date,
            "cvss_v3_score": stmt.excluded.cvss_v3_score,
            "cvss_v3_vector": stmt.excluded.cvss_v3_vector,
            "severity": stmt.excluded.severity,
            "configurations": stmt.excluded.configurations,
            "refs": stmt.excluded.refs,
            "cwe_ids": stmt.excluded.cwe_ids,
            "is_rejected": stmt.excluded.is_rejected,
            "fetched_at": text("CURRENT_TIMESTAMP"),
            "severity_changed_at": case(
                (and_(old_sev_rank > 0, new_sev_rank > old_sev_rank),
                 text("CURRENT_TIMESTAMP")),
                else_=CVECache.severity_changed_at,
            ),
            "any_field_changed_at": case(
                (or_(
                    stmt.excluded.cvss_v3_score.is_distinct_from(CVECache.cvss_v3_score),
                    stmt.excluded.severity.is_distinct_from(CVECache.severity),
                    stmt.excluded.cvss_v3_vector.is_distinct_from(CVECache.cvss_v3_vector),
                    stmt.excluded.cwe_ids.is_distinct_from(CVECache.cwe_ids),
                ), text("CURRENT_TIMESTAMP")),
                else_=CVECache.any_field_changed_at,
            ),
        },
    )
    db.execute(stmt)
    if existing is not None:
        db.expire(existing)

    # Record per-field change log entries when this is an update (not a fresh insert)
    if old_vals is not None:
        new_vals = {
            "cvss_v3_score":  _field_str(score),
            "severity":       _field_str(severity),
            "cvss_v3_vector": _field_str(vector),
            "cwe_ids":        _field_str(new_cwe_ids),
        }
        change_rows = [
            CVEChangeLog(cve_id=cve_id, field_name=field,
                         old_value=old_vals[field], new_value=new_vals[field])
            for field in _TRACKED_FIELDS
            if old_vals[field] != new_vals[field]
        ]
        if change_rows:
            db.add_all(change_rows)

    # Replace inverted-index rows for this CVE (idempotent). Do a diff rather
    # than DELETE-then-INSERT so daily fetches don't generate 2× write
    # amplification on cve_affected_products for unchanged CVEs.
    affected = _extract_affected_products(cve_id, cve.get("configurations"))
    new_keys = {(r["cpe_prefix"], r["vendor"], r["product"]) for r in affected}
    existing_keys = {
        (row[0], row[1], row[2])
        for row in db.execute(
            text("SELECT cpe_prefix, vendor, product FROM cve_affected_products "
                 "WHERE cve_id = :id"),
            {"id": cve_id},
        ).fetchall()
    }
    to_delete = existing_keys - new_keys
    to_insert = [r for r in affected
                 if (r["cpe_prefix"], r["vendor"], r["product"]) not in existing_keys]
    if to_delete:
        # SQLAlchemy text() consumes the :: syntax for params, so use CAST().
        db.execute(
            text("DELETE FROM cve_affected_products WHERE cve_id = :id "
                 "AND (cpe_prefix, vendor, product) IN "
                 "(SELECT * FROM unnest(CAST(:p AS text[]), CAST(:v AS text[]), "
                 "CAST(:pr AS text[])))"),
            {
                "id": cve_id,
                "p":  [k[0] for k in to_delete],
                "v":  [k[1] for k in to_delete],
                "pr": [k[2] for k in to_delete],
            },
        )
    if to_insert:
        unique_to_insert = list({(r["cpe_prefix"], r["vendor"], r["product"]): r for r in to_insert}.values())
        db.execute(insert(CVEAffectedProduct).on_conflict_do_nothing(), unique_to_insert)

    if not return_row:
        return None
    return db.query(CVECache).populate_existing().filter(CVECache.cve_id == cve_id).one()


def mark_kev(cve_ids: Iterable[str], db: Session) -> int:
    """Set is_kev=true on the given CVE IDs. Source: CISA KEV catalog refresh."""
    ids = list(cve_ids)
    if not ids:
        return 0
    # Clear stale flags and reset kev_changed_at on rows removed from KEV
    db.execute(
        text("UPDATE cve_cache SET is_kev = FALSE, kev_changed_at = NULL "
             "WHERE is_kev = TRUE AND cve_id != ALL(:ids)"),
        {"ids": ids},
    )
    # Stamp kev_changed_at only for pre-existing CVEs that are newly becoming KEV
    db.execute(
        text("UPDATE cve_cache SET is_kev = TRUE, kev_changed_at = CURRENT_TIMESTAMP "
             "WHERE cve_id = ANY(:ids) AND is_kev = FALSE "
             "AND first_cached_at < CURRENT_TIMESTAMP - INTERVAL '5 minutes'"),
        {"ids": ids},
    )
    # Set is_kev=TRUE for all matching CVEs without resetting the timestamp
    result = db.execute(
        text("UPDATE cve_cache SET is_kev = TRUE WHERE cve_id = ANY(:ids)"),
        {"ids": ids},
    )
    return result.rowcount or 0
