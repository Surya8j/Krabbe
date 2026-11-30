"""Prune old audit_log, job_runs, and CVE cache rows per retention config."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job
from app.services.config_service import config


@tracked_job("retention_cleanup")
def retention_cleanup(db: Session, run_id: int) -> dict:
    audit_days        = int(config.get("retention.audit_log_days", 365))
    runs_days         = int(config.get("retention.job_runs_days", 90))
    unmatched_days    = int(config.get("retention.unmatched_cve_days", 0))
    old_cve_days      = int(config.get("retention.old_cve_days", 0))
    ghsa_days         = int(config.get("retention.ghsa_days", 180))

    deleted_audit = 0
    deleted_runs  = 0
    deleted_unmatched = 0
    deleted_old   = 0
    deleted_ghsa  = 0

    if audit_days > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=audit_days)
        r = db.execute(
            text("DELETE FROM audit_log WHERE created_at < :c"),
            {"c": cutoff},
        )
        deleted_audit = r.rowcount or 0

    if runs_days > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=runs_days)
        r = db.execute(
            text("DELETE FROM job_runs WHERE started_at < :c AND status != 'running'"),
            {"c": cutoff},
        )
        deleted_runs = r.rowcount or 0

    _watchlist_cve_guard = r"""
        AND NOT EXISTS (
            SELECT 1 FROM user_watchlist_keywords uwk
            WHERE cve_cache.cve_id ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
               OR cve_cache.description ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
               OR EXISTS (
                   SELECT 1 FROM cve_affected_products cap
                   WHERE cap.cve_id = cve_cache.cve_id
                     AND (
                         cap.vendor ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
                         OR cap.product ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
                     )
               )
        )
    """

    # Delete non-KEV CVEs with no asset or watchlist matches whose last modification is older than N days
    if unmatched_days > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=unmatched_days)
        r = db.execute(
            text(
                "DELETE FROM cve_cache "
                "WHERE last_modified_date < :c "
                "AND is_kev = false "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM asset_cve_matches WHERE asset_cve_matches.cve_id = cve_cache.cve_id"
                ") "
                + _watchlist_cve_guard
            ),
            {"c": cutoff},
        )
        deleted_unmatched = r.rowcount or 0

    # Delete non-KEV unreferenced CVEs published more than N days ago
    if old_cve_days > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=old_cve_days)
        r = db.execute(
            text(
                "DELETE FROM cve_cache "
                "WHERE published_date < :c "
                "AND is_kev = false "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM asset_cve_matches WHERE asset_cve_matches.cve_id = cve_cache.cve_id"
                ") "
                + _watchlist_cve_guard
            ),
            {"c": cutoff},
        )
        deleted_old = r.rowcount or 0

    # Delete GHSA advisories older than N days that don't match any watchlist keyword.
    # Guard: if zero watchlist keywords exist, the NOT IN (...) subselect returns
    # empty and we would otherwise wipe every advisory in the cache. Skip the
    # delete in that case — the operator hasn't told us what to keep yet, and
    # the storage filter in ghsa_fetch already bounds the table.
    if ghsa_days > 0:
        keyword_count = db.execute(
            text("SELECT COUNT(*) FROM user_watchlist_keywords")
        ).scalar() or 0
        if keyword_count > 0:
            cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=ghsa_days)
            # Escape LIKE meta-chars in the user-supplied keyword before
            # concatenating into the ILIKE pattern. A bare ``%`` keyword
            # would otherwise keep every advisory and a ``_`` keyword would
            # keep anything with a single matching character — silent
            # subversion of the filter intent.
            r = db.execute(
                text(r"""
                    DELETE FROM ghsa_cache
                    WHERE published_at < :cutoff
                    AND ghsa_id NOT IN (
                        SELECT DISTINCT gc.ghsa_id
                        FROM ghsa_cache gc
                        JOIN user_watchlist_keywords uwk ON (
                            gc.summary ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
                            OR gc.description ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
                            OR EXISTS (
                                SELECT 1 FROM ghsa_affected ga
                                WHERE ga.ghsa_id = gc.ghsa_id
                                AND ga.package_name ILIKE '%' || replace(replace(replace(uwk.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
                            )
                        )
                        WHERE gc.published_at < :cutoff
                    )
                """),
                {"cutoff": cutoff},
            )
            deleted_ghsa = r.rowcount or 0

    db.commit()
    return {
        "audit_log_deleted":     deleted_audit,
        "job_runs_deleted":      deleted_runs,
        "unmatched_cve_deleted": deleted_unmatched,
        "old_cve_deleted":       deleted_old,
        "ghsa_deleted":          deleted_ghsa,
        "items_processed": deleted_audit + deleted_runs + deleted_unmatched + deleted_old + deleted_ghsa,
    }
