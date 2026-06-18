"""Chained 'Scan Now' job: CVE fetch → KEV refresh → match scan.

Triggered from the dashboard 'Scan Now' button. Reuses individual job
functions but writes a single parent job_run for UI status polling.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session
from loguru import logger

from app.jobs.cve_fetch import cve_fetch
from app.jobs.epss_refresh import epss_refresh
from app.jobs.ghsa_fetch import ghsa_fetch
from app.jobs.kev_refresh import kev_refresh
from app.jobs.match_scan import match_scan
from app.jobs.tracked import tracked_job, update_progress
from app.jobs.watchlist_fetch import watchlist_fetch
from app.services.config_service import config


def _is_cancelled(db: Session, run_id: int) -> bool:
    row = db.execute(
        text("SELECT status FROM job_runs WHERE id = :id"), {"id": run_id}
    ).fetchone()
    return row is not None and row[0] in ("failed", "cancelled")


def _fetch_cves_for_new_assets(db: Session) -> int:
    """CPE-fetch CVEs from NVD for assets that have never been CPE-bootstrapped."""
    from app.models import Asset
    from app.services.cpe_service import is_safe_cpe_component
    from app.services.cve_ingest import upsert_cve
    from app.services.nvd_client import iter_cves_by_cpe

    new_assets = (
        db.query(Asset)
        .filter(Asset.status == "active", Asset.cpe_string.is_(None))
        .all()
    )
    if not new_assets:
        return 0

    seen: set[tuple] = set()
    unique_cpes: list[tuple[str, str, str]] = []
    skipped_unsafe = 0
    for asset in new_assets:
        # Skip assets whose vendor/product/version would shape a malformed
        # CPE — those would otherwise turn one scan into an unbounded NVD
        # pagination (vendor="*" matches every advisory in the database).
        if not (
            is_safe_cpe_component(asset.vendor or "")
            and is_safe_cpe_component(asset.product or "")
            and is_safe_cpe_component(asset.version_nvd or "")
        ):
            skipped_unsafe += 1
            continue
        key = (asset.vendor, asset.product, asset.version_nvd)
        if key not in seen:
            seen.add(key)
            unique_cpes.append(key)
    if skipped_unsafe:
        logger.warning(
            f"scan_now: skipped {skipped_unsafe} asset(s) with unsafe CPE components"
        )
    if not unique_cpes:
        return 0

    async def _fetch_all():
        """Return per-CPE result counts plus the flat CVE list. We need the
        per-CPE count to decide which assets to mark bootstrapped — flagging
        cpe_string on a zero-result asset locks it out of future re-fetches
        forever (it gets filtered out of `new_assets` by cpe_string.is_(None))."""
        results: list[dict] = []
        per_cpe_count: dict[tuple[str, str, str], int] = {}
        for vendor, product, version_nvd in unique_cpes:
            cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version_nvd}:*:*:*:*:*:*:*"
            logger.info(f"scan_now: fetching NVD CVEs for '{vendor}/{product}:{version_nvd}' via CPE")
            n = 0
            async for cve in iter_cves_by_cpe(cpe_name):
                results.append(cve)
                n += 1
            per_cpe_count[(vendor, product, version_nvd)] = n
        return results, per_cpe_count

    total = 0
    failed = 0
    try:
        cves, per_cpe_count = asyncio.run(_fetch_all())
        for cve in cves:
            try:
                with db.begin_nested():
                    upsert_cve(cve, db, return_row=False)
                total += 1
            except Exception as e:
                failed += 1
                logger.warning(f"scan_now: upsert_cve failed — {e}")
        if total:
            db.commit()
        bootstrapped = 0
        for asset in new_assets:
            if asset.cpe_string:
                continue
            # Only flag the asset as bootstrapped when NVD actually returned
            # matches for its (vendor, product, version) tuple. A zero-result
            # response can mean either "truly no CVEs" or "transient upstream
            # hiccup / malformed CPE input" — flagging on zero risks the
            # latter case permanently shadowing real CVEs from future scans.
            if per_cpe_count.get((asset.vendor, asset.product, asset.version_nvd), 0) > 0:
                asset.cpe_string = (
                    f"cpe:2.3:a:{asset.vendor}:{asset.product}:{asset.version_nvd}:*:*:*:*:*:*:*"
                )
                bootstrapped += 1
        db.commit()
        logger.info(
            f"scan_now: fetched {total} CVEs for {len(unique_cpes)} new asset variant(s); "
            f"bootstrapped {bootstrapped} asset(s)"
            + (f" ({failed} failed)" if failed else "")
        )
    except Exception as e:
        logger.error(f"scan_now: new-asset fetch failed — {e}")
        db.rollback()
    return total


def _cleanup_outdated_watchlist_cves(db: Session) -> int:
    from datetime import timedelta
    from app.models import CVECache
    from app.models.match import AssetCVEMatch
    retention_days = int(config.get("nvd.cve_retention_days", 90))
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=retention_days)

    # NOT EXISTS is consistently planned (semi-anti-join) and avoids the
    # NULL-semantics gotcha of NOT IN on a nullable subquery column.
    matched_exists = (
        db.query(AssetCVEMatch.cve_id)
        .filter(AssetCVEMatch.cve_id == CVECache.cve_id)
        .exists()
    )
    deleted = (
        db.query(CVECache)
        .filter(
            CVECache.last_modified_date < cutoff,
            CVECache.is_kev.is_(False),
            ~matched_exists,
        )
        .delete(synchronize_session=False)
    )
    db.commit()
    if deleted:
        logger.info(f"cleanup: removed {deleted} unmatched CVE(s) last modified before {cutoff.date()}")
    return deleted


@tracked_job("manual_scan")
def manual_scan(db: Session, run_id: int, *, skip_fetch: bool = False, triggered_by: str = "schedule") -> dict:
    # TODO(B17): each sub-job below creates its own job_runs row, so one
    # "Scan Now" generates ~8 entries. Proper fix needs a job_runs.parent_run_id
    # column + migration + a contextvar in tracked_job so sub-runs are skipped
    # or tagged when nested. Tracked in CODE_REVIEW_REMAINING.txt.
    items = 0
    warnings: list[str] = []

    # triggered_by is consumed by @tracked_job wrapper so it never reaches here via kwargs.
    # Read it back from the job_run row so sub-jobs are tagged correctly.
    row = db.execute(
        text("SELECT triggered_by FROM job_runs WHERE id = :id"), {"id": run_id}
    ).fetchone()
    actual_triggered_by = (row[0] if row else None) or "schedule"

    if not skip_fetch:
        update_progress(db, run_id, "Step 1/8: Fetching CVEs from NVD...")
        try:
            r = cve_fetch(triggered_by=actual_triggered_by)
            items += r.get("items_processed") or 0
            if r.get("failed"):
                msg = f"CVE fetch: {r['failed']} CVE(s) failed to import"
                warnings.append(msg)
                logger.warning(f"manual_scan: {msg}")
                if r.get("failed_ids"):
                    warnings.extend(r["failed_ids"][:10])
        except Exception as e:
            msg = f"CVE fetch failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 2/8: Refreshing CISA KEV flags...")
        try:
            kev_refresh(triggered_by=actual_triggered_by)
        except Exception as e:
            msg = f"KEV refresh failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 3/8: Refreshing EPSS scores...")
        try:
            epss_refresh(triggered_by=actual_triggered_by)
        except Exception as e:
            msg = f"EPSS refresh failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 4/8: Fetching watchlist CVEs from NVD...")
        try:
            r = watchlist_fetch(triggered_by=actual_triggered_by)
            items += r.get("items_processed") or 0
        except Exception as e:
            msg = f"Watchlist fetch failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 5/8: Fetching GitHub advisories...")
        try:
            r = ghsa_fetch(triggered_by=actual_triggered_by)
            items += r.get("items_processed") or 0
        except Exception as e:
            msg = f"GHSA fetch failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 6/8: Fetching CVEs for newly added assets...")
        try:
            fetched = _fetch_cves_for_new_assets(db)
            items += fetched
        except Exception as e:
            msg = f"New-asset fetch failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 7/8: Cleaning up outdated CVEs...")
        try:
            _cleanup_outdated_watchlist_cves(db)
        except Exception as e:
            msg = f"Cleanup failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.warning(f"manual_scan: {msg}")

        if _is_cancelled(db, run_id):
            return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

    update_progress(db, run_id, "Step 8/8: Running asset match scan...")
    try:
        r = match_scan(triggered_by=actual_triggered_by)
        items += r.get("items_processed") or 0
    except Exception as e:
        msg = f"Match scan failed: {type(e).__name__}: {str(e)[:200]}"
        warnings.append(msg)
        logger.error(f"manual_scan: {msg}")

    # Each of the 8 sub-steps may append a warning on failure. If too many
    # failed, downgrade the run from "success" to "partial" so the UI and
    # operators can see something actually went wrong — green checks on a
    # half-failed scan are worse than visible amber. The threshold is read
    # from config to keep it tunable without a deploy.
    partial_threshold = int(config.get("scheduler.partial_failure_threshold", 2))
    result = {
        "items_processed": items,
        "skip_fetch": skip_fetch,
        "warnings": warnings,
    }
    if len(warnings) >= partial_threshold:
        result["status"] = "partial"
    return result
