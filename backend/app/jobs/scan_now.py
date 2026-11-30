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
from app.jobs.tracked import parent_job_context, tracked_job, update_progress
from app.jobs.watchlist_fetch import watchlist_fetch
from app.services.config_service import config


def _is_cancelled(db: Session, run_id: int) -> bool:
    row = db.execute(
        text("SELECT status FROM job_runs WHERE id = :id"), {"id": run_id}
    ).fetchone()
    return row is not None and row[0] in ("failed", "cancelled")



def _fetch_cves_for_new_assets(db: Session) -> int:
    """For any active assets not yet bootstrapped against NVD (including assets
    created via CPE typeahead, CSV import, or updated with new secondary_cpes),
    query NVD by CPE for both primary and secondary components and ingest CVEs.
    """
    from app.models import Asset
    from app.services.cpe_service import is_safe_cpe_component, get_cpe_part_for_asset
    from app.services.cve_ingest import upsert_cve
    from app.services.nvd_client import iter_cves_by_cpe

    new_assets = (
        db.query(Asset)
        .filter(Asset.status == "active", Asset.nvd_bootstrapped_at.is_(None))
        .all()
    )
    if not new_assets:
        return 0

    seen: set[tuple[str, str, str, str]] = set()
    unique_cpes: list[tuple[str, str, str, str]] = []
    asset_keys: dict[int, list[tuple[str, str, str, str]]] = {}
    asset_primary_key: dict[int, tuple[str, str, str, str]] = {}
    skipped_unsafe = 0

    for asset in new_assets:
        keys_for_this_asset: list[tuple[str, str, str, str]] = []
        if (
            is_safe_cpe_component(asset.vendor or "")
            and is_safe_cpe_component(asset.product or "")
            and is_safe_cpe_component(asset.version_nvd or "")
        ):
            part = get_cpe_part_for_asset(db, asset)
            pkey = (asset.vendor, asset.product, asset.version_nvd, part)
            asset_primary_key[asset.id] = pkey
            keys_for_this_asset.append(pkey)
            if pkey not in seen:
                seen.add(pkey)
                unique_cpes.append(pkey)
        else:
            skipped_unsafe += 1

        for sec in (asset.secondary_cpes or []):
            sec_cpe = (sec.get("cpe_string") or "").strip()
            sec_parts = sec_cpe.split(":")
            if len(sec_parts) >= 6:
                spart, svendor, sproduct, sver = sec_parts[2], sec_parts[3], sec_parts[4], sec_parts[5]
                if all(is_safe_cpe_component(x) for x in (spart, svendor, sproduct, sver)):
                    skey = (svendor, sproduct, sver, spart)
                    keys_for_this_asset.append(skey)
                    if skey not in seen:
                        seen.add(skey)
                        unique_cpes.append(skey)

        asset_keys[asset.id] = keys_for_this_asset

    if skipped_unsafe:
        logger.warning(
            f"scan_now: skipped {skipped_unsafe} asset(s) with unsafe CPE components"
        )
    if not unique_cpes:
        return 0

    async def _fetch_all():
        results: list[dict] = []
        per_cpe_count: dict[tuple[str, str, str, str], int] = {}
        succeeded_keys: set[tuple[str, str, str, str]] = set()
        for key in unique_cpes:
            vendor, product, version_nvd, part = key
            cpe_name = f"cpe:2.3:{part}:{vendor}:{product}:{version_nvd}:*:*:*:*:*:*:*"
            logger.info(f"scan_now: fetching NVD CVEs for '{part}:{vendor}/{product}:{version_nvd}' via CPE")
            try:
                n = 0
                async for cve in iter_cves_by_cpe(cpe_name):
                    results.append(cve)
                    n += 1
                per_cpe_count[key] = n
                succeeded_keys.add(key)
            except Exception as exc:
                logger.warning(f"scan_now: CPE fetch failed for {cpe_name!r} — {exc}")
        return results, per_cpe_count, succeeded_keys

    total = 0
    failed = 0
    try:
        cves, per_cpe_count, succeeded_keys = asyncio.run(_fetch_all())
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
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        bootstrapped = 0
        for asset in new_assets:
            req_keys = asset_keys.get(asset.id) or []
            if not req_keys:
                continue
            pkey = asset_primary_key.get(asset.id)
            if not asset.cpe_string and pkey and per_cpe_count.get(pkey, 0) > 0:
                part = pkey[3]
                asset.cpe_string = (
                    f"cpe:2.3:{part}:{asset.vendor}:{asset.product}:{asset.version_nvd}:*:*:*:*:*:*:*"
                )
            if all(k in succeeded_keys for k in req_keys):
                asset.nvd_bootstrapped_at = now
                bootstrapped += 1
        db.commit()
        logger.info(
            f"scan_now: fetched {total} CVEs for {len(unique_cpes)} new asset/component CPE(s); "
            f"bootstrapped {bootstrapped} asset(s)"
            + (f" ({failed} failed)" if failed else "")
        )
    except Exception as e:
        logger.error(f"scan_now: new-asset fetch failed — {e}")
        db.rollback()
    return total


def _cleanup_outdated_watchlist_cves(db: Session) -> int:
    from datetime import timedelta
    from sqlalchemy import exists, or_, select
    from app.api._filters import like_escape
    from app.models import CVECache
    from app.models.cve import CVEAffectedProduct
    from app.models.match import AssetCVEMatch
    from app.models.watchlist import UserWatchlistKeyword

    retention_days = int(config.get("nvd.cve_retention_days", 90))
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=retention_days)

    matched_exists = (
        db.query(AssetCVEMatch.cve_id)
        .filter(AssetCVEMatch.cve_id == CVECache.cve_id)
        .exists()
    )

    qry = db.query(CVECache).filter(
        CVECache.last_modified_date < cutoff,
        CVECache.is_kev.is_(False),
        ~matched_exists,
    )

    keywords = [
        r[0].strip()
        for r in db.query(UserWatchlistKeyword.keyword).distinct().all()
        if r[0] and r[0].strip()
    ]
    if keywords:
        kw_clauses = []
        for kw in keywords:
            esc = like_escape(kw)
            pat = f"%{esc}%"
            kw_clauses.append(CVECache.cve_id.ilike(pat, escape="\\"))
            kw_clauses.append(CVECache.description.ilike(pat, escape="\\"))
            kw_clauses.append(
                exists(
                    select(CVEAffectedProduct.cve_id).where(
                        CVEAffectedProduct.cve_id == CVECache.cve_id,
                        or_(
                            CVEAffectedProduct.vendor.ilike(pat, escape="\\"),
                            CVEAffectedProduct.product.ilike(pat, escape="\\"),
                        ),
                    )
                )
            )
        qry = qry.filter(~or_(*kw_clauses))

    deleted = qry.delete(synchronize_session=False)
    db.commit()
    if deleted:
        logger.info(f"cleanup: removed {deleted} unmatched non-watchlist CVE(s) last modified before {cutoff.date()}")
    return deleted


@tracked_job("manual_scan")
def manual_scan(db: Session, run_id: int, *, skip_fetch: bool = False, triggered_by: str = "schedule") -> dict:
    items = 0
    warnings: list[str] = []

    # triggered_by is consumed by @tracked_job wrapper so it never reaches here via kwargs.
    # Read it back from the job_run row so sub-jobs are tagged correctly.
    row = db.execute(
        text("SELECT triggered_by FROM job_runs WHERE id = :id"), {"id": run_id}
    ).fetchone()
    actual_triggered_by = (row[0] if row else None) or "schedule"

    with parent_job_context(run_id):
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

            update_progress(db, run_id, "Step 2/8: Fetching watchlist CVEs from NVD...")
            try:
                r = watchlist_fetch(triggered_by=actual_triggered_by)
                items += r.get("items_processed") or 0
            except Exception as e:
                msg = f"Watchlist fetch failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.error(f"manual_scan: {msg}")

            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

            update_progress(db, run_id, "Step 3/8: Fetching CVEs for newly added assets...")
            try:
                fetched = _fetch_cves_for_new_assets(db)
                items += fetched
            except Exception as e:
                msg = f"New-asset fetch failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.error(f"manual_scan: {msg}")

            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

            update_progress(db, run_id, "Step 4/8: Refreshing CISA KEV flags...")
            try:
                kev_refresh(triggered_by=actual_triggered_by)
            except Exception as e:
                msg = f"KEV refresh failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.error(f"manual_scan: {msg}")

            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

            update_progress(db, run_id, "Step 5/8: Refreshing EPSS scores...")
            try:
                epss_refresh(triggered_by=actual_triggered_by)
            except Exception as e:
                msg = f"EPSS refresh failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.error(f"manual_scan: {msg}")

            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

            update_progress(db, run_id, "Step 6/8: Fetching GitHub advisories...")
            try:
                r = ghsa_fetch(triggered_by=actual_triggered_by)
                items += r.get("items_processed") or 0
            except Exception as e:
                msg = f"GHSA fetch failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.error(f"manual_scan: {msg}")

            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

        update_progress(db, run_id, "Step 7/8: Running asset match scan...")
        try:
            r = match_scan(triggered_by=actual_triggered_by)
            items += r.get("items_processed") or 0
        except Exception as e:
            msg = f"Match scan failed: {type(e).__name__}: {str(e)[:200]}"
            warnings.append(msg)
            logger.error(f"manual_scan: {msg}")

        if not skip_fetch:
            if _is_cancelled(db, run_id):
                return {"items_processed": items, "skip_fetch": skip_fetch, "warnings": warnings, "cancelled": True}

            update_progress(db, run_id, "Step 8/8: Cleaning up outdated CVEs...")
            try:
                _cleanup_outdated_watchlist_cves(db)
            except Exception as e:
                msg = f"Cleanup failed: {type(e).__name__}: {str(e)[:200]}"
                warnings.append(msg)
                logger.warning(f"manual_scan: {msg}")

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
