"""Daily CVE fetch + on-demand fetches."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from loguru import logger

from app.jobs.tracked import tracked_job, update_progress
from app.models import CVECache
from app.services.config_service import config
from app.services.cve_ingest import upsert_cve
from app.services.nvd_client import iter_cves_chunked


def _last_fetched_at(db: Session) -> datetime:
    """Return the start of the next incremental fetch window.

    Uses the started_at of the last successful cve_fetch run so the window
    always covers from when we actually last polled NVD — not from the max
    CVE lastModified date, which drifts forward as other CVEs are modified and
    would silently skip CVEs whose CPE data NVD enriched after first publish.
    A 2-hour overlap buffer handles any clock skew between our clock and NVD.
    """
    from app.models import JobRun
    run = (
        db.query(JobRun.started_at)
        .filter(JobRun.job_name == "cve_fetch", JobRun.status == "success")
        .order_by(JobRun.started_at.desc())
        .first()
    )
    if run and run[0]:
        return run[0] - timedelta(hours=2)
    historical_start = config.get("nvd.historical_start_date", "2020-01-01")
    return datetime.fromisoformat(historical_start)


def _parse_iso(s: str | None) -> datetime | None:
    """Parse an NVD ISO timestamp. NVD sends ``"2026-06-30T12:00:00.000"`` (no
    ``Z``); ``fromisoformat`` handles the format directly. Returns None on any
    parse failure so the caller can degrade to keeping the CVE."""
    if not s:
        return None
    try:
        # Strip trailing Z if present (Python <3.11 fromisoformat quirk).
        return datetime.fromisoformat(s.rstrip("Z"))
    except (ValueError, TypeError):
        return None


async def _fetch_async(db: Session, run_id: int, *, start: datetime, end: datetime) -> dict:
    kev_only = bool(config.get("nvd.kev_only", False))
    # Skip modifications where the CVE was originally published more than
    # ``gap_days`` before this modification. Prevents NVD bulk re-enrichment
    # of very old CVEs from polluting cve_cache and triggering fresh match
    # detections. Set to 0 to disable. See migration 0031.
    gap_days = int(config.get("nvd.max_pub_mod_gap_days", 180))

    imported = 0
    failed = 0
    skipped_gap = 0
    failed_ids: list[str] = []

    def progress(msg: str):
        update_progress(db, run_id, msg)

    async for cve in iter_cves_chunked(
        start, end,
        kev_only=kev_only,
        on_progress=progress,
    ):
        cve_id = cve.get("id", "unknown")
        if gap_days > 0:
            pub = _parse_iso(cve.get("published"))
            mod = _parse_iso(cve.get("lastModified"))
            # Only skip when both dates parse AND the mod is a real
            # re-modification (mod > pub). Same-time or mod-before-pub is a
            # first ingestion; keep it.
            if pub and mod and mod > pub and (mod - pub).days > gap_days:
                skipped_gap += 1
                continue
        try:
            with db.begin_nested():
                upsert_cve(cve, db, return_row=False)
            imported += 1
        except Exception as e:
            failed += 1
            if len(failed_ids) < 25:
                failed_ids.append(f"{cve_id}: {str(e)[:120]}")
            logger.warning(f"cve_fetch: skipped {cve_id} — {e}")
            continue

        if imported % 200 == 0:
            db.commit()
            update_progress(db, run_id, f"Imported {imported} CVEs (last: {cve_id})"
                            + (f", {failed} failed" if failed else "")
                            + (f", {skipped_gap} skipped (gap>{gap_days}d)" if skipped_gap else ""))

    db.commit()
    if failed:
        logger.warning(f"cve_fetch: completed with {failed} failed CVE(s): {failed_ids[:5]}")
    if skipped_gap:
        logger.info(f"cve_fetch: skipped {skipped_gap} re-modifications (pub→mod gap > {gap_days}d)")
    return {
        "imported": imported,
        "failed": failed,
        "failed_ids": failed_ids,
        "skipped_gap": skipped_gap,
    }


@tracked_job("cve_fetch")
def cve_fetch(db: Session, run_id: int, *, start: str | None = None, end: str | None = None) -> dict:
    """Incremental fetch by default. Pass `start`/`end` (ISO date) for explicit windows."""
    if start:
        start_dt = datetime.fromisoformat(start)
    else:
        start_dt = _last_fetched_at(db)
    end_dt = datetime.fromisoformat(end) if end else datetime.now(timezone.utc).replace(tzinfo=None)

    logger.info(f"cve_fetch: window {start_dt} → {end_dt}")
    result = asyncio.run(_fetch_async(db, run_id, start=start_dt, end=end_dt))
    return {
        "items_processed": result["imported"],
        "failed": result["failed"],
        "failed_ids": result["failed_ids"],
        "window_start": start_dt.isoformat(),
        "window_end": end_dt.isoformat(),
    }
