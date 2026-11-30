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
from app.services.nvd_client import iter_cves_chunked, to_utc_naive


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
        return to_utc_naive(run[0]) - timedelta(hours=2)
    historical_start = config.get("nvd.historical_start_date", "2020-01-01")
    return to_utc_naive(str(historical_start))


async def _fetch_async(db: Session, run_id: int, *, start: datetime, end: datetime) -> dict:
    kev_only = bool(config.get("nvd.kev_only", False))

    imported = 0
    failed = 0
    failed_ids: list[str] = []
    last_cve_id: str | None = None

    def progress(msg: str):
        update_progress(db, run_id, msg)

    async for cve in iter_cves_chunked(
        start, end,
        kev_only=kev_only,
        on_progress=progress,
    ):
        cve_id = cve.get("id", "unknown")
        try:
            with db.begin_nested():
                upsert_cve(cve, db, return_row=False)
            imported += 1
            last_cve_id = cve_id
        except Exception as e:
            failed += 1
            if len(failed_ids) < 25:
                failed_ids.append(f"{cve_id}: {str(e)[:120]}")
            logger.warning(f"cve_fetch: skipped {cve_id} — {e}")
            continue

        if imported % 200 == 0:
            db.commit()
            update_progress(db, run_id, f"Imported {imported} CVEs (last: {cve_id})"
                            + (f", {failed} failed" if failed else ""))

    db.commit()
    if imported or failed:
        last_suffix = f" (last: {last_cve_id})" if last_cve_id else ""
        update_progress(
            db, run_id,
            f"Imported {imported} CVEs{last_suffix}"
            + (f", {failed} failed" if failed else ""),
        )
    if failed:
        logger.warning(f"cve_fetch: completed with {failed} failed CVE(s): {failed_ids[:5]}")
    return {"imported": imported, "failed": failed, "failed_ids": failed_ids}


@tracked_job("cve_fetch")
def cve_fetch(db: Session, run_id: int, *, start: str | None = None, end: str | None = None) -> dict:
    """Incremental fetch by default. Pass `start`/`end` (ISO date) for explicit windows."""
    min_inception = datetime(2026, 5, 7)
    if start:
        start_dt = max(to_utc_naive(start), min_inception)
    else:
        start_dt = max(_last_fetched_at(db), min_inception)
    end_dt = to_utc_naive(end) if end else datetime.now(timezone.utc).replace(tzinfo=None)

    logger.info(f"cve_fetch: window {start_dt} → {end_dt}")
    result = asyncio.run(_fetch_async(db, run_id, start=start_dt, end=end_dt))
    return {
        "items_processed": result["imported"],
        "failed": result["failed"],
        "failed_ids": result["failed_ids"],
        "window_start": start_dt.isoformat(),
        "window_end": end_dt.isoformat(),
    }
