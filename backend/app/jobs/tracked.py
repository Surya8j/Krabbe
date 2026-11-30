"""tracked_job decorator: every job function wraps its execution in a job_runs row.

Writes a `running` row on entry, updates to `success` (with item count) or
`failed` (with error message) on exit. Concurrency-guard helpers are also here.
"""
from __future__ import annotations

import contextvars
import functools
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, Iterator

from sqlalchemy import func, text
from sqlalchemy.orm import Session
from loguru import logger

from app.database import SessionLocal
from app.models import JobRun

_CURRENT_PARENT_RUN_ID: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "parent_run_id", default=None
)


@contextmanager
def parent_job_context(parent_run_id: int) -> Iterator[None]:
    """Bind a parent job_runs.id in context so nested @tracked_job sub-runs record parent_run_id."""
    token = _CURRENT_PARENT_RUN_ID.set(parent_run_id)
    try:
        yield
    finally:
        _CURRENT_PARENT_RUN_ID.reset(token)


def create_job_run(
    db: Session, *, job_name: str, triggered_by: str | None,
) -> JobRun:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    run = JobRun(
        job_name=job_name,
        triggered_by=triggered_by or "schedule",
        status="running",
        updated_at=now,
        parent_run_id=_CURRENT_PARENT_RUN_ID.get(),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def complete_job_run(
    db: Session, run_id: int, *, items: int | None = None, details: dict | None = None,
) -> None:
    run = db.query(JobRun).populate_existing().filter(JobRun.id == run_id).one()
    if run.status != "running":
        if items is not None and run.items_processed is None:
            run.items_processed = items
        if details is not None and run.details is None:
            run.details = details
        db.commit()
        return  # already cancelled/failed externally — don't overwrite status
    if (details or {}).get("cancelled"):
        run.status = "failed"
        run.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        if not run.error_message:
            run.error_message = "Cancelled"
        if items is not None:
            run.items_processed = items
        if details is not None:
            run.details = details
        db.commit()
        return
    # Jobs can override the final status by setting details["status"] —
    # currently used by manual_scan to surface "partial" when too many
    # sub-steps logged warnings. Default remains "success".
    override = (details or {}).get("status")
    if override in ("success", "partial"):
        run.status = override
    else:
        run.status = "success"
    run.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    if items is not None:
        run.items_processed = items
    if details is not None:
        run.details = details
    db.commit()
    if run.job_name in ("match_scan", "manual_scan"):
        _write_scan_notification(db, run)
    elif run.job_name == "ghsa_fetch":
        _write_ghsa_notification(db, run)


def _write_scan_notification(db: Session, run: JobRun) -> None:
    from app.models.notification import ScanNotification
    from app.models.asset import Asset
    from app.models.match import AssetCVEMatch
    from app.models.cve import CVECache

    # Skip the inner match_scan spawned by manual_scan — manual_scan will write its own.
    if run.job_name == "match_scan":
        if run.parent_run_id is not None:
            return
        concurrent = (
            db.query(JobRun)
            .filter(JobRun.job_name == "manual_scan", JobRun.status == "running",
                    JobRun.started_at <= run.started_at)
            .first()
        )
        if concurrent:
            return

    completed = run.completed_at

    # Two windows: one for "what THIS scan accomplished" (asset matches it
    # detected) and one for "what's happened in the world since the user
    # was last notified" (CVEs cached, severities raised, new KEVs).
    prev_row = (
        db.query(ScanNotification.created_at)
        .filter(ScanNotification.job_name.in_(("match_scan", "manual_scan")))
        .order_by(ScanNotification.created_at.desc())
        .first()
    )
    intel_window_start = prev_row[0] if prev_row else run.started_at

    new_vuln = (
        db.query(func.count(AssetCVEMatch.id))
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            Asset.status == "active",
            AssetCVEMatch.asset_version_history_id.is_(None),
            AssetCVEMatch.detected_at >= run.started_at,
            AssetCVEMatch.detected_at <= completed,
        )
        .scalar() or 0
    )
    from app.models.watchlist import UserWatchlistKeyword
    from sqlalchemy import or_
    from app.api._filters import like_escape
    keywords = [r[0] for r in db.query(UserWatchlistKeyword.keyword).distinct().all()]
    if keywords:
        escaped = [like_escape(kw) for kw in keywords]
        new_intel = (
            db.query(func.count(CVECache.cve_id))
            .filter(
                CVECache.is_rejected.is_(False),
                CVECache.first_cached_at >= intel_window_start,
                CVECache.first_cached_at <= completed,
                or_(
                    *[CVECache.description.ilike(f"%{kw}%", escape="\\") for kw in escaped],
                    *[CVECache.cve_id.ilike(f"%{kw}%", escape="\\") for kw in escaped],
                ),
            )
            .scalar() or 0
        )
    else:
        new_intel = 0

    # CVEs whose severity changed since the last notification, with at least
    # one active open/wip match on a current asset version.
    escalated = (
        db.query(func.count(func.distinct(AssetCVEMatch.cve_id)))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            Asset.status == "active",
            AssetCVEMatch.asset_version_history_id.is_(None),
            AssetCVEMatch.status.in_(("open", "wip")),
            CVECache.severity_changed_at >= intel_window_start,
            CVECache.severity_changed_at <= completed,
        )
        .scalar() or 0
    )

    new_kev = (
        db.query(func.count(func.distinct(AssetCVEMatch.cve_id)))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            Asset.status == "active",
            AssetCVEMatch.asset_version_history_id.is_(None),
            AssetCVEMatch.status.in_(("open", "wip")),
            CVECache.is_kev.is_(True),
            CVECache.kev_changed_at >= intel_window_start,
            CVECache.kev_changed_at <= completed,
        )
        .scalar() or 0
    )

    if new_vuln > 0 or new_intel > 0 or escalated > 0 or new_kev > 0:
        db.add(ScanNotification(
            job_run_id=run.id,
            job_name=run.job_name,
            new_vulnerabilities=new_vuln,
            new_intel=new_intel,
            escalated_vulnerabilities=escalated,
            new_kev_matches=new_kev,
        ))
        db.commit()
        logger.info(f"notification: {run.job_name} run_id={run.id} "
                    f"new_vuln={new_vuln} new_intel={new_intel} "
                    f"escalated={escalated} new_kev={new_kev}")


def _write_ghsa_notification(db: Session, run: JobRun) -> None:
    from app.models.notification import ScanNotification
    from app.models.ghsa import GHSACache, GHSAAffected
    from app.models.watchlist import UserWatchlistKeyword
    from sqlalchemy import func, exists, select, or_
    from app.api._filters import like_escape

    keywords = [r[0] for r in db.query(UserWatchlistKeyword.keyword).distinct().all()]
    if not keywords:
        return

    kw_filters = []
    for kw in keywords:
        esc = like_escape(kw)
        kw_filters.append(GHSACache.summary.ilike(f"%{esc}%", escape="\\"))
        kw_filters.append(GHSACache.description.ilike(f"%{esc}%", escape="\\"))
        kw_filters.append(
            exists(
                select(GHSAAffected.id).where(
                    GHSAAffected.ghsa_id == GHSACache.ghsa_id,
                    GHSAAffected.package_name.ilike(f"%{esc}%", escape="\\"),
                )
            )
        )

    # Use previous ghsa notification as the window start so advisories
    # fetched during a previously-failed ghsa_fetch don't disappear.
    prev_row = (
        db.query(ScanNotification.created_at)
        .filter(ScanNotification.job_name == "ghsa_fetch")
        .order_by(ScanNotification.created_at.desc())
        .first()
    )
    window_start = prev_row[0] if prev_row else run.started_at

    new_advisories = (
        db.query(func.count(GHSACache.ghsa_id))
        .filter(
            GHSACache.fetched_at >= window_start,
            GHSACache.fetched_at <= run.completed_at,
            or_(*kw_filters),
        )
        .scalar() or 0
    )

    if new_advisories > 0:
        db.add(ScanNotification(
            job_run_id=run.id,
            job_name=run.job_name,
            new_advisories=new_advisories,
        ))
        db.commit()
        logger.info(f"notification: ghsa_fetch run_id={run.id} new_advisories={new_advisories}")


def fail_job_run(db: Session, run_id: int, *, error: str) -> None:
    try:
        with SessionLocal() as fail_db:
            run = fail_db.query(JobRun).populate_existing().filter(JobRun.id == run_id).one_or_none()
            if run:
                run.status = "failed"
                run.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
                if not (run.error_message and run.error_message.startswith("Cancelled by")):
                    run.error_message = error[:5000]
                fail_db.commit()
    except Exception as e:
        logger.error(f"Failed to record job run failure for run_id={run_id}: {e}")


def update_progress(db: Session, run_id: int, message: str) -> None:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with SessionLocal() as progress_db:
        progress_db.execute(
            text("UPDATE job_runs SET progress_message = :m, updated_at = :now WHERE id = :id"),
            {"m": message[:1000], "now": now, "id": run_id},
        )
        progress_db.commit()


def is_running(db: Session, job_name: str) -> JobRun | None:
    return (
        db.query(JobRun)
        .filter(JobRun.job_name == job_name, JobRun.status == "running")
        .order_by(JobRun.started_at.desc())
        .first()
    )


def tracked_job(name: str):
    """Decorator: wraps a function call in a job_runs lifecycle.

    The wrapped function's signature must accept (db, run_id, **kwargs). The
    decorator opens its own DB session and passes it in.
    """
    def deco(fn: Callable):
        @functools.wraps(fn)
        def wrapper(triggered_by: str | None = None, **kwargs):
            db = SessionLocal()
            try:
                run = create_job_run(db, job_name=name, triggered_by=triggered_by)
            except Exception:
                db.close()
                raise

            try:
                result = fn(db=db, run_id=run.id, **kwargs)
                items = None
                if isinstance(result, dict):
                    items = result.get("items_processed") if "items_processed" in result else result.get("count")
                complete_job_run(db, run.id, items=items,
                                 details=result if isinstance(result, dict) else None)
                logger.info(f"job '{name}' completed (run_id={run.id})")
                return result
            except Exception as e:
                logger.exception(f"job '{name}' failed")
                db.rollback()
                fail_job_run(db, run.id, error=repr(e))
                raise
            finally:
                db.close()
        return wrapper
    return deco
