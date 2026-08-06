"""tracked_job decorator: every job function wraps its execution in a job_runs row.

Writes a `running` row on entry, updates to `success` (with item count) or
`failed` (with error message) on exit. Concurrency-guard helpers are also here.
"""
from __future__ import annotations

import functools
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator

from sqlalchemy import func, text
from sqlalchemy.orm import Session
from loguru import logger

from app.database import SessionLocal
from app.models import JobRun

# Holds the run_id of the tracked_job currently executing on this (sync) call
# stack, so a nested tracked_job call — e.g. manual_scan calling cve_fetch
# directly as one of its 8 steps — can record itself as a child via
# job_runs.parent_run_id instead of appearing as an unrelated top-level run.
# ContextVar (not a plain module global) so this stays correct if job
# execution ever moves onto asyncio tasks; for the current synchronous,
# same-thread nesting in scan_now.py a plain variable would behave the same.
_current_run_id: ContextVar[int | None] = ContextVar("_current_run_id", default=None)


def create_job_run(
    db: Session, *, job_name: str, triggered_by: str | None, parent_run_id: int | None = None,
) -> JobRun:
    run = JobRun(
        job_name=job_name,
        triggered_by=triggered_by or "schedule",
        status="running",
        parent_run_id=parent_run_id,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def complete_job_run(
    db: Session, run_id: int, *, items: int | None = None, details: dict | None = None,
) -> None:
    run = db.query(JobRun).filter(JobRun.id == run_id).one()
    if run.status != "running":
        return  # already cancelled/failed externally — don't overwrite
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
    from app.models.match import AssetCVEMatch
    from app.models.cve import CVECache, CVEAffectedProduct

    # Skip the inner match_scan spawned by manual_scan — manual_scan will write its own.
    if run.job_name == "match_scan" and run.parent_run_id is not None:
        return

    completed = run.completed_at

    # Two windows: one for "what THIS scan accomplished" (asset matches it
    # detected) and one for "what's happened in the world since the user
    # was last notified" (CVEs cached, severities raised, new KEVs).
    #
    # Using `run.started_at` for the inter-run window caused new CVEs cached
    # by a previously-failed scan to silently disappear — the failed run
    # didn't write a notification, and the next successful one's window
    # only covered its own short execution time. Anchoring on the previous
    # notification's `created_at` closes that gap.
    prev_row = (
        db.query(ScanNotification.created_at)
        .filter(ScanNotification.job_name.in_(("match_scan", "manual_scan")))
        .order_by(ScanNotification.created_at.desc())
        .first()
    )
    intel_window_start = prev_row[0] if prev_row else run.started_at

    new_vuln = (
        db.query(func.count(AssetCVEMatch.id))
        .filter(AssetCVEMatch.detected_at >= run.started_at,
                AssetCVEMatch.detected_at <= completed)
        .scalar() or 0
    )
    from app.models.watchlist import UserWatchlistKeyword
    from sqlalchemy import or_
    from app.api._filters import like_escape
    keywords = [r[0] for r in db.query(UserWatchlistKeyword.keyword).distinct().all()]
    intel_qry = db.query(func.count(CVECache.cve_id)).filter(
        CVECache.first_cached_at >= intel_window_start,
        CVECache.first_cached_at <= completed,
    )
    if keywords:
        # Match against both cve_id and description, mirroring the news feed
        # filter so the notification count matches what the user sees there.
        # Escape LIKE meta-chars so a ``%`` keyword doesn't flag every CVE.
        escaped = [like_escape(kw) for kw in keywords]
        intel_qry = intel_qry.filter(or_(
            *[CVECache.description.ilike(f"%{kw}%", escape="\\") for kw in escaped],
            *[CVECache.cve_id.ilike(f"%{kw}%", escape="\\") for kw in escaped],
        ))
    new_intel = intel_qry.scalar() or 0

    # CVEs whose severity changed since the last notification, with at least
    # one active match. Same inter-run window — escalations that happened
    # during a failed scan would otherwise vanish.
    #
    # Filters (both defended in the docstring line above):
    # - AssetCVEMatch.status IN (open, wip): don't badge re-escalations of
    #   already-triaged CVEs (fp / mitigated / accepted_risk).
    # - CVECache.published_date >= now - N days: don't badge NVD bulk
    #   re-enrichment of ancient (2020, 2023) CVEs. The intel is still in
    #   the DB — this only affects the post-scan notification count.
    from app.services.config_service import config as _config
    recency_days = int(_config.get("ui.escalation_recency_days", 30))
    recency_cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=recency_days)

    escalated = (
        db.query(func.count(func.distinct(AssetCVEMatch.cve_id)))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            CVECache.severity_changed_at >= intel_window_start,
            CVECache.severity_changed_at <= completed,
            AssetCVEMatch.status.in_(("open", "wip")),
            CVECache.published_date >= recency_cutoff,
        )
        .scalar() or 0
    )

    new_kev = (
        db.query(func.count(func.distinct(AssetCVEMatch.cve_id)))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            CVECache.kev_changed_at >= intel_window_start,
            CVECache.kev_changed_at <= completed,
            AssetCVEMatch.status.in_(("open", "wip")),
            CVECache.published_date >= recency_cutoff,
        )
        .scalar() or 0
    )

    # manual_scan runs ghsa_fetch as an internal step (step 5/8). Fold its
    # advisory count into this same notification row rather than letting
    # _write_ghsa_notification write a second one for the same Scan Now —
    # _write_ghsa_notification suppresses itself in that case (see below).
    # match_scan never touches GHSA, so this only ever applies to manual_scan.
    new_advisories = 0
    if run.job_name == "manual_scan":
        new_advisories = _count_new_advisories(
            db, fallback_start=run.started_at, window_end=completed,
        )

    if new_vuln > 0 or new_intel > 0 or escalated > 0 or new_kev > 0 or new_advisories > 0:
        db.add(ScanNotification(
            job_run_id=run.id,
            job_name=run.job_name,
            new_vulnerabilities=new_vuln,
            new_intel=new_intel,
            escalated_vulnerabilities=escalated,
            new_kev_matches=new_kev,
            new_advisories=new_advisories,
        ))
        db.commit()
        logger.info(f"notification: {run.job_name} run_id={run.id} "
                    f"new_vuln={new_vuln} new_intel={new_intel} "
                    f"escalated={escalated} new_kev={new_kev} new_advisories={new_advisories}")


def _count_new_advisories(db: Session, *, fallback_start: datetime, window_end: datetime) -> int:
    """Watchlist-matching GHSA advisories fetched since the last ghsa_fetch notification.

    Shared by the standalone ghsa_fetch job and manual_scan (which runs
    ghsa_fetch as an internal step) so both count "new" the same way.
    """
    from app.models.ghsa import GHSACache, GHSAAffected
    from app.models.notification import ScanNotification
    from app.models.watchlist import UserWatchlistKeyword
    from sqlalchemy import func, exists, select, or_
    from app.api._filters import like_escape

    keywords = [r[0] for r in db.query(UserWatchlistKeyword.keyword).distinct().all()]
    if not keywords:
        return 0

    kw_filters = []
    for kw in keywords:
        esc = like_escape(kw)
        kw_filters.append(GHSACache.summary.ilike(f"%{esc}%", escape="\\"))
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
    window_start = prev_row[0] if prev_row else fallback_start

    return (
        db.query(func.count(GHSACache.ghsa_id))
        .filter(
            GHSACache.fetched_at >= window_start,
            GHSACache.fetched_at <= window_end,
            or_(*kw_filters),
        )
        .scalar() or 0
    )


def _write_ghsa_notification(db: Session, run: JobRun) -> None:
    from app.models.notification import ScanNotification

    # Skip the inner ghsa_fetch spawned by manual_scan — _write_scan_notification
    # folds new_advisories into manual_scan's own row instead, so a Scan Now
    # doesn't produce two separate notifications for one run.
    if run.parent_run_id is not None:
        return

    new_advisories = _count_new_advisories(
        db, fallback_start=run.started_at, window_end=run.completed_at,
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
    run = db.query(JobRun).filter(JobRun.id == run_id).one()
    run.status = "failed"
    run.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    run.error_message = error[:5000]
    db.commit()


def update_progress(db: Session, run_id: int, message: str) -> None:
    db.execute(
        text("UPDATE job_runs SET progress_message = :m WHERE id = :id"),
        {"m": message[:1000], "id": run_id},
    )
    db.commit()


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
            parent_run_id = _current_run_id.get()
            try:
                run = create_job_run(
                    db, job_name=name, triggered_by=triggered_by, parent_run_id=parent_run_id,
                )
            except Exception:
                db.close()
                raise

            token = _current_run_id.set(run.id)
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
                _current_run_id.reset(token)
                db.close()
        return wrapper
    return deco
