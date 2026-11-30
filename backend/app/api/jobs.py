"""Job triggers (Scan Now, manual fetches) for any logged-in user."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import current_admin, current_user, request_context, verify_csrf
from app.database import get_db
from app.jobs.queue import enqueue
from app.jobs.tracked import is_running
from app.models import JobRun, User
from app.services.audit_service import write_audit


router = APIRouter(prefix="/api/jobs", tags=["jobs"])

ALLOWED_JOBS = {
    "cve_fetch", "cpe_refresh", "ghsa_fetch", "match_scan", "kev_refresh",
    "manual_scan", "watchlist_fetch", "epss_refresh", "retention_cleanup",
}


def _like_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _assert_not_running(db: Session, job_name: str) -> None:
    running = is_running(db, job_name)
    if running:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"{job_name} is already running, started by "
            f"{running.triggered_by} at {running.started_at.isoformat()}",
        )
    # Close the enqueue↔worker-pickup race: a job in apscheduler_jobs hasn't
    # produced a JobRun row yet, so is_running() returns None, but firing
    # another enqueue would race two workers on the same scan. Reject if
    # any pending entry for this job_name is already in the jobstore.
    pending = None
    sp = db.begin_nested()
    try:
        pending = db.execute(
            text("SELECT id FROM apscheduler_jobs WHERE id LIKE :prefix ESCAPE '\\' LIMIT 1"),
            {"prefix": f"manual-{_like_escape(job_name)}-%"},
        ).fetchone()
        sp.commit()
    except Exception:
        sp.rollback()
    if pending:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"{job_name} is already queued ({pending[0]}); wait for the worker to pick it up.",
        )


class ScanNowRequest(BaseModel):
    skip_fetch: bool = False


class ScanNowResponse(BaseModel):
    queued: bool
    apscheduler_job_id: str
    message: str


@router.post("/run/{job_name}", response_model=ScanNowResponse,
             dependencies=[Depends(verify_csrf)])
def run_job(
    job_name: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_admin),
) -> ScanNowResponse:
    """Trigger any registered job immediately. Admin-only — these jobs hit
    upstream NVD/GHSA/EPSS APIs and rewrite global state. Concurrency-guarded
    by job name."""
    if job_name not in ALLOWED_JOBS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Unknown job: {job_name}. Allowed: {sorted(ALLOWED_JOBS)}")
    ctx = request_context(request)
    _assert_not_running(db, job_name)
    aps_id = enqueue(job_name, triggered_by=user.username)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action=f"job.run.{job_name}", resource_type="job", resource_id=aps_id,
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return ScanNowResponse(
        queued=True, apscheduler_job_id=aps_id,
        message=f"{job_name} queued.",
    )


@router.post("/scan-now", response_model=ScanNowResponse,
             dependencies=[Depends(verify_csrf)])
def scan_now(
    payload: ScanNowRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> ScanNowResponse:
    ctx = request_context(request)
    _assert_not_running(db, "manual_scan")
    aps_id = enqueue("manual_scan", triggered_by=user.username, skip_fetch=payload.skip_fetch)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="job.scan_now", resource_type="job",
                resource_id=aps_id,
                details={"skip_fetch": payload.skip_fetch},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return ScanNowResponse(
        queued=True, apscheduler_job_id=aps_id,
        message="Scan queued. Poll /api/admin/jobs/{run_id} for status.",
    )


class BackfillRequest(BaseModel):
    start: str  # ISO date e.g. "2024-01-01"
    end: str    # ISO date e.g. "2026-11-26"
    include_github: bool = True
    include_watchlist: bool = True
    run_match_scan: bool = True


@router.post("/backfill", response_model=ScanNowResponse,
             dependencies=[Depends(verify_csrf)])
def backfill_cves(
    payload: BackfillRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> ScanNowResponse:
    """Trigger a historical backfill for CVE Intel, Watchlist, and GitHub Advisories."""
    from app.services.nvd_client import to_utc_naive
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    try:
        start_dt = to_utc_naive(payload.start)
        end_dt = to_utc_naive(payload.end)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid date format")
    if start_dt >= end_dt:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "start must be before end")
    if start_dt < datetime(2026, 5, 7):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Start date cannot be earlier than 2026-05-07",
        )

    _assert_not_running(db, "cve_fetch")
    ctx = request_context(request)
    start_iso = start_dt.isoformat()
    end_iso = end_dt.isoformat()

    queued_jobs = ["cve_fetch"]
    aps_id = enqueue("cve_fetch", triggered_by=user.username,
                     start=start_iso, end=end_iso)
    if payload.include_watchlist and not is_running(db, "watchlist_fetch"):
        try:
            enqueue("watchlist_fetch", triggered_by=user.username, start=start_iso)
            queued_jobs.append("watchlist_fetch")
        except Exception:
            pass
    if payload.include_github and not is_running(db, "ghsa_fetch"):
        try:
            enqueue("ghsa_fetch", triggered_by=user.username, start=start_iso)
            queued_jobs.append("ghsa_fetch")
        except Exception:
            pass
    if payload.run_match_scan and not is_running(db, "match_scan"):
        try:
            enqueue("match_scan", triggered_by=user.username)
            queued_jobs.append("match_scan")
        except Exception:
            pass

    write_audit(db, user_id=user.id, actor_username=user.username,
                action="job.backfill", resource_type="job", resource_id=aps_id,
                details={"start": start_iso, "end": end_iso, "jobs": queued_jobs},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return ScanNowResponse(
        queued=True, apscheduler_job_id=aps_id,
        message=f"Backfill queued ({', '.join(queued_jobs)}) for {payload.start} → {payload.end}.",
    )


class CancelResponse(BaseModel):
    cancelled: int
    note: str


@router.post("/cancel", response_model=CancelResponse,
             dependencies=[Depends(verify_csrf)])
def cancel_running(
    job_name: str = "manual_scan",
    request: Request = ...,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> CancelResponse:
    """Mark all running rows of a job as cancelled in the audit DB.

    The actual worker thread executing the job can't be safely interrupted
    mid-flight (e.g., during an HTTP fetch from NVD), so the running scan
    will complete its current step in the background. But the UI will
    immediately reflect "cancelled" status and the global pill will clear.
    """
    if job_name not in ALLOWED_JOBS:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"Unknown job: {job_name}. Allowed: {sorted(ALLOWED_JOBS)}",
        )
    if job_name != "manual_scan" and user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required to cancel background jobs")

    ctx = request_context(request)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = (
        db.query(JobRun)
        .filter(JobRun.job_name == job_name, JobRun.status == "running")
        .all()
    )
    for r in rows:
        r.status = "failed"
        r.completed_at = now
        r.error_message = f"Cancelled by {user.username}"

    # Also cancel any sub-jobs that were spawned by this scan (they have their own
    # job_runs rows and won't stop unless their own row is marked failed).
    if rows and job_name == "manual_scan":
        from sqlalchemy import or_
        parent_ids = [r.id for r in rows]
        earliest = min(r.started_at for r in rows)
        sub_rows = (
            db.query(JobRun)
            .filter(
                JobRun.job_name != "manual_scan",
                JobRun.status == "running",
                or_(
                    JobRun.parent_run_id.in_(parent_ids),
                    JobRun.started_at >= earliest,
                ),
            )
            .all()
        )
        for r in sub_rows:
            r.status = "failed"
            r.completed_at = now
            r.error_message = f"Cancelled by {user.username} (parent scan stopped)"
    else:
        sub_rows = []

    # Also remove any pending APScheduler entries for the same job_name family
    # so a queued-but-not-yet-running scan doesn't fire after cancel.
    queued_cancelled = 0
    sp = db.begin_nested()
    try:
        del_res = db.execute(
            text("DELETE FROM apscheduler_jobs WHERE id LIKE :p ESCAPE '\\'"),
            {"p": f"manual-{_like_escape(job_name)}-%"},
        )
        queued_cancelled = max(int(del_res.rowcount or 0), 0)
        sp.commit()
    except Exception:
        sp.rollback()
    total_cancelled = len(rows) + len(sub_rows) + queued_cancelled

    write_audit(db, user_id=user.id, actor_username=user.username,
                action="job.cancel", resource_type="job", resource_id=job_name,
                details={"cancelled_count": total_cancelled},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()

    return CancelResponse(
        cancelled=total_cancelled,
        note=("In-flight HTTP/DB calls finish in the background; UI will clear."
              if total_cancelled else "No running jobs found."),
    )


@router.get("/latest")
def latest_run(
    job_name: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    """Latest run of a named job. Used by the dashboard 'Last sync' widget."""
    row = (
        db.query(JobRun).filter(JobRun.job_name == job_name)
        .order_by(JobRun.started_at.desc()).first()
    )
    if row is None:
        return {"exists": False}
    def _iso(dt):
        return dt.isoformat() + "Z" if dt else None

    from app.models.notification import ScanNotification
    notif = (
        db.query(ScanNotification)
        .filter(ScanNotification.job_run_id == row.id)
        .first()
    )
    return {
        "exists": True,
        "id": row.id, "status": row.status,
        "started_at": _iso(row.started_at),
        "completed_at": _iso(row.completed_at),
        "items_processed": row.items_processed,
        "progress_message": row.progress_message,
        "triggered_by": row.triggered_by,
        "new_vulnerabilities": notif.new_vulnerabilities if notif else None,
        "new_intel": notif.new_intel if notif else None,
        "escalated_vulnerabilities": notif.escalated_vulnerabilities if notif else None,
        "new_kev_matches": notif.new_kev_matches if notif else None,
        "new_advisories": notif.new_advisories if notif else None,
    }
