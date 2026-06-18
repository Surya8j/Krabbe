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
    pending = db.execute(
        text("SELECT id FROM apscheduler_jobs WHERE id LIKE :prefix LIMIT 1"),
        {"prefix": f"manual-{job_name}-%"},
    ).fetchone()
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
    ALLOWED = {
        "cve_fetch", "cpe_refresh", "ghsa_fetch", "match_scan", "kev_refresh",
        "manual_scan", "watchlist_fetch", "epss_refresh", "retention_cleanup",
    }
    if job_name not in ALLOWED:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Unknown job: {job_name}. Allowed: {sorted(ALLOWED)}")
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
    start: str  # ISO date e.g. "2019-01-01"
    end: str    # ISO date e.g. "2019-12-31"


@router.post("/backfill", response_model=ScanNowResponse,
             dependencies=[Depends(verify_csrf)])
def backfill_cves(
    payload: BackfillRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> ScanNowResponse:
    """Trigger a CVE fetch for an explicit date range (backfill)."""
    from datetime import datetime as _dt
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    try:
        _dt.fromisoformat(payload.start)
        _dt.fromisoformat(payload.end)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid date format")
    if payload.start >= payload.end:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "start must be before end")

    _assert_not_running(db, "cve_fetch")
    ctx = request_context(request)
    aps_id = enqueue("cve_fetch", triggered_by=user.username,
                     start=payload.start, end=payload.end)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="job.backfill", resource_type="job", resource_id=aps_id,
                details={"start": payload.start, "end": payload.end},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return ScanNowResponse(
        queued=True, apscheduler_job_id=aps_id,
        message=f"Backfill queued for {payload.start} → {payload.end}.",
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
        earliest = min(r.started_at for r in rows)
        sub_rows = (
            db.query(JobRun)
            .filter(
                JobRun.job_name != "manual_scan",
                JobRun.status == "running",
                JobRun.started_at >= earliest,
            )
            .all()
        )
        for r in sub_rows:
            r.status = "failed"
            r.completed_at = now
            r.error_message = f"Cancelled by {user.username} (parent scan stopped)"
    else:
        sub_rows = []

    write_audit(db, user_id=user.id, actor_username=user.username,
                action="job.cancel", resource_type="job", resource_id=job_name,
                details={"cancelled_count": len(rows) + len(sub_rows)},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()

    # Also remove any pending APScheduler entries for the same job_name family
    # so a queued-but-not-yet-running scan doesn't fire after cancel.
    db.execute(
        text("DELETE FROM apscheduler_jobs WHERE id LIKE :p"),
        {"p": f"manual-{job_name}-%"},
    )
    db.commit()

    return CancelResponse(
        cancelled=len(rows),
        note=("In-flight HTTP/DB calls finish in the background; UI will clear."
              if rows else "No running jobs found."),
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
    }
