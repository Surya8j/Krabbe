"""System metrics (Prometheus text format) and in-app operational alerts."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.database import get_db
from app.models import Asset, AssetCVEMatch, CVECache, JobRun, User

router = APIRouter(tags=["metrics"])

# Jobs to monitor, with max acceptable hours since last success.
_CRITICAL_JOBS: dict[str, dict] = {
    "cve_fetch":    {"label": "CVE data fetch",     "stale_hours": 26},
    "match_scan":   {"label": "Vulnerability scan",  "stale_hours": 26},
    "kev_refresh":  {"label": "KEV list refresh",    "stale_hours": 50},
    "epss_refresh": {"label": "EPSS score refresh",  "stale_hours": 50},
}


# ── Prometheus helpers ────────────────────────────────────────────────────────

def _gauge(name: str, help_text: str, value, labels: dict | None = None) -> str:
    lstr = ""
    if labels:
        lstr = "{" + ",".join(f'{k}="{v}"' for k, v in labels.items()) + "}"
    return f"# HELP {name} {help_text}\n# TYPE {name} gauge\n{name}{lstr} {value}\n"


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/api/metrics", response_class=PlainTextResponse, include_in_schema=False)
def metrics(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> str:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    out: list[str] = []

    # Active assets
    out.append(_gauge(
        "cve_hunter_assets_active", "Number of active assets",
        db.query(func.count(Asset.id)).filter(Asset.status == "active").scalar() or 0,
    ))

    # CVE cache size
    out.append(_gauge(
        "cve_hunter_cve_cache_total", "Total non-rejected CVEs in cache",
        db.query(func.count(CVECache.cve_id)).filter(CVECache.is_rejected.is_(False)).scalar() or 0,
    ))

    # Matches by status (active assets and current version only)
    status_counts = dict(
        db.query(AssetCVEMatch.status, func.count(AssetCVEMatch.id))
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .group_by(AssetCVEMatch.status).all()
    )
    out.append("# HELP cve_hunter_matches_total CVE-asset matches by status\n# TYPE cve_hunter_matches_total gauge")
    for status, count in status_counts.items():
        out.append(f'cve_hunter_matches_total{{status="{status}"}} {count}')
    out.append("")

    # Open KEV count
    out.append(_gauge(
        "cve_hunter_kev_open_total", "Open/WIP matches for KEV vulnerabilities",
        db.query(func.count(AssetCVEMatch.id))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.status.in_(("open", "wip")),
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
            CVECache.is_kev.is_(True),
        )
        .scalar() or 0,
    ))

    # Job run totals
    job_counts = (
        db.query(JobRun.job_name, JobRun.status, func.count(JobRun.id))
        .group_by(JobRun.job_name, JobRun.status).all()
    )
    out.append("# HELP cve_hunter_job_runs_total Total job executions by job and status\n# TYPE cve_hunter_job_runs_total counter")
    for job_name, status, count in job_counts:
        out.append(f'cve_hunter_job_runs_total{{job="{job_name}",status="{status}"}} {count}')
    out.append("")

    # Seconds since last successful run per critical job (-1 = never run)
    out.append("# HELP cve_hunter_job_last_success_age_seconds Seconds since last successful run (-1 = never)\n# TYPE cve_hunter_job_last_success_age_seconds gauge")
    for job_name in _CRITICAL_JOBS:
        last_row = (
            db.query(JobRun.completed_at)
            .filter(JobRun.job_name == job_name, JobRun.status == "success")
            .order_by(JobRun.completed_at.desc())
            .first()
        )
        last = last_row[0] if last_row else None
        age = int((now - last).total_seconds()) if last else -1
        out.append(f'cve_hunter_job_last_success_age_seconds{{job="{job_name}"}} {age}')
    out.append("")

    return "\n".join(out)


@router.get("/api/alerts")
def alerts(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[dict]:
    """Return active operational alerts — job failures and stale data."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    window_24h = now - timedelta(hours=24)
    result: list[dict] = []

    for job_name, cfg in _CRITICAL_JOBS.items():
        # Recent failures — but suppress if a later success has recovered
        # the job. Otherwise a one-off failure keeps surfacing on the top
        # alert banner long after the next scheduled run succeeded.
        last_success_at = (
            db.query(func.max(JobRun.completed_at))
            .filter(JobRun.job_name == job_name, JobRun.status == "success")
            .scalar()
        )
        fail_q = (
            db.query(func.count(JobRun.id))
            .filter(
                JobRun.job_name == job_name,
                JobRun.status == "failed",
                JobRun.started_at >= window_24h,
            )
        )
        if last_success_at is not None:
            # Count only failures that have NOT yet been recovered by a
            # subsequent successful run.
            fail_q = fail_q.filter(JobRun.completed_at > last_success_at)
        fail_count = fail_q.scalar() or 0
        if fail_count:
            s = "s" if fail_count > 1 else ""
            result.append({
                "level": "error",
                "job": job_name,
                "message": f"{cfg['label']} failed {fail_count} time{s} in the last 24h.",
            })

        # Staleness check — most-recent successful run. ``.scalar()`` would
        # raise MultipleResultsFound here; use ``.first()`` so we get just
        # the row at the top of the ORDER BY desc().
        last_ok_row = (
            db.query(JobRun.completed_at)
            .filter(JobRun.job_name == job_name, JobRun.status == "success")
            .order_by(JobRun.completed_at.desc())
            .first()
        )
        last_ok: datetime | None = last_ok_row[0] if last_ok_row else None
        if last_ok is None:
            result.append({
                "level": "warning",
                "job": job_name,
                "message": f"{cfg['label']} has never completed successfully.",
            })
        elif (now - last_ok).total_seconds() > cfg["stale_hours"] * 3600:
            hours_ago = int((now - last_ok).total_seconds() / 3600)
            last_str = last_ok.strftime("%b %d %H:%M") + " UTC"
            result.append({
                "level": "warning",
                "job": job_name,
                "message": f"{cfg['label']} data is {hours_ago}h stale — last success {last_str}.",
            })

    return result
