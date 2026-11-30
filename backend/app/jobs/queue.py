"""Enqueue one-off jobs from the web container into the shared jobstore.

The worker container reads from the same Postgres-backed jobstore and picks
up new jobs on its next poll cycle (~5s). Web does not run a scheduler.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from apscheduler.job import Job
from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.date import DateTrigger

from app.config import settings


_JOB_PATHS = {
    "manual_scan":       "app.jobs.scan_now:manual_scan",
    "cve_fetch":         "app.jobs.cve_fetch:cve_fetch",
    "cpe_refresh":       "app.jobs.cpe_refresh:cpe_refresh",
    "match_scan":        "app.jobs.match_scan:match_scan",
    "kev_refresh":       "app.jobs.kev_refresh:kev_refresh",
    "watchlist_fetch":   "app.jobs.watchlist_fetch:watchlist_fetch",
    "epss_refresh":      "app.jobs.epss_refresh:epss_refresh",
    "ghsa_fetch":        "app.jobs.ghsa_fetch:ghsa_fetch",
    "retention_cleanup": "app.jobs.retention_cleanup:retention_cleanup",
}


def enqueue(job_name: str, *, triggered_by: str, **kwargs) -> str:
    """Insert a one-off job directly into the shared Postgres jobstore without
    starting a scheduler thread in the web process."""
    if job_name not in _JOB_PATHS:
        raise ValueError(f"Unknown job: {job_name}")
    job_id = f"manual-{job_name}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)
    trigger = DateTrigger(run_date=now, timezone=timezone.utc)

    sched = BackgroundScheduler()
    job = Job(
        sched,
        id=job_id,
        func=_JOB_PATHS[job_name],
        args=(),
        kwargs={"triggered_by": triggered_by, **kwargs},
        trigger=trigger,
        executor="default",
        name=job_name,
        misfire_grace_time=None,
        coalesce=True,
        max_instances=1,
        next_run_time=now,
    )
    jobstore = SQLAlchemyJobStore(url=settings.database_url, tablename="apscheduler_jobs")
    jobstore.start(sched, "default")
    try:
        jobstore.add_job(job)
    finally:
        jobstore.shutdown()
    return job_id
