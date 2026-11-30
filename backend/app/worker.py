"""Worker entrypoint: APScheduler + schedule_config reconciliation.

Runs in its own container. The web container shares the PostgreSQL jobstore
to enqueue one-off jobs (e.g., 'Scan Now') without itself running a scheduler.

All jobs use textual references ("app.module:function") rather than direct
callables — that way they pickle cleanly into the SQLAlchemy jobstore.
"""
from __future__ import annotations

import signal
import sys
from datetime import datetime, timezone

from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from loguru import logger
import pytz

from app.config import settings
from app.database import SessionLocal
from app.models import ScheduleConfig

# Disable Loguru variable inspection (diagnose=False) so job failure tracebacks
# never dump sensitive locals (GitHub/NVD/Groq API tokens) into container logs.
logger.remove()
logger.add(sys.stderr, level=settings.log_level.upper(), diagnose=False, backtrace=True)


# Map schedule_config.job_name → textual reference for APScheduler.
JOB_REFS = {
    "cve_fetch":         "app.jobs.cve_fetch:cve_fetch",
    "cpe_refresh":       "app.jobs.cpe_refresh:cpe_refresh",
    "kev_refresh":       "app.jobs.kev_refresh:kev_refresh",
    "epss_refresh":      "app.jobs.epss_refresh:epss_refresh",
    "match_scan":        "app.jobs.match_scan:match_scan",
    "retention_cleanup": "app.jobs.retention_cleanup:retention_cleanup",
    "ghsa_fetch":        "app.jobs.ghsa_fetch:ghsa_fetch",
    "watchlist_fetch":   "app.jobs.watchlist_fetch:watchlist_fetch",
}


# Module-level so reconcile_tick can find it without taking arguments
# (APScheduler-stored jobs can't carry closures).
_scheduler: BlockingScheduler | None = None

# Tracks the last schedule config we applied per job — only replace when it changes.
_applied: dict[str, tuple] = {}


def _build_trigger(row: ScheduleConfig):
    try:
        tz = pytz.timezone(row.timezone)
    except Exception as e:
        logger.error(f"worker: invalid timezone {row.timezone!r} on job {row.job_name!r} ({e}); falling back to UTC")
        tz = pytz.UTC
    if row.schedule_type == "daily" and row.daily_time:
        return CronTrigger(
            hour=row.daily_time.hour,
            minute=row.daily_time.minute,
            second=row.daily_time.second,
            timezone=tz,
        )
    if row.schedule_type == "interval" and row.interval_minutes:
        return IntervalTrigger(minutes=row.interval_minutes, timezone=tz)
    return None


def _schedule_key(row: ScheduleConfig) -> tuple:
    return (row.schedule_type, str(row.daily_time), row.interval_minutes, row.timezone)


def reconcile_tick() -> None:
    """Read schedule_config and align APScheduler jobs to match."""
    if _scheduler is None:
        return

    db = SessionLocal()
    try:
        rows = {r.job_name: r for r in db.query(ScheduleConfig).all()}
    finally:
        db.close()

    desired_ids = set()
    for name, row in rows.items():
        ref = JOB_REFS.get(name)
        if ref is None or not row.enabled:
            continue
        trigger = _build_trigger(row)
        if trigger is None:
            continue

        key = _schedule_key(row)
        existing = _scheduler.get_job(name)
        if existing is not None and _applied.get(name) == key:
            desired_ids.add(name)
            continue  # schedule unchanged — do not replace (would reset interval next-fire)

        _scheduler.add_job(
            ref,
            trigger=trigger,
            id=name, name=name,
            replace_existing=True,
            max_instances=1, coalesce=True, misfire_grace_time=300,
        )
        _applied[name] = key
        logger.info(f"Scheduled job '{name}' ({row.schedule_type})")
        desired_ids.add(name)

    for job in list(_scheduler.get_jobs()):
        if job.id in JOB_REFS and job.id not in desired_ids:
            _scheduler.remove_job(job.id)
            _applied.pop(job.id, None)
            logger.info(f"Removed disabled job: {job.id}")


def _cleanup_orphaned_runs() -> None:
    """Mark any job_runs left in 'running' state as failed (worker was killed mid-job)."""
    from datetime import datetime, timezone
    from sqlalchemy import text
    db = SessionLocal()
    try:
        result = db.execute(
            text(
                "UPDATE job_runs SET status='failed', completed_at=:now, "
                "error_message='Worker restarted mid-job' "
                "WHERE status='running'"
            ),
            {"now": datetime.now(timezone.utc).replace(tzinfo=None)},
        )
        db.commit()
        if result.rowcount:
            logger.warning(f"worker: cleaned up {result.rowcount} orphaned running job(s)")
    except Exception as e:
        logger.error(f"worker: orphan cleanup failed — {e}")
        db.rollback()
    finally:
        db.close()


# Fallback minutes a job_run may remain in 'running' state before periodic
# cleanup marks it failed. The live value is read from system_config so
# admins can tune without redeploying — see migration 0028 + admin UI.
# Used only if the config key is unavailable (e.g. early startup).
ORPHAN_STALE_MINUTES_DEFAULT = 180


HEARTBEAT_PATH = "/tmp/worker_heartbeat"


def heartbeat() -> None:
    """Touch a file so the container healthcheck can verify the scheduler
    is actually ticking (rather than the worker process being a zombie PID 1)."""
    try:
        with open(HEARTBEAT_PATH, "w") as f:
            f.write(datetime.now(timezone.utc).isoformat())
    except OSError as e:
        logger.warning(f"worker: heartbeat write failed — {e}")


def cleanup_stale_running() -> None:
    """Periodic equivalent of _cleanup_orphaned_runs. Targets only rows that
    haven't seen progress updates in a long time — so an actively-running
    long job (CPE refresh, backfill) isn't killed prematurely."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import text
    from app.services.config_service import config
    threshold = int(config.get("scheduler.stale_running_minutes",
                                ORPHAN_STALE_MINUTES_DEFAULT))
    db = SessionLocal()
    try:
        cutoff = (datetime.now(timezone.utc).replace(tzinfo=None)
                  - timedelta(minutes=threshold))
        # Use COALESCE(updated_at, started_at) so actively-progressing long
        # jobs (initial NVD backfills, full CPE refreshes) that emit progress
        # heartbeats via update_progress() are never killed prematurely.
        result = db.execute(
            text(
                "UPDATE job_runs SET status='failed', completed_at=:now, "
                "error_message=:msg "
                "WHERE status='running' AND COALESCE(updated_at, started_at) < :cutoff"
            ),
            {
                "now": datetime.now(timezone.utc).replace(tzinfo=None),
                "cutoff": cutoff,
                "msg": f"Stalled — no progress for >{threshold} minutes",
            },
        )
        db.commit()
        if result.rowcount:
            logger.warning(f"worker: marked {result.rowcount} stalled running job(s) as failed")
    except Exception as e:
        logger.error(f"worker: stale-running cleanup failed — {e}")
        db.rollback()
    finally:
        db.close()


def _assert_schema_at_head() -> None:
    """Refuse to start unless the database schema is at the alembic head.

    The backend container runs ``alembic upgrade head`` in its entrypoint
    before uvicorn binds, and the worker's compose ``depends_on:
    backend (service_healthy)`` is meant to enforce that ordering. This
    check is the explicit safety net: if the worker is started directly
    (``docker compose up worker``), or against a DB restored from an older
    snapshot, fail loudly here instead of producing column-not-found errors
    mid-job after schedules have already fired.
    """
    from pathlib import Path
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import text as _text

    ini_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    cfg = Config(str(ini_path if ini_path.exists() else "/app/alembic.ini"))
    if ini_path.exists():
        cfg.set_main_option("script_location", str(ini_path.parent / "alembic"))
    expected = set(ScriptDirectory.from_config(cfg).get_heads())

    db = SessionLocal()
    try:
        try:
            rows = db.execute(_text("SELECT version_num FROM alembic_version")).fetchall()
        except Exception as e:
            logger.error(
                "worker: alembic_version table unreadable — schema not initialised. "
                f"Run the backend container first so it can apply migrations. ({e})"
            )
            sys.exit(2)
    finally:
        db.close()
    current = {r[0] for r in rows}
    if current != expected:
        logger.error(
            f"worker: schema is not at head. current={sorted(current)} "
            f"head={sorted(expected)}. Refusing to start."
        )
        sys.exit(3)
    logger.info(f"worker: schema at head ({sorted(current)})")


def main() -> int:
    global _scheduler
    logger.info(f"Worker starting (env={settings.environment})")
    _assert_schema_at_head()
    _cleanup_orphaned_runs()

    jobstore = SQLAlchemyJobStore(
        url=settings.database_url, tablename="apscheduler_jobs"
    )
    _scheduler = BlockingScheduler(jobstores={"default": jobstore})

    # Register the reconcile loop first (it'll be in pending_jobs until start()).
    # 3s interval keeps the worker waking up frequently so manual scans queued
    # by the web container start within ~3s of being enqueued.
    _scheduler.add_job(
        "app.worker:reconcile_tick",
        trigger=IntervalTrigger(seconds=3),
        id="_reconcile_loop",
        name="schedule_config reconcile",
        replace_existing=True,
        max_instances=1, coalesce=True,
    )

    # Liveness heartbeat: writes /tmp/worker_heartbeat every 30s so the
    # container healthcheck can distinguish a running scheduler from a
    # zombie PID 1.
    _scheduler.add_job(
        "app.worker:heartbeat",
        trigger=IntervalTrigger(seconds=30),
        id="_heartbeat",
        name="worker liveness heartbeat",
        replace_existing=True,
        max_instances=1, coalesce=True,
    )
    # Write one immediately so a freshly-started container is healthy.
    heartbeat()

    # Mid-day stale-running cleanup so a crashed job doesn't leave a stuck
    # "running" row until the next worker restart.
    _scheduler.add_job(
        "app.worker:cleanup_stale_running",
        trigger=IntervalTrigger(minutes=15),
        id="_stale_running_cleanup",
        name="stale-running job cleanup",
        replace_existing=True,
        max_instances=1, coalesce=True,
    )

    def _stop(signum, frame):
        logger.info(f"Worker received signal {signum}; shutting down")
        _scheduler.shutdown(wait=False)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    # Start the scheduler — this flushes pending jobs and begins the main loop.
    # First reconcile happens on the 3s tick after start.
    try:
        _scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        pass
    return 0


if __name__ == "__main__":
    # Import `app.worker` explicitly so `main()` populates `sys.modules["app.worker"]._scheduler`
    # rather than a separate `__main__._scheduler` copy when launched via `python -m app.worker`.
    from app.worker import main as _worker_main
    sys.exit(_worker_main())
