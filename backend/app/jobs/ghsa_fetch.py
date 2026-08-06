"""Fetch GitHub Advisory Database (GHSA) entries.

Only advisories matching at least one watchlist keyword (in summary or
affected package name) are stored. This keeps the DB bounded regardless
of how many total advisories GitHub publishes.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from loguru import logger
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job, update_progress
from app.services.config_service import config
from app.services.ghsa_ingest import _parse_dt, upsert_ghsa
from app.services.github_client import iter_advisories

_LAST_FETCH_KEY = "github.last_fetch_at"


def _is_cancelled(run_id: int) -> bool:
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT status FROM job_runs WHERE id = :id"), {"id": run_id}
        ).fetchone()
        return row is not None and row[0] in ("failed", "cancelled")
    except Exception:
        return False
    finally:
        db.close()


def _get_last_fetch(db: Session) -> datetime | None:
    row = db.execute(
        text("SELECT value FROM system_config WHERE key = :k"),
        {"k": _LAST_FETCH_KEY},
    ).fetchone()
    if not row or not row[0]:
        return None
    raw = row[0]
    # psycopg2 returns JSONB strings already-decoded (no surrounding quotes),
    # but harden against driver variations / hand-edited rows.
    if isinstance(raw, str) and len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1]
    try:
        return datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        logger.warning("ghsa_fetch: could not parse last_fetch_at value %r", raw)
        return None


def _save_last_fetch(db: Session, ts: datetime) -> None:
    # psycopg2 encodes Python strings to JSONB automatically — wrapping with
    # json.dumps() would double-encode and produce a "quoted-quoted" JSONB
    # string that downstream parsers must un-quote. Pass the raw ISO string.
    db.execute(
        text("""
            INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
            VALUES (:k, to_jsonb(CAST(:v AS text)), 'github', 'string',
                    'Last GHSA fetch timestamp', '', false)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """),
        {"k": _LAST_FETCH_KEY, "v": ts.isoformat()},
    )
    db.commit()


def _load_keywords(db: Session) -> list[str]:
    from app.models.watchlist import UserWatchlistKeyword
    return [r[0].lower() for r in db.query(UserWatchlistKeyword.keyword).distinct().all()]


def _matches_keywords(advisory: dict, keywords: list[str]) -> bool:
    """Return True if any keyword appears in the summary or any affected package name."""
    summary = (advisory.get("summary") or "").lower()
    pkg_names = [
        ((v.get("package") or {}).get("name") or "").lower()
        for v in (advisory.get("vulnerabilities") or [])
    ]
    return any(
        kw in summary or any(kw in pkg for pkg in pkg_names)
        for kw in keywords
    )


async def _fetch_async(db: Session, run_id: int) -> dict:
    keywords = _load_keywords(db)
    if not keywords:
        logger.info("ghsa_fetch: no watchlist keywords configured, nothing to fetch")
        return {"imported": 0, "failed": 0, "failed_ids": [], "skipped": 0}

    window_days = int(config.get("github.fetch_window_days", 30))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    window_cutoff = now - timedelta(days=window_days)

    last_fetch = _get_last_fetch(db)
    if last_fetch and last_fetch > window_cutoff:
        published_after = last_fetch
        logger.info(f"ghsa_fetch: incremental — after {published_after} | keywords: {len(keywords)}")
    else:
        published_after = window_cutoff
        if last_fetch:
            gap_days = (now - last_fetch).days
            logger.warning(
                f"ghsa_fetch: last successful fetch was {gap_days}d ago, exceeding "
                f"window_days={window_days} — advisories published between "
                f"{last_fetch.date()} and {window_cutoff.date()} may be missed. "
                f"Increase github.fetch_window_days for a one-off backfill."
            )
        logger.info(f"ghsa_fetch: full window — after {published_after.date()} | keywords: {len(keywords)}")

    # Skip re-modifications where the advisory was published more than
    # gap_days before this update. Same policy as cve_fetch (migration 0031);
    # separate GHSA-scoped config since GitHub is a different source and may
    # want a different tolerance. Set to 0 to disable.
    gap_days = int(config.get("github.max_pub_mod_gap_days", 180))

    imported = 0
    skipped = 0
    skipped_gap = 0
    failed = 0
    failed_ids: list[str] = []

    async for advisory in iter_advisories(
        published_after=published_after,
        is_cancelled=lambda: _is_cancelled(run_id),
    ):
        if imported > 0 and imported % 50 == 0 and _is_cancelled(run_id):
            logger.info("ghsa_fetch: cancellation detected, stopping")
            break

        if not _matches_keywords(advisory, keywords):
            skipped += 1
            continue

        ghsa_id = advisory.get("ghsa_id") or advisory.get("id") or "unknown"
        if not advisory.get("ghsa_id"):
            logger.debug(f"ghsa_fetch: advisory missing ghsa_id, keys={list(advisory.keys())[:10]}")
            skipped += 1
            continue

        if gap_days > 0:
            pub = _parse_dt(advisory.get("published_at"))
            upd = _parse_dt(advisory.get("updated_at"))
            if pub and upd and upd > pub and (upd - pub).days > gap_days:
                skipped_gap += 1
                continue
        try:
            with db.begin_nested():
                upsert_ghsa(advisory, db)
            imported += 1
        except Exception as e:
            failed += 1
            if len(failed_ids) < 25:
                failed_ids.append(f"{ghsa_id}: {str(e)[:120]}")
            logger.warning(f"ghsa_fetch: skipped {ghsa_id} — {e}")
            continue

        if imported % 50 == 0:
            db.commit()
            update_progress(
                db, run_id,
                f"Imported {imported} advisories, {skipped} skipped (last: {ghsa_id})"
                + (f", {skipped_gap} skipped (gap>{gap_days}d)" if skipped_gap else "")
                + (f", {failed} failed" if failed else ""),
            )

    db.commit()

    if not _is_cancelled(run_id):
        _save_last_fetch(db, now)

    if skipped_gap:
        logger.info(f"ghsa_fetch: skipped {skipped_gap} re-modifications (pub→upd gap > {gap_days}d)")

    return {
        "imported": imported,
        "failed": failed,
        "failed_ids": failed_ids,
        "skipped": skipped,
        "skipped_gap": skipped_gap,
    }


@tracked_job("ghsa_fetch")
def ghsa_fetch(db: Session, run_id: int) -> dict:
    result = asyncio.run(_fetch_async(db, run_id))
    logger.info(
        f"ghsa_fetch: imported={result['imported']}, "
        f"skipped={result['skipped']}, failed={result['failed']}"
    )
    return {
        "items_processed": result["imported"],
        "failed": result["failed"],
        "failed_ids": result["failed_ids"],
    }
