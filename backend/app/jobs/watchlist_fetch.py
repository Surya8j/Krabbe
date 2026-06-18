"""Fetch CVEs from NVD for all active watchlist keywords across all users.

Uses incremental fetch: on subsequent runs, only fetches CVEs published/modified
since the keyword's last_fetched_at (minus a 1-day overlap buffer), making
re-scans much faster for high-volume keywords like 'linux kernel'.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from loguru import logger

from sqlalchemy import func

from app.jobs.tracked import tracked_job, update_progress
from app.models.watchlist import UserWatchlistKeyword
from app.services.cve_ingest import upsert_cve
from app.services.nvd_client import iter_cves_by_keyword


def _watchlist_pub_start(last_fetched_at: datetime | None) -> datetime:
    """Return the start date for this keyword's fetch window.

    First fetch  → watchlist_start_date config (or historical_start_date fallback).
    Re-fetch     → last_fetched_at minus 1 day overlap (catches late-arriving CVEs).
    """
    if last_fetched_at is not None:
        return last_fetched_at - timedelta(days=1)

    from app.services.config_service import config
    raw = (
        config.get("nvd.watchlist_start_date")
        or config.get("nvd.historical_start_date", "2020-01-01")
    )
    return datetime.fromisoformat(str(raw).strip('"'))


async def _fetch_keyword(keyword: str, pub_start: datetime) -> list[dict]:
    results = []
    async for cve in iter_cves_by_keyword(keyword, pub_start=pub_start):
        results.append(cve)
    return results


@tracked_job("watchlist_fetch")
def watchlist_fetch(db: Session, run_id: int) -> dict:
    """Fetch CVEs for every distinct watchlist keyword saved by any user."""
    keywords = (
        db.query(
            func.min(UserWatchlistKeyword.id).label("id"),
            UserWatchlistKeyword.keyword,
            func.max(UserWatchlistKeyword.last_fetched_at).label("last_fetched_at"),
        )
        .group_by(UserWatchlistKeyword.keyword)
        .all()
    )
    if not keywords:
        logger.info("watchlist_fetch: no keywords, skipping")
        return {"items_processed": 0, "keywords": 0}

    total_imported = 0
    for row in keywords:
        kw_id, keyword, last_fetched_at = row.id, row.keyword, row.last_fetched_at
        pub_start = _watchlist_pub_start(last_fetched_at)
        incremental = last_fetched_at is not None
        update_progress(db, run_id,
            f"Fetching keyword: {keyword} ({'from ' + pub_start.strftime('%Y-%m-%d') if incremental else 'full'})")
        imported = 0
        try:
            cves = asyncio.run(_fetch_keyword(keyword, pub_start))
            for cve in cves:
                cve_id = cve.get("id", "?")
                try:
                    with db.begin_nested():
                        upsert_cve(cve, db, return_row=False)
                    imported += 1
                except Exception as e:
                    logger.warning(f"watchlist_fetch: skipped {cve_id} — {e}")
                if imported % 100 == 0:
                    db.commit()
            db.commit()

            db.query(UserWatchlistKeyword).filter(
                UserWatchlistKeyword.keyword == keyword
            ).update({
                "last_fetched_at": datetime.now(timezone.utc).replace(tzinfo=None),
                "fetched_count": imported,
            })
            db.commit()
            total_imported += imported
            logger.info(f"watchlist_fetch: '{keyword}' → {imported} CVEs ({'incremental' if incremental else 'full'})")
        except Exception as e:
            logger.error(f"watchlist_fetch: failed for '{keyword}' — {e}")
            db.rollback()

    return {"items_processed": total_imported, "keywords": len(keywords)}
