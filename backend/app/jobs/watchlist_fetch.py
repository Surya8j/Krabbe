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

from sqlalchemy import exists, func, or_, select

from app.api._filters import like_escape
from app.jobs.tracked import tracked_job, update_progress
from app.models.cve import CVEAffectedProduct, CVECache
from app.models.watchlist import UserWatchlistKeyword
from app.services.cve_ingest import upsert_cve
from app.services.nvd_client import iter_cves_by_keyword, to_utc_naive


def _watchlist_pub_start(last_fetched_at: datetime | None) -> datetime:
    """Return the start date for this keyword's fetch window (clamped >= 2026-05-07)."""
    min_inception = datetime(2026, 5, 7)
    if last_fetched_at is not None:
        return max(to_utc_naive(last_fetched_at) - timedelta(days=1), min_inception)

    from app.services.config_service import config
    raw = (
        config.get("nvd.watchlist_start_date")
        or config.get("nvd.historical_start_date", "2026-05-07")
    )
    return max(to_utc_naive(str(raw)), min_inception)


async def _fetch_keyword(keyword: str, pub_start: datetime, *, incremental: bool = False) -> list[dict]:
    results = []
    async for cve in iter_cves_by_keyword(keyword, pub_start=pub_start, incremental=incremental):
        results.append(cve)
    return results


def _cached_keyword_count(db: Session, keyword: str) -> int:
    esc = like_escape(keyword.strip())
    pat = f"%{esc}%"
    prod_exists = exists(
        select(CVEAffectedProduct.cve_id).where(
            CVEAffectedProduct.cve_id == CVECache.cve_id,
            or_(
                CVEAffectedProduct.vendor.ilike(pat, escape="\\"),
                CVEAffectedProduct.product.ilike(pat, escape="\\"),
            ),
        )
    )
    return (
        db.query(func.count(CVECache.cve_id))
        .filter(
            CVECache.is_rejected.is_(False),
            or_(
                CVECache.cve_id.ilike(pat, escape="\\"),
                CVECache.description.ilike(pat, escape="\\"),
                prod_exists,
            ),
        )
        .scalar()
        or 0
    )


@tracked_job("watchlist_fetch")
def watchlist_fetch(db: Session, run_id: int, *, start: str | None = None) -> dict:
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

    min_inception = datetime(2026, 5, 7)
    explicit_start = max(to_utc_naive(start), min_inception) if start else None
    total_imported = 0
    for row in keywords:
        kw_id, keyword, last_fetched_at = row.id, row.keyword, row.last_fetched_at
        if explicit_start is not None:
            pub_start = explicit_start
            incremental = False
        else:
            pub_start = _watchlist_pub_start(last_fetched_at)
            incremental = last_fetched_at is not None
        update_progress(db, run_id,
            f"Fetching keyword: {keyword} (from {pub_start.strftime('%Y-%m-%d')})")
        imported = 0
        try:
            cves = asyncio.run(_fetch_keyword(keyword, pub_start, incremental=incremental))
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

            total_cached = _cached_keyword_count(db, keyword) if incremental else max(imported, _cached_keyword_count(db, keyword))
            db.query(UserWatchlistKeyword).filter(
                UserWatchlistKeyword.keyword == keyword
            ).update({
                "last_fetched_at": datetime.now(timezone.utc).replace(tzinfo=None),
                "fetched_count": total_cached,
            })
            db.commit()
            total_imported += imported
            logger.info(f"watchlist_fetch: '{keyword}' → {imported} CVEs ({'incremental' if incremental else 'full'})")
        except Exception as e:
            logger.error(f"watchlist_fetch: failed for '{keyword}' — {e}")
            db.rollback()

    return {"items_processed": total_imported, "keywords": len(keywords)}
