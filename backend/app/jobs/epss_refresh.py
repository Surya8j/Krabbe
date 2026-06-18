"""Refresh EPSS scores for all CVEs in cache from FIRST.org API."""
from __future__ import annotations

import asyncio
from datetime import date

from sqlalchemy import update as sa_update
from sqlalchemy.orm import Session
from loguru import logger

from app.jobs.tracked import tracked_job, update_progress
from app.models import CVECache
from app.services.epss_client import fetch_epss_scores


@tracked_job("epss_refresh")
def epss_refresh(db: Session, run_id: int) -> dict:
    cve_ids = [r[0] for r in db.query(CVECache.cve_id)
               .filter(CVECache.is_rejected == False)  # noqa: E712
               .yield_per(5000)]
    if not cve_ids:
        return {"items_processed": 0}

    update_progress(db, run_id, f"Fetching EPSS scores for {len(cve_ids)} CVEs...")
    scores = asyncio.run(fetch_epss_scores(cve_ids))

    mappings = []
    for cve_id, s in scores.items():
        epss_date = None
        if s["date"]:
            try:
                epss_date = date.fromisoformat(s["date"])
            except ValueError:
                pass
        mappings.append({
            "cve_id":          cve_id,
            "epss_score":      round(s["score"], 4),
            "epss_percentile": round(s["percentile"], 4),
            "epss_date":       epss_date,
        })

    CHUNK = 500
    for i in range(0, len(mappings), CHUNK):
        db.execute(sa_update(CVECache), mappings[i : i + CHUNK])
        db.commit()

    updated = len(mappings)
    logger.info(f"epss_refresh: updated {updated} EPSS scores")
    return {"items_processed": updated}
