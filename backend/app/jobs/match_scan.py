"""Run the matcher across all active assets."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job, update_progress
from app.services.matcher import scan_all_assets


@tracked_job("match_scan")
def match_scan(db: Session, run_id: int) -> dict:
    def progress(msg: str):
        update_progress(db, run_id, msg)

    result = scan_all_assets(db, on_progress=progress)
    return {"items_processed": result["matches_inserted"],
            "assets_scanned": result["assets_scanned"]}
