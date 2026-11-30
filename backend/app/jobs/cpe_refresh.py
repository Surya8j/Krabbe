"""Refresh the deduped cpe_lookup table from NVD."""
from __future__ import annotations

import asyncio

from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job, update_progress
from app.services.cpe_ingest import refresh_cpe_lookup


@tracked_job("cpe_refresh")
def cpe_refresh(db: Session, run_id: int, *, full: bool = False) -> dict:
    from app.models import CPELookup

    if not full and db.query(CPELookup.vendor).limit(1).first() is None:
        full = True

    def progress(msg: str):
        update_progress(db, run_id, msg)

    written = asyncio.run(refresh_cpe_lookup(db, full=full, on_progress=progress))
    return {"items_processed": written, "full": full}
