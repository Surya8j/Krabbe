"""Refresh is_kev flags from CISA KEV catalog."""
from __future__ import annotations

import asyncio

from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job
from app.services.kev_client import refresh_kev_flags


@tracked_job("kev_refresh")
def kev_refresh(db: Session, run_id: int) -> dict:
    count = asyncio.run(refresh_kev_flags(db))
    return {"items_processed": count}
