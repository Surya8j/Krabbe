"""Refresh the deduped cpe_lookup table from NVD.

NVD's CPE dictionary has ~1.5M version-level entries but only ~100k unique
(vendor, product) pairs. We dedupe at ingest time to keep the lookup table
tiny (~40MB on disk) and fast.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session
from loguru import logger

from app.services.cpe_service import cpe_prefix_from_full, parse_cpe_prefix, upsert_many
from app.services.nvd_client import iter_cpe_dictionary


async def refresh_cpe_lookup(db: Session, *, full: bool = False, on_progress=None) -> int:
    """Walk the CPE API, dedupe by (vendor, product), upsert into cpe_lookup.

    `full=True` rebuilds from scratch. Default is incremental (last 7 days of
    modifications) — sufficient since the dictionary changes slowly.
    """
    last_mod_start = None
    last_mod_end = None
    if not full:
        last_mod_end = datetime.now(timezone.utc)
        last_mod_start = last_mod_end - timedelta(days=7)

    seen: dict[tuple[str, str], dict[str, Any]] = {}
    total_seen = 0

    async for cpe in iter_cpe_dictionary(
        last_mod_start=last_mod_start, last_mod_end=last_mod_end, on_progress=on_progress
    ):
        total_seen += 1
        cpe_name: str = cpe.get("cpeName", "")
        if cpe.get("deprecated"):
            continue
        prefix = cpe_prefix_from_full(cpe_name)
        if not prefix:
            continue
        vp = parse_cpe_prefix(prefix)
        if not vp:
            continue
        vendor, product = vp
        key = (vendor, product)
        title = next(
            (t.get("title") for t in cpe.get("titles", []) if t.get("lang") == "en"),
            None,
        )
        existing = seen.get(key)
        if existing is None:
            seen[key] = {
                "vendor": vendor,
                "product": product,
                "cpe_prefix": prefix,
                "titles": [title] if title else [],
            }
        elif title and title not in existing["titles"]:
            existing["titles"].append(title)

    written = 0
    if seen:
        written = upsert_many(seen.values(), db)
        db.commit()

    logger.info(f"CPE refresh: {total_seen} CPEs scanned, {written} (vendor,product) pairs upserted")
    return written
