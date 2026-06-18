"""Fetch CISA's Known Exploited Vulnerabilities catalog and mark matching CVEs.

CISA publishes the KEV catalog as a single JSON file refreshed daily.
Endpoint is configurable via system_config (`nvd.kev_feed_url`) — though we
seed a default since this is a CISA URL, not NVD.
"""
from __future__ import annotations

import asyncio

import httpx
from loguru import logger
from sqlalchemy.orm import Session

from app.services._http import is_dns_failure
from app.services.config_service import config
from app.services.cve_ingest import mark_kev


_DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_RETRY_ATTEMPTS = 3
_RETRY_BACKOFF = 5.0


async def refresh_kev_flags(db: Session) -> int:
    url = config.get("kev.feed_url", _DEFAULT_KEV_URL)
    timeout = float(config.get("nvd.request_timeout_seconds", 30))

    last_exc: Exception | None = None
    async with httpx.AsyncClient() as client:
        for attempt in range(_RETRY_ATTEMPTS):
            try:
                r = await client.get(url, timeout=timeout)
                r.raise_for_status()
                data = r.json()
                break
            except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError) as e:
                last_exc = e
                if is_dns_failure(e):
                    raise RuntimeError(
                        f"KEV fetch failed — DNS resolution error for {url!r}. "
                        f"Check container network / upstream DNS."
                    ) from e
                wait = _RETRY_BACKOFF * (2 ** attempt)
                logger.warning(f"kev_client: attempt {attempt + 1} failed ({e}); retrying in {wait:.0f}s")
                await asyncio.sleep(wait)
        else:
            raise RuntimeError(f"KEV fetch failed after {_RETRY_ATTEMPTS} attempts: {last_exc}")

    vulns = data.get("vulnerabilities") or []
    cve_ids = [v["cveID"] for v in vulns if v.get("cveID")]
    count = mark_kev(cve_ids, db)
    db.commit()
    logger.info(f"KEV refresh: {len(cve_ids)} entries from CISA, {count} matches in cve_cache")
    return count
