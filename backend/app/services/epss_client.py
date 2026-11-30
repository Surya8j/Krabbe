"""EPSS score fetcher — FIRST.org public API, no auth required.

Fetches exploit-probability scores for CVE IDs in batches of 100.
Scores update daily; 1000 req/min rate limit (well within our usage).
"""
from __future__ import annotations

import asyncio
from typing import Iterator

import httpx
from loguru import logger

from app.services._http import is_dns_failure

_EPSS_URL = "https://api.first.org/data/v1/epss"
_BATCH = 100  # URL length limit: percent-encoded commas make 500 hit HTTP 414
_TIMEOUT = 30
_RETRY_ATTEMPTS = 3
_RETRY_BACKOFF = 5.0


def _chunks(lst: list, n: int) -> Iterator[list]:
    for i in range(0, len(lst), n):
        yield lst[i : i + n]


async def fetch_epss_scores(cve_ids: list[str]) -> dict[str, dict]:
    """Return {cve_id: {score, percentile, date}} for all found CVEs."""
    if not cve_ids:
        return {}

    results: dict[str, dict] = {}
    total_batches = 0
    failed_batches = 0
    last_batch_exc: Exception | None = None
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        for batch in _chunks(cve_ids, _BATCH):
            total_batches += 1
            params = {"cve": ",".join(batch), "limit": len(batch)}
            last_exc: Exception | None = None
            for attempt in range(_RETRY_ATTEMPTS):
                try:
                    r = await client.get(_EPSS_URL, params=params)
                    r.raise_for_status()
                    data = r.json()
                    for item in data.get("data", []):
                        cve = item.get("cve")
                        if cve:
                            results[cve] = {
                                "score":      float(item["epss"]),
                                "percentile": float(item["percentile"]),
                                "date":       item.get("date"),
                            }
                    last_exc = None
                    break
                except Exception as e:
                    last_exc = e
                    if is_dns_failure(e):
                        # Whole-batch DNS error means every subsequent batch
                        # will fail too — give up early with a clear message.
                        raise RuntimeError(
                            f"EPSS fetch failed — DNS resolution error for {_EPSS_URL!r}. "
                            f"Check container network / upstream DNS."
                        ) from e
                    wait = _RETRY_BACKOFF * (2 ** attempt)
                    logger.warning(f"epss_client: batch attempt {attempt + 1} failed ({e}); retrying in {wait:.0f}s")
                    await asyncio.sleep(wait)
            if last_exc is not None:
                failed_batches += 1
                last_batch_exc = last_exc
                logger.error(f"epss_client: batch failed after {_RETRY_ATTEMPTS} attempts — {last_exc}")

    if total_batches > 0 and failed_batches == total_batches:
        raise RuntimeError(f"All {total_batches} EPSS batch requests failed: {last_batch_exc}")

    logger.info(f"epss_client: fetched scores for {len(results)}/{len(cve_ids)} CVEs")
    return results
