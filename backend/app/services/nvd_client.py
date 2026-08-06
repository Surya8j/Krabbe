"""HTTP client for the NVD APIs.

All endpoints, rate limits, timeouts, and retry behavior are read from the
admin config (system_config table) on every request — no values are hardcoded.

NVD specifics handled here:
- API key is sent in the `apiKey` HTTP header (not a query param).
- Rate limit windows are 30 seconds; we sleep between requests to stay below.
- No `Retry-After` header is provided on rate-limit; we time-based-back-off.
- Date params are URL-encoded ISO-8601 (`:` → `%3A`); httpx handles encoding.
"""
from __future__ import annotations

import asyncio
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator

import httpx
from loguru import logger

from app.services._http import is_dns_failure
from app.services.config_service import config


class _RateLimiter:
    """Rolling-window limiter. Sleeps to stay under N requests per `window` seconds."""

    def __init__(self, window_seconds: int = 30) -> None:
        self._window = window_seconds
        self._timestamps: deque[float] = deque()

    async def acquire(self, max_requests: int) -> None:
        now = time.monotonic()
        cutoff = now - self._window
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= max_requests:
            wait = self._window - (now - self._timestamps[0]) + 0.05
            logger.debug(f"NVD rate limit: sleeping {wait:.1f}s")
            await asyncio.sleep(max(wait, 0))
            now = time.monotonic()
            cutoff = now - self._window
            while self._timestamps and self._timestamps[0] < cutoff:
                self._timestamps.popleft()
        self._timestamps.append(time.monotonic())


_limiter = _RateLimiter()


def _api_key() -> str:
    return config.get("nvd.api_key", "") or ""


def _max_per_window() -> int:
    if _api_key():
        return int(config.get("nvd.rate_limit_per_30s_with_key", 50))
    return int(config.get("nvd.rate_limit_per_30s_no_key", 5))


def _request_timeout() -> float:
    return float(config.get("nvd.request_timeout_seconds", 30))


def _retry_attempts() -> int:
    return int(config.get("nvd.retry_attempts", 3))


def _retry_backoff() -> float:
    return float(config.get("nvd.retry_backoff_seconds", 6))


async def _request(client: httpx.AsyncClient, url: str, params: dict) -> dict[str, Any]:
    """Single NVD request with rate-limiting + retry."""
    headers = {}
    if _api_key():
        headers["apiKey"] = _api_key()

    last_exc: Exception | None = None
    last_status: int | None = None
    attempts = _retry_attempts()
    for attempt in range(attempts):
        await _limiter.acquire(_max_per_window())
        try:
            timeout = _request_timeout()
            # httpx's own `timeout=` is a *per-read* timeout: it resets on
            # every chunk received, so a response NVD trickles out slowly
            # enough to never go quiet for a full `timeout` window can run
            # far longer than intended without httpx ever raising anything —
            # observed in practice as a request hanging for 20+ minutes with
            # an established connection and near-zero CPU use, no exception,
            # no retry. asyncio.wait_for enforces a hard wall-clock deadline
            # regardless of how the underlying I/O behaves, closing that gap.
            r = await asyncio.wait_for(
                client.get(url, params=params, headers=headers, timeout=timeout),
                timeout=timeout,
            )
            if r.status_code == 200:
                return r.json()
            if r.status_code in (403, 429, 500, 503):
                last_status = r.status_code
                wait = _retry_backoff() * (2 ** attempt)
                logger.warning(
                    f"NVD {r.status_code} on attempt {attempt + 1}; sleeping {wait:.0f}s"
                )
                await asyncio.sleep(wait)
                continue
            r.raise_for_status()
        except (httpx.TimeoutException, httpx.NetworkError,
                httpx.RemoteProtocolError, asyncio.TimeoutError) as e:
            last_exc = e
            # DNS failures won't resolve in 6-12 s — fail fast so jobs surface
            # the underlying "network broken" diagnosis instead of grinding
            # through retries.
            if is_dns_failure(e):
                raise RuntimeError(
                    f"NVD request failed — DNS resolution error for {url!r}. "
                    f"Check container network / upstream DNS."
                ) from e
            wait = _retry_backoff() * (2 ** attempt)
            logger.warning(f"NVD {type(e).__name__} on attempt {attempt + 1}; sleeping {wait:.0f}s")
            await asyncio.sleep(wait)
    detail = f"HTTP {last_status}" if last_status else repr(last_exc)
    raise RuntimeError(f"NVD request failed after {attempts} attempts: {detail}")


def _iso(dt: datetime) -> str:
    """NVD expects extended ISO-8601 with seconds precision."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


async def _paginate(
    client: httpx.AsyncClient,
    url: str,
    params: dict[str, Any],
    *,
    container_key: str,
    item_key: str | None = None,
    on_progress=None,
) -> AsyncIterator[dict[str, Any]]:
    """Walk an NVD paginated endpoint and yield items.

    ``container_key`` is the key in the response containing the list of
    items (e.g. ``"vulnerabilities"`` or ``"products"``). ``item_key`` is the
    optional inner key to unwrap each item (e.g. ``"cve"`` or ``"cpe"``) —
    set ``None`` to yield the container element verbatim.

    Mutates ``params['startIndex']`` to advance — callers should not reuse the
    dict between iterations of an outer loop unless they reset it.
    """
    page_size = int(params.get("resultsPerPage", 0)) or None
    params.setdefault("startIndex", 0)
    while True:
        data = await _request(client, url, params)
        for entry in data.get(container_key, []):
            if item_key is not None:
                obj = entry.get(item_key)
                if obj:
                    yield obj
            else:
                yield entry
        total = data.get("totalResults", 0)
        step = page_size or int(params.get("resultsPerPage", 0)) or len(data.get(container_key, []))
        if not step:
            return  # defensive: avoid infinite loop on degenerate response
        params["startIndex"] += step
        if on_progress:
            on_progress(f"{container_key}: {min(params['startIndex'], total)} / {total}")
        if params["startIndex"] >= total:
            return


# ---------- public iterators ----------


async def iter_cves_by_modified_window(
    start: datetime,
    end: datetime,
    *,
    kev_only: bool = False,
) -> AsyncIterator[dict[str, Any]]:
    """Yield raw `cve` objects modified between `start` and `end`.

    NVD limits each query to a 120-day window. Caller chunks longer ranges.

    Severity and noRejected filters are intentionally omitted:
    - cvssV3Severity filters to an *exact* severity, not a minimum threshold,
      so using it would silently drop higher-severity CVEs.
    - noRejected="" combined with cvssV3Severity causes NVD to return
      totalResults > 0 but an empty vulnerabilities array (NVD API bug).
    Rejected CVEs are handled in upsert_cve via the is_rejected flag.
    """
    url = config.get("nvd.cve_api_url")
    page_size = int(config.get("nvd.results_per_page", 2000))

    params: dict[str, Any] = {
        "lastModStartDate": _iso(start),
        "lastModEndDate": _iso(end),
        "resultsPerPage": page_size,
        "startIndex": 0,
    }
    if kev_only:
        params["hasKev"] = ""

    async with httpx.AsyncClient() as client:
        async for cve in _paginate(client, url, params,
                                   container_key="vulnerabilities", item_key="cve"):
            yield cve


async def iter_cves_chunked(
    start: datetime,
    end: datetime,
    *,
    kev_only: bool = False,
    on_progress=None,
) -> AsyncIterator[dict[str, Any]]:
    """Walk an arbitrarily large date range by chunking into 120-day windows."""
    max_days = int(config.get("nvd.max_date_window_days", 120))
    chunk = timedelta(days=max_days)
    cursor = start
    while cursor < end:
        chunk_end = min(cursor + chunk, end)
        if on_progress:
            on_progress(f"Fetching {cursor.date()} → {chunk_end.date()}")
        async for cve in iter_cves_by_modified_window(cursor, chunk_end, kev_only=kev_only):
            yield cve
        cursor = chunk_end


async def iter_cves_by_keyword(
    keyword: str,
    *,
    pub_start: datetime | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Yield CVEs from NVD matching a keyword search, chunked into 120-day windows."""
    url = config.get("nvd.cve_api_url")
    page_size = int(config.get("nvd.results_per_page", 2000))
    max_days = int(config.get("nvd.max_date_window_days", 120))

    if pub_start is None:
        raw = config.get("nvd.historical_start_date", "2020-01-01")
        pub_start = datetime.fromisoformat(str(raw).strip('"'))

    pub_end = datetime.now(timezone.utc).replace(tzinfo=None)
    chunk = timedelta(days=max_days)
    cursor = pub_start

    async with httpx.AsyncClient() as client:
        while cursor < pub_end:
            chunk_end = min(cursor + chunk, pub_end)
            params: dict[str, Any] = {
                "keywordSearch": keyword,
                "pubStartDate": _iso(cursor),
                "pubEndDate": _iso(chunk_end),
                "resultsPerPage": page_size,
                "startIndex": 0,
            }
            async for cve in _paginate(client, url, params,
                                       container_key="vulnerabilities", item_key="cve"):
                yield cve
            cursor = chunk_end


async def iter_cves_by_cpe(
    cpe_name: str,
) -> AsyncIterator[dict[str, Any]]:
    """Yield all CVEs from NVD that match a CPE name (e.g. cpe:2.3:a:wazuh:wazuh:*:...)."""
    url = config.get("nvd.cve_api_url")
    page_size = int(config.get("nvd.results_per_page", 2000))

    params: dict[str, Any] = {
        "cpeName": cpe_name,
        "resultsPerPage": page_size,
        "startIndex": 0,
    }

    async with httpx.AsyncClient() as client:
        async for cve in _paginate(client, url, params,
                                   container_key="vulnerabilities", item_key="cve"):
            yield cve


async def iter_cpe_dictionary(
    *,
    last_mod_start: datetime | None = None,
    last_mod_end: datetime | None = None,
    on_progress=None,
) -> AsyncIterator[dict[str, Any]]:
    """Walk the CPE dictionary. Pass `last_mod_start` for incremental refresh."""
    url = config.get("nvd.cpe_api_url")
    page_size = int(config.get("nvd.cpe_results_per_page", 10000))

    params: dict[str, Any] = {"resultsPerPage": page_size, "startIndex": 0}
    if last_mod_start and last_mod_end:
        params["lastModStartDate"] = _iso(last_mod_start)
        params["lastModEndDate"] = _iso(last_mod_end)

    async with httpx.AsyncClient() as client:
        async for cpe in _paginate(client, url, params,
                                   container_key="products", item_key="cpe",
                                   on_progress=on_progress):
            yield cpe
