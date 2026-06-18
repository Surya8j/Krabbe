"""HTTP client for the GitHub Advisory Database (GHSA) REST API.

Uses optional github.api_token for higher rate limits (5000/hr vs 60/hr).
Paginates through reviewed advisories published within the configured window.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
from typing import AsyncIterator, Callable

import httpx
from loguru import logger

from app.services.config_service import config

_DEFAULT_URL = "https://api.github.com/advisories"
_MAX_PAGES = 2000  # hard ceiling: 200 000 advisories max per run


def _parse_next_link(link_header: str | None) -> str | None:
    """Extract the ``rel="next"`` URL from a GitHub Link header.

    GitHub's ``/advisories`` endpoint uses cursor-based pagination (the
    ``page=N`` param is silently ignored) — the cursor lives in the
    ``Link: <url>; rel="next", <url>; rel="last"`` response header. We
    must follow that URL verbatim; constructing our own ``?after=...``
    misses the opaque cursor the server expects.
    """
    if not link_header:
        return None
    for part in link_header.split(","):
        section = part.strip()
        if not section.startswith("<"):
            continue
        try:
            url_part, *rels = section.split(";")
        except ValueError:
            continue
        url = url_part.strip().lstrip("<").rstrip(">").strip()
        for rel in rels:
            if rel.strip() == 'rel="next"':
                return url
    return None


async def iter_advisories(
    published_after: datetime | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> AsyncIterator[dict]:
    """Yield raw advisory dicts from the GitHub Advisory API."""
    token = (config.get("github.api_token", "") or "").strip()
    base_url = (config.get("github.api_url", _DEFAULT_URL) or _DEFAULT_URL).strip()

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # Sort newest-first. Pass published filter server-side to avoid paging through
    # all 100k+ historical advisories — client-side cutoff remains as a safety net.
    initial_params: dict = {
        "per_page": 100, "type": "reviewed",
        "sort": "published", "direction": "desc",
    }
    if published_after:
        initial_params["published"] = f">={published_after.date().isoformat()}"

    next_url: str | None = base_url
    next_params: dict | None = initial_params
    pages = 0
    async with httpx.AsyncClient(timeout=30.0) as client:
        while next_url and pages < _MAX_PAGES:
            pages += 1
            try:
                r = await client.get(next_url, headers=headers, params=next_params)
                if r.status_code == 429:
                    retry_after = int(r.headers.get("Retry-After", 60))
                    logger.warning(f"github_client: rate limited, sleeping {retry_after}s")
                    await asyncio.sleep(retry_after)
                    continue
                r.raise_for_status()
            except httpx.HTTPStatusError as e:
                logger.error(f"github_client: HTTP error {e}")
                break
            except (httpx.TimeoutException, httpx.NetworkError) as e:
                from app.services._http import is_dns_failure
                if is_dns_failure(e):
                    raise RuntimeError(
                        f"GitHub Advisory fetch failed — DNS resolution error "
                        f"for {base_url!r}. Check container network / upstream DNS."
                    ) from e
                logger.error(f"github_client: network error {e}")
                break

            try:
                data = r.json()
            except Exception as e:
                logger.error(f"github_client: failed to parse JSON on page {pages}: {e}")
                break

            if not data:
                break

            # Client-side date cutoff is a safety net in case the API
            # filter ever drifts; primary stop is "all items on this page
            # are older than published_after".
            found_dated = False
            all_older = True

            for item in data:
                if published_after:
                    pub = item.get("published_at", "")
                    try:
                        item_dt = datetime.fromisoformat(
                            pub.replace("Z", "+00:00")
                        ).replace(tzinfo=None)
                    except (ValueError, AttributeError, TypeError):
                        continue
                    found_dated = True
                    if item_dt < published_after:
                        continue
                    all_older = False
                    yield item
                else:
                    all_older = False
                    yield item

            if found_dated and all_older:
                break

            if is_cancelled and is_cancelled():
                logger.info("github_client: cancellation signalled, stopping fetch")
                break

            # Follow the server-provided next cursor verbatim. Once we
            # switch to the Link URL, ``next_params`` is None — the URL
            # already carries the per_page / filter / cursor query string.
            next_url = _parse_next_link(r.headers.get("Link"))
            next_params = None

            if not token:
                await asyncio.sleep(1.2)

        if pages >= _MAX_PAGES:
            logger.warning(f"github_client: hit max page limit ({_MAX_PAGES}), stopping")
