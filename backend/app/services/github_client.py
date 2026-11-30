"""HTTP client for GitHub Global & Repository Security Advisories REST APIs.

Uses optional github.api_token for higher rate limits (5000/hr vs 60/hr).
Fetches:
1. Global advisories (`/advisories`) — both `reviewed` and `unreviewed`, sorted by
   `updated` (or `published` for legacy callers) so late-promoted / newly-enriched
   advisories with older `published_at` dates are not missed.
2. Repository security advisories (`/repos/{owner}/{repo}/security-advisories`) —
   catches maintainer-published advisories (e.g. GHSA-v5w2-pqxj-6r94) that have
   not been promoted into GitHub's Global Advisory Database (`/advisories` -> 404).
"""
from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime
from typing import AsyncIterator, Callable, Iterable
from urllib.parse import urlparse

import httpx
from loguru import logger

from app.services.config_service import config

_DEFAULT_URL = "https://api.github.com/advisories"
_API_ROOT = "https://api.github.com"
_MAX_PAGES = 2000  # hard ceiling for reviewed advisories
_MAX_UNREVIEWED_PAGES = 500  # ceiling per run for unreviewed NVD mirror stream
_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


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


def _api_root_from_url(advisories_url: str) -> str:
    parsed = urlparse(advisories_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return _API_ROOT


def _build_headers(token: str) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _parse_iso_naive(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).replace(tzinfo=None)
    except (ValueError, AttributeError, TypeError):
        return None


async def _get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    params: dict | None = None,
    max_retries: int = 3,
    allow_statuses: tuple[int, ...] = (),
) -> httpx.Response:
    """Perform a GET request with rate-limit, 5xx, and transient network retries."""
    for attempt in range(max_retries + 1):
        try:
            r = await client.get(url, headers=headers, params=params)
            is_rate_limit_403 = (
                r.status_code == 403
                and (
                    r.headers.get("X-RateLimit-Remaining") == "0"
                    or "Retry-After" in r.headers
                )
            )
            if r.status_code == 429 or is_rate_limit_403:
                if attempt >= max_retries:
                    r.raise_for_status()
                if "Retry-After" in r.headers:
                    retry_after = max(1, int(r.headers["Retry-After"]))
                elif r.headers.get("X-RateLimit-Reset"):
                    reset_ts = int(r.headers["X-RateLimit-Reset"])
                    retry_after = max(1, min(65, int(reset_ts - time.time()) + 1))
                else:
                    retry_after = 60
                logger.warning(
                    f"github_client: rate limited ({r.status_code}), sleeping {retry_after}s "
                    f"(retry {attempt + 1}/{max_retries})"
                )
                await asyncio.sleep(retry_after)
                continue
            if r.status_code in allow_statuses:
                return r
            if r.status_code in (500, 502, 503, 504):
                if attempt >= max_retries:
                    r.raise_for_status()
                wait = 5 * (2 ** attempt)
                logger.warning(
                    f"github_client: HTTP {r.status_code}, retrying in {wait}s "
                    f"(retry {attempt + 1}/{max_retries})"
                )
                await asyncio.sleep(wait)
                continue
            r.raise_for_status()
            return r
        except httpx.HTTPStatusError as e:
            logger.error(f"github_client: HTTP error {e.response.status_code} for {url}")
            raise RuntimeError(f"GitHub Advisory fetch failed with HTTP {e.response.status_code}") from None
        except (httpx.TimeoutException, httpx.NetworkError) as e:
            from app.services._http import is_dns_failure
            if is_dns_failure(e):
                raise RuntimeError(
                    f"GitHub Advisory fetch failed — DNS resolution error "
                    f"for {url!r}. Check container network / upstream DNS."
                ) from None
            if attempt < max_retries:
                wait = 5 * (2 ** attempt)
                logger.warning(
                    f"github_client: network error {e}, retrying in {wait}s "
                    f"(retry {attempt + 1}/{max_retries})"
                )
                await asyncio.sleep(wait)
                continue
            logger.error(f"github_client: network error {e}")
            raise RuntimeError(f"GitHub Advisory fetch network error: {e}") from None
    raise RuntimeError("GitHub Advisory fetch exhausted retries")


async def iter_advisories(
    published_after: datetime | None = None,
    *,
    updated_after: datetime | None = None,
    types: tuple[str, ...] = ("reviewed", "unreviewed"),
    is_cancelled: Callable[[], bool] | None = None,
) -> AsyncIterator[dict]:
    """Yield raw advisory dicts from the GitHub Global Advisory API.

    When ``updated_after`` is supplied, paginates by ``sort=updated`` so
    advisories published months earlier (e.g. Aug 31) that were only reviewed
    or enriched recently are still captured. Falls back to ``published_after``
    when ``updated_after`` is omitted.
    """
    token = (config.get("github.api_token", "") or "").strip()
    base_url = (config.get("github.api_url", _DEFAULT_URL) or _DEFAULT_URL).strip()
    headers = _build_headers(token)

    use_updated = updated_after is not None
    cutoff_dt = updated_after if use_updated else published_after
    sort_field = "updated" if use_updated else "published"
    ts_key = "updated_at" if use_updated else "published_at"

    # Without a token (60 req/hr), restrict to reviewed to preserve rate limit.
    effective_types = types if token else ("reviewed",)

    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        for adv_type in effective_types:
            initial_params: dict = {
                "per_page": 100,
                "type": adv_type,
                "sort": sort_field,
                "direction": "desc",
            }
            if cutoff_dt:
                initial_params[sort_field] = f">={cutoff_dt.date().isoformat()}"

            max_pages = _MAX_UNREVIEWED_PAGES if adv_type == "unreviewed" else _MAX_PAGES
            next_url: str | None = base_url
            next_params: dict | None = initial_params
            pages = 0

            while next_url and pages < max_pages:
                pages += 1
                r = await _get_with_retry(client, next_url, headers=headers, params=next_params)

                try:
                    data = r.json()
                except ValueError as e:
                    logger.error(f"github_client: failed to parse JSON on page {pages} ({adv_type}): {e}")
                    break

                if not data:
                    break

                found_dated = False
                all_older = True

                for item in data:
                    if cutoff_dt:
                        item_dt = _parse_iso_naive(item.get(ts_key)) or _parse_iso_naive(item.get("published_at"))
                        if item_dt is None:
                            continue
                        found_dated = True
                        if item_dt < cutoff_dt:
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
                    return

                next_url = _parse_next_link(r.headers.get("Link"))
                next_params = None

                if not token:
                    await asyncio.sleep(1.2)

            if pages >= max_pages:
                logger.warning(f"github_client: hit max page limit ({max_pages}) for type={adv_type}, stopping")


def extract_explicit_repo_slug(keyword: str) -> str | None:
    """If ``keyword`` is already ``owner/repo`` or a ``github.com/owner/repo`` URL/path, return ``owner/repo``."""
    kw = keyword.strip().strip("/")
    low = kw.lower()
    if "github.com/" in low:
        idx = low.index("github.com/") + len("github.com/")
        parts = [p for p in kw[idx:].split("/") if p]
        if len(parts) >= 2:
            slug = f"{parts[0]}/{parts[1]}".lower()
            if _SLUG_RE.match(slug):
                return slug
    if _SLUG_RE.match(kw):
        return kw.lower()
    return None


async def resolve_keyword_repos(
    keywords: Iterable[str],
    cached_map: dict[str, list[str]] | None = None,
    *,
    is_cancelled: Callable[[], bool] | None = None,
) -> dict[str, list[str]]:
    """Resolve watchlist keywords to GitHub ``owner/repo`` slugs using cache + GitHub Repo Search."""
    token = (config.get("github.api_token", "") or "").strip()
    base_url = (config.get("github.api_url", _DEFAULT_URL) or _DEFAULT_URL).strip()
    api_root = _api_root_from_url(base_url)
    headers = _build_headers(token)

    resolved: dict[str, list[str]] = {k.lower(): list(v) for k, v in (cached_map or {}).items()}
    uncached: list[str] = []

    for raw_kw in keywords:
        kw = (raw_kw or "").strip().lower()
        if not kw:
            continue
        explicit = extract_explicit_repo_slug(kw)
        if explicit:
            resolved[kw] = [explicit]
            continue
        if kw not in resolved:
            uncached.append(kw)

    if not uncached:
        return resolved

    # Without a token, GitHub Search API allows only 10 req/min; cap uncached lookups per run.
    batch = uncached if token else uncached[:5]
    search_url = f"{api_root}/search/repositories"

    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        for idx, kw in enumerate(batch):
            if is_cancelled and is_cancelled():
                break
            try:
                r = await _get_with_retry(
                    client,
                    search_url,
                    headers=headers,
                    params={"q": f"{kw} in:name", "sort": "stars", "order": "desc", "per_page": 5},
                    allow_statuses=(403, 404, 422),
                )
                if r.status_code != 200:
                    logger.debug(f"github_client: repo search skipped for {kw!r} (HTTP {r.status_code})")
                    continue
                items = (r.json() or {}).get("items") or []
                matches: list[str] = []
                kw_tokens = [t for t in re.split(r"[\s/_-]+", kw) if t]
                for repo_obj in items:
                    full_name = (repo_obj.get("full_name") or "").strip().lower()
                    if not full_name or not _SLUG_RE.match(full_name):
                        continue
                    owner, repo_name = full_name.split("/", 1)
                    if (
                        kw == repo_name
                        or kw == owner
                        or kw in full_name
                        or (kw_tokens and all(t in full_name for t in kw_tokens))
                    ):
                        matches.append(full_name)
                    if len(matches) >= 2:
                        break
                resolved[kw] = matches
            except Exception as e:
                logger.warning(f"github_client: repo search error for {kw!r} — {e}")

            # GitHub Search API limit is 30 req/min authenticated; pace large initial backfills.
            if idx + 1 < len(batch) and (not token or len(batch) > 20):
                await asyncio.sleep(2.1 if token else 6.0)

    return resolved


async def iter_repo_advisories(
    repos: Iterable[str],
    *,
    updated_after: datetime | None = None,
    previously_synced_repos: set[str] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> AsyncIterator[dict]:
    """Yield published Repository Security Advisories for each ``owner/repo``.

    Repository Security Advisories (`/repos/{owner}/{repo}/security-advisories`)
    capture advisories published directly on a repository even when GitHub has
    not promoted them into the Global Advisory Database (`/advisories` -> 404).

    For newly-discovered repos (not in ``previously_synced_repos``), page 1
    (up to 100 advisories) is yielded without a date cutoff so older advisories
    like GHSA-v5w2-pqxj-6r94 are backfilled immediately.
    """
    token = (config.get("github.api_token", "") or "").strip()
    base_url = (config.get("github.api_url", _DEFAULT_URL) or _DEFAULT_URL).strip()
    api_root = _api_root_from_url(base_url)
    headers = _build_headers(token)
    synced = {r.lower() for r in (previously_synced_repos or set())}

    unique_repos: list[str] = []
    seen: set[str] = set()
    for r_slug in repos:
        slug = (r_slug or "").strip().lower()
        if slug and _SLUG_RE.match(slug) and slug not in seen:
            seen.add(slug)
            unique_repos.append(slug)

    if not unique_repos:
        return

    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        for slug in unique_repos:
            if is_cancelled and is_cancelled():
                return

            is_incremental_repo = slug in synced and updated_after is not None
            next_url: str | None = f"{api_root}/repos/{slug}/security-advisories"
            next_params: dict | None = {
                "state": "published",
                "sort": "updated",
                "direction": "desc",
                "per_page": 100,
            }
            pages = 0

            while next_url and pages < 10:
                pages += 1
                try:
                    r = await _get_with_retry(
                        client,
                        next_url,
                        headers=headers,
                        params=next_params,
                        allow_statuses=(403, 404, 410, 451),
                    )
                except Exception as e:
                    logger.warning(f"github_client: repo advisories failed for {slug} — {e}")
                    break

                if r.status_code != 200:
                    logger.debug(f"github_client: repo {slug} returned HTTP {r.status_code} for security-advisories")
                    break

                try:
                    data = r.json()
                except ValueError:
                    break

                if not isinstance(data, list) or not data:
                    break

                all_older = True
                found_dated = False
                apply_cutoff = is_incremental_repo or (pages > 1 and updated_after is not None)

                for item in data:
                    if not isinstance(item, dict):
                        continue
                    if apply_cutoff and updated_after is not None:
                        item_dt = _parse_iso_naive(item.get("updated_at")) or _parse_iso_naive(item.get("published_at"))
                        if item_dt is not None:
                            found_dated = True
                            if item_dt < updated_after:
                                continue
                    all_older = False
                    yield item

                if apply_cutoff and found_dated and all_older:
                    break

                next_url = _parse_next_link(r.headers.get("Link"))
                next_params = None
                if not token:
                    await asyncio.sleep(1.2)


async def fetch_specific_repo_advisories(
    targets: Iterable[tuple[str, str]],
    *,
    is_cancelled: Callable[[], bool] | None = None,
) -> AsyncIterator[dict]:
    """Fetch individual ``(owner/repo, ghsa_id)`` repository advisories (e.g. discovered via CVE refs)."""
    token = (config.get("github.api_token", "") or "").strip()
    base_url = (config.get("github.api_url", _DEFAULT_URL) or _DEFAULT_URL).strip()
    api_root = _api_root_from_url(base_url)
    headers = _build_headers(token)

    dedup: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for slug, ghsa_id in targets:
        key = (slug.strip().lower(), ghsa_id.strip())
        if _SLUG_RE.match(key[0]) and key[1].upper().startswith("GHSA-") and key not in seen:
            seen.add(key)
            dedup.append(key)

    if not dedup:
        return

    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        for slug, ghsa_id in dedup:
            if is_cancelled and is_cancelled():
                return
            url = f"{api_root}/repos/{slug}/security-advisories/{ghsa_id}"
            try:
                r = await _get_with_retry(
                    client,
                    url,
                    headers=headers,
                    allow_statuses=(403, 404, 410, 451),
                )
                if r.status_code == 200:
                    item = r.json()
                    if isinstance(item, dict) and item.get("ghsa_id"):
                        yield item
            except Exception as e:
                logger.warning(f"github_client: failed fetching {slug}/{ghsa_id} — {e}")
            if not token:
                await asyncio.sleep(1.2)
