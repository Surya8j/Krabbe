"""Probe one raw GHSA API response to see what's actually returned.

Prints the request URL, response status, first item's keys/fields,
and the published_at of the first 5 items. Read-only.
"""
from __future__ import annotations

import asyncio
import httpx

from app.services.config_service import config


async def main() -> None:
    token = (config.get("github.api_token", "") or "").strip()
    base = (config.get("github.api_url", "https://api.github.com/advisories") or "").strip()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params = {
        "per_page": 10,
        "type": "reviewed",
        "sort": "published",
        "direction": "desc",
        "published": ">=2026-06-05",
        "page": 1,
    }
    async with httpx.AsyncClient(timeout=30.0) as c:
        r = await c.get(base, headers=headers, params=params)
        print(f"URL: {r.url}")
        print(f"Status: {r.status_code}")
        print(f"X-RateLimit-Remaining: {r.headers.get('X-RateLimit-Remaining')}")
        print(f"Link header: {r.headers.get('Link')!r}")
        data = r.json()
        print(f"Items in page: {len(data)}")
        if data:
            print(f"\nFirst item keys: {sorted(data[0].keys())}")
            print(f"\nFirst 5 items (published_at):")
            for i, item in enumerate(data[:5]):
                print(f"  {i+1}. ghsa_id={item.get('ghsa_id')} published_at={item.get('published_at')!r}")

    # Check page 50 — if filter is respected, we should be at older items
    # in the 7d window. If filter is ignored, we'll be on very old items.
    params["page"] = 50
    async with httpx.AsyncClient(timeout=30.0) as c:
        r2 = await c.get(base, headers=headers, params=params)
        print(f"\n--- Same query, page 50 ---")
        print(f"URL: {r2.url}")
        d2 = r2.json()
        print(f"Items: {len(d2)}")
        for i, item in enumerate(d2[:5]):
            print(f"  {i+1}. ghsa_id={item.get('ghsa_id')} published_at={item.get('published_at')!r}")

    # Try the canonical search-syntax range form
    params["page"] = 1
    params["published"] = "2026-06-05..2026-06-12"
    async with httpx.AsyncClient(timeout=30.0) as c:
        r3 = await c.get(base, headers=headers, params=params)
        print(f"\n--- With range form 2026-06-05..2026-06-12 ---")
        print(f"URL: {r3.url}")
        d3 = r3.json()
        print(f"Items: {len(d3)}")
        for i, item in enumerate(d3[:5]):
            print(f"  {i+1}. ghsa_id={item.get('ghsa_id')} published_at={item.get('published_at')!r}")


if __name__ == "__main__":
    asyncio.run(main())
