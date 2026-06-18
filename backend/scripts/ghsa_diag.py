"""Diagnose why ghsa_fetch isn't picking advisories.

Fetches the configured GHSA window (overriding last_fetch_at) and reports:
  - total advisories returned by the API
  - which ones matched the watchlist and why
  - which ones were skipped, with their summaries + package names
  - keywords with zero matches across the entire fetched window

Run from /backend with:
    docker compose exec backend python -m scripts.ghsa_diag [--days N]

Default: 30 days. Read-only — does NOT touch ghsa_cache or last_fetch_at.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.jobs.ghsa_fetch import _load_keywords, _matches_keywords
from app.services.github_client import iter_advisories


def _match_reason(advisory: dict, keywords: list[str]) -> list[str]:
    """Return list of (keyword, where) matches for this advisory."""
    hits = []
    summary = (advisory.get("summary") or "").lower()
    pkgs = [
        ((v.get("package") or {}).get("name") or "").lower()
        for v in (advisory.get("vulnerabilities") or [])
    ]
    for kw in keywords:
        if kw in summary:
            hits.append(f"{kw} (summary)")
        for pkg in pkgs:
            if kw in pkg:
                hits.append(f"{kw} (pkg:{pkg})")
    return hits


async def main(days: int) -> None:
    db = SessionLocal()
    try:
        keywords = _load_keywords(db)
    finally:
        db.close()

    if not keywords:
        print("No watchlist keywords configured.")
        return

    print(f"Loaded {len(keywords)} watchlist keywords (lowercased): {keywords}\n")

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    print(f"Fetching advisories with published >= {cutoff.date()} ({days}d window)...", flush=True)

    total = 0
    matched = 0
    skipped_examples: list[dict] = []
    per_keyword: dict[str, int] = {kw: 0 for kw in keywords}

    async for adv in iter_advisories(published_after=cutoff):
        total += 1
        if total % 25 == 0:
            print(f"  ... fetched {total} advisories so far", flush=True)
        hits = _match_reason(adv, keywords)
        if hits:
            matched += 1
            for h in hits:
                kw = h.split(" ")[0]
                per_keyword[kw] = per_keyword.get(kw, 0) + 1
        else:
            if len(skipped_examples) < 15:
                skipped_examples.append({
                    "id": adv.get("ghsa_id"),
                    "summary": (adv.get("summary") or "")[:160],
                    "pkgs": [
                        (v.get("package") or {}).get("name")
                        for v in (adv.get("vulnerabilities") or [])
                    ][:6],
                })

    print(f"Total advisories returned: {total}")
    print(f"Matched watchlist:         {matched}")
    print(f"Skipped (no match):        {total - matched}\n")

    print("Matches per keyword:")
    for kw, n in sorted(per_keyword.items(), key=lambda x: (-x[1], x[0])):
        marker = "  " if n else " *"
        print(f"  {marker} {kw:<20} {n}")
    print("  (* = zero hits in this window)\n")

    if skipped_examples:
        print(f"First {len(skipped_examples)} skipped advisories:")
        for s in skipped_examples:
            print(f"  - {s['id']} | pkgs={s['pkgs']}")
            print(f"      {s['summary']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30, help="Lookback window in days")
    args = ap.parse_args()
    asyncio.run(main(args.days))
