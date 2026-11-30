"""Fetch GitHub Advisory Database (GHSA) & Repository Security Advisories.

Combines three complementary GitHub sources so advisories are never missed:
1. Global Advisory Database (`/advisories`, both `reviewed` and `unreviewed`),
   filtered by `updated >= last_fetch_at` so late-promoted advisories with older
   `published_at` dates are still ingested.
2. Repository Security Advisories (`/repos/{owner}/{repo}/security-advisories`)
   for repositories mapped from user watchlist keywords — catches advisories
   published directly on a repo (e.g. GHSA-v5w2-pqxj-6r94) even when GitHub's
   Global Advisory Database returns 404.
3. Explicit `github.com/{owner}/{repo}/security/advisories/GHSA-...` URLs found
   in `cve_cache.refs` that are not yet present in `ghsa_cache`.
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone

from loguru import logger
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.jobs.tracked import tracked_job, update_progress
from app.services.config_service import config
from app.services.ghsa_ingest import upsert_ghsa
from app.services.github_client import (
    fetch_specific_repo_advisories,
    iter_advisories,
    iter_repo_advisories,
    resolve_keyword_repos,
)

_LAST_FETCH_KEY = "github.last_fetch_at"
_REPO_CACHE_KEY = "github.keyword_repos_cache"
_SYNCED_REPOS_KEY = "github.synced_repos"
_REPO_ADV_URL_RE = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/security/advisories/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})",
    re.IGNORECASE,
)


def _is_cancelled(run_id: int) -> bool:
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT status FROM job_runs WHERE id = :id"), {"id": run_id}
        ).fetchone()
        return row is not None and row[0] in ("failed", "cancelled")
    except Exception:
        return False
    finally:
        db.close()


def _get_last_fetch(db: Session) -> datetime | None:
    row = db.execute(
        text("SELECT value FROM system_config WHERE key = :k"),
        {"k": _LAST_FETCH_KEY},
    ).fetchone()
    if not row or not row[0]:
        return None
    raw = row[0]
    if isinstance(raw, str) and len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1]
    try:
        return datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        logger.warning("ghsa_fetch: could not parse last_fetch_at value %r", raw)
        return None


def _save_last_fetch(db: Session, ts: datetime) -> None:
    db.execute(
        text("""
            INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
            VALUES (:k, to_jsonb(CAST(:v AS text)), 'github', 'string',
                    'Last GHSA fetch timestamp', '', false)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """),
        {"k": _LAST_FETCH_KEY, "v": ts.isoformat()},
    )
    db.commit()


def _load_json_state(db: Session, key: str, default):
    row = db.execute(
        text("SELECT value FROM system_config WHERE key = :k"),
        {"k": key},
    ).fetchone()
    if not row or row[0] is None:
        return default
    val = row[0]
    if isinstance(val, str):
        try:
            return json.loads(val)
        except Exception:
            return default
    return val


def _save_json_state(db: Session, key: str, label: str, payload) -> None:
    db.execute(
        text("""
            INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
            VALUES (:k, CAST(:v AS jsonb), 'github', 'json', :lbl, '', false)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """),
        {"k": key, "lbl": label, "v": json.dumps(payload)},
    )
    db.commit()


def _load_keywords(db: Session) -> list[str]:
    from app.models.watchlist import UserWatchlistKeyword
    return [r[0].lower() for r in db.query(UserWatchlistKeyword.keyword).distinct().all() if r[0]]


def _matches_keywords(advisory: dict, keywords: list[str]) -> bool:
    """Return True if any keyword appears in summary, description, html_url, or affected package name."""
    summary = (advisory.get("summary") or "").lower()
    description = (advisory.get("description") or "").lower()
    html_url = (advisory.get("html_url") or "").lower()
    pkg_names = [
        ((v.get("package") or {}).get("name") or "").lower()
        for v in (advisory.get("vulnerabilities") or [])
    ]
    return any(
        kw in summary
        or kw in description
        or kw in html_url
        or any(kw in pkg for pkg in pkg_names)
        for kw in keywords
    )


def _discover_unfetched_cve_ref_advisories(db: Session, keywords: list[str]) -> list[tuple[str, str]]:
    """Find `(owner/repo, GHSA-...)` links in `cve_cache.refs` missing from `ghsa_cache`."""
    rows = db.execute(
        text("""
            SELECT refs, description, cve_id
            FROM cve_cache
            WHERE is_rejected = false
              AND refs IS NOT NULL
              AND CAST(refs AS text) ILIKE '%/security/advisories/GHSA-%'
        """)
    ).fetchall()
    if not rows:
        return []

    existing_ids = {
        r[0].upper()
        for r in db.execute(text("SELECT ghsa_id FROM ghsa_cache")).fetchall()
        if r[0]
    }
    targets: list[tuple[str, str]] = []
    for refs, desc, cve_id in rows:
        haystack = f"{cve_id or ''} {desc or ''} {json.dumps(refs)}".lower()
        if not any(kw in haystack for kw in keywords):
            continue
        for m in _REPO_ADV_URL_RE.finditer(json.dumps(refs)):
            slug = m.group(1).lower()
            ghsa_id = m.group(2)
            # Normalise GHSA prefix case (GitHub uses uppercase GHSA-, lowercase 4x3 chars)
            norm_id = "GHSA-" + ghsa_id[5:].lower()
            if norm_id.upper() not in existing_ids:
                targets.append((slug, norm_id))
    return targets


async def _fetch_async(db: Session, run_id: int, *, start: str | None = None) -> dict:
    keywords = _load_keywords(db)
    if not keywords:
        logger.info("ghsa_fetch: no watchlist keywords configured, nothing to fetch")
        return {"imported": 0, "failed": 0, "failed_ids": [], "skipped": 0}

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    min_inception = datetime(2026, 5, 7)
    is_backfill = bool(start)
    if start:
        from app.services.nvd_client import to_utc_naive
        updated_after = max(to_utc_naive(start), min_inception)
        logger.info(f"ghsa_fetch: explicit backfill — since {updated_after.date()} | keywords: {len(keywords)}")
    else:
        window_days = int(config.get("github.fetch_window_days", 30))
        window_cutoff = max(now - timedelta(days=window_days), min_inception)

        last_fetch = _get_last_fetch(db)
        if last_fetch and last_fetch > window_cutoff:
            updated_after = max(last_fetch, min_inception)
            logger.info(f"ghsa_fetch: incremental — updated after {updated_after} | keywords: {len(keywords)}")
        else:
            updated_after = window_cutoff
            if last_fetch:
                gap_days = (now - last_fetch).days
                logger.warning(
                    f"ghsa_fetch: last successful fetch was {gap_days}d ago, exceeding "
                    f"window_days={window_days} — advisories updated between "
                    f"{last_fetch.date()} and {window_cutoff.date()} may be missed. "
                    f"Increase github.fetch_window_days for a one-off backfill."
                )
            logger.info(f"ghsa_fetch: full window — updated after {updated_after.date()} | keywords: {len(keywords)}")

    imported = 0
    skipped = 0
    failed = 0
    failed_ids: list[str] = []
    seen_ghsa_ids: set[str] = set()

    def _ingest_one(advisory: dict) -> None:
        nonlocal imported, skipped, failed
        ghsa_id = advisory.get("ghsa_id") or advisory.get("id") or "unknown"
        if not advisory.get("ghsa_id"):
            logger.debug(f"ghsa_fetch: advisory missing ghsa_id, keys={list(advisory.keys())[:10]}")
            skipped += 1
            return
        if ghsa_id in seen_ghsa_ids:
            return
        if not _matches_keywords(advisory, keywords):
            skipped += 1
            return
        seen_ghsa_ids.add(ghsa_id)
        try:
            with db.begin_nested():
                was_saved = upsert_ghsa(advisory, db)
            if was_saved:
                imported += 1
            else:
                skipped += 1
                return
        except Exception as e:
            failed += 1
            if len(failed_ids) < 25:
                failed_ids.append(f"{ghsa_id}: {str(e)[:120]}")
            logger.warning(f"ghsa_fetch: skipped {ghsa_id} — {e}")
            return

        if imported % 50 == 0:
            db.commit()
            update_progress(
                db, run_id,
                f"Imported {imported} advisories, {skipped} skipped (last: {ghsa_id})"
                + (f", {failed} failed" if failed else ""),
            )

    # 1. Global Advisory Database (`reviewed` + `unreviewed` on incremental runs;
    # `reviewed` on multi-year backfills so NVD mirrors don't exhaust rate limits)
    async for advisory in iter_advisories(
        updated_after=updated_after,
        types=("reviewed",) if is_backfill else ("reviewed", "unreviewed"),
        is_cancelled=lambda: _is_cancelled(run_id),
    ):
        if imported > 0 and imported % 50 == 0 and _is_cancelled(run_id):
            logger.info("ghsa_fetch: cancellation detected, stopping")
            break
        _ingest_one(advisory)

    # 2. Repository Security Advisories for watched GitHub repositories
    if not _is_cancelled(run_id):
        cached_repo_map = _load_json_state(db, _REPO_CACHE_KEY, {})
        if not isinstance(cached_repo_map, dict):
            cached_repo_map = {}
        resolved_map = await resolve_keyword_repos(
            keywords,
            cached_repo_map,
            is_cancelled=lambda: _is_cancelled(run_id),
        )
        if resolved_map != cached_repo_map:
            _save_json_state(db, _REPO_CACHE_KEY, "Watchlist keyword to GitHub repo cache", resolved_map)

        watched_repos = [
            slug
            for kw in keywords
            for slug in (resolved_map.get(kw) or [])
        ]
        synced_repos_raw = _load_json_state(db, _SYNCED_REPOS_KEY, [])
        synced_repos = set(synced_repos_raw) if isinstance(synced_repos_raw, list) else set()

        if watched_repos:
            update_progress(db, run_id, f"Checking {len(set(watched_repos))} watched GitHub repo(s) for security advisories...")
            async for advisory in iter_repo_advisories(
                watched_repos,
                updated_after=updated_after,
                previously_synced_repos=set() if is_backfill else synced_repos,
                is_cancelled=lambda: _is_cancelled(run_id),
            ):
                _ingest_one(advisory)

            if not _is_cancelled(run_id):
                new_synced = sorted(synced_repos | {r.lower() for r in watched_repos})
                if new_synced != sorted(synced_repos):
                    _save_json_state(db, _SYNCED_REPOS_KEY, "Previously synced GitHub repos", new_synced)

    # 3. Direct repo advisory URLs referenced by cached CVEs (`cve_cache.refs`)
    if not _is_cancelled(run_id):
        ref_targets = _discover_unfetched_cve_ref_advisories(db, keywords)
        if ref_targets:
            async for advisory in fetch_specific_repo_advisories(
                ref_targets,
                is_cancelled=lambda: _is_cancelled(run_id),
            ):
                _ingest_one(advisory)

    db.commit()

    if not _is_cancelled(run_id) and not is_backfill:
        _save_last_fetch(db, now)

    return {"imported": imported, "failed": failed, "failed_ids": failed_ids, "skipped": skipped}


@tracked_job("ghsa_fetch")
def ghsa_fetch(db: Session, run_id: int, *, start: str | None = None) -> dict:
    result = asyncio.run(_fetch_async(db, run_id, start=start))
    logger.info(
        f"ghsa_fetch: imported={result['imported']}, "
        f"skipped={result['skipped']}, failed={result['failed']}"
    )
    return {
        "items_processed": result["imported"],
        "failed": result["failed"],
        "failed_ids": result["failed_ids"],
    }
