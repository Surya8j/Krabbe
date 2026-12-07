"""Per-user CVE watchlist keywords."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import current_user, request_context, verify_csrf
from app.database import get_db
from app.models import User
from app.models.cve import CVECache
from app.models.ghsa import GHSAAffected, GHSACache
from app.models.watchlist import UserIgnoredCVE, UserWatchlistKeyword
from app.services.audit_service import write_audit

router = APIRouter(prefix="/api/watchlist", tags=["watchlist"])


class KeywordOut(BaseModel):
    id: int
    keyword: str
    created_at: datetime
    last_fetched_at: Optional[datetime]
    fetched_count: int
    ghsa_count: int = 0
    added_by: Optional[str] = None

    class Config:
        from_attributes = True


class KeywordCreate(BaseModel):
    keyword: str = Field(..., min_length=1, max_length=200)


@router.get("", response_model=list[KeywordOut])
def list_keywords(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[KeywordOut]:
    from sqlalchemy import case, or_
    from app.api._filters import ignored_cves_subquery, like_escape

    rows = (
        db.query(UserWatchlistKeyword, User.username)
        .outerjoin(User, User.id == UserWatchlistKeyword.user_id)
        .filter(UserWatchlistKeyword.user_id == user.id)
        .order_by(UserWatchlistKeyword.created_at)
        .all()
    )
    if not rows:
        return []

    ignored_sub = ignored_cves_subquery(user, db)
    columns = []
    ghsa_columns = []
    for idx, (kw, _) in enumerate(rows):
        pat = f"%{like_escape(kw.keyword)}%"
        columns.append(
            func.sum(
                case(
                    (
                        or_(
                            CVECache.cve_id.ilike(pat, escape="\\"),
                            CVECache.description.ilike(pat, escape="\\"),
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label(f"k_{idx}")
        )
        pkg_sub = (
            db.query(GHSAAffected.ghsa_id)
            .filter(GHSAAffected.package_name.ilike(pat, escape="\\"))
        )
        ghsa_columns.append(
            func.sum(
                case(
                    (
                        or_(
                            GHSACache.ghsa_id.ilike(pat, escape="\\"),
                            GHSACache.cve_id.ilike(pat, escape="\\"),
                            GHSACache.summary.ilike(pat, escape="\\"),
                            GHSACache.description.ilike(pat, escape="\\"),
                            GHSACache.html_url.ilike(pat, escape="\\"),
                            GHSACache.ghsa_id.in_(pkg_sub),
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label(f"g_{idx}")
        )
    if columns:
        counts_row = (
            db.query(*columns)
            .filter(
                CVECache.is_rejected.is_(False),
                CVECache.severity.isnot(None),
                CVECache.cve_id.notin_(ignored_sub),
            )
            .one()
        )
        ghsa_counts_row = db.query(*ghsa_columns).one()
    else:
        counts_row = ()
        ghsa_counts_row = ()

    result = []
    for idx, (kw, username) in enumerate(rows):
        out = KeywordOut.model_validate(kw)
        out.added_by = username
        out.fetched_count = int(getattr(counts_row, f"k_{idx}", 0) or 0)
        out.ghsa_count = int(getattr(ghsa_counts_row, f"g_{idx}", 0) or 0)
        result.append(out)
    return result


@router.post("", response_model=KeywordOut, status_code=status.HTTP_201_CREATED)
def add_keyword(
    payload: KeywordCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> KeywordOut:
    from sqlalchemy import or_
    from app.api._filters import ignored_cves_subquery, like_escape

    keyword = payload.keyword.strip()
    existing = (
        db.query(UserWatchlistKeyword)
        .filter(
            UserWatchlistKeyword.user_id == user.id,
            UserWatchlistKeyword.keyword == keyword,
        )
        .one_or_none()
    )
    if existing:
        row = existing
    else:
        row = UserWatchlistKeyword(user_id=user.id, keyword=keyword)
        db.add(row)
        ctx = request_context(request)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="watchlist.keyword.add", resource_type="watchlist_keyword",
                    resource_id=keyword, ip_address=ctx["ip"], user_agent=ctx["user_agent"])
        db.commit()
        db.refresh(row)

    pat = f"%{like_escape(row.keyword)}%"
    ignored_sub = ignored_cves_subquery(user, db)
    cnt = (
        db.query(func.count(CVECache.cve_id))
        .filter(
            CVECache.is_rejected.is_(False),
            CVECache.severity.isnot(None),
            CVECache.cve_id.notin_(ignored_sub),
            or_(
                CVECache.cve_id.ilike(pat, escape="\\"),
                CVECache.description.ilike(pat, escape="\\"),
            ),
        )
        .scalar()
        or 0
    )
    pkg_sub = (
        db.query(GHSAAffected.ghsa_id)
        .filter(GHSAAffected.package_name.ilike(pat, escape="\\"))
    )
    ghsa_cnt = (
        db.query(func.count(GHSACache.ghsa_id))
        .filter(
            or_(
                GHSACache.ghsa_id.ilike(pat, escape="\\"),
                GHSACache.cve_id.ilike(pat, escape="\\"),
                GHSACache.summary.ilike(pat, escape="\\"),
                GHSACache.description.ilike(pat, escape="\\"),
                GHSACache.html_url.ilike(pat, escape="\\"),
                GHSACache.ghsa_id.in_(pkg_sub),
            )
        )
        .scalar()
        or 0
    )
    out = KeywordOut.model_validate(row)
    out.added_by = user.username
    out.fetched_count = int(cnt)
    out.ghsa_count = int(ghsa_cnt)
    return out


_BROAD_PURGE_STOPWORDS = frozenset({
    "cve", "ghsa", "http", "https", "github", "advisories", "security",
    "com", "org", "net", "io", "the", "and", "for", "with", "via", "from",
    "in", "on", "to", "of", "server", "client", "web", "app", "api",
    "user", "admin", "remote", "local", "code", "data", "file",
})


def _chunked_list(items: set[str] | list[str], size: int = 1000) -> list[list[str]]:
    seq = list(items)
    return [seq[i : i + size] for i in range(0, len(seq), size)]


def _ghsa_repo_slug_from_url(url: str | None) -> str:
    """Extract only `owner/repo` from a GitHub repo advisory URL so boilerplate
    like `https://github.com/.../security/advisories/GHSA-...` never false-matches.
    """
    if not url:
        return ""
    low = url.lower()
    marker = "github.com/"
    if marker not in low or "/security/advisories/" not in low:
        return ""
    after = low.split(marker, 1)[1]
    return after.split("/security/advisories/", 1)[0]


def _purge_orphaned_keyword_vulns(db: Session, removed_keyword: str) -> None:
    """Fast (~30ms) cleanup of cached GHSA advisories and unmatched CVEs that
    belonged solely to ``removed_keyword`` and no longer match any remaining
    watchlist keyword or tracked asset.

    Guards against short (<3 char) or generic stopword keywords so removing a
    broad token like ``"e"``, ``"cve"``, or ``"github"`` cannot wipe shared
    global caches, and chunks all ``IN (...)`` queries to stay well below
    PostgreSQL's 65,535 bind-parameter limit.
    """
    import json
    import re
    from sqlalchemy import or_, text
    from app.api._filters import like_escape
    from app.models.asset import Asset
    from app.models.cve import CVEAffectedProduct
    from app.models.ghsa import GHSAAffected, GHSACache
    from app.models.match import AssetCVEMatch
    from app.services.config_service import config

    kw = (removed_keyword or "").strip()
    kw_low = kw.lower()
    if len(kw_low) < 3 or kw_low in _BROAD_PURGE_STOPWORDS:
        return

    remaining_kws = [
        r[0].strip()
        for r in db.query(UserWatchlistKeyword.keyword).distinct().all()
        if r[0] and r[0].strip()
    ]
    remaining_lower = [k.lower() for k in remaining_kws]

    # If another user (or case variant) still watches the exact same keyword, keep everything.
    if kw_low in remaining_lower:
        return

    removed_pat = f"%{like_escape(kw)}%"
    # For short keywords (3–4 chars, e.g. "git", "php", "ssh"), require word boundaries
    # on free-text prose so "git" doesn't wipe "digital" or "legitimate".
    short_word_re = (
        re.compile(rf"(?<![a-z0-9]){re.escape(kw_low)}(?![a-z0-9])", re.IGNORECASE)
        if len(kw_low) <= 4
        else None
    )

    def _matches_removed(prose: str, structured: str) -> bool:
        if kw_low in structured.lower():
            return True
        if short_word_re is not None:
            return bool(short_word_re.search(prose))
        return kw_low in prose.lower()

    # 1. Clean up cached GitHub repo mapping for the removed keyword so re-adding
    #    it later triggers a fresh backfill, and invalidate ConfigService cache.
    cache_row = db.execute(
        text("SELECT value FROM system_config WHERE key = 'github.keyword_repos_cache'")
    ).fetchone()
    if cache_row and cache_row[0]:
        repo_map = json.loads(cache_row[0]) if isinstance(cache_row[0], str) else dict(cache_row[0])
        removed_repos = set(repo_map.pop(kw_low, None) or [])
        db.execute(
            text("UPDATE system_config SET value = CAST(:v AS jsonb) WHERE key = 'github.keyword_repos_cache'"),
            {"v": json.dumps(repo_map)},
        )
        if removed_repos:
            still_used_repos = {r for repos in repo_map.values() for r in (repos or [])}
            synced_row = db.execute(
                text("SELECT value FROM system_config WHERE key = 'github.synced_repos'")
            ).fetchone()
            if synced_row and synced_row[0]:
                synced_list = json.loads(synced_row[0]) if isinstance(synced_row[0], str) else list(synced_row[0])
                pruned_synced = [r for r in synced_list if r not in (removed_repos - still_used_repos)]
                db.execute(
                    text("UPDATE system_config SET value = CAST(:v AS jsonb) WHERE key = 'github.synced_repos'"),
                    {"v": json.dumps(pruned_synced)},
                )
        config._invalidate()

    # 2. Candidate-first GHSA purge (chunked, matching only repo slug on html_url).
    ghsa_cand_ids = {
        r[0]
        for r in db.query(GHSACache.ghsa_id)
        .filter(
            or_(
                GHSACache.summary.ilike(removed_pat, escape="\\"),
                GHSACache.description.ilike(removed_pat, escape="\\"),
                GHSACache.html_url.ilike(removed_pat, escape="\\"),
            )
        )
        .all()
    } | {
        r[0]
        for r in db.query(GHSAAffected.ghsa_id)
        .filter(GHSAAffected.package_name.ilike(removed_pat, escape="\\"))
        .all()
    }

    if ghsa_cand_ids:
        pkg_by_ghsa: dict[str, list[str]] = {}
        for chunk in _chunked_list(ghsa_cand_ids):
            for g_id, pkg in (
                db.query(GHSAAffected.ghsa_id, GHSAAffected.package_name)
                .filter(GHSAAffected.ghsa_id.in_(chunk))
                .all()
            ):
                pkg_by_ghsa.setdefault(g_id, []).append(pkg or "")

        orphan_ghsa_ids: list[str] = []
        for chunk in _chunked_list(ghsa_cand_ids):
            for g_id, summ, desc, hurl in (
                db.query(GHSACache.ghsa_id, GHSACache.summary, GHSACache.description, GHSACache.html_url)
                .filter(GHSACache.ghsa_id.in_(chunk))
                .all()
            ):
                repo_slug = _ghsa_repo_slug_from_url(hurl)
                pkgs_str = " ".join(pkg_by_ghsa.get(g_id, []))
                if not _matches_removed(f"{summ or ''} {desc or ''}", f"{repo_slug} {pkgs_str}"):
                    continue
                if remaining_lower:
                    keep_blob = f"{summ or ''} {desc or ''} {repo_slug} {pkgs_str}".lower()
                    if any(rk in keep_blob for rk in remaining_lower):
                        continue
                orphan_ghsa_ids.append(g_id)

        for chunk in _chunked_list(orphan_ghsa_ids):
            db.query(GHSACache).filter(GHSACache.ghsa_id.in_(chunk)).delete(synchronize_session=False)

    # 3. Candidate-first CVE Intel purge (protects Asset matches & remaining keywords).
    cve_text_clauses = [CVECache.description.ilike(removed_pat, escape="\\")]
    if kw_low.startswith("cve-"):
        cve_text_clauses.append(CVECache.cve_id.ilike(removed_pat, escape="\\"))

    cve_cand_ids = {
        r[0]
        for r in db.query(CVECache.cve_id).filter(or_(*cve_text_clauses)).all()
    } | {
        r[0]
        for r in db.query(CVEAffectedProduct.cve_id)
        .filter(
            or_(
                CVEAffectedProduct.vendor.ilike(removed_pat, escape="\\"),
                CVEAffectedProduct.product.ilike(removed_pat, escape="\\"),
            )
        )
        .all()
    }

    if cve_cand_ids:
        protected_ids: set[str] = set()
        for chunk in _chunked_list(cve_cand_ids):
            protected_ids.update(
                r[0]
                for r in db.query(AssetCVEMatch.cve_id)
                .filter(AssetCVEMatch.cve_id.in_(chunk))
                .distinct()
                .all()
            )
            protected_ids.update(
                r[0]
                for r in db.query(CVEAffectedProduct.cve_id)
                .join(
                    Asset,
                    (Asset.vendor == CVEAffectedProduct.vendor)
                    & (Asset.product == CVEAffectedProduct.product),
                )
                .filter(
                    Asset.status == "active",
                    CVEAffectedProduct.cve_id.in_(chunk),
                )
                .distinct()
                .all()
            )

        unprotected_ids = cve_cand_ids - protected_ids
        if unprotected_ids:
            aff_by_cve: dict[str, list[str]] = {}
            for chunk in _chunked_list(unprotected_ids):
                for c_id, vend, prod in (
                    db.query(CVEAffectedProduct.cve_id, CVEAffectedProduct.vendor, CVEAffectedProduct.product)
                    .filter(CVEAffectedProduct.cve_id.in_(chunk))
                    .all()
                ):
                    aff_by_cve.setdefault(c_id, []).append(f"{vend or ''} {prod or ''}")

            orphan_cve_ids: list[str] = []
            for chunk in _chunked_list(unprotected_ids):
                for c_id, desc in (
                    db.query(CVECache.cve_id, CVECache.description)
                    .filter(CVECache.cve_id.in_(chunk))
                    .all()
                ):
                    structured = " ".join(aff_by_cve.get(c_id, []))
                    if kw_low.startswith("cve-"):
                        structured = f"{c_id or ''} {structured}"
                    if not _matches_removed(desc or "", structured):
                        continue
                    if remaining_lower:
                        keep_blob = f"{c_id or ''} {desc or ''} {structured}".lower()
                        if any(rk in keep_blob for rk in remaining_lower):
                            continue
                    orphan_cve_ids.append(c_id)

            for chunk in _chunked_list(orphan_cve_ids):
                db.query(CVECache).filter(CVECache.cve_id.in_(chunk)).delete(synchronize_session=False)


@router.delete("/{keyword_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_keyword(
    keyword_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> Response:
    row = (
        db.query(UserWatchlistKeyword)
        .filter(
            UserWatchlistKeyword.id == keyword_id,
            UserWatchlistKeyword.user_id == user.id,
        )
        .one_or_none()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    removed_keyword = row.keyword
    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="watchlist.keyword.remove", resource_type="watchlist_keyword",
                resource_id=removed_keyword, ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.delete(row)
    db.flush()
    _purge_orphaned_keyword_vulns(db, removed_keyword)
    db.commit()
    return Response(status_code=204)


# ── Ignore list ───────────────────────────────────────────────────────────────

class IgnoreRequest(BaseModel):
    cve_id: str = Field(..., min_length=1, max_length=20)


class BulkIgnoreRequest(BaseModel):
    cve_ids: list[str] = Field(..., min_length=1, max_length=200)


@router.get("/ignored", response_model=list[str])
def list_ignored(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[str]:
    rows = db.query(UserIgnoredCVE.cve_id).filter(UserIgnoredCVE.user_id == user.id).all()
    return [r.cve_id for r in rows]


@router.post("/ignore", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def ignore_cve(
    payload: IgnoreRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> Response:
    exists = db.query(UserIgnoredCVE).filter(
        UserIgnoredCVE.user_id == user.id,
        UserIgnoredCVE.cve_id == payload.cve_id,
    ).one_or_none()
    if not exists:
        db.add(UserIgnoredCVE(user_id=user.id, cve_id=payload.cve_id))
        ctx = request_context(request)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="watchlist.cve.ignore", resource_type="cve",
                    resource_id=payload.cve_id, ip_address=ctx["ip"],
                    user_agent=ctx["user_agent"])
        db.commit()
    return Response(status_code=204)


@router.post("/ignore/bulk", status_code=200)
def bulk_ignore_cves(
    payload: BulkIgnoreRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> dict:
    existing = {r.cve_id for r in db.query(UserIgnoredCVE.cve_id).filter(
        UserIgnoredCVE.user_id == user.id,
        UserIgnoredCVE.cve_id.in_(payload.cve_ids),
    ).all()}
    new_ids = [c for c in payload.cve_ids if c not in existing]
    for cve_id in new_ids:
        db.add(UserIgnoredCVE(user_id=user.id, cve_id=cve_id))
    if new_ids:
        ctx = request_context(request)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="watchlist.cve.bulk_ignore", resource_type="cve",
                    resource_id="bulk", details={"count": len(new_ids), "sample": new_ids[:10]},
                    ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return {"ignored": len(new_ids), "already_ignored": len(existing)}


@router.post("/ignore/bulk-filter", status_code=200)
def bulk_ignore_by_filter(
    request: Request,
    q: Optional[str] = None,
    severity: Optional[str] = None,
    kev_only: bool = False,
    all_time: bool = False,
    since: Optional[str] = None,
    epss_min: Optional[float] = None,
    watchlist: Optional[str] = None,
    changed_only: bool = False,
    new_only: bool = False,
    exclude_unknown: bool = True,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> dict:
    """Ignore all CVEs matching the current Intel feed filters.

    Filter pipeline must match ``/api/news`` exactly — operators expect
    "ignore what's on screen". The shared ``build_intel_query`` (api/_intel.py)
    is the single source of truth; param names mirror the news endpoint so
    the same URLSearchParams the feed builds can be POSTed verbatim.
    """
    from datetime import date
    from app.api._intel import IntelFilterParams, build_intel_query

    parsed_since: Optional[date] = None
    if since and not all_time:
        try:
            parsed_since = date.fromisoformat(since)
        except ValueError:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"Invalid since date: {since!r}",
            )
    params = IntelFilterParams(
        since=parsed_since, all_time=all_time, q=q, watchlist=watchlist,
        severity=severity, kev=(True if kev_only else None), epss_min=epss_min,
        changed_only=changed_only, new_only=new_only,
        exclude_unknown=exclude_unknown,
    )
    qry, _eff = build_intel_query(db, user, params)
    qry = qry.with_entities(CVECache.cve_id)

    # Hard cap so a permissive filter can't OOM the worker by pulling
    # hundreds of thousands of CVE IDs into memory.
    MAX_BULK = 10_000

    already_sub = db.query(UserIgnoredCVE.cve_id).filter(
        UserIgnoredCVE.user_id == user.id).scalar_subquery()
    qry = qry.filter(~CVECache.cve_id.in_(already_sub)).limit(MAX_BULK)

    cve_ids = [r.cve_id for r in qry.all()]
    truncated = len(cve_ids) >= MAX_BULK
    for cve_id in cve_ids:
        db.add(UserIgnoredCVE(user_id=user.id, cve_id=cve_id))
    if cve_ids:
        ctx = request_context(request)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="watchlist.cve.bulk_ignore_filter", resource_type="cve",
                    resource_id="bulk", details={"count": len(cve_ids), "filters": {
                        "q": q, "severity": severity, "kev_only": kev_only,
                        "changed_only": changed_only, "new_only": new_only,
                        "epss_min": epss_min, "watchlist": watchlist,
                    }},
                    ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return {"ignored": len(cve_ids), "truncated": truncated, "max_per_request": MAX_BULK}


@router.delete("/ignore/{cve_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def unignore_cve(
    cve_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> Response:
    deleted = db.query(UserIgnoredCVE).filter(
        UserIgnoredCVE.user_id == user.id,
        UserIgnoredCVE.cve_id == cve_id,
    ).delete()
    if deleted:
        ctx = request_context(request)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="watchlist.cve.unignore", resource_type="cve",
                    resource_id=cve_id, ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return Response(status_code=204)
