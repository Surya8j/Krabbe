"""GitHub Advisory Database (GHSA) feed endpoints."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api._filters import like_escape
from app.api.deps import current_user
from app.database import get_db
from app.models import User
from app.models.cve import CVECache
from app.models.ghsa import GHSAAffected, GHSACache
from app.models.watchlist import UserWatchlistKeyword
from app.schemas.common import Page
from app.utils.schemas import UTCModel

router = APIRouter(prefix="/api/github", tags=["github"])


class AffectedPackage(BaseModel):
    ecosystem: str
    package_name: str
    vulnerable_version_range: Optional[str]
    first_patched_version: Optional[str]


class GHSAItem(UTCModel):
    ghsa_id: str
    cve_id: Optional[str]
    summary: Optional[str]
    description: Optional[str]
    severity: Optional[str]
    cvss_score: Optional[float]
    cvss_vector: Optional[str] = None
    published_at: Optional[datetime]
    updated_at: Optional[datetime]
    # When this advisory was first ingested into our cache — drives the NEW
    # badge on the GitHub page so users can tell at a glance what's new
    # since the last ghsa_fetch run.
    fetched_at: Optional[datetime]
    html_url: Optional[str]
    affected: list[AffectedPackage] = []
    matched_keywords: list[str] = []


class GHSAStats(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    unknown: int
    top_ecosystems: list[dict]


def _apply_filters(
    qry,
    *,
    severity: Optional[str],
    ecosystem: Optional[str],
    q: Optional[str],
    since: Optional[date],
    all_time: bool = False,
    watchlist_only: bool = False,
    watchlist_terms: list[str] = (),
    new_only: bool = False,
    changed_only: bool = False,
    exclude_unknown: bool = False,
):
    if severity:
        qry = qry.filter(GHSACache.severity == severity.upper())
    elif exclude_unknown:
        qry = qry.filter(
            GHSACache.severity.isnot(None),
            func.upper(GHSACache.severity) != "UNKNOWN",
        )
    # Skip the default date cutoff when `all_time` is toggled or when performing
    # a targeted query (`q`, `watchlist_only`, `changed_only`, `new_only`),
    # matching CVE Intel (`/api/news`) and the watchlist pill counts.
    if since and not all_time and not q and not watchlist_only and not changed_only and not new_only:
        dt = datetime.combine(since, datetime.min.time())
        qry = qry.filter(or_(
            GHSACache.published_at >= dt,
            GHSACache.updated_at >= dt,
            GHSACache.fetched_at >= dt,
        ))
    if new_only:
        threshold_24h = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        qry = qry.filter(GHSACache.fetched_at >= threshold_24h)
    if changed_only:
        threshold_7d = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=7)
        qry = qry.filter(GHSACache.updated_at >= threshold_7d)
    if q:
        terms = [like_escape(t.strip()) for t in q.split(";") if t.strip()]
        if terms:
            pkg_sub = (
                GHSAAffected.__table__.select()
                .with_only_columns(GHSAAffected.__table__.c.ghsa_id)
                .where(or_(*[GHSAAffected.__table__.c.package_name.ilike(f"%{t}%", escape="\\") for t in terms]))
                .distinct()
            )
            qry = qry.filter(or_(
                *[GHSACache.ghsa_id.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.cve_id.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.summary.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.description.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.html_url.ilike(f"%{t}%", escape="\\") for t in terms],
                GHSACache.ghsa_id.in_(pkg_sub),
            ))
    if ecosystem:
        pkg_eco_sub = (
            GHSAAffected.__table__.select()
            .with_only_columns(GHSAAffected.__table__.c.ghsa_id)
            .where(GHSAAffected.__table__.c.ecosystem == ecosystem.lower())
            .distinct()
        )
        qry = qry.filter(GHSACache.ghsa_id.in_(pkg_eco_sub))
    if watchlist_only:
        terms = [like_escape(t.strip()) for t in watchlist_terms if t.strip()]
        if not terms:
            return qry.filter(False)
        pkg_wl_sub = (
            GHSAAffected.__table__.select()
            .with_only_columns(GHSAAffected.__table__.c.ghsa_id)
            .where(or_(*[GHSAAffected.__table__.c.package_name.ilike(f"%{t}%", escape="\\") for t in terms]))
            .distinct()
        )
        qry = qry.filter(or_(
            *[GHSACache.ghsa_id.ilike(f"%{t}%", escape="\\") for t in terms],
            *[GHSACache.cve_id.ilike(f"%{t}%", escape="\\") for t in terms],
            *[GHSACache.summary.ilike(f"%{t}%", escape="\\") for t in terms],
            *[GHSACache.description.ilike(f"%{t}%", escape="\\") for t in terms],
            *[GHSACache.html_url.ilike(f"%{t}%", escape="\\") for t in terms],
            GHSACache.ghsa_id.in_(pkg_wl_sub),
        ))
    return qry


@router.get("/stats", response_model=GHSAStats)
def ghsa_stats(
    severity: Optional[str] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=200),
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    watchlist: bool = Query(default=False),
    new_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> GHSAStats:
    wl_terms: list[str] = []
    if watchlist:
        kws = db.query(UserWatchlistKeyword).filter(UserWatchlistKeyword.user_id == user.id).all()
        wl_terms = [k.keyword for k in kws]

    qry = db.query(GHSACache)
    qry = _apply_filters(
        qry,
        severity=severity,
        ecosystem=ecosystem,
        q=q,
        since=since,
        all_time=all_time,
        watchlist_only=watchlist,
        watchlist_terms=wl_terms,
        new_only=new_only,
        changed_only=changed_only,
        exclude_unknown=exclude_unknown,
    )

    rows = (
        qry.with_entities(GHSACache.severity, func.count().label("n"))
        .group_by(GHSACache.severity)
        .all()
    )
    counts: dict[str, int] = {}
    total = 0
    for sev, n in rows:
        key = (sev or "UNKNOWN").upper()
        counts[key] = counts.get(key, 0) + n
        total += n

    eco_rows = (
        db.query(GHSAAffected.ecosystem, func.count(func.distinct(GHSAAffected.ghsa_id)).label("n"))
        .filter(GHSAAffected.ghsa_id.in_(qry.with_entities(GHSACache.ghsa_id)))
        .group_by(GHSAAffected.ecosystem)
        .order_by(func.count(func.distinct(GHSAAffected.ghsa_id)).desc())
        .limit(8)
        .all()
    )

    return GHSAStats(
        total=total,
        critical=counts.get("CRITICAL", 0),
        high=counts.get("HIGH", 0),
        medium=counts.get("MEDIUM", 0),
        low=counts.get("LOW", 0),
        unknown=counts.get("UNKNOWN", 0),
        top_ecosystems=[{"ecosystem": eco, "count": n} for eco, n in eco_rows],
    )


@router.get("", response_model=Page[GHSAItem])
def list_ghsa(
    severity: Optional[str] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=200),
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    watchlist: bool = Query(default=False),
    new_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[GHSAItem]:
    all_kws = [k.keyword for k in db.query(UserWatchlistKeyword).filter(
        UserWatchlistKeyword.user_id == user.id
    ).all()]
    wl_terms: list[str] = all_kws if watchlist else []

    qry = db.query(GHSACache)
    qry = _apply_filters(
        qry,
        severity=severity,
        ecosystem=ecosystem,
        q=q,
        since=since,
        all_time=all_time,
        watchlist_only=watchlist,
        watchlist_terms=wl_terms,
        new_only=new_only,
        changed_only=changed_only,
        exclude_unknown=exclude_unknown,
    )

    count_col = func.count().over().label("_total")
    inner = (
        qry.with_entities(GHSACache, count_col)
        .order_by(GHSACache.published_at.desc().nullslast())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total = inner[0][1] if inner else 0
    rows = [row[0] for row in inner]

    # Bulk-fetch affected packages for the current page
    ghsa_ids = [r.ghsa_id for r in rows]
    affected_map: dict[str, list[AffectedPackage]] = {}
    if ghsa_ids:
        aff_rows = (
            db.query(GHSAAffected)
            .filter(GHSAAffected.ghsa_id.in_(ghsa_ids))
            .all()
        )
        for a in aff_rows:
            affected_map.setdefault(a.ghsa_id, []).append(
                AffectedPackage(
                    ecosystem=a.ecosystem,
                    package_name=a.package_name,
                    vulnerable_version_range=a.vulnerable_version_range,
                    first_patched_version=a.first_patched_version,
                )
            )

    # Fallback lookup from CVECache when GHSACache lacks cvss_vector / cvss_score
    missing_cve_ids = [
        r.cve_id for r in rows
        if r.cve_id and (not r.cvss_vector or r.cvss_score is None)
    ]
    cve_fallback_map: dict[str, tuple[Optional[str], Optional[float]]] = {}
    if missing_cve_ids:
        for cid, vec, score in (
            db.query(CVECache.cve_id, CVECache.cvss_v3_vector, CVECache.cvss_v3_score)
            .filter(CVECache.cve_id.in_(missing_cve_ids))
            .all()
        ):
            cve_fallback_map[cid] = (vec, float(score) if score is not None else None)

    items = []
    for r in rows:
        item = GHSAItem.model_validate(r)
        if r.cve_id and r.cve_id in cve_fallback_map:
            fb_vec, fb_score = cve_fallback_map[r.cve_id]
            if not item.cvss_vector and fb_vec:
                item.cvss_vector = fb_vec
            if item.cvss_score is None and fb_score is not None:
                item.cvss_score = fb_score
        item.affected = affected_map.get(r.ghsa_id, [])
        if all_kws:
            ghsa_lower = (r.ghsa_id or "").lower()
            cve_lower = (r.cve_id or "").lower()
            summary_lower = (r.summary or "").lower()
            desc_lower = (r.description or "").lower()
            url_lower = (r.html_url or "").lower()
            pkg_names_lower = [a.package_name.lower() for a in item.affected]
            item.matched_keywords = [
                kw for kw in all_kws
                if (
                    kw.lower() in ghsa_lower
                    or kw.lower() in cve_lower
                    or kw.lower() in summary_lower
                    or kw.lower() in desc_lower
                    or kw.lower() in url_lower
                    or any(kw.lower() in p for p in pkg_names_lower)
                )
            ]
        items.append(item)

    return Page[GHSAItem](items=items, total=total, page=page, page_size=page_size)
