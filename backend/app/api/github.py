"""GitHub Advisory Database (GHSA) feed endpoints."""
from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api._filters import like_escape
from app.api.deps import current_user
from app.database import get_db
from app.models import User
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


def _apply_filters(qry, *, severity, ecosystem, q, since, watchlist_terms):
    if severity:
        qry = qry.filter(GHSACache.severity == severity.upper())
    if since:
        dt = datetime.combine(since, datetime.min.time())
        qry = qry.filter(GHSACache.published_at >= dt)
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
                *[GHSACache.summary.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.description.ilike(f"%{t}%", escape="\\") for t in terms],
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
    if watchlist_terms:
        terms = [like_escape(t.strip()) for t in watchlist_terms if t.strip()]
        if terms:
            pkg_wl_sub = (
                GHSAAffected.__table__.select()
                .with_only_columns(GHSAAffected.__table__.c.ghsa_id)
                .where(or_(*[GHSAAffected.__table__.c.package_name.ilike(f"%{t}%", escape="\\") for t in terms]))
                .distinct()
            )
            qry = qry.filter(or_(
                *[GHSACache.summary.ilike(f"%{t}%", escape="\\") for t in terms],
                *[GHSACache.description.ilike(f"%{t}%", escape="\\") for t in terms],
                GHSACache.ghsa_id.in_(pkg_wl_sub),
            ))
    return qry


@router.get("/stats", response_model=GHSAStats)
def ghsa_stats(
    severity: Optional[str] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=200),
    since: Optional[date] = Query(default=None),
    watchlist: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> GHSAStats:
    wl_terms: list[str] = []
    if watchlist:
        kws = db.query(UserWatchlistKeyword).filter(UserWatchlistKeyword.user_id == user.id).all()
        wl_terms = [k.keyword for k in kws]

    qry = db.query(GHSACache)
    qry = _apply_filters(qry, severity=severity, ecosystem=ecosystem, q=q, since=since, watchlist_terms=wl_terms)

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
    watchlist: bool = Query(default=False),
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
    qry = _apply_filters(qry, severity=severity, ecosystem=ecosystem, q=q, since=since, watchlist_terms=wl_terms)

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

    items = []
    for r in rows:
        item = GHSAItem.model_validate(r)
        item.affected = affected_map.get(r.ghsa_id, [])
        if all_kws:
            summary_lower = (r.summary or "").lower()
            pkg_names_lower = [a.package_name.lower() for a in item.affected]
            item.matched_keywords = [
                kw for kw in all_kws
                if kw.lower() in summary_lower or any(kw.lower() in p for p in pkg_names_lower)
            ]
        items.append(item)

    return Page[GHSAItem](items=items, total=total, page=page, page_size=page_size)
