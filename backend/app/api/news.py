"""CVE Intelligence feed — search, watchlist, and recent-CVE stats."""
from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from app.utils.schemas import UTCModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.api._intel import IntelFilterParams, build_intel_query, default_since
from app.database import get_db
from app.models import CVECache, CVEAffectedProduct, User
from app.models.watchlist import UserWatchlistKeyword
from app.schemas.common import Page

router = APIRouter(prefix="/api/news", tags=["news"])


class NewsItem(UTCModel):
    cve_id: str
    description: Optional[str]
    published_date: Optional[datetime]
    last_modified_date: Optional[datetime]
    cvss_v3_score: Optional[float]
    cvss_v3_vector: Optional[str]
    severity: Optional[str]
    is_kev: bool
    cwe_ids: Optional[list]
    first_cached_at: Optional[datetime]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    any_field_changed_at: Optional[datetime]
    matched_keywords: list[str] = []
    affected_products: list[str] = []



class NewsStats(BaseModel):
    since: Optional[str]
    total: int
    critical: int
    high: int
    medium: int
    low: int
    kev: int


# Backwards-compat re-exports for callers that imported these directly.
# bulk_ignore_by_filter in watchlist.py uses _watchlist_filter and _default_since.
def _default_since() -> date:
    return default_since()


def _watchlist_filter(qry, watchlist: Optional[str]):
    from app.api._filters import apply_text_search
    return apply_text_search(qry, [CVECache.cve_id, CVECache.description], watchlist, sep=",")


def _params(
    since, all_time, q, watchlist, severity, kev_only,
    changed_only, new_only, epss_min, exclude_unknown,
) -> IntelFilterParams:
    """News uses ``kev_only: bool`` — bridge to the canonical
    ``kev: Optional[bool]`` (True = KEV only, None = any)."""
    return IntelFilterParams(
        since=since, all_time=all_time, q=q, watchlist=watchlist,
        severity=severity, kev=(True if kev_only else None),
        epss_min=epss_min, changed_only=changed_only, new_only=new_only,
        exclude_unknown=exclude_unknown,
    )


@router.get("/stats", response_model=NewsStats)
def news_stats(
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    watchlist: Optional[str] = Query(default=None, max_length=5000),
    exclude_unknown: bool = Query(default=True),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    q: Optional[str] = Query(default=None, max_length=200),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> NewsStats:
    qry, effective_since = build_intel_query(db, user, _params(
        since, all_time, q, watchlist, severity, kev_only,
        changed_only, new_only, epss_min, exclude_unknown,
    ))
    rows = (
        qry.with_entities(CVECache.severity, CVECache.is_kev, func.count().label("n"))
        .group_by(CVECache.severity, CVECache.is_kev)
        .all()
    )
    counts: dict[str, int] = {}
    kev_total = 0
    total = 0
    for sev, is_kev, n in rows:
        key = (sev or "UNKNOWN").upper()
        counts[key] = counts.get(key, 0) + n
        if is_kev:
            kev_total += n
        total += n
    return NewsStats(
        since=str(effective_since) if effective_since else None,
        total=total,
        critical=counts.get("CRITICAL", 0),
        high=counts.get("HIGH", 0),
        medium=counts.get("MEDIUM", 0),
        low=counts.get("LOW", 0),
        kev=kev_total,
    )


@router.get("", response_model=Page[NewsItem])
def list_news(
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    q: Optional[str] = Query(default=None, max_length=200),
    watchlist: Optional[str] = Query(default=None, max_length=5000),
    severity: Optional[str] = None,
    kev_only: bool = False,
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    exclude_unknown: bool = Query(default=True),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[NewsItem]:
    qry, _ = build_intel_query(db, user, _params(
        since, all_time, q, watchlist, severity, kev_only,
        changed_only, new_only, epss_min, exclude_unknown,
    ))
    count_col = func.count().over().label("_total")
    inner = (
        qry.with_entities(CVECache, count_col)
        .order_by(CVECache.published_date.desc().nullslast())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total = inner[0][1] if inner else 0
    rows = [row[0] for row in inner]

    all_kws = [
        k.keyword
        for k in db.query(UserWatchlistKeyword)
        .filter(UserWatchlistKeyword.user_id == user.id)
        .order_by(UserWatchlistKeyword.created_at)
        .all()
    ]

    cve_ids = [r.cve_id for r in rows]
    products_map: dict[str, list[str]] = {}
    if cve_ids:
        aff_rows = (
            db.query(CVEAffectedProduct.cve_id, CVEAffectedProduct.vendor, CVEAffectedProduct.product)
            .filter(CVEAffectedProduct.cve_id.in_(cve_ids))
            .all()
        )
        for c_id, vendor, product in aff_rows:
            label = product if vendor == product else f"{vendor}/{product}"
            lst = products_map.setdefault(c_id, [])
            if label not in lst:
                lst.append(label)

    items: list[NewsItem] = []
    for r in rows:
        item = NewsItem.model_validate(r)
        aff = products_map.get(r.cve_id, [])
        item.affected_products = aff[:5]
        if all_kws:
            cve_lower = (r.cve_id or "").lower()
            desc_lower = (r.description or "").lower()
            aff_lower = " ".join(aff).lower()
            item.matched_keywords = [
                kw
                for kw in all_kws
                if (
                    kw.lower() in cve_lower
                    or kw.lower() in desc_lower
                    or (aff_lower and kw.lower() in aff_lower)
                )
            ]
        items.append(item)

    return Page[NewsItem](
        items=items,
        total=total, page=page, page_size=page_size,
    )
