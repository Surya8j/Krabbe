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
from app.models.watchlist import UserIgnoredCVE, UserWatchlistKeyword
from app.services.audit_service import write_audit

router = APIRouter(prefix="/api/watchlist", tags=["watchlist"])


class KeywordOut(BaseModel):
    id: int
    keyword: str
    created_at: datetime
    last_fetched_at: Optional[datetime]
    fetched_count: int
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
    from sqlalchemy import case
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

    # Compute every keyword's fetched_count in ONE table pass. The previous
    # implementation did N full-table ILIKE scans (one per keyword) — that
    # was the worst-perf endpoint in the app per CODE_REVIEW_REMAINING §B14.
    # Even with this single-pass, an ILIKE %term% over CVECache.description
    # is not index-supported; the proper long-term fix is a pg_trgm GIN
    # index, flagged in §B14b.
    #
    # Keywords are user-supplied — escape LIKE meta-chars (%, _) so a stray
    # ``%`` keyword doesn't silently match every CVE in the cache.
    ignored_sub = ignored_cves_subquery(user, db)
    columns = [
        func.sum(
            case(
                (
                    CVECache.description.ilike(
                        f"%{like_escape(kw.keyword)}%", escape="\\"
                    ),
                    1,
                ),
                else_=0,
            )
        ).label(f"k_{idx}")
        for idx, (kw, _) in enumerate(rows)
    ]
    if columns:
        counts_row = (
            db.query(*columns)
            .filter(CVECache.cve_id.notin_(ignored_sub))
            .one()
        )
    else:
        counts_row = ()

    result = []
    for idx, (kw, username) in enumerate(rows):
        out = KeywordOut.model_validate(kw)
        out.added_by = username
        out.fetched_count = int(getattr(counts_row, f"k_{idx}", 0) or 0)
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
        return KeywordOut.model_validate(existing)
    row = UserWatchlistKeyword(user_id=user.id, keyword=keyword)
    db.add(row)
    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="watchlist.keyword.add", resource_type="watchlist_keyword",
                resource_id=keyword, ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(row)
    return KeywordOut.model_validate(row)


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
    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="watchlist.keyword.remove", resource_type="watchlist_keyword",
                resource_id=row.keyword, ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.delete(row)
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
