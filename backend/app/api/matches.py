"""Asset-CVE match list, detail, status update."""
from __future__ import annotations

import csv
import io
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from app.utils.schemas import UTCModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import current_user, request_context, verify_csrf
from app.database import get_db
from app.models import Asset, AssetCVEMatch, CVECache, User
from app.schemas.common import Page, StatusResponse
from app.services.audit_service import write_audit


router = APIRouter(prefix="/api/matches", tags=["matches"])


class MatchOut(UTCModel):
    id: int
    asset_id: int
    asset_label: str
    cve_id: str
    severity: Optional[str]
    cvss_v3_score: Optional[float]
    cvss_v3_vector: Optional[str]
    is_kev: bool
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    match_type: str
    match_confidence: str
    status: str
    detected_at: datetime
    mitigated_date: Optional[datetime]
    mitigated_by: Optional[str]
    mitigation_method: Optional[str]
    notes: Optional[str]
    needs_review_reason: Optional[str]


class MatchUpdate(BaseModel):
    status: Optional[str] = None
    mitigation_method: Optional[str] = Field(default=None, max_length=5000)
    notes: Optional[str] = Field(default=None, max_length=5000)


class BulkMatchUpdate(BaseModel):
    ids: list[int] = Field(default_factory=list)
    status: str
    notes: Optional[str] = Field(default=None, max_length=5000)
    all_matching: bool = False
    filters: Optional[dict[str, str]] = None


VALID_STATUSES = {"open", "wip", "mitigated", "false_positive", "accepted_risk", "needs_review"}


def _apply_q_filter(qry, q: Optional[str]):
    """Universal search with optional field prefix.

    cve:<term>  → CVE ID only
    <term>      → CVE ID, description, severity, status, notes, vendor, product, hostname
    Multiple terms separated by ; are OR-ed.
    """
    if not q:
        return qry
    from app.api._filters import like_escape
    terms = [t.strip() for t in q.split(";") if t.strip()]
    conditions = []
    for t in terms:
        if t.lower().startswith("cve:"):
            val = like_escape(t[4:].strip())
            if val:
                conditions.append(AssetCVEMatch.cve_id.ilike(f"%{val}%", escape="\\"))
        else:
            esc = like_escape(t)
            conditions.append(or_(
                AssetCVEMatch.cve_id.ilike(f"%{esc}%", escape="\\"),
                CVECache.description.ilike(f"%{esc}%", escape="\\"),
                CVECache.severity.ilike(f"%{esc}%", escape="\\"),
                AssetCVEMatch.status.ilike(f"%{esc}%", escape="\\"),
                AssetCVEMatch.notes.ilike(f"%{esc}%", escape="\\"),
                Asset.vendor.ilike(f"%{esc}%", escape="\\"),
                Asset.product.ilike(f"%{esc}%", escape="\\"),
                Asset.hostname.ilike(f"%{esc}%", escape="\\"),
            ))
    if conditions:
        qry = qry.filter(or_(*conditions))
    return qry


_MATCH_SORT_COLS = {
    "cve_id": AssetCVEMatch.cve_id,
    "severity": CVECache.cvss_v3_score,
    "status": AssetCVEMatch.status,
    "detected": AssetCVEMatch.detected_at,
}


@router.get("", response_model=Page[MatchOut])
def list_matches(
    asset_id: Optional[int] = None,
    cve_id: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    kev_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    detected_date: Optional[date] = Query(default=None),
    sort_by: Optional[str] = Query(default=None),
    sort_dir: Optional[str] = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[MatchOut]:
    qry = (
        db.query(AssetCVEMatch, Asset, CVECache)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
        )
    )
    if asset_id is not None:
        qry = qry.filter(AssetCVEMatch.asset_id == asset_id)
    else:
        qry = qry.filter(Asset.status == "active")
    if cve_id:
        qry = qry.filter(AssetCVEMatch.cve_id == cve_id)
    qry = _apply_q_filter(qry, q)
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if new_only:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24))
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    if published_year is not None:
        from sqlalchemy import extract
        qry = qry.filter(extract('year', CVECache.published_date) == published_year)
    if introduced_after is not None:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime(introduced_after.year, introduced_after.month, introduced_after.day))
    if detected_date is not None:
        day_start = datetime(detected_date.year, detected_date.month, detected_date.day)
        qry = qry.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))

    total = qry.count()
    sort_col = _MATCH_SORT_COLS.get(sort_by)
    order = (sort_col.asc() if sort_dir != "desc" else sort_col.desc()) if sort_col is not None else AssetCVEMatch.detected_at.desc()
    rows = (
        qry.order_by(order)
        .offset((page - 1) * page_size).limit(page_size).all()
    )
    items = []
    for m, a, c in rows:
        items.append(MatchOut(
            id=m.id, asset_id=a.id,
            asset_label=f"{a.vendor} {a.product} {a.version_friendly}"
                        + (f" @ {a.hostname}" if a.hostname else ""),
            cve_id=c.cve_id, severity=c.severity,
            cvss_v3_score=float(c.cvss_v3_score) if c.cvss_v3_score is not None else None,
            cvss_v3_vector=c.cvss_v3_vector,
            is_kev=c.is_kev,
            epss_score=float(c.epss_score) if c.epss_score is not None else None,
            epss_percentile=float(c.epss_percentile) if c.epss_percentile is not None else None,
            match_type=m.match_type, match_confidence=m.match_confidence,
            status=m.status, detected_at=m.detected_at, mitigated_date=m.mitigated_date,
            mitigated_by=m.mitigated_by, mitigation_method=m.mitigation_method,
            notes=m.notes, needs_review_reason=m.needs_review_reason,
        ))
    return Page[MatchOut](items=items, total=total, page=page, page_size=page_size)


# ── Grouped-by-CVE endpoint ──────────────────────────────────────────────────

_STATUS_PRIORITY = {
    "open": 0,
    "wip": 1,
    "needs_review": 2,
    "accepted_risk": 3,
    "false_positive": 4,
    "mitigated": 5,
}


class AssetRef(BaseModel):
    id: int
    label: str


class GroupedMatchOut(UTCModel):
    cve_id: str
    severity: Optional[str]
    cvss_v3_score: Optional[float]
    cvss_v3_vector: Optional[str]
    is_kev: bool
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    asset_count: int
    assets: list[AssetRef]
    match_ids: list[int]
    status: str
    detected_at: datetime


class MatchStats(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    kev: int


@router.get("/stats", response_model=MatchStats)
def matches_stats(
    cve_id: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    kev_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    detected_date: Optional[date] = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> MatchStats:
    """Severity breakdown for the Vulnerabilities page's current filter set.

    Counts DISTINCT CVE IDs (the table groups by CVE) so a CVE matched
    against many assets contributes one row to its severity bucket.
    Filter list mirrors ``list_matches_by_cve`` so the strip and the table
    always agree.
    """
    qry = (
        db.query(AssetCVEMatch, Asset, CVECache)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
    )
    if cve_id:
        qry = qry.filter(AssetCVEMatch.cve_id == cve_id)
    qry = _apply_q_filter(qry, q)
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if new_only:
        threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        new_cve_ids = (
            db.query(AssetCVEMatch.cve_id)
            .join(Asset, Asset.id == AssetCVEMatch.asset_id)
            .filter(
                AssetCVEMatch.asset_version_history_id.is_(None),
                Asset.status == "active",
            )
            .group_by(AssetCVEMatch.cve_id)
            .having(func.max(AssetCVEMatch.detected_at) >= threshold)
            .subquery()
        )
        qry = qry.filter(AssetCVEMatch.cve_id.in_(new_cve_ids))
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    if published_year is not None:
        from sqlalchemy import extract
        qry = qry.filter(extract('year', CVECache.published_date) == published_year)
    if introduced_after is not None:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime(
            introduced_after.year, introduced_after.month, introduced_after.day))
    if detected_date is not None:
        day_start = datetime(detected_date.year, detected_date.month, detected_date.day)
        qry = qry.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))

    rows = (
        qry.with_entities(
            CVECache.severity,
            CVECache.is_kev,
            func.count(func.distinct(AssetCVEMatch.cve_id)).label("n"),
        )
        .group_by(CVECache.severity, CVECache.is_kev)
        .all()
    )
    total = critical = high = medium = low = kev_count = 0
    for sev, is_kev, n in rows:
        total += n
        s = (sev or "").upper()
        if s == "CRITICAL":
            critical += n
        elif s == "HIGH":
            high += n
        elif s == "MEDIUM":
            medium += n
        elif s == "LOW":
            low += n
        if is_kev:
            kev_count += n
    return MatchStats(
        total=total, critical=critical, high=high,
        medium=medium, low=low, kev=kev_count,
    )


@router.get("/by-cve", response_model=Page[GroupedMatchOut])
def list_matches_by_cve(
    cve_id: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    kev_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    detected_date: Optional[date] = Query(default=None),
    sort_by: Optional[str] = Query(default=None),
    sort_dir: Optional[str] = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[GroupedMatchOut]:
    def _base_qry():
        qry = (
            db.query(AssetCVEMatch, Asset, CVECache)
            .join(Asset, Asset.id == AssetCVEMatch.asset_id)
            .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
            .filter(
                AssetCVEMatch.asset_version_history_id.is_(None),
                Asset.status == "active",
            )
        )
        if cve_id:
            qry = qry.filter(AssetCVEMatch.cve_id == cve_id)
        qry = _apply_q_filter(qry, q)
        if status_filter:
            qry = qry.filter(AssetCVEMatch.status == status_filter)
        if severity:
            qry = qry.filter(CVECache.severity == severity.upper())
        if kev_only:
            qry = qry.filter(CVECache.is_kev.is_(True))
        if new_only:
            # Align with /api/matches semantics: a CVE is "new (24h)" if it
            # has at least one match newer than the threshold. Using max(...)
            # ensures the per-CVE grouped view returns the same set of CVEs
            # that the per-match list view would.
            threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
            new_cve_ids = (
                db.query(AssetCVEMatch.cve_id)
                .join(Asset, Asset.id == AssetCVEMatch.asset_id)
                .filter(
                    AssetCVEMatch.asset_version_history_id.is_(None),
                    Asset.status == "active",
                )
                .group_by(AssetCVEMatch.cve_id)
                .having(func.max(AssetCVEMatch.detected_at) >= threshold)
                .subquery()
            )
            qry = qry.filter(AssetCVEMatch.cve_id.in_(new_cve_ids))
        if epss_min is not None:
            qry = qry.filter(CVECache.epss_score >= epss_min)
        if published_year is not None:
            from sqlalchemy import extract
            qry = qry.filter(extract('year', CVECache.published_date) == published_year)
        if introduced_after is not None:
            qry = qry.filter(AssetCVEMatch.detected_at >= datetime(
                introduced_after.year, introduced_after.month, introduced_after.day))
        if detected_date is not None:
            day_start = datetime(detected_date.year, detected_date.month, detected_date.day)
            qry = qry.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))
        return qry

    # Count distinct CVEs
    total = _base_qry().with_entities(func.count(func.distinct(AssetCVEMatch.cve_id))).scalar() or 0

    # Build sort expression for the grouped-by-CVE query
    _desc = sort_dir != "asc"
    if sort_by == "cve_id":
        _order = AssetCVEMatch.cve_id.desc() if _desc else AssetCVEMatch.cve_id.asc()
    elif sort_by == "severity":
        _order = func.max(CVECache.cvss_v3_score).desc().nullslast() if _desc else func.max(CVECache.cvss_v3_score).asc().nullsfirst()
    elif sort_by == "epss":
        _order = func.max(CVECache.epss_score).desc().nullslast() if _desc else func.max(CVECache.epss_score).asc().nullsfirst()
    else:
        _order = func.min(AssetCVEMatch.detected_at).desc() if _desc else func.min(AssetCVEMatch.detected_at).asc()

    # Get paginated CVE IDs in sorted order
    cve_page = (
        _base_qry()
        .with_entities(AssetCVEMatch.cve_id, func.min(AssetCVEMatch.detected_at).label("first_det"))
        .group_by(AssetCVEMatch.cve_id)
        .order_by(_order)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    if not cve_page:
        return Page[GroupedMatchOut](items=[], total=total, page=page, page_size=page_size)

    cve_ids_page = [row.cve_id for row in cve_page]

    # Fetch all matches for those CVEs (preserving filters except pagination)
    all_rows = (
        _base_qry()
        .filter(AssetCVEMatch.cve_id.in_(cve_ids_page))
        .all()
    )

    # Group in Python
    groups: dict[str, dict] = {}
    for m, a, c in all_rows:
        if m.cve_id not in groups:
            groups[m.cve_id] = {
                "cve_id": c.cve_id,
                "severity": c.severity,
                "cvss_v3_score": float(c.cvss_v3_score) if c.cvss_v3_score is not None else None,
                "cvss_v3_vector": c.cvss_v3_vector,
                "is_kev": c.is_kev,
                "epss_score": float(c.epss_score) if c.epss_score is not None else None,
                "epss_percentile": float(c.epss_percentile) if c.epss_percentile is not None else None,
                "assets": [],
                "match_ids": [],
                "statuses": [],
                "detected_at": m.detected_at,
            }
        g = groups[m.cve_id]
        label = f"{a.product} {a.version_friendly}" + (f" @ {a.hostname}" if a.hostname else "")
        g["assets"].append(AssetRef(id=a.id, label=label))
        g["match_ids"].append(m.id)
        g["statuses"].append(m.status)
        if m.detected_at and m.detected_at < g["detected_at"]:
            g["detected_at"] = m.detected_at

    items = []
    for cid in cve_ids_page:
        if cid not in groups:
            continue
        g = groups[cid]
        worst = min(g["statuses"], key=lambda s: _STATUS_PRIORITY.get(s, 99))
        items.append(GroupedMatchOut(
            cve_id=g["cve_id"], severity=g["severity"], cvss_v3_score=g["cvss_v3_score"],
            cvss_v3_vector=g["cvss_v3_vector"],
            is_kev=g["is_kev"], epss_score=g["epss_score"], epss_percentile=g["epss_percentile"],
            asset_count=len(g["assets"]), assets=g["assets"],
            match_ids=g["match_ids"], status=worst, detected_at=g["detected_at"],
        ))

    return Page[GroupedMatchOut](items=items, total=total, page=page, page_size=page_size)


# ── All-IDs (for cross-page select-all) ─────────────────────────────────────

@router.get("/all-ids")
def all_match_ids(
    asset_id: Optional[int] = None,
    cve_id: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    kev_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    detected_date: Optional[date] = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    """Return all AssetCVEMatch IDs matching current filters — used by select-all across pages."""
    qry = (
        db.query(AssetCVEMatch.id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
    )
    if asset_id is not None:
        qry = qry.filter(AssetCVEMatch.asset_id == asset_id)
    if cve_id:
        qry = qry.filter(AssetCVEMatch.cve_id == cve_id)
    qry = _apply_q_filter(qry, q)
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if new_only:
        threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        new_cve_ids = (
            db.query(AssetCVEMatch.cve_id)
            .join(Asset, Asset.id == AssetCVEMatch.asset_id)
            .filter(
                AssetCVEMatch.asset_version_history_id.is_(None),
                Asset.status == "active",
            )
            .group_by(AssetCVEMatch.cve_id)
            .having(func.max(AssetCVEMatch.detected_at) >= threshold)
            .subquery()
        )
        qry = qry.filter(AssetCVEMatch.cve_id.in_(new_cve_ids))
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    if published_year is not None:
        from sqlalchemy import extract
        qry = qry.filter(extract('year', CVECache.published_date) == published_year)
    if introduced_after is not None:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime(
            introduced_after.year, introduced_after.month, introduced_after.day))
    if detected_date is not None:
        day_start = datetime(detected_date.year, detected_date.month, detected_date.day)
        qry = qry.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))
    ids = [row[0] for row in qry.limit(100_000).all()]
    return {"ids": ids, "total": len(ids)}


# ── Export and bulk-update MUST come before /{match_id} ──────────────────────

def _rows_to_csv(rows: list) -> StreamingResponse:
    from app.api.export import cvss_access_label, sanitize_csv_cell
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["CVE ID", "Severity", "CVSS", "Access (Attacker x Creds)", "EPSS Score", "EPSS Percentile", "KEV",
                "Description", "Asset", "Confidence", "Status", "Detected", "Mitigated", "Notes"])
    for m, a, c in rows:
        label = f"{a.product} {a.version_friendly}" + (f" @ {a.hostname}" if a.hostname else "")
        raw_row = [
            c.cve_id,
            c.severity or "",
            c.cvss_v3_score if c.cvss_v3_score is not None else "",
            cvss_access_label(c.cvss_v3_vector),
            round(float(c.epss_score), 4) if c.epss_score is not None else "",
            round(float(c.epss_percentile), 4) if c.epss_percentile is not None else "",
            "Yes" if c.is_kev else "No",
            c.description or "",
            label,
            m.match_confidence,
            m.status,
            m.detected_at.strftime("%Y-%m-%d %H:%M") if m.detected_at else "",
            m.mitigated_date.strftime("%Y-%m-%d") if m.mitigated_date else "",
            m.notes or "",
        ]
        w.writerow([sanitize_csv_cell(cell) for cell in raw_row])
    out.seek(0)
    return StreamingResponse(
        io.BytesIO(out.getvalue().encode("utf-8-sig")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities.csv"},
    )


@router.get("/export")
def export_matches(
    asset_id: Optional[int] = None,
    cve_id: Optional[str] = None,
    q: Optional[str] = Query(default=None, max_length=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    kev_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    detected_date: Optional[date] = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    qry = (
        db.query(AssetCVEMatch, Asset, CVECache)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
        )
    )
    if asset_id is not None:
        qry = qry.filter(AssetCVEMatch.asset_id == asset_id)
    else:
        qry = qry.filter(Asset.status == "active")
    if cve_id:
        qry = qry.filter(AssetCVEMatch.cve_id == cve_id)
    qry = _apply_q_filter(qry, q)
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if new_only:
        threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        new_cve_ids = (
            db.query(AssetCVEMatch.cve_id)
            .join(Asset, Asset.id == AssetCVEMatch.asset_id)
            .filter(
                AssetCVEMatch.asset_version_history_id.is_(None),
                Asset.status == "active",
            )
            .group_by(AssetCVEMatch.cve_id)
            .having(func.max(AssetCVEMatch.detected_at) >= threshold)
            .subquery()
        )
        qry = qry.filter(AssetCVEMatch.cve_id.in_(new_cve_ids))
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    if published_year is not None:
        from sqlalchemy import extract
        qry = qry.filter(extract('year', CVECache.published_date) == published_year)
    if introduced_after is not None:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime(
            introduced_after.year, introduced_after.month, introduced_after.day))
    if detected_date is not None:
        day_start = datetime(detected_date.year, detected_date.month, detected_date.day)
        qry = qry.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))
    rows = qry.order_by(AssetCVEMatch.detected_at.desc()).limit(10000).all()
    return _rows_to_csv(rows)


class SelectedExport(BaseModel):
    ids: list[int]


@router.post("/export/selected", dependencies=[Depends(verify_csrf)])
def export_selected_matches(
    payload: SelectedExport,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Export only the explicitly selected match IDs."""
    if not payload.ids:
        return _rows_to_csv([])
    rows = (
        db.query(AssetCVEMatch, Asset, CVECache)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .filter(AssetCVEMatch.id.in_(payload.ids))
        .order_by(AssetCVEMatch.detected_at.desc())
        .all()
    )
    return _rows_to_csv(rows)


@router.post("/bulk-update", response_model=StatusResponse, dependencies=[Depends(verify_csrf)])
def bulk_update_matches(
    payload: BulkMatchUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    if payload.status not in VALID_STATUSES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid status: {payload.status}")

    target_ids = list(payload.ids or [])
    if payload.all_matching and payload.filters is not None:
        flt = payload.filters
        fq = (
            db.query(AssetCVEMatch.id)
            .join(Asset, Asset.id == AssetCVEMatch.asset_id)
            .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
            .filter(
                AssetCVEMatch.asset_version_history_id.is_(None),
                Asset.status == "active",
            )
        )
        fq = _apply_q_filter(fq, flt.get("q"))
        if flt.get("status"):
            fq = fq.filter(AssetCVEMatch.status == flt["status"])
        if flt.get("severity"):
            fq = fq.filter(CVECache.severity == flt["severity"].upper())
        if flt.get("kev_only") == "true":
            fq = fq.filter(CVECache.is_kev.is_(True))
        if flt.get("new_only") == "true":
            threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
            new_cve_ids = (
                db.query(AssetCVEMatch.cve_id)
                .join(Asset, Asset.id == AssetCVEMatch.asset_id)
                .filter(
                    AssetCVEMatch.asset_version_history_id.is_(None),
                    Asset.status == "active",
                )
                .group_by(AssetCVEMatch.cve_id)
                .having(func.max(AssetCVEMatch.detected_at) >= threshold)
                .subquery()
            )
            fq = fq.filter(AssetCVEMatch.cve_id.in_(new_cve_ids))
        if flt.get("epss_min"):
            try:
                fq = fq.filter(CVECache.epss_score >= float(flt["epss_min"]))
            except ValueError:
                pass
        if flt.get("published_year"):
            from sqlalchemy import extract
            try:
                fq = fq.filter(extract("year", CVECache.published_date) == int(flt["published_year"]))
            except ValueError:
                pass
        if flt.get("introduced_after"):
            try:
                ia = date.fromisoformat(flt["introduced_after"])
                fq = fq.filter(AssetCVEMatch.detected_at >= datetime(ia.year, ia.month, ia.day))
            except ValueError:
                pass
        if flt.get("detected_date"):
            try:
                dd = date.fromisoformat(flt["detected_date"])
                day_start = datetime(dd.year, dd.month, dd.day)
                fq = fq.filter(AssetCVEMatch.detected_at >= day_start, AssetCVEMatch.detected_at < day_start + timedelta(days=1))
            except ValueError:
                pass
        target_ids = [r[0] for r in fq.all()]

    if not target_ids:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No IDs provided")
    update_vals: dict = {"status": payload.status}
    if payload.notes is not None:
        update_vals["notes"] = payload.notes
    # Mirror the single PUT path: when bulk-mitigating, stamp who/when so
    # downstream SLA / age-of-mitigation reporting (and CSV exports) aren't
    # left with NULL Mitigated columns.
    if payload.status == "mitigated":
        update_vals["mitigated_date"] = datetime.now(timezone.utc).replace(tzinfo=None)
        update_vals["mitigated_by"] = user.username
    else:
        update_vals["mitigated_date"] = None
        update_vals["mitigated_by"] = None
    updated = 0
    for i in range(0, len(target_ids), 1000):
        chunk = target_ids[i : i + 1000]
        updated += (
            db.query(AssetCVEMatch)
            .filter(AssetCVEMatch.id.in_(chunk))
            .update(update_vals, synchronize_session=False)
        )
    ctx = request_context(request)
    write_audit(
        db, user_id=user.id, actor_username=user.username,
        action="match.bulk_update", resource_type="match", resource_id="bulk",
        details={
            "ids": target_ids[:50],
            "all_matching": payload.all_matching,
            "status": payload.status,
            "count": updated,
        },
        ip_address=ctx["ip"], user_agent=ctx["user_agent"],
    )
    db.commit()
    return StatusResponse(status="ok", message=f"{updated} match(es) updated")


# ── Single-match routes ───────────────────────────────────────────────────────

@router.put("/{match_id}", response_model=StatusResponse,
            dependencies=[Depends(verify_csrf)])
def update_match(
    match_id: int,
    payload: MatchUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    ctx = request_context(request)
    m = db.query(AssetCVEMatch).filter(AssetCVEMatch.id == match_id).one_or_none()
    if m is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Match not found")

    before = {"status": m.status, "mitigation_method": m.mitigation_method, "notes": m.notes}
    if payload.status:
        if payload.status not in VALID_STATUSES:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"Invalid status: {payload.status}")
        m.status = payload.status
        if payload.status == "mitigated":
            m.mitigated_date = datetime.now(timezone.utc).replace(tzinfo=None)
            m.mitigated_by = user.username
        else:
            m.mitigated_date = None
            m.mitigated_by = None
    if payload.mitigation_method is not None:
        m.mitigation_method = payload.mitigation_method
    if payload.notes is not None:
        m.notes = payload.notes
    after = {"status": m.status, "mitigation_method": m.mitigation_method, "notes": m.notes}

    write_audit(db, user_id=user.id, actor_username=user.username,
                action="match.update", resource_type="match", resource_id=str(m.id),
                details={"before": before, "after": after, "cve_id": m.cve_id,
                         "asset_id": m.asset_id},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok")
