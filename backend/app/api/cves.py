"""CVE list/detail/search."""
from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from app.utils.schemas import UTCModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api._filters import apply_text_search
from app.api.deps import current_user, verify_csrf
from app.database import get_db
from app.models import CVECache, CVEChangeLog, User
from app.schemas.common import Page
from app.services.config_service import config
from app.services.groq_client import analyse_cve


router = APIRouter(prefix="/api/cves", tags=["cves"])


class CVEOut(UTCModel):
    cve_id: str
    description: Optional[str]
    published_date: Optional[datetime]
    last_modified_date: Optional[datetime]
    cvss_v3_score: Optional[float]
    severity: Optional[str]
    is_kev: bool
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    epss_date: Optional[date]


class CVEDetail(CVEOut):
    cvss_v3_vector: Optional[str]
    configurations: Optional[list]
    refs: Optional[list]
    cwe_ids: Optional[list]


@router.get("", response_model=Page[CVEOut])
def list_cves(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    kev_only: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[CVEOut]:
    qry = db.query(CVECache).filter(CVECache.is_rejected.is_(False))
    qry = apply_text_search(qry, [CVECache.cve_id, CVECache.description], q)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    total = qry.count()
    rows = (
        qry.order_by(CVECache.published_date.desc().nullslast())
        .offset((page - 1) * page_size).limit(page_size).all()
    )
    return Page[CVEOut](
        items=[CVEOut.model_validate(r) for r in rows],
        total=total, page=page, page_size=page_size,
    )


@router.get("/{cve_id}", response_model=CVEDetail)
def get_cve(
    cve_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> CVEDetail:
    row = db.query(CVECache).filter(CVECache.cve_id == cve_id).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "CVE not found")
    return CVEDetail.model_validate(row)


@router.get("/{cve_id}/history")
def get_cve_history(
    cve_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    rows = (
        db.query(CVEChangeLog)
        .filter(CVEChangeLog.cve_id == cve_id)
        .order_by(CVEChangeLog.changed_at.desc())
        .limit(100)
        .all()
    )
    return [
        {
            "field": r.field_name,
            "old": r.old_value,
            "new": r.new_value,
            "changed_at": r.changed_at.isoformat(),
        }
        for r in rows
    ]


class AISummaryOut(BaseModel):
    cve_id: str
    summary: str
    cached: bool


@router.post("/{cve_id}/ai-analysis", response_model=AISummaryOut,
             dependencies=[Depends(verify_csrf)])
async def get_ai_analysis(
    cve_id: str,
    force: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AISummaryOut:
    if not config.get("groq.enabled", True):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "AI analysis is disabled")

    api_key = config.get("groq.api_key", "")
    if not api_key:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Groq API key not configured")

    row = db.query(CVECache).filter(CVECache.cve_id == cve_id).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "CVE not found")

    def _extract_summary(raw: str) -> str:
        # Strip legacy EXPLOIT: section from cached responses
        if "EXPLOIT:" in raw:
            return raw.split("EXPLOIT:", 1)[0].strip()
        return raw.strip()

    # Return cached summary if available and not forcing regeneration
    if row.ai_summary and not force:
        return AISummaryOut(cve_id=cve_id, summary=_extract_summary(row.ai_summary), cached=True)

    # Generate via Groq
    try:
        model = config.get("groq.model", "llama-3.3-70b-versatile")
        raw = await analyse_cve(
            cve_id=cve_id,
            description=row.description or "",
            severity=row.severity,
            cvss_score=float(row.cvss_v3_score) if row.cvss_v3_score else None,
            cvss_vector=row.cvss_v3_vector,
            cwe_ids=row.cwe_ids,
            api_key=api_key,
            model=model,
        )
    except Exception as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"AI analysis failed: {str(e)[:200]}")

    row.ai_summary = raw
    db.commit()

    return AISummaryOut(cve_id=cve_id, summary=_extract_summary(raw), cached=False)
