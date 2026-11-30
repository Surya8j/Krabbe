"""CVE list/detail/search and external API-key lookup."""
from __future__ import annotations

import hmac
import re
import threading
import time
from collections import defaultdict, deque
from datetime import date, datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from app.utils.schemas import UTCModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api._filters import apply_text_search
from app.api.deps import current_user, resolve_client_ip, verify_csrf
from app.database import get_db
from app.models import CVECache, CVEChangeLog, User
from app.schemas.common import Page
from app.services.config_service import config
from app.services.cve_ingest import upsert_cve
from app.services.groq_client import analyse_cve
from app.services.nvd_client import fetch_cve_by_id


router = APIRouter(prefix="/api/cves", tags=["cves"])

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-API-Key, apiKey, Authorization",
}


class ExternalCVELookupRequest(BaseModel):
    cve_id: Optional[str] = None
    cve: Optional[str] = None
    key: Optional[str] = None
    api_key: Optional[str] = None
    refresh: bool = False


_LOOKUP_REFRESH_WINDOW = 60
_LOOKUP_REFRESH_MAX = 10
_lookup_refresh_lock = threading.Lock()
_lookup_refresh_buckets: dict[str, deque] = defaultdict(deque)


def _check_lookup_refresh_rate(request: Request) -> None:
    ip = resolve_client_ip(request) or "unknown"
    now = time.monotonic()
    with _lookup_refresh_lock:
        dq = _lookup_refresh_buckets[ip]
        while dq and now - dq[0] > _LOOKUP_REFRESH_WINDOW:
            dq.popleft()
        if len(dq) >= _LOOKUP_REFRESH_MAX:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too many live NVD refresh requests. Omit refresh=true or wait before retrying.",
            )
        dq.append(now)


def _verify_external_api_key(
    request: Request,
    query_key: Optional[str] = None,
    body_key: Optional[str] = None,
) -> None:
    expected = (config.get("api.external_key", "") or "").strip()
    if not expected or expected == "cve-ext-key-change-me":
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "External CVE API key is not configured in System Settings (api.external_key).",
        )

    provided = (
        request.headers.get("x-api-key")
        or request.headers.get("apikey")
        or ""
    ).strip()
    if not provided:
        auth = (request.headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    if not provided and query_key:
        provided = query_key.strip()
    if not provided and body_key:
        provided = body_key.strip()

    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid or missing API key. Provide via X-API-Key, apiKey, Authorization: Bearer <key>, or ?api_key=<key>.",
        )


def _format_iso_ms(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _build_nist_like_payload(row: CVECache, *, cached: bool) -> dict[str, Any]:
    """Return both flat CVE details and the full NIST NVD 2.0 `vulnerabilities` structure."""
    score = float(row.cvss_v3_score) if row.cvss_v3_score is not None else None
    metrics: dict[str, Any] = {}
    if score is not None or row.cvss_v3_vector or row.severity:
        metrics["cvssMetricV31"] = [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": row.cvss_v3_vector,
                    "baseScore": score,
                    "baseSeverity": row.severity,
                },
            }
        ]

    weaknesses = []
    if row.cwe_ids:
        weaknesses.append(
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": cwe} for cwe in row.cwe_ids],
            }
        )

    nvd_cve_obj = {
        "id": row.cve_id,
        "sourceIdentifier": "nvd@nist.gov",
        "published": _format_iso_ms(row.published_date),
        "lastModified": _format_iso_ms(row.last_modified_date),
        "vulnStatus": "Rejected" if row.is_rejected else "Analyzed",
        "descriptions": (
            [{"lang": "en", "value": row.description}] if row.description else []
        ),
        "metrics": metrics,
        "weaknesses": weaknesses,
        "configurations": row.configurations or [],
        "references": row.refs or [],
    }

    return {
        "cve_id": row.cve_id,
        "cached": cached,
        "source": row.source or "NVD",
        "description": row.description,
        "published_date": (row.published_date.isoformat() + "Z") if row.published_date else None,
        "last_modified_date": (row.last_modified_date.isoformat() + "Z") if row.last_modified_date else None,
        "cvss_v3_score": score,
        "cvss_v3_vector": row.cvss_v3_vector,
        "severity": row.severity,
        "cwe_ids": row.cwe_ids or [],
        "configurations": row.configurations or [],
        "references": row.refs or [],
        "is_kev": bool(row.is_kev),
        "is_rejected": bool(row.is_rejected),
        "epss_score": float(row.epss_score) if row.epss_score is not None else None,
        "epss_percentile": float(row.epss_percentile) if row.epss_percentile is not None else None,
        "epss_date": row.epss_date.isoformat() if row.epss_date else None,
        # Full NIST NVD 2.0 API compatible response envelope
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "vulnerabilities": [{"cve": nvd_cve_obj}],
    }


async def _resolve_cve_with_nist_fallback(
    raw_cve_id: str,
    db: Session,
    *,
    refresh: bool = False,
) -> tuple[CVECache, bool]:
    cve_id = (raw_cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cve_id):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"Invalid CVE ID format: {raw_cve_id!r}. Expected CVE-YYYY-NNNN.",
        )

    row = db.query(CVECache).filter(CVECache.cve_id == cve_id).one_or_none()
    if row is not None and not refresh:
        return row, True

    try:
        raw_nvd = await fetch_cve_by_id(cve_id)
    except Exception as exc:
        if row is not None:
            # If refresh failed but we have a cached copy, serve the cached copy
            return row, True
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            f"Failed to fetch {cve_id} from NIST NVD: {str(exc)[:200]}",
        )

    if not raw_nvd:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"{cve_id} was not found in local cache or on NIST NVD.",
        )

    row = upsert_cve(raw_nvd, db, return_row=True)
    if row is not None:
        db.commit()
        return row, False

    # Pre-inception CVE (< 2026-05-07): serve transient response without caching in DB
    from app.services.cve_ingest import _cvss_v3, _english_description, _extract_cwe_ids, _parse_dt
    score, vector, severity = _cvss_v3(raw_nvd)
    transient = CVECache(
        cve_id=cve_id,
        description=_english_description(raw_nvd),
        published_date=_parse_dt(raw_nvd.get("published")),
        last_modified_date=_parse_dt(raw_nvd.get("lastModified")),
        cvss_v3_score=score,
        cvss_v3_vector=vector,
        severity=severity,
        configurations=raw_nvd.get("configurations"),
        refs=raw_nvd.get("references"),
        cwe_ids=_extract_cwe_ids(raw_nvd),
        is_rejected=raw_nvd.get("vulnStatus", "").lower() == "rejected",
        is_kev=False,
        source="NVD",
    )
    return transient, False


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


@router.options("/lookup")
@router.options("/lookup/{cve_id}")
def lookup_cve_cors_preflight(cve_id: Optional[str] = None) -> Response:
    return Response(status_code=204, headers=_CORS_HEADERS)


@router.get("/lookup")
async def lookup_cve_query(
    request: Request,
    cve_id: Optional[str] = Query(default=None),
    cve: Optional[str] = Query(default=None),
    api_key: Optional[str] = Query(default=None),
    key: Optional[str] = Query(default=None),
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Open API-key authenticated endpoint (GET ?cve=CVE-YYYY-NNNN).
    Returns cached CVE details or fetches live from NIST NVD and caches it."""
    _verify_external_api_key(request, query_key=api_key or key)
    if refresh:
        _check_lookup_refresh_rate(request)
    target = cve_id or cve or ""
    row, was_cached = await _resolve_cve_with_nist_fallback(target, db, refresh=refresh)
    return JSONResponse(_build_nist_like_payload(row, cached=was_cached), headers=_CORS_HEADERS)


@router.get("/lookup/{cve_id}")
async def lookup_cve_path(
    cve_id: str,
    request: Request,
    api_key: Optional[str] = Query(default=None),
    key: Optional[str] = Query(default=None),
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Open API-key authenticated endpoint (GET /api/cves/lookup/CVE-YYYY-NNNN).
    Returns cached CVE details or fetches live from NIST NVD and caches it."""
    _verify_external_api_key(request, query_key=api_key or key)
    if refresh:
        _check_lookup_refresh_rate(request)
    row, was_cached = await _resolve_cve_with_nist_fallback(cve_id, db, refresh=refresh)
    return JSONResponse(_build_nist_like_payload(row, cached=was_cached), headers=_CORS_HEADERS)


@router.post("/lookup")
async def lookup_cve_post(
    payload: ExternalCVELookupRequest,
    request: Request,
    api_key: Optional[str] = Query(default=None),
    key: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Open API-key authenticated endpoint (POST /api/cves/lookup).
    Accepts JSON `{"cve": "CVE-YYYY-NNNN"}` or `{"cve_id": "CVE-YYYY-NNNN"}`.
    Returns cached CVE details or fetches live from NIST NVD and caches it."""
    _verify_external_api_key(
        request,
        query_key=api_key or key,
        body_key=payload.api_key or payload.key,
    )
    if payload.refresh:
        _check_lookup_refresh_rate(request)
    target = payload.cve_id or payload.cve or ""
    row, was_cached = await _resolve_cve_with_nist_fallback(
        target, db, refresh=payload.refresh
    )
    return JSONResponse(_build_nist_like_payload(row, cached=was_cached), headers=_CORS_HEADERS)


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
            "changed_at": r.changed_at.isoformat() + "Z" if r.changed_at else None,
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
            cvss_score=float(row.cvss_v3_score) if row.cvss_v3_score is not None else None,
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
