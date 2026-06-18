"""CSV export endpoints for Intel, Vulnerabilities, and Assets."""
from __future__ import annotations

import csv
import io
from datetime import date, datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api._filters import apply_text_search
from app.api.deps import current_user
from app.database import get_db
from app.models import User
from app.models.cve import CVECache
from app.models.asset import Asset
from app.models.match import AssetCVEMatch

router = APIRouter(prefix="/api/export", tags=["export"])


EXPORT_LIMIT = 10000


def _csv_response(rows: list[list], headers: list[str], filename: str, truncated: bool = False) -> StreamingResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(headers)
    if truncated:
        w.writerow(["# WARNING: Results truncated to 10,000 rows — apply filters to narrow the export."])
    w.writerows(rows)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/intel")
def export_intel(
    ids: Optional[str] = Query(default=None, max_length=5000),
    q: Optional[str] = Query(default=None, max_length=300),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    kev: Optional[bool] = Query(default=None),  # back-compat alias; prefer kev_only
    all_time: bool = Query(default=False),
    since: Optional[date] = Query(default=None),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    watchlist: Optional[str] = Query(default=None, max_length=500),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    if ids:
        # Export only the explicitly selected CVE IDs.
        cve_id_list = [i.strip() for i in ids.split(",") if i.strip()]
        rows = db.query(CVECache).filter(CVECache.cve_id.in_(cve_id_list)).all()
    else:
        # Filter pipeline must match /api/news exactly — operators export
        # "what's on screen". changed_only / new_only used to be silently
        # dropped here (B10); they go through build_intel_query now.
        from app.api._intel import IntelFilterParams, build_intel_query
        # Normalise the KEV flag: prefer the news-aligned ``kev_only`` boolean.
        # ``kev`` is kept as a back-compat alias and only consulted when
        # ``kev_only`` was not explicitly set.
        if kev_only:
            kev_norm: Optional[bool] = True
        elif kev is not None:
            kev_norm = kev
        else:
            kev_norm = None
        params = IntelFilterParams(
            since=since, all_time=all_time, q=q, watchlist=watchlist,
            severity=severity, kev=kev_norm, epss_min=epss_min,
            changed_only=changed_only, new_only=new_only,
            exclude_unknown=exclude_unknown,
        )
        qry, _ = build_intel_query(db, user, params)
        rows = qry.order_by(CVECache.published_date.desc()).limit(EXPORT_LIMIT).all()

    headers = ["CVE ID", "Severity", "CVSS v3 Score", "EPSS Score", "EPSS Percentile",
               "KEV", "Published Date", "Description"]
    data = [
        [
            r.cve_id,
            r.severity or "",
            r.cvss_v3_score or "",
            f"{r.epss_score:.4f}" if r.epss_score else "",
            f"{r.epss_percentile:.4f}" if r.epss_percentile else "",
            "Yes" if r.is_kev else "No",
            r.published_date.date().isoformat() if r.published_date else "",
            (r.description or "").replace("\n", " ")[:500],
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"cve_intel_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.get("/vulnerabilities")
def export_vulnerabilities(
    q: Optional[str] = Query(default=None, max_length=300),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    qry = (
        db.query(AssetCVEMatch, CVECache, Asset)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
    )
    qry = apply_text_search(qry, [
        CVECache.cve_id, CVECache.description,
        Asset.vendor, Asset.product, Asset.hostname,
    ], q)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)

    rows = qry.order_by(AssetCVEMatch.detected_at.desc()).limit(EXPORT_LIMIT).all()

    headers = ["CVE ID", "Asset", "Severity", "CVSS v3 Score", "EPSS Score",
               "KEV", "Status", "Detected At", "Mitigated Date", "Description"]
    data = [
        [
            m.cve_id,
            f"{a.product} {a.version_friendly}" + (f" @ {a.hostname}" if a.hostname else ""),
            c.severity or "",
            c.cvss_v3_score or "",
            f"{c.epss_score:.4f}" if c.epss_score else "",
            "Yes" if c.is_kev else "No",
            m.status,
            m.detected_at.date().isoformat() if m.detected_at else "",
            m.mitigated_date.date().isoformat() if m.mitigated_date else "",
            (c.description or "").replace("\n", " ")[:500],
        ]
        for m, c, a in rows
    ]
    return _csv_response(data, headers, f"vulnerabilities_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.get("/assets")
def export_assets(
    q: Optional[str] = Query(default=None, max_length=300),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    qry = db.query(Asset).filter(Asset.status == "active")
    qry = apply_text_search(qry, [Asset.vendor, Asset.product, Asset.hostname], q)
    rows = qry.order_by(Asset.vendor, Asset.product).limit(EXPORT_LIMIT).all()

    headers = ["ID", "Vendor", "Product", "Version", "Hostname", "IP Address",
               "CPE String", "Asset Type", "Criticality", "Status", "Tags", "Notes"]
    data = [
        [
            r.id, r.vendor, r.product, r.version_friendly, r.hostname or "",
            str(r.ip_address) if r.ip_address else "", r.cpe_string or "",
            r.asset_type_code or "", r.criticality_code or "", r.status,
            ", ".join(r.tags) if r.tags else "", r.notes or "",
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"assets_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)
