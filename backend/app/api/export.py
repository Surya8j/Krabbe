"""CSV export endpoints for Intel, GitHub Advisories, Vulnerabilities, and Assets."""
from __future__ import annotations

import csv
import io
import json as json_lib
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import cast as sa_cast, extract, func
from sqlalchemy.dialects.postgresql import JSONB as PG_JSONB
from sqlalchemy.orm import Session

from app.api._filters import apply_text_search
from app.api.deps import current_user, verify_csrf
from app.database import get_db
from app.models import User
from app.models.cve import CVECache
from app.models.asset import Asset
from app.models.ghsa import GHSAAffected, GHSACache
from app.models.match import AssetCVEMatch
from app.models.watchlist import UserWatchlistKeyword

router = APIRouter(prefix="/api/export", tags=["export"])


EXPORT_LIMIT = 10000
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_AV_RE = re.compile(r"AV:([NALP])", re.IGNORECASE)
_PR_RE = re.compile(r"PR:([NLH])", re.IGNORECASE)
_AV_MAP = {"N": "remote", "A": "adjacent", "L": "local", "P": "physical"}
_PR_MAP = {"N": "anon", "L": "user", "H": "sudo"}


class SelectedIDsExportRequest(BaseModel):
    ids: list[str] = Field(..., min_length=1, max_length=10000)


def cvss_access_label(vector: Optional[str]) -> str:
    """Derive Attacker x Creds label (e.g. remote.anon, local.user) from CVSS v3/v4 vector."""
    if not vector:
        return ""
    av_m = _AV_RE.search(vector)
    pr_m = _PR_RE.search(vector)
    if not av_m or not pr_m:
        return ""
    av = av_m.group(1).upper()
    pr = pr_m.group(1).upper()
    return f"{_AV_MAP.get(av, av)}.{_PR_MAP.get(pr, pr)}"


def sanitize_csv_cell(val: Any) -> Any:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on string cells."""
    if not isinstance(val, str) or not val:
        return val
    stripped = val.lstrip(" ")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return "'" + val
    return val


def _csv_response(rows: list[list], headers: list[str], filename: str, truncated: bool = False) -> StreamingResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(headers)
    if truncated:
        w.writerow(["# WARNING: Results truncated to 10,000 rows — apply filters to narrow the export."])
    for row in rows:
        w.writerow([sanitize_csv_cell(cell) for cell in row])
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
    watchlist: Optional[str] = Query(default=None, max_length=5000),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    if ids:
        from app.api._intel import ignored_cves_subquery
        # Export only the explicitly selected CVE IDs (excluding rejected/ignored).
        cve_id_list = [i.strip() for i in ids.split(",") if i.strip()]
        rows = (
            db.query(CVECache)
            .filter(
                CVECache.cve_id.in_(cve_id_list),
                CVECache.is_rejected.is_(False),
                ~CVECache.cve_id.in_(ignored_cves_subquery(user, db)),
            )
            .all()
        )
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
        rows = qry.order_by(CVECache.published_date.desc().nullslast()).limit(EXPORT_LIMIT).all()

    headers = [
        "CVE ID", "Severity", "CVSS v3 Score", "Access (Attacker x Creds)",
        "EPSS Score", "EPSS Percentile", "KEV", "Published Date", "Description",
    ]
    data = [
        [
            r.cve_id,
            r.severity or "",
            r.cvss_v3_score if r.cvss_v3_score is not None else "",
            cvss_access_label(r.cvss_v3_vector),
            f"{r.epss_score:.4f}" if r.epss_score is not None else "",
            f"{r.epss_percentile:.4f}" if r.epss_percentile is not None else "",
            "Yes" if r.is_kev else "No",
            r.published_date.date().isoformat() if r.published_date else "",
            (r.description or "").replace("\n", " ")[:500],
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"cve_intel_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.post("/intel/selected")
def export_intel_selected(
    payload: SelectedIDsExportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> StreamingResponse:
    from app.api._intel import ignored_cves_subquery

    cve_id_list = [i.strip() for i in payload.ids if i and i.strip()][:EXPORT_LIMIT]
    rows = (
        db.query(CVECache)
        .filter(
            CVECache.cve_id.in_(cve_id_list),
            CVECache.is_rejected.is_(False),
            ~CVECache.cve_id.in_(ignored_cves_subquery(user, db)),
        )
        .order_by(CVECache.published_date.desc().nullslast())
        .all()
    )
    headers = [
        "CVE ID", "Severity", "CVSS v3 Score", "Access (Attacker x Creds)",
        "EPSS Score", "EPSS Percentile", "KEV", "Published Date", "Description",
    ]
    data = [
        [
            r.cve_id,
            r.severity or "",
            r.cvss_v3_score if r.cvss_v3_score is not None else "",
            cvss_access_label(r.cvss_v3_vector),
            f"{r.epss_score:.4f}" if r.epss_score is not None else "",
            f"{r.epss_percentile:.4f}" if r.epss_percentile is not None else "",
            "Yes" if r.is_kev else "No",
            r.published_date.date().isoformat() if r.published_date else "",
            (r.description or "").replace("\n", " ")[:500],
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"cve_intel_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.get("/kernels")
def export_kernels(
    ids: Optional[str] = Query(default=None, max_length=5000),
    kernels: Optional[str] = Query(default=None, max_length=100),
    q: Optional[str] = Query(default=None, max_length=300),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    all_time: bool = Query(default=False),
    since: Optional[date] = Query(default=None),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    from app.api.kernels import build_kernels_query, classify_kernel_cve
    from app.api._intel import ignored_cves_subquery

    if ids:
        cve_id_list = [i.strip() for i in ids.split(",") if i.strip()]
        rows = (
            db.query(CVECache)
            .filter(
                CVECache.cve_id.in_(cve_id_list),
                CVECache.is_rejected.is_(False),
                ~CVECache.cve_id.in_(ignored_cves_subquery(user, db)),
            )
            .order_by(CVECache.published_date.desc().nullslast())
            .all()
        )
    else:
        qry, _ = build_kernels_query(
            db,
            user,
            kernels=kernels,
            since=since,
            all_time=all_time,
            q=q,
            severity=severity,
            kev_only=kev_only,
            changed_only=changed_only,
            new_only=new_only,
            epss_min=epss_min,
            exclude_unknown=exclude_unknown,
        )
        rows = qry.order_by(CVECache.published_date.desc().nullslast()).limit(EXPORT_LIMIT).all()

    headers = [
        "CVE ID", "Kernel", "Severity", "CVSS v3 Score", "Access (Attacker x Creds)",
        "EPSS Score", "EPSS Percentile", "KEV", "Published Date", "Description",
    ]
    data = [
        [
            r.cve_id,
            ", ".join(classify_kernel_cve(r.description, [])),
            r.severity or "UNSCORED",
            r.cvss_v3_score if r.cvss_v3_score is not None else "",
            cvss_access_label(r.cvss_v3_vector),
            f"{r.epss_score:.4f}" if r.epss_score is not None else "",
            f"{r.epss_percentile:.4f}" if r.epss_percentile is not None else "",
            "Yes" if r.is_kev else "No",
            r.published_date.date().isoformat() if r.published_date else "",
            (r.description or "").replace("\n", " ")[:500],
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"kernel_cves_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.post("/kernels/selected")
def export_kernels_selected(
    payload: SelectedIDsExportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> StreamingResponse:
    from app.api.kernels import classify_kernel_cve
    from app.api._intel import ignored_cves_subquery

    cve_id_list = [i.strip() for i in payload.ids if i and i.strip()][:EXPORT_LIMIT]
    rows = (
        db.query(CVECache)
        .filter(
            CVECache.cve_id.in_(cve_id_list),
            CVECache.is_rejected.is_(False),
            ~CVECache.cve_id.in_(ignored_cves_subquery(user, db)),
        )
        .order_by(CVECache.published_date.desc().nullslast())
        .all()
    )
    headers = [
        "CVE ID", "Kernel", "Severity", "CVSS v3 Score", "Access (Attacker x Creds)",
        "EPSS Score", "EPSS Percentile", "KEV", "Published Date", "Description",
    ]
    data = [
        [
            r.cve_id,
            ", ".join(classify_kernel_cve(r.description, [])),
            r.severity or "UNSCORED",
            r.cvss_v3_score if r.cvss_v3_score is not None else "",
            cvss_access_label(r.cvss_v3_vector),
            f"{r.epss_score:.4f}" if r.epss_score is not None else "",
            f"{r.epss_percentile:.4f}" if r.epss_percentile is not None else "",
            "Yes" if r.is_kev else "No",
            r.published_date.date().isoformat() if r.published_date else "",
            (r.description or "").replace("\n", " ")[:500],
        ]
        for r in rows
    ]
    return _csv_response(data, headers, f"kernel_cves_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)



@router.get("/github")
def export_github(
    ids: Optional[str] = Query(default=None, max_length=5000),
    q: Optional[str] = Query(default=None, max_length=200),
    severity: Optional[str] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    watchlist: bool = Query(default=False),
    new_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    exclude_unknown: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    if ids:
        ghsa_id_list = [i.strip() for i in ids.split(",") if i.strip()]
        rows = (
            db.query(GHSACache)
            .filter(GHSACache.ghsa_id.in_(ghsa_id_list))
            .order_by(GHSACache.published_at.desc().nullslast())
            .all()
        )
    else:
        from app.api.github import _apply_filters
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
        rows = qry.order_by(GHSACache.published_at.desc().nullslast()).limit(EXPORT_LIMIT).all()

    ghsa_ids = [r.ghsa_id for r in rows]
    pkg_map: dict[str, list[str]] = {}
    if ghsa_ids:
        for a in db.query(GHSAAffected).filter(GHSAAffected.ghsa_id.in_(ghsa_ids)).all():
            rng = f" ({a.vulnerable_version_range})" if a.vulnerable_version_range else ""
            pkg_map.setdefault(a.ghsa_id, []).append(f"{a.ecosystem}:{a.package_name}{rng}")

    missing_cve_ids = [r.cve_id for r in rows if r.cve_id and (not r.cvss_vector or r.cvss_score is None)]
    cve_fb: dict[str, tuple[Optional[str], Optional[float]]] = {}
    if missing_cve_ids:
        for cid, vec, score in (
            db.query(CVECache.cve_id, CVECache.cvss_v3_vector, CVECache.cvss_v3_score)
            .filter(CVECache.cve_id.in_(missing_cve_ids))
            .all()
        ):
            cve_fb[cid] = (vec, float(score) if score is not None else None)

    headers = [
        "GHSA ID", "CVE ID", "Severity", "CVSS Score", "Access (Attacker x Creds)",
        "Affected Packages", "Published Date", "Updated Date", "URL", "Summary",
    ]
    data = []
    for r in rows:
        fb_vec, fb_score = cve_fb.get(r.cve_id, (None, None)) if r.cve_id else (None, None)
        vec = r.cvss_vector or fb_vec
        score = r.cvss_score if r.cvss_score is not None else fb_score
        data.append([
            r.ghsa_id,
            r.cve_id or "",
            r.severity or "",
            score if score is not None else "",
            cvss_access_label(vec),
            "; ".join(pkg_map.get(r.ghsa_id, [])),
            r.published_at.date().isoformat() if r.published_at else "",
            r.updated_at.date().isoformat() if r.updated_at else "",
            r.html_url or "",
            (r.summary or "").replace("\n", " ")[:500],
        ])
    return _csv_response(data, headers, f"github_advisories_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.post("/github/selected")
def export_github_selected(
    payload: SelectedIDsExportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> StreamingResponse:
    ghsa_id_list = [i.strip() for i in payload.ids if i and i.strip()][:EXPORT_LIMIT]
    rows = (
        db.query(GHSACache)
        .filter(GHSACache.ghsa_id.in_(ghsa_id_list))
        .order_by(GHSACache.published_at.desc().nullslast())
        .all()
    )
    ghsa_ids = [r.ghsa_id for r in rows]
    pkg_map: dict[str, list[str]] = {}
    if ghsa_ids:
        for a in db.query(GHSAAffected).filter(GHSAAffected.ghsa_id.in_(ghsa_ids)).all():
            rng = f" ({a.vulnerable_version_range})" if a.vulnerable_version_range else ""
            pkg_map.setdefault(a.ghsa_id, []).append(f"{a.ecosystem}:{a.package_name}{rng}")

    missing_cve_ids = [r.cve_id for r in rows if r.cve_id and (not r.cvss_vector or r.cvss_score is None)]
    cve_fb: dict[str, tuple[Optional[str], Optional[float]]] = {}
    if missing_cve_ids:
        for cid, vec, score in (
            db.query(CVECache.cve_id, CVECache.cvss_v3_vector, CVECache.cvss_v3_score)
            .filter(CVECache.cve_id.in_(missing_cve_ids))
            .all()
        ):
            cve_fb[cid] = (vec, float(score) if score is not None else None)

    headers = [
        "GHSA ID", "CVE ID", "Severity", "CVSS Score", "Access (Attacker x Creds)",
        "Affected Packages", "Published Date", "Updated Date", "URL", "Summary",
    ]
    data = []
    for r in rows:
        fb_vec, fb_score = cve_fb.get(r.cve_id, (None, None)) if r.cve_id else (None, None)
        vec = r.cvss_vector or fb_vec
        score = r.cvss_score if r.cvss_score is not None else fb_score
        data.append([
            r.ghsa_id,
            r.cve_id or "",
            r.severity or "",
            score if score is not None else "",
            cvss_access_label(vec),
            "; ".join(pkg_map.get(r.ghsa_id, [])),
            r.published_at.date().isoformat() if r.published_at else "",
            r.updated_at.date().isoformat() if r.updated_at else "",
            r.html_url or "",
            (r.summary or "").replace("\n", " ")[:500],
        ])
    return _csv_response(data, headers, f"github_advisories_{date.today()}.csv", truncated=len(rows) == EXPORT_LIMIT)


@router.get("/vulnerabilities")
def export_vulnerabilities(
    q: Optional[str] = Query(default=None, max_length=300),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    kev_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    published_year: Optional[int] = Query(default=None, ge=2000, le=2100),
    introduced_after: Optional[date] = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    from app.api.matches import _apply_q_filter
    qry = (
        db.query(AssetCVEMatch, CVECache, Asset)
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
    )
    qry = _apply_q_filter(qry, q)
    if severity:
        qry = qry.filter(CVECache.severity == severity.upper())
    if status_filter:
        qry = qry.filter(AssetCVEMatch.status == status_filter)
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if new_only:
        threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        qry = qry.filter(AssetCVEMatch.detected_at >= threshold)
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    if published_year is not None:
        qry = qry.filter(extract("year", CVECache.published_date) == published_year)
    if introduced_after is not None:
        qry = qry.filter(AssetCVEMatch.detected_at >= datetime(
            introduced_after.year, introduced_after.month, introduced_after.day))

    rows = qry.order_by(AssetCVEMatch.detected_at.desc()).limit(EXPORT_LIMIT).all()

    headers = ["CVE ID", "Asset", "Severity", "CVSS v3 Score", "Access (Attacker x Creds)", "EPSS Score",
               "KEV", "Status", "Detected At", "Mitigated Date", "Description"]
    data = [
        [
            m.cve_id,
            f"{a.product} {a.version_friendly}" + (f" @ {a.hostname}" if a.hostname else ""),
            c.severity or "",
            c.cvss_v3_score if c.cvss_v3_score is not None else "",
            cvss_access_label(c.cvss_v3_vector),
            f"{c.epss_score:.4f}" if c.epss_score is not None else "",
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
    criticality: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default="active", alias="status"),
    tag: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StreamingResponse:
    qry = db.query(Asset)
    if status_filter:
        qry = qry.filter(Asset.status == status_filter)
    if criticality:
        qry = qry.filter(Asset.criticality_code == criticality)
    if tag:
        qry = qry.filter(Asset.tags.op("@>")(sa_cast(json_lib.dumps([tag]), PG_JSONB)))
    qry = apply_text_search(qry, [Asset.vendor, Asset.product, Asset.hostname, Asset.cpe_string], q)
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
