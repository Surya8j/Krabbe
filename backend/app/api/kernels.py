"""Kernel CVE feed — dedicated section for Linux, Windows, and Darwin kernels."""
from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Query as SAQuery, Session

from app.api._filters import apply_text_search, ignored_cves_subquery
from app.api._intel import default_since
from app.api.deps import current_user, request_context, verify_csrf
from app.database import get_db
from app.models import CVEAffectedProduct, CVECache, User
from app.models.watchlist import UserIgnoredCVE
from app.schemas.common import Page
from app.services.audit_service import write_audit
from app.utils.schemas import UTCModel
from app.utils.time import utc_naive_now

router = APIRouter(prefix="/api/kernels", tags=["kernels"])

KERNEL_KEYS = ("linux", "windows", "darwin")
KERNEL_LABELS = {
    "linux": "Linux",
    "windows": "Windows",
    "darwin": "Darwin",
}


class KernelCVEItem(UTCModel):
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
    kernels: list[str] = []
    affected_products: list[str] = []


class KernelStats(BaseModel):
    since: Optional[str]
    total: int
    critical: int
    high: int
    medium: int
    low: int
    unscored: int
    kev: int
    counts: dict[str, int]


def kernel_clause(key: str, db: Session):
    """Return the SQLAlchemy boolean clause matching CVEs for a given kernel key."""
    k = key.lower().strip()
    if k == "linux":
        linux_cpe_sub = (
            db.query(CVEAffectedProduct.cve_id)
            .filter(
                CVEAffectedProduct.vendor == "linux",
                CVEAffectedProduct.product == "linux_kernel",
            )
        )
        return or_(
            CVECache.description.ilike("%In the Linux kernel%"),
            CVECache.description.ilike("%linux kernel%"),
            CVECache.cve_id.in_(linux_cpe_sub),
        )
    if k == "windows":
        return or_(
            CVECache.description.ilike("%Windows Kernel%"),
            CVECache.description.ilike("%Windows NT Kernel%"),
            CVECache.description.ilike("%Win32K%"),
            CVECache.description.ilike("%Windows Common Log File System%"),
            CVECache.description.ilike("%Windows Ancillary Function Driver%"),
            CVECache.description.ilike("%ntoskrnl%"),
            CVECache.description.ilike("%Windows Cloud Files Mini Filter Driver%"),
            CVECache.description.ilike("%Windows Kernel-Mode%"),
        )
    if k == "darwin":
        return and_(
            ~CVECache.description.ilike("%In the Linux kernel%"),
            ~CVECache.description.ilike("%linux kernel%"),
            or_(
                CVECache.description.ilike("%XNU%"),
                CVECache.description.ilike("%IOKit%"),
                CVECache.description.ilike("%Darwin Kernel%"),
                and_(
                    or_(
                        CVECache.description.ilike("%macOS%"),
                        CVECache.description.ilike("%Mac OS X%"),
                        CVECache.description.ilike("%iPadOS%"),
                        CVECache.description.ilike("%tvOS%"),
                        CVECache.description.ilike("%watchOS%"),
                        CVECache.description.ilike("%visionOS%"),
                        CVECache.description.ilike("%fixed in iOS %"),
                    ),
                    CVECache.description.ilike("%kernel%"),
                ),
            ),
        )
    return None


def parse_kernel_keys(kernels_param: Optional[str]) -> list[str]:
    """Parse comma-separated kernel keys into validated list (defaults to all 3)."""
    if kernels_param is None:
        return list(KERNEL_KEYS)
    raw = [k.strip().lower() for k in kernels_param.split(",") if k.strip()]
    valid = [k for k in raw if k in KERNEL_KEYS]
    return valid


def classify_kernel_cve(description: Optional[str], affected_products: list[str]) -> list[str]:
    """Classify a CVE row into matching kernel labels (Linux, Windows, Darwin)."""
    desc = (description or "").lower()
    aff = " ".join(affected_products).lower()
    matched: list[str] = []

    is_linux = (
        "in the linux kernel" in desc
        or "linux kernel" in desc
        or "linux/linux_kernel" in aff
        or "linux_kernel" in aff
    )
    if is_linux:
        matched.append("Linux")

    if any(
        term in desc
        for term in (
            "windows kernel",
            "windows nt kernel",
            "win32k",
            "windows common log file system",
            "windows ancillary function driver",
            "ntoskrnl",
            "windows cloud files mini filter driver",
            "windows kernel-mode",
        )
    ):
        matched.append("Windows")

    if not is_linux and (
        "xnu" in desc
        or "iokit" in desc
        or "darwin kernel" in desc
        or (
            "kernel" in desc
            and any(
                os_name in desc
                for os_name in (
                    "macos",
                    "mac os x",
                    "ipados",
                    "tvos",
                    "watchos",
                    "visionos",
                    "fixed in ios ",
                )
            )
        )
    ):
        matched.append("Darwin")

    return matched


def build_kernels_query(
    db: Session,
    user: User,
    *,
    kernels: Optional[str] = None,
    since: Optional[date] = None,
    all_time: bool = False,
    q: Optional[str] = None,
    severity: Optional[str] = None,
    kev_only: bool = False,
    changed_only: bool = False,
    new_only: bool = False,
    epss_min: Optional[float] = None,
    exclude_unknown: bool = False,
) -> tuple[SAQuery, Optional[date]]:
    """Build filtered query for the Kernels CVE feed."""
    qry = db.query(CVECache).filter(CVECache.is_rejected.is_(False))

    selected_keys = parse_kernel_keys(kernels)
    if not selected_keys:
        # Explicitly empty selection -> match nothing
        qry = qry.filter(CVECache.cve_id == "__none__")
    else:
        clauses = [kernel_clause(k, db) for k in selected_keys]
        clauses = [c for c in clauses if c is not None]
        if clauses:
            qry = qry.filter(or_(*clauses))

    skip_window = (
        all_time
        or bool(q)
        or changed_only
        or new_only
    )
    effective_since = None if skip_window else (since or default_since())
    if effective_since:
        qry = qry.filter(
            CVECache.published_date >= datetime.combine(effective_since, datetime.min.time())
        )

    if exclude_unknown:
        qry = qry.filter(CVECache.severity.isnot(None))
    if epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= epss_min)
    qry = apply_text_search(qry, [CVECache.cve_id, CVECache.description], q)
    qry = qry.filter(CVECache.cve_id.notin_(ignored_cves_subquery(user, db)))

    if severity:
        if severity.upper() == "UNKNOWN":
            qry = qry.filter(CVECache.severity.is_(None))
        else:
            qry = qry.filter(CVECache.severity == severity.upper())
    if kev_only:
        qry = qry.filter(CVECache.is_kev.is_(True))
    if changed_only:
        qry = qry.filter(
            CVECache.any_field_changed_at >= utc_naive_now() - timedelta(days=7)
        )
    if new_only:
        qry = qry.filter(
            CVECache.first_cached_at >= utc_naive_now() - timedelta(hours=24)
        )

    return qry, effective_since


@router.get("/stats", response_model=KernelStats)
def kernel_stats(
    kernels: Optional[str] = Query(default=None, max_length=100),
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    exclude_unknown: bool = Query(default=False),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    q: Optional[str] = Query(default=None, max_length=200),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> KernelStats:
    qry, effective_since = build_kernels_query(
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
    rows = (
        qry.with_entities(CVECache.severity, CVECache.is_kev, func.count().label("n"))
        .group_by(CVECache.severity, CVECache.is_kev)
        .all()
    )
    sev_counts: dict[str, int] = {}
    kev_total = 0
    total = 0
    for sev, is_kev, n in rows:
        key = (sev or "UNKNOWN").upper()
        sev_counts[key] = sev_counts.get(key, 0) + n
        if is_kev:
            kev_total += n
        total += n

    # Compute per-kernel counts under current date/score/ignore scope so the
    # Linux / Windows / Darwin pills always show accurate live badge counts.
    base_qry = db.query(CVECache).filter(
        CVECache.is_rejected.is_(False),
        CVECache.cve_id.notin_(ignored_cves_subquery(user, db)),
    )
    if effective_since:
        base_qry = base_qry.filter(
            CVECache.published_date >= datetime.combine(effective_since, datetime.min.time())
        )
    if exclude_unknown:
        base_qry = base_qry.filter(CVECache.severity.isnot(None))

    c_linux = kernel_clause("linux", db)
    c_win = kernel_clause("windows", db)
    c_darwin = kernel_clause("darwin", db)

    per_kernel_row = base_qry.with_entities(
        func.coalesce(func.sum(case((c_linux, 1), else_=0)), 0).label("linux"),
        func.coalesce(func.sum(case((c_win, 1), else_=0)), 0).label("windows"),
        func.coalesce(func.sum(case((c_darwin, 1), else_=0)), 0).label("darwin"),
    ).one()

    return KernelStats(
        since=str(effective_since) if effective_since else None,
        total=total,
        critical=sev_counts.get("CRITICAL", 0),
        high=sev_counts.get("HIGH", 0),
        medium=sev_counts.get("MEDIUM", 0),
        low=sev_counts.get("LOW", 0),
        unscored=sev_counts.get("UNKNOWN", 0),
        kev=kev_total,
        counts={
            "linux": int(per_kernel_row.linux or 0),
            "windows": int(per_kernel_row.windows or 0),
            "darwin": int(per_kernel_row.darwin or 0),
        },
    )


@router.get("", response_model=Page[KernelCVEItem])
def list_kernel_cves(
    kernels: Optional[str] = Query(default=None, max_length=100),
    since: Optional[date] = Query(default=None),
    all_time: bool = Query(default=False),
    q: Optional[str] = Query(default=None, max_length=200),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    changed_only: bool = Query(default=False),
    new_only: bool = Query(default=False),
    epss_min: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    exclude_unknown: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[KernelCVEItem]:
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

    items: list[KernelCVEItem] = []
    for r in rows:
        aff = products_map.get(r.cve_id, [])
        item = KernelCVEItem.model_validate(r)
        item.affected_products = aff[:5]
        item.kernels = classify_kernel_cve(r.description, aff)
        items.append(item)

    return Page(items=items, total=total, page=page, page_size=page_size)


@router.post("/ignore/bulk-filter", status_code=200)
def bulk_ignore_kernels_by_filter(
    request: Request,
    kernels: Optional[str] = Query(default=None, max_length=100),
    q: Optional[str] = None,
    severity: Optional[str] = None,
    kev_only: bool = False,
    all_time: bool = False,
    since: Optional[str] = None,
    epss_min: Optional[float] = None,
    changed_only: bool = False,
    new_only: bool = False,
    exclude_unknown: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(verify_csrf),
) -> dict:
    """Ignore all kernel CVEs matching the current Kernels feed filters."""
    parsed_since: Optional[date] = None
    if since and not all_time:
        try:
            parsed_since = date.fromisoformat(since)
        except ValueError:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"Invalid since date: {since!r}",
            )
    qry, _eff = build_kernels_query(
        db,
        user,
        kernels=kernels,
        since=parsed_since,
        all_time=all_time,
        q=q,
        severity=severity,
        kev_only=kev_only,
        changed_only=changed_only,
        new_only=new_only,
        epss_min=epss_min,
        exclude_unknown=exclude_unknown,
    )
    qry = qry.with_entities(CVECache.cve_id)

    MAX_BULK = 10_000
    already_sub = (
        db.query(UserIgnoredCVE.cve_id)
        .filter(UserIgnoredCVE.user_id == user.id)
        .scalar_subquery()
    )
    qry = qry.filter(~CVECache.cve_id.in_(already_sub)).limit(MAX_BULK)

    cve_ids = [r.cve_id for r in qry.all()]
    truncated = len(cve_ids) >= MAX_BULK
    for cve_id in cve_ids:
        db.add(UserIgnoredCVE(user_id=user.id, cve_id=cve_id))
    if cve_ids:
        ctx = request_context(request)
        write_audit(
            db,
            user_id=user.id,
            actor_username=user.username,
            action="watchlist.cve.bulk_ignore_filter",
            resource_type="cve",
            resource_id="bulk_kernels",
            details={
                "count": len(cve_ids),
                "filters": {
                    "kernels": kernels,
                    "q": q,
                    "severity": severity,
                    "kev_only": kev_only,
                    "changed_only": changed_only,
                    "new_only": new_only,
                    "epss_min": epss_min,
                },
            },
            ip_address=ctx["ip"],
            user_agent=ctx["user_agent"],
        )
    db.commit()
    return {"ignored": len(cve_ids), "truncated": truncated, "max_per_request": MAX_BULK}

