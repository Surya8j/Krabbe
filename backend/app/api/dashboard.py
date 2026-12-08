"""Dashboard data endpoints."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.database import get_db
from app.models import Asset, AssetCVEMatch, CVECache, JobRun, User
from app.services.config_service import config


router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


class FailedJob(BaseModel):
    job_name: str
    failed_at: Optional[str]
    error: Optional[str]


class Overview(BaseModel):
    total_assets: int
    open_matches: int
    wip: int
    mitigated: int
    kev_open: int
    by_severity: dict[str, int]
    last_sync: Optional[str]
    last_sync_count: Optional[int]
    sync_stale: bool
    failed_jobs: list[FailedJob]


@router.get("/overview", response_model=Overview)
def overview(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Overview:
    total_assets = db.query(func.count(Asset.id)).filter(Asset.status == "active").scalar() or 0

    # Count distinct CVE IDs per status — matches vulnerabilities page grouping
    status_counts = dict(
        db.query(AssetCVEMatch.status, func.count(AssetCVEMatch.cve_id.distinct()))
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .group_by(AssetCVEMatch.status).all()
    )

    by_sev = dict(
        db.query(CVECache.severity, func.count(AssetCVEMatch.cve_id.distinct()))
        .join(AssetCVEMatch, AssetCVEMatch.cve_id == CVECache.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.status.in_(("open", "wip")),
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .group_by(CVECache.severity).all()
    )

    last_run = (
        db.query(JobRun)
        .filter(JobRun.job_name.in_(("cve_fetch", "manual_scan", "match_scan")),
                JobRun.status.in_(("success", "partial")))
        .order_by(JobRun.completed_at.desc()).first()
    )

    # Stale if never synced or last success/partial was >24h ago
    if last_run and last_run.completed_at:
        sync_stale = (datetime.now(timezone.utc).replace(tzinfo=None) - last_run.completed_at).total_seconds() > 86400
        last_sync = last_run.completed_at.isoformat() + "Z"
        last_sync_count = last_run.items_processed
    else:
        latest_cve_ts = db.query(func.max(CVECache.first_cached_at)).scalar()
        cve_count = db.query(func.count(CVECache.cve_id)).scalar() or 0
        if latest_cve_ts and cve_count > 0:
            sync_stale = (datetime.now(timezone.utc).replace(tzinfo=None) - latest_cve_ts).total_seconds() > 86400
            last_sync = latest_cve_ts.isoformat() + "Z"
            last_sync_count = cve_count
        else:
            sync_stale = True
            last_sync = None
            last_sync_count = None

    # Recent failures in the past 48h, excluding user-initiated cancels, one per job
    raw_failed = (
        db.query(JobRun)
        .filter(
            JobRun.status == "failed",
            JobRun.completed_at >= datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=48),
            or_(JobRun.error_message.is_(None),
                ~JobRun.error_message.like("Cancelled by %")),
        )
        .order_by(JobRun.completed_at.desc())
        .limit(20)
        .all()
    )
    # Pre-fetch the latest success per job_name in one grouped query so the
    # "has this been recovered?" check is O(1) instead of N round-trips.
    relevant_jobs = list({r.job_name for r in raw_failed})
    latest_success_by_job: dict[str, datetime] = {}
    if relevant_jobs:
        rows = (
            db.query(JobRun.job_name, func.max(JobRun.completed_at))
            .filter(JobRun.job_name.in_(relevant_jobs), JobRun.status == "success")
            .group_by(JobRun.job_name)
            .all()
        )
        latest_success_by_job = {name: ts for name, ts in rows if ts is not None}

    seen: set[str] = set()
    failed_jobs: list[FailedJob] = []
    for r in raw_failed:
        if r.job_name in seen:
            continue
        seen.add(r.job_name)
        recovered_at = latest_success_by_job.get(r.job_name)
        if recovered_at and r.completed_at and recovered_at > r.completed_at:
            continue
        failed_jobs.append(FailedJob(
            job_name=r.job_name,
            failed_at=r.completed_at.isoformat() + "Z" if r.completed_at else None,
            error=(r.error_message or "")[:120] or None,
        ))

    kev_open = (
        db.query(func.count(AssetCVEMatch.cve_id.distinct()))
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.status.in_(("open", "wip")),
            CVECache.is_kev.is_(True),
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .scalar() or 0
    )

    return Overview(
        total_assets=total_assets,
        open_matches=int(status_counts.get("open", 0)),
        wip=int(status_counts.get("wip", 0)),
        mitigated=int(status_counts.get("mitigated", 0)),
        kev_open=int(kev_open),
        by_severity={k or "UNKNOWN": int(v) for k, v in by_sev.items()},
        last_sync=last_sync,
        last_sync_count=last_sync_count,
        sync_stale=sync_stale,
        failed_jobs=failed_jobs,
    )


class TimelinePoint(BaseModel):
    date: str
    count: int = 0
    intel_count: int = 0
    ghsa_count: int = 0
    by_severity: dict[str, int] = {}  # {"CRITICAL": 3, "HIGH": 7, ...}


@router.get("/timeline", response_model=list[TimelinePoint])
def timeline(
    days: Optional[int] = None,
    year: Optional[int] = Query(default=None, ge=2000, le=2100),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[TimelinePoint]:
    """Daily Asset detections + CVE Intel + GitHub Advisory findings.

    ``year`` returns Jan 1 → Dec 31 of that year (powers the heatmap on the
    dashboard). ``days`` returns the trailing-N window (powers the 7d-vs-
    prev trend stat). ``year`` wins when both are set.
    """
    from app.api._filters import apply_text_search, ignored_cves_subquery, like_escape
    from app.models.ghsa import GHSAAffected, GHSACache
    from app.models.watchlist import UserWatchlistKeyword

    wl_keywords = [
        kw.keyword.strip()
        for kw in db.query(UserWatchlistKeyword)
        .filter(UserWatchlistKeyword.user_id == user.id)
        .all()
        if kw.keyword and kw.keyword.strip()
    ]

    if year is not None:
        start = datetime(year, 1, 1)
        end = datetime(year + 1, 1, 1)
    else:
        if days is None:
            days = int(config.get("display.default_dashboard_range_days", 30))
        start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
        end = None

    # 1. Asset vulnerability detections — open matches only, counting distinct
    # CVE IDs by their earliest active detection date so the heatmap total
    # matches the Dashboard Vulnerabilities (open) KPI chip.
    per_cve_sub = (
        db.query(
            AssetCVEMatch.cve_id.label("cve_id"),
            CVECache.severity.label("sev"),
            func.min(AssetCVEMatch.detected_at).label("first_detected"),
        )
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            AssetCVEMatch.status == "open",
            Asset.status == "active",
        )
        .group_by(AssetCVEMatch.cve_id, CVECache.severity)
        .subquery()
    )
    qry = (
        db.query(
            func.date_trunc("day", per_cve_sub.c.first_detected).label("d"),
            per_cve_sub.c.sev.label("sev"),
            func.count(per_cve_sub.c.cve_id).label("n"),
        )
        .filter(per_cve_sub.c.first_detected >= start)
    )
    if end is not None:
        qry = qry.filter(per_cve_sub.c.first_detected < end)

    out: dict[str, TimelinePoint] = {}
    for d, sev, n in qry.group_by("d", "sev").order_by("d").all():
        if d is None:
            continue
        key = d.date().isoformat()
        pt = out.setdefault(key, TimelinePoint(date=key))
        pt.count += int(n)
        sev_key = (sev or "UNKNOWN").upper()
        pt.by_severity[sev_key] = pt.by_severity.get(sev_key, 0) + int(n)

    # 2. CVE Intel findings — restricted to the user's watchlist keyword pills
    if wl_keywords:
        intel_qry = (
            db.query(
                func.date_trunc("day", CVECache.published_date).label("d"),
                func.count(CVECache.cve_id).label("n"),
            )
            .filter(
                CVECache.is_rejected.is_(False),
                CVECache.published_date.isnot(None),
                CVECache.published_date >= start,
                CVECache.severity.isnot(None),
                func.upper(CVECache.severity) != "UNKNOWN",
                ~CVECache.cve_id.in_(ignored_cves_subquery(user, db)),
            )
        )
        intel_qry = apply_text_search(
            intel_qry, [CVECache.cve_id, CVECache.description], ",".join(wl_keywords), sep=","
        )
        if end is not None:
            intel_qry = intel_qry.filter(CVECache.published_date < end)

        for d, n in intel_qry.group_by("d").all():
            if d is None:
                continue
            key = d.date().isoformat()
            pt = out.setdefault(key, TimelinePoint(date=key))
            pt.intel_count += int(n)

    # 3. GitHub Advisory findings — restricted to the user's watchlist keyword pills
    if wl_keywords:
        esc_terms = [like_escape(t) for t in wl_keywords if t]
        pkg_wl_sub = (
            GHSAAffected.__table__.select()
            .with_only_columns(GHSAAffected.__table__.c.ghsa_id)
            .where(or_(*[GHSAAffected.__table__.c.package_name.ilike(f"%{t}%", escape="\\") for t in esc_terms]))
            .distinct()
        )
        gh_qry = (
            db.query(
                func.date_trunc("day", GHSACache.published_at).label("d"),
                func.count(GHSACache.ghsa_id).label("n"),
            )
            .filter(
                GHSACache.published_at.isnot(None),
                GHSACache.published_at >= start,
                or_(
                    *[GHSACache.ghsa_id.ilike(f"%{t}%", escape="\\") for t in esc_terms],
                    *[GHSACache.cve_id.ilike(f"%{t}%", escape="\\") for t in esc_terms],
                    *[GHSACache.summary.ilike(f"%{t}%", escape="\\") for t in esc_terms],
                    *[GHSACache.description.ilike(f"%{t}%", escape="\\") for t in esc_terms],
                    *[GHSACache.html_url.ilike(f"%{t}%", escape="\\") for t in esc_terms],
                    GHSACache.ghsa_id.in_(pkg_wl_sub),
                ),
            )
        )
        if end is not None:
            gh_qry = gh_qry.filter(GHSACache.published_at < end)

        for d, n in gh_qry.group_by("d").all():
            if d is None:
                continue
            key = d.date().isoformat()
            pt = out.setdefault(key, TimelinePoint(date=key))
            pt.ghsa_count += int(n)

    return [out[k] for k in sorted(out.keys())]


class TopCVEAsset(BaseModel):
    id: int
    label: str


class TopCVE(BaseModel):
    cve_id: str
    severity: Optional[str]
    asset_count: int
    is_kev: bool
    epss_score: Optional[float]
    assets: list[TopCVEAsset]


@router.get("/top-cves", response_model=list[TopCVE])
def top_cves(
    limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[TopCVE]:
    # Get top CVE IDs by distinct asset count
    top_rows = (
        db.query(
            AssetCVEMatch.cve_id,
            CVECache.severity, CVECache.is_kev,
            func.count(AssetCVEMatch.asset_id.distinct()).label("n"),
            CVECache.epss_score,
        )
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.status.in_(("open", "wip")),
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .group_by(AssetCVEMatch.cve_id, CVECache.severity, CVECache.is_kev, CVECache.epss_score)
        .order_by(func.count(AssetCVEMatch.asset_id.distinct()).desc())
        .limit(limit).all()
    )
    if not top_rows:
        return []

    cve_ids = [r[0] for r in top_rows]

    # Per-CVE asset detail — bounded to PER_CVE_ASSET_LIMIT rows inside SQL
    # via ROW_NUMBER(). For a CVE matching thousands of assets, Postgres
    # only materialises 25 rows per CVE instead of all of them.
    PER_CVE_ASSET_LIMIT = 25
    from sqlalchemy import select
    ranked = (
        select(
            AssetCVEMatch.cve_id.label("cve_id"),
            Asset.id.label("asset_id"),
            Asset.vendor.label("vendor"),
            Asset.product.label("product"),
            Asset.version_friendly.label("version_friendly"),
            Asset.hostname.label("hostname"),
            func.row_number().over(
                partition_by=AssetCVEMatch.cve_id,
                order_by=Asset.id,
            ).label("rn"),
        )
        .select_from(AssetCVEMatch)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .where(AssetCVEMatch.cve_id.in_(cve_ids),
               AssetCVEMatch.status.in_(("open", "wip")),
               AssetCVEMatch.asset_version_history_id.is_(None),
               Asset.status == "active")
        .distinct()
        .subquery()
    )
    asset_rows = db.execute(
        select(ranked.c.cve_id, ranked.c.asset_id, ranked.c.vendor,
               ranked.c.product, ranked.c.version_friendly, ranked.c.hostname)
        .where(ranked.c.rn <= PER_CVE_ASSET_LIMIT)
    ).all()

    assets_by_cve: dict[str, list[TopCVEAsset]] = {}
    for cve_id, a_id, vendor, product, ver, hostname in asset_rows:
        label = f"{product} {ver}" + (f" @ {hostname}" if hostname else "")
        assets_by_cve.setdefault(cve_id, []).append(TopCVEAsset(id=a_id, label=label))

    return [
        TopCVE(
            cve_id=r[0], severity=r[1], asset_count=int(r[3]), is_kev=bool(r[2]),
            epss_score=r[4],
            assets=assets_by_cve.get(r[0], []),
        )
        for r in top_rows
    ]


class CVEPublishPoint(BaseModel):
    month: str
    severity: str
    count: int


@router.get("/cve-publish-timeline", response_model=list[CVEPublishPoint])
def cve_publish_timeline(
    days: int = Query(default=1095, ge=1, le=3650),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[CVEPublishPoint]:
    # 3-year default keeps the by-month chart bounded without surprising
    # operators who expect to see the long tail of older CVE publish dates.
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    rows = (
        db.query(
            func.to_char(CVECache.published_date, "YYYY-MM").label("month"),
            CVECache.severity,
            func.count(CVECache.cve_id.distinct()).label("n"),
        )
        .join(AssetCVEMatch, AssetCVEMatch.cve_id == CVECache.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            AssetCVEMatch.asset_version_history_id.is_(None),
            AssetCVEMatch.status == "open",
            Asset.status == "active",
            CVECache.is_rejected.is_(False),
            CVECache.published_date.isnot(None),
            CVECache.published_date >= cutoff,
        )
        .group_by("month", CVECache.severity)
        .order_by("month")
        .all()
    )
    return [CVEPublishPoint(month=r.month, severity=r.severity or "UNKNOWN", count=r.n) for r in rows]


class WatchlistHitCVE(BaseModel):
    cve_id: str
    severity: Optional[str]
    is_kev: bool
    epss_score: Optional[float]
    published_date: Optional[str]
    description: Optional[str]
    is_new: bool


class WatchlistSummary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    kev: int
    keywords: list[str]
    recent: list[WatchlistHitCVE]


@router.get("/watchlist-summary", response_model=WatchlistSummary)
def watchlist_summary(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> WatchlistSummary:
    from app.models.watchlist import UserWatchlistKeyword

    keywords = [
        kw.keyword
        for kw in db.query(UserWatchlistKeyword)
        .filter(UserWatchlistKeyword.user_id == user.id)
        .order_by(UserWatchlistKeyword.created_at)
        .all()
    ]
    if not keywords:
        return WatchlistSummary(total=0, critical=0, high=0, medium=0, low=0, kev=0, keywords=[], recent=[])

    # Filter set mirrors the Intel page with "Filter by watchlist" active:
    # is_rejected=false, ignored-CVEs excluded, watchlist OR-search,
    # exclude-unknown=true, and (as build_intel_query does for any targeted
    # query) no time window. build_intel_query is the canonical pipeline so
    # the dashboard and Intel views stay in lock-step.
    from app.api._intel import IntelFilterParams, build_intel_query

    qry, _ = build_intel_query(db, user, IntelFilterParams(
        watchlist=",".join(keywords),
        exclude_unknown=True,
    ))

    stat_rows = (
        qry.with_entities(CVECache.severity, CVECache.is_kev, func.count().label("n"))
        .group_by(CVECache.severity, CVECache.is_kev)
        .all()
    )
    total = critical = high = medium = low = kev_count = 0
    for sev, is_kev, n in stat_rows:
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

    recent_rows = (
        qry.order_by(CVECache.published_date.desc().nullslast())
        .limit(8)
        .all()
    )

    seen_at = user.notif_seen_at
    return WatchlistSummary(
        total=total,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        kev=kev_count,
        keywords=keywords,
        recent=[
            WatchlistHitCVE(
                cve_id=r.cve_id,
                severity=r.severity,
                is_kev=r.is_kev,
                epss_score=r.epss_score,
                published_date=r.published_date.date().isoformat() if r.published_date else None,
                description=r.description,
                is_new=seen_at is None or (r.first_cached_at is not None and r.first_cached_at > seen_at),
            )
            for r in recent_rows
        ],
    )


# ── New KEV hits ──────────────────────────────────────────────────────────────

class NewKEVHit(BaseModel):
    cve_id: str
    severity: Optional[str]
    epss_score: Optional[float]
    asset_count: int
    detected_at: str
    description: Optional[str]


@router.get("/new-kev-hits", response_model=list[NewKEVHit])
def new_kev_hits(
    days: int = Query(default=7, ge=1, le=90),
    limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[NewKEVHit]:
    """KEV-flagged CVEs that first matched the fleet in the last N days.

    KEV (CISA Known Exploited Vulnerabilities) means active exploitation in
    the wild — these are the same-day-attention alerts. Higher signal than
    "Top affecting CVEs" which is sorted by asset count regardless of urgency.
    """
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    rows = (
        db.query(
            AssetCVEMatch.cve_id,
            CVECache.severity,
            CVECache.epss_score,
            CVECache.description,
            func.count(AssetCVEMatch.asset_id.distinct()).label("asset_count"),
            func.min(AssetCVEMatch.detected_at).label("first_detected"),
        )
        .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
        .join(Asset, Asset.id == AssetCVEMatch.asset_id)
        .filter(
            CVECache.is_kev.is_(True),
            AssetCVEMatch.detected_at >= since,
            AssetCVEMatch.status.in_(("open", "wip")),
            AssetCVEMatch.asset_version_history_id.is_(None),
            Asset.status == "active",
        )
        .group_by(
            AssetCVEMatch.cve_id, CVECache.severity,
            CVECache.epss_score, CVECache.description,
        )
        .order_by(func.min(AssetCVEMatch.detected_at).desc())
        .limit(limit)
        .all()
    )
    return [
        NewKEVHit(
            cve_id=r.cve_id,
            severity=r.severity,
            epss_score=float(r.epss_score) if r.epss_score is not None else None,
            asset_count=int(r.asset_count),
            detected_at=r.first_detected.isoformat() + "Z" if r.first_detected else "",
            description=r.description,
        )
        for r in rows
    ]


# ── Job health ────────────────────────────────────────────────────────────────

class JobHealthRow(BaseModel):
    job_name: str
    status: Optional[str]
    started_at: Optional[str]
    completed_at: Optional[str]
    items_processed: Optional[int]
    error: Optional[str]


# Same set the dashboard.js rerun whitelist uses — keep in lock-step so the
# health card matches the cron-tracked jobs operators actually expect to see.
_TRACKED_JOBS = (
    "cve_fetch", "cpe_refresh", "ghsa_fetch", "match_scan",
    "kev_refresh", "manual_scan", "watchlist_fetch", "epss_refresh",
    "retention_cleanup",
)


@router.get("/job-health", response_model=list[JobHealthRow])
def job_health(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[JobHealthRow]:
    """Last completed run per tracked job. Powers the dashboard health card —
    catches the failure mode where the page looks fine but a nightly job has
    been silently failing for days."""
    latest_ids = (
        db.query(func.max(JobRun.id))
        .filter(JobRun.job_name.in_(_TRACKED_JOBS))
        .group_by(JobRun.job_name)
        .subquery()
    )
    runs = (
        db.query(JobRun)
        .filter(JobRun.id.in_(latest_ids))
        .order_by(JobRun.job_name.asc())
        .all()
    )
    by_name = {r.job_name: r for r in runs}

    def _iso(dt: Optional[datetime]) -> Optional[str]:
        return dt.isoformat() + "Z" if dt else None

    rows: list[JobHealthRow] = []
    for name in _TRACKED_JOBS:
        r = by_name.get(name)
        if r is None:
            rows.append(JobHealthRow(
                job_name=name, status=None, started_at=None, completed_at=None,
                items_processed=None, error=None,
            ))
            continue
        rows.append(JobHealthRow(
            job_name=name,
            status=r.status,
            started_at=_iso(r.started_at),
            completed_at=_iso(r.completed_at),
            items_processed=r.items_processed,
            error=(r.error_message or "")[:160] or None,
        ))
    return rows
