"""Shared CVE Intelligence filter pipeline.

``/api/news`` (the on-screen feed + stats) and ``/api/export/intel`` (CSV
download of "what's on screen") used to apply the same filter set in two
places. They drifted: export ignored ``q``, ``watchlist``, ``changed_only``,
and ``new_only`` — so an operator could export "everything I'm seeing"
and get a different row set.

``IntelFilterParams`` is the canonical input shape; ``build_intel_query``
is the single source of truth for how those filters compose. Both
endpoints feed identical objects through this module — if you need to add
a new filter, add it here and both surfaces pick it up.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Query, Session

from app.api._filters import apply_text_search, ignored_cves_subquery
from app.models import CVECache, User
from app.services.config_service import config
from app.utils.time import utc_naive_now


@dataclass
class IntelFilterParams:
    """Inputs accepted by ``build_intel_query``.

    News uses ``kev_only: bool`` (true = KEV-only); export uses ``kev:
    Optional[bool]`` where False means "exclude KEV". We normalise to a
    single ``Optional[bool]`` here: None = any, True = KEV only, False =
    non-KEV only. ``IntelFilterParams.from_news_kev_only(...)`` is the
    bridge helper for the news endpoint.
    """
    since: Optional[date] = None
    all_time: bool = False
    q: Optional[str] = None
    watchlist: Optional[str] = None
    severity: Optional[str] = None
    kev: Optional[bool] = None
    epss_min: Optional[float] = None
    changed_only: bool = False
    new_only: bool = False
    exclude_unknown: bool = True


def default_since() -> date:
    """Default lookback for the intel feed — configurable via
    ``display.default_news_window_days`` (admin settings)."""
    days = int(config.get("display.default_news_window_days", 90))
    return (datetime.now(timezone.utc) - timedelta(days=days)).date()


def build_intel_query(
    db: Session,
    user: User,
    params: IntelFilterParams,
) -> tuple[Query, Optional[date]]:
    """Return ``(query, effective_since)`` honouring every filter in
    ``params``. ``effective_since`` is the date cutoff actually applied
    (or None if the window was skipped because the user is doing a
    targeted query — text search, watchlist, changed_only, new_only, or
    all_time). Callers use it for the ``since`` field in stats responses.

    Order of filters matches the original news endpoint exactly so we
    don't introduce SQL-plan drift between the two views.
    """
    qry = db.query(CVECache).filter(CVECache.is_rejected.is_(False))

    # Date window — skip for targeted queries so a "?q=log4j" finds matches
    # outside the default 90-day window. all_time is the explicit opt-out.
    skip_window = (
        params.all_time
        or bool(params.q)
        or bool(params.watchlist)
        or params.changed_only
        or params.new_only
    )
    effective_since = None if skip_window else (params.since or default_since())
    if effective_since:
        qry = qry.filter(
            CVECache.published_date >= datetime.combine(effective_since, datetime.min.time())
        )

    if params.exclude_unknown:
        qry = qry.filter(CVECache.severity.isnot(None))
    if params.epss_min is not None:
        qry = qry.filter(CVECache.epss_score >= params.epss_min)
    qry = apply_text_search(qry, [CVECache.cve_id, CVECache.description], params.q)
    qry = apply_text_search(qry, [CVECache.cve_id, CVECache.description], params.watchlist, sep=",")
    qry = qry.filter(CVECache.cve_id.notin_(ignored_cves_subquery(user, db)))

    if params.severity:
        qry = qry.filter(CVECache.severity == params.severity.upper())
    if params.kev is True:
        qry = qry.filter(CVECache.is_kev.is_(True))
    elif params.kev is False:
        qry = qry.filter(CVECache.is_kev.is_(False))
    if params.changed_only:
        qry = qry.filter(
            CVECache.any_field_changed_at >= utc_naive_now() - timedelta(days=7)
        )
    if params.new_only:
        qry = qry.filter(
            CVECache.first_cached_at >= utc_naive_now() - timedelta(hours=24)
        )

    return qry, effective_since
