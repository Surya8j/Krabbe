"""Global search endpoint — assets and CVEs."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import case, cast, nullslast, or_, Text
from sqlalchemy.orm import Session

from app.api._filters import like_escape
from app.api.deps import current_user
from app.database import get_db
from app.models.asset import Asset
from app.models.cve import CVECache


router = APIRouter(prefix="/api/search", tags=["search"])

_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


@router.get("")
def global_search(
    q: str = "",
    db: Session = Depends(get_db),
    _user: Any = Depends(current_user),
) -> dict:
    """Return up to 6 matching assets and 5 matching CVEs for the given query."""
    if len(q.strip()) < 2:
        return {"assets": [], "cves": []}

    pattern = f"%{like_escape(q.strip())}%"

    # --- Assets ---
    asset_rows = (
        db.query(Asset)
        .filter(
            Asset.status == "active",
            or_(
                Asset.vendor.ilike(pattern, escape="\\"),
                Asset.product.ilike(pattern, escape="\\"),
                Asset.hostname.ilike(pattern, escape="\\"),
                cast(Asset.ip_address, Text).ilike(pattern, escape="\\"),
            ),
        )
        .limit(6)
        .all()
    )

    assets: list[dict] = []
    for asset in asset_rows:
        label = f"{asset.product or ''} {asset.version_friendly or ''}".strip()
        sub = asset.vendor or ""
        if asset.hostname:
            sub = f"{sub} @ {asset.hostname}" if sub else asset.hostname
        assets.append(
            {
                "id": asset.id,
                "label": label,
                "sub": sub,
                "href": f"/assets/{asset.id}",
            }
        )

    # --- CVEs ---
    sev_rank = case(_SEV_ORDER, value=CVECache.severity, else_=0)
    cve_rows = (
        db.query(CVECache)
        .filter(
            CVECache.is_rejected.isnot(True),
            or_(
                CVECache.cve_id.ilike(pattern, escape="\\"),
                CVECache.description.ilike(pattern, escape="\\"),
            ),
        )
        .order_by(
            sev_rank.desc(),
            nullslast(CVECache.epss_score.desc()),
        )
        .limit(5)
        .all()
    )

    cves: list[dict] = []
    for cve in cve_rows:
        description = cve.description or ""
        label = (description[:90] + "…") if len(description) > 90 else description
        cves.append(
            {
                "id": cve.cve_id,
                "severity": cve.severity or "UNKNOWN",
                "label": label,
                "is_kev": bool(cve.is_kev),
            }
        )

    return {"assets": assets, "cves": cves}
