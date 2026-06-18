"""Scan notifications — new vulnerability and intel counts per completed scan."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import current_user, verify_csrf
from app.database import get_db
from app.models import User
from app.models.notification import ScanNotification

router = APIRouter(prefix="/api/notifications", tags=["notifications"])

_WINDOW_DAYS = 7


@router.get("")
def list_notifications(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=_WINDOW_DAYS)
    rows = (
        db.query(ScanNotification)
        .filter(ScanNotification.created_at >= cutoff)
        .order_by(ScanNotification.created_at.desc())
        .all()
    )
    seen_at = user.notif_seen_at
    unread = sum(
        1 for r in rows
        if seen_at is None or r.created_at > seen_at
    )
    total_vuln = sum(r.new_vulnerabilities for r in rows)
    total_intel = sum(r.new_intel for r in rows)
    total_advisories = sum(getattr(r, "new_advisories", 0) for r in rows)
    return {
        "count": len(rows),
        "unread": unread,
        "total_vulnerabilities": total_vuln,
        "total_intel": total_intel,
        "total_advisories": total_advisories,
        "items": [
            {
                "id": r.id,
                "job_name": r.job_name,
                "new_vulnerabilities": r.new_vulnerabilities,
                "new_intel": r.new_intel,
                "escalated_vulnerabilities": r.escalated_vulnerabilities,
                "new_kev_matches": r.new_kev_matches,
                "new_advisories": getattr(r, "new_advisories", 0),
                "created_at": r.created_at.isoformat() + "Z",
                "is_unread": seen_at is None or r.created_at > seen_at,
            }
            for r in rows
        ],
    }


@router.post("/mark-read", dependencies=[Depends(verify_csrf)])
def mark_read(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    db.query(User).filter(User.id == user.id).update(
        {"notif_seen_at": datetime.now(timezone.utc).replace(tzinfo=None)}
    )
    db.commit()
    return {"ok": True}
