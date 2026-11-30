"""Session management — list and revoke user sessions."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import COOKIE_NAME, current_user, verify_csrf
from app.database import get_db
from app.models import User
from app.models.session import UserSession
from app.services.audit_service import write_audit
from app.services.auth_service import decode_access_token

router = APIRouter(prefix="/api/sessions", tags=["sessions"])


def _current_jti(request: Request) -> str | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    payload = decode_access_token(token)
    return (payload or {}).get("jti")


def _fmt(row: UserSession, current_jti: str | None = None) -> dict:
    return {
        "id": row.id,
        "jti": row.jti,
        "user_id": row.user_id,
        "ip_address": row.ip_address,
        "user_agent": row.user_agent,
        "created_at": row.created_at.isoformat() + "Z",
        "last_seen_at": row.last_seen_at.isoformat() + "Z",
        "is_active": row.revoked_at is None,
        "is_current": row.jti == current_jti,
    }


@router.get("/mine")
def my_sessions(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list:
    """List the current user's own active sessions."""
    jti = _current_jti(request)
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    return [_fmt(r, jti) for r in rows]


@router.post("/revoke/{session_id}", dependencies=[Depends(verify_csrf)])
def revoke_session(
    session_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    """Revoke a session. Users can revoke their own; admins can revoke any."""
    sess = db.query(UserSession).filter(UserSession.id == session_id).one_or_none()
    if sess is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found")
    if sess.user_id != user.id and user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot revoke another user's session")
    if sess.revoked_at is not None:
        return {"ok": True, "note": "Already revoked"}
    sess.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="session.revoke", resource_type="session",
                resource_id=str(session_id))
    db.commit()
    return {"ok": True}


@router.get("/all")
def all_sessions(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list:
    """Admin: list all active sessions across all users."""
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    jti = _current_jti(request)
    rows = (
        db.query(UserSession, User.username)
        .join(User, User.id == UserSession.user_id)
        .filter(UserSession.revoked_at.is_(None))
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    result = []
    for sess, username in rows:
        d = _fmt(sess, jti)
        d["username"] = username
        result.append(d)
    return result
