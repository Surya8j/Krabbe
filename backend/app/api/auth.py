"""Auth endpoints: login, logout, change-password, current user."""
from __future__ import annotations

import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status

logger = logging.getLogger(__name__)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import (
    COOKIE_NAME,
    CSRF_COOKIE_NAME,
    current_user,
    request_context,
    verify_csrf,
)
from app.config import settings
from app.database import get_db
from app.models import User, AuditLog
from app.services.audit_service import write_audit
from app.services.auth_service import (
    create_access_token,
    hash_password,
    is_locked,
    record_failed_login,
    record_successful_login,
    validate_password_complexity,
    verify_password,
)
from app.services.config_service import config


router = APIRouter(prefix="/api/auth", tags=["auth"])

_RATE_WINDOW  = 60   # seconds
_RATE_MAX     = 10   # total login attempts per IP per window
_rate_lock    = threading.Lock()
_rate_buckets: dict[str, deque] = defaultdict(deque)


def _check_login_rate(ip: str | None) -> None:
    """In-memory sliding-window rate limit — counts ALL login attempts (not just
    failures) so concurrent requests can't race past the check before failures
    are committed to the DB."""
    if not ip:
        return
    now = time.monotonic()
    with _rate_lock:
        dq = _rate_buckets[ip]
        while dq and now - dq[0] > _RATE_WINDOW:
            dq.popleft()
        if len(dq) >= _RATE_MAX:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                                "Too many login attempts. Please wait before retrying.")
        dq.append(now)


class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


def _set_session_cookie(response: Response, token: str) -> str:
    minutes = int(config.get("auth.session_hours", 24)) * 60
    csrf_token = secrets.token_urlsafe(32)
    secure = settings.is_production
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=minutes * 60,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        max_age=minutes * 60,
        httponly=False,  # JS reads it to send in X-CSRF-Token header
        secure=secure,
        samesite="strict",
        path="/",
    )
    return csrf_token


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict:
    ctx = request_context(request)
    _check_login_rate(ctx["ip"])
    user = db.query(User).filter(User.username == payload.username).one_or_none()

    if user is None or not user.is_active:
        # Cap actor_username to keep distributed scanners from bloating audit_log
        # with arbitrary attacker-supplied strings.
        actor_trunc = (payload.username or "")[:64]
        write_audit(db, user_id=None, actor_username=actor_trunc,
                    action="auth.login_failed",
                    details={"reason": "unknown_or_inactive"},
                    ip_address=ctx["ip"], user_agent=ctx["user_agent"])
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")

    if is_locked(user):
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="auth.login_locked",
                    ip_address=ctx["ip"], user_agent=ctx["user_agent"])
        db.commit()
        raise HTTPException(status.HTTP_423_LOCKED,
                            "Account is temporarily locked. Please try again later.")

    if not verify_password(payload.password, user.password_hash):
        record_failed_login(user, db)
        write_audit(db, user_id=user.id, actor_username=user.username,
                    action="auth.login_failed",
                    details={"reason": "wrong_password",
                             "failed_count": user.failed_login_count},
                    ip_address=ctx["ip"], user_agent=ctx["user_agent"])
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")

    record_successful_login(user, db)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="auth.login_success",
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])

    import uuid
    from app.models.session import UserSession
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # Revoke all existing sessions so new login is the only active one
    db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.revoked_at.is_(None),
    ).update({"revoked_at": now})
    jti = str(uuid.uuid4())
    db.add(UserSession(
        jti=jti, user_id=user.id,
        ip_address=ctx["ip"], user_agent=(ctx["user_agent"] or "")[:500],
    ))
    db.commit()

    token = create_access_token(user, jti=jti)
    csrf = _set_session_cookie(response, token)
    return {
        "user": {"id": user.id, "username": user.username,
                 "email": user.email, "role": user.role,
                 "must_change_password": user.must_change_password},
        "csrf_token": csrf,
    }


@router.post("/logout")
def logout(
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
    cve_session: Optional[str] = Cookie(default=None, alias=COOKIE_NAME),
) -> dict:
    # Always clear cookies — no CSRF required (logout via CSRF is not a security risk)
    _clear_session_cookie(response)
    # Best-effort audit log if the session is still valid
    from app.services.auth_service import decode_access_token
    from app.models.session import UserSession
    if cve_session:
        payload = decode_access_token(cve_session)
        if payload:
            try:
                from datetime import datetime, timezone
                user_id = int(payload.get("sub", 0))
                user = db.query(User).filter(User.id == user_id).one_or_none()
                if user:
                    ctx = request_context(request)
                    write_audit(db, user_id=user.id, actor_username=user.username,
                                action="auth.logout",
                                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
                jti = payload.get("jti")
                if jti:
                    sess = db.query(UserSession).filter(UserSession.jti == jti).one_or_none()
                    if sess:
                        sess.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)
                db.commit()
            except Exception:
                # Cookies are already cleared client-side, so logout still
                # succeeds for the user; but capture the failure so ops can
                # spot a broken audit/revoke path.
                logger.exception("logout: audit/revoke failed")
                db.rollback()
    return {"status": "logged_out"}


@router.get("/me")
def me(user: User = Depends(current_user)) -> dict:
    return {
        "id": user.id, "username": user.username, "email": user.email,
        "role": user.role, "must_change_password": user.must_change_password,
    }


@router.post("/change-password", dependencies=[Depends(verify_csrf)])
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict:
    ctx = request_context(request)
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    err = validate_password_complexity(payload.new_password)
    if err:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, err)
    if verify_password(payload.new_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "New password must differ from current password")

    import uuid
    from datetime import datetime, timezone
    from app.services.auth_service import create_access_token
    from app.models.session import UserSession
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    user.password_changed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="auth.password_changed",
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])

    # Revoke existing session and create a new one so jti stays valid
    old_token = request.cookies.get(COOKIE_NAME)
    if old_token:
        from app.services.auth_service import decode_access_token
        old_payload = decode_access_token(old_token)
        if old_payload and old_payload.get("jti"):
            old_sess = db.query(UserSession).filter(
                UserSession.jti == old_payload["jti"]
            ).one_or_none()
            if old_sess:
                old_sess.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)

    jti = str(uuid.uuid4())
    db.add(UserSession(
        jti=jti, user_id=user.id,
        ip_address=ctx["ip"], user_agent=(ctx["user_agent"] or "")[:500],
    ))
    db.commit()

    token = create_access_token(user, jti=jti)
    new_csrf = _set_session_cookie(response, token)
    return {"status": "ok", "csrf_token": new_csrf}
