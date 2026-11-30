"""Common FastAPI dependencies: auth, role, db session, request context."""
from __future__ import annotations

from typing import Optional

from fastapi import Cookie, Depends, HTTPException, Header, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.services.auth_service import decode_access_token
from app.utils.time import utc_naive_now

COOKIE_NAME = "cve_session"
CSRF_COOKIE_NAME = "cve_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


def authenticate_token(token: Optional[str], db: Session, *, touch_last_seen: bool = False) -> Optional[User]:
    """Shared token-validation core used by both ``current_user`` (API deps)
    and ``routes/pages._resolve_user`` (HTML auth gate). Returns the validated
    User or None — callers raise 401 / redirect themselves.

    Steps:
      1. decode JWT (signature + expiry)
      2. look up user by ``sub``; must be active
      3. if the token carries a ``jti``, ensure the matching ``user_sessions``
         row exists and ``revoked_at IS NULL``
      4. optionally bump ``last_seen_at`` (only the API path does this — page
         renders don't want the side effect)

    Rule 8 in architecture.md requires this single source of truth — changing
    one auth path without the other would let a revoked session render HTML
    shells even though the API would 401.
    """
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    try:
        user_id = int(payload.get("sub", 0))
    except (ValueError, TypeError):
        return None
    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).one_or_none()
    if user is None:
        return None

    jti = payload.get("jti")
    if not jti:
        return None
    from app.models.session import UserSession
    sess = db.query(UserSession).filter(UserSession.jti == jti).one_or_none()
    if sess is None or sess.revoked_at is not None:
        return None
    if touch_last_seen and (utc_naive_now() - sess.last_seen_at).total_seconds() > 300:
        sess.last_seen_at = utc_naive_now()
        db.commit()
    return user


_PASSWORD_CHANGE_ALLOWED_SUFFIXES = (
    "/api/auth/change-password",
    "/api/auth/logout",
    "/api/auth/me",
)


def current_user(
    request: Request,
    cve_session: Optional[str] = Cookie(default=None, alias=COOKIE_NAME),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the user from the session cookie or Bearer token.

    Cookies are used for browser sessions; Authorization: Bearer is allowed for
    programmatic clients.
    """
    token = cve_session
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:]
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    user = authenticate_token(token, db, touch_last_seen=True)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired session")
    if user.must_change_password and not request.url.path.endswith(_PASSWORD_CHANGE_ALLOWED_SUFFIXES):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Password change required before accessing this resource",
        )
    return user


def current_admin(user: User = Depends(current_user)) -> User:
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")
    return user


def current_superadmin(user: User = Depends(current_user)) -> User:
    if user.role != "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Superadmin role required")
    return user


import ipaddress

_TRUSTED_PROXY_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.65.0/24"),
)


def is_trusted_proxy_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    if ip_str == "testclient":
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _TRUSTED_PROXY_NETS)
    except ValueError:
        return False


def resolve_client_ip(request: Request) -> str | None:
    """Return the effective client IP, honouring X-Real-IP / X-Forwarded-For
    ONLY when the direct TCP peer is a trusted local/Docker reverse proxy.
    """
    peer_ip = (request.client.host if request.client else "") or ""
    if is_trusted_proxy_ip(peer_ip):
        xri = (request.headers.get("x-real-ip") or "").strip()
        if xri:
            return xri
        xff = (request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            return xff.split(",")[0].strip()
    return peer_ip or None


def request_context(request: Request) -> dict:
    return {
        "ip": resolve_client_ip(request),
        "user_agent": (request.headers.get("user-agent") or "")[:500],
    }


def verify_csrf(
    request: Request,
    cve_csrf: Optional[str] = Cookie(default=None, alias=CSRF_COOKIE_NAME),
    x_csrf_token: Optional[str] = Header(default=None, alias=CSRF_HEADER_NAME),
) -> None:
    """Double-submit CSRF check for state-changing browser requests.

    Skipped for safe methods and for non-cookie auth (Bearer header).
    """
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.headers.get("authorization", "").lower().startswith("bearer "):
        return
    if not cve_csrf or not x_csrf_token or cve_csrf != x_csrf_token:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF check failed")
