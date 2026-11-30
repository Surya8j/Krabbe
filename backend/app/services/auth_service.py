"""Auth primitives: password hashing, JWT, lockout helpers."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt

# Compatibility patch: Passlib 1.7.4 expects bcrypt.__about__.__version__ and
# triggers ValueError in detect_wrap_bug when bcrypt >= 4.1.0 rejects >72 byte inputs.
if hasattr(bcrypt, "hashpw"):
    _orig_hashpw = bcrypt.hashpw
    def _safe_hashpw(password, salt):
        if isinstance(password, (bytes, bytearray)) and len(password) > 72:
            password = password[:72]
        return _orig_hashpw(password, salt)
    bcrypt.hashpw = _safe_hashpw
if not hasattr(bcrypt, "__about__") and hasattr(bcrypt, "__version__"):
    class _About:
        __version__ = bcrypt.__version__
    bcrypt.__about__ = _About()

from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.config import settings
from app.models import User
from app.services.config_service import config


_pwd = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)


def _truncate_for_bcrypt(plain: str) -> str:
    """bcrypt has a hard 72-byte input limit. Truncate at the byte boundary
    (preserving valid UTF-8) so callers don't have to know."""
    encoded = plain.encode("utf-8")
    if len(encoded) <= 72:
        return plain
    truncated = encoded[:72]
    # Drop any partial multi-byte char at the end.
    while truncated:
        try:
            return truncated.decode("utf-8")
        except UnicodeDecodeError:
            truncated = truncated[:-1]
    return ""


def hash_password(plain: str) -> str:
    return _pwd.hash(_truncate_for_bcrypt(plain))


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd.verify(_truncate_for_bcrypt(plain), hashed)


def generate_temp_password(length: int = 16) -> str:
    return secrets.token_urlsafe(length)[:length]


# ---------- JWT ----------


def _session_minutes() -> int:
    return int(config.get("auth.session_hours", 24)) * 60


def create_access_token(user: User, jti: str | None = None) -> str:
    import uuid
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": jti or str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=_session_minutes())).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None


# ---------- lockout ----------


def is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.now(timezone.utc).replace(tzinfo=None)


def record_failed_login(user: User, db: Session) -> None:
    threshold = int(config.get("auth.failed_login_lockout_threshold", 5))
    minutes = int(config.get("auth.failed_login_lockout_minutes", 15))
    user.failed_login_count = (user.failed_login_count or 0) + 1
    if user.failed_login_count >= threshold:
        user.locked_until = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=minutes)
        user.failed_login_count = 0
    db.flush()


def record_successful_login(user: User, db: Session) -> None:
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.flush()


# ---------- password policy ----------


def validate_password_complexity(plain: str) -> str | None:
    """Returns a combined error message listing all failing rules, or None."""
    min_len = int(config.get("auth.password_min_length", 12))
    errors = []
    if len(plain) < min_len:
        errors.append(f"at least {min_len} characters")
    if plain.lower() == plain or plain.upper() == plain:
        errors.append("upper and lower case letters")
    if not any(c.isdigit() for c in plain):
        errors.append("at least one number")
    if not errors:
        return None
    return "Password must contain: " + ", ".join(errors)
