"""Runtime config service.

All operational policy lives in `system_config`. Code reads via
`config.get("namespace.key")`. Cache TTL is 30s — admin changes propagate
across containers within that window.

Adding a new key is a code+migration change (the migration adds the seed row);
this service never auto-creates keys.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import SystemConfig
from app.services._cached import CachedSingleton
from app.services.encryption import SecretDecryptError, decrypt_value, encrypt_value


logger = logging.getLogger(__name__)

_BUILTIN_DEFAULTS: dict[str, dict[str, Any]] = {
    "network.allow_0000": {
        "value": True,
        "value_type": "bool",
        "is_secret": False,
        "category": "network",
        "label": "Host on 0.0.0.0 (Allow LAN / External Access)",
        "description": (
            "When enabled, the application accepts connections on 0.0.0.0 "
            "(all network interfaces / LAN IP). When disabled, access is "
            "restricted to localhost (127.0.0.1)."
        ),
    },
    "api.external_key": {
        "value": "",
        "value_type": "secret",
        "is_secret": True,
        "category": "network",
        "label": "External CVE Lookup API Key",
        "description": (
            "API key required to call the external CVE lookup endpoint "
            "(/api/cves/lookup) via X-API-Key, apiKey, or Authorization: Bearer header."
        ),
    },
    "app.logo": {
        "value": "/static/favicon.svg",
        "value_type": "string",
        "is_secret": False,
        "category": "app",
        "label": "Application logo",
        "description": (
            "Logo shown in the sidebar, login page, and browser tab icon. "
            "Upload an image using the Application Logo card above or enter a /static/... path."
        ),
    },
}


class ConfigService(CachedSingleton):
    def __init__(self) -> None:
        super().__init__()
        self._cache: dict[str, Any] = {}
        self._meta: dict[str, dict[str, Any]] = {}  # key -> {value_type, is_secret, ...}

    def _reload(self, db: Optional[Session] = None) -> None:
        own = False
        if db is None:
            db = SessionLocal()
            own = True
        try:
            rows = db.query(SystemConfig).all()
            cache: dict[str, Any] = {}
            meta: dict[str, dict[str, Any]] = {}
            for k, d in _BUILTIN_DEFAULTS.items():
                cache[k] = d["value"]
                meta[k] = {
                    "value_type": d["value_type"],
                    "is_secret": d["is_secret"],
                    "category": d["category"],
                    "label": d["label"],
                    "description": d["description"],
                    "decrypt_failed": False,
                }
            for row in rows:
                value = row.value
                decrypt_failed = False
                if row.is_secret and isinstance(value, str):
                    try:
                        value = decrypt_value(value)
                    except SecretDecryptError:
                        # Don't brick the whole config cache for one bad row,
                        # and don't put the broken value in `cache` so callers
                        # of config.get() see the default and fail loudly at
                        # use-time. But DO expose the row in `meta` — the
                        # admin settings UI iterates meta, so without this
                        # the operator can't see (let alone overwrite) the
                        # broken secret.
                        logger.error("config_service: failed to decrypt secret %r", row.key)
                        value = None
                        decrypt_failed = True
                force_secret = bool(_BUILTIN_DEFAULTS.get(row.key, {}).get("is_secret"))
                if not decrypt_failed:
                    cache[row.key] = value
                meta[row.key] = {
                    "value_type": "secret" if force_secret else row.value_type,
                    "is_secret": True if force_secret else row.is_secret,
                    "category": row.category,
                    "label": row.label,
                    "description": row.description,
                    "decrypt_failed": decrypt_failed,
                }
            self._cache = cache
            self._meta = meta
        finally:
            if own:
                db.close()

    def get(self, key: str, default: Any = None) -> Any:
        self._ensure_fresh()
        return self._cache.get(key, default)

    def all_by_category(self) -> dict[str, list[dict[str, Any]]]:
        """For the admin settings page. Secret values are masked."""
        self._ensure_fresh()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for key, meta in self._meta.items():
            value = self._cache.get(key)
            if meta["is_secret"]:
                value = _mask(value)
            grouped.setdefault(meta["category"], []).append({
                "key": key,
                "value": value,
                **meta,
            })
        for items in grouped.values():
            items.sort(key=lambda r: r["key"])
        return grouped

    def set(self, key: str, value: Any, actor: str, db: Session) -> dict[str, Any]:
        """Validates, encrypts secrets, persists, invalidates cache. Returns before/after for audit."""
        row = db.query(SystemConfig).filter(SystemConfig.key == key).one_or_none()
        if row is None:
            if key in _BUILTIN_DEFAULTS:
                d = _BUILTIN_DEFAULTS[key]
                row = SystemConfig(
                    key=key,
                    value=d["value"],
                    value_type=d["value_type"],
                    category=d["category"],
                    label=d["label"],
                    description=d["description"],
                    is_secret=d["is_secret"],
                )
                db.add(row)
            else:
                raise KeyError(f"Unknown config key: {key}")

        coerced = _coerce(value, row.value_type)

        # Capture before (decrypt for audit-friendly diff but mask if secret).
        # If decryption fails (e.g. SECRET_KEY rotated), let the operator
        # overwrite the broken value rather than blocking the update.
        before = row.value
        if row.is_secret and isinstance(before, str):
            try:
                before = decrypt_value(before)
            except SecretDecryptError:
                before = "<undecryptable>"

        if _BUILTIN_DEFAULTS.get(key, {}).get("is_secret") and not row.is_secret:
            row.is_secret = True
            row.value_type = "secret"

        if row.is_secret:
            stored = encrypt_value(coerced if isinstance(coerced, str) else str(coerced))
        else:
            stored = coerced

        row.value = stored
        row.last_modified_by = actor
        db.flush()
        self._invalidate()

        return {
            "before": _mask(before) if row.is_secret else before,
            "after": _mask(coerced) if row.is_secret else coerced,
        }


def _mask(value: Any) -> str:
    if value is None or value == "":
        return ""
    s = str(value)
    if len(s) <= 4:
        return "****"
    return "*" * (len(s) - 4) + s[-4:]


_VALID_TYPES = {"string", "text", "int", "bool", "string_list", "json", "secret"}


def _coerce(value: Any, value_type: str) -> Any:
    if value_type not in _VALID_TYPES:
        raise ValueError(f"Unknown value_type: {value_type}")
    if value_type in ("string", "text", "secret"):
        if not isinstance(value, str):
            raise ValueError(f"Expected string, got {type(value).__name__}")
        return value
    if value_type == "int":
        if isinstance(value, bool):
            raise ValueError("Expected int, got bool")
        try:
            return int(value)
        except (TypeError, ValueError) as e:
            raise ValueError(f"Expected int: {e}")
    if value_type == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            v = value.strip().lower()
            if v in ("true", "1", "yes", "on"):
                return True
            if v in ("false", "0", "no", "off"):
                return False
        raise ValueError(f"Expected bool, got {value!r}")
    if value_type == "string_list":
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            raise ValueError("Expected list of strings")
        return value
    if value_type == "json":
        if not isinstance(value, (dict, list, int, float, str, bool)) and value is not None:
            raise ValueError("Expected JSON-serializable value")
        return value
    return value


config = ConfigService()
