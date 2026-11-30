"""Friendly version → NVD-format version map.

Resolution order at asset write-time:
  1. Code translator (per (vendor, product), if registered)
  2. version_translations table lookup
  3. Fall through (return friendly unchanged)

The asset stores both `version_friendly` (UI display) and `version_nvd` (matcher input).
"""
from __future__ import annotations

import re
from typing import Callable

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import VersionTranslation


# Product-specific translators registered in code (for products with too many
# versions to enumerate in the table — e.g., Windows monthly builds).
_TRANSLATORS: dict[tuple[str, str], Callable[[str], str | None]] = {}


def register_translator(vendor: str, product: str, fn: Callable[[str], str | None]) -> None:
    _TRANSLATORS[(vendor.lower(), product.lower())] = fn


def resolve_version(vendor: str, product: str, friendly: str, db: Session) -> str:
    v, p = vendor.strip().lower(), product.strip().lower()
    friendly_clean = friendly.strip()

    fn = _TRANSLATORS.get((v, p))
    if fn is not None:
        translated = fn(friendly_clean)
        if translated:
            return translated

    row = (
        db.query(VersionTranslation)
        .filter(
            VersionTranslation.vendor == v,
            VersionTranslation.product == p,
            func.lower(VersionTranslation.friendly_version) == friendly_clean.lower(),
        )
        .first()
    )
    if row:
        return row.nvd_version

    return friendly_clean


# ---- Built-in code translators ----

_WIN10_CHANNELS = {
    "1507": "10.0.10240",
    "1511": "10.0.10586",
    "1607": "10.0.14393",
    "1703": "10.0.15063",
    "1709": "10.0.16299",
    "1803": "10.0.17134",
    "1809": "10.0.17763",
    "1903": "10.0.18362",
    "1909": "10.0.18363",
    "2004": "10.0.19041",
    "20h2": "10.0.19042",
    "21h1": "10.0.19043",
    "21h2": "10.0.19044",
    "22h2": "10.0.19045",
}

_WIN11_CHANNELS = {
    "21h2": "10.0.22000",
    "22h2": "10.0.22621",
    "23h2": "10.0.22631",
    "24h2": "10.0.26100",
    "25h2": "10.0.26200",
}

_WIN_SERVER_YEARS = {
    "2016": "10.0.14393",
    "2019": "10.0.17763",
    "2022": "10.0.20348",
    "2025": "10.0.26100",
}


def _extract_win_build(friendly: str) -> str | None:
    m = re.match(r"^(?:20\d{2}|\d{2}H[12]|\d{4})\s*\(Build\s+(\d+(?:\.\d+)?)\)$", friendly.strip(), re.IGNORECASE)
    if m:
        return f"10.0.{m.group(1)}"
    return None


def _windows_server_translator(friendly: str) -> str | None:
    """Handles Windows Server years ('2016', '2019', '2022', '2025') and '(Build NNNNN)'."""
    clean = friendly.strip()
    via_build = _extract_win_build(clean)
    if via_build:
        return via_build
    return _WIN_SERVER_YEARS.get(clean.lower())


def _windows_10_translator(friendly: str) -> str | None:
    clean = friendly.strip()
    via_build = _extract_win_build(clean)
    if via_build:
        return via_build
    return _WIN10_CHANNELS.get(clean.lower())


def _windows_11_translator(friendly: str) -> str | None:
    clean = friendly.strip()
    via_build = _extract_win_build(clean)
    if via_build:
        return via_build
    return _WIN11_CHANNELS.get(clean.lower())


for _srv_prod in (
    "windows_server",
    "windows_server_2016",
    "windows_server_2019",
    "windows_server_2022",
    "windows_server_2025",
):
    register_translator("microsoft", _srv_prod, _windows_server_translator)
register_translator("microsoft", "windows_10",      _windows_10_translator)
register_translator("microsoft", "windows_10_1607", _windows_10_translator)
register_translator("microsoft", "windows_10_1809", _windows_10_translator)
register_translator("microsoft", "windows_10_21h2", _windows_10_translator)
register_translator("microsoft", "windows_10_22h2", _windows_10_translator)
register_translator("microsoft", "windows_11",      _windows_11_translator)
register_translator("microsoft", "windows_11_21h2", _windows_11_translator)
register_translator("microsoft", "windows_11_22h2", _windows_11_translator)
register_translator("microsoft", "windows_11_23h2", _windows_11_translator)
register_translator("microsoft", "windows_11_24h2", _windows_11_translator)
