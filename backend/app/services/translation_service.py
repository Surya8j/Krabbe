"""Friendly version → NVD-format version map.

Resolution order at asset write-time:
  1. Code translator (per (vendor, product), if registered)
  2. version_translations table lookup
  3. Fall through (return friendly unchanged)

The asset stores both `version_friendly` (UI display) and `version_nvd` (matcher input).
"""
from __future__ import annotations

from typing import Callable

from sqlalchemy.orm import Session

from app.models import VersionTranslation


# Product-specific translators registered in code (for products with too many
# versions to enumerate in the table — e.g., Windows monthly builds).
_TRANSLATORS: dict[tuple[str, str], Callable[[str], str | None]] = {}


def register_translator(vendor: str, product: str, fn: Callable[[str], str | None]) -> None:
    _TRANSLATORS[(vendor.lower(), product.lower())] = fn


def resolve_version(vendor: str, product: str, friendly: str, db: Session) -> str:
    v, p = vendor.lower(), product.lower()

    fn = _TRANSLATORS.get((v, p))
    if fn is not None:
        translated = fn(friendly)
        if translated:
            return translated

    row = (
        db.query(VersionTranslation)
        .filter(
            VersionTranslation.vendor == v,
            VersionTranslation.product == p,
            VersionTranslation.friendly_version == friendly,
        )
        .one_or_none()
    )
    if row:
        return row.nvd_version

    return friendly


# ---- Built-in code translators ----

def _windows_server_translator(friendly: str) -> str | None:
    """Handles patterns like '2019 (Build 17763)' → '10.0.17763'.

    The pure-year form ('2019') is covered by the table lookup.
    """
    import re
    m = re.match(r"^20\d{2}\s*\(Build\s+(\d+)\)$", friendly.strip())
    if m:
        return f"10.0.{m.group(1)}"
    return None


register_translator("microsoft", "windows_server", _windows_server_translator)
register_translator("microsoft", "windows_10",     _windows_server_translator)
register_translator("microsoft", "windows_11",     _windows_server_translator)
