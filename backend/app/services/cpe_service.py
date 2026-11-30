"""CPE resolution: vendor/product → canonical CPE prefix.

The deduped `cpe_lookup` table is built/refreshed from the NVD CPE API. At
asset entry time we look up suggestions; the user picks one (or overrides)
and the chosen prefix + asset version becomes the asset's full CPE.
"""
from __future__ import annotations

import re
from typing import Iterable

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models import CPELookup


def parse_cpe_prefix(cpe: str) -> tuple[str, str] | None:
    """Extract (vendor, product) from a full or prefix CPE string."""
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) < 5 or parts[0].lower() != "cpe" or parts[1] != "2.3":
        return None
    return parts[3].lower(), parts[4].lower()


# CPE 2.3 spec disallows ANY, NA, and unescaped meta-chars in field values.
# We're stricter: reject anything that would let an attacker shape the CPE
# string passed to NVD into a wildcard match (vendor="*" → millions of CVEs
# back, OOM/abuse path). Allow alphanumerics, dot, dash, underscore, plus,
# tilde, parens — the printable subset CPE dictionaries actually use.
_CPE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._+\-~()]+$")


def is_safe_cpe_component(value: str) -> bool:
    """True when ``value`` is safe to embed in a CPE 2.3 name issued against NVD.
    Rejects empty strings, wildcards (``*``), CPE separators (``:``), backslash,
    and any whitespace or control character.
    """
    return bool(value) and bool(_CPE_COMPONENT_RE.match(value))


def cpe_prefix_from_full(cpe: str) -> str | None:
    """Drop everything after the product field. cpe:2.3:a:apache:http_server:2.4.49:* → cpe:2.3:a:apache:http_server"""
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) < 5 or parts[0].lower() != "cpe" or parts[1] != "2.3":
        return None
    return ":".join(parts[:5]).lower()


def build_full_cpe(cpe_prefix: str, version_nvd: str) -> str:
    """cpe:2.3:a:apache:http_server + 2.4.49 → cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"""
    base = cpe_prefix.rstrip(":")
    rest = ":".join(["*"] * 6)  # update:edition:language:sw_edition:target_sw:target_hw
    return f"{base}:{version_nvd}:*:{rest}"


def get_cpe_part_for_asset(db: Session, asset) -> str:
    """Determine the CPE part (a/o/h) for an asset. 
    Prefers existing cpe_string part, then CPELookup, then asset_type_code, defaulting to 'a'."""
    if asset.cpe_string:
        parts = asset.cpe_string.split(":")
        if len(parts) >= 3 and parts[2] in ("a", "o", "h"):
            return parts[2]

    lookup = lookup_exact(asset.vendor, asset.product, db)
    if lookup and lookup.cpe_prefix:
        parts = lookup.cpe_prefix.split(":")
        if len(parts) >= 3 and parts[2] in ("a", "o", "h"):
            return parts[2]

    code = (asset.asset_type_code or "").lower()
    if code in ("os", "operating_system"):
        return "o"
    if code in ("hardware", "device", "appliance"):
        return "h"
    return "a"

def lookup_exact(vendor: str, product: str, db: Session) -> CPELookup | None:
    return (
        db.query(CPELookup)
        .filter(CPELookup.vendor == vendor.lower(), CPELookup.product == product.lower())
        .one_or_none()
    )


def search(query: str, db: Session, limit: int = 10) -> list[CPELookup]:
    """Fuzzy-ish search by vendor or product substring (lowercased).

    Used by the asset-create UI to show CPE suggestions as the user types.
    """
    q = f"%{query.lower().strip()}%"
    return (
        db.query(CPELookup)
        .filter(or_(CPELookup.vendor.ilike(q), CPELookup.product.ilike(q)))
        .order_by(CPELookup.vendor, CPELookup.product)
        .limit(limit)
        .all()
    )


def upsert_many(rows: Iterable[dict], db: Session) -> int:
    """Bulk upsert from CPE dictionary refresh. Returns count written."""
    from sqlalchemy.dialects.postgresql import insert

    count = 0
    batch = []
    for r in rows:
        batch.append(r)
        if len(batch) >= 1000:
            count += _upsert_batch(batch, db)
            batch = []
    if batch:
        count += _upsert_batch(batch, db)
    return count


def _upsert_batch(rows: list[dict], db: Session) -> int:
    from sqlalchemy.dialects.postgresql import insert
    from sqlalchemy import func as sqlfunc

    stmt = insert(CPELookup).values(rows)
    stmt = stmt.on_conflict_do_update(
        index_elements=["vendor", "product"],
        set_={
            "cpe_prefix": stmt.excluded.cpe_prefix,
            "titles": stmt.excluded.titles,
            "last_seen_at": sqlfunc.now(),
        },
    )
    db.execute(stmt)
    return len(rows)
