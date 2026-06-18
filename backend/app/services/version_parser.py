"""Version parser as dispatcher (explicit version_type, no auto-detect).

Asset rows store `version_type` set by the user at entry time. Auto-detection
was rejected because RHEL `8.5` and semantic `8.5` are indistinguishable from
the string alone — silent miscategorization was the failure mode.

Bounds from CVEs are parsed as the asset's version_type. If the parse fails,
the matcher creates a `needs_review` match instead of silently skipping.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


VERSION_TYPES = {"semantic", "year_based", "java", "ubuntu", "rhel", "custom", "windows"}


class VersionParseError(ValueError):
    pass


class IncomparableVersionsError(ValueError):
    pass


@dataclass
class VersionObject:
    type: str
    raw: str
    parts: tuple = field(default_factory=tuple)
    extra: dict[str, Any] = field(default_factory=dict)

    def compare_to(self, other: "VersionObject") -> int:
        if self.type != other.type:
            raise IncomparableVersionsError(
                f"Cannot compare {self.type} ({self.raw!r}) to {other.type} ({other.raw!r})"
            )
        if self.type == "custom":
            if self.raw == other.raw:
                return 0
            raise IncomparableVersionsError(
                f"Custom versions support only exact-equality: {self.raw!r} vs {other.raw!r}"
            )
        if self.parts < other.parts:
            return -1
        if self.parts > other.parts:
            return 1
        return 0

    # Rich-comparison dunders so VersionObject instances can be used directly
    # with < <= > >= and sorted(). All defer to compare_to() — which raises
    # IncomparableVersionsError for type mismatches and custom-versions, the
    # only well-defined behaviour for this domain.
    def __lt__(self, other: "VersionObject") -> bool:
        return self.compare_to(other) < 0

    def __le__(self, other: "VersionObject") -> bool:
        return self.compare_to(other) <= 0

    def __gt__(self, other: "VersionObject") -> bool:
        return self.compare_to(other) > 0

    def __ge__(self, other: "VersionObject") -> bool:
        return self.compare_to(other) >= 0

# ---------- per-type parsers ----------


def _parse_semantic(s: str) -> VersionObject:
    # Allow bare major (e.g. "25") or major.minor (e.g. "24.0") — missing parts default to 0
    m = re.match(r"^(\d+)(?:\.(\d+)(?:\.(\d+))?(?:\.(\d+))?)?(?:[-+]([A-Za-z0-9.\-]+))?$", s)
    if not m:
        raise VersionParseError(f"Not a semantic version: {s!r}")
    major, minor, patch, build, prerelease = m.groups()
    parts = (
        int(major),
        int(minor) if minor is not None else 0,
        int(patch) if patch is not None else 0,
        int(build) if build is not None else 0,
    )
    return VersionObject(
        type="semantic",
        raw=s,
        parts=parts,
        extra={"prerelease": prerelease},
    )


def _parse_year_based(s: str) -> VersionObject:
    m = re.match(
        r"^(20\d{2})(?:\s*\(Build\s+(\d+)\))?(?:\s+CU(\d+))?$", s.strip()
    )
    if not m:
        raise VersionParseError(f"Not a year-based version: {s!r}")
    year, build, cu = m.groups()
    parts = (int(year), int(build) if build else 0, int(cu) if cu else 0)
    return VersionObject(
        type="year_based",
        raw=s,
        parts=parts,
        extra={"year": int(year), "build": int(build) if build else None,
               "cu": int(cu) if cu else None},
    )


def _parse_java(s: str) -> VersionObject:
    # Legacy: 8u202, 1.8.0_202
    m = re.match(r"^(\d+)u(\d+)$", s)
    if m:
        major, update = m.groups()
        return VersionObject(
            type="java",
            raw=s,
            parts=(int(major), 0, 0, int(update)),
            extra={"format": "legacy", "major": int(major), "update": int(update)},
        )
    m = re.match(r"^1\.(\d+)\.(\d+)(?:_(\d+))?$", s)
    if m:
        major, minor, update = m.groups()
        return VersionObject(
            type="java",
            raw=s,
            parts=(int(major), int(minor), 0, int(update) if update else 0),
            extra={"format": "legacy_dotted", "major": int(major),
                   "minor": int(minor), "update": int(update) if update else 0},
        )
    # Modern: 11.0.2, 17.0.1
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", s)
    if m:
        major, minor, patch = m.groups()
        return VersionObject(
            type="java",
            raw=s,
            parts=(int(major), int(minor), int(patch), 0),
            extra={"format": "modern"},
        )
    raise VersionParseError(f"Not a Java version: {s!r}")


def _parse_ubuntu(s: str) -> VersionObject:
    m = re.match(r"^(\d{2})\.(\d{2})(?:\s+LTS)?$", s.strip())
    if not m:
        raise VersionParseError(f"Not an Ubuntu version: {s!r}")
    year, month = m.groups()
    return VersionObject(
        type="ubuntu",
        raw=s,
        parts=(int(year), int(month)),
        extra={"year": int(year), "month": int(month), "lts": "LTS" in s},
    )


def _parse_rhel(s: str) -> VersionObject:
    m = re.match(r"^(\d+)\.(\d+)$", s.strip())
    if not m:
        raise VersionParseError(f"Not an RHEL version: {s!r}")
    major, minor = m.groups()
    return VersionObject(
        type="rhel",
        raw=s,
        parts=(int(major), int(minor)),
        extra={"major": int(major), "minor": int(minor)},
    )


def _parse_windows(s: str) -> VersionObject:
    """Parse Windows 10 build versions: 1607, 1909, 2004, 20h2, 21h1, 21h2, 22h2, 23h2..."""
    s_low = s.strip().lower()
    # H-style: 20h2, 21h1, 21h2, 22h2, 23h2, 24h2
    m = re.match(r"^(\d{2})h([12])$", s_low)
    if m:
        year, half = m.groups()
        return VersionObject(
            type="windows",
            raw=s_low,
            parts=(int(year), 50 if half == "1" else 90),
        )
    # YYMM style: 1507, 1607, 1703, 1803, 1809, 1903, 1909, 2004
    m = re.match(r"^(\d{2})(\d{2})$", s_low)
    if m:
        year, month = m.groups()
        return VersionObject(
            type="windows",
            raw=s_low,
            parts=(int(year), int(month)),
        )
    raise VersionParseError(f"Not a Windows version: {s!r}")


def _parse_custom(s: str) -> VersionObject:
    return VersionObject(type="custom", raw=s, parts=(), extra={"comparable": False})


_PARSERS = {
    "semantic": _parse_semantic,
    "year_based": _parse_year_based,
    "java": _parse_java,
    "ubuntu": _parse_ubuntu,
    "rhel": _parse_rhel,
    "windows": _parse_windows,
    "custom": _parse_custom,
}


# ---------- public API ----------


def parse_as(version: str, version_type: str) -> VersionObject:
    if version_type not in VERSION_TYPES:
        raise ValueError(f"Unknown version_type: {version_type}")
    if version is None:
        raise VersionParseError("Cannot parse None")
    return _PARSERS[version_type](version.strip())


def in_range(
    version: VersionObject,
    *,
    start: VersionObject | None,
    end: VersionObject | None,
    start_inclusive: bool = True,
    end_inclusive: bool = False,
) -> bool:
    """Check whether `version` falls within [start, end] using the given inclusivity.

    Either bound may be None (open-ended). Both None → exact-equality is impossible
    here; callers should fall through to a separate exact-match path.
    """
    if start is not None:
        c = version.compare_to(start)
        if start_inclusive:
            if c < 0:
                return False
        else:
            if c <= 0:
                return False

    if end is not None:
        c = version.compare_to(end)
        if end_inclusive:
            if c > 0:
                return False
        else:
            if c >= 0:
                return False

    return True
