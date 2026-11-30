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


def _prerelease_sort_key(pre: str) -> list[list[tuple[int, int | str]]]:
    tokens = re.split(r"[.\-_]+", pre.lower())
    key: list[list[tuple[int, int | str]]] = []
    for tok in tokens:
        if not tok:
            continue
        subparts: list[tuple[int, int | str]] = []
        for part in re.findall(r"\d+|\D+", tok):
            if part.isdigit():
                subparts.append((0, int(part)))
            else:
                subparts.append((1, part))
        key.append(subparts)
    return key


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

        if self.type == "semantic":
            e1 = self.extra.get("epoch", 0)
            e2 = other.extra.get("epoch", 0)
            if e1 != e2:
                return -1 if e1 < e2 else 1

        # Pad numeric parts to equal length with 0
        max_len = max(len(self.parts), len(other.parts))
        p1 = self.parts + (0,) * (max_len - len(self.parts))
        p2 = other.parts + (0,) * (max_len - len(other.parts))

        if p1 < p2:
            return -1
        if p1 > p2:
            return 1

        # If parts are equal and semantic type, compare pre-releases (SemVer 2.0.0 rule: release > prerelease)
        # and post-release patch qualifiers (e.g. OpenSSH 9.3-p2 > 9.3 > 9.3-rc1).
        if self.type == "semantic":
            pre1 = self.extra.get("prerelease")
            pre2 = other.extra.get("prerelease")
            if pre1 and not pre2:
                return -1
            if not pre1 and pre2:
                return 1
            if pre1 and pre2:
                k1 = _prerelease_sort_key(pre1)
                k2 = _prerelease_sort_key(pre2)
                if k1 < k2:
                    return -1
                if k1 > k2:
                    return 1

            post1 = self.extra.get("postrelease")
            post2 = other.extra.get("postrelease")
            if not post1 and post2:
                return -1
            if post1 and not post2:
                return 1
            if post1 and post2:
                pk1 = _prerelease_sort_key(post1)
                pk2 = _prerelease_sort_key(post2)
                if pk1 < pk2:
                    return -1
                if pk1 > pk2:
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
    clean = s.strip()
    # Strip leading v or V e.g. v1.2.3
    if clean.lower().startswith("v") and len(clean) > 1 and clean[1].isdigit():
        clean = clean[1:]
    # Strip debian epoch prefix e.g. 1:2.4.53
    epoch_m = re.match(r"^(\d+):(.*)$", clean)
    epoch = 0
    if epoch_m:
        epoch = int(epoch_m.group(1))
        clean = epoch_m.group(2)

    # Extract SemVer build metadata (+...) before prerelease/qualifier parsing.
    # Build metadata does not affect version precedence (SemVer 2.0.0 §10).
    build_meta = None
    if "+" in clean:
        clean, build_meta = clean.split("+", 1)
        if not build_meta or not re.match(r"^[A-Za-z0-9.\-_]+$", build_meta):
            raise VersionParseError(f"Not a semantic version: {s!r}")

    # Strip common release qualifiers suffix like .RELEASE, -Final, .GA, -LTS (case-insensitive)
    clean_qual = re.sub(r"[.\-_](RELEASE|Final|GA|LTS)$", "", clean, flags=re.IGNORECASE)

    # Allow arbitrary dotted numeric segments (e.g. "25", "2.4", "2.4.49", "3.9.7.2", "1.2.3.4.5")
    # with an optional prerelease or post-release patch suffix.
    m = re.match(r"^(\d+(?:\.\d+)*)(?:[-._]([A-Za-z0-9.\-_]+))?$", clean_qual)
    if not m:
        raise VersionParseError(f"Not a semantic version: {s!r}")
    num_str, qualifier = m.groups()
    raw_nums = [int(x) for x in num_str.split(".")]
    while len(raw_nums) < 4:
        raw_nums.append(0)
    parts = tuple(raw_nums)

    prerelease: str | None = None
    postrelease: str | None = None
    if qualifier:
        if re.match(r"^(?:p|sp|patch|pl|u|update|hotfix)[.\-_]?\d+(?:[.\-_]\d+)*$", qualifier, re.IGNORECASE):
            postrelease = qualifier.lower()
        else:
            prerelease = qualifier

    extra: dict[str, Any] = {"prerelease": prerelease, "epoch": epoch}
    if postrelease is not None:
        extra["postrelease"] = postrelease
    if build_meta is not None:
        extra["build_meta"] = build_meta
    return VersionObject(
        type="semantic",
        raw=s,
        parts=parts,
        extra=extra,
    )


_WIN_SERVER_BUILD_YEARS = {
    14393: 2016,
    17763: 2019,
    20348: 2022,
    26100: 2025,
}


def _parse_year_based(s: str) -> VersionObject:
    clean = s.strip()
    m = re.match(
        r"^(20\d{2})(?:\s*\(Build\s+(\d+)\))?(?:[\s\-_]*(?:CU|SP)(\d+))?$",
        clean,
        re.IGNORECASE,
    )
    if m:
        year, build, cu = m.groups()
        parts = (int(year), int(build) if build else 0, int(cu) if cu else 0)
        return VersionObject(
            type="year_based",
            raw=s,
            parts=parts,
            extra={"year": int(year), "build": int(build) if build else None,
                   "cu": int(cu) if cu else None},
        )
    # Support NT build numbers resolved for Windows Server (e.g. 10.0.17763 or 10.0.17763.5458)
    m_nt = re.match(r"^10\.0\.(\d+)(?:\.(\d+))?$", clean)
    if m_nt:
        bld = int(m_nt.group(1))
        rev = int(m_nt.group(2)) if m_nt.group(2) else 0
        yr = _WIN_SERVER_BUILD_YEARS.get(bld)
        if yr is not None:
            return VersionObject(
                type="year_based",
                raw=s,
                parts=(yr, bld, rev),
                extra={"year": yr, "build": bld, "cu": rev or None},
            )
    raise VersionParseError(f"Not a year-based version: {s!r}")


def _parse_java(s: str) -> VersionObject:
    clean = s.strip()
    # Normalize CPE update suffixes like 1.8.0-update202 -> 1.8.0_202 and 8-update202 -> 8u202
    clean = re.sub(r"^(1\.\d+\.\d+)[-._]update_?(\d+)", r"\1_\2", clean, flags=re.IGNORECASE)
    clean = re.sub(r"^(\d+)[-._]update_?(\d+)", r"\1u\2", clean, flags=re.IGNORECASE)
    # Strip build / ea / lts suffixes: e.g. 17.0.2+8, 11.0.17-ea, 1.8.0_202-b08, 8u202-b08
    clean_base = re.sub(r"(\+.*|-(?:ea|b\d+|lts).*)$", "", clean, flags=re.IGNORECASE)
    # Legacy: 8u202, 11u2
    m = re.match(r"^(\d+)u(\d+)$", clean_base, re.IGNORECASE)
    if m:
        major, update = m.groups()
        return VersionObject(
            type="java",
            raw=s,
            parts=(int(major), 0, 0, int(update)),
            extra={"format": "legacy", "major": int(major), "update": int(update)},
        )
    # Legacy dotted: 1.8.0_202, 1.8.0.202, 1.8.0, 1.7.0_80
    m = re.match(r"^1\.(\d+)\.(\d+)(?:[._](\d+))?$", clean_base)
    if m:
        major, minor, update = m.groups()
        return VersionObject(
            type="java",
            raw=s,
            parts=(int(major), int(minor), 0, int(update) if update else 0),
            extra={"format": "legacy_dotted", "major": int(major),
                   "minor": int(minor), "update": int(update) if update else 0},
        )
    # Modern / OpenJDK: 17, 11.0, 11.0.2, 11.0.17.1
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:_(\d+))?$", clean_base)
    if m:
        p1, p2, p3, p4, upd = m.groups()
        parts = (
            int(p1),
            int(p2) if p2 is not None else 0,
            int(p3) if p3 is not None else 0,
            int(p4) if p4 is not None else (int(upd) if upd else 0),
        )
        return VersionObject(
            type="java",
            raw=s,
            parts=parts,
            extra={"format": "modern"},
        )
    raise VersionParseError(f"Not a Java version: {s!r}")


def _parse_ubuntu(s: str) -> VersionObject:
    m = re.match(r"^(\d{2})\.(\d{2})(?:\.(\d+))?(?:[\s\-_]+LTS)?$", s.strip(), re.IGNORECASE)
    if not m:
        raise VersionParseError(f"Not an Ubuntu version: {s!r}")
    year, month, point = m.groups()
    parts = (int(year), int(month)) if point is None else (int(year), int(month), int(point))
    return VersionObject(
        type="ubuntu",
        raw=s,
        parts=parts,
        extra={"year": int(year), "month": int(month), "point": int(point) if point else 0, "lts": "lts" in s.lower()},
    )


def _parse_rhel(s: str) -> VersionObject:
    clean = re.sub(r"\.z$", "", s.strip(), flags=re.IGNORECASE)
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?$", clean)
    if not m:
        raise VersionParseError(f"Not an RHEL version: {s!r}")
    major, minor, patch = m.groups()
    parts = (int(major), int(minor) if minor is not None else 0) if patch is None else (int(major), int(minor) if minor is not None else 0, int(patch))
    return VersionObject(
        type="rhel",
        raw=s,
        parts=parts,
        extra={"major": int(major), "minor": int(minor) if minor is not None else 0},
    )


_WIN_BUILD_MAP = {
    "1507": 10240, "1511": 10586, "1607": 14393, "1703": 15063,
    "1709": 16299, "1803": 17134, "1809": 17763, "1903": 18362,
    "1909": 18363, "2004": 19041, "20h1": 19041, "20h2": 19042,
    "21h1": 19043, "21h2": 19044, "22h1": 19044, "22h2": 19045,
    "23h1": 22621, "23h2": 22631, "24h1": 26000, "24h2": 26100,
    "25h1": 26150, "25h2": 26200,
    "2016": 14393, "2019": 17763, "2022": 20348, "2025": 26100,
}


def _parse_windows(s: str) -> VersionObject:
    """Parse Windows 10/11 build versions: 1607, 1909, 2004, 20h2, 21h1, 21h2, 22h2, 10.0.17763..."""
    s_low = s.strip().lower()
    # NT version: 10.0.17763, 6.3.9600, etc.
    m_nt = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$", s_low)
    if m_nt:
        major, minor, build, rev = m_nt.groups()
        return VersionObject(
            type="windows",
            raw=s_low,
            parts=(int(major), int(minor), int(build), int(rev) if rev else 0),
            extra={"major": int(major), "minor": int(minor), "build": int(build)},
        )
    # Check known build names
    if s_low in _WIN_BUILD_MAP:
        build_num = _WIN_BUILD_MAP[s_low]
        return VersionObject(
            type="windows",
            raw=s_low,
            parts=(10, 0, build_num),
            extra={"build": build_num},
        )
    # H-style fallback: 25h2, 26h1, etc. — map into (10, 0, build) coordinate space
    m = re.match(r"^(\d{2})h([12])$", s_low)
    if m:
        year, half = int(m.group(1)), int(m.group(2))
        if year >= 24:
            build_num = 26000 + (year - 24) * 200 + (0 if half == 1 else 100)
        else:
            build_num = 10000 + max(0, year - 15) * 1500 + (0 if half == 1 else 500)
        return VersionObject(
            type="windows",
            raw=s_low,
            parts=(10, 0, build_num),
            extra={"build": build_num},
        )
    # YYMM style fallback: 1507, 1607, etc. — map into (10, 0, build) coordinate space
    m = re.match(r"^(\d{2})(\d{2})$", s_low)
    if m:
        year, month = int(m.group(1)), int(m.group(2))
        if 1 <= month <= 12:
            if year >= 24:
                build_num = 26000 + (year - 24) * 200 + month * 10
            else:
                build_num = 10000 + max(0, year - 15) * 1500 + month * 50
            return VersionObject(
                type="windows",
                raw=s_low,
                parts=(10, 0, build_num),
                extra={"build": build_num},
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
