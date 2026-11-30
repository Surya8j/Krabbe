"""Asset ↔ CVE matching engine.

Two-stage:
  1. Inverted-index pre-filter: SELECT FROM cve_affected_products WHERE
     vendor=:v AND product=:p — narrows ~250k CVEs to ~5–200 per asset.
  2. Boolean-tree evaluation: walk each candidate CVE's `configurations`
     array, evaluate AND/OR semantics, parse version bounds against the
     asset's `version_type`. Failures to parse → needs_review (not silent skip).
"""
from __future__ import annotations

import json
import multiprocessing
import os
import re
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Iterable, NamedTuple, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session, load_only
from loguru import logger

from app.models import Asset, AssetCVEMatch, CVECache
from app.services.config_service import config
from app.services.cpe_service import cpe_prefix_from_full, parse_cpe_prefix
from app.services.version_parser import (
    IncomparableVersionsError,
    VersionObject,
    VersionParseError,
    in_range,
    parse_as,
)


@dataclass
class MatchOutcome:
    cve_id: str
    match_type: str            # "cpe_match" or "vendor_product_match"
    confidence: str            # "high" | "medium" | "low"
    status: str                # "open" | "needs_review"
    reason: Optional[str]      # populated when status == needs_review


class _PlainCVE(NamedTuple):
    """ORM-free CVE view handed to the evaluators. Picklable, so the same
    objects work in-process and across a process pool."""
    cve_id: str
    configurations: Optional[list]


class _PlainAsset(NamedTuple):
    """ORM-free asset view — only the outcome-determining fields. Picklable."""
    cpe_string: Optional[str]
    version_nvd: Optional[str]
    version_type: Optional[str]
    secondary_cpes: Optional[list]
    vendor: Optional[str]
    product: Optional[str]


@dataclass
class _AssetVersion:
    """An asset version parsed once, then reused across every candidate CVE and
    every cpeMatch — instead of re-parsing the same string on each comparison."""
    is_wildcard: bool
    parsed: Optional[VersionObject]
    parse_error: Optional[str]


def _parse_asset_version(asset_version: str | None, asset_version_type: str) -> _AssetVersion:
    if not asset_version or asset_version in ("*", "-", ""):
        return _AssetVersion(is_wildcard=True, parsed=None, parse_error=None)
    try:
        return _AssetVersion(
            is_wildcard=False,
            parsed=parse_as(asset_version, asset_version_type),
            parse_error=None,
        )
    except VersionParseError as e:
        return _AssetVersion(is_wildcard=False, parsed=None, parse_error=str(e))


# ---------- version-bound check ----------


def _check_in_range(
    asset_version: str,
    asset_version_type: str,
    cpe_match: dict,
    cpe_criteria_version: str,
    *,
    parsed_asset: "_AssetVersion | None" = None,
) -> tuple[str, str | None]:
    """Returns ('match' | 'no_match' | 'parse_error', detail).

    `cpe_criteria_version` is the version embedded in the CPE criteria string
    (used when no bounds are specified — i.e., exact-version vulnerability).

    `parsed_asset` lets the caller parse the asset version once and reuse it
    across every cpeMatch/CVE rather than re-parsing it on each call.
    """
    vsi = cpe_match.get("versionStartIncluding")
    vse = cpe_match.get("versionStartExcluding")
    vei = cpe_match.get("versionEndIncluding")
    vee = cpe_match.get("versionEndExcluding")

    av = parsed_asset if parsed_asset is not None else _parse_asset_version(
        asset_version, asset_version_type)
    if av.is_wildcard:
        return "match", "wildcard asset version — matches all"
    if av.parse_error is not None:
        return "parse_error", f"asset version: {av.parse_error}"
    asset_v = av.parsed

    has_bounds = any([vsi, vse, vei, vee])

    if not has_bounds:
        # Exact-version vulnerability — compare against version embedded in CPE.
        if cpe_criteria_version in ("*", "-", ""):
            return "match", "all versions vulnerable (wildcard criteria)"
        try:
            target = parse_as(cpe_criteria_version, asset_version_type)
        except VersionParseError as e:
            return "parse_error", f"CPE version: {e}"
        try:
            return ("match" if asset_v.compare_to(target) == 0 else "no_match",
                    f"exact={cpe_criteria_version}")
        except IncomparableVersionsError as e:
            return "parse_error", str(e)

    start_v: VersionObject | None = None
    start_inclusive = True
    if vsi:
        try:
            start_v = parse_as(vsi, asset_version_type)
        except VersionParseError as e:
            return "parse_error", f"versionStartIncluding: {e}"
    elif vse:
        try:
            start_v = parse_as(vse, asset_version_type)
        except VersionParseError as e:
            return "parse_error", f"versionStartExcluding: {e}"
        start_inclusive = False

    end_v: VersionObject | None = None
    end_inclusive = True
    if vei:
        try:
            end_v = parse_as(vei, asset_version_type)
        except VersionParseError as e:
            return "parse_error", f"versionEndIncluding: {e}"
    elif vee:
        try:
            end_v = parse_as(vee, asset_version_type)
        except VersionParseError as e:
            return "parse_error", f"versionEndExcluding: {e}"
        end_inclusive = False

    try:
        matched = in_range(
            asset_v,
            start=start_v,
            end=end_v,
            start_inclusive=start_inclusive,
            end_inclusive=end_inclusive,
        )
    except IncomparableVersionsError as e:
        return "parse_error", str(e)

    return ("match" if matched else "no_match",
            _format_bounds(vsi, vse, vei, vee))


def _format_bounds(
    vsi: str | None, vse: str | None, vei: str | None, vee: str | None,
) -> str:
    parts = []
    if vsi:
        parts.append(f">={vsi}")
    elif vse:
        parts.append(f">{vse}")
    if vei:
        parts.append(f"<={vei}")
    elif vee:
        parts.append(f"<{vee}")
    return " ".join(parts) if parts else "unbounded"


# ---------- CVE config tree evaluation ----------


def _cpe_version_field(cpe: str) -> str:
    """Sixth colon-separated field in a CPE 2.3 string (plus update field if present)."""
    # Split on unescaped colons
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) < 6:
        return "*"
    ver = parts[5]
    if ver in ("*", "-", ""):
        return ver
    if len(parts) >= 7 and parts[6] not in ("*", "-", ""):
        return f"{ver}-{parts[6]}"
    return ver


def _evaluate_node_for_asset(
    node: dict, asset_cpe_prefix: str, asset_version: str, asset_version_type: str,
    *, parsed_asset: "_AssetVersion | None" = None,
) -> tuple[str, str | None]:
    """Within a node, evaluate cpeMatch entries and recursively evaluate nested
    children nodes, combining results according to the node's operator (OR/AND)
    and child negate flags.

    Returns ('match' | 'no_match' | 'needs_review' | 'parse_error' | 'irrelevant', detail).
    'irrelevant' = no cpeMatch in this node (or its children) references the asset's CPE prefix.
    """
    op = (node.get("operator") or "OR").upper()
    sub_results: list[tuple[str, str | None]] = []
    saw_foreign_requirement = False

    # 1. Evaluate direct cpeMatch entries on this node
    direct_saw_relevant = False
    direct_matched = False
    direct_match_detail: str | None = None
    direct_parse_error: str | None = None

    cpe_matches = node.get("cpeMatch", [])
    if op == "AND":
        for m in cpe_matches:
            p = cpe_prefix_from_full(m.get("criteria", ""))
            if p and p != asset_cpe_prefix:
                saw_foreign_requirement = True
                break

    for m in cpe_matches:
        if not m.get("vulnerable", False):
            continue
        criteria = m.get("criteria", "")
        prefix = cpe_prefix_from_full(criteria)
        if prefix != asset_cpe_prefix:
            continue
        direct_saw_relevant = True
        version_field = _cpe_version_field(criteria)
        result, detail = _check_in_range(
            asset_version, asset_version_type, m, version_field,
            parsed_asset=parsed_asset)
        if result == "match":
            direct_matched = True
            direct_match_detail = detail
            break
        if result == "parse_error":
            direct_parse_error = detail

    if direct_saw_relevant:
        if direct_matched:
            sub_results.append(("match", direct_match_detail))
        elif direct_parse_error:
            sub_results.append(("parse_error", direct_parse_error))
        else:
            sub_results.append(("no_match", None))

    # 2. Evaluate nested children nodes
    for child in node.get("children", []):
        c_res, c_detail = _evaluate_node_for_asset(
            child, asset_cpe_prefix, asset_version, asset_version_type,
            parsed_asset=parsed_asset,
        )
        if c_res == "irrelevant":
            if op == "AND" and not child.get("negate", False):
                saw_foreign_requirement = True
            continue
        if child.get("negate", False) and c_res in ("match", "no_match"):
            c_res = "no_match" if c_res == "match" else "match"
        sub_results.append((c_res, c_detail))

    if not sub_results:
        return "irrelevant", None

    if op == "AND":
        if any(r == "no_match" for r, _ in sub_results):
            return "no_match", None
        for r, d in sub_results:
            if r == "parse_error":
                return "parse_error", d or ""
        for r, d in sub_results:
            if r == "needs_review":
                return "needs_review", d or "AND-node has unverifiable component(s)"
        if saw_foreign_requirement:
            return (
                "needs_review",
                "AND-node has unverifiable component(s); only the asset's component matched",
            )
        last_detail = next((d for r, d in reversed(sub_results) if r == "match" and d), None)
        return "match", last_detail or "child node hit"

    # Default OR semantics across sub_results
    for r, d in sub_results:
        if r == "match":
            return "match", d or "child node hit"
    for r, d in sub_results:
        if r == "needs_review":
            return "needs_review", d or ""
    for r, d in sub_results:
        if r == "parse_error":
            return "parse_error", d or ""
    return "no_match", None


def evaluate_cve_for_asset(
    cve_configurations: list[dict] | None,
    asset_cpe_prefix: str,
    asset_version: str,
    asset_version_type: str,
    *,
    parsed_asset: "_AssetVersion | None" = None,
) -> tuple[str, str | None]:
    """Walks the configurations tree and returns ('match' | 'no_match' | 'needs_review' | 'irrelevant', detail).

    - 'match'         → high-confidence vulnerability
    - 'needs_review'  → relevant cpeMatch exists but bounds couldn't be parsed
                        as the asset's version_type, OR the asset matched one
                        node of an AND configuration (other nodes unverifiable).
    - 'no_match'      → relevant CPE found but version doesn't fall in range
    - 'irrelevant'    → no cpeMatch in any config references the asset
    """
    if not cve_configurations:
        return "irrelevant", None

    av = parsed_asset if parsed_asset is not None else _parse_asset_version(
        asset_version, asset_version_type)

    saw_any_relevant = False
    parse_errors: list[str] = []
    and_partial_hits: list[str] = []

    for cfg in cve_configurations:
        op = (cfg.get("operator") or "OR").upper()
        nodes = cfg.get("nodes", [])
        relevant_in_config = False
        node_match_in_config = False
        node_no_match_in_config = False
        node_irrelevant_in_config = False
        node_match_detail: str | None = None
        node_needs_review_details: list[str] = []
        node_parse_errors: list[str] = []

        for node in nodes:
            negate = node.get("negate", False)
            result, detail = _evaluate_node_for_asset(
                node, asset_cpe_prefix, asset_version, asset_version_type,
                parsed_asset=av,
            )
            if result == "irrelevant":
                if not negate:
                    node_irrelevant_in_config = True
                continue
            relevant_in_config = True
            saw_any_relevant = True
            effective = result
            if negate and effective in ("match", "no_match"):
                effective = "no_match" if effective == "match" else "match"
            if effective == "match":
                node_match_in_config = True
                node_match_detail = detail
            elif effective == "no_match":
                node_no_match_in_config = True
            elif effective == "needs_review":
                node_needs_review_details.append(detail or "AND-node requires review")
            elif effective == "parse_error":
                node_parse_errors.append(detail or "")

        if not relevant_in_config:
            continue

        if op == "OR" or len(nodes) == 1:
            if node_match_in_config:
                return "match", node_match_detail or "OR-node hit"
            if node_needs_review_details:
                and_partial_hits.extend(node_needs_review_details)
            if node_parse_errors:
                parse_errors.extend(node_parse_errors)
        else:  # AND across nodes
            if node_no_match_in_config:
                continue
            if node_parse_errors:
                parse_errors.extend(node_parse_errors)
            elif node_needs_review_details:
                and_partial_hits.extend(node_needs_review_details)
            elif node_match_in_config:
                if not node_irrelevant_in_config:
                    return "match", node_match_detail or "AND-config hit"
                and_partial_hits.append(
                    f"AND-config has {len(nodes)} nodes; only the asset's component "
                    f"could be verified — other components unknown"
                )

    if and_partial_hits:
        return "needs_review", "; ".join(and_partial_hits[:3])
    if parse_errors:
        return "needs_review", "; ".join(parse_errors[:3])
    if saw_any_relevant:
        return "no_match", None
    return "irrelevant", None


# ---------- evaluators (single source of truth) ----------------------------
#
# Both the per-asset rescan path (DB-backed) and the bulk-scan path
# (pre-fetched-dict-backed) share these evaluators and the orchestration
# below. They differ only in how they fetch the candidate CVEs — see the
# fetcher functions further down. Adding a confidence tier or tweaking the
# MatchOutcome shape only needs to happen in one place.


def _evaluate_prefix(
    prefix: str,
    version_nvd: str,
    version_type: str,
    cves: Iterable[CVECache],
    *,
    match_type: str = "cpe_match",
    component_label: str | None = None,
) -> list[MatchOutcome]:
    """Evaluate each CVE against the asset's CPE prefix + version. Caller
    supplies the candidate CVE iterable — DB query vs cache lookup is the
    only point of variation between the two execution paths."""
    parsed = _parse_asset_version(version_nvd, version_type)
    outcomes: list[MatchOutcome] = []
    for cve in cves:
        result, detail = evaluate_cve_for_asset(
            cve.configurations, prefix, version_nvd, version_type,
            parsed_asset=parsed,
        )
        reason = detail
        if component_label:
            reason = f"via component: {component_label}" + (f" — {detail}" if detail else "")
        if result == "match":
            outcomes.append(MatchOutcome(
                cve_id=cve.cve_id, match_type=match_type,
                confidence="high", status="open", reason=reason,
            ))
        elif result == "needs_review":
            outcomes.append(MatchOutcome(
                cve_id=cve.cve_id, match_type=match_type,
                confidence="medium", status="needs_review", reason=reason,
            ))
    return outcomes


def _evaluate_vendor_product(
    asset: Asset,
    cves: Iterable[CVECache],
    prefixes_by_cve: dict[str, list[str] | str],
) -> list[MatchOutcome]:
    """Fallback evaluator for assets with no CPE — every match is medium-
    confidence ``vendor_product_match`` regardless of bounds outcome."""
    parsed = _parse_asset_version(asset.version_nvd, asset.version_type)
    outcomes: list[MatchOutcome] = []
    for cve in cves:
        raw_prefixes = prefixes_by_cve.get(cve.cve_id)
        if not raw_prefixes:
            continue
        prefixes = [raw_prefixes] if isinstance(raw_prefixes, str) else raw_prefixes
        best_result: str | None = None
        best_detail: str | None = None
        for prefix in prefixes:
            result, detail = evaluate_cve_for_asset(
                cve.configurations, prefix, asset.version_nvd, asset.version_type,
                parsed_asset=parsed,
            )
            if result == "match":
                best_result = "match"
                best_detail = detail
                break
            if result == "needs_review" and best_result is None:
                best_result = "needs_review"
                best_detail = detail
        if best_result in ("match", "needs_review"):
            outcomes.append(MatchOutcome(
                cve_id=cve.cve_id,
                match_type="vendor_product_match",
                confidence="medium",
                status="needs_review" if best_result == "needs_review" else "open",
                reason=best_detail or "matched without explicit CPE on asset",
            ))
    return outcomes


# ---------- CVE fetchers ---------------------------------------------------
# Two pairs: live-DB fetchers for ``match_asset`` (rescan endpoint), and
# closure-based "fetchers" for the bulk-scan path that just read from
# pre-loaded dicts.


def _fetch_cves_for_prefix(prefix: str, db: Session) -> list[CVECache]:
    candidate_ids = [
        row[0] for row in db.execute(
            text("SELECT DISTINCT cve_id FROM cve_affected_products WHERE cpe_prefix = :prefix"),
            {"prefix": prefix},
        ).fetchall()
    ]
    if not candidate_ids:
        return []
    return list(db.query(CVECache).filter(
        CVECache.cve_id.in_(candidate_ids),
        CVECache.is_rejected.is_(False),
    ).all())


def _fetch_vp_for_asset(
    asset: Asset, db: Session,
) -> tuple[list[CVECache], dict[str, list[str]]]:
    rows = db.execute(
        text(
            "SELECT DISTINCT cve_id, cpe_prefix FROM cve_affected_products "
            "WHERE LOWER(vendor) = :v AND LOWER(product) = :p"
        ),
        {"v": (asset.vendor or "").lower(), "p": (asset.product or "").lower()},
    ).fetchall()
    if not rows:
        return [], {}
    prefixes_by_cve: dict[str, list[str]] = {}
    for cve_id, cpe_prefix in rows:
        prefixes = prefixes_by_cve.setdefault(cve_id, [])
        if cpe_prefix not in prefixes:
            prefixes.append(cpe_prefix)
    cves = list(db.query(CVECache).filter(
        CVECache.cve_id.in_(list(prefixes_by_cve.keys())),
        CVECache.is_rejected.is_(False),
    ).all())
    return cves, prefixes_by_cve


# ---------- orchestration --------------------------------------------------

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_STATUS_RANK = {"needs_review": 0, "open": 1}


def _match_asset_with_fetcher(
    asset: Asset,
    fetch_prefix: Callable[[str], Iterable[CVECache]],
    fetch_vp: Callable[[Asset], tuple[Iterable[CVECache], dict[str, list[str] | str]]],
) -> list[MatchOutcome]:
    """Walk the asset's primary CPE (or vendor/product fallback) + every
    secondary component CPE. Both the rescan path and the bulk-scan path
    delegate here; the supplied fetchers control where CVEs come from.

    Earlier this lived twice (``match_asset`` for DB-backed, ``_match_asset_cached``
    for dict-backed) with byte-identical orchestration — see git history if
    you're curious why the indirection."""
    seen: dict[str, int] = {}
    outcomes: list[MatchOutcome] = []

    def add(new: list[MatchOutcome]) -> None:
        for o in new:
            if o.cve_id not in seen:
                seen[o.cve_id] = len(outcomes)
                outcomes.append(o)
            else:
                idx = seen[o.cve_id]
                prev = outcomes[idx]
                if (
                    _STATUS_RANK.get(o.status, 0),
                    _CONF_RANK.get(o.confidence, 0),
                ) > (
                    _STATUS_RANK.get(prev.status, 0),
                    _CONF_RANK.get(prev.confidence, 0),
                ):
                    outcomes[idx] = o

    # Primary CPE / vendor-product fallback
    if asset.cpe_string:
        prefix = cpe_prefix_from_full(asset.cpe_string) or asset.cpe_string
        add(_evaluate_prefix(
            prefix, asset.version_nvd, asset.version_type, fetch_prefix(prefix),
        ))
    else:
        cves, prefixes_by_cve = fetch_vp(asset)
        add(_evaluate_vendor_product(asset, cves, prefixes_by_cve))

    # Secondary / component CPEs (e.g. linux_kernel on an Ubuntu host)
    for sec in (asset.secondary_cpes or []):
        cpe = sec.get("cpe_string", "")
        if not cpe:
            continue
        prefix = cpe_prefix_from_full(cpe) or cpe
        version = _cpe_version_field(cpe)
        vtype = sec.get("version_type") or "semantic"
        label = sec.get("label") or prefix
        add(_evaluate_prefix(
            prefix, version, vtype, fetch_prefix(prefix),
            match_type="component_cpe_match",
            component_label=label,
        ))

    return outcomes


def match_asset(asset: Asset, db: Session) -> list[MatchOutcome]:
    """Per-asset matching with live DB lookups. Used by the rescan endpoint
    and any other caller that wants the freshest possible result for one
    asset at the cost of N+1 queries."""
    return _match_asset_with_fetcher(
        asset,
        fetch_prefix=lambda p: _fetch_cves_for_prefix(p, db),
        fetch_vp=lambda a: _fetch_vp_for_asset(a, db),
    )


def persist_outcomes(asset: Asset, outcomes: list[MatchOutcome], db: Session) -> int:
    """Insert new matches; upgrade confidence/type on existing ones if improved.

    Also removes stale auto-generated matches (open/needs_review) for CVEs that
    no longer match the asset — e.g. after a version update past the vulnerable
    range. User-triaged statuses (wip/mitigated/false_positive/accepted_risk)
    are intentionally preserved.
    """
    new_cve_ids = {o.cve_id for o in outcomes}

    # Remove stale auto-matches for CVEs no longer in the outcome set
    stale_q = db.query(AssetCVEMatch).filter(
        AssetCVEMatch.asset_id == asset.id,
        AssetCVEMatch.asset_version_history_id.is_(None),
        AssetCVEMatch.status.in_(["open", "needs_review"]),
    )
    if new_cve_ids:
        stale_q = stale_q.filter(AssetCVEMatch.cve_id.notin_(new_cve_ids))
    stale_q.delete(synchronize_session=False)

    if not outcomes:
        return 0

    existing: dict[str, AssetCVEMatch] = {
        m.cve_id: m for m in db.query(AssetCVEMatch).filter(
            AssetCVEMatch.asset_id == asset.id,
            AssetCVEMatch.asset_version_history_id.is_(None),
        ).options(load_only(
            AssetCVEMatch.id, AssetCVEMatch.cve_id,
            AssetCVEMatch.match_confidence, AssetCVEMatch.match_type,
            AssetCVEMatch.needs_review_reason, AssetCVEMatch.status,
        )).all()
    }
    inserted = 0
    updated = 0
    for o in outcomes:
        match = existing.get(o.cve_id)
        if match is not None:
            if match.status in ("open", "needs_review"):
                if (match.match_confidence != o.confidence
                        or match.match_type != o.match_type
                        or match.needs_review_reason != o.reason
                        or match.status != o.status):
                    match.match_confidence = o.confidence
                    match.match_type = o.match_type
                    match.needs_review_reason = o.reason
                    match.status = o.status
                    updated += 1
            continue
        new_match = AssetCVEMatch(
            asset_id=asset.id,
            cve_id=o.cve_id,
            match_type=o.match_type,
            match_confidence=o.confidence,
            status=o.status,
            needs_review_reason=o.reason,
        )
        db.add(new_match)
        existing[o.cve_id] = new_match
        inserted += 1
    if inserted or updated:
        db.flush()
    return inserted


def _match_asset_cached(
    asset: Asset,
    prefix_to_cve_ids: dict[str, set[str]],
    vp_to_info: dict[tuple[str, str], dict[str, list[str]]],
    cve_by_id: dict[str, CVECache],
) -> list[MatchOutcome]:
    """Bulk-scan path: same orchestration as ``match_asset`` but with
    fetchers that read from pre-loaded dicts instead of hitting the DB.
    Safe to call from worker threads or processes — no DB session is touched."""
    def fetch_prefix(prefix: str) -> list[_PlainCVE]:
        return [cve_by_id[cid] for cid in prefix_to_cve_ids.get(prefix, set())
                if cid in cve_by_id]

    def fetch_vp(a) -> tuple[list[_PlainCVE], dict[str, list[str]]]:
        pair = ((a.vendor or "").lower(), (a.product or "").lower())
        prefixes_by_cve = vp_to_info.get(pair, {})
        cves = [cve_by_id[cid] for cid in prefixes_by_cve if cid in cve_by_id]
        return cves, prefixes_by_cve

    return _match_asset_with_fetcher(asset, fetch_prefix, fetch_vp)


# ---------- dedup + process-pool plumbing ----------------------------------


def _asset_key(asset: Asset) -> tuple:
    """Outcome-determining signature of an asset. Two assets with equal keys
    yield byte-identical match outcomes (outcomes never reference asset
    identity), so each distinct key is evaluated only once per scan."""
    return (
        asset.cpe_string or "",
        (asset.vendor or "").lower(),
        (asset.product or "").lower(),
        asset.version_nvd or "",
        asset.version_type or "",
        json.dumps(asset.secondary_cpes or [], sort_keys=True),
    )


# Real multi-core matching needs processes — the evaluator is pure-Python and
# GIL-bound, so threads give no speedup. We use the 'spawn' start method
# deliberately: jobs run inside scheduler *threads*, and forking a
# multithreaded process risks deadlock. Spawn re-imports this module per child
# (no DB access at import time) and the read-only CVE caches are shipped once
# per worker via the initializer rather than per task.
_POOL_PREFIX: dict = {}
_POOL_VP: dict = {}
_POOL_CVE: dict = {}


def _pool_init(prefix_to_cve_ids, vp_to_info, cve_by_id) -> None:
    global _POOL_PREFIX, _POOL_VP, _POOL_CVE
    _POOL_PREFIX, _POOL_VP, _POOL_CVE = prefix_to_cve_ids, vp_to_info, cve_by_id


def _pool_match_key(key, rep_asset):
    return key, _match_asset_cached(rep_asset, _POOL_PREFIX, _POOL_VP, _POOL_CVE)


def _evaluate_keys_parallel(
    key_to_plain: dict, prefix_to_cve_ids: dict, vp_to_info: dict,
    cve_by_id: dict, max_workers: int,
) -> dict[tuple, list[MatchOutcome]]:
    ctx = multiprocessing.get_context("spawn")
    results: dict[tuple, list[MatchOutcome]] = {}
    with ProcessPoolExecutor(
        max_workers=max_workers, mp_context=ctx,
        initializer=_pool_init,
        initargs=(prefix_to_cve_ids, vp_to_info, cve_by_id),
    ) as pool:
        futures = [pool.submit(_pool_match_key, k, rep) for k, rep in key_to_plain.items()]
        for fut in as_completed(futures):
            k, outcomes = fut.result()
            results[k] = outcomes
    return results


def scan_all_assets(db: Session, on_progress=None) -> dict[str, int]:
    assets = db.query(Asset).filter(Asset.status == "active").all()
    if not assets:
        return {"assets_scanned": 0, "matches_inserted": 0}

    # ── bulk pre-fetch: 3 queries instead of N×2 ──────────────────────────
    all_prefixes: set[str] = set()
    vp_pairs: set[tuple[str, str]] = set()
    for asset in assets:
        if asset.cpe_string:
            all_prefixes.add(cpe_prefix_from_full(asset.cpe_string) or asset.cpe_string)
        else:
            vp_pairs.add(((asset.vendor or "").lower(), (asset.product or "").lower()))
        for sec in (asset.secondary_cpes or []):
            if sec.get("cpe_string"):
                all_prefixes.add(cpe_prefix_from_full(sec["cpe_string"]) or sec["cpe_string"])

    prefix_to_cve_ids: dict[str, set[str]] = {}
    if all_prefixes:
        for row in db.execute(
            text("SELECT cpe_prefix, cve_id FROM cve_affected_products WHERE cpe_prefix = ANY(:p)"),
            {"p": list(all_prefixes)},
        ).fetchall():
            prefix_to_cve_ids.setdefault(row[0], set()).add(row[1])

    vp_to_info: dict[tuple[str, str], dict[str, list[str]]] = {}
    if vp_pairs:
        vp_list = list(vp_pairs)
        for row in db.execute(
            text(
                "SELECT cve_id, cpe_prefix, LOWER(vendor), LOWER(product) FROM cve_affected_products "
                "WHERE (LOWER(vendor), LOWER(product)) IN "
                "(SELECT * FROM unnest(CAST(:vendors AS text[]), CAST(:products AS text[])))"
            ),
            {"vendors": [v for v, _ in vp_list], "products": [p for _, p in vp_list]},
        ).fetchall():
            pair = (row[2], row[3])
            prefixes = vp_to_info.setdefault(pair, {}).setdefault(row[0], [])
            if row[1] not in prefixes:
                prefixes.append(row[1])

    all_cve_ids: set[str] = set()
    for ids in prefix_to_cve_ids.values():
        all_cve_ids |= ids
    for by_cve in vp_to_info.values():
        all_cve_ids |= by_cve.keys()

    cve_by_id: dict[str, _PlainCVE] = {}
    if all_cve_ids:
        cve_by_id = {
            c.cve_id: _PlainCVE(c.cve_id, c.configurations)
            for c in db.query(CVECache)
            .options(load_only(CVECache.cve_id, CVECache.configurations))
            .filter(CVECache.cve_id.in_(all_cve_ids), CVECache.is_rejected.is_(False))
            .all()
        }

    # ── dedup identical assets ────────────────────────────────────────────
    # Outcomes depend only on (cpe/vendor/product, version, version_type,
    # secondary CPEs) — never on asset identity. A fleet of N identical hosts
    # is therefore evaluated once and the result fanned out, turning the common
    # "500 identical Ubuntu boxes" case from 500 tree-walks into one.
    asset_keys = [_asset_key(a) for a in assets]
    key_to_plain: dict[tuple, _PlainAsset] = {}
    for a, k in zip(assets, asset_keys):
        if k not in key_to_plain:
            key_to_plain[k] = _PlainAsset(
                cpe_string=a.cpe_string, version_nvd=a.version_nvd,
                version_type=a.version_type, secondary_cpes=a.secondary_cpes,
                vendor=a.vendor, product=a.product,
            )

    # ── evaluate each distinct key once ───────────────────────────────────
    # Pure-Python tree-walking is GIL-bound, so for large heterogeneous fleets
    # we farm the distinct keys out to a process pool (real cores). Small fleets
    # stay in-process to avoid spawn overhead. Both thresholds are admin-tunable.
    max_workers = int(config.get("scan.match_max_workers", 0)) or min(8, (os.cpu_count() or 2))
    min_keys_parallel = int(config.get("scan.parallel_min_keys", 200))
    outcomes_by_key: dict[tuple, list[MatchOutcome]] = {}
    if len(key_to_plain) >= min_keys_parallel and max_workers > 1:
        try:
            outcomes_by_key = _evaluate_keys_parallel(
                key_to_plain, prefix_to_cve_ids, vp_to_info, cve_by_id, max_workers
            )
        except Exception as e:  # never let parallelism break a scan
            logger.warning(f"scan: parallel evaluation failed ({e}); falling back to serial")
            outcomes_by_key = {}
    if not outcomes_by_key:
        for k, rep in key_to_plain.items():
            outcomes_by_key[k] = _match_asset_cached(
                rep, prefix_to_cve_ids, vp_to_info, cve_by_id
            )

    # ── persist (main process only — the Session is not thread/process safe) ─
    total_inserted = 0
    done = 0
    for asset, k in zip(assets, asset_keys):
        total_inserted += persist_outcomes(asset, outcomes_by_key.get(k, []), db)
        done += 1
        if on_progress and done % 25 == 0:
            on_progress(f"Scanned {done}/{len(assets)} assets, {total_inserted} new matches")

    if on_progress:
        on_progress(f"Scanned {done}/{len(assets)} assets, {total_inserted} new matches")

    db.commit()
    return {"assets_scanned": len(assets), "matches_inserted": total_inserted}
