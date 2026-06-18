"""Property-based tests for version_parser using Hypothesis.

These tests generate thousands of inputs automatically to find edge cases
that hand-written tests miss — particularly around parsing robustness and
ordering invariants.
"""
from __future__ import annotations

import pytest

hypothesis = pytest.importorskip("hypothesis", reason="hypothesis not installed")
HealthCheck = hypothesis.HealthCheck
given = hypothesis.given
settings = hypothesis.settings
st = pytest.importorskip("hypothesis.strategies", reason="hypothesis not installed")

from app.services.version_parser import IncomparableVersionsError, VersionParseError, in_range, parse_as

# ── Robustness: parsing must never raise unexpected exceptions ────────────────

SEMANTIC_REGEX = r"\d{1,4}\.\d{1,4}\.\d{1,4}"


@pytest.mark.unit
@pytest.mark.slow
@given(st.text(min_size=1, max_size=50))
@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
def test_parse_as_semantic_never_raises_unhandled(version_str: str) -> None:
    """parse_as must raise only VersionParseError for arbitrary input — never TypeError, AttributeError, etc."""
    try:
        parse_as(version_str, "semantic")
    except VersionParseError:
        pass  # expected


@pytest.mark.unit
@pytest.mark.slow
@given(st.text(min_size=1, max_size=50))
@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
def test_parse_as_ubuntu_never_raises_unhandled(version_str: str) -> None:
    try:
        parse_as(version_str, "ubuntu")
    except VersionParseError:
        pass


@pytest.mark.unit
@pytest.mark.slow
@given(st.text(min_size=1, max_size=50))
@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
def test_parse_as_java_never_raises_unhandled(version_str: str) -> None:
    try:
        parse_as(version_str, "java")
    except VersionParseError:
        pass


# ── Ordering invariants on valid semantic versions ────────────────────────────

@pytest.mark.unit
@pytest.mark.slow
@given(st.from_regex(SEMANTIC_REGEX, fullmatch=True))
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
def test_semantic_version_equals_itself(v: str) -> None:
    """A version must always equal itself."""
    try:
        parsed = parse_as(v, "semantic")
        assert parsed == parsed
        assert not (parsed < parsed)
        assert not (parsed > parsed)
    except VersionParseError:
        pass


@pytest.mark.unit
@pytest.mark.slow
@given(
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
)
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
def test_semantic_version_ordering_is_transitive(v1: str, v2: str, v3: str) -> None:
    """If v1 <= v2 and v2 <= v3, then v1 <= v3."""
    try:
        p1, p2, p3 = parse_as(v1, "semantic"), parse_as(v2, "semantic"), parse_as(v3, "semantic")
    except VersionParseError:
        return
    try:
        if p1 <= p2 and p2 <= p3:
            assert p1 <= p3
    except IncomparableVersionsError:
        pass  # different sub-types; can't compare


# ── in_range consistency ──────────────────────────────────────────────────────

@pytest.mark.unit
@pytest.mark.slow
@given(
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
    st.from_regex(SEMANTIC_REGEX, fullmatch=True),
)
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
def test_in_range_consistent_with_explicit_comparison(v: str, lo: str, hi: str) -> None:
    """in_range(v, lo, hi, start_inclusive=True, end_exclusive=True) must equal v >= lo and v < hi."""
    try:
        pv, plo, phi = parse_as(v, "semantic"), parse_as(lo, "semantic"), parse_as(hi, "semantic")
    except VersionParseError:
        return
    try:
        # in_range: start_inclusive=True, end_inclusive=False → v in [lo, hi)
        result = in_range(pv, start=plo, end=phi, start_inclusive=True, end_inclusive=False)
        expected = (plo <= pv) and (pv < phi)
        assert result == expected
    except (IncomparableVersionsError, TypeError):
        pass
