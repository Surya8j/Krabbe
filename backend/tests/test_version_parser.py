"""Unit tests for the version parser dispatcher and per-type parsers."""
import pytest

from app.services.version_parser import (
    IncomparableVersionsError,
    VersionParseError,
    in_range,
    parse_as,
)


# ---------- semantic ----------


def test_semantic_basic():
    v = parse_as("2.4.49", "semantic")
    assert v.type == "semantic"
    assert v.parts == (2, 4, 49, 0)


def test_semantic_two_part():
    v = parse_as("2.4", "semantic")
    assert v.parts == (2, 4, 0, 0)


def test_semantic_four_part():
    v = parse_as("3.9.7.2", "semantic")
    assert v.parts == (3, 9, 7, 2)


def test_semantic_compare():
    a = parse_as("2.4.49", "semantic")
    b = parse_as("2.4.50", "semantic")
    c = parse_as("3.0.0", "semantic")
    assert a.compare_to(b) == -1
    assert b.compare_to(a) == 1
    assert b.compare_to(c) == -1
    assert a.compare_to(parse_as("2.4.49", "semantic")) == 0


def test_semantic_invalid():
    with pytest.raises(VersionParseError):
        parse_as("not-a-version", "semantic")


# ---------- year-based ----------


def test_year_based():
    v = parse_as("2019", "year_based")
    assert v.parts == (2019, 0, 0)


def test_year_based_with_build():
    v = parse_as("2019 (Build 17763)", "year_based")
    assert v.parts == (2019, 17763, 0)


def test_year_based_compare():
    a = parse_as("2019 (Build 17763)", "year_based")
    b = parse_as("2019 (Build 17764)", "year_based")
    c = parse_as("2022", "year_based")
    assert a.compare_to(b) == -1
    assert b.compare_to(c) == -1


# ---------- java ----------


def test_java_legacy():
    v = parse_as("8u202", "java")
    assert v.extra["format"] == "legacy"
    assert v.extra["update"] == 202


def test_java_dotted_legacy():
    v = parse_as("1.8.0_202", "java")
    assert v.extra["format"] == "legacy_dotted"


def test_java_modern():
    v = parse_as("11.0.2", "java")
    assert v.extra["format"] == "modern"


def test_java_compare_legacy():
    a = parse_as("8u202", "java")
    b = parse_as("8u301", "java")
    assert a.compare_to(b) == -1


# ---------- ubuntu ----------


def test_ubuntu():
    v = parse_as("20.04", "ubuntu")
    assert v.parts == (20, 4)


def test_ubuntu_lts_marker():
    v = parse_as("22.04 LTS", "ubuntu")
    assert v.extra["lts"] is True


def test_ubuntu_compare():
    assert parse_as("20.04", "ubuntu").compare_to(parse_as("22.04", "ubuntu")) == -1


# ---------- rhel ----------


def test_rhel():
    v = parse_as("8.5", "rhel")
    assert v.parts == (8, 5)


def test_rhel_compare():
    assert parse_as("7.9", "rhel").compare_to(parse_as("8.5", "rhel")) == -1


# ---------- custom ----------


def test_custom_only_equality():
    a = parse_as("stable", "custom")
    b = parse_as("stable", "custom")
    c = parse_as("latest", "custom")
    assert a.compare_to(b) == 0
    with pytest.raises(IncomparableVersionsError):
        a.compare_to(c)


# ---------- in_range ----------


def test_in_range_inclusive_inclusive():
    v = parse_as("2.4.45", "semantic")
    s = parse_as("2.4.0", "semantic")
    e = parse_as("2.4.49", "semantic")
    assert in_range(v, start=s, end=e, start_inclusive=True, end_inclusive=True)


def test_in_range_exclusive_end():
    v = parse_as("2.4.49", "semantic")
    s = parse_as("2.4.0", "semantic")
    e = parse_as("2.4.49", "semantic")
    # End exclusive: 2.4.49 not in range
    assert not in_range(v, start=s, end=e, start_inclusive=True, end_inclusive=False)
    # End inclusive: 2.4.49 in range
    assert in_range(v, start=s, end=e, start_inclusive=True, end_inclusive=True)


def test_in_range_exclusive_start():
    v = parse_as("2.4.0", "semantic")
    s = parse_as("2.4.0", "semantic")
    e = parse_as("3.0.0", "semantic")
    assert not in_range(v, start=s, end=e, start_inclusive=False, end_inclusive=False)


def test_in_range_only_lower_bound_respects_inclusive():
    """Regression: spec's check_version_range had a bug ignoring inclusive on
    open-ended bounds. Verify our implementation respects it."""
    v = parse_as("2.0.0", "semantic")
    s = parse_as("2.0.0", "semantic")
    assert in_range(v, start=s, end=None, start_inclusive=True)
    assert not in_range(v, start=s, end=None, start_inclusive=False)


def test_in_range_only_upper_bound_respects_inclusive():
    v = parse_as("3.0.0", "semantic")
    e = parse_as("3.0.0", "semantic")
    assert in_range(v, start=None, end=e, end_inclusive=True)
    assert not in_range(v, start=None, end=e, end_inclusive=False)


def test_cross_type_comparison_raises():
    a = parse_as("2.4.49", "semantic")
    b = parse_as("8.5", "rhel")
    with pytest.raises(IncomparableVersionsError):
        a.compare_to(b)


def test_unknown_version_type():
    with pytest.raises(ValueError):
        parse_as("1.0", "klingon")


def test_semantic_epoch_comparison():
    with_epoch = parse_as("1:0.9.1", "semantic")
    without_epoch = parse_as("2.4.53", "semantic")
    assert with_epoch.parts == (0, 9, 1, 0)
    assert with_epoch.extra["epoch"] == 1
    assert with_epoch.compare_to(without_epoch) == 1
    assert without_epoch.compare_to(with_epoch) == -1
    assert parse_as("1:1.0.0", "semantic").compare_to(parse_as("1:2.0.0", "semantic")) == -1
    assert parse_as("0:1.0.0", "semantic").compare_to(parse_as("1.0.0", "semantic")) == 0


def test_semantic_build_metadata_vs_prerelease():
    v_build = parse_as("1.0.0+20130313", "semantic")
    v_rel = parse_as("1.0.0", "semantic")
    v_pre_build = parse_as("1.0.0-alpha+001", "semantic")
    assert v_build.extra["prerelease"] is None
    assert v_build.extra["build_meta"] == "20130313"
    assert v_build.compare_to(v_rel) == 0
    assert v_pre_build.compare_to(v_rel) == -1
    assert v_pre_build.compare_to(parse_as("1.0.0-alpha", "semantic")) == 0


def test_semantic_prerelease_numeric_ordering():
    assert parse_as("1.0.0-rc2", "semantic").compare_to(parse_as("1.0.0-rc10", "semantic")) == -1
    assert parse_as("1.0.0-alpha.2", "semantic").compare_to(parse_as("1.0.0-alpha.10", "semantic")) == -1
    assert parse_as("1.0.0-alpha", "semantic").compare_to(parse_as("1.0.0-beta", "semantic")) == -1


def test_semantic_release_qualifiers():
    v_base = parse_as("5.3.18", "semantic")
    assert parse_as("5.3.18.RELEASE", "semantic").compare_to(v_base) == 0
    assert parse_as("5.3.18-RELEASE", "semantic").compare_to(v_base) == 0
    assert parse_as("5.3.18-Final", "semantic").compare_to(v_base) == 0
    assert parse_as("5.3.18.ga", "semantic").compare_to(v_base) == 0


def test_windows_channel_and_fallback_comparison():
    v_22h2 = parse_as("10.0.19045", "windows")
    v_24h2 = parse_as("24H2", "windows")
    v_25h2 = parse_as("25H2", "windows")
    v_26h1 = parse_as("26H1", "windows")
    assert v_24h2.compare_to(v_22h2) == 1
    assert v_25h2.compare_to(v_22h2) == 1
    assert v_25h2.compare_to(v_24h2) == 1
    assert v_26h1.compare_to(v_25h2) == 1


def test_java_four_part_legacy_and_build_suffixes():
    v_u = parse_as("8u202", "java")
    v_u_b = parse_as("8u202-b08", "java")
    v_underscore = parse_as("1.8.0_202", "java")
    v_underscore_b = parse_as("1.8.0_202-b08", "java")
    v_dotted = parse_as("1.8.0.202", "java")
    assert v_dotted.extra["format"] == "legacy_dotted"
    assert v_u.compare_to(v_underscore) == 0
    assert v_u.compare_to(v_dotted) == 0
    assert v_u.compare_to(v_u_b) == 0
    assert v_u.compare_to(v_underscore_b) == 0
    assert parse_as("11.0.2+9", "java").compare_to(parse_as("11.0.2", "java")) == 0
    assert parse_as("11.0.17.1", "java").parts == (11, 0, 17, 1)


def test_five_part_semantic_and_postrelease_patches():
    assert parse_as("1.2.3.4.5", "semantic").compare_to(parse_as("1.2.3.4", "semantic")) == 1
    assert parse_as("9.3-p2", "semantic").compare_to(parse_as("9.3", "semantic")) == 1
    assert parse_as("9.3-p1", "semantic").compare_to(parse_as("9.3-p2", "semantic")) == -1
    assert parse_as("9.3-rc1", "semantic").compare_to(parse_as("9.3", "semantic")) == -1
    assert parse_as("22.04-lts", "ubuntu").compare_to(parse_as("22.04", "ubuntu")) == 0
    assert parse_as("1.8.0-update202", "java").compare_to(parse_as("8u202", "java")) == 0
    assert parse_as("8-update202", "java").compare_to(parse_as("8u202", "java")) == 0
    assert parse_as("2019-cu15", "year_based").compare_to(parse_as("2019", "year_based")) == 1
    assert parse_as("10.0.17763", "year_based").compare_to(parse_as("2019", "year_based")) == 1


