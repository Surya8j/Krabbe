"""Tests for evaluate_cve_for_asset boolean tree walker."""

from app.services.matcher import evaluate_cve_for_asset


def _config(operator, nodes):
    return {"operator": operator, "nodes": nodes}


def _node(operator="OR", negate=False, cpe_match=None):
    return {"operator": operator, "negate": negate, "cpeMatch": cpe_match or []}


def _cm(prefix, version="*", *, vsi=None, vse=None, vei=None, vee=None, vulnerable=True):
    criteria = f"{prefix}:{version}:*:*:*:*:*:*:*"
    out = {"criteria": criteria, "vulnerable": vulnerable}
    if vsi: out["versionStartIncluding"] = vsi
    if vse: out["versionStartExcluding"] = vse
    if vei: out["versionEndIncluding"] = vei
    if vee: out["versionEndExcluding"] = vee
    return out


def test_or_node_match_in_range():
    cfg = [
        _config("OR", [
            _node(cpe_match=[
                _cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")
            ]),
        ])
    ]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "match"


def test_or_node_out_of_range():
    cfg = [
        _config("OR", [
            _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")])
        ])
    ]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.51", "semantic")
    assert result == "no_match"


def test_irrelevant_when_vendor_doesnt_match():
    cfg = [_config("OR", [_node(cpe_match=[_cm("cpe:2.3:a:nginx:nginx", vsi="0", vee="2.0")])])]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "irrelevant"


def test_exact_version_no_bounds_matches():
    cfg = [_config("OR", [_node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", "2.4.49")])])]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "match"


def test_exact_version_no_bounds_no_match_for_other_version():
    cfg = [_config("OR", [_node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", "2.4.49")])])]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.50", "semantic")
    assert result == "no_match"


def test_and_config_marks_needs_review_when_only_one_node_verifiable():
    cfg = [
        _config("AND", [
            _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")]),
            _node(cpe_match=[_cm("cpe:2.3:a:openssl:openssl", "1.0.1")]),
        ])
    ]
    result, reason = evaluate_cve_for_asset(
        cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic"
    )
    assert result == "needs_review"
    assert "AND-config" in reason


def test_parse_error_falls_into_needs_review():
    cfg = [
        _config("OR", [
            _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="garbage")])
        ])
    ]
    result, _ = evaluate_cve_for_asset(
        cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic"
    )
    assert result == "needs_review"


def test_vulnerable_false_is_skipped():
    cfg = [
        _config("OR", [
            _node(cpe_match=[
                _cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50", vulnerable=False)
            ])
        ])
    ]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "irrelevant"


def test_multiple_configurations_or_short_circuits_on_first_match():
    cfg = [
        _config("OR", [_node(cpe_match=[_cm("cpe:2.3:a:nginx:nginx", "1.0.0")])]),
        _config("OR", [_node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="3.0.0")])]),
    ]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "match"
