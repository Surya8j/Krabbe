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


def test_nested_children_and_operator_requires_review_when_os_unverifiable():
    cfg = [
        _config("OR", [
            {
                "operator": "AND",
                "negate": False,
                "cpeMatch": [],
                "children": [
                    _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")]),
                    _node(cpe_match=[_cm("cpe:2.3:o:microsoft:windows_10", "*")]),
                ],
            }
        ])
    ]
    result, reason = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "needs_review"
    assert "AND-node" in reason


def test_node_with_both_cpematch_and_children():
    cfg = [
        _config("OR", [
            {
                "operator": "OR",
                "negate": False,
                "cpeMatch": [_cm("cpe:2.3:a:nginx:nginx", "1.0.0")],
                "children": [
                    _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")]),
                ],
            }
        ])
    ]
    result, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert result == "match"


def test_cpe_update_field_distinguishes_prerelease():
    # criteria has version 1.0.0 and update rc1 -> 1.0.0-rc1
    criteria = "cpe:2.3:a:vendor:prod:1.0.0:rc1:*:*:*:*:*:*"
    cfg = [_config("OR", [_node(cpe_match=[{"criteria": criteria, "vulnerable": True}])])]
    res_release, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:vendor:prod", "1.0.0", "semantic")
    assert res_release == "no_match"
    res_rc1, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:vendor:prod", "1.0.0-rc1", "semantic")
    assert res_rc1 == "match"


def test_and_config_respects_sibling_no_match():
    cfg = [
        _config("AND", [
            _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50")]),
            _node(cpe_match=[_cm("cpe:2.3:a:apache:http_server", vsi="2.4.50", vee="2.4.60")]),
        ])
    ]
    res, _ = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert res == "no_match"


def test_single_and_node_with_foreign_platform_cpe_requires_review():
    cfg = [
        _config("OR", [
            _node(
                operator="AND",
                cpe_match=[
                    _cm("cpe:2.3:a:apache:http_server", vsi="2.4.0", vee="2.4.50"),
                    _cm("cpe:2.3:o:microsoft:windows_10", "*", vulnerable=False),
                ],
            )
        ])
    ]
    res, reason = evaluate_cve_for_asset(cfg, "cpe:2.3:a:apache:http_server", "2.4.49", "semantic")
    assert res == "needs_review"
    assert "AND-node" in reason


