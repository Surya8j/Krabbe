from app.services.cpe_service import (
    build_full_cpe,
    cpe_prefix_from_full,
    parse_cpe_prefix,
)


def test_parse_cpe_prefix():
    assert parse_cpe_prefix("cpe:2.3:a:apache:http_server") == ("apache", "http_server")
    assert parse_cpe_prefix("cpe:2.3:a:apache:http_server:2.4.49") == ("apache", "http_server")
    assert parse_cpe_prefix("not-a-cpe") is None


def test_cpe_prefix_from_full():
    full = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert cpe_prefix_from_full(full) == "cpe:2.3:a:apache:http_server"


def test_build_full_cpe():
    full = build_full_cpe("cpe:2.3:a:apache:http_server", "2.4.49")
    assert full == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
