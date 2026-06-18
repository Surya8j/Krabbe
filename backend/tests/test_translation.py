"""Translation service uses a DB session — these are unit-level tests against
the in-code translators only. Full DB-backed tests are integration scope."""

from app.services.translation_service import _windows_server_translator


def test_windows_server_build_translation():
    assert _windows_server_translator("2019 (Build 17763)") == "10.0.17763"
    assert _windows_server_translator("2022 (Build 20348)") == "10.0.20348"


def test_windows_server_no_match():
    assert _windows_server_translator("Hello World") is None
    assert _windows_server_translator("2019") is None
