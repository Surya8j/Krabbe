"""Translation service uses a DB session — these are unit-level tests against
the in-code translators only. Full DB-backed tests are integration scope."""

from app.models import VersionTranslation
from app.services.translation_service import _windows_server_translator, resolve_version


def test_windows_server_build_translation():
    assert _windows_server_translator("2019 (Build 17763)") == "10.0.17763"
    assert _windows_server_translator("2022 (Build 20348)") == "10.0.20348"
    assert _windows_server_translator("2019") == "10.0.17763"


def test_windows_server_no_match():
    assert _windows_server_translator("Hello World") is None
    assert _windows_server_translator("2008") is None


def test_resolve_version_case_and_whitespace(db):
    db.add(
        VersionTranslation(
            vendor="microsoft",
            product="windows_10",
            friendly_version="21H2",
            nvd_version="10.0.19044",
        )
    )
    db.commit()
    assert resolve_version("Microsoft", "Windows_10", " 21h2 ", db) == "10.0.19044"

