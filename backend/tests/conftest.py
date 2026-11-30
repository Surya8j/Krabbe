"""Pytest configuration: env setup, DB bootstrap, and shared fixtures.

Prerequisites
-------------
- PostgreSQL accessible on localhost:5432 (docker compose up -d db — port is
  already exposed in docker-compose.override.yml).
- Either set TEST_DATABASE_URL explicitly, or export POSTGRES_USER and
  POSTGRES_PASSWORD matching your .env before running pytest.

Quick start
-----------
    set -a && source ../../.env && set +a
    cd backend && python -m pytest -v
"""
from __future__ import annotations

import os
import uuid

# ── Env vars must be set BEFORE any app import ──────────────────────────────
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-unit-tests-only-not-a-real-secret-value")
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("LOG_LEVEL", "WARNING")

# Capture the original DATABASE_URL before we overwrite it — it carries the
# correct host/port/credentials for the current environment (e.g. "db:5432"
# inside Docker, "localhost:5432" on the host).
_orig_db_url = os.environ.get("DATABASE_URL", "")


def _build_test_url() -> str:
    explicit = os.environ.get("TEST_DATABASE_URL")
    if explicit:
        return explicit
    if _orig_db_url:
        # Swap the database name to cve_test, preserving host/port/credentials
        return _orig_db_url.rsplit("/", 1)[0] + "/cve_test"
    # Last resort: plain localhost fallback (host-side dev without Docker)
    user = os.environ.get("POSTGRES_USER", "cveadmin")
    pw   = os.environ.get("POSTGRES_PASSWORD", "changeme123")
    return f"postgresql+psycopg2://{user}:{pw}@localhost:5432/cve_test"


TEST_DB_URL = _build_test_url()
os.environ["DATABASE_URL"] = TEST_DB_URL

# ── Now it is safe to import app code ───────────────────────────────────────
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from fastapi.testclient import TestClient

import app.models  # noqa — registers all ORM models on Base.metadata
from app.database import Base, get_db
from app.main import app as fastapi_app
from app.models import User
from app.models.session import UserSession
from app.services.auth_service import create_access_token, hash_password


# ── Session-scoped engine — created once per pytest run ─────────────────────

@pytest.fixture(scope="session")
def engine():
    admin_url = TEST_DB_URL.rsplit("/", 1)[0] + "/postgres"
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        exists = conn.execute(
            text("SELECT 1 FROM pg_database WHERE datname = 'cve_test'")
        ).scalar()
        if not exists:
            conn.execute(text("CREATE DATABASE cve_test"))
    admin_engine.dispose()

    e = create_engine(TEST_DB_URL, pool_pre_ping=True)
    Base.metadata.drop_all(e)
    Base.metadata.create_all(e)
    yield e
    e.dispose()


# ── Function-scoped DB session — full rollback after each test ───────────────

def _truncate_all(conn) -> None:
    """Wipe every mapped table. Some app code paths (e.g. ``tracked_job``
    opens its own ``SessionLocal()``) commit outside the test session, so
    rollback alone can't keep the DB clean. TRUNCATE ... CASCADE bypasses
    FK ordering and RESTART IDENTITY resets sequences so id-sensitive tests
    don't have to dodge previous values."""
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    if names:
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))


@pytest.fixture
def db(engine):
    """Yields a Session that rolls back all changes after the test.

    Truncates every table BEFORE the test as well — guards against rows that
    other tests committed via ``SessionLocal()``-using code paths, which
    bypass this fixture's transactional sandbox.
    """
    conn = engine.connect()
    cleanup_trans = conn.begin()
    _truncate_all(conn)
    cleanup_trans.commit()

    trans = conn.begin()
    session = Session(bind=conn, join_transaction_mode="create_savepoint")
    yield session
    session.close()
    trans.rollback()
    conn.close()


# ── Auth fixtures ────────────────────────────────────────────────────────────

@pytest.fixture
def test_user(db) -> tuple[User, str]:
    """Create a superadmin user + valid UserSession; return (user, jti)."""
    u = User(
        username="testadmin",
        email="testadmin@example.com",
        password_hash=hash_password("TestPass123!"),
        role="superadmin",
        is_active=True,
        must_change_password=False,
    )
    db.add(u)
    db.flush()

    jti = str(uuid.uuid4())
    sess = UserSession(jti=jti, user_id=u.id, ip_address="127.0.0.1", user_agent="pytest")
    db.add(sess)
    db.flush()
    return u, jti


@pytest.fixture
def auth_headers(test_user) -> dict[str, str]:
    """Bearer token headers — CSRF check is skipped for Authorization: Bearer."""
    user, jti = test_user
    token = create_access_token(user, jti=jti)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(db, auth_headers) -> TestClient:
    """TestClient with get_db overridden to use the test session."""
    def _override_db():
        yield db

    fastapi_app.dependency_overrides[get_db] = _override_db
    with TestClient(fastapi_app, raise_server_exceptions=True) as c:
        c.headers.update(auth_headers)
        yield c
    fastapi_app.dependency_overrides.clear()


@pytest.fixture
def unauth_client(db) -> TestClient:
    """TestClient with DB override but no auth — for login/rate-limit tests."""
    def _override_db():
        yield db

    fastapi_app.dependency_overrides[get_db] = _override_db
    with TestClient(fastapi_app, raise_server_exceptions=False) as c:
        yield c
    fastapi_app.dependency_overrides.clear()


@pytest.fixture
def nvd_mock():
    """respx router intercepting all httpx calls — for job tests."""
    import respx
    with respx.mock(assert_all_called=False) as router:
        yield router


@pytest.fixture
def cve_factory(db):
    """Insert a CVECache + CVEAffectedProduct row directly (bypasses upsert overhead)."""
    from app.models.cve import CVECache, CVEAffectedProduct
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    def _make(
        cve_id: str = "CVE-2099-00001",
        severity: str = "HIGH",
        cpe_prefix: str = "cpe:2.3:a:testvendor:testprod",
        vsi: str = "1.0.0",
        vee: str = "2.0.0",
        configurations: list | None = None,
        is_kev: bool = False,
        is_rejected: bool = False,
    ):
        if configurations is None:
            configurations = [{"operator": "OR", "nodes": [{"operator": "OR",
                "negate": False, "cpeMatch": [{"vulnerable": True,
                "criteria": f"{cpe_prefix}:*:*:*:*:*:*:*:*",
                "versionStartIncluding": vsi,
                "versionEndExcluding": vee}]}]}]
        db.execute(pg_insert(CVECache).values(
            cve_id=cve_id, severity=severity, cvss_v3_score=7.5,
            is_kev=is_kev, is_rejected=is_rejected, configurations=configurations,
        ).on_conflict_do_update(index_elements=["cve_id"], set_={"severity": severity}))
        parts = cpe_prefix.split(":")
        vendor, product = parts[3], parts[4]
        if not is_rejected:
            db.execute(pg_insert(CVEAffectedProduct).values(
                cve_id=cve_id, vendor=vendor, product=product, cpe_prefix=cpe_prefix,
            ).on_conflict_do_nothing())
        db.flush()
        return db.query(CVECache).filter(CVECache.cve_id == cve_id).one()
    return _make


@pytest.fixture
def asset_factory(db):
    """Insert a minimal Asset row."""
    from app.models.asset import Asset

    def _make(
        vendor: str = "testvendor",
        product: str = "testprod",
        version_nvd: str = "1.5.0",
        version_type: str = "semantic",
        cpe_string: str | None = None,
        hostname: str | None = None,
    ):
        if cpe_string is None:
            cpe_string = f"cpe:2.3:a:{vendor}:{product}:{version_nvd}:*:*:*:*:*:*:*"
        a = Asset(
            vendor=vendor, product=product,
            version_friendly=version_nvd, version_nvd=version_nvd,
            version_type=version_type, cpe_string=cpe_string,
            hostname=hostname, status="active",
        )
        db.add(a)
        db.flush()
        return a
    return _make


def make_nvd_cve_dict(
    cve_id: str = "CVE-2099-00001",
    *,
    description: str = "Test CVE",
    score: float = 7.5,
    severity: str = "HIGH",
    published: str = "2025-06-01T00:00:00Z",
    last_modified: str | None = None,
    configurations: list | None = None,
    vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
) -> dict:
    """Build the raw NVD-API JSON shape that ``upsert_cve`` accepts.

    Shared by every test file that needs to feed CVEs through the ingest
    path. For tests that bypass the ingest path entirely, use the
    ``cve_factory`` fixture (it inserts a CVECache row directly)."""
    return {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified or published,
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": score,
            "vectorString": vector,
            "baseSeverity": severity,
        }}]},
        "configurations": configurations if configurations is not None else [],
    }
