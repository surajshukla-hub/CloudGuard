"""Test fixtures. Tests run against a real PostgreSQL database (never SQLite).

Set CLOUDGUARD_TEST_DATABASE_URL, e.g.
postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard_test
The schema is rebuilt with Alembic migrations at the start of the session.
"""

import os

import pytest

TEST_DB = os.environ.get(
    "CLOUDGUARD_TEST_DATABASE_URL",
    "postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard_test",
)
os.environ["CLOUDGUARD_DATABASE_URL"] = TEST_DB
os.environ["CLOUDGUARD_COOKIE_SECURE"] = "true"

from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from alembic import command  # noqa: E402
from app.db import get_engine, session_factory  # noqa: E402
from app.main import app  # noqa: E402
from app.modules.auth.router import throttle  # noqa: E402
from app.modules.users.service import create_user  # noqa: E402

ADMIN_PW = "admin-password-123"
VIEWER_PW = "viewer-password-123"
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session", autouse=True)
def migrated_db():
    with get_engine().begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(autouse=True)
def clean_tables(migrated_db):
    with get_engine().begin() as conn:
        conn.execute(
            text(
                "TRUNCATE audit_log, alerts, metric_samples, sessions, servers, users "
                "RESTART IDENTITY CASCADE"
            )
        )
    throttle.reset()
    yield


@pytest.fixture
def db():
    with session_factory()() as session:
        yield session


@pytest.fixture
def users(db):
    create_user(db, "admin", ADMIN_PW, "admin")
    create_user(db, "viewer", VIEWER_PW, "viewer")
    db.commit()


def _client() -> TestClient:
    # https base URL so the Secure session cookie is sent back, as in a browser.
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def anon():
    return _client()


def login(client: TestClient, username: str, password: str) -> TestClient:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return client


@pytest.fixture
def admin(users):
    return login(_client(), "admin", ADMIN_PW)


@pytest.fixture
def viewer(users):
    return login(_client(), "viewer", VIEWER_PW)


@pytest.fixture
def registered(admin):
    """A registered server and its plaintext key."""
    r = admin.post("/api/v1/servers", json={"name": "web-01", "is_simulated": True})
    assert r.status_code == 201, r.text
    return r.json()
