"""Shared test setup.

The environment variables below are set BEFORE any app import, so tests
never use the real .env: no real database, no real webhook, no real SMTP,
and no files written into the real reports/ folder.
"""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="cert_monitor_test_")
os.environ.update(
    {
        "DATABASE_URL": "sqlite:///:memory:",
        "JSON_OUTPUT_DIR": os.path.join(_TMP, "json"),
        "ALERT_DRY_RUN": "true",
        "TEAMS_WEBHOOK_URL": "",
        "SMTP_HOST": "",
        "SMTP_USERNAME": "",
        "SMTP_PASSWORD": "",
        "SMTP_FROM": "",
        "SMTP_TO": "",
        # Fixed demo login for tests (same as the defaults).
        "DASHBOARD_USERNAME": "admin",
        "DASHBOARD_PASSWORD": "admin123",
        "SESSION_SECRET": "test-only-secret",
    }
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

import src.database.connection as db_conn  # noqa: E402
from src.api.main import app  # noqa: E402
from src.database.connection import get_db  # noqa: E402
from src.database.models import Base  # noqa: E402

# One in-memory SQLite DB shared by all connections (StaticPool).
engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
db_conn.engine = engine  # health check and init_db use this engine too


@pytest.fixture()
def db():
    """Fresh empty database for each test."""
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def anon_client(db):
    """Test client that is NOT logged in. Uses the test database."""

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def client(anon_client):
    """Test client that is already logged in (has the session cookie)."""
    response = anon_client.post("/login", json={"username": "admin", "password": "admin123"})
    assert response.status_code == 200
    return anon_client
