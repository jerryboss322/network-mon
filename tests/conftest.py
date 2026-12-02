"""Shared pytest fixtures for NetPulse test suites."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
SDK_DIR = REPO_ROOT / "tools" / "sdk"
CLI_DIR = REPO_ROOT / "tools" / "cli"
AGENT_DIR = REPO_ROOT / "tools" / "agent"
for _path in (BACKEND_DIR, SDK_DIR, CLI_DIR, AGENT_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import app.models  # noqa: E402, F401
from app.api.deps import reset_rate_limiters  # noqa: E402
from app.db.seed import seed_enterprise_demo  # noqa: E402
from app.db.session import get_session_factory, init_database, reset_engine  # noqa: E402


def pytest_runtest_setup(item):
    """Reset in-process rate limiters before each test (and module setup) to avoid throttling."""
    reset_rate_limiters()


@pytest.fixture()
def db_session():
    """Provide an isolated in-memory SQLite session with schema created."""
    reset_engine("sqlite:///:memory:")
    init_database()
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def seeded_db(db_session):
    """Provide an in-memory session pre-populated with enterprise demo data."""
    summary = seed_enterprise_demo(db_session, commit=True)
    return db_session, summary
