"""Integration tests for the health API (liveness, readiness, system info, stats)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.db.seed import DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD, seed_enterprise_demo
from app.db.session import get_session_factory, init_database, reset_engine
from app.main import create_app


@pytest.fixture(scope="module")
def api_client():
    reset_engine("sqlite:///:memory:")
    init_database()
    with get_session_factory()() as db:
        seed_enterprise_demo(db, commit=True)

    app = create_app()
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def auth_headers(api_client):
    resp = api_client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_health_live(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/health")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "status" in body


def test_health_ready(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/ready")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "status" in body


def test_health_system_info(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/system/info", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "runtime_mode" in body


def test_health_stats_overview(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/stats/overview", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    for key in (
        "devices_total",
        "subnets_managed",
        "active_alerts_total",
        "open_incidents",
        "fleet_availability_pct",
    ):
        assert key in body


def test_health_stats_overview_public(api_client: TestClient) -> None:
    # Stats overview is publicly readable.
    resp = api_client.get("/api/v1/stats/overview")
    assert resp.status_code == 200, resp.text