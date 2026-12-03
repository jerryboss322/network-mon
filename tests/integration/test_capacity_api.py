"""Integration tests for capacity and configuration APIs."""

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


def test_capacity_forecast(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/forecast",
        headers=auth_headers,
        json={
            "points": [
                {"period": 1, "value": 20},
                {"period": 2, "value": 30},
                {"period": 3, "value": 40},
            ],
            "horizon": 4,
            "threshold": 70,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["model"] == "linear"
    assert body["breach_period"] == 3
    assert body["recommendations"]


def test_what_if_scenarios(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/what-if",
        headers=auth_headers,
        json={
            "values": [10, 20],
            "scenarios": [{"name": "optimised", "multiplier": 0.5}],
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["optimised"] == [5.0, 10.0]


def test_config_templates_and_drift(api_client: TestClient, auth_headers) -> None:
    templates = api_client.get("/api/v1/capacity/templates", headers=auth_headers)
    assert templates.status_code == 200, templates.text
    assert any(item["key"] == "syslog" for item in templates.json())

    drift = api_client.post(
        "/api/v1/capacity/drift",
        headers=auth_headers,
        json={
            "actual": {"snmp.user": "old"},
            "desired": {"snmp.user": "new"},
        },
    )
    assert drift.status_code == 200, drift.text
    assert drift.json()["findings"][0]["path"] == "snmp.user"
    assert drift.json()["remediation"][0]["action"] == "replace"
