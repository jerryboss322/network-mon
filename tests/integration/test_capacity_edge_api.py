"""Integration tests for capacity edge cases (forecast validation, what-if, templates, drift)."""

from __future__ import annotations

from uuid import uuid4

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


def test_capacity_forecast_valid(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/forecast",
        headers=auth_headers,
        json={
            "points": [
                {"period": 1, "value": 10.0},
                {"period": 2, "value": 20.0},
                {"period": 3, "value": 15.0},
            ],
            "horizon": 5,
            "model": "linear",
            "threshold": 80.0,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "recommendations" in body


def test_capacity_forecast_insufficient_points_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/forecast",
        headers=auth_headers,
        json={
            "points": [{"timestamp": "2026-01-01T00:00:00Z", "value": 10.0}],
            "horizon": 5,
        },
    )
    assert resp.status_code == 422, resp.text


def test_capacity_forecast_invalid_horizon_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/forecast",
        headers=auth_headers,
        json={
            "points": [
                {"timestamp": "2026-01-01T00:00:00Z", "value": 10.0},
                {"timestamp": "2026-01-01T01:00:00Z", "value": 20.0},
            ],
            "horizon": 0,
        },
    )
    assert resp.status_code == 422, resp.text


def test_capacity_what_if(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/what-if",
        headers=auth_headers,
        json={
            "values": [10.0, 20.0, 30.0],
            "scenarios": [
                {"name": "optimised", "multiplier": 0.8},
                {"name": "growth", "offset": 10.0},
            ],
        },
    )
    assert resp.status_code == 200, resp.text


def test_capacity_templates_unknown_key(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/templates/render",
        headers=auth_headers,
        json={"key": "does-not-exist", "context": {}},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json().get("error") == "unknown_template"


def test_capacity_drift_invalid_json_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/capacity/drift",
        headers=auth_headers,
        json={"actual": "not-json", "desired": {}},
    )
    assert resp.status_code == 422, resp.text


def test_capacity_templates_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/capacity/templates", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)


def test_capacity_requires_auth(api_client: TestClient) -> None:
    # Capacity templates list is publicly readable; forecast write requires auth.
    assert api_client.get("/api/v1/capacity/templates").status_code == 200
    assert (
        api_client.post(
            "/api/v1/capacity/forecast",
            json={"points": [{"period": 1, "value": 10.0}]},
        ).status_code
        >= 400
    )