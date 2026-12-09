"""Integration tests for timeseries edge cases (series, forecast, anomalies, retention)."""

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


def test_timeseries_series_nonexistent_metric(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/timeseries/series",
        headers=auth_headers,
        params={"metric_name": "does-not-exist-metric"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["points"] == []


def test_timeseries_forecast_nonexistent_metric(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/timeseries/forecast",
        headers=auth_headers,
        params={"metric_name": "does-not-exist-metric"},
    )
    assert resp.status_code == 422, resp.text


def test_timeseries_forecast_invalid_granularity_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/timeseries/forecast",
        headers=auth_headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "invalid"},
    )
    assert resp.status_code == 422, resp.text


def test_timeseries_retention_nonexistent_metric_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/timeseries/metrics/does-not-exist-metric/retention",
        headers=auth_headers,
    )
    assert resp.status_code == 404, resp.text


def test_timeseries_anomalies_nonexistent_metric(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/timeseries/anomalies",
        headers=auth_headers,
        params={"metric_name": "does-not-exist-metric"},
    )
    assert resp.status_code == 200, resp.text


def test_timeseries_status(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/timeseries/status", headers=auth_headers)
    assert resp.status_code == 200, resp.text


def test_timeseries_metrics_catalog(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/timeseries/metrics", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)