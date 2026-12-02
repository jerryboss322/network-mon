"""Phase 5 integration tests: time-series query, retention, forecast, anomalies, status."""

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


def _auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_series_query_returns_seeded_rollups(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.get(
        "/api/v1/timeseries/series",
        headers=headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "1h"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["metric_name"] == "snmp.cpu_pct"
    assert body["bucket_count"] > 0
    assert body["point_count"] > 0
    assert "timestamp" in body["points"][0]


def test_series_downsampling_reduces_points(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    full = api_client.get(
        "/api/v1/timeseries/series",
        headers=headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "1h", "target_points": 1000},
    ).json()
    reduced = api_client.get(
        "/api/v1/timeseries/series",
        headers=headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "1h", "target_points": 4},
    ).json()
    assert reduced["point_count"] <= 4
    if full["bucket_count"] > 4:
        assert reduced["point_count"] < full["bucket_count"]


def test_metric_catalog_and_retention_update(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    metrics = api_client.get("/api/v1/timeseries/metrics", headers=headers)
    assert metrics.status_code == 200, metrics.text
    names = [m["name"] for m in metrics.json()]
    assert "snmp.cpu_pct" in names

    get_ret = api_client.get(
        "/api/v1/timeseries/metrics/snmp.cpu_pct/retention", headers=headers
    )
    assert get_ret.status_code == 200, get_ret.text
    original = get_ret.json()["retention_days"]

    put_ret = api_client.put(
        "/api/v1/timeseries/metrics/snmp.cpu_pct/retention",
        headers=headers,
        json={"retention_days": original + 5},
    )
    assert put_ret.status_code == 200, put_ret.text
    assert put_ret.json()["retention_days"] == original + 5


def test_forecast_returns_projection(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.get(
        "/api/v1/timeseries/forecast",
        headers=headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "1h", "horizon": 4},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["data_points"] >= 2
    assert len(body["projected"]) == 4
    assert body["trend"] in {"increasing", "decreasing", "flat"}
    assert 0.0 <= body["r_squared"] <= 1.0


def test_anomaly_detection_returns_summary(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.get(
        "/api/v1/timeseries/anomalies",
        headers=headers,
        params={"metric_name": "snmp.cpu_pct", "granularity": "1h"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "anomaly_count" in body
    assert isinstance(body["anomalies"], list)


def test_status_page_reports_availability(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.get("/api/v1/timeseries/status", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["state"] in {"operational", "degraded", "outage", "unknown"}
    assert "degraded_devices" in body