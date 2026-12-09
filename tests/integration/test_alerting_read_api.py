"""Integration tests for alerting read-endpoint edge cases (executions, silences, SLOs)."""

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


def test_escalation_executions_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/escalation-executions", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_correlation_rules_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/correlation-rules", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_silences_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/silences", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_oncall_schedules_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/oncall-schedules", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_slos_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/slos", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_slo_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/slos/does-not-exist", headers=auth_headers).status_code == 404


def test_slo_burn_rate_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/slos/does-not-exist/burn-rate", headers=auth_headers)
    assert resp.status_code == 404, resp.text


def test_maintenance_windows_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/maintenance-windows", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_maintenance_windows_active(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/maintenance-windows/active", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)


def test_maintenance_windows_upcoming(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/maintenance-windows/upcoming", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)


def test_maintenance_window_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/maintenance-windows/does-not-exist", headers=auth_headers).status_code == 404


def test_incident_timeline_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/incidents/does-not-exist/timeline", headers=auth_headers).status_code == 404


def test_incident_assign_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/incidents/does-not-exist/assign",
        headers=auth_headers,
        json={"user_id": "user-1"},
    )
    assert resp.status_code == 404, resp.text