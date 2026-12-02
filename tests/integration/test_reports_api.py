"""Integration tests for the reporting and export API."""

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


def test_report_templates_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/reports/templates", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    keys = {item["key"] for item in resp.json()}
    assert {"inventory", "alerts", "audit"} <= keys


def test_render_report_and_read_job(api_client: TestClient, auth_headers) -> None:
    rendered = api_client.post(
        "/api/v1/reports/render",
        headers=auth_headers,
        json={
            "name": "Inventory export",
            "template_key": "inventory",
            "format": "csv",
            "context": {"scope": "lab"},
            "rows": [
                {"id": "d1", "hostname": "rtr-01", "status": "active"},
                {"id": "d2", "hostname": "sw-01", "status": "active"},
            ],
        },
    )
    assert rendered.status_code == 200, rendered.text
    assert "rtr-01" in rendered.text

    jobs = api_client.get("/api/v1/reports/jobs", headers=auth_headers)
    assert jobs.status_code == 200, jobs.text
    body = jobs.json()
    assert body
    job_id = body[0]["id"]
    assert body[0]["status"] == "completed"

    job = api_client.get(f"/api/v1/reports/jobs/{job_id}", headers=auth_headers)
    assert job.status_code == 200, job.text
    assert job.json()["artifact"]["format"] == "csv"

    artifact = api_client.get(
        f"/api/v1/reports/jobs/{job_id}/artifact", headers=auth_headers
    )
    assert artifact.status_code == 200, artifact.text
    assert "rtr-01" in artifact.text


def test_report_schedule_lifecycle(api_client: TestClient, auth_headers) -> None:
    created = api_client.post(
        "/api/v1/reports/schedules",
        headers=auth_headers,
        json={
            "name": "Weekly audit",
            "template_key": "audit",
            "format": "json",
            "interval_minutes": 10_080,
        },
    )
    assert created.status_code == 201, created.text
    schedule_id = created.json()["id"]

    schedules = api_client.get("/api/v1/reports/schedules", headers=auth_headers)
    assert schedules.status_code == 200, schedules.text
    assert any(item["id"] == schedule_id for item in schedules.json())

    deleted = api_client.delete(
        f"/api/v1/reports/schedules/{schedule_id}", headers=auth_headers
    )
    assert deleted.status_code == 204, deleted.text


def test_unknown_template_returns_error(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/reports/render",
        headers=auth_headers,
        json={"name": "Broken", "template_key": "does-not-exist", "rows": []},
    )
    assert resp.status_code == 404, resp.text
