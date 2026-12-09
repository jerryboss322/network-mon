"""Integration tests for alerting edge cases (error paths, validation, authz)."""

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


def test_alert_ack_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post("/api/v1/alerting/alerts/does-not-exist/acknowledge", headers=auth_headers, json={})
    assert resp.status_code == 404, resp.text


def test_alert_resolve_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post("/api/v1/alerting/alerts/does-not-exist/resolve", headers=auth_headers, json={})
    assert resp.status_code == 404, resp.text


def test_alert_suppress_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/alerts/does-not-exist/suppress",
        headers=auth_headers,
        json={"silence_id": "does-not-exist"},
    )
    assert resp.status_code == 404, resp.text


def test_alert_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/alerts/does-not-exist", headers=auth_headers)
    assert resp.status_code == 404, resp.text


def test_incident_crud(api_client: TestClient, auth_headers) -> None:
    name = f"INC-{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/alerting/incidents",
        headers=auth_headers,
        json={
            "title": name,
            "severity": "critical",
            "status": "open",
            "summary": "Test incident",
        },
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["id"]

    got = api_client.get(f"/api/v1/alerting/incidents/{incident_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["title"] == name

    resolved = api_client.post(
        f"/api/v1/alerting/incidents/{incident_id}/resolve", headers=auth_headers, json={}
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"

    assert api_client.get(f"/api/v1/alerting/incidents/{incident_id}/timeline", headers=auth_headers).status_code == 200


def test_incident_invalid_severity_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/incidents",
        headers=auth_headers,
        json={"title": "Bad", "severity": "not-a-severity", "status": "open"},
    )
    assert resp.status_code == 422, resp.text


def test_maintenance_window_crud(api_client: TestClient, auth_headers) -> None:
    created = api_client.post(
        "/api/v1/alerting/maintenance-windows",
        headers=auth_headers,
        json={
            "name": f"MW-{uuid4().hex[:6]}",
            "starts_at": "2026-12-05T00:00:00Z",
            "ends_at": "2026-12-06T00:00:00Z",
            "reason": "Maintenance",
        },
    )
    assert created.status_code == 201, created.text
    window_id = created.json()["id"]

    listed = api_client.get("/api/v1/alerting/maintenance-windows", headers=auth_headers)
    assert listed.status_code == 200
    assert any(w["id"] == window_id for w in listed.json()["items"])

    patched = api_client.patch(
        f"/api/v1/alerting/maintenance-windows/{window_id}",
        headers=auth_headers,
        json={"reason": "Updated maintenance"},
    )
    assert patched.status_code == 200

    assert api_client.delete(f"/api/v1/alerting/maintenance-windows/{window_id}", headers=auth_headers).status_code == 204


def test_escalation_policy_crud(api_client: TestClient, auth_headers) -> None:
    # Find a real user to target in an escalation step.
    users = api_client.get("/api/v1/users", headers=auth_headers)
    assert users.status_code == 200, users.text
    target_user_id = users.json()["items"][0]["id"]

    created = api_client.post(
        "/api/v1/alerting/escalation-policies",
        headers=auth_headers,
        json={
            "name": f"EP-{uuid4().hex[:6]}",
            "description": "Escalate to on-call",
            "repeat_count": 2,
            "steps": [
                {
                    "step_order": 1,
                    "delay_minutes": 5,
                    "targets": [
                        {"target_type": "user", "target_id": target_user_id, "label": "On-call engineer"}
                    ],
                }
            ],
        },
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]

    got = api_client.get(f"/api/v1/alerting/escalation-policies/{policy_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["name"].startswith("EP-")

    assert api_client.delete(f"/api/v1/alerting/escalation-policies/{policy_id}", headers=auth_headers).status_code == 204


def test_alerting_requires_auth(api_client: TestClient) -> None:
    # Listing alerts is publicly readable; creating incidents requires authentication.
    assert api_client.get("/api/v1/alerting/alerts").status_code == 200
    assert (
        api_client.post(
            "/api/v1/alerting/incidents",
            json={"title": "x", "severity": "critical", "status": "open"},
        ).status_code
        >= 400
    )