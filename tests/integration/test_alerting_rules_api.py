"""Integration tests for alerting rules edge cases (validation, CRUD, error paths)."""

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


def test_rule_create_valid(api_client: TestClient, auth_headers) -> None:
    name = f"CPU-{uuid4().hex[:6]}"
    resp = api_client.post(
        "/api/v1/alerting/rules",
        headers=auth_headers,
        json={
            "name": name,
            "description": "CPU threshold rule",
            "evaluation_mode": "threshold",
            "metric_name": "snmp.cpu_pct",
            "operator": "gt",
            "warning_threshold": 85.0,
            "severity": "warning",
        },
    )
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]
    assert resp.json()["name"] == name

    got = api_client.get(f"/api/v1/alerting/rules/{rule_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["metric_name"] == "snmp.cpu_pct"


def test_rule_create_missing_threshold_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/rules",
        headers=auth_headers,
        json={
            "name": f"NoThresh-{uuid4().hex[:6]}",
            "evaluation_mode": "threshold",
            "metric_name": "snmp.cpu_pct",
            "operator": "gt",
        },
    )
    assert resp.status_code == 422, resp.text


def test_rule_create_duplicate_name_409(api_client: TestClient, auth_headers) -> None:
    name = f"Dup-{uuid4().hex[:6]}"
    body = {
        "name": name,
        "evaluation_mode": "threshold",
        "metric_name": "snmp.cpu_pct",
        "operator": "gt",
        "warning_threshold": 75.0,
    }
    assert api_client.post("/api/v1/alerting/rules", headers=auth_headers, json=body).status_code == 201
    dup = api_client.post("/api/v1/alerting/rules", headers=auth_headers, json=body)
    assert dup.status_code == 409, dup.text


def test_rule_update(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/rules",
        headers=auth_headers,
        json={"name": f"Upd-{uuid4().hex[:6]}", "evaluation_mode": "threshold", "metric_name": "snmp.cpu_pct", "operator": "gt", "warning_threshold": 45.0},
    )
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]

    patched = api_client.patch(
        f"/api/v1/alerting/rules/{rule_id}",
        headers=auth_headers,
        json={"warning_threshold": 85.0, "severity": "critical"},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["warning_threshold"] == 85.0
    assert patched.json()["severity"] == "critical"


def test_rule_delete(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/rules",
        headers=auth_headers,
        json={"name": f"Del-{uuid4().hex[:6]}", "evaluation_mode": "threshold", "metric_name": "snmp.cpu_pct", "operator": "gt", "warning_threshold": 65.0},
    )
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]

    assert api_client.delete(f"/api/v1/alerting/rules/{rule_id}", headers=auth_headers).status_code == 204
    assert api_client.get(f"/api/v1/alerting/rules/{rule_id}", headers=auth_headers).status_code == 404


def test_rule_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/rules/does-not-exist", headers=auth_headers).status_code == 404


def test_rule_test_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert (
        api_client.post(
            "/api/v1/alerting/rules/does-not-exist/test",
            headers=auth_headers,
            json={"value": 1.0},
        ).status_code
        == 404
    )


def test_rule_list_filters(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/rules", headers=auth_headers, params={"severity": "warning", "enabled": True})
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_rule_test(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/alerting/rules",
        headers=auth_headers,
        json={"name": f"TestRule-{uuid4().hex[:6]}", "evaluation_mode": "threshold", "metric_name": "snmp.cpu_pct", "operator": "gt", "warning_threshold": 55.0},
    )
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]

    tested = api_client.post(f"/api/v1/alerting/rules/{rule_id}/test", headers=auth_headers, json={"value": 1.0})
    assert tested.status_code == 200, tested.text