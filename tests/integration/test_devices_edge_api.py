"""Integration tests for devices edge cases (get/update/delete nonexistent, bulk import modes)."""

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


def test_device_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/devices/does-not-exist", headers=auth_headers).status_code == 404


def test_device_update_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.patch(
        "/api/v1/devices/does-not-exist",
        headers=auth_headers,
        json={"status": "down"},
    )
    assert resp.status_code == 404, resp.text


def test_device_delete_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.delete("/api/v1/devices/does-not-exist", headers=auth_headers).status_code == 404


def test_device_bulk_import_dry_run(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/devices/bulk-import",
        headers=auth_headers,
        json={
            "devices": [
                {"hostname": f"dry-{uuid4().hex[:6]}", "management_ip": "10.0.0.50", "device_type": "switch"},
            ],
            "dry_run": True,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_submitted"] == 1


def test_device_bulk_import_dry_run_does_not_persist(api_client: TestClient, auth_headers) -> None:
    hostname = f"dry-{uuid4().hex[:6]}"
    api_client.post(
        "/api/v1/devices/bulk-import",
        headers=auth_headers,
        json={
            "devices": [
                {"hostname": hostname, "management_ip": "10.0.0.50", "device_type": "switch"},
            ],
            "dry_run": True,
        },
    )
    listed = api_client.get("/api/v1/devices", headers=auth_headers, params={"search": hostname})
    assert listed.status_code == 200
    assert listed.json()["items"] == []


def test_device_list_filters(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/devices",
        headers=auth_headers,
        params={"status": "up", "device_type": "router", "search": "rtr"},
    )
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_device_invalid_device_type_filter_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/devices",
        headers=auth_headers,
        params={"device_type": "nonexistent-type"},
    )
    assert resp.status_code == 422, resp.text