"""Integration tests for the devices API (CMDB inventory CRUD, summary, bulk import, export)."""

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


def _name() -> str:
    return f"dev-{uuid4().hex[:6]}"


def _ip() -> str:
    return f"10.{int(uuid4().hex[:2], 16)}.{int(uuid4().hex[:2], 16)}.{int(uuid4().hex[:2], 16)}"


def test_device_crud(api_client: TestClient, auth_headers) -> None:
    name = _name()
    created = api_client.post(
        "/api/v1/devices",
        headers=auth_headers,
        json={
            "hostname": name,
            "management_ip": _ip(),
            "device_type": "router",
            "vendor": "Cisco",
            "status": "up",
        },
    )
    assert created.status_code == 201, created.text
    device_id = created.json()["id"]
    assert created.json()["hostname"] == name

    got = api_client.get(f"/api/v1/devices/{device_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["hostname"] == name

    patched = api_client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"status": "down", "vendor": "juniper"},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "down"
    assert patched.json()["vendor"] == "juniper"

    listed = api_client.get("/api/v1/devices", headers=auth_headers)
    assert listed.status_code == 200
    assert any(d["id"] == device_id for d in listed.json()["items"])

    assert api_client.delete(f"/api/v1/devices/{device_id}", headers=auth_headers).status_code == 204
    assert api_client.get(f"/api/v1/devices/{device_id}", headers=auth_headers).status_code == 404


def test_device_duplicate_hostname_conflict(api_client: TestClient, auth_headers) -> None:
    name = _name()
    body = {"hostname": name, "management_ip": _ip()}
    assert api_client.post("/api/v1/devices", headers=auth_headers, json=body).status_code == 201
    dup = api_client.post("/api/v1/devices", headers=auth_headers, json=body)
    assert dup.status_code == 409


def test_device_invalid_ip_rejected(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/devices",
        headers=auth_headers,
        json={"hostname": _name(), "management_ip": "not-an-ip"},
    )
    assert resp.status_code == 422


def test_device_summary(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/devices/summary", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    for key in ("total", "online_count", "availability_pct", "by_status", "by_type", "by_vendor"):
        assert key in body


def test_device_export(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/devices/export?format=json", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "count" in body and "devices" in body


def test_device_bulk_import(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/devices/bulk-import",
        headers=auth_headers,
        json={
            "devices": [
                {"hostname": _name(), "management_ip": _ip(), "device_type": "switch"},
                {"hostname": _name(), "management_ip": _ip(), "device_type": "firewall"},
            ],
            "dry_run": False,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_submitted"] == 2
    assert body["created_count"] == 2


def test_device_export(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/devices/export?format=json", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "count" in body and "devices" in body