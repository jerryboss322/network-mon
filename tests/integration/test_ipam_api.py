"""Integration tests for the IPAM subnet API (CRUD, calculations, allocations)."""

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


def _subnet_pair() -> tuple[str, str]:
    a = int(uuid4().hex[:2], 16)
    b = int(uuid4().hex[:2], 16)
    return f"172.{a}.{b}.0/24", f"172.{a}.{b}.1"


def test_subnet_crud(api_client: TestClient, auth_headers) -> None:
    cidr, gateway = _subnet_pair()
    created = api_client.post(
        "/api/v1/subnets",
        headers=auth_headers,
        json={
            "cidr": cidr,
            "name": f"sub-{uuid4().hex[:6]}",
            "description": "Test subnet",
            "gateway_ip": gateway,
            "dhcp_enabled": True,
        },
    )
    assert created.status_code == 201, created.text
    subnet_id = created.json()["id"]
    assert created.json()["cidr"] == cidr

    got = api_client.get(f"/api/v1/subnets/{subnet_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["cidr"] == cidr

    patched = api_client.patch(
        f"/api/v1/subnets/{subnet_id}",
        headers=auth_headers,
        json={"dhcp_enabled": False, "description": "updated"},
    )
    assert patched.status_code == 200
    assert patched.json()["dhcp_enabled"] is False
    assert patched.json()["description"] == "updated"

    listed = api_client.get("/api/v1/subnets", headers=auth_headers)
    assert listed.status_code == 200
    assert any(s["id"] == subnet_id for s in listed.json()["items"])

    assert api_client.delete(f"/api/v1/subnets/{subnet_id}", headers=auth_headers).status_code == 204
    assert api_client.get(f"/api/v1/subnets/{subnet_id}", headers=auth_headers).status_code == 404


def test_subnet_invalid_cidr_rejected(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/subnets",
        headers=auth_headers,
        json={"cidr": "not-a-cidr", "name": "bad"},
    )
    assert resp.status_code == 422


def test_subnet_calculate(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/subnets/calculate",
        headers=auth_headers,
        json={"cidr": "10.0.0.0/24", "split_prefix": 26},
    )
    assert resp.status_code == 200, resp.text