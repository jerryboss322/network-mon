"""Integration tests for IPAM edge cases (get/update/delete nonexistent, list filters, calculate)."""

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


def test_subnet_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/subnets/does-not-exist", headers=auth_headers).status_code == 404


def test_subnet_update_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.patch(
        "/api/v1/subnets/does-not-exist",
        headers=auth_headers,
        json={"dhcp_enabled": False},
    )
    assert resp.status_code == 404, resp.text


def test_subnet_delete_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.delete("/api/v1/subnets/does-not-exist", headers=auth_headers).status_code == 404


def test_subnet_list_filters(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/subnets",
        headers=auth_headers,
        params={"dhcp_enabled": "true", "search": "10.0"},
    )
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_subnet_calculate_invalid_cidr_422(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/subnets/calculate",
        headers=auth_headers,
        json={"cidr": "not-a-cidr", "split_prefix": 26},
    )
    assert resp.status_code == 422, resp.text


def test_subnet_calculate_valid(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/subnets/calculate",
        headers=auth_headers,
        json={"cidr": "10.0.0.0/24", "split_prefix": 26},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "info" in body and "cidr" in body["info"]
    assert "split_subnets" in body or "supernet" in body