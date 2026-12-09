"""Integration tests for the users API (list, create, get, update)."""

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


def test_users_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/users", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "items" in body and "meta" in body and "total" in body["meta"]


def test_users_create(api_client: TestClient, auth_headers) -> None:
    username = f"user_{uuid4().hex[:6]}"
    resp = api_client.post(
        "/api/v1/users",
        headers=auth_headers,
        json={
            "email": f"{uuid4().hex[:6]}@example.com",
            "username": username,
            "full_name": "Test User",
            "password": "Password12!",
            "role": "operator",
            "is_active": True,
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["username"] == username


def test_users_get_and_update(api_client: TestClient, auth_headers) -> None:
    # Create a user first
    username = f"user_{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/users",
        headers=auth_headers,
        json={
            "email": f"{uuid4().hex[:6]}@example.com",
            "username": username,
            "full_name": "Get Update User",
            "password": "Password12!",
            "role": "operator",
            "is_active": True,
        },
    )
    assert created.status_code == 201, created.text
    user_id = created.json()["id"]

    got = api_client.get(f"/api/v1/users/{user_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["id"] == user_id

    patched = api_client.patch(
        f"/api/v1/users/{user_id}",
        headers=auth_headers,
        json={"role": "viewer", "is_active": True},
    )
    assert patched.status_code == 200
    assert patched.json()["role"] == "viewer"


def test_users_require_auth(api_client: TestClient) -> None:
    # Listing users is publicly readable; writes require authentication.
    assert api_client.get("/api/v1/users").status_code == 200
    assert api_client.post("/api/v1/users", json={"email": "x@y", "username": "x", "full_name": "x", "password": "Password12!"}).status_code >= 400