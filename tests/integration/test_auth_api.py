"""Integration tests for the auth API (login, me, logout, refresh)."""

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


def _login(api_client: TestClient, email: str, password: str) -> TestClient:
    resp = api_client.post("/api/v1/auth/login", json={"identifier": email, "password": password})
    return resp


def test_login_success(api_client: TestClient) -> None:
    resp = _login(api_client, DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "access_token" in body


def test_login_failure(api_client: TestClient) -> None:
    resp = _login(api_client, DEFAULT_ADMIN_EMAIL, "wrong-password")
    assert resp.status_code == 401, resp.text


def test_me_without_auth(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/auth/me")
    assert resp.status_code == 200
    assert resp.json()["authenticated"] is False


def test_me_with_auth(api_client: TestClient) -> None:
    resp = _login(api_client, DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD)
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    me = api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200, me.text
    body = me.json()
    assert body["authenticated"] is True
    assert body["user"]["email"] == DEFAULT_ADMIN_EMAIL


def test_logout_with_auth(api_client: TestClient) -> None:
    resp = _login(api_client, DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD)
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    logged = api_client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert logged.status_code == 200, logged.text


def test_auth_requires_credentials(api_client: TestClient) -> None:
    resp = _login(api_client, f"nonexistent-{uuid4().hex[:8]}@example.com", "password")
    assert resp.status_code == 401


def test_refresh_without_token(api_client: TestClient) -> None:
    resp = api_client.post("/api/v1/auth/refresh", json={})
    assert resp.status_code >= 400