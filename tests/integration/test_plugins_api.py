"""Integration tests for the plugin runtime API."""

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


def test_plugin_health(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/plugins/health", headers=auth_headers)
    assert resp.status_code == 200, resp.text


def test_plugin_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/plugins", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)


def test_plugin_register_and_dispatch(api_client: TestClient, auth_headers) -> None:
    name = f"plugin-{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/plugins",
        headers=auth_headers,
        json={
            "name": name,
            "version": "1.0.0",
            "description": "Test plugin",
            "hooks": ["alert.triggered"],
            "permissions": ["read"],
        },
    )
    assert created.status_code == 201, created.text

    listed = api_client.get("/api/v1/plugins", headers=auth_headers)
    assert listed.status_code == 200
    assert any(p["name"] == name for p in listed.json())

    dispatched = api_client.post(
        f"/api/v1/plugins/{name}/dispatch",
        headers=auth_headers,
        json={"hook": "alert.triggered", "payload": {"severity": "critical"}},
    )
    assert dispatched.status_code == 200, dispatched.text

    enabled = api_client.patch(
        f"/api/v1/plugins/{name}/enabled?enabled=true",
        headers=auth_headers,
    )
    assert enabled.status_code == 200, enabled.text

    assert api_client.delete(f"/api/v1/plugins/{name}", headers=auth_headers).status_code == 204


def test_plugins_requires_auth(api_client: TestClient) -> None:
    # Health and listing are publicly readable; registration requires admin auth.
    assert api_client.get("/api/v1/plugins/health").status_code == 200
    assert api_client.get("/api/v1/plugins").status_code == 200
    assert (
        api_client.post(
            "/api/v1/plugins",
            json={"name": "no-auth-plugin", "version": "1.0.0"},
        ).status_code
        >= 400
    )