"""Integration tests for SSO and plugin runtime APIs."""

from __future__ import annotations

import time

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


def test_sso_authorize_and_callback(api_client: TestClient, auth_headers) -> None:
    providers = api_client.get(
        "/api/v1/sso/providers",
        headers=auth_headers,
        params={"client_id": "client-1"},
    )
    assert providers.status_code == 200, providers.text
    assert any(item["key"] == "generic" for item in providers.json())

    authorized = api_client.post(
        "/api/v1/sso/authorize",
        headers=auth_headers,
        json={
            "provider_key": "generic",
            "client_id": "client-1",
            "redirect_uri": "https://app.example.com/callback",
        },
    )
    assert authorized.status_code == 200, authorized.text
    body = authorized.json()
    assert "authorization_url" in body

    callback = api_client.post(
        "/api/v1/sso/callback",
        headers=auth_headers,
        json={
            "state": body["state"],
            "code": "code-1",
            "claims": {
                "iss": "https://id.example.com",
                "aud": "client-1",
                "nonce": body["nonce"],
                "exp": time.time() + 300,
                "sub": "user-1",
                "email": "user@example.com",
            },
        },
    )
    assert callback.status_code == 200, callback.text
    assert callback.json()["role"] == "VIEWER"


def test_plugin_registry_api(api_client: TestClient, auth_headers) -> None:
    created = api_client.post(
        "/api/v1/plugins",
        headers=auth_headers,
        json={
            "name": "api.demo",
            "version": "1.0.0",
            "hooks": ["on_event"],
            "settings": {"api_token": "secret"},
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["settings"]["api_token"] == "***"

    listed = api_client.get("/api/v1/plugins", headers=auth_headers)
    assert listed.status_code == 200, listed.text
    assert any(item["name"] == "api.demo" for item in listed.json())

    dispatched = api_client.post(
        "/api/v1/plugins/api.demo/dispatch",
        headers=auth_headers,
        json={"hook": "on_event", "payload": {"value": 1}},
    )
    assert dispatched.status_code == 200, dispatched.text
    assert dispatched.json()[0]["error"] == "handler_not_registered"

    health = api_client.get("/api/v1/plugins/health", headers=auth_headers)
    assert health.status_code == 200, health.text
    assert health.json()["total"] >= 1

    deleted = api_client.delete("/api/v1/plugins/api.demo", headers=auth_headers)
    assert deleted.status_code == 204, deleted.text
