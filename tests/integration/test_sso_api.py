"""Integration tests for the SSO providers API."""

from __future__ import annotations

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


def test_sso_providers(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/sso/providers",
        headers=auth_headers,
        params={"client_id": "my-client"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert isinstance(body, list)


def test_sso_providers_requires_auth(api_client: TestClient) -> None:
    # Listing providers is publicly readable; authorizing requires authentication.
    assert api_client.get("/api/v1/sso/providers", params={"client_id": "my-client"}).status_code == 200
    assert (
        api_client.post(
            "/api/v1/sso/authorize",
            json={"provider_key": "okta", "client_id": "c", "redirect_uri": "https://example.com/cb"},
        ).status_code
        >= 400
    )