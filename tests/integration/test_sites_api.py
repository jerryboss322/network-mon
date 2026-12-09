"""Integration tests for the sites API (CRUD and summary)."""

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


def test_site_crud(api_client: TestClient, auth_headers) -> None:
    name = f"Site {uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/sites",
        headers=auth_headers,
        json={
            "name": name,
            "region": "EMEA",
            "country": "DE",
            "city": "Frankfurt",
            "tier": "standard",
        },
    )
    assert created.status_code == 201, created.text
    site_id = created.json()["id"]
    assert created.json()["name"] == name
    assert created.json()["city"] == "Frankfurt"

    got = api_client.get(f"/api/v1/sites/{site_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["id"] == site_id

    patched = api_client.patch(
        f"/api/v1/sites/{site_id}",
        headers=auth_headers,
        json={"tier": "premium", "country": "NL"},
    )
    assert patched.status_code == 200
    assert patched.json()["tier"] == "premium"
    assert patched.json()["country"] == "NL"

    listed = api_client.get("/api/v1/sites", headers=auth_headers)
    assert listed.status_code == 200
    assert any(s["id"] == site_id for s in listed.json()["items"])

    summary = api_client.get(f"/api/v1/sites/{site_id}/summary", headers=auth_headers)
    assert summary.status_code == 200, summary.text

    assert api_client.delete(f"/api/v1/sites/{site_id}", headers=auth_headers).status_code == 204
    assert api_client.get(f"/api/v1/sites/{site_id}", headers=auth_headers).status_code == 404


def test_site_invalid_geo_rejected(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/sites",
        headers=auth_headers,
        json={
            "name": "Bad Site",
            "latitude": 10.0,
        },
    )
    assert resp.status_code == 422


def test_sites_require_auth(api_client: TestClient) -> None:
    # Listing sites is publicly readable; writes require authentication.
    assert api_client.get("/api/v1/sites").status_code == 200
    assert api_client.post("/api/v1/sites", json={"name": "x"}).status_code >= 400