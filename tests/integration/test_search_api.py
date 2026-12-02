"""Integration tests for the cross-entity search API."""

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


def test_search_finds_devices(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search", params={"q": "iad-core"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["query"] == "iad-core"
    assert body["total"] >= 1
    device_hits = [r for r in body["results"] if r["type"] == "device"]
    assert device_hits, body
    assert any("iad-core-rtr" in hit["title"] for hit in device_hits)


def test_search_finds_subnets(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search", params={"q": "10.10.0.0"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    subnet_hits = [r for r in body["results"] if r["type"] == "subnet"]
    assert subnet_hits, body
    assert any("10.10.0.0" in hit["title"] for hit in subnet_hits)


def test_search_type_filter(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/search",
        params={"q": "iad", "types": ["device"]},
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["results"], body
    assert all(r["type"] == "device" for r in body["results"])


def test_search_empty_query_returns_no_results(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search", params={"q": "   "}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 0
    assert body["results"] == []


def test_search_requires_auth(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/search", params={"q": "iad"})
    assert resp.status_code == 401


def test_search_rejects_empty_q(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search", params={"q": ""}, headers=auth_headers)
    assert resp.status_code == 422


def test_suggest_returns_typeahead(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search/suggest", params={"q": "iad-core"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["query"] == "iad-core"
    assert body["suggestions"], body
    assert all({"type", "id", "title"} <= set(s) for s in body["suggestions"])


def test_export_returns_csv(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/search/export", params={"q": "iad"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers.get("content-disposition", "")
    text = resp.text
    assert text.splitlines()[0] == "type,id,title,subtitle"
    assert "device" in text