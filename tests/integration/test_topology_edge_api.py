"""Integration tests for topology edge cases (node CRUD, path analysis, blast radius)."""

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


def test_node_create_valid(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/topology/nodes",
        headers=auth_headers,
        json={
            "label": "Core Router 1",
            "layer": "l3_routing",
            "status": "online",
            "tier_rank": 0,
        },
    )
    assert resp.status_code == 201, resp.text
    node_id = resp.json()["id"]
    assert resp.json()["label"] == "Core Router 1"


def test_node_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/topology/nodes/does-not-exist", headers=auth_headers).status_code == 404


def test_node_update_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    resp = api_client.patch(
        "/api/v1/topology/nodes/does-not-exist",
        headers=auth_headers,
        json={"label": "Renamed"},
    )
    assert resp.status_code == 404, resp.text


def test_node_delete_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.delete("/api/v1/topology/nodes/does-not-exist", headers=auth_headers).status_code == 404


def test_node_list_invalid_layer_returns_200(api_client: TestClient, auth_headers) -> None:
    # Layer filter is not strictly enum-validated; returns empty/ignored.
    resp = api_client.get(
        "/api/v1/topology/nodes",
        headers=auth_headers,
        params={"layer": "not-a-layer"},
    )
    assert resp.status_code == 200, resp.text


def test_path_analysis_nonexistent_nodes(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/topology/paths",
        headers=auth_headers,
        json={
            "source_node_id": "does-not-exist-a",
            "target_node_id": "does-not-exist-b",
        },
    )
    assert resp.status_code in (200, 404), resp.text


def test_blast_radius_nonexistent_root(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/topology/blast-radius",
        headers=auth_headers,
        json={"root_node_ids": ["does-not-exist"]},
    )
    assert resp.status_code in (200, 404), resp.text


def test_graph_endpoint(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/topology/graph", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "nodes" in body and "links" in body