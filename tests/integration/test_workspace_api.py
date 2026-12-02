"""Integration tests for the workspace API (saved views and dashboards)."""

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


def test_saved_view_crud(api_client: TestClient, auth_headers) -> None:
    name = f"Routers {uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/workspace/views",
        headers=auth_headers,
        json={
            "name": name,
            "entity_type": "device",
            "view_type": "table",
            "query": {"status": "up"},
            "columns": ["hostname", "management_ip"],
            "is_shared": True,
        },
    )
    assert created.status_code == 201, created.text
    view_id = created.json()["id"]

    got = api_client.get(f"/api/v1/workspace/views/{view_id}", headers=auth_headers)
    assert got.status_code == 200
    assert got.json()["columns"] == ["hostname", "management_ip"]

    patched = api_client.patch(
        f"/api/v1/workspace/views/{view_id}",
        headers=auth_headers,
        json={"name": f"{name}-v2", "view_type": "board"},
    )
    assert patched.status_code == 200
    assert patched.json()["view_type"] == "board"

    listed = api_client.get("/api/v1/workspace/views", headers=auth_headers)
    assert listed.status_code == 200
    assert any(v["id"] == view_id for v in listed.json()["items"])

    deleted = api_client.delete(f"/api/v1/workspace/views/{view_id}", headers=auth_headers)
    assert deleted.status_code == 204
    assert api_client.get(f"/api/v1/workspace/views/{view_id}", headers=auth_headers).status_code == 404


def test_duplicate_saved_view_conflict(api_client: TestClient, auth_headers) -> None:
    name = f"Dup {uuid4().hex[:6]}"
    body = {"name": name, "entity_type": "device"}
    assert api_client.post("/api/v1/workspace/views", headers=auth_headers, json=body).status_code == 201
    dup = api_client.post("/api/v1/workspace/views", headers=auth_headers, json=body)
    assert dup.status_code == 409


def test_invalid_entity_type_rejected(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/workspace/views",
        headers=auth_headers,
        json={"name": "Bad", "entity_type": "spaceship"},
    )
    assert resp.status_code == 422


def test_dashboard_with_widgets(api_client: TestClient, auth_headers) -> None:
    name = f"Dash {uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/workspace/dashboards",
        headers=auth_headers,
        json={
            "name": name,
            "layout": {"columns": 12},
            "widgets": [
                {"title": "CPU", "widget_type": "chart", "config": {"metric": "snmp.cpu_pct"}},
                {"title": "Alerts", "widget_type": "table"},
            ],
        },
    )
    assert created.status_code == 201, created.text
    dash_id = created.json()["id"]
    assert len(created.json()["widgets"]) == 2

    got = api_client.get(f"/api/v1/workspace/dashboards/{dash_id}", headers=auth_headers)
    assert got.status_code == 200
    assert len(got.json()["widgets"]) == 2

    widget_id = got.json()["widgets"][0]["id"]
    patched = api_client.patch(
        f"/api/v1/workspace/dashboards/{dash_id}/widgets/{widget_id}",
        headers=auth_headers,
        json={"title": "CPU%", "config": {"unit": "percent"}},
    )
    assert patched.status_code == 200
    assert patched.json()["title"] == "CPU%"

    new_widget = api_client.post(
        f"/api/v1/workspace/dashboards/{dash_id}/widgets",
        headers=auth_headers,
        json={"title": "Uptime", "widget_type": "stat"},
    )
    assert new_widget.status_code == 201

    order_ids = [w["id"] for w in got.json()["widgets"]]
    reorder = api_client.put(
        f"/api/v1/workspace/dashboards/{dash_id}/widgets/order",
        headers=auth_headers,
        json=list(reversed(order_ids)),
    )
    assert reorder.status_code == 200
    assert [w["id"] for w in reorder.json()] == list(reversed(order_ids))

    assert api_client.delete(
        f"/api/v1/workspace/dashboards/{dash_id}/widgets/{widget_id}", headers=auth_headers
    ).status_code == 204
    assert api_client.delete(
        f"/api/v1/workspace/dashboards/{dash_id}", headers=auth_headers
    ).status_code == 204


def test_workspace_requires_auth(api_client: TestClient) -> None:
    assert api_client.get("/api/v1/workspace/views").status_code == 401
    assert api_client.get("/api/v1/workspace/dashboards").status_code == 401