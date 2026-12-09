"""Integration tests for the reports API (templates and rendering)."""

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


def test_report_templates(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/reports/templates", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    templates = resp.json()
    assert isinstance(templates, list) and len(templates) > 0
    keys = {t["key"] for t in templates}
    assert "inventory" in keys


def test_report_render_inventory(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/reports/render",
        headers=auth_headers,
        json={
            "name": f"inventory-{uuid4().hex[:6]}",
            "template_key": "inventory",
            "format": "csv",
            "rows": [
                {
                    "id": "d1",
                    "hostname": "rtr-01",
                    "device_type": "router",
                    "site_name": "core",
                    "status": "up",
                    "management_ip": "10.0.0.1",
                }
            ],
        },
    )
    assert resp.status_code == 200, resp.text
    assert "text/csv" in (resp.headers.get("content-type") or "")
    assert "rtr-01" in resp.text


def test_report_render_unknown_template(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/reports/render",
        headers=auth_headers,
        json={
            "name": f"bad-{uuid4().hex[:6]}",
            "template_key": "does-not-exist",
            "format": "csv",
            "rows": [],
        },
    )
    assert resp.status_code == 404, resp.text


def test_reports_require_auth(api_client: TestClient) -> None:
    # Templates and rendering both require authentication/permission.
    assert api_client.get("/api/v1/reports/templates").status_code == 403
    assert api_client.post("/api/v1/reports/render", json={"name": "x", "template_key": "inventory"}).status_code >= 400