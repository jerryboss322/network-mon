"""Integration tests for the network change-control API."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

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


def test_change_crud_and_lifecycle(api_client: TestClient, auth_headers) -> None:
    start = datetime.now(timezone.utc) + timedelta(days=1)
    end = start + timedelta(minutes=30)
    created = api_client.post(
        "/api/v1/changes",
        headers=auth_headers,
        json={
            "title": "Interface maintenance",
            "description": "Planned link work",
            "device_ids": ["dev-1"],
            "risk": "low",
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),
        },
    )
    assert created.status_code == 201, created.text
    change_id = created.json()["id"]

    fetched = api_client.get(f"/api/v1/changes/{change_id}", headers=auth_headers)
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["state"] == "draft"

    submitted = api_client.post(
        f"/api/v1/changes/{change_id}/submit", headers=auth_headers
    )
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "scheduled"

    started = api_client.post(
        f"/api/v1/changes/{change_id}/start",
        headers=auth_headers,
        json={"actor": "alice"},
    )
    assert started.status_code == 200, started.text

    completed = api_client.post(
        f"/api/v1/changes/{change_id}/complete",
        headers=auth_headers,
        json={"actor": "alice", "success": True},
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["state"] == "completed"


def test_change_messages_and_summary(api_client: TestClient, auth_headers) -> None:
    created = api_client.post(
        "/api/v1/changes",
        headers=auth_headers,
        json={"title": "Config rollout", "device_ids": ["dev-2"]},
    )
    assert created.status_code == 201, created.text
    change_id = created.json()["id"]

    messages = api_client.get(
        f"/api/v1/changes/{change_id}/messages", headers=auth_headers
    )
    assert messages.status_code == 200, messages.text
    assert [item["stage"] for item in messages.json()] == [
        "announce",
        "start",
        "complete",
    ]

    summary = api_client.get("/api/v1/changes/summary", headers=auth_headers)
    assert summary.status_code == 200, summary.text
    assert summary.json()["total"] >= 2
