"""Integration tests for realtime operations APIs."""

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


def test_presence_api(api_client: TestClient, auth_headers) -> None:
    heartbeat = api_client.post(
        "/api/v1/realtime-ops/presence/heartbeat",
        headers=auth_headers,
        json={
            "participant_id": "operator-1",
            "kind": "operator",
            "topics": ["alerts"],
        },
    )
    assert heartbeat.status_code == 200, heartbeat.text
    assert heartbeat.json()["state"] == "online"

    listed = api_client.get(
        "/api/v1/realtime-ops/presence",
        headers=auth_headers,
        params={"topic": "alerts"},
    )
    assert listed.status_code == 200, listed.text
    assert any(item["participant_id"] == "operator-1" for item in listed.json())


def test_stream_replay_api(api_client: TestClient, auth_headers) -> None:
    published = api_client.post(
        "/api/v1/realtime-ops/streams/publish",
        headers=auth_headers,
        json={
            "topic": "integration.alerts",
            "events": [{"n": 1}, {"n": 2}],
        },
    )
    assert published.status_code == 200, published.text
    assert published.json()["published"] == 2

    replay = api_client.get(
        "/api/v1/realtime-ops/streams/replay",
        headers=auth_headers,
        params={"topic": "integration.alerts", "since": 1},
    )
    assert replay.status_code == 200, replay.text
    assert [item["payload"]["n"] for item in replay.json()] == [2]


def test_backpressure_simulation_api(api_client: TestClient, auth_headers) -> None:
    result = api_client.post(
        "/api/v1/realtime-ops/backpressure/simulate",
        headers=auth_headers,
        json={
            "key": "client-1",
            "items": [{"i": i} for i in range(4)],
            "capacity": 2,
            "policy": "drop_oldest",
        },
    )
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["evicted"] == 2
    assert body["stream"]["size"] == 2
