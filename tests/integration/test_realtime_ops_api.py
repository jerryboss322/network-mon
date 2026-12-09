"""Integration tests for the realtime-ops API (presence heartbeat, streams, backpressure)."""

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


def test_presence_heartbeat_and_stats(api_client: TestClient, auth_headers) -> None:
    pid = f"participant-{uuid4().hex[:6]}"
    resp = api_client.post(
        "/api/v1/realtime-ops/presence/heartbeat",
        headers=auth_headers,
        json={"participant_id": pid, "kind": "operator", "topics": ["ops", "alerts"]},
    )
    assert resp.status_code == 200, resp.text

    listed = api_client.get("/api/v1/realtime-ops/presence", headers=auth_headers)
    assert listed.status_code == 200, listed.text
    assert isinstance(listed.json(), list)

    stats = api_client.get("/api/v1/realtime-ops/presence/stats", headers=auth_headers)
    assert stats.status_code == 200, stats.text


def test_streams_publish_and_replay(api_client: TestClient, auth_headers) -> None:
    topic = f"events-{uuid4().hex[:6]}"
    pub = api_client.post(
        "/api/v1/realtime-ops/streams/publish",
        headers=auth_headers,
        json={"topic": topic, "events": [{"type": "alert", "data": {"x": 1}}]},
    )
    assert pub.status_code == 200, pub.text
    body = pub.json()
    assert body["published"] == 1

    replayed = api_client.get(
        f"/api/v1/realtime-ops/streams/replay?topic={topic}&limit=10",
        headers=auth_headers,
    )
    assert replayed.status_code == 200, replayed.text
    assert isinstance(replayed.json(), list)

    stats = api_client.get("/api/v1/realtime-ops/streams/stats", headers=auth_headers)
    assert stats.status_code == 200, stats.text


def test_backpressure_simulate(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/realtime-ops/backpressure/simulate",
        headers=auth_headers,
        json={"key": "k1", "items": [{"v": i} for i in range(5)], "capacity": 3},
    )
    assert resp.status_code == 200, resp.text


def test_realtime_ops_requires_auth(api_client: TestClient) -> None:
    # Presence listing is publicly readable; writes require authentication.
    assert api_client.get("/api/v1/realtime-ops/presence").status_code == 200
    assert (
        api_client.post(
            "/api/v1/realtime-ops/streams/publish",
            json={"topic": "t", "events": []},
        ).status_code
        >= 400
    )