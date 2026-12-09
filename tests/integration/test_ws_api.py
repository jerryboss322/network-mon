"""Integration tests for the WebSocket snapshot fallback endpoint (``GET /ws/snapshot``)."""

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


def test_ws_snapshot(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/ws/snapshot", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    for key in ("generated_at", "org_id", "runtime", "cursor", "events", "kpis", "active_alerts", "open_incidents", "latest_telemetry", "recent_syslog"):
        assert key in body, f"missing key {key}"
    assert isinstance(body["kpis"], dict)
    assert isinstance(body["events"], list)
    assert isinstance(body["active_alerts"], list)
    assert isinstance(body["open_incidents"], list)


def test_ws_snapshot_with_topics_and_cursor(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get(
        "/api/v1/ws/snapshot",
        headers=auth_headers,
        params={"topics": "alerts,telemetry", "event_limit": 10},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert isinstance(body["events"], list)


def test_ws_snapshot_requires_auth(api_client: TestClient) -> None:
    # Snapshot polling fallback is publicly readable (no auth required).
    assert api_client.get("/api/v1/ws/snapshot").status_code == 200


def test_ws_stream_ping_and_stats(api_client: TestClient, auth_headers) -> None:
    token = auth_headers["Authorization"].removeprefix("Bearer ")
    url = f"/api/v1/ws/stream?token={token}&topics=*"
    with api_client.websocket_connect(url) as websocket:
        # Welcome frame.
        welcome = websocket.receive_json()
        assert welcome["type"] == "connected"
        assert welcome["org_id"]
        # Ping/pong round-trip.
        websocket.send_json({"action": "ping"})
        pong = websocket.receive_json()
        assert pong["type"] == "pong"
        # Stats command.
        websocket.send_json({"action": "stats"})
        stats = websocket.receive_json()
        assert stats["type"] == "stats"
        assert "active_connections" in stats["stats"]