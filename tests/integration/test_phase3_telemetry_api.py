"""Phase 3 integration tests: Telemetry APIs, MIB browser, Diagnostics, Edge Agents, and WS snapshot."""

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


def _auth_headers(client: TestClient) -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_telemetry_query_endpoints(api_client: TestClient) -> None:
    h = _auth_headers(api_client)

    for path in [
        "/api/v1/telemetry/snmp",
        "/api/v1/telemetry/icmp",
        "/api/v1/telemetry/host",
        "/api/v1/telemetry/host/live",
        "/api/v1/telemetry/synthetic/probes",
        "/api/v1/telemetry/syslog",
        "/api/v1/telemetry/syslog/stats",
        "/api/v1/telemetry/netflow",
        "/api/v1/telemetry/netflow/top-talkers",
        "/api/v1/telemetry/netflow/protocols",
        "/api/v1/telemetry/netflow/anomalies",
        "/api/v1/telemetry/bgp",
        "/api/v1/telemetry/bgp/summary",
        "/api/v1/telemetry/mib/search?q=sysDescr",
        "/api/v1/telemetry/mib/tree",
        "/api/v1/telemetry/collectors/status",
    ]:
        resp = api_client.get(path, headers=h)
        assert resp.status_code == 200, f"{path} failed: {resp.status_code} {resp.text}"


def test_syslog_parse_and_diagnostics(api_client: TestClient) -> None:
    h = _auth_headers(api_client)

    parsed = api_client.post(
        "/api/v1/telemetry/syslog/parse",
        headers=h,
        json={"raw_message": "<165>1 2026-11-25T12:00:00Z edge-rtr bgpd 101 - - %BGP-5-ADJCHANGE: neighbor 1.2.3.4 Down"},
    )
    assert parsed.status_code == 200, parsed.text

    ping = api_client.post(
        "/api/v1/telemetry/diagnostics/ping",
        headers=h,
        json={"target": "8.8.8.8", "count": 2, "simulate": True},
    )
    assert ping.status_code == 200, ping.text


def test_edge_agent_lifecycle_and_ws_snapshot(api_client: TestClient) -> None:
    h = _auth_headers(api_client)

    reg = api_client.post(
        "/api/v1/agents/register",
        headers=h,
        json={"name": "iad-rust-edge-01", "hostname": "edge-01.iad.internal", "region": "us-east"},
    )
    assert reg.status_code in (200, 201), reg.text
    agent_data = reg.json()
    agent_id = agent_data["agent"]["id"] if "agent" in agent_data else agent_data["id"]

    hb = api_client.post(
        f"/api/v1/agents/{agent_id}/heartbeat",
        headers=h,
        json={"status": "online", "cpu_pct": 12.4, "mem_mb": 48.0, "buffer_depth": 0},
    )
    assert hb.status_code == 200, hb.text

    snap = api_client.get("/api/v1/ws/snapshot", headers=h)
    assert snap.status_code == 200, snap.text

    with api_client.websocket_connect("/api/v1/ws/stream") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "connected"
        ws.send_json({"action": "ping"})
        pong = ws.receive_json()
        assert pong["type"] == "pong"
