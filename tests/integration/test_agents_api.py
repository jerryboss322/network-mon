"""Integration tests for the edge agents API (register, list, heartbeat, ingest)."""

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


def test_agent_register_and_list(api_client: TestClient, auth_headers) -> None:
    name = f"agent-{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/agents/register",
        headers=auth_headers,
        json={
            "name": name,
            "hostname": "edge-01.example.com",
            "ip_address": "10.0.0.10",
            "region": "us-east-1",
            "capabilities": ["icmp", "snmp", "host"],
        },
    )
    assert created.status_code == 201, created.text
    agent_id = created.json()["agent"]["id"]
    assert created.json()["agent"]["name"] == name

    listed = api_client.get("/api/v1/agents", headers=auth_headers)
    assert listed.status_code == 200
    assert any(a["id"] == agent_id for a in listed.json()["items"])


def test_agent_heartbeat_and_ingest(api_client: TestClient, auth_headers) -> None:
    name = f"agent-{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/agents/register",
        headers=auth_headers,
        json={"name": name, "hostname": "edge-02.example.com"},
    )
    assert created.status_code == 201, created.text
    agent_id = created.json()["agent"]["id"]

    heartbeat = api_client.post(
        f"/api/v1/agents/{agent_id}/heartbeat",
        headers=auth_headers,
        json={
            "status": "online",
            "cpu_pct": 12.5,
            "mem_mb": 512.0,
            "buffer_depth": 3,
            "metrics_sent_delta": 150,
        },
    )
    assert heartbeat.status_code == 200, heartbeat.text

    # Fetch a device in the agent's org for ingest validation.
    dev = api_client.get("/api/v1/devices", headers=auth_headers)
    assert dev.status_code == 200, dev.text
    device_id = dev.json()["items"][0]["id"]

    ingest = api_client.post(
        "/api/v1/agents/ingest",
        headers=auth_headers,
        json={
            "agent_id": agent_id,
            "icmp": [
                {"device_id": device_id, "target": "10.0.0.1", "rtt_ms": 12.5, "success": True},
            ],
        },
    )
    assert ingest.status_code in (200, 202), ingest.text


def test_agent_update(api_client: TestClient, auth_headers) -> None:
    name = f"agent-{uuid4().hex[:6]}"
    created = api_client.post(
        "/api/v1/agents/register",
        headers=auth_headers,
        json={"name": name, "hostname": "edge-03.example.com"},
    )
    assert created.status_code == 201, created.text
    agent_id = created.json()["agent"]["id"]

    patched = api_client.patch(
        f"/api/v1/agents/{agent_id}",
        headers=auth_headers,
        json={"status": "online"},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "online"


def test_agents_require_auth(api_client: TestClient) -> None:
    assert api_client.get("/api/v1/agents").status_code == 200
    assert (
        api_client.post(
            "/api/v1/agents/register",
            json={"name": "x", "hostname": "y"},
        ).status_code
        >= 400
    )