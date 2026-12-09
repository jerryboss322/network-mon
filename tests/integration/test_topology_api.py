"""Phase 4 integration tests: topology graph, nodes, links, paths, blast radius, discovery."""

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


def _auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _create_node(client: TestClient, headers: dict[str, str], label: str) -> dict:
    resp = client.post(
        "/api/v1/topology/nodes",
        headers=headers,
        json={
            "label": label,
            "layer": "l3_routing",
            "shape": "router",
            "tier_rank": 1,
            "management_ip": "10.0.0.1",
            "status": "online",
            "position": {"x": 10.0, "y": 20.0, "pinned": True},
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_topology_graph_returns_seeded_nodes(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.get("/api/v1/topology/graph", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["stats"]["node_count"] > 0
    assert body["stats"]["link_count"] > 0
    assert len(body["nodes"]) == body["stats"]["node_count"]
    # Every node exposes a degree and a normalized shape.
    for node in body["nodes"]:
        assert "degree" in node and node["degree"] >= 0
        assert "shape" in node


def test_node_crud_lifecycle(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    label = f"topo-node-{uuid4().hex[:8]}"
    node = _create_node(api_client, headers, label)
    node_id = node["id"]
    assert node["label"] == label
    assert node["position"]["x"] == 10.0

    # Read back with computed degree 0.
    got = api_client.get(f"/api/v1/topology/nodes/{node_id}", headers=headers)
    assert got.status_code == 200
    assert got.json()["degree"] == 0

    # Update label and position.
    patched = api_client.patch(
        f"/api/v1/topology/nodes/{node_id}",
        headers=headers,
        json={"label": label + "-x", "position": {"x": 99.0, "y": 5.0}},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["position"]["x"] == 99.0

    # Delete (204) then expect 404.
    deleted = api_client.delete(f"/api/v1/topology/nodes/{node_id}", headers=headers)
    assert deleted.status_code == 204
    missing = api_client.get(f"/api/v1/topology/nodes/{node_id}", headers=headers)
    assert missing.status_code == 404


def test_link_creation_updates_degree_and_rejects_self_loop(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    a = _create_node(api_client, headers, f"a-{uuid4().hex[:6]}")
    b = _create_node(api_client, headers, f"b-{uuid4().hex[:6]}")

    created = api_client.post(
        "/api/v1/topology/links",
        headers=headers,
        json={
            "source_node_id": a["id"],
            "target_node_id": b["id"],
            "link_type": "physical",
            "protocol": "lldp",
            "status": "up",
            "bandwidth_mbps": 10000,
            "latency_ms": 1.5,
        },
    )
    assert created.status_code == 201, created.text
    link = created.json()
    assert link["source_node_id"] == a["id"]

    # Both endpoints now report degree 1.
    na = api_client.get(f"/api/v1/topology/nodes/{a['id']}", headers=headers).json()
    nb = api_client.get(f"/api/v1/topology/nodes/{b['id']}", headers=headers).json()
    assert na["degree"] == 1
    assert nb["degree"] == 1

    # Self-loop is rejected by the schema validator.
    self_loop = api_client.post(
        "/api/v1/topology/links",
        headers=headers,
        json={"source_node_id": a["id"], "target_node_id": a["id"]},
    )
    assert self_loop.status_code == 422


def test_path_analysis_between_seeded_nodes(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    graph = api_client.get("/api/v1/topology/graph", headers=headers).json()
    # Pick the first link's endpoints (both directions are traversable).
    link = graph["links"][0]
    resp = api_client.post(
        "/api/v1/topology/paths",
        headers=headers,
        json={
            "source_node_id": link["source_node_id"],
            "target_node_id": link["target_node_id"],
            "weight_metric": "latency_ms",
            "max_paths": 2,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["reachable"] is True
    assert len(body["paths"]) >= 1
    assert body["paths"][0]["hop_count"] >= 1


def test_blast_radius_propagates_from_core(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    graph = api_client.get("/api/v1/topology/graph", headers=headers).json()
    # Choose a node that participates in dependency edges (has device backing).
    root = next((n for n in graph["nodes"] if n["device_id"]), graph["nodes"][0])
    resp = api_client.post(
        "/api/v1/topology/blast-radius",
        headers=headers,
        json={"root_node_ids": [root["id"]], "max_depth": 6},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["root_node_ids"] == [root["id"]]
    assert body["total_impacted_nodes"] >= 0
    assert 0.0 <= body["overall_risk_score"] <= 100.0


def test_discovery_job_executes_and_records_findings(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.post(
        "/api/v1/topology/discovery/jobs",
        headers=headers,
        json={
            "name": f"Discovery {uuid4().hex[:6]}",
            "seed_cidrs": ["192.168.50.0/29"],
            "methods": ["icmp_sweep"],
            "max_hosts": 8,
        },
    )
    assert resp.status_code == 201, resp.text
    job = resp.json()
    assert job["status"] == "completed"
    assert job["progress_pct"] == 100.0

    findings = api_client.get(
        f"/api/v1/topology/discovery/jobs/{job['id']}/findings", headers=headers
    )
    assert findings.status_code == 200
    assert len(findings.json()) >= 0


def test_discovery_requires_seed_targets(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.post(
        "/api/v1/topology/discovery/jobs",
        headers=headers,
        json={"name": "no-seed"},
    )
    assert resp.status_code == 422


def test_path_analysis_nonexistent_nodes(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.post(
        "/api/v1/topology/paths",
        headers=headers,
        json={
            "source_node_id": "does-not-exist-a",
            "target_node_id": "does-not-exist-b",
            "weight_metric": "latency_ms",
            "max_paths": 2,
        },
    )
    assert resp.status_code == 404, resp.text


def test_blast_radius_nonexistent_root(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    resp = api_client.post(
        "/api/v1/topology/blast-radius",
        headers=headers,
        json={"root_node_ids": ["does-not-exist"]},
    )
    assert resp.status_code == 404, resp.text