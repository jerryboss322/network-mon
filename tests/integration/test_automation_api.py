"""Phase 4 integration tests: automation config, compliance, playbooks, reports, plugins."""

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
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _first_device_id(client: TestClient, headers: dict[str, str]) -> str:
    resp = client.get("/api/v1/devices", headers=headers, params={"page_size": 1})
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"]
    assert items, "expected at least one seeded device"
    return items[0]["id"]


def _capture(client: TestClient, headers: dict[str, str], device_id: str, content: str) -> dict:
    resp = client.post(
        "/api/v1/automation/config-snapshots",
        headers=headers,
        json={
            "device_id": device_id,
            "config_type": "running",
            "capture_method": "ssh",
            "content": content,
            "label": "test-snap",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_config_snapshot_capture_list_and_diff(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    device_id = _first_device_id(api_client, headers)

    first = _capture(api_client, headers, device_id, "hostname r1\ninterface Gi0/0\n shutdown\n")
    second = _capture(
        api_client, headers, device_id, "hostname r1\ninterface Gi0/0\n no shutdown\n"
    )
    assert second["version_number"] == first["version_number"] + 1
    assert second["has_drift_from_baseline"] is True

    list_resp = api_client.get(
        "/api/v1/automation/config-snapshots",
        headers=headers,
        params={"device_id": device_id},
    )
    assert list_resp.status_code == 200, list_resp.text
    assert list_resp.json()["meta"]["total"] >= 2

    get_resp = api_client.get(
        f"/api/v1/automation/config-snapshots/{first['id']}", headers=headers
    )
    assert get_resp.status_code == 200, get_resp.text
    assert "hostname r1" in get_resp.json()["content"]

    diff_resp = api_client.post(
        "/api/v1/automation/config-diffs",
        headers=headers,
        json={
            "source_snapshot_id": first["id"],
            "target_snapshot_id": second["id"],
        },
    )
    assert diff_resp.status_code == 200, diff_resp.text
    body = diff_resp.json()
    assert body["has_changes"] is True
    assert body["lines_added"] >= 1
    assert body["lines_removed"] >= 1


def test_compliance_policy_crud_and_evaluation(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)
    device_id = _first_device_id(api_client, headers)
    snap = _capture(api_client, headers, device_id, "hostname r1\nservice ssh\n")

    create = api_client.post(
        "/api/v1/automation/compliance/policies",
        headers=headers,
        json={
            "name": "Test SSH Baseline Policy",
            "framework": "cis_benchmark",
            "rules": [
                {
                    "rule_id": "SSH-1",
                    "title": "Require SSH",
                    "rule_type": "regex_required",
                    "pattern": r"service ssh",
                    "severity": "high",
                },
                {
                    "rule_id": "TELNET-1",
                    "title": "Forbid Telnet",
                    "rule_type": "regex_forbidden",
                    "pattern": r"telnet server",
                    "severity": "critical",
                },
            ],
        },
    )
    assert create.status_code == 201, create.text
    policy = create.json()

    list_resp = api_client.get(
        "/api/v1/automation/compliance/policies", headers=headers
    )
    assert list_resp.status_code == 200, list_resp.text
    assert list_resp.json()["meta"]["total"] >= 1

    eval_resp = api_client.post(
        "/api/v1/automation/compliance/evaluations",
        headers=headers,
        json={"policy_id": policy["id"], "snapshot_id": snap["id"]},
    )
    assert eval_resp.status_code == 200, eval_resp.text
    results = eval_resp.json()
    assert len(results) == 1
    assert results[0]["score_pct"] == 100.0
    assert results[0]["failed_rules"] == 0

    posture = api_client.get(
        "/api/v1/automation/compliance/posture", headers=headers
    )
    assert posture.status_code == 200, posture.text
    assert "compliance_pct" in posture.json()

    delete = api_client.delete(
        f"/api/v1/automation/compliance/policies/{policy['id']}", headers=headers
    )
    assert delete.status_code == 204, delete.text


def test_playbook_create_execute_and_runs(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)

    create = api_client.post(
        "/api/v1/automation/playbooks",
        headers=headers,
        json={
            "name": "Test Diagnostic Playbook",
            "trigger_type": "manual",
            "steps": [
                {"step_id": "collect", "name": "Collect", "step_type": "ssh_command"},
                {
                    "step_id": "notify",
                    "name": "Notify",
                    "step_type": "notify",
                    "depends_on": ["collect"],
                },
            ],
        },
    )
    assert create.status_code == 201, create.text
    playbook = create.json()
    assert len(playbook["steps"]) == 2

    execute = api_client.post(
        f"/api/v1/automation/playbooks/{playbook['id']}/execute",
        headers=headers,
        json={"dry_run": True, "target_device_ids": []},
    )
    assert execute.status_code == 200, execute.text
    run = execute.json()
    assert run["status"] == "succeeded"
    assert len(run["step_runs"]) == 2

    runs = api_client.get(
        f"/api/v1/automation/playbooks/{playbook['id']}/runs", headers=headers
    )
    assert runs.status_code == 200, runs.text
    assert len(runs.json()) >= 1

    delete = api_client.delete(
        f"/api/v1/automation/playbooks/{playbook['id']}", headers=headers
    )
    assert delete.status_code == 204, delete.text


def test_report_schedule_and_generation(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)

    create = api_client.post(
        "/api/v1/automation/reports/schedules",
        headers=headers,
        json={
            "name": "Test Weekly Compliance Report",
            "report_type": "compliance_audit",
            "output_format": "json",
            "cron_expression": "0 8 * * 1",
            "recipients": [],
        },
    )
    assert create.status_code == 201, create.text
    schedule = create.json()

    generate = api_client.post(
        "/api/v1/automation/reports/generate",
        headers=headers,
        json={"schedule_id": schedule["id"]},
    )
    assert generate.status_code == 200, generate.text
    report = generate.json()
    assert report["status"] == "ready"

    content = api_client.get(
        f"/api/v1/automation/reports/{report['id']}/content", headers=headers
    )
    assert content.status_code == 200, content.text
    assert "NetPulse" in content.json()["content"]

    delete = api_client.delete(
        f"/api/v1/automation/reports/schedules/{schedule['id']}", headers=headers
    )
    assert delete.status_code == 204, delete.text


def test_plugin_register_list_and_delete(api_client: TestClient) -> None:
    headers = _auth_headers(api_client)

    register = api_client.post(
        "/api/v1/automation/plugins",
        headers=headers,
        json={
            "name": "Test Collector Plugin",
            "category": "collector",
            "entrypoint": "netpulse_ext.test:Collector",
            "config": {"api_token": "supersecret"},
        },
    )
    assert register.status_code == 201, register.text
    plugin = register.json()
    assert plugin["redacted_config"]["api_token"] == "***"

    list_resp = api_client.get("/api/v1/automation/plugins", headers=headers)
    assert list_resp.status_code == 200, list_resp.text
    assert any(p["id"] == plugin["id"] for p in list_resp.json())

    delete = api_client.delete(
        f"/api/v1/automation/plugins/{plugin['id']}", headers=headers
    )
    assert delete.status_code == 204, delete.text