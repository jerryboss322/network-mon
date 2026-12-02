"""Phase 4 integration tests: alerting rules, evaluation, lifecycle, and maintenance."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.db.seed import DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD, seed_enterprise_demo
from app.db.session import get_session_factory, init_database, reset_engine
from app.main import create_app


@pytest.fixture(scope="module")
def api_client():
    """Return a FastAPI TestClient backed by an isolated seeded in-memory SQLite DB."""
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


def _create_rule(client: TestClient, headers: dict[str, str]) -> tuple[str, str]:
    rule_name = f"Integration Alert Rule {uuid4().hex[:8]}"
    created = client.post(
        "/api/v1/alerting/rules",
        headers=headers,
        json={
            "name": rule_name,
            "description": "Integration test threshold rule",
            "rule_type": "threshold",
            "metric_name": "snmp.cpu_pct",
            "operator": "gte",
            "warning_threshold": 90.0,
            "critical_threshold": 95.0,
            "evaluation_window_seconds": 60,
            "consecutive_breaches": 1,
            "cooldown_seconds": 0,
            "auto_resolve": True,
            "enabled": True,
            "tags": ["integration"],
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    return body["id"], body["name"]


def _evaluate(
    client: TestClient,
    headers: dict[str, str],
    rule_id: str,
    *,
    value: float,
    persist: bool = True,
) -> dict:
    resp = client.post(
        "/api/v1/alerting/evaluate",
        headers=headers,
        json={
            "observations": [
                {
                    "metric_name": "snmp.cpu_pct",
                    "value": value,
                    "device_id": None,
                    "tags": ["integration"],
                    "labels": {"host": "integration-alert-node"},
                    "history": [10.0, 20.0, 30.0, 40.0],
                    "context_metrics": {"snmp.mem_pct": 55.0},
                    "available": True,
                }
            ],
            "rule_ids": [rule_id],
            "persist": persist,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_alerting_rule_crud(api_client: TestClient) -> None:
    client = api_client
    headers = _auth_headers(client)

    rule_id, rule_name = _create_rule(client, headers)

    duplicate = client.post(
        "/api/v1/alerting/rules",
        headers=headers,
        json={
            "name": rule_name,
            "description": "Duplicate integration threshold rule",
            "rule_type": "threshold",
            "metric_name": "snmp.cpu_pct",
            "operator": "gte",
            "warning_threshold": 90.0,
            "critical_threshold": 95.0,
            "evaluation_window_seconds": 60,
            "consecutive_breaches": 1,
            "cooldown_seconds": 0,
            "auto_resolve": True,
            "enabled": True,
            "tags": ["integration"],
        },
    )
    assert duplicate.status_code == 409, duplicate.text

    fetched = client.get(f"/api/v1/alerting/rules/{rule_id}", headers=headers)
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["id"] == rule_id

    patched = client.patch(
        f"/api/v1/alerting/rules/{rule_id}",
        headers=headers,
        json={"enabled": False},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["enabled"] is False

    deleted = client.delete(f"/api/v1/alerting/rules/{rule_id}", headers=headers)
    assert deleted.status_code == 204, deleted.text

    missing = client.get(f"/api/v1/alerting/rules/{rule_id}", headers=headers)
    assert missing.status_code == 404, missing.text


def test_alert_rule_test_and_evaluation_lifecycle(api_client: TestClient) -> None:
    client = api_client
    headers = _auth_headers(client)
    rule_id, _ = _create_rule(client, headers)

    tested = client.post(
        f"/api/v1/alerting/rules/{rule_id}/test",
        headers=headers,
        json={"value": 95.0, "history": [10.0, 20.0, 30.0, 40.0], "metric_name": "snmp.cpu_pct"},
    )
    assert tested.status_code == 200, tested.text
    decision = tested.json()
    assert decision["status"] == "firing"
    assert decision["triggered"] is True
    assert decision["should_notify"] is True
    assert decision["threshold"] == 95.0
    assert decision["consecutive_breaches"] == 1

    evaluated = _evaluate(client, headers, rule_id, value=95.0)
    assert evaluated["evaluated"] == 1
    assert evaluated["firing"] == 1
    assert evaluated["suppressed"] == 0
    assert evaluated["decisions"][0]["status"] == "firing"

    alerts = client.get(f"/api/v1/alerting/alerts?rule_id={rule_id}", headers=headers)
    assert alerts.status_code == 200, alerts.text
    assert alerts.json()["total"] == 1
    alert_id = alerts.json()["items"][0]["id"]

    alert = client.get(f"/api/v1/alerting/alerts/{alert_id}", headers=headers)
    assert alert.status_code == 200, alert.text
    assert alert.json()["status"] == "firing"
    assert alert.json()["severity"] == "critical"
    assert alert.json()["metric_value"] == 95.0
    assert alert.json()["threshold_value"] == 95.0

    acknowledged = client.post(
        f"/api/v1/alerting/alerts/{alert_id}/acknowledge",
        headers=headers,
        json={"comment": "Investigating elevated CPU"},
    )
    assert acknowledged.status_code == 200, acknowledged.text
    assert acknowledged.json()["status"] == "acknowledged"
    assert acknowledged.json()["acknowledged_at"] is not None

    resolved = client.post(
        f"/api/v1/alerting/alerts/{alert_id}/resolve",
        headers=headers,
        json={"comment": "CPU pressure cleared", "auto_resolved": False},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"
    assert resolved.json()["resolved_at"] is not None

    re_acknowledge = client.post(
        f"/api/v1/alerting/alerts/{alert_id}/acknowledge",
        headers=headers,
        json={"comment": "Late acknowledgment"},
    )
    assert re_acknowledge.status_code == 409, re_acknowledge.text


def test_maintenance_window_suppresses_alert_evaluation(api_client: TestClient) -> None:
    client = api_client
    headers = _auth_headers(client)
    rule_id, _ = _create_rule(client, headers)

    now = datetime.now(timezone.utc)
    window = client.post(
        "/api/v1/alerting/maintenance-windows",
        headers=headers,
        json={
            "name": f"Integration Maintenance Window {uuid4().hex[:8]}",
            "description": "Integration test maintenance suppression",
            "scope_device_ids": [],
            "scope_site_ids": [],
            "scope_tags": [],
            "starts_at": (now - timedelta(minutes=5)).isoformat(),
            "ends_at": (now + timedelta(minutes=5)).isoformat(),
            "suppress_alerts": True,
            "is_active": True,
        },
    )
    assert window.status_code == 201, window.text
    window_id = window.json()["id"]

    fetched_window = client.get(f"/api/v1/alerting/maintenance-windows/{window_id}", headers=headers)
    assert fetched_window.status_code == 200, fetched_window.text
    assert fetched_window.json()["is_active"] is True
    assert fetched_window.json()["suppress_alerts"] is True

    active_windows = client.get("/api/v1/alerting/maintenance-windows/active", headers=headers)
    assert active_windows.status_code == 200, active_windows.text
    assert any(item["id"] == window_id for item in active_windows.json())

    evaluated = _evaluate(client, headers, rule_id, value=99.0)
    assert evaluated["firing"] == 0
    assert evaluated["suppressed"] == 1
    assert evaluated["decisions"][0]["status"] == "firing"
    assert evaluated["decisions"][0]["suppressed"] is True
    assert evaluated["decisions"][0]["should_notify"] is False

    alerts = client.get(f"/api/v1/alerting/alerts?rule_id={rule_id}", headers=headers)
    assert alerts.status_code == 200, alerts.text
    assert alerts.json()["total"] == 1
    alert = alerts.json()["items"][0]
    assert alert["status"] == "suppressed"
    assert alert["suppressed_by_maintenance_id"] == window_id

    deleted = client.delete(f"/api/v1/alerting/maintenance-windows/{window_id}", headers=headers)
    assert deleted.status_code == 204, deleted.text


def test_incident_workflow_api(api_client: TestClient) -> None:
    client = api_client
    headers = _auth_headers(client)

    created = client.post(
        "/api/v1/alerting/incidents",
        headers=headers,
        json={
            "title": f"Integration Incident {uuid4().hex[:8]}",
            "description": "Integration test incident workflow",
            "status": "open",
            "priority": "P2",
            "severity": "critical",
            "root_cause_device_id": None,
            "assigned_to_user_id": None,
            "escalation_policy_id": None,
            "affected_device_ids": [],
            "tags": ["integration"],
        },
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    incident_id = incident["id"]
    assert incident["status"] == "open"
    assert incident["priority"] == "P2"
    assert incident["severity"] == "critical"
    assert incident["started_at"] is not None

    listed = client.get("/api/v1/alerting/incidents", headers=headers)
    assert listed.status_code == 200, listed.text
    assert listed.json()["total"] >= 1
    assert any(item["id"] == incident_id for item in listed.json()["items"])

    fetched = client.get(f"/api/v1/alerting/incidents/{incident_id}", headers=headers)
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["id"] == incident_id
    assert fetched.json()["title"] == incident["title"]

    stats = client.get("/api/v1/alerting/incidents/stats", headers=headers)
    assert stats.status_code == 200, stats.text
    assert stats.json()["incident_count"] >= 1

    updated = client.patch(
        f"/api/v1/alerting/incidents/{incident_id}",
        headers=headers,
        json={
            "title": f"Updated Integration Incident {uuid4().hex[:8]}",
            "status": "investigating",
            "priority": "P1",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["title"] != incident["title"]
    assert updated.json()["status"] == "investigating"
    assert updated.json()["priority"] == "P1"

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text
    assignee_id = me.json()["user"]["id"]

    assigned = client.post(
        f"/api/v1/alerting/incidents/{incident_id}/assign",
        headers=headers,
        json={"user_id": assignee_id, "comment": "Assigned to on-call"},
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["assigned_to_user_id"] == assignee_id

    timeline = client.get(f"/api/v1/alerting/incidents/{incident_id}/timeline", headers=headers)
    assert timeline.status_code == 200, timeline.text
    timeline_items = timeline.json()
    assert len(timeline_items) == 1
    assert timeline_items[0]["entry_type"] == "assignment"

    resolved = client.post(
        f"/api/v1/alerting/incidents/{incident_id}/resolve",
        headers=headers,
        json={"comment": "Resolved during integration test", "postmortem_markdown": "Root cause identified."},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"
    assert resolved.json()["resolved_at"] is not None
    assert resolved.json()["postmortem_markdown"] == "Root cause identified."

    resolved_timeline = client.get(f"/api/v1/alerting/incidents/{incident_id}/timeline", headers=headers)
    assert resolved_timeline.status_code == 200, resolved_timeline.text
    resolved_timeline_items = resolved_timeline.json()
    assert len(resolved_timeline_items) == 2
    assert resolved_timeline_items[0]["entry_type"] == "assignment"
    assert resolved_timeline_items[1]["entry_type"] == "status_change"

    final = client.get(f"/api/v1/alerting/incidents/{incident_id}", headers=headers)
    assert final.status_code == 200, final.text
    assert final.json()["status"] == "resolved"

    stats = client.get("/api/v1/alerting/incidents/stats", headers=headers)
    assert stats.status_code == 200, stats.text
    assert stats.json()["resolved_count"] >= 1
