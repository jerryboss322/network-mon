"""Phase 4 integration tests: alerting rules, evaluation, lifecycle, and maintenance."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.alerting.notifier import DispatchOutcome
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


def test_escalation_oncall_notification_and_slo_workflows(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = api_client
    headers = _auth_headers(client)

    class _FakeNotifier:
        def dispatch(self, channel: object, **kwargs: object) -> DispatchOutcome:
            return DispatchOutcome(status="sent", attempts=1, response_code=200)

    monkeypatch.setattr(
        "app.alerting.lifecycle.build_default_dispatcher",
        lambda: _FakeNotifier(),
    )

    # Escalation policy
    esc = client.post(
        "/api/v1/alerting/escalation-policies",
        headers=headers,
        json={
            "name": f"Escalation {uuid4().hex[:6]}",
            "description": "Integration escalation policy",
            "repeat_count": 2,
            "is_default": False,
            "steps": [
                {
                    "step_order": 1,
                    "delay_minutes": 5,
                    "targets": [{"target_type": "user", "target_id": "admin", "label": "Admin"}],
                }
            ],
        },
    )
    assert esc.status_code == 201, esc.text
    esc_id = esc.json()["id"]
    got_esc = client.get(f"/api/v1/alerting/escalation-policies/{esc_id}", headers=headers)
    assert got_esc.status_code == 200, got_esc.text
    listed_esc = client.get("/api/v1/alerting/escalation-policies", headers=headers)
    assert listed_esc.status_code == 200, listed_esc.text
    assert any(item["id"] == esc_id for item in listed_esc.json()["items"])
    upd_esc = client.patch(
        f"/api/v1/alerting/escalation-policies/{esc_id}",
        headers=headers,
        json={"repeat_count": 3},
    )
    assert upd_esc.status_code == 200, upd_esc.text
    assert upd_esc.json()["repeat_count"] == 3

    # On-call schedule
    oncall = client.post(
        "/api/v1/alerting/oncall-schedules",
        headers=headers,
        json={
            "name": f"OnCall {uuid4().hex[:6]}",
            "timezone": "UTC",
            "rotation_type": "weekly",
            "participants": ["user-a", "user-b"],
            "handoff_hour_utc": 9,
        },
    )
    assert oncall.status_code == 201, oncall.text
    oncall_id = oncall.json()["id"]
    got_oncall = client.get(f"/api/v1/alerting/oncall-schedules/{oncall_id}", headers=headers)
    assert got_oncall.status_code == 200, got_oncall.text
    assert got_oncall.json()["participants"] == ["user-a", "user-b"]
    listed_oncall = client.get("/api/v1/alerting/oncall-schedules", headers=headers)
    assert listed_oncall.status_code == 200
    assert any(item["id"] == oncall_id for item in listed_oncall.json()["items"])
    upd_oncall = client.patch(
        f"/api/v1/alerting/oncall-schedules/{oncall_id}",
        headers=headers,
        json={"handoff_hour_utc": 10},
    )
    assert upd_oncall.status_code == 200, upd_oncall.text
    assert upd_oncall.json()["handoff_hour_utc"] == 10

    # Notification channel
    ch = client.post(
        "/api/v1/alerting/notification-channels",
        headers=headers,
        json={
            "name": f"Webhook {uuid4().hex[:6]}",
            "channel_type": "webhook",
            "config": {"url": "https://example.invalid/hook", "token": "secret-token"},
            "severity_filter": ["critical"],
            "enabled": True,
        },
    )
    assert ch.status_code == 201, ch.text
    ch_id = ch.json()["id"]
    assert ch.json()["config_redacted"]["token"] == "***REDACTED***"
    got_ch = client.get(f"/api/v1/alerting/notification-channels/{ch_id}", headers=headers)
    assert got_ch.status_code == 200, got_ch.text
    listed_ch = client.get("/api/v1/alerting/notification-channels", headers=headers)
    assert listed_ch.status_code == 200
    assert any(item["id"] == ch_id for item in listed_ch.json()["items"])
    test_ch = client.post(f"/api/v1/alerting/notification-channels/{ch_id}/test", headers=headers)
    assert test_ch.status_code == 200, test_ch.text
    assert test_ch.json()["success"] is True

    template = client.post(
        "/api/v1/alerting/notification-templates",
        headers=headers,
        json={
            "name": f"Template {uuid4().hex[:6]}",
            "template_type": "alert",
            "subject_template": "Alert {{severity}}",
            "body_template": "Hello {{name}} - {{message}}",
            "metadata": {"owner": "noc"},
            "enabled": True,
        },
    )
    assert template.status_code == 201, template.text
    tpl_id = template.json()["id"]

    dispatch = client.post(
        "/api/v1/alerting/notifications/dispatch",
        headers=headers,
        json={
            "channel_ids": [ch_id],
            "severity": "critical",
            "template_id": tpl_id,
            "title": "Test dispatch",
            "message": "Integration dispatch message",
            "context": {"name": "Ops"},
        },
    )
    assert dispatch.status_code == 200, dispatch.text
    body = dispatch.json()
    assert body["total"] == 1
    assert body["deliveries"][0]["channel_id"] == ch_id
    assert body["deliveries"][0]["status"] == "sent"

    deliveries = client.get("/api/v1/alerting/notification-deliveries", headers=headers)
    assert deliveries.status_code == 200, deliveries.text
    assert deliveries.json()["total"] >= 1

    # SLO
    slo = client.post(
        "/api/v1/alerting/slos",
        headers=headers,
        json={
            "name": f"SLO {uuid4().hex[:6]}",
            "description": "Availability SLO",
            "target_type": "availability",
            "target_pct": 99.9,
            "window_days": 30,
            "scope_filter": {"site": "dc1"},
            "metric_query": "availability_ratio",
        },
    )
    assert slo.status_code == 201, slo.text
    slo_id = slo.json()["id"]
    got_slo = client.get(f"/api/v1/alerting/slos/{slo_id}", headers=headers)
    assert got_slo.status_code == 200, got_slo.text
    listed_slo = client.get("/api/v1/alerting/slos", headers=headers)
    assert listed_slo.status_code == 200
    assert any(item["id"] == slo_id for item in listed_slo.json()["items"])
    observed = client.post(
        f"/api/v1/alerting/slos/{slo_id}/observe",
        headers=headers,
        json={"sli_pct": 99.95},
    )
    assert observed.status_code == 200, observed.text
    assert observed.json()["current_sli_pct"] == 99.95
    report = client.get(f"/api/v1/alerting/slos/{slo_id}/burn-rate", headers=headers)
    assert report.status_code == 200, report.text
    assert report.json()["slo_id"] == slo_id
    assert report.json()["status"] in {"healthy", "at_risk", "breached", "no_data"}

    fail_ch = client.post(
        "/api/v1/alerting/notification-channels",
        headers=headers,
        json={
            "name": f"FailWebhook {uuid4().hex[:6]}",
            "channel_type": "webhook",
            "config": {"url": "https://example.invalid/fail", "simulate_failure": True},
            "severity_filter": ["critical"],
            "enabled": True,
        },
    )
    assert fail_ch.status_code == 201, fail_ch.text
    fail_ch_id = fail_ch.json()["id"]

    dispatch_fail = client.post(
        "/api/v1/alerting/notifications/dispatch",
        headers=headers,
        json={
            "channel_ids": [fail_ch_id],
            "severity": "critical",
            "message": "This should dead-letter",
        },
    )
    assert dispatch_fail.status_code == 200, dispatch_fail.text
    fail_body = dispatch_fail.json()
    assert fail_body["failed"] == 1
    dead_letter_id = fail_body["deliveries"][0]["dead_letter_id"]
    assert dead_letter_id

    dead_letters = client.get("/api/v1/alerting/notification-dead-letters?unreplayed_only=true", headers=headers)
    assert dead_letters.status_code == 200, dead_letters.text
    assert any(item["id"] == dead_letter_id for item in dead_letters.json()["items"])

    replay = client.post(f"/api/v1/alerting/notification-dead-letters/{dead_letter_id}/replay", headers=headers)
    assert replay.status_code == 200, replay.text
    assert replay.json()["total"] >= 1

    route_rule = client.post(
        "/api/v1/alerting/notification-routing-rules",
        headers=headers,
        json={
            "name": f"Route {uuid4().hex[:6]}",
            "enabled": True,
            "priority": 10,
            "severities": ["critical"],
            "tag_match": {"team": "noc"},
            "channel_ids": [ch_id],
            "template_id": tpl_id,
            "stop_processing": True,
        },
    )
    assert route_rule.status_code == 201, route_rule.text
    route_rule_id = route_rule.json()["id"]
    listed_routes = client.get("/api/v1/alerting/notification-routing-rules", headers=headers)
    assert listed_routes.status_code == 200
    assert any(item["id"] == route_rule_id for item in listed_routes.json()["items"])

    routed_dispatch = client.post(
        "/api/v1/alerting/notifications/dispatch",
        headers=headers,
        json={
            "severity": "critical",
            "message": "Routed by rule",
            "labels": {"team": "noc"},
        },
    )
    assert routed_dispatch.status_code == 200, routed_dispatch.text
    routed_body = routed_dispatch.json()
    assert routed_body["total"] == 1
    assert routed_body["deliveries"][0]["channel_id"] == ch_id

    # Escalation execution
    exec_resp = client.post(
        f"/api/v1/alerting/escalation-policies/{esc_id}/execute",
        headers=headers,
        json={
            "severity": "critical",
            "labels": {"team": "noc"},
            "message": "Escalate critical incident",
        },
    )
    assert exec_resp.status_code == 200, exec_resp.text
    exec_body = exec_resp.json()
    assert exec_body["policy_id"] == esc_id
    assert exec_body["status"] == "completed"
    assert exec_body["total_steps"] >= 1

    exec_list = client.get("/api/v1/alerting/escalation-executions", headers=headers)
    assert exec_list.status_code == 200, exec_list.text
    assert any(item["id"] == exec_body["id"] for item in exec_list.json()["items"])

    # Correlation rule
    corr = client.post(
        "/api/v1/alerting/correlation-rules",
        headers=headers,
        json={
            "name": f"Corr {uuid4().hex[:6]}",
            "enabled": True,
            "priority": 10,
            "match_severities": ["critical"],
            "match_labels": {"team": "noc"},
            "incident_title_template": "Auto {{title}}",
            "incident_severity": "major",
            "incident_priority": "P2",
            "stop_processing": True,
        },
    )
    assert corr.status_code == 201, corr.text
    corr_id = corr.json()["id"]
    listed_corr = client.get("/api/v1/alerting/correlation-rules", headers=headers)
    assert listed_corr.status_code == 200
    assert any(item["id"] == corr_id for item in listed_corr.json()["items"])

    rule = client.post(
        "/api/v1/alerting/rules",
        headers=headers,
        json={
            "name": f"CorrRule {uuid4().hex[:6]}",
            "description": "Correlation trigger rule",
            "rule_type": "threshold",
            "metric_name": "cpu_pct",
            "scope_filter": {},
            "operator": "gt",
            "warning_threshold": 80,
            "critical_threshold": 90,
            "evaluation_window_seconds": 300,
            "consecutive_breaches": 1,
            "severity": "critical",
            "cooldown_seconds": 60,
            "auto_resolve": True,
            "enabled": True,
            "tags": ["noc"],
        },
    )
    assert rule.status_code == 201, rule.text
    rule_id = rule.json()["id"]

    evaluate = client.post(
        "/api/v1/alerting/evaluate",
        headers=headers,
        json={
            "rule_ids": [rule_id],
            "persist": True,
            "observations": [
                {
                    "metric_name": "cpu_pct",
                    "value": 99.0,
                    "labels": {"team": "noc"},
                }
            ],
        },
    )
    assert evaluate.status_code == 200, evaluate.text
    eval_body = evaluate.json()
    assert eval_body["firing"] >= 1

    alerts = client.get("/api/v1/alerting/alerts?status=active", headers=headers)
    assert alerts.status_code == 200
    active_alerts = alerts.json()["items"]
    matched = [a for a in active_alerts if a["rule_id"] == rule_id]
    assert matched
    assert any(a.get("incident_id") for a in matched)

    # Cleanup
    for url in [
        f"/api/v1/alerting/correlation-rules/{corr_id}",
        f"/api/v1/alerting/rules/{rule_id}",
        f"/api/v1/alerting/notification-routing-rules/{route_rule_id}",
        f"/api/v1/alerting/slos/{slo_id}",
        f"/api/v1/alerting/notification-templates/{tpl_id}",
        f"/api/v1/alerting/notification-channels/{fail_ch_id}",
        f"/api/v1/alerting/notification-channels/{ch_id}",
        f"/api/v1/alerting/oncall-schedules/{oncall_id}",
        f"/api/v1/alerting/escalation-policies/{esc_id}",
    ]:
        resp = client.delete(url, headers=headers)
        assert resp.status_code in (204, 409), resp.text

def test_alert_silence_workflows(api_client: TestClient) -> None:
    client = api_client
    headers = _auth_headers(client)
    now = datetime.now(timezone.utc)

    silence = client.post(
        "/api/v1/alerting/silences",
        headers=headers,
        json={
            "name": f"Integration Silence {uuid4().hex[:8]}",
            "description": "Integration test alert silence",
            "match_severities": ["critical"],
            "match_labels": {"host": "integration-alert-node"},
            "starts_at": (now - timedelta(minutes=5)).isoformat(),
            "ends_at": (now + timedelta(minutes=5)).isoformat(),
            "is_active": True,
            "priority": 25,
            "reason": "Deployment window",
        },
    )
    assert silence.status_code == 201, silence.text
    silence_id = silence.json()["id"]
    assert silence.json()["match_labels"] == {"host": "integration-alert-node"}

    fetched = client.get(f"/api/v1/alerting/silences/{silence_id}", headers=headers)
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["priority"] == 25

    listed = client.get("/api/v1/alerting/silences?active=true", headers=headers)
    assert listed.status_code == 200, listed.text
    assert any(item["id"] == silence_id for item in listed.json()["items"])

    patched = client.patch(
        f"/api/v1/alerting/silences/{silence_id}",
        headers=headers,
        json={"description": "Updated silence", "priority": 15},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["priority"] == 15

    rule_id, _ = _create_rule(client, headers)
    evaluated = _evaluate(client, headers, rule_id, value=99.0)
    assert evaluated["firing"] == 0
    assert evaluated["suppressed"] == 1
    assert evaluated["decisions"][0]["suppressed"] is True
    assert evaluated["decisions"][0]["metadata"]["suppression_kind"] == "alert_silence"
    assert evaluated["decisions"][0]["metadata"]["suppression_id"] == silence_id

    alerts = client.get(f"/api/v1/alerting/alerts?rule_id={rule_id}", headers=headers)
    assert alerts.status_code == 200, alerts.text
    assert alerts.json()["total"] == 1
    alert = alerts.json()["items"][0]
    assert alert["status"] == "suppressed"
    assert alert["suppressed_by_silence_id"] == silence_id

    scoped = client.patch(
        f"/api/v1/alerting/silences/{silence_id}",
        headers=headers,
        json={"match_rule_ids": [rule_id]},
    )
    assert scoped.status_code == 200, scoped.text

    manual_rule_id, _ = _create_rule(client, headers)
    firing = _evaluate(client, headers, manual_rule_id, value=99.0, persist=True)
    assert firing["firing"] == 1
    manual_alerts = client.get(f"/api/v1/alerting/alerts?rule_id={manual_rule_id}", headers=headers)
    assert manual_alerts.status_code == 200, manual_alerts.text
    active = [item for item in manual_alerts.json()["items"] if item["status"] == "firing"]
    assert active
    suppressed = client.post(
        f"/api/v1/alerting/alerts/{active[0]['id']}/suppress",
        headers=headers,
        json={"silence_id": silence_id, "reason": "Manual silence"},
    )
    assert suppressed.status_code == 200, suppressed.text
    assert suppressed.json()["status"] == "suppressed"
    assert suppressed.json()["suppressed_by_silence_id"] == silence_id

    deleted = client.delete(f"/api/v1/alerting/silences/{silence_id}", headers=headers)
    assert deleted.status_code == 204, deleted.text
    missing = client.get(f"/api/v1/alerting/silences/{silence_id}", headers=headers)
    assert missing.status_code == 404

