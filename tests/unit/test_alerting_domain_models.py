"""Unit coverage for deterministic alerting domain model helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.models.alerting import (
    AlertCorrelationRule,
    AlertSilence,
    EscalationPolicy,
    SloDefinition,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class TestAlertSilence:
    def test_inactive_silence_never_matches(self) -> None:
        now = _now()
        silence = AlertSilence(
            name="Paused",
            org_id="org-1",
            starts_at=now - timedelta(minutes=5),
            ends_at=now + timedelta(minutes=5),
            is_active=False,
        )
        assert silence.is_in_effect is False
        assert silence.matches(severity="critical") is False

    def test_expired_silence_does_not_match(self) -> None:
        now = _now()
        silence = AlertSilence(
            name="Expired",
            org_id="org-1",
            starts_at=now - timedelta(hours=2),
            ends_at=now - timedelta(hours=1),
        )
        assert silence.is_in_effect is False
        assert silence.matches() is False

    def test_matches_severity_rule_device_site_and_labels(self) -> None:
        now = _now()
        silence = AlertSilence(
            name="Scoped",
            org_id="org-1",
            starts_at=now - timedelta(minutes=5),
            ends_at=now + timedelta(minutes=5),
            is_active=True,
            match_severities_json=["CRITICAL"],
            match_rule_ids_json=["rule-1"],
            match_device_ids_json=["dev-1"],
            match_site_ids_json=["site-1"],
            match_labels_json={"team": "noc"},
        )
        assert silence.match_severities_json == ["critical"]
        assert silence.matches(
            severity="critical",
            rule_id="rule-1",
            device_id="dev-1",
            site_id="site-1",
            labels={"team": "noc", "extra": "ignored"},
            at=now,
        )
        assert silence.matches(severity="warning", rule_id="rule-1", labels={"team": "noc"}) is False
        assert silence.matches(severity="critical", rule_id="rule-2", labels={"team": "noc"}) is False
        assert silence.matches(severity="critical", rule_id="rule-1", labels={"team": "sys"}) is False
        assert silence.matches(severity="critical", rule_id="rule-1", device_id="dev-2") is False

    def test_empty_scopes_match_everything_in_window(self) -> None:
        now = _now()
        silence = AlertSilence(
            name="Org wide",
            org_id="org-1",
            starts_at=now - timedelta(minutes=5),
            ends_at=now + timedelta(minutes=5),
            is_active=True,
        )
        assert silence.matches(severity="emergency", rule_id="any", at=now)
        assert silence.to_dict()["name"] == "Org wide"


class TestAlertCorrelationRule:
    def test_matching_and_title_rendering(self) -> None:
        rule = AlertCorrelationRule(
            name="Critical NOC",
            org_id="org-1",
            enabled=True,
            match_severities_json=["CRITICAL"],
            match_rule_ids_json=["rule-1"],
            match_labels_json={"team": "noc"},
            incident_title_template="INC: {{rule_name}} - {{title}}",
        )
        assert rule.match_severities_json == ["critical"]
        assert rule.matches(severity="critical", rule_id="rule-1", labels={"team": "noc"})
        assert rule.matches(severity="warning", rule_id="rule-1", labels={"team": "noc"}) is False
        assert rule.matches(severity="critical", rule_id="rule-1", labels={"team": "sys"}) is False
        assert (
            rule.render_title({"rule_name": "CPU", "title": "High CPU"})
            == "INC: CPU - High CPU"
        )

    def test_disabled_rule_never_matches(self) -> None:
        rule = AlertCorrelationRule(
            name="Disabled",
            org_id="org-1",
            enabled=False,
            incident_title_template="Incident",
        )
        assert rule.matches(severity="critical") is False
        assert rule.render_title({"title": "x"}) == "Incident"


class TestEscalationPolicy:
    def test_step_helpers(self) -> None:
        policy = EscalationPolicy(
            name="Primary",
            org_id="org-1",
            steps_json=[
                {"target": "oncall", "delay_minutes": 0},
                {"target": "manager", "delay_minutes": 10},
            ],
        )
        assert policy.step_count == 2
        assert policy.get_step(0) == {"target": "oncall", "delay_minutes": 0}
        assert policy.get_step(2) is None
        assert policy.get_step(-1) is None
        assert policy.total_escalation_minutes() == 10
        assert policy.to_dict()["step_count"] == 2


class TestSloDefinition:
    def test_update_sli_sets_status_and_burn_rate(self) -> None:
        slo = SloDefinition(
            name="Availability",
            org_id="org-1",
            target_pct=99.9,
            window_days=30,
            metric_query="up",
            current_sli_pct=99.0,
        )
        assert slo.error_budget_minutes > 0
        assert slo.update_sli(99.95) == "healthy"
        assert slo.status == "healthy"
        assert slo.update_sli(99.0) in {"at_risk", "breached"}
        assert slo.update_sli(None) == "no_data"

    def test_invalid_status_rejected(self) -> None:
        with pytest.raises(ValueError):
            SloDefinition(
                name="Bad",
                org_id="org-1",
                target_pct=99.9,
                window_days=30,
                metric_query="up",
                status="exploded",
            )
