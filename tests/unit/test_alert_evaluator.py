"""Tests for deterministic alert rule evaluation and breach state."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.alerting.evaluator import (
    EvaluationError,
    EvaluationState,
    Observation,
    RuleEvaluator,
    RuleSpec,
    build_alert_event_data,
    build_fingerprint,
    build_resolution_data,
    compare_values,
    evaluate_rule,
)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def make_rule(**overrides: object) -> RuleSpec:
    values: dict[str, object] = {
        "rule_id": "rule-1",
        "org_id": "org-1",
        "name": "High CPU",
        "metric_name": "snmp.cpu_pct",
        "rule_type": "threshold",
        "operator": "gte",
        "warning_threshold": 70.0,
        "critical_threshold": 90.0,
        "consecutive_breaches": 1,
        "severity": "warning",
        "cooldown_seconds": 300,
        "auto_resolve": True,
    }
    values.update(overrides)
    return RuleSpec(**values)  # type: ignore[arg-type]


def observe(value: float, **overrides: object) -> Observation:
    values: dict[str, object] = {
        "metric_name": "snmp.cpu_pct",
        "value": value,
        "timestamp": NOW,
        "device_id": "dev-1",
    }
    values.update(overrides)
    return Observation(**values)  # type: ignore[arg-type]


def test_compare_values() -> None:
    assert compare_values("gt", 2, 1) is True
    assert compare_values("gte", 1, 1) is True
    assert compare_values("lt", 1, 2) is True
    assert compare_values("lte", 2, 2) is True
    assert compare_values("eq", 2, 2) is True
    assert compare_values("neq", 2, 3) is True
    with pytest.raises(EvaluationError):
        compare_values("bogus", 1, 1)


def test_threshold_levels_and_messages() -> None:
    rule = make_rule(consecutive_breaches=1)
    warning = evaluate_rule(rule, observe(75.0), now=NOW).decision
    assert warning.status == "firing"
    assert warning.severity == "warning"
    assert warning.threshold == 70.0
    assert "warning threshold" in warning.message
    assert warning.should_notify is True

    critical = evaluate_rule(rule, observe(95.0), now=NOW).decision
    assert critical.status == "firing"
    assert critical.severity == "critical"
    assert critical.threshold == 90.0

    ok = evaluate_rule(rule, observe(20.0), now=NOW).decision
    assert ok.status == "ok"
    assert ok.triggered is False


def test_emergency_severity_escalates_critical_threshold() -> None:
    rule = make_rule(severity="emergency")
    decision = evaluate_rule(rule, observe(99.0), now=NOW).decision
    assert decision.severity == "emergency"


def test_consecutive_breaches_pending_then_firing() -> None:
    rule = make_rule(consecutive_breaches=2)
    first = evaluate_rule(rule, observe(95.0), now=NOW)
    assert first.decision.status == "pending"
    assert first.decision.consecutive_breaches == 1
    assert first.state.last_status == "pending"

    second = evaluate_rule(
        rule,
        observe(96.0),
        state=first.state,
        now=NOW + timedelta(seconds=60),
    )
    assert second.decision.status == "firing"
    assert second.decision.consecutive_breaches == 2
    assert second.decision.should_notify is True


def test_cooldown_suppresses_repeat_notification() -> None:
    rule = make_rule(cooldown_seconds=300)
    first = evaluate_rule(rule, observe(95.0), now=NOW)
    assert first.decision.should_notify is True

    repeat = evaluate_rule(
        rule,
        observe(96.0),
        state=first.state,
        now=NOW + timedelta(seconds=60),
    )
    assert repeat.decision.status == "firing"
    assert repeat.decision.should_notify is False
    assert repeat.decision.suppressed is True


def test_severity_escalation_breaks_cooldown() -> None:
    rule = make_rule(cooldown_seconds=300)
    first = evaluate_rule(rule, observe(75.0), now=NOW)
    assert first.decision.severity == "warning"
    repeat = evaluate_rule(
        rule,
        observe(95.0),
        state=first.state,
        now=NOW + timedelta(seconds=30),
    )
    assert repeat.decision.severity == "critical"
    assert repeat.decision.should_notify is True
    assert repeat.decision.metadata["escalated"] is True


def test_recovery_and_auto_resolve() -> None:
    rule = make_rule()
    firing = evaluate_rule(rule, observe(95.0), now=NOW)
    recovered = evaluate_rule(
        rule,
        observe(20.0),
        state=firing.state,
        now=NOW + timedelta(minutes=5),
    )
    assert recovered.decision.status == "recovered"
    assert recovered.decision.should_auto_resolve is True
    assert recovered.state.consecutive_breaches == 0
    assert recovered.state.last_status == "recovered"


def test_pending_breach_does_not_recover_into_alert() -> None:
    rule = make_rule(consecutive_breaches=3)
    pending = evaluate_rule(rule, observe(95.0), now=NOW)
    normal = evaluate_rule(
        rule,
        observe(20.0),
        state=pending.state,
        now=NOW + timedelta(seconds=30),
    )
    assert normal.decision.status == "ok"
    assert normal.decision.should_auto_resolve is False


def test_auto_resolve_can_be_disabled() -> None:
    rule = make_rule(auto_resolve=False)
    firing = evaluate_rule(rule, observe(95.0), now=NOW)
    normal = evaluate_rule(
        rule,
        observe(20.0),
        state=firing.state,
        now=NOW + timedelta(minutes=5),
    )
    assert normal.decision.status == "ok"
    assert normal.decision.should_auto_resolve is False
    assert normal.decision.metadata["auto_resolve_disabled"] is True


def test_anomaly_rule() -> None:
    rule = make_rule(
        rule_type="anomaly",
        metric_name="icmp.avg_rtt_ms",
        anomaly_sensitivity=3.0,
        warning_threshold=None,
        critical_threshold=None,
        severity="warning",
    )
    history = [10.0, 10.2, 9.8, 10.1, 9.9, 10.0]
    normal = evaluate_rule(
        rule,
        observe(10.3, metric_name="icmp.avg_rtt_ms"),
        history=history,
        now=NOW,
    ).decision
    assert normal.status == "ok"

    spike = evaluate_rule(
        rule,
        observe(40.0, metric_name="icmp.avg_rtt_ms"),
        history=history,
        now=NOW,
    ).decision
    assert spike.status == "firing"
    assert spike.severity == "warning"
    assert spike.anomaly_score is not None and spike.anomaly_score > 3.0
    assert "z-score" in spike.message


def test_anomaly_without_history_is_not_an_alert() -> None:
    rule = make_rule(
        rule_type="anomaly",
        metric_name="icmp.avg_rtt_ms",
        warning_threshold=None,
        critical_threshold=None,
    )
    decision = evaluate_rule(
        rule,
        observe(40.0, metric_name="icmp.avg_rtt_ms"),
        history=[1.0, 2.0],
        now=NOW,
    ).decision
    assert decision.status == "ok"
    assert decision.metadata["insufficient_data"] is True


def test_composite_rule() -> None:
    rule = make_rule(
        rule_type="composite",
        metric_name="cpu",
        composite_expression="cpu > 80 and mem > 70",
        warning_threshold=None,
        critical_threshold=None,
        severity="critical",
    )
    firing = evaluate_rule(
        rule,
        observe(90.0, metric_name="cpu"),
        context_metrics={"mem": 75.0},
        now=NOW,
    ).decision
    assert firing.status == "firing"
    assert firing.severity == "critical"

    healthy = evaluate_rule(
        rule,
        observe(90.0, metric_name="cpu"),
        context_metrics={"mem": 20.0},
        now=NOW,
    ).decision
    assert healthy.status == "ok"


def test_composite_expression_error_returns_error_decision() -> None:
    rule = make_rule(
        rule_type="composite",
        metric_name="cpu",
        composite_expression="cpu > unknown_metric",
        warning_threshold=None,
        critical_threshold=None,
    )
    outcome = evaluate_rule(rule, observe(90.0, metric_name="cpu"), now=NOW)
    assert outcome.decision.status == "error"
    assert "unknown metric" in outcome.decision.message
    assert outcome.decision.should_notify is False


def test_disabled_rule_is_ok() -> None:
    rule = make_rule(enabled=False)
    decision = evaluate_rule(rule, observe(99.0), now=NOW).decision
    assert decision.status == "ok"
    assert decision.metadata["disabled"] is True


def test_fingerprint_is_deterministic_and_scope_sensitive() -> None:
    first = build_fingerprint("org", "rule", "dev", {"b": 2, "a": 1})
    second = build_fingerprint("org", "rule", "dev", {"a": 1, "b": 2})
    other = build_fingerprint("org", "rule", "dev2", {"a": 1, "b": 2})
    assert first == second
    assert first != other
    assert len(first) == 40


def test_state_fingerprint_mismatch_is_rejected() -> None:
    rule = make_rule()
    state = EvaluationState(fingerprint="wrong", rule_id=rule.rule_id)
    with pytest.raises(EvaluationError, match="fingerprint"):
        evaluate_rule(rule, observe(99.0), state=state, now=NOW)


def test_invalid_rule_specs_are_rejected() -> None:
    with pytest.raises(EvaluationError):
        make_rule(rule_type="bogus")
    with pytest.raises(EvaluationError):
        make_rule(operator="bogus")
    with pytest.raises(EvaluationError):
        make_rule(severity="bogus")
    with pytest.raises(EvaluationError):
        make_rule(evaluation_window_seconds=1)
    with pytest.raises(EvaluationError):
        make_rule(consecutive_breaches=0)
    with pytest.raises(EvaluationError):
        make_rule(cooldown_seconds=-1)
    with pytest.raises(EvaluationError):
        make_rule(warning_threshold=None, critical_threshold=None)
    with pytest.raises(EvaluationError):
        make_rule(rule_type="composite", composite_expression="", warning_threshold=None, critical_threshold=None)
    with pytest.raises(EvaluationError):
        make_rule(rule_type="anomaly", anomaly_sensitivity=0, warning_threshold=None, critical_threshold=None)
    with pytest.raises(EvaluationError):
        make_rule(metric_name="")


def test_rule_spec_from_orm_like_object() -> None:
    orm_rule = SimpleNamespace(
        id="r1",
        org_id="o1",
        name="Memory",
        metric_name="snmp.mem_pct",
        rule_type="threshold",
        operator="gt",
        warning_threshold=70.0,
        critical_threshold=90.0,
        evaluation_window_seconds=120,
        consecutive_breaches=2,
        anomaly_sensitivity=None,
        composite_expression=None,
        severity="warning",
        cooldown_seconds=60,
        auto_resolve=True,
        enabled=True,
        tags_json=["core"],
    )
    spec = RuleSpec.from_orm(orm_rule)
    assert spec.rule_id == "r1"
    assert spec.labels == {"tags": ["core"]}
    assert spec.consecutive_breaches == 2


def test_build_alert_event_and_resolution_payloads() -> None:
    rule = make_rule()
    observation = observe(95.0, site_id="site-1", tags=("core",))
    decision = evaluate_rule(rule, observation, now=NOW).decision
    payload = build_alert_event_data(decision, rule, observation)
    assert payload["status"] == "firing"
    assert payload["severity"] == "critical"
    assert payload["device_id"] == "dev-1"
    assert payload["fingerprint"] == decision.fingerprint
    assert payload["labels_json"]["site_id"] == "site-1"
    assert payload["labels_json"]["tags"] == ["core"]

    recovery = evaluate_rule(
        rule,
        observe(20.0),
        state=EvaluationState(
            fingerprint=decision.fingerprint,
            rule_id=rule.rule_id,
            last_status="firing",
            last_severity="critical",
        ),
        now=NOW + timedelta(minutes=1),
    ).decision
    assert build_resolution_data(recovery)["status"] == "resolved"

    with pytest.raises(EvaluationError):
        build_alert_event_data(recovery, rule, observe(20.0))
    with pytest.raises(EvaluationError):
        build_resolution_data(decision)


def test_rule_evaluator_tracks_state_and_can_forget() -> None:
    evaluator = RuleEvaluator(clock=lambda: NOW)
    rule = make_rule(consecutive_breaches=2)
    first = evaluator.evaluate(rule, observe(95.0))
    assert first.status == "pending"
    second = evaluator.evaluate(rule, observe(96.0))
    assert second.status == "firing"
    assert len(evaluator.states()) == 1
    assert evaluator.get_state(second.fingerprint) is not None
    assert evaluator.forget_rule(rule.rule_id) == 1
    assert evaluator.states() == []

    assert evaluator.evaluate(rule, observe(95.0)).status == "pending"
    evaluator.reset()
    assert evaluator.states() == []


def test_rule_evaluator_rejects_invalid_capacity() -> None:
    with pytest.raises(ValueError):
        RuleEvaluator(max_states=0)


def test_observation_validates_value_and_normalizes_time() -> None:
    with pytest.raises(ValueError):
        Observation(metric_name="x", value=float("inf"))
    naive = Observation(metric_name="x", value=1.0, timestamp=datetime(2026, 1, 1))
    assert naive.timestamp.tzinfo is not None
