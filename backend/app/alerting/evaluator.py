"""Deterministic alert rule evaluation.

The evaluator is deliberately independent of FastAPI and SQLAlchemy. It accepts
a :class:`RuleSpec` and an :class:`Observation`, returns a decision, and keeps
per-fingerprint consecutive-breach state in a small in-memory tracker. The API
or worker layer is responsible for loading rules and persisting alert events.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Literal

from app.alerting.expressions import (
    ExpressionError,
    evaluate_boolean_expression,
    finite_number,
)
from app.alerting.statistics import detect_anomaly

RULE_TYPES: frozenset[str] = frozenset(
    {"threshold", "anomaly", "composite", "availability", "syslog", "bgp", "slo_burn"}
)
THRESHOLD_RULE_TYPES: frozenset[str] = frozenset(
    {"threshold", "availability", "syslog", "bgp", "slo_burn"}
)
OPERATORS: frozenset[str] = frozenset({"gt", "gte", "lt", "lte", "eq", "neq"})
SEVERITIES: frozenset[str] = frozenset({"info", "warning", "critical", "emergency"})
SEVERITY_RANK: dict[str, int] = {
    "info": 1,
    "warning": 2,
    "critical": 3,
    "emergency": 4,
}
DECISION_STATUSES: frozenset[str] = frozenset(
    {"ok", "pending", "firing", "recovered", "error"}
)

DecisionStatus = Literal["ok", "pending", "firing", "recovered", "error"]


class EvaluationError(ValueError):
    """Raised when a rule specification cannot be evaluated."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def compare_values(operator: str, value: float, threshold: float) -> bool:
    """Compare two numbers using a supported alert operator."""
    op = (operator or "gt").strip().lower()
    if op == "gt":
        return value > threshold
    if op == "gte":
        return value >= threshold
    if op == "lt":
        return value < threshold
    if op == "lte":
        return value <= threshold
    if op == "eq":
        return value == threshold
    if op == "neq":
        return value != threshold
    raise EvaluationError(f"unsupported operator '{operator}'")


def build_fingerprint(
    org_id: str,
    rule_id: str,
    device_id: str | None = None,
    labels: Mapping[str, Any] | None = None,
) -> str:
    """Build the same deterministic fingerprint used by ``AlertEvent``."""
    serialized = json.dumps(dict(labels or {}), sort_keys=True, separators=(",", ":"))
    raw = f"{org_id}|{rule_id}|{device_id or 'global'}|{serialized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


@dataclass(frozen=True)
class RuleSpec:
    """Evaluation-facing projection of an ``AlertRule`` row."""

    rule_id: str
    org_id: str
    name: str
    metric_name: str
    rule_type: str = "threshold"
    operator: str = "gt"
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    evaluation_window_seconds: int = 300
    consecutive_breaches: int = 1
    anomaly_sensitivity: float | None = None
    composite_expression: str | None = None
    severity: str = "warning"
    cooldown_seconds: int = 300
    auto_resolve: bool = True
    enabled: bool = True
    labels: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_type", (self.rule_type or "threshold").strip().lower())
        object.__setattr__(self, "operator", (self.operator or "gt").strip().lower())
        object.__setattr__(self, "severity", (self.severity or "warning").strip().lower())
        if self.rule_type not in RULE_TYPES:
            raise EvaluationError(f"unsupported rule_type '{self.rule_type}'")
        if self.operator not in OPERATORS:
            raise EvaluationError(f"unsupported operator '{self.operator}'")
        if self.severity not in SEVERITIES:
            raise EvaluationError(f"unsupported severity '{self.severity}'")
        if self.evaluation_window_seconds < 10:
            raise EvaluationError("evaluation_window_seconds must be at least 10")
        if self.consecutive_breaches < 1:
            raise EvaluationError("consecutive_breaches must be at least 1")
        if self.cooldown_seconds < 0:
            raise EvaluationError("cooldown_seconds must be non-negative")
        if not self.name.strip():
            raise EvaluationError("rule name must not be empty")
        if self.rule_type == "anomaly":
            if self.anomaly_sensitivity is not None and self.anomaly_sensitivity <= 0:
                raise EvaluationError("anomaly_sensitivity must be positive")
        elif self.rule_type == "composite":
            if not (self.composite_expression or "").strip():
                raise EvaluationError("composite rules require a composite_expression")
        else:
            if self.warning_threshold is None and self.critical_threshold is None:
                raise EvaluationError(
                    f"{self.rule_type} rules require at least one threshold"
                )
        if not self.metric_name.strip():
            raise EvaluationError("metric_name must not be empty")

    @classmethod
    def from_orm(cls, rule: Any) -> "RuleSpec":
        """Build a spec from an ``AlertRule``-like object or mapping."""
        def read(name: str, default: Any = None) -> Any:
            if isinstance(rule, Mapping):
                return rule.get(name, default)
            return getattr(rule, name, default)

        tags = read("tags_json", []) or []
        labels = {"tags": list(tags)} if tags else {}
        return cls(
            rule_id=str(read("id", "")),
            org_id=str(read("org_id", "")),
            name=str(read("name", "")),
            metric_name=str(read("metric_name", "")),
            rule_type=str(read("rule_type", "threshold")),
            operator=str(read("operator", "gt")),
            warning_threshold=read("warning_threshold"),
            critical_threshold=read("critical_threshold"),
            evaluation_window_seconds=int(read("evaluation_window_seconds", 300)),
            consecutive_breaches=int(read("consecutive_breaches", 1)),
            anomaly_sensitivity=read("anomaly_sensitivity"),
            composite_expression=read("composite_expression"),
            severity=str(read("severity", "warning")),
            cooldown_seconds=int(read("cooldown_seconds", 300)),
            auto_resolve=bool(read("auto_resolve", True)),
            enabled=bool(read("enabled", True)),
            labels=labels,
        )


@dataclass(frozen=True)
class Observation:
    """One metric reading supplied to the evaluator."""

    metric_name: str
    value: float
    timestamp: datetime = field(default_factory=utcnow)
    device_id: str | None = None
    site_id: str | None = None
    tags: tuple[str, ...] = ()
    labels: Mapping[str, Any] = field(default_factory=dict)
    available: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", finite_number(self.value, name="value"))
        object.__setattr__(self, "timestamp", as_utc(self.timestamp))
        object.__setattr__(self, "tags", tuple(str(tag) for tag in self.tags))
        object.__setattr__(self, "labels", dict(self.labels))


@dataclass(frozen=True)
class EvaluationState:
    """Consecutive-breach and cooldown state for one alert fingerprint."""

    fingerprint: str
    rule_id: str
    consecutive_breaches: int = 0
    first_breach_at: datetime | None = None
    last_fired_at: datetime | None = None
    last_severity: str | None = None
    last_status: str = "ok"
    updated_at: datetime = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        if self.consecutive_breaches < 0:
            raise EvaluationError("consecutive_breaches must be non-negative")
        object.__setattr__(self, "updated_at", as_utc(self.updated_at))


@dataclass(frozen=True)
class EvaluationDecision:
    """Result of evaluating one rule against one observation."""

    rule_id: str
    rule_name: str
    fingerprint: str
    status: DecisionStatus
    severity: str
    metric_name: str
    value: float
    threshold: float | None
    message: str
    device_id: str | None = None
    labels: Mapping[str, Any] = field(default_factory=dict)
    triggered: bool = False
    should_notify: bool = False
    should_auto_resolve: bool = False
    suppressed: bool = False
    consecutive_breaches: int = 0
    anomaly_score: float | None = None
    evaluated_at: datetime = field(default_factory=utcnow)
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvaluationOutcome:
    """A decision paired with the next state to persist."""

    decision: EvaluationDecision
    state: EvaluationState


def _threshold_trigger(
    rule: RuleSpec, value: float
) -> tuple[bool, str | None, float | None, str | None]:
    critical = rule.critical_threshold
    warning = rule.warning_threshold
    if critical is not None and compare_values(rule.operator, value, critical):
        severity = "emergency" if rule.severity == "emergency" else "critical"
        return True, severity, critical, "critical threshold crossed"
    if warning is not None and compare_values(rule.operator, value, warning):
        return True, "warning", warning, "warning threshold crossed"
    return False, None, None, None


def _format_message(
    rule: RuleSpec,
    value: float,
    threshold: float | None,
    reason: str,
    *,
    anomaly_score: float | None = None,
) -> str:
    metric = rule.metric_name or "metric"
    if anomaly_score is not None:
        return (
            f"{rule.name}: {metric} z-score {anomaly_score:.2f} "
            f"exceeds sensitivity {rule.anomaly_sensitivity or 3.0:g} "
            f"(observed {value:.4g})"
        )
    if threshold is None:
        return f"{rule.name}: {reason} (observed {metric}={value:.4g})"
    return (
        f"{rule.name}: {metric} {rule.operator} {threshold:g} "
        f"(observed {value:.4g}, {reason})"
    )


def _decision_trigger(
    rule: RuleSpec,
    observation: Observation,
    *,
    history: Sequence[float],
    context_metrics: Mapping[str, float] | None,
) -> tuple[bool, str | None, float | None, float | None, str, dict[str, Any]]:
    if rule.rule_type == "anomaly":
        result = detect_anomaly(
            observation.value,
            history,
            sensitivity=rule.anomaly_sensitivity or 3.0,
        )
        if result.insufficient_data:
            return False, None, None, None, "insufficient history for anomaly detection", {
                "insufficient_data": True,
                "sample_count": result.sample_count,
            }
        if result.is_anomaly:
            return (
                True,
                rule.severity,
                rule.anomaly_sensitivity or 3.0,
                result.score,
                "anomaly z-score threshold crossed",
                {"sample_count": result.sample_count, "history_mean": result.mean},
            )
        return False, None, None, result.score, "within normal range", {
            "sample_count": result.sample_count,
            "history_mean": result.mean,
        }

    if rule.rule_type == "composite":
        expression = rule.composite_expression or ""
        variables: dict[str, float] = {rule.metric_name: observation.value}
        if context_metrics:
            variables.update({str(k): float(v) for k, v in context_metrics.items()})
        matched = evaluate_boolean_expression(expression, variables)
        if matched:
            return True, rule.severity, None, None, "composite expression matched", {}
        return False, None, None, None, "composite expression did not match", {}

    triggered, severity, threshold, reason = _threshold_trigger(rule, observation.value)
    if triggered:
        return (
            True,
            severity,
            threshold,
            None,
            reason or "threshold crossed",
            {},
        )
    return False, None, threshold, None, "threshold not crossed", {}


def evaluate_rule(
    rule: RuleSpec,
    observation: Observation,
    *,
    history: Sequence[float] = (),
    context_metrics: Mapping[str, float] | None = None,
    state: EvaluationState | None = None,
    now: datetime | None = None,
) -> EvaluationOutcome:
    """Evaluate one rule and return the decision plus the next state.

    Consecutive breaches must reach ``rule.consecutive_breaches`` before the
    decision becomes ``firing``. Cooldown suppresses repeated notifications for
    the same fingerprint unless the severity escalates. Auto-resolve produces a
    ``recovered`` decision when a previously breaching rule returns to normal.
    """
    if not rule.enabled:
        evaluated_at = as_utc(now or utcnow())
        fingerprint = build_fingerprint(rule.org_id, rule.rule_id, observation.device_id, observation.labels)
        decision = EvaluationDecision(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            fingerprint=fingerprint,
            status="ok",
            severity=rule.severity,
            metric_name=rule.metric_name,
            value=observation.value,
            threshold=None,
            message=f"{rule.name}: rule is disabled",
            device_id=observation.device_id,
            labels=dict(observation.labels),
            evaluated_at=evaluated_at,
            metadata={"disabled": True},
        )
        return EvaluationOutcome(
            decision=decision,
            state=state
            or EvaluationState(fingerprint=fingerprint, rule_id=rule.rule_id),
        )

    evaluated_at = as_utc(now or utcnow())
    fingerprint = build_fingerprint(
        rule.org_id, rule.rule_id, observation.device_id, observation.labels
    )
    current_state = state or EvaluationState(
        fingerprint=fingerprint,
        rule_id=rule.rule_id,
    )
    if current_state.fingerprint != fingerprint:
        raise EvaluationError("state fingerprint does not match the evaluated observation")

    labels = {**dict(rule.labels), **dict(observation.labels)}
    if observation.site_id:
        labels.setdefault("site_id", observation.site_id)
    if observation.tags:
        labels.setdefault("tags", list(observation.tags))

    try:
        triggered, severity, threshold, anomaly_score, reason, extra = _decision_trigger(
            rule,
            observation,
            history=history,
            context_metrics=context_metrics,
        )
        message = _format_message(
            rule,
            observation.value,
            threshold,
            reason,
            anomaly_score=anomaly_score if triggered and rule.rule_type == "anomaly" else None,
        )
    except ExpressionError as exc:
        decision = EvaluationDecision(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            fingerprint=fingerprint,
            status="error",
            severity="info",
            metric_name=rule.metric_name,
            value=observation.value,
            threshold=None,
            message=f"{rule.name}: evaluation error: {exc}",
            device_id=observation.device_id,
            labels=labels,
            evaluated_at=evaluated_at,
            metadata={"error": str(exc)},
        )
        return EvaluationOutcome(decision=decision, state=current_state)

    if triggered:
        breaches = current_state.consecutive_breaches + 1
        first_breach = current_state.first_breach_at or evaluated_at
        required = max(1, rule.consecutive_breaches)
        if breaches >= required:
            effective_severity = severity or rule.severity
            cooldown_active = False
            if current_state.last_fired_at is not None:
                elapsed = (evaluated_at - as_utc(current_state.last_fired_at)).total_seconds()
                cooldown_active = elapsed < rule.cooldown_seconds
            escalated = SEVERITY_RANK.get(effective_severity, 0) > SEVERITY_RANK.get(
                current_state.last_severity or "", 0
            )
            should_notify = not cooldown_active or escalated
            last_fired = evaluated_at if should_notify else current_state.last_fired_at
            decision = EvaluationDecision(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                fingerprint=fingerprint,
                status="firing",
                severity=effective_severity,
                metric_name=rule.metric_name,
                value=observation.value,
                threshold=threshold,
                message=message,
                device_id=observation.device_id,
                labels=labels,
                triggered=True,
                should_notify=should_notify,
                suppressed=not should_notify,
                consecutive_breaches=breaches,
                anomaly_score=anomaly_score,
                evaluated_at=evaluated_at,
                metadata={
                    **extra,
                    "reason": reason,
                    "cooldown_seconds": rule.cooldown_seconds,
                    "escalated": escalated,
                },
            )
            new_state = EvaluationState(
                fingerprint=fingerprint,
                rule_id=rule.rule_id,
                consecutive_breaches=breaches,
                first_breach_at=first_breach,
                last_fired_at=last_fired,
                last_severity=effective_severity,
                last_status="firing",
                updated_at=evaluated_at,
            )
            return EvaluationOutcome(decision=decision, state=new_state)

        decision = EvaluationDecision(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            fingerprint=fingerprint,
            status="pending",
            severity=severity or rule.severity,
            metric_name=rule.metric_name,
            value=observation.value,
            threshold=threshold,
            message=f"{message}; breach {breaches}/{required}",
            device_id=observation.device_id,
            labels=labels,
            triggered=True,
            consecutive_breaches=breaches,
            anomaly_score=anomaly_score,
            evaluated_at=evaluated_at,
            metadata={
                **extra,
                "reason": reason,
                "required_breaches": required,
            },
        )
        new_state = EvaluationState(
            fingerprint=fingerprint,
            rule_id=rule.rule_id,
            consecutive_breaches=breaches,
            first_breach_at=first_breach,
            last_fired_at=current_state.last_fired_at,
            last_severity=current_state.last_severity,
            last_status="pending",
            updated_at=evaluated_at,
        )
        return EvaluationOutcome(decision=decision, state=new_state)

    was_firing = current_state.last_status in {"firing", "acknowledged"}
    if was_firing and rule.auto_resolve:
        decision = EvaluationDecision(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            fingerprint=fingerprint,
            status="recovered",
            severity=current_state.last_severity or rule.severity,
            metric_name=rule.metric_name,
            value=observation.value,
            threshold=threshold,
            message=f"{rule.name}: recovered; {reason}",
            device_id=observation.device_id,
            labels=labels,
            should_auto_resolve=True,
            consecutive_breaches=0,
            anomaly_score=anomaly_score,
            evaluated_at=evaluated_at,
            metadata={**extra, "reason": reason, "was_breaching": True},
        )
    else:
        decision = EvaluationDecision(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            fingerprint=fingerprint,
            status="ok",
            severity=rule.severity,
            metric_name=rule.metric_name,
            value=observation.value,
            threshold=threshold,
            message=f"{rule.name}: {reason}",
            device_id=observation.device_id,
            labels=labels,
            consecutive_breaches=0,
            anomaly_score=anomaly_score,
            evaluated_at=evaluated_at,
            metadata={
                **extra,
                "reason": reason,
                "was_breaching": was_firing,
                "auto_resolve_disabled": was_firing and not rule.auto_resolve,
            },
        )
    new_state = EvaluationState(
        fingerprint=fingerprint,
        rule_id=rule.rule_id,
        consecutive_breaches=0,
        first_breach_at=None,
        last_fired_at=current_state.last_fired_at,
        last_severity=None,
        last_status=decision.status,
        updated_at=evaluated_at,
    )
    return EvaluationOutcome(decision=decision, state=new_state)


class RuleEvaluator:
    """Thread-safe in-memory evaluator with per-fingerprint breach state."""

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = utcnow,
        max_states: int = 10_000,
    ) -> None:
        if max_states < 1:
            raise ValueError("max_states must be at least 1")
        self._clock = clock
        self._max_states = max_states
        self._states: dict[str, EvaluationState] = {}
        self._lock = threading.RLock()

    def evaluate(
        self,
        rule: RuleSpec,
        observation: Observation,
        *,
        history: Sequence[float] = (),
        context_metrics: Mapping[str, float] | None = None,
    ) -> EvaluationDecision:
        fingerprint = build_fingerprint(
            rule.org_id, rule.rule_id, observation.device_id, observation.labels
        )
        with self._lock:
            state = self._states.get(fingerprint)
        outcome = evaluate_rule(
            rule,
            observation,
            history=history,
            context_metrics=context_metrics,
            state=state,
            now=self._clock(),
        )
        with self._lock:
            self._states[fingerprint] = outcome.state
            if len(self._states) > self._max_states:
                oldest = min(
                    self._states,
                    key=lambda key: self._states[key].updated_at,
                )
                self._states.pop(oldest, None)
        return outcome.decision

    def get_state(self, fingerprint: str) -> EvaluationState | None:
        with self._lock:
            return self._states.get(fingerprint)

    def states(self) -> list[EvaluationState]:
        with self._lock:
            return list(self._states.values())

    def reset(self, fingerprint: str | None = None) -> None:
        with self._lock:
            if fingerprint is None:
                self._states.clear()
            else:
                self._states.pop(fingerprint, None)

    def forget_rule(self, rule_id: str) -> int:
        with self._lock:
            keys = [key for key, state in self._states.items() if state.rule_id == rule_id]
            for key in keys:
                self._states.pop(key, None)
            return len(keys)


def build_alert_event_data(
    decision: EvaluationDecision,
    rule: RuleSpec,
    observation: Observation,
) -> dict[str, Any]:
    """Build an ``AlertEvent`` creation payload for a firing decision."""
    if decision.status != "firing":
        raise EvaluationError("only firing decisions can become alert events")
    labels = dict(decision.labels)
    if rule.labels:
        labels.setdefault("rule_tags", list(rule.labels.get("tags", [])))
    return {
        "org_id": rule.org_id,
        "rule_id": rule.rule_id,
        "device_id": observation.device_id,
        "fingerprint": decision.fingerprint,
        "status": "firing",
        "severity": decision.severity,
        "title": f"[{decision.severity.upper()}] {rule.name}",
        "message": decision.message,
        "metric_name": rule.metric_name,
        "metric_value": observation.value,
        "threshold_value": decision.threshold,
        "labels_json": labels,
        "triggered_at": decision.evaluated_at,
    }


def build_resolution_data(decision: EvaluationDecision) -> dict[str, Any]:
    """Build an ``AlertEvent`` resolution payload for a recovered decision."""
    if decision.status != "recovered":
        raise EvaluationError("only recovered decisions can resolve alert events")
    return {
        "status": "resolved",
        "resolved_at": decision.evaluated_at,
    }


__all__ = [
    "DECISION_STATUSES",
    "EvaluationDecision",
    "EvaluationError",
    "EvaluationOutcome",
    "EvaluationState",
    "Observation",
    "OPERATORS",
    "RULE_TYPES",
    "RuleEvaluator",
    "RuleSpec",
    "SEVERITIES",
    "SEVERITY_RANK",
    "as_utc",
    "build_alert_event_data",
    "build_fingerprint",
    "build_resolution_data",
    "compare_values",
    "evaluate_rule",
    "utcnow",
]
