"""Alert rule, alert event, and maintenance-window orchestration.

The service translates API contracts into ORM writes, evaluates rules through
the deterministic engine, persists firing/resolved events, applies maintenance
suppression, and publishes domain events. HTTP handlers own transaction commits;
service methods flush so generated identifiers and constraints are available.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.alerting.evaluator import (
    EvaluationDecision,
    Observation,
    RuleEvaluator,
    RuleSpec,
    build_alert_event_data,
    evaluate_rule,
    utcnow,
)
from app.alerting.notifier import NotificationDispatcher, build_default_dispatcher
from app.alerting.runtime import get_rule_evaluator
from app.core.events import (
    alert_acknowledged_event,
    alert_resolved_event,
    alert_triggered_event,
    get_event_bus,
)
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.repositories.identity import AuditLogRepository
from app.db.repositories.operations import (
    AlertCorrelationRuleRepository,
    AlertEventRepository,
    AlertRuleRepository,
    AlertSilenceRepository,
    EscalationExecutionRepository,
    EscalationPolicyRepository,
    IncidentRepository,
    MaintenanceWindowRepository,
    NotificationChannelRepository,
    NotificationDeadLetterRepository,
    NotificationDeliveryRepository,
    NotificationRoutingRuleRepository,
    NotificationTemplateRepository,
    OnCallScheduleRepository,
    SloRepository,
)
from app.models.enums import AuditAction
from app.schemas.alerts import (
    AlertAcknowledgeRequest,
    AlertCorrelationRuleCreate,
    AlertCorrelationRuleUpdate,
    AlertEvaluationRequest,
    AlertEvaluationResponse,
    AlertResolveRequest,
    AlertRuleCreate,
    AlertRulePage,
    AlertRuleRead,
    AlertRuleTestRequest,
    AlertRuleUpdate,
    AlertSilenceCreate,
    AlertSilenceUpdate,
    AlertStatsRead,
    AlertSuppressRequest,
    EscalationExecuteRequest,
    EscalationPolicyCreate,
    EscalationPolicyUpdate,
    EvaluationDecisionRead,
    IncidentAssignRequest,
    IncidentCreate,
    IncidentResolveRequest,
    IncidentStatsRead,
    IncidentTimelineEntryRead,
    IncidentUpdate,
    MaintenanceWindowCreate,
    MaintenanceWindowUpdate,
    NotificationChannelCreate,
    NotificationChannelUpdate,
    NotificationDispatchRequest,
    NotificationRoutingRuleCreate,
    NotificationRoutingRuleUpdate,
    NotificationTemplateCreate,
    NotificationTemplateUpdate,
    OnCallScheduleCreate,
    OnCallScheduleUpdate,
    SloDefinitionCreate,
    SloDefinitionUpdate,
    SloObservation,
)
from app.schemas.common import ensure_utc

logger = get_logger("netpulse.alerting.lifecycle")


def _publish_event(event: Any) -> None:
    bus = get_event_bus()
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(bus.publish(event))
    except RuntimeError:
        bus.publish_sync(event)


def _rule_payload(payload: AlertRuleCreate, org_id: str) -> dict[str, Any]:
    data = payload.model_dump(mode="json")
    data["org_id"] = org_id
    data["scope_filter_json"] = data.pop("scope_filter", {})
    data["tags_json"] = data.pop("tags", [])
    return data


def _rule_patch(payload: AlertRuleUpdate) -> dict[str, Any]:
    data = payload.model_dump(mode="json", exclude_unset=True)
    if "scope_filter" in data:
        data["scope_filter_json"] = data.pop("scope_filter") or {}
    if "tags" in data:
        data["tags_json"] = data.pop("tags") or []
    return data


def _window_payload(payload: MaintenanceWindowCreate, *, actor_user_id: str | None) -> dict[str, Any]:
    data = payload.model_dump(mode="json")
    data["scope_device_ids_json"] = data.pop("scope_device_ids", [])
    data["scope_site_ids_json"] = data.pop("scope_site_ids", [])
    data["scope_tags_json"] = data.pop("scope_tags", [])
    data["starts_at"] = ensure_utc(payload.starts_at)
    data["ends_at"] = ensure_utc(payload.ends_at)
    data["created_by_user_id"] = actor_user_id
    return data


def _window_patch(payload: MaintenanceWindowUpdate) -> dict[str, Any]:
    data = payload.model_dump(mode="json", exclude_unset=True)
    if "scope_device_ids" in data:
        data["scope_device_ids_json"] = data.pop("scope_device_ids") or []
    if "scope_site_ids" in data:
        data["scope_site_ids_json"] = data.pop("scope_site_ids") or []
    if "scope_tags" in data:
        data["scope_tags_json"] = data.pop("scope_tags") or []
    if "starts_at" in data:
        data["starts_at"] = (
            ensure_utc(payload.starts_at) if payload.starts_at is not None else None
        )
    if "ends_at" in data:
        data["ends_at"] = (
            ensure_utc(payload.ends_at) if payload.ends_at is not None else None
        )
    return data


def _observation(payload: Any, *, fallback_metric: str | None = None) -> Observation:
    metric_name = getattr(payload, "metric_name", None) or fallback_metric or ""
    timestamp = getattr(payload, "timestamp", None) or utcnow()
    return Observation(
        metric_name=str(metric_name),
        value=float(payload.value),
        timestamp=timestamp,
        device_id=getattr(payload, "device_id", None),
        site_id=getattr(payload, "site_id", None),
        tags=tuple(getattr(payload, "tags", ()) or ()),
        labels=dict(getattr(payload, "labels", {}) or {}),
        available=bool(getattr(payload, "available", True)),
    )


def _decision_read(decision: EvaluationDecision) -> EvaluationDecisionRead:
    return EvaluationDecisionRead.model_validate(decision)


def _channel_config(raw: Any) -> dict[str, Any]:
    """Parse a channel's ``encrypted_config`` into a plain dict."""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            return {}
    return {}


def _has_real_config(channel_type: str, cfg: dict[str, Any]) -> bool:
    """Return True when ``cfg`` carries enough detail for a real delivery."""
    if channel_type in {"webhook", "slack"}:
        return bool(str(cfg.get("url") or "").strip())
    if channel_type == "pagerduty":
        return bool(str(cfg.get("routing_key") or "").strip())
    if channel_type == "email":
        return bool(str(cfg.get("host") or "").strip()) and bool(cfg.get("to"))
    return False


class AlertingService:
    """Rule CRUD, evaluation, alert lifecycle, and maintenance orchestration."""

    def __init__(
        self,
        db: Session,
        *,
        org_id: str,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
        evaluator: RuleEvaluator | None = None,
        notifier: NotificationDispatcher | None = None,
    ) -> None:
        self.db = db
        self.org_id = org_id
        self.actor_user_id = actor_user_id
        self.actor_email = actor_email
        self.evaluator = evaluator or get_rule_evaluator()
        self.notifier = notifier or build_default_dispatcher()
        self.rules = AlertRuleRepository(db, org_id=org_id)
        self.events = AlertEventRepository(db, org_id=org_id)
        self.incidents = IncidentRepository(db, org_id=org_id)
        self.windows = MaintenanceWindowRepository(db, org_id=org_id)
        self.maintenance = self.windows
        self.silences = AlertSilenceRepository(db, org_id=org_id)
        self.escalations = EscalationPolicyRepository(db, org_id=org_id)
        self.escalation_executions = EscalationExecutionRepository(db, org_id=org_id)
        self.correlation_rules = AlertCorrelationRuleRepository(db, org_id=org_id)
        self.oncall = OnCallScheduleRepository(db, org_id=org_id)
        self.channels = NotificationChannelRepository(db, org_id=org_id)
        self.deliveries = NotificationDeliveryRepository(db, org_id=org_id)
        self.templates = NotificationTemplateRepository(db, org_id=org_id)
        self.dead_letters = NotificationDeadLetterRepository(db, org_id=org_id)
        self.routing_rules = NotificationRoutingRuleRepository(db, org_id=org_id)
        self.slos = SloRepository(db, org_id=org_id)

    @property
    def actor_label(self) -> str:
        return self.actor_email or self.actor_user_id or "system"

    def _audit(
        self,
        *,
        action: AuditAction | str,
        resource_type: str,
        resource_id: str,
        summary: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        try:
            AuditLogRepository(self.db, org_id=self.org_id).record(
                action=action.value if isinstance(action, AuditAction) else str(action),
                resource_type=resource_type,
                resource_id=resource_id,
                org_id=self.org_id,
                actor_user_id=self.actor_user_id,
                actor_email=self.actor_email,
                summary=summary,
                details=dict(details) if details else None,
                flush=False,
            )
        except Exception:
            logger.debug("Alerting audit entry skipped for %s", resource_id, exc_info=True)

    # ── Rules ────────────────────────────────────────────────────────────────

    def create_rule(self, payload: AlertRuleCreate) -> Any:
        existing = self.rules.get_one_by(
            filters={"name": payload.name}, org_id=self.org_id
        )
        if existing is not None:
            raise ConflictError(
                f"An alert rule named '{payload.name}' already exists",
                error_code="ALERT_RULE_NAME_CONFLICT",
            )
        rule = self.rules.create(_rule_payload(payload, self.org_id))
        self._audit(
            action=AuditAction.CREATE,
            resource_type="alert_rule",
            resource_id=rule.id,
            summary=f"Created alert rule '{rule.name}'",
        )
        self.db.flush()
        return rule

    def update_rule(self, rule_id: str, payload: AlertRuleUpdate) -> Any:
        rule = self.rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        patch = _rule_patch(payload)
        if not patch:
            return rule
        if "name" in patch and patch["name"] != rule.name:
            duplicate = self.rules.get_one_by(
                filters={"name": patch["name"]}, org_id=self.org_id
            )
            if duplicate is not None and duplicate.id != rule.id:
                raise ConflictError(
                    f"An alert rule named '{patch['name']}' already exists",
                    error_code="ALERT_RULE_NAME_CONFLICT",
                )
        self.rules.update(rule, patch)
        self.evaluator.forget_rule(rule.id)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="alert_rule",
            resource_id=rule.id,
            summary=f"Updated alert rule '{rule.name}'",
            details={"fields": sorted(patch)},
        )
        self.db.flush()
        return rule

    def delete_rule(self, rule_id: str) -> None:
        rule = self.rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        self.rules.soft_delete(rule)
        self.evaluator.forget_rule(rule.id)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="alert_rule",
            resource_id=rule.id,
            summary=f"Deleted alert rule '{rule.name}'",
        )
        self.db.flush()

    def get_rule(self, rule_id: str) -> Any:
        return self.rules.get_by_id_or_raise(rule_id, org_id=self.org_id)

    def list_rules(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        enabled: bool | None = None,
        severity: str | None = None,
        rule_type: str | None = None,
        metric_name: str | None = None,
        search: str | None = None,
        order_by: str = "-created_at",
    ) -> Any:
        filters: dict[str, Any] = {}
        if enabled is not None:
            filters["enabled"] = enabled
        if severity:
            filters["severity"] = severity
        if rule_type:
            filters["rule_type"] = rule_type
        if metric_name:
            filters["metric_name"] = metric_name
        if search:
            filters["name__icontains"] = search
        return self.rules.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by=order_by,
            org_id=self.org_id,
        )

    def test_rule(self, rule_id: str, payload: AlertRuleTestRequest) -> EvaluationDecision:
        rule = self.get_rule(rule_id)
        spec = RuleSpec.from_orm(rule)
        observation = _observation(payload, fallback_metric=rule.metric_name)
        outcome = evaluate_rule(
            spec,
            observation,
            history=payload.history,
            context_metrics=payload.context_metrics,
            now=payload.timestamp,
        )
        return outcome.decision

    # ── Evaluation and alert persistence ─────────────────────────────────────

    def evaluate(self, payload: AlertEvaluationRequest) -> AlertEvaluationResponse:
        rules = self._rules_for_evaluation(payload.rule_ids)
        if not rules:
            return AlertEvaluationResponse(
                evaluated=0,
                firing=0,
                recovered=0,
                suppressed=0,
                errors=0,
                decisions=[],
            )

        rules_by_metric: dict[str, list[Any]] = {}
        for rule in rules:
            rules_by_metric.setdefault(str(rule.metric_name), []).append(rule)

        context_by_device: dict[str | None, dict[str, float]] = {}
        for observation in payload.observations:
            bucket = context_by_device.setdefault(observation.device_id, {})
            bucket[observation.metric_name] = float(observation.value)
            bucket.update({str(k): float(v) for k, v in observation.context_metrics.items()})

        decisions: list[EvaluationDecision] = []
        firing = recovered = suppressed = errors = 0

        for observation in payload.observations:
            matched_rules = rules_by_metric.get(observation.metric_name, [])
            for rule in matched_rules:
                spec = RuleSpec.from_orm(rule)
                obs = _observation(
                    observation,
                    fallback_metric=str(rule.metric_name),
                )
                context = dict(context_by_device.get(observation.device_id, {}))
                context.update({str(k): float(v) for k, v in observation.context_metrics.items()})
                decision = self.evaluator.evaluate(
                    spec,
                    obs,
                    history=observation.history,
                    context_metrics=context,
                )

                suppressor = self.find_active_suppressor(
                    device_id=obs.device_id,
                    site_id=obs.site_id,
                    tags=obs.tags,
                    severity=decision.severity,
                    rule_id=rule.id,
                    labels=decision.labels,
                    at=decision.evaluated_at,
                )
                if suppressor is not None and decision.status == "firing":
                    kind, obj = suppressor
                    decision = replace(
                        decision,
                        suppressed=True,
                        should_notify=False,
                        metadata={
                            **dict(decision.metadata),
                            "suppression_kind": kind,
                            "suppression_id": getattr(obj, "id", None),
                            "suppression_name": getattr(obj, "name", None),
                        },
                    )

                if decision.status == "firing":
                    if decision.suppressed:
                        suppressed += 1
                        if payload.persist:
                            self._persist_suppressed(decision, rule, obs, suppressor)
                    else:
                        firing += 1
                        if payload.persist:
                            self._persist_firing(decision, rule, obs)
                elif decision.status == "recovered":
                    recovered += 1
                    if payload.persist:
                        self._persist_recovery(decision)
                elif decision.status == "error":
                    errors += 1
                    logger.warning("Alert rule evaluation error: %s", decision.message)

                decisions.append(decision)

        if payload.persist:
            self.db.flush()

        return AlertEvaluationResponse(
            evaluated=len(decisions),
            firing=firing,
            recovered=recovered,
            suppressed=suppressed,
            errors=errors,
            decisions=[_decision_read(decision) for decision in decisions],
        )

    def _rules_for_evaluation(self, rule_ids: Sequence[str]) -> list[Any]:
        if rule_ids:
            rules = self.rules.get_many_by_ids(rule_ids, org_id=self.org_id)
        else:
            rules = self.rules.list_enabled(org_id=self.org_id)
        return [rule for rule in rules if bool(getattr(rule, "enabled", False))]

    def _persist_firing(self, decision: EvaluationDecision, rule: Any, observation: Observation) -> Any:
        active = self.events.get_active_by_fingerprint(
            decision.fingerprint, org_id=self.org_id
        )
        patch = {
            "metric_value": observation.value,
            "threshold_value": decision.threshold,
            "severity": decision.severity,
            "message": decision.message,
            "labels_json": dict(decision.labels),
        }
        if active is not None:
            self.events.update(active, patch)
            self.db.flush()
            return active

        data = build_alert_event_data(decision, RuleSpec.from_orm(rule), observation)
        event = self.events.create(data)
        self.db.flush()
        if decision.should_notify:
            _publish_event(
                alert_triggered_event(
                    alert_id=event.id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=decision.severity,
                    device_id=observation.device_id,
                    metric_value=observation.value,
                    message=decision.message,
                    org_id=self.org_id,
                )
            )
        self._audit(
            action=AuditAction.CREATE,
            resource_type="alert_event",
            resource_id=event.id,
            summary=f"Alert fired: {decision.message}",
            details={"rule_id": rule.id, "fingerprint": decision.fingerprint},
        )
        try:
            self._apply_correlation_rules(event, decision, rule, observation)
        except Exception:
            logger.debug("Alert correlation failed for %s", event.id, exc_info=True)
        return event

    def _persist_suppressed(
        self,
        decision: EvaluationDecision,
        rule: Any,
        observation: Observation,
        suppressor: Any,
    ) -> Any:
        kind, obj = suppressor if isinstance(suppressor, tuple) else ("maintenance_window", suppressor)
        suppression_id = getattr(obj, "id", None) if obj is not None else None
        suppression_name = getattr(obj, "name", "suppression")
        existing = self.events.get_one_by(
            filters={"fingerprint": decision.fingerprint, "status": "suppressed"},
            org_id=self.org_id,
        )
        patch = {
            "metric_value": observation.value,
            "threshold_value": decision.threshold,
            "message": decision.message,
            "labels_json": dict(decision.labels),
        }
        if existing is not None:
            if kind == "alert_silence":
                patch["suppressed_by_silence_id"] = suppression_id
            else:
                patch["suppressed_by_maintenance_id"] = suppression_id
            self.events.update(existing, patch)
            return existing
        data = build_alert_event_data(decision, RuleSpec.from_orm(rule), observation)
        data["status"] = "suppressed"
        if kind == "alert_silence":
            data["suppressed_by_silence_id"] = suppression_id
        else:
            data["suppressed_by_maintenance_id"] = suppression_id
        event = self.events.create(data)
        self.db.flush()
        self._audit(
            action=AuditAction.ALERT_SILENCE,
            resource_type="alert_event",
            resource_id=event.id,
            summary=f"Alert suppressed by {kind.replace('_', ' ')} '{suppression_name}': {decision.message}",
            details={
                "rule_id": rule.id,
                "suppression_kind": kind,
                "suppression_id": suppression_id,
            },
        )
        return event

    def _persist_recovery(self, decision: EvaluationDecision) -> Any | None:
        active = self.events.get_active_by_fingerprint(
            decision.fingerprint, org_id=self.org_id
        )
        if active is None:
            return None
        self.events.resolve(active)
        self.db.flush()
        _publish_event(
            alert_resolved_event(
                alert_id=active.id,
                resolved_by="auto-resolve",
                auto_resolved=decision.should_auto_resolve,
                org_id=self.org_id,
            )
        )
        self._audit(
            action=AuditAction.ALERT_RESOLVE,
            resource_type="alert_event",
            resource_id=active.id,
            summary=f"Alert auto-resolved: {decision.message}",
        )
        return active

    # ── Alert lifecycle ──────────────────────────────────────────────────────

    def get_alert(self, alert_id: str) -> Any:
        return self.events.get_by_id_or_raise(alert_id, org_id=self.org_id)

    def list_alerts(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        status: str | None = None,
        severity: str | None = None,
        device_id: str | None = None,
        rule_id: str | None = None,
        incident_id: str | None = None,
        search: str | None = None,
        order_by: str = "-triggered_at",
    ) -> Any:
        filters: dict[str, Any] = {}
        if status:
            normalized = status.strip().lower()
            if normalized == "active":
                filters["status__in"] = ["firing", "acknowledged"]
            else:
                filters["status"] = normalized
        if severity:
            filters["severity"] = severity
        if device_id:
            filters["device_id"] = device_id
        if rule_id:
            filters["rule_id"] = rule_id
        if incident_id:
            filters["incident_id"] = incident_id
        if search:
            filters["title__icontains"] = search
        return self.events.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by=order_by,
            org_id=self.org_id,
        )

    def acknowledge_alert(
        self,
        alert_id: str,
        payload: AlertAcknowledgeRequest,
    ) -> Any:
        event = self.get_alert(alert_id)
        if event.status == "resolved":
            raise ConflictError(
                "Resolved alerts cannot be acknowledged",
                error_code="ALERT_ALREADY_RESOLVED",
            )
        if event.status != "acknowledged":
            self.events.acknowledge(
                alert_id,
                actor_user_id=self.actor_user_id,
                note=payload.comment,
                org_id=self.org_id,
            )
            self.db.flush()
            event = self.get_alert(alert_id)
            _publish_event(
                alert_acknowledged_event(
                    alert_id=event.id,
                    acknowledged_by=self.actor_label,
                    comment=payload.comment,
                    org_id=self.org_id,
                )
            )
            self._record_incident_timeline(
                event,
                entry_type="comment",
                message=f"Alert acknowledged by {self.actor_label}"
                + (f": {payload.comment}" if payload.comment else ""),
            )
            self._audit(
                action=AuditAction.ALERT_ACK,
                resource_type="alert_event",
                resource_id=event.id,
                summary=f"Alert acknowledged by {self.actor_label}",
            )
        return event

    def resolve_alert(self, alert_id: str, payload: AlertResolveRequest) -> Any:
        event = self.get_alert(alert_id)
        if event.status == "resolved":
            return event
        self.events.resolve(alert_id, org_id=self.org_id)
        self.db.flush()
        event = self.get_alert(alert_id)
        _publish_event(
            alert_resolved_event(
                alert_id=event.id,
                resolved_by=self.actor_label,
                auto_resolved=payload.auto_resolved,
                org_id=self.org_id,
            )
        )
        self._record_incident_timeline(
            event,
            entry_type="comment",
            message=f"Alert resolved by {self.actor_label}"
            + (f": {payload.comment}" if payload.comment else ""),
        )
        self._audit(
            action=AuditAction.ALERT_RESOLVE,
            resource_type="alert_event",
            resource_id=event.id,
            summary=f"Alert resolved by {self.actor_label}",
        )
        return event

    def suppress_alert(self, alert_id: str, payload: AlertSuppressRequest) -> Any:
        event = self.get_alert(alert_id)
        if event.status == "resolved":
            raise ConflictError(
                "Resolved alerts cannot be suppressed",
                error_code="ALERT_ALREADY_RESOLVED",
            )
        patch: dict[str, Any] = {"status": "suppressed"}
        details: dict[str, Any] = {}
        if payload.silence_id:
            silence = self.silences.get_by_id_or_raise(payload.silence_id, org_id=self.org_id)
            if not silence.is_in_effect:
                raise ValidationError(
                    "Alert silence is not currently in effect",
                    error_code="ALERT_SILENCE_NOT_ACTIVE",
                    details={"silence_id": silence.id},
                )
            patch["suppressed_by_silence_id"] = silence.id
            label = f"alert silence '{silence.name}'"
            details["silence_id"] = silence.id
        else:
            window = self.windows.get_by_id_or_raise(
                payload.maintenance_window_id, org_id=self.org_id
            )
            if not window.is_in_effect:
                raise ValidationError(
                    "Maintenance window is not currently in effect",
                    error_code="MAINTENANCE_WINDOW_NOT_ACTIVE",
                    details={"maintenance_window_id": window.id},
                )
            patch["suppressed_by_maintenance_id"] = window.id
            label = f"maintenance window '{window.name}'"
            details["maintenance_window_id"] = window.id
        self.events.update(event, patch)
        self.db.flush()
        self._record_incident_timeline(
            event,
            entry_type="comment",
            message=f"Alert suppressed by {label}"
            + (f": {payload.reason}" if payload.reason else ""),
        )
        self._audit(
            action=AuditAction.ALERT_SILENCE,
            resource_type="alert_event",
            resource_id=event.id,
            summary=f"Alert suppressed via {label}",
            details=details,
        )
        return self.get_alert(alert_id)

    def alert_stats(self) -> AlertStatsRead:
        by_status: dict[str, int] = {}
        for status in ("firing", "acknowledged", "suppressed", "resolved"):
            by_status[status] = self.events.count(
                filters={"status": status}, org_id=self.org_id
            )
        by_severity = self.events.severity_counts(active_only=False, org_id=self.org_id)
        total = self.events.count(org_id=self.org_id)
        return AlertStatsRead(
            total=total,
            active=by_status["firing"] + by_status["acknowledged"],
            firing=by_status["firing"],
            acknowledged=by_status["acknowledged"],
            suppressed=by_status["suppressed"],
            resolved=by_status["resolved"],
            by_severity=by_severity,
            by_status=by_status,
        )

    def _record_incident_timeline(self, event: Any, *, entry_type: str, message: str) -> None:
        incident_id = getattr(event, "incident_id", None)
        if not incident_id:
            return
        try:
            self.incidents.add_timeline_entry(
                incident_id,
                entry_type=entry_type,
                message=message,
                actor_user_id=self.actor_user_id,
                metadata={"alert_id": event.id},
                org_id=self.org_id,
                flush=False,
            )
        except Exception:
            logger.debug("Incident timeline update skipped for %s", incident_id, exc_info=True)

    # ── Alert silences ──────────────────────────────────────────────────────

    def _silence_payload(self, payload: AlertSilenceCreate) -> dict[str, Any]:
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["created_by_user_id"] = self.actor_user_id
        data["starts_at"] = ensure_utc(payload.starts_at)
        data["ends_at"] = ensure_utc(payload.ends_at)
        data["match_severities_json"] = [str(s).lower() for s in (data.pop("match_severities", []) or [])]
        data["match_rule_ids_json"] = data.pop("match_rule_ids", []) or []
        data["match_labels_json"] = data.pop("match_labels", {}) or {}
        data["match_device_ids_json"] = data.pop("match_device_ids", []) or []
        data["match_site_ids_json"] = data.pop("match_site_ids", []) or []
        return data

    def _silence_patch(self, payload: AlertSilenceUpdate) -> dict[str, Any]:
        data = payload.model_dump(mode="json", exclude_unset=True)
        if "match_severities" in data:
            data["match_severities_json"] = [str(s).lower() for s in (data.pop("match_severities") or [])]
        if "match_rule_ids" in data:
            data["match_rule_ids_json"] = data.pop("match_rule_ids") or []
        if "match_labels" in data:
            data["match_labels_json"] = data.pop("match_labels") or {}
        if "match_device_ids" in data:
            data["match_device_ids_json"] = data.pop("match_device_ids") or []
        if "match_site_ids" in data:
            data["match_site_ids_json"] = data.pop("match_site_ids") or []
        if "starts_at" in data:
            data["starts_at"] = ensure_utc(data["starts_at"])
        if "ends_at" in data:
            data["ends_at"] = ensure_utc(data["ends_at"])
        return data

    def create_silence(self, payload: AlertSilenceCreate) -> Any:
        existing = self.silences.get_one_by(filters={"name": payload.name}, org_id=self.org_id)
        if existing is not None:
            raise ConflictError(
                f"Alert silence '{payload.name}' already exists",
                error_code="ALERT_SILENCE_NAME_CONFLICT",
            )
        silence = self.silences.create(self._silence_payload(payload))
        self.db.flush()
        self._audit(
            action=AuditAction.CREATE,
            resource_type="alert_silence",
            resource_id=silence.id,
            summary=f"Created alert silence '{silence.name}'",
        )
        return silence

    def get_silence(self, silence_id: str) -> Any:
        return self.silences.get_by_id_or_raise(silence_id, org_id=self.org_id)

    def list_silences(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        active: bool | None = None,
        search: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if active is not None:
            filters["is_active"] = active
        if search:
            filters["name__icontains"] = search
        return self.silences.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by="priority",
            org_id=self.org_id,
        )

    def update_silence(self, silence_id: str, payload: AlertSilenceUpdate) -> Any:
        silence = self.silences.get_by_id_or_raise(silence_id, org_id=self.org_id)
        patch = self._silence_patch(payload)
        if "name" in patch and patch["name"] != silence.name:
            existing = self.silences.get_one_by(filters={"name": patch["name"]}, org_id=self.org_id)
            if existing is not None and existing.id != silence.id:
                raise ConflictError(
                    f"Alert silence '{patch['name']}' already exists",
                    error_code="ALERT_SILENCE_NAME_CONFLICT",
                )
        if not patch:
            return silence
        starts_at = ensure_utc(patch.get("starts_at", silence.starts_at))
        ends_at = ensure_utc(patch.get("ends_at", silence.ends_at))
        if ends_at <= starts_at:
            raise ValidationError(
                "ends_at must be after starts_at",
                error_code="ALERT_SILENCE_INVALID_WINDOW",
            )
        self.silences.update(silence, patch)
        self.db.flush()
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="alert_silence",
            resource_id=silence.id,
            summary=f"Updated alert silence '{silence.name}'",
        )
        return silence

    def delete_silence(self, silence_id: str) -> None:
        silence = self.silences.get_by_id_or_raise(silence_id, org_id=self.org_id)
        self.silences.delete(silence)
        self.db.flush()
        self._audit(
            action=AuditAction.DELETE,
            resource_type="alert_silence",
            resource_id=silence.id,
            summary=f"Deleted alert silence '{silence.name}'",
        )

    # ── Correlation rules ───────────────────────────────────────────────────

    def create_correlation_rule(self, payload: AlertCorrelationRuleCreate) -> Any:
        existing = self.correlation_rules.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"Correlation rule '{payload.name}' already exists",
                error_code="CORRELATION_RULE_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["match_severities_json"] = [str(s).lower() for s in (data.pop("match_severities", []) or [])]
        data["match_rule_ids_json"] = data.pop("match_rule_ids", []) or []
        data["match_labels_json"] = data.pop("match_labels", {}) or {}
        rule = self.correlation_rules.create(data)
        self._audit(action=AuditAction.CREATE, resource_type="alert_correlation_rule", resource_id=rule.id, summary=f"Created correlation rule '{rule.name}'")
        self.db.flush()
        return rule

    def get_correlation_rule(self, rule_id: str) -> Any:
        return self.correlation_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)

    def list_correlation_rules(self, *, page: int = 1, page_size: int = 50, enabled: bool | None = None, search: str | None = None) -> Any:
        filters: dict[str, Any] = {}
        if enabled is not None:
            filters["enabled"] = enabled
        if search:
            filters["name__icontains"] = search
        return self.correlation_rules.paginate(page=page, page_size=page_size, filters=filters, order_by="priority", org_id=self.org_id)

    def update_correlation_rule(self, rule_id: str, payload: AlertCorrelationRuleUpdate) -> Any:
        rule = self.correlation_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "match_severities" in patch:
            patch["match_severities_json"] = [str(s).lower() for s in (patch.pop("match_severities") or [])]
        if "match_rule_ids" in patch:
            patch["match_rule_ids_json"] = patch.pop("match_rule_ids") or []
        if "match_labels" in patch:
            patch["match_labels_json"] = patch.pop("match_labels") or {}
        if "name" in patch and patch["name"] != rule.name:
            existing = self.correlation_rules.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != rule.id for item in existing):
                raise ConflictError(f"Correlation rule '{patch['name']}' already exists", error_code="CORRELATION_RULE_EXISTS")
        if not patch:
            return rule
        self.correlation_rules.update(rule, patch)
        self._audit(action=AuditAction.UPDATE, resource_type="alert_correlation_rule", resource_id=rule.id, summary=f"Updated correlation rule '{rule.name}'")
        self.db.flush()
        return rule

    def delete_correlation_rule(self, rule_id: str) -> None:
        rule = self.correlation_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        self.correlation_rules.delete(rule)
        self._audit(action=AuditAction.DELETE, resource_type="alert_correlation_rule", resource_id=rule.id, summary=f"Deleted correlation rule '{rule.name}'")
        self.db.flush()

    def _apply_correlation_rules(self, event: Any, decision: EvaluationDecision, rule: Any, observation: Observation) -> None:
        if getattr(event, "incident_id", None):
            return
        corr_rules = self.correlation_rules.list_enabled(org_id=self.org_id)
        for corr in corr_rules:
            if not corr.matches(severity=decision.severity, rule_id=getattr(rule, "id", None), labels=dict(decision.labels or {})):
                continue
            title = corr.render_title({"title": getattr(event, "title", "Alert"), "severity": decision.severity, "rule_name": getattr(rule, "name", "")})
            incident = self.incidents.create({
                "org_id": self.org_id,
                "incident_number": f"INC-{utcnow().year}-{uuid4().hex[:6]}",
                "title": title,
                "description": getattr(event, "message", None),
                "severity": getattr(corr, "incident_severity", "major") or "major",
                "priority": getattr(corr, "incident_priority", "P2") or "P2",
                "status": "open",
                "assigned_to_user_id": getattr(corr, "auto_assign_user_id", None),
                "affected_device_ids_json": [observation.device_id] if observation.device_id else [],
                "tags_json": list(getattr(rule, "tags_json", []) or []),
                "started_at": utcnow(),
            })
            if hasattr(event, "incident_id"):
                event.incident_id = incident.id
                self.events.update(event, {"incident_id": incident.id})
            self.incidents.add_timeline_entry(
                incident.id,
                entry_type="system",
                message=f"Auto-created by correlation rule '{corr.name}'",
                actor_user_id=self.actor_user_id,
                metadata={"alert_id": getattr(event, "id", None), "rule_id": getattr(rule, "id", None)},
                org_id=self.org_id,
                flush=False,
            )
            self._audit(action=AuditAction.CREATE, resource_type="incident", resource_id=incident.id, summary=f"Auto-created incident '{incident.title}' from alert correlation")
            if getattr(corr, "escalation_policy_id", None):
                try:
                    self.execute_escalation_policy(
                        corr.escalation_policy_id,
                        EscalationExecuteRequest(alert_event_id=event.id, incident_id=incident.id, severity=decision.severity, labels=dict(decision.labels or {}), message=getattr(event, "message", None)),
                    )
                except Exception:
                    logger.debug("Escalation trigger from correlation failed", exc_info=True)
            self.db.flush()
            if bool(getattr(corr, "stop_processing", False)):
                break

    # ── Incidents & timelines ───────────────────────────────────────────────

    def create_incident(self, payload: IncidentCreate) -> Any:
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["incident_number"] = f"INC-{utcnow().year}-{uuid4().hex[:6]}"
        data["affected_device_ids_json"] = data.pop("affected_device_ids", []) or []
        data["tags_json"] = data.pop("tags", []) or []
        data["started_at"] = utcnow()
        incident = self.incidents.create(data)
        self.db.flush()
        self._audit(
            action=AuditAction.CREATE,
            resource_type="incident",
            resource_id=incident.id,
            summary=f"Created incident '{incident.title}'",
        )
        return incident

    def get_incident(self, incident_id: str) -> Any:
        return self.incidents.get_by_id_or_raise(incident_id, org_id=self.org_id)

    def list_incidents(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        status: str | None = None,
        priority: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        order_by: str = "-created_at",
    ) -> Any:
        filters: dict[str, Any] = {}
        if status:
            filters["status"] = status
        if priority:
            filters["priority"] = priority
        if severity:
            filters["severity"] = severity
        if search:
            filters["title__icontains"] = search
        return self.incidents.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by=order_by,
            org_id=self.org_id,
        )

    def update_incident(self, incident_id: str, payload: IncidentUpdate) -> Any:
        incident = self.incidents.get_by_id_or_raise(incident_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "affected_device_ids" in patch:
            patch["affected_device_ids_json"] = patch.pop("affected_device_ids") or []
        if "tags" in patch:
            patch["tags_json"] = patch.pop("tags") or []
        if not patch:
            return incident
        self.incidents.update(incident, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="incident",
            resource_id=incident.id,
            summary=f"Updated incident '{incident.title}'",
        )
        self.db.flush()
        return incident

    def assign_incident(self, incident_id: str, payload: IncidentAssignRequest) -> Any:
        incident = self.incidents.assign(
            incident_id,
            payload.user_id,
            actor_user_id=self.actor_user_id,
            org_id=self.org_id,
        )
        self.db.flush()
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="incident",
            resource_id=incident.id,
            summary=f"Assigned incident '{incident.title}' to {payload.user_id}",
        )
        return self.get_incident(incident_id)

    def resolve_incident(self, incident_id: str, payload: IncidentResolveRequest) -> Any:
        incident = self.incidents.get_by_id_or_raise(incident_id, org_id=self.org_id)
        resolved = self.incidents.transition_status(
            incident_id,
            "resolved",
            actor_user_id=self.actor_user_id,
            summary=f"Resolved incident '{incident.title}'",
            org_id=self.org_id,
        )
        if payload.postmortem_markdown is not None:
            self.incidents.update(
                resolved,
                {"postmortem_markdown": payload.postmortem_markdown},
            )
        self.db.flush()
        self._audit(
            action=AuditAction.INCIDENT_RESOLVE,
            resource_type="incident",
            resource_id=incident.id,
            summary=f"Resolved incident '{incident.title}'",
        )
        return self.get_incident(incident_id)

    def get_incident_timeline(self, incident_id: str) -> list[Any]:
        incident = self.incidents.get_by_id_or_raise(incident_id, org_id=self.org_id)
        return self.incidents.list_timeline(incident_id, org_id=self.org_id)

    def incident_stats(self) -> IncidentStatsRead:
        summary = self.incidents.mttr_summary(org_id=self.org_id)
        return IncidentStatsRead(
            incident_count=int(summary.get("incident_count") or 0),
            resolved_count=int(summary.get("resolved_count") or 0),
            mtta_minutes=summary.get("mtta_minutes"),
            mttr_minutes=summary.get("mttr_minutes"),
        )

    # ── Maintenance windows ──────────────────────────────────────────────────

    def create_window(self, payload: MaintenanceWindowCreate) -> Any:
        window = self.windows.create(
            _window_payload(payload, actor_user_id=self.actor_user_id)
        )
        self._audit(
            action=AuditAction.CREATE,
            resource_type="maintenance_window",
            resource_id=window.id,
            summary=f"Created maintenance window '{window.name}'",
        )
        self.db.flush()
        return window

    def update_window(self, window_id: str, payload: MaintenanceWindowUpdate) -> Any:
        window = self.windows.get_by_id_or_raise(window_id, org_id=self.org_id)
        patch = _window_patch(payload)
        if not patch:
            return window
        starts = patch.get("starts_at", window.starts_at)
        ends = patch.get("ends_at", window.ends_at)
        if starts is not None and ends is not None:
            starts_utc = ensure_utc(starts)
            ends_utc = ensure_utc(ends)
            if ends_utc <= starts_utc:
                raise ValidationError(
                    "ends_at must be after starts_at",
                    error_code="INVALID_MAINTENANCE_WINDOW",
                )
        self.windows.update(window, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="maintenance_window",
            resource_id=window.id,
            summary=f"Updated maintenance window '{window.name}'",
        )
        self.db.flush()
        return window

    def delete_window(self, window_id: str) -> None:
        window = self.windows.get_by_id_or_raise(window_id, org_id=self.org_id)
        self.windows.delete(window)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="maintenance_window",
            resource_id=window.id,
            summary=f"Deleted maintenance window '{window.name}'",
        )
        self.db.flush()

    def get_window(self, window_id: str) -> Any:
        return self.windows.get_by_id_or_raise(window_id, org_id=self.org_id)

    # ── Escalation policies ─────────────────────────────────────────────────

    def create_escalation_policy(self, payload: EscalationPolicyCreate) -> Any:
        existing = self.escalations.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"Escalation policy '{payload.name}' already exists",
                error_code="ESCALATION_POLICY_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["steps_json"] = data.pop("steps", [])
        policy = self.escalations.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="escalation_policy",
            resource_id=policy.id,
            summary=f"Created escalation policy '{policy.name}'",
        )
        self.db.flush()
        return policy

    def get_escalation_policy(self, policy_id: str) -> Any:
        return self.escalations.get_by_id_or_raise(policy_id, org_id=self.org_id)

    def list_escalation_policies(
        self, *, page: int = 1, page_size: int = 50, search: str | None = None
    ) -> Any:
        filters: dict[str, Any] = {}
        if search:
            filters["name__icontains"] = search
        return self.escalations.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_escalation_policy(self, policy_id: str, payload: EscalationPolicyUpdate) -> Any:
        policy = self.escalations.get_by_id_or_raise(policy_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "steps" in patch:
            patch["steps_json"] = patch.pop("steps") or []
        if "name" in patch and patch["name"] != policy.name:
            existing = self.escalations.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != policy.id for item in existing):
                raise ConflictError(
                    f"Escalation policy '{patch['name']}' already exists",
                    error_code="ESCALATION_POLICY_EXISTS",
                )
        if not patch:
            return policy
        self.escalations.update(policy, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="escalation_policy",
            resource_id=policy.id,
            summary=f"Updated escalation policy '{policy.name}'",
        )
        self.db.flush()
        return policy

    def delete_escalation_policy(self, policy_id: str) -> None:
        policy = self.escalations.get_by_id_or_raise(policy_id, org_id=self.org_id)
        self.escalations.delete(policy)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="escalation_policy",
            resource_id=policy.id,
            summary=f"Deleted escalation policy '{policy.name}'",
        )
        self.db.flush()

    def list_escalation_executions(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        policy_id: str | None = None,
        alert_event_id: str | None = None,
        incident_id: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if policy_id:
            filters["policy_id"] = policy_id
        if alert_event_id:
            filters["alert_event_id"] = alert_event_id
        if incident_id:
            filters["incident_id"] = incident_id
        return self.escalation_executions.paginate(
            page=page, page_size=page_size, filters=filters, order_by="-created_at", org_id=self.org_id
        )

    def execute_escalation_policy(self, policy_id: str, payload: EscalationExecuteRequest) -> Any:
        policy = self.escalations.get_by_id_or_raise(policy_id, org_id=self.org_id)
        steps = list(getattr(policy, "steps_json", []) or [])
        if not steps:
            raise ValidationError("Escalation policy has no steps")

        alert_event = None
        incident = None
        if payload.alert_event_id:
            alert_event = self.events.get_by_id_or_raise(payload.alert_event_id, org_id=self.org_id)
        if payload.incident_id:
            incident = self.incidents.get_by_id_or_raise(payload.incident_id, org_id=self.org_id)
        if alert_event is not None and incident is None and getattr(alert_event, "incident_id", None):
            try:
                incident = self.incidents.get_by_id_or_raise(alert_event.incident_id, org_id=self.org_id)
            except Exception:
                incident = None

        severity = payload.severity.value if payload.severity else getattr(alert_event, "severity", None)
        labels = dict(getattr(alert_event, "labels_json", {}) or {})
        labels.update(dict(payload.labels or {}))
        base_message = payload.message or getattr(alert_event, "message", None) or f"Escalation for policy {policy.name}"

        execution = self.escalation_executions.create(
            {
                "org_id": self.org_id,
                "policy_id": policy.id,
                "alert_event_id": payload.alert_event_id,
                "incident_id": payload.incident_id,
                "status": "running",
                "current_step": 0,
                "total_steps": len(steps),
                "cycle": 1,
                "next_due_at": utcnow(),
                "execution_log_json": [],
            }
        )

        for idx, step in enumerate(steps, start=1):
            channel_ids = []
            targets = step.get("targets") or []
            for t in targets:
                if isinstance(t, dict) and t.get("target_type") == "channel" and t.get("target_id"):
                    cid = str(t["target_id"])
                    if cid not in channel_ids:
                        channel_ids.append(cid)
            dispatch_result = self.dispatch_notification(
                NotificationDispatchRequest(
                    channel_ids=channel_ids,
                    alert_event_id=payload.alert_event_id,
                    incident_id=payload.incident_id,
                    severity=payload.severity,
                    title=f"Escalation: {policy.name} step {idx}",
                    message=f"[Step {idx}/{len(steps)}] {base_message}",
                    labels=labels,
                    context={"escalation_policy_id": policy.id, "escalation_step": idx},
                )
            )
            execution.append_log(
                {
                    "step_order": idx,
                    "delay_minutes": step.get("delay_minutes", 0),
                    "channel_ids": channel_ids,
                    "dispatch_count": len(dispatch_result),
                    "dispatched_at": utcnow().isoformat(),
                }
            )
            execution.current_step = idx
            execution.last_executed_at = utcnow()

        execution.status = "completed"
        execution.next_due_at = None
        if incident is not None and getattr(incident, "status", None) == "open":
            try:
                self.incidents.update(incident, {"status": "investigating"})
                incident.add_timeline_entry(
                    entry_type="escalation",
                    message=f"Escalation policy '{policy.name}' executed",
                    actor=self.actor_label,
                )
            except Exception:
                logger.debug("Failed to update incident during escalation", exc_info=True)

        self._audit(
            action=AuditAction.UPDATE,
            resource_type="escalation_execution",
            resource_id=execution.id,
            summary=f"Executed escalation policy '{policy.name}'",
            details={"steps": len(steps), "policy_id": policy.id},
        )
        self.db.flush()
        return execution

    # ── On-call schedules ───────────────────────────────────────────────────

    def create_oncall_schedule(self, payload: OnCallScheduleCreate) -> Any:
        existing = self.oncall.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"On-call schedule '{payload.name}' already exists",
                error_code="ONCALL_SCHEDULE_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["participants_json"] = data.pop("participants", [])
        schedule = self.oncall.create(data)
        if schedule.participants_json and not schedule.current_oncall_user_id:
            candidate = schedule.resolve_oncall_for_timestamp(at=utcnow())
            if candidate:
                from app.models.identity import User
                exists = self.db.get(User, candidate)
                if exists is not None:
                    schedule.current_oncall_user_id = candidate
                    self.db.flush()
        self._audit(
            action=AuditAction.CREATE,
            resource_type="oncall_schedule",
            resource_id=schedule.id,
            summary=f"Created on-call schedule '{schedule.name}'",
        )
        self.db.flush()
        return schedule

    def get_oncall_schedule(self, schedule_id: str) -> Any:
        return self.oncall.get_by_id_or_raise(schedule_id, org_id=self.org_id)

    def list_oncall_schedules(
        self, *, page: int = 1, page_size: int = 50, search: str | None = None
    ) -> Any:
        filters: dict[str, Any] = {}
        if search:
            filters["name__icontains"] = search
        return self.oncall.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_oncall_schedule(self, schedule_id: str, payload: OnCallScheduleUpdate) -> Any:
        schedule = self.oncall.get_by_id_or_raise(schedule_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "participants" in patch:
            patch["participants_json"] = patch.pop("participants") or []
        if "name" in patch and patch["name"] != schedule.name:
            existing = self.oncall.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != schedule.id for item in existing):
                raise ConflictError(
                    f"On-call schedule '{patch['name']}' already exists",
                    error_code="ONCALL_SCHEDULE_EXISTS",
                )
        if not patch:
            return schedule
        self.oncall.update(schedule, patch)
        if schedule.participants_json and schedule.current_oncall_user_id not in schedule.participants_json:
            candidate = schedule.resolve_oncall_for_timestamp(at=utcnow())
            schedule.current_oncall_user_id = None
            if candidate:
                from app.models.identity import User
                exists = self.db.get(User, candidate)
                if exists is not None:
                    schedule.current_oncall_user_id = candidate
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="oncall_schedule",
            resource_id=schedule.id,
            summary=f"Updated on-call schedule '{schedule.name}'",
        )
        self.db.flush()
        return schedule

    def delete_oncall_schedule(self, schedule_id: str) -> None:
        schedule = self.oncall.get_by_id_or_raise(schedule_id, org_id=self.org_id)
        self.oncall.delete(schedule)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="oncall_schedule",
            resource_id=schedule.id,
            summary=f"Deleted on-call schedule '{schedule.name}'",
        )
        self.db.flush()

    # ── Notification channels ───────────────────────────────────────────────

    @staticmethod
    def _redact_config(config: Mapping[str, Any] | None) -> dict[str, Any]:
        redacted: dict[str, Any] = {}
        sensitive = ("token", "secret", "password", "key", "credential", "api_key", "webhook")
        for k, v in dict(config or {}).items():
            key = str(k)
            if any(s in key.lower() for s in sensitive):
                redacted[key] = "***REDACTED***"
            elif isinstance(v, dict):
                redacted[key] = AlertingService._redact_config(v)
            else:
                redacted[key] = v
        return redacted

    def _serialize_channel(self, channel: Any) -> dict[str, Any]:
        config: dict[str, Any] = {}
        raw = getattr(channel, "encrypted_config", None)
        if isinstance(raw, dict):
            config = raw
        elif isinstance(raw, str) and raw.strip():
            try:
                import json as _json

                parsed = _json.loads(raw)
                if isinstance(parsed, dict):
                    config = parsed
            except Exception:
                config = {}
        data = channel.to_dict() if hasattr(channel, "to_dict") else {}
        data["config_redacted"] = self._redact_config(config)
        data["severity_filter"] = list(getattr(channel, "severity_filter_json", []) or [])
        return data

    def create_notification_channel(self, payload: NotificationChannelCreate) -> Any:
        existing = self.channels.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"Notification channel '{payload.name}' already exists",
                error_code="NOTIFICATION_CHANNEL_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        config = data.pop("config", {}) or {}
        severity_filter = data.pop("severity_filter", []) or []
        data["severity_filter_json"] = [str(s).lower() for s in severity_filter]
        import json as _json

        data["encrypted_config"] = _json.dumps(config, separators=(",", ":"))
        channel = self.channels.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="notification_channel",
            resource_id=channel.id,
            summary=f"Created notification channel '{channel.name}'",
        )
        self.db.flush()
        return channel

    def get_notification_channel(self, channel_id: str) -> Any:
        return self.channels.get_by_id_or_raise(channel_id, org_id=self.org_id)

    def list_notification_channels(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        enabled: bool | None = None,
        search: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if enabled is not None:
            filters["enabled"] = enabled
        if search:
            filters["name__icontains"] = search
        return self.channels.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_notification_channel(self, channel_id: str, payload: NotificationChannelUpdate) -> Any:
        channel = self.channels.get_by_id_or_raise(channel_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "config" in patch:
            import json as _json

            patch["encrypted_config"] = _json.dumps(patch.pop("config") or {}, separators=(",", ":"))
        if "severity_filter" in patch:
            patch["severity_filter_json"] = [str(s).lower() for s in (patch.pop("severity_filter") or [])]
        if "name" in patch and patch["name"] != channel.name:
            existing = self.channels.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != channel.id for item in existing):
                raise ConflictError(
                    f"Notification channel '{patch['name']}' already exists",
                    error_code="NOTIFICATION_CHANNEL_EXISTS",
                )
        if not patch:
            return channel
        self.channels.update(channel, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="notification_channel",
            resource_id=channel.id,
            summary=f"Updated notification channel '{channel.name}'",
        )
        self.db.flush()
        return channel

    def delete_notification_channel(self, channel_id: str) -> None:
        channel = self.channels.get_by_id_or_raise(channel_id, org_id=self.org_id)
        self.channels.delete(channel)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="notification_channel",
            resource_id=channel.id,
            summary=f"Deleted notification channel '{channel.name}'",
        )
        self.db.flush()

    def test_notification_channel(self, channel_id: str) -> dict[str, Any]:
        channel = self.channels.get_by_id_or_raise(channel_id, org_id=self.org_id)
        now = utcnow()
        cfg = _channel_config(getattr(channel, "encrypted_config", None))
        channel_type = str(getattr(channel, "channel_type", "webhook") or "webhook").lower()
        if _has_real_config(channel_type, cfg) and not cfg.get("simulate_failure"):
            outcome = self.notifier.dispatch(
                channel,
                title="NetPulse test notification",
                message=f"Test dispatch for {channel_type} channel '{channel.name}'.",
                severity="info",
                event_id=f"test-{channel.id}",
            )
            ok = outcome.status == "sent"
            channel.record_test_result(ok=ok, status_label=outcome.status)
            self.db.flush()
            return {
                "channel_id": channel.id,
                "channel_type": channel.channel_type,
                "success": ok,
                "status": outcome.status,
                "message": (
                    f"Test dispatch delivered via {channel.channel_type} channel '{channel.name}'."
                    if ok
                    else f"Test dispatch failed: {outcome.error}"
                ),
                "tested_at": now,
            }
        channel.record_test_result(ok=True, status_label="ok")
        self.db.flush()
        return {
            "channel_id": channel.id,
            "channel_type": channel.channel_type,
            "success": True,
            "status": "ok",
            "message": f"Test dispatch simulated for {channel.channel_type} channel '{channel.name}'.",
            "tested_at": now,
        }

    # ── Notification templates ──────────────────────────────────────────────

    def create_notification_template(self, payload: NotificationTemplateCreate) -> Any:
        existing = self.templates.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"Notification template '{payload.name}' already exists",
                error_code="NOTIFICATION_TEMPLATE_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["metadata_json"] = data.pop("metadata", {}) or {}
        template = self.templates.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="notification_template",
            resource_id=template.id,
            summary=f"Created notification template '{template.name}'",
        )
        self.db.flush()
        return template

    def get_notification_template(self, template_id: str) -> Any:
        return self.templates.get_by_id_or_raise(template_id, org_id=self.org_id)

    def list_notification_templates(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        template_type: str | None = None,
        enabled: bool | None = None,
        search: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if template_type:
            filters["template_type"] = template_type
        if enabled is not None:
            filters["enabled"] = enabled
        if search:
            filters["name__icontains"] = search
        return self.templates.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_notification_template(self, template_id: str, payload: NotificationTemplateUpdate) -> Any:
        template = self.templates.get_by_id_or_raise(template_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "metadata" in patch:
            patch["metadata_json"] = patch.pop("metadata") or {}
        if "name" in patch and patch["name"] != template.name:
            existing = self.templates.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != template.id for item in existing):
                raise ConflictError(
                    f"Notification template '{patch['name']}' already exists",
                    error_code="NOTIFICATION_TEMPLATE_EXISTS",
                )
        if not patch:
            return template
        self.templates.update(template, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="notification_template",
            resource_id=template.id,
            summary=f"Updated notification template '{template.name}'",
        )
        self.db.flush()
        return template

    def delete_notification_template(self, template_id: str) -> None:
        template = self.templates.get_by_id_or_raise(template_id, org_id=self.org_id)
        self.templates.delete(template)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="notification_template",
            resource_id=template.id,
            summary=f"Deleted notification template '{template.name}'",
        )
        self.db.flush()

    # ── Routing rules ───────────────────────────────────────────────────────

    def create_notification_routing_rule(self, payload: NotificationRoutingRuleCreate) -> Any:
        existing = self.routing_rules.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(
                f"Notification routing rule '{payload.name}' already exists",
                error_code="NOTIFICATION_ROUTING_RULE_EXISTS",
            )
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["severities_json"] = [str(s).lower() for s in (data.pop("severities", []) or [])]
        data["tag_match_json"] = data.pop("tag_match", {}) or {}
        data["channel_ids_json"] = data.pop("channel_ids", []) or []
        rule = self.routing_rules.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="notification_routing_rule",
            resource_id=rule.id,
            summary=f"Created notification routing rule '{rule.name}'",
        )
        self.db.flush()
        return rule

    def get_notification_routing_rule(self, rule_id: str) -> Any:
        return self.routing_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)

    def list_notification_routing_rules(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        enabled: bool | None = None,
        search: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if enabled is not None:
            filters["enabled"] = enabled
        if search:
            filters["name__icontains"] = search
        return self.routing_rules.paginate(
            page=page, page_size=page_size, filters=filters, order_by="priority", org_id=self.org_id
        )

    def update_notification_routing_rule(self, rule_id: str, payload: NotificationRoutingRuleUpdate) -> Any:
        rule = self.routing_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "severities" in patch:
            patch["severities_json"] = [str(s).lower() for s in (patch.pop("severities") or [])]
        if "tag_match" in patch:
            patch["tag_match_json"] = patch.pop("tag_match") or {}
        if "channel_ids" in patch:
            patch["channel_ids_json"] = patch.pop("channel_ids") or []
        if "name" in patch and patch["name"] != rule.name:
            existing = self.routing_rules.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != rule.id for item in existing):
                raise ConflictError(
                    f"Notification routing rule '{patch['name']}' already exists",
                    error_code="NOTIFICATION_ROUTING_RULE_EXISTS",
                )
        if not patch:
            return rule
        self.routing_rules.update(rule, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="notification_routing_rule",
            resource_id=rule.id,
            summary=f"Updated notification routing rule '{rule.name}'",
        )
        self.db.flush()
        return rule

    def delete_notification_routing_rule(self, rule_id: str) -> None:
        rule = self.routing_rules.get_by_id_or_raise(rule_id, org_id=self.org_id)
        self.routing_rules.delete(rule)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="notification_routing_rule",
            resource_id=rule.id,
            summary=f"Deleted notification routing rule '{rule.name}'",
        )
        self.db.flush()

    def resolve_notification_routing(
        self,
        *,
        severity: str | None,
        labels: Mapping[str, Any] | None,
    ) -> tuple[list[str], str | None, list[str]]:
        rules = self.routing_rules.list_enabled(org_id=self.org_id)
        selected_channels: list[str] = []
        selected_template: str | None = None
        matched_rule_ids: list[str] = []
        for rule in rules:
            if not rule.matches(severity=severity, labels=labels):
                continue
            matched_rule_ids.append(rule.id)
            for cid in list(getattr(rule, "channel_ids_json", []) or []):
                if cid not in selected_channels:
                    selected_channels.append(cid)
            if getattr(rule, "template_id", None):
                selected_template = rule.template_id
            if bool(getattr(rule, "stop_processing", False)):
                break
        return selected_channels, selected_template, matched_rule_ids

    # ── Deliveries / dead letters / dispatch ────────────────────────────────

    def list_notification_deliveries(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        status: str | None = None,
        channel_id: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if status:
            filters["status"] = status
        if channel_id:
            filters["channel_id"] = channel_id
        return self.deliveries.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by="-created_at",
            org_id=self.org_id,
        )

    def list_notification_dead_letters(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        channel_id: str | None = None,
        unreplayed_only: bool = False,
    ) -> Any:
        filters: dict[str, Any] = {}
        if channel_id:
            filters["channel_id"] = channel_id
        if unreplayed_only:
            filters["replayed_at__is_null"] = True
        return self.dead_letters.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by="-created_at",
            org_id=self.org_id,
        )

    def replay_notification_dead_letter(self, dead_letter_id: str) -> dict[str, Any]:
        dead = self.dead_letters.get_by_id_or_raise(dead_letter_id, org_id=self.org_id)
        if getattr(dead, "replayed_at", None) is not None:
            raise ConflictError("Dead letter already replayed", error_code="DEAD_LETTER_REPLAYED")
        channel_id = getattr(dead, "channel_id", None)
        if not channel_id:
            raise ValidationError("Dead letter has no channel_id to replay")
        payload = dict(getattr(dead, "payload_json", {}) or {})
        req = NotificationDispatchRequest(
            channel_ids=[str(channel_id)],
            alert_event_id=getattr(dead, "alert_event_id", None),
            incident_id=getattr(dead, "incident_id", None),
            title=str(payload.get("title") or "NetPulse replay"),
            message=str(payload.get("message") or "Replayed notification"),
            labels=dict(payload.get("labels") or {}),
            context=dict(payload.get("context") or {}),
        )
        results = self.dispatch_notification(req)
        dead.replayed_at = utcnow()
        self.db.flush()
        return {"dead_letter_id": dead.id, "replayed_at": dead.replayed_at, "results": results}

    def dispatch_notification(self, payload: NotificationDispatchRequest) -> list[dict[str, Any]]:
        selected_channel_ids = list(payload.channel_ids or [])
        selected_template_id = payload.template_id
        matched_rule_ids: list[str] = []
        if not selected_channel_ids:
            routed_channels, routed_template_id, matched_rule_ids = self.resolve_notification_routing(
                severity=payload.severity.value if payload.severity else None,
                labels=dict(payload.labels or {}),
            )
            selected_channel_ids = routed_channels
            if selected_template_id is None:
                selected_template_id = routed_template_id

        template = None
        if selected_template_id:
            template = self.templates.get_by_id_or_raise(selected_template_id, org_id=self.org_id)
            if not getattr(template, "enabled", True):
                raise ValidationError("Notification template is disabled")

        context = {
            "title": payload.title,
            "message": payload.message,
            "severity": payload.severity.value if payload.severity else "",
            "alert_event_id": payload.alert_event_id or "",
            "incident_id": payload.incident_id or "",
            **dict(payload.labels or {}),
            **dict(payload.context or {}),
        }
        rendered_title = payload.title
        rendered_message = payload.message
        if template is not None:
            rendered = template.render(context)
            rendered_title = rendered.get("subject") or rendered_title
            rendered_message = rendered.get("body") or rendered_message

        channels = []
        if selected_channel_ids:
            for cid in selected_channel_ids:
                channels.append(self.channels.get_by_id_or_raise(cid, org_id=self.org_id))
        else:
            channels = self.channels.list_enabled(org_id=self.org_id)
            if payload.severity:
                channels = [c for c in channels if c.accepts_severity(payload.severity.value)]

        results: list[dict[str, Any]] = []
        for channel in channels:
            cfg = _channel_config(getattr(channel, "encrypted_config", None))
            should_fail = bool(cfg.get("simulate_failure"))
            channel_type = str(getattr(channel, "channel_type", "webhook") or "webhook").lower()

            outcome: dict[str, Any]
            if should_fail:
                outcome = {
                    "status": "failed",
                    "attempts": 1,
                    "response_code": 500,
                    "error": "Simulated channel failure",
                }
            elif _has_real_config(channel_type, cfg):
                dispatched = self.notifier.dispatch(
                    channel,
                    title=rendered_title,
                    message=rendered_message,
                    severity=payload.severity.value if payload.severity else "info",
                    labels=dict(payload.labels or {}),
                    context=dict(payload.context or {}),
                    event_id=payload.alert_event_id,
                )
                outcome = dispatched.to_dict()
            else:
                outcome = {
                    "status": "sent",
                    "attempts": 1,
                    "response_code": 200,
                    "error": None,
                }

            failed = outcome["status"] != "sent"
            delivery = self.deliveries.create(
                {
                    "org_id": self.org_id,
                    "channel_id": channel.id,
                    "alert_event_id": payload.alert_event_id,
                    "incident_id": payload.incident_id,
                    "status": outcome["status"],
                    "attempts": outcome["attempts"],
                    "response_code": outcome["response_code"],
                    "error_message": outcome["error"],
                    "sent_at": None if failed else utcnow(),
                }
            )
            dead_letter_id = None
            error = outcome["error"]
            if failed:
                dead = self.dead_letters.create(
                    {
                        "org_id": self.org_id,
                        "delivery_id": delivery.id,
                        "channel_id": channel.id,
                        "alert_event_id": payload.alert_event_id,
                        "incident_id": payload.incident_id,
                        "reason": "delivery_failed",
                        "error_message": error,
                        "payload_json": {
                            "title": rendered_title,
                            "message": rendered_message,
                            "labels": dict(payload.labels or {}),
                            "context": dict(payload.context or {}),
                            "template_id": selected_template_id,
                            "matched_routing_rule_ids": matched_rule_ids,
                        },
                    }
                )
                dead_letter_id = dead.id
            results.append(
                {
                    "delivery_id": delivery.id,
                    "channel_id": channel.id,
                    "status": outcome["status"],
                    "attempts": outcome["attempts"],
                    "dead_letter_id": dead_letter_id,
                    "error": error,
                }
            )
        self.db.flush()
        return results

    # ── SLOs ────────────────────────────────────────────────────────────────

    def create_slo(self, payload: SloDefinitionCreate) -> Any:
        existing = self.slos.list(filters={"name": payload.name}, org_id=self.org_id)
        if existing:
            raise ConflictError(f"SLO '{payload.name}' already exists", error_code="SLO_EXISTS")
        data = payload.model_dump(mode="json")
        data["org_id"] = self.org_id
        data["scope_filter_json"] = data.pop("scope_filter", {})
        slo = self.slos.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="slo_definition",
            resource_id=slo.id,
            summary=f"Created SLO '{slo.name}'",
        )
        self.db.flush()
        return slo

    def get_slo(self, slo_id: str) -> Any:
        return self.slos.get_by_id_or_raise(slo_id, org_id=self.org_id)

    def list_slos(self, *, page: int = 1, page_size: int = 50, search: str | None = None) -> Any:
        filters: dict[str, Any] = {}
        if search:
            filters["name__icontains"] = search
        return self.slos.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_slo(self, slo_id: str, payload: SloDefinitionUpdate) -> Any:
        slo = self.slos.get_by_id_or_raise(slo_id, org_id=self.org_id)
        patch = payload.model_dump(mode="json", exclude_unset=True)
        if "scope_filter" in patch:
            patch["scope_filter_json"] = patch.pop("scope_filter") or {}
        if "name" in patch and patch["name"] != slo.name:
            existing = self.slos.list(filters={"name": patch["name"]}, org_id=self.org_id)
            if any(item.id != slo.id for item in existing):
                raise ConflictError(f"SLO '{patch['name']}' already exists", error_code="SLO_EXISTS")
        if not patch:
            return slo
        self.slos.update(slo, patch)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="slo_definition",
            resource_id=slo.id,
            summary=f"Updated SLO '{slo.name}'",
        )
        self.db.flush()
        return slo

    def delete_slo(self, slo_id: str) -> None:
        slo = self.slos.get_by_id_or_raise(slo_id, org_id=self.org_id)
        self.slos.delete(slo)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="slo_definition",
            resource_id=slo.id,
            summary=f"Deleted SLO '{slo.name}'",
        )
        self.db.flush()

    def record_slo_observation(self, slo_id: str, payload: SloObservation) -> Any:
        slo = self.slos.get_by_id_or_raise(slo_id, org_id=self.org_id)
        slo.update_sli(payload.sli_pct)
        self.db.flush()
        return slo

    def slo_burn_rate_report(self, slo_id: str) -> dict[str, Any]:
        slo = self.slos.get_by_id_or_raise(slo_id, org_id=self.org_id)
        return {
            "slo_id": slo.id,
            "slo_name": slo.name,
            "target_pct": float(slo.target_pct),
            "window_days": int(slo.window_days),
            "current_sli_pct": slo.current_sli_pct,
            "error_budget_remaining_pct": slo.error_budget_remaining_pct,
            "burn_rate": slo.burn_rate,
            "status": slo.status,
            "error_budget_minutes": float(slo.error_budget_minutes),
            "generated_at": utcnow(),
        }

    def list_windows(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        active: bool | None = None,
        search: str | None = None,
        order_by: str = "starts_at",
    ) -> Any:
        filters: dict[str, Any] = {}
        if active is not None:
            filters["is_active"] = active
        if search:
            filters["name__icontains"] = search
        return self.windows.paginate(
            page=page,
            page_size=page_size,
            filters=filters,
            order_by=order_by,
            org_id=self.org_id,
        )

    def active_windows(self, *, at: datetime | None = None) -> list[Any]:
        return self.windows.list_active(at=at, org_id=self.org_id)

    def upcoming_windows(self, *, within_days: int = 14) -> list[Any]:
        return self.windows.list_upcoming(within_days=within_days, org_id=self.org_id)

    def find_active_suppressor(
        self,
        *,
        device_id: str | None = None,
        site_id: str | None = None,
        tags: Iterable[str] | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        labels: Mapping[str, Any] | None = None,
        at: datetime | None = None,
    ) -> tuple[str, Any] | None:
        for silence in self.silences.list_active(at=at, org_id=self.org_id):
            if silence.matches(
                severity=severity,
                rule_id=rule_id,
                device_id=device_id,
                site_id=site_id,
                labels=labels,
                at=at,
            ):
                return ("alert_silence", silence)
        window = self.find_active_window(
            device_id=device_id,
            site_id=site_id,
            tags=tags,
            at=at,
        )
        if window is not None:
            return ("maintenance_window", window)
        return None

    def find_active_window(
        self,
        *,
        device_id: str | None = None,
        site_id: str | None = None,
        tags: Iterable[str] | None = None,
        at: datetime | None = None,
    ) -> Any | None:
        for window in self.windows.list_active(at=at, org_id=self.org_id):
            if not bool(getattr(window, "suppress_alerts", True)):
                continue
            if window.covers_target(
                device_id=device_id,
                site_id=site_id,
                tags=list(tags or []),
            ):
                return window
        return None


__all__ = ["AlertingService"]
