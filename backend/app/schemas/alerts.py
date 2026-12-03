"""API contracts for alert rules, alert events, and maintenance windows.

These schemas are aligned with the alerting ORM models in
:mod:`app.models.alerting`. They intentionally expose API-friendly names
(``scope_filter`` and ``tags``) while reading the persisted ``*_json`` columns.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import AliasChoices, Field, model_validator

from app.schemas.common import BaseSchema, UTCDatetime


class AlertSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    EMERGENCY = "emergency"


class AlertRuleType(str, Enum):
    THRESHOLD = "threshold"
    ANOMALY = "anomaly"
    COMPOSITE = "composite"
    AVAILABILITY = "availability"
    SYSLOG = "syslog"
    BGP = "bgp"
    SLO_BURN = "slo_burn"


class AlertOperator(str, Enum):
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EQ = "eq"
    NEQ = "neq"


class AlertStatus(str, Enum):
    FIRING = "firing"
    ACKNOWLEDGED = "acknowledged"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    IDENTIFIED = "identified"
    MONITORING = "monitoring"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentPriority(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class IncidentTimelineEntryType(str, Enum):
    COMMENT = "comment"
    STATUS_CHANGE = "status_change"
    SEVERITY_CHANGE = "severity_change"
    ASSIGNMENT = "assignment"
    ALERT_LINKED = "alert_linked"
    PLAYBOOK_RUN = "playbook_run"
    COMMUNICATION = "communication"
    MITIGATION = "mitigation"
    POSTMORTEM = "postmortem"


THRESHOLD_RULE_TYPES = frozenset(
    {
        AlertRuleType.THRESHOLD,
        AlertRuleType.AVAILABILITY,
        AlertRuleType.SYSLOG,
        AlertRuleType.BGP,
        AlertRuleType.SLO_BURN,
    }
)


class AlertRuleCreate(BaseSchema):
    """Create an alert rule."""

    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    rule_type: AlertRuleType = AlertRuleType.THRESHOLD
    metric_name: str = Field(..., min_length=1, max_length=120)
    scope_filter: dict[str, Any] = Field(default_factory=dict)
    operator: AlertOperator = AlertOperator.GT
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    evaluation_window_seconds: int = Field(default=300, ge=10, le=86_400)
    consecutive_breaches: int = Field(default=1, ge=1, le=100)
    anomaly_sensitivity: float | None = Field(default=None, gt=0, le=20)
    composite_expression: str | None = Field(default=None, max_length=2000)
    severity: AlertSeverity = AlertSeverity.WARNING
    cooldown_seconds: int = Field(default=300, ge=0, le=86_400)
    auto_resolve: bool = True
    enabled: bool = True
    tags: list[str] = Field(default_factory=list, max_length=50)
    runbook_url: str | None = Field(default=None, max_length=512)
    escalation_policy_id: str | None = None

    @model_validator(mode="after")
    def _validate_rule(self) -> Self:
        if self.rule_type in THRESHOLD_RULE_TYPES:
            if self.warning_threshold is None and self.critical_threshold is None:
                raise ValueError(
                    f"{self.rule_type.value} rules require a warning or critical threshold"
                )
        if self.rule_type == AlertRuleType.COMPOSITE and not (self.composite_expression or "").strip():
            raise ValueError("composite rules require composite_expression")
        if self.rule_type == AlertRuleType.ANOMALY and self.anomaly_sensitivity is None:
            self.anomaly_sensitivity = 3.0
        if self.critical_threshold is not None and self.warning_threshold is not None:
            if self.operator in {AlertOperator.GT, AlertOperator.GTE}:
                if self.critical_threshold < self.warning_threshold:
                    raise ValueError("critical_threshold must be >= warning_threshold for gt/gte rules")
            if self.operator in {AlertOperator.LT, AlertOperator.LTE}:
                if self.critical_threshold > self.warning_threshold:
                    raise ValueError("critical_threshold must be <= warning_threshold for lt/lte rules")
        return self


class AlertRuleUpdate(BaseSchema):
    """Partially update an alert rule."""

    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    rule_type: AlertRuleType | None = None
    metric_name: str | None = Field(default=None, min_length=1, max_length=120)
    scope_filter: dict[str, Any] | None = None
    operator: AlertOperator | None = None
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    evaluation_window_seconds: int | None = Field(default=None, ge=10, le=86_400)
    consecutive_breaches: int | None = Field(default=None, ge=1, le=100)
    anomaly_sensitivity: float | None = Field(default=None, gt=0, le=20)
    composite_expression: str | None = Field(default=None, max_length=2000)
    severity: AlertSeverity | None = None
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86_400)
    auto_resolve: bool | None = None
    enabled: bool | None = None
    tags: list[str] | None = Field(default=None, max_length=50)
    runbook_url: str | None = Field(default=None, max_length=512)
    escalation_policy_id: str | None = None


class AlertRuleRead(BaseSchema):
    """Persisted alert rule."""

    id: str
    org_id: str
    name: str
    description: str | None = None
    rule_type: str
    metric_name: str
    scope_filter: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("scope_filter", "scope_filter_json"),
    )
    operator: str
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    evaluation_window_seconds: int
    consecutive_breaches: int
    anomaly_sensitivity: float | None = None
    composite_expression: str | None = None
    severity: str
    cooldown_seconds: int
    auto_resolve: bool
    enabled: bool
    tags: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("tags", "tags_json"),
    )
    runbook_url: str | None = None
    escalation_policy_id: str | None = None
    created_at: UTCDatetime
    updated_at: UTCDatetime


class AlertRulePage(BaseSchema):
    items: list[AlertRuleRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class AlertRuleTestRequest(BaseSchema):
    value: float
    history: list[float] = Field(default_factory=list, max_length=5000)
    metric_name: str | None = None
    context_metrics: dict[str, float] = Field(default_factory=dict)
    device_id: str | None = None
    site_id: str | None = None
    tags: list[str] = Field(default_factory=list)
    labels: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime | None = None


class EvaluationDecisionRead(BaseSchema):
    rule_id: str
    rule_name: str
    fingerprint: str
    status: str
    severity: str
    metric_name: str
    value: float
    threshold: float | None = None
    message: str
    device_id: str | None = None
    labels: dict[str, Any] = Field(default_factory=dict)
    triggered: bool = False
    should_notify: bool = False
    should_auto_resolve: bool = False
    suppressed: bool = False
    consecutive_breaches: int = 0
    anomaly_score: float | None = None
    evaluated_at: UTCDatetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class AlertObservation(BaseSchema):
    metric_name: str = Field(..., min_length=1, max_length=120)
    value: float
    timestamp: datetime | None = None
    device_id: str | None = None
    site_id: str | None = None
    tags: list[str] = Field(default_factory=list, max_length=50)
    labels: dict[str, Any] = Field(default_factory=dict)
    history: list[float] = Field(default_factory=list, max_length=5000)
    context_metrics: dict[str, float] = Field(default_factory=dict)
    available: bool = True


class AlertEvaluationRequest(BaseSchema):
    observations: list[AlertObservation] = Field(..., min_length=1, max_length=1000)
    rule_ids: list[str] = Field(default_factory=list, max_length=500)
    persist: bool = True


class AlertEvaluationResponse(BaseSchema):
    evaluated: int
    firing: int
    recovered: int
    suppressed: int
    errors: int
    decisions: list[EvaluationDecisionRead]


class AlertEventRead(BaseSchema):
    id: str
    org_id: str
    rule_id: str
    device_id: str | None = None
    fingerprint: str
    status: str
    severity: str
    title: str
    message: str
    metric_name: str | None = None
    metric_value: float | None = None
    threshold_value: float | None = None
    labels: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("labels", "labels_json"),
    )
    triggered_at: UTCDatetime
    acknowledged_at: UTCDatetime | None = None
    acknowledged_by: str | None = None
    resolved_at: UTCDatetime | None = None
    duration_seconds: float = 0.0
    suppressed_by_maintenance_id: str | None = None
    suppressed_by_silence_id: str | None = None
    incident_id: str | None = None
    created_at: UTCDatetime


class AlertEventPage(BaseSchema):
    items: list[AlertEventRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class AlertAcknowledgeRequest(BaseSchema):
    comment: str | None = Field(default=None, max_length=2000)


class AlertResolveRequest(BaseSchema):
    comment: str | None = Field(default=None, max_length=2000)
    auto_resolved: bool = False


class AlertSuppressRequest(BaseSchema):
    maintenance_window_id: str | None = None
    silence_id: str | None = None
    reason: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _validate_target(self) -> Self:
        if bool(self.maintenance_window_id) == bool(self.silence_id):
            raise ValueError("Provide exactly one of maintenance_window_id or silence_id")
        return self


class AlertStatsRead(BaseSchema):
    total: int
    active: int
    firing: int
    acknowledged: int
    suppressed: int
    resolved: int
    by_severity: dict[str, int]
    by_status: dict[str, int]


class MaintenanceWindowCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    scope_device_ids: list[str] = Field(default_factory=list, max_length=500)
    scope_site_ids: list[str] = Field(default_factory=list, max_length=500)
    scope_tags: list[str] = Field(default_factory=list, max_length=100)
    starts_at: datetime
    ends_at: datetime
    suppress_alerts: bool = True
    is_active: bool = True

    @model_validator(mode="after")
    def _validate_window(self) -> Self:
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        return self


class MaintenanceWindowUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    scope_device_ids: list[str] | None = Field(default=None, max_length=500)
    scope_site_ids: list[str] | None = Field(default=None, max_length=500)
    scope_tags: list[str] | None = Field(default=None, max_length=100)
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    suppress_alerts: bool | None = None
    is_active: bool | None = None


class MaintenanceWindowRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    scope_device_ids: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("scope_device_ids", "scope_device_ids_json"),
    )
    scope_site_ids: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("scope_site_ids", "scope_site_ids_json"),
    )
    scope_tags: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("scope_tags", "scope_tags_json"),
    )
    starts_at: UTCDatetime
    ends_at: UTCDatetime
    duration_minutes: float = 0.0
    suppress_alerts: bool
    created_by_user_id: str | None = None
    is_active: bool
    is_in_effect: bool = False
    created_at: UTCDatetime


class MaintenanceWindowPage(BaseSchema):
    items: list[MaintenanceWindowRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class IncidentCreate(BaseSchema):
    title: str = Field(..., min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=10_000)
    status: IncidentStatus = IncidentStatus.OPEN
    priority: IncidentPriority = IncidentPriority.P2
    severity: AlertSeverity = AlertSeverity.CRITICAL
    root_cause_device_id: str | None = None
    assigned_to_user_id: str | None = None
    escalation_policy_id: str | None = None
    affected_device_ids: list[str] = Field(default_factory=list, max_length=500)
    tags: list[str] = Field(default_factory=list, max_length=50)


class IncidentUpdate(BaseSchema):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=10_000)
    status: IncidentStatus | None = None
    priority: IncidentPriority | None = None
    severity: AlertSeverity | None = None
    root_cause_device_id: str | None = None
    assigned_to_user_id: str | None = None
    escalation_policy_id: str | None = None
    affected_device_ids: list[str] | None = Field(default=None, max_length=500)
    tags: list[str] | None = Field(default=None, max_length=50)
    postmortem_markdown: str | None = Field(default=None, max_length=100_000)


class IncidentTimelineEntryCreate(BaseSchema):
    entry_type: IncidentTimelineEntryType = IncidentTimelineEntryType.COMMENT
    content: str = Field(..., min_length=1, max_length=10_000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentTimelineEntryRead(BaseSchema):
    id: str
    incident_id: str
    org_id: str
    author_user_id: str | None = None
    entry_type: str
    content: str
    metadata_json: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("metadata_json", "metadata"),
        serialization_alias="metadata",
    )
    created_at: UTCDatetime


class IncidentRead(BaseSchema):
    id: str
    org_id: str
    incident_number: str
    title: str
    description: str | None = None
    status: str
    priority: str
    severity: str
    root_cause_device_id: str | None = None
    assigned_to_user_id: str | None = None
    escalation_policy_id: str | None = None
    affected_device_ids: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("affected_device_ids", "affected_device_ids_json"),
    )
    started_at: UTCDatetime
    acknowledged_at: UTCDatetime | None = None
    resolved_at: UTCDatetime | None = None
    mtta_seconds: int | None = None
    mttr_seconds: int | None = None
    postmortem_markdown: str | None = None
    tags: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("tags", "tags_json"),
    )
    created_at: UTCDatetime
    updated_at: UTCDatetime


class IncidentPage(BaseSchema):
    items: list[IncidentRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class IncidentAssignRequest(BaseSchema):
    user_id: str
    comment: str | None = Field(default=None, max_length=2000)


class IncidentResolveRequest(BaseSchema):
    comment: str | None = Field(default=None, max_length=10_000)
    postmortem_markdown: str | None = Field(default=None, max_length=100_000)


class IncidentStatsRead(BaseSchema):
    incident_count: int
    resolved_count: int
    mtta_minutes: float | None = None
    mttr_minutes: float | None = None


# ---------------------------------------------------------------------------
# Escalation Policies
# ---------------------------------------------------------------------------


class EscalationTargetType(str, Enum):
    USER = "user"
    ON_CALL_SCHEDULE = "on_call_schedule"
    NOTIFICATION_CHANNEL = "notification_channel"
    WEBHOOK = "webhook"


class EscalationTarget(BaseSchema):
    target_type: EscalationTargetType
    target_id: str = Field(..., min_length=1, max_length=128)
    label: str | None = Field(default=None, max_length=200)


class EscalationStep(BaseSchema):
    step_order: int = Field(default=1, ge=1, le=20)
    delay_minutes: int = Field(default=15, ge=0, le=1440)
    targets: list[EscalationTarget] = Field(default_factory=list, max_length=20)
    channel_ids: list[str] = Field(default_factory=list)
    notify_user_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _normalize_legacy(self) -> Self:
        if not self.targets:
            targets: list[EscalationTarget] = []
            for cid in self.channel_ids:
                targets.append(
                    EscalationTarget(
                        target_type=EscalationTargetType.NOTIFICATION_CHANNEL,
                        target_id=str(cid),
                    )
                )
            for uid in self.notify_user_ids:
                targets.append(
                    EscalationTarget(
                        target_type=EscalationTargetType.USER,
                        target_id=str(uid),
                    )
                )
            self.targets = targets
        return self


def _normalize_escalation_steps(steps: list[EscalationStep] | None) -> list[EscalationStep]:
    normalized: list[EscalationStep] = []
    for idx, step in enumerate(steps or [], start=1):
        if step.step_order < 1 or (idx == 1 and step.step_order == 1 and len(steps or []) > 1):
            # keep explicit order; fallback only when obviously missing/defaulted ambiguously
            pass
        data = step.model_dump(mode="python")
        if data.get("step_order") in (None, 0):
            data["step_order"] = idx
        # if all steps were default 1, assign sequence
        normalized.append(EscalationStep.model_validate(data))
    if normalized and all(s.step_order == 1 for s in normalized) and len(normalized) > 1:
        for i, s in enumerate(normalized, start=1):
            s.step_order = i
    orders = [s.step_order for s in normalized]
    if len(orders) != len(set(orders)):
        for i, s in enumerate(normalized, start=1):
            s.step_order = i
    return normalized


class EscalationPolicyCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    repeat_count: int = Field(default=1, ge=0, le=20)
    steps: list[EscalationStep] = Field(default_factory=list, min_length=1, max_length=20)
    is_default: bool = False

    @model_validator(mode="after")
    def _validate_steps(self) -> Self:
        normalized = _normalize_escalation_steps(self.steps)
        object.__setattr__(self, "steps", normalized)
        if not self.steps:
            raise ValueError("At least one escalation step is required")
        return self


class EscalationPolicyUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    repeat_count: int | None = Field(default=None, ge=0, le=20)
    steps: list[EscalationStep] | None = Field(default=None, min_length=1, max_length=20)
    is_default: bool | None = None

    @model_validator(mode="after")
    def _validate_steps(self) -> Self:
        if self.steps is not None:
            object.__setattr__(self, "steps", _normalize_escalation_steps(self.steps))
        return self


class EscalationPolicyRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    repeat_count: int
    steps: list[EscalationStep] = Field(
        default_factory=list,
        validation_alias=AliasChoices("steps", "steps_json"),
    )
    step_count: int = 0
    is_default: bool
    created_at: UTCDatetime
    updated_at: UTCDatetime

    @model_validator(mode="after")
    def _normalize(self) -> Self:
        normalized = _normalize_escalation_steps(self.steps)
        object.__setattr__(self, "steps", normalized)
        object.__setattr__(self, "step_count", len(normalized))
        return self


class EscalationPolicyPage(BaseSchema):
    items: list[EscalationPolicyRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


# ---------------------------------------------------------------------------
# On-Call Schedules
# ---------------------------------------------------------------------------


class RotationType(str, Enum):
    DAILY = "daily"
    WEEKLY = "weekly"
    BIWEEKLY = "biweekly"
    MONTHLY = "monthly"
    CUSTOM = "custom"


class OnCallScheduleCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    rotation_type: RotationType = RotationType.WEEKLY
    participants: list[str] = Field(default_factory=list, min_length=1, max_length=100)
    handoff_hour_utc: int = Field(default=9, ge=0, le=23)


class OnCallScheduleUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    rotation_type: RotationType | None = None
    participants: list[str] | None = Field(default=None, min_length=1, max_length=100)
    handoff_hour_utc: int | None = Field(default=None, ge=0, le=23)


class OnCallScheduleRead(BaseSchema):
    id: str
    org_id: str
    name: str
    timezone: str
    rotation_type: str
    participants: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("participants", "participants_json"),
    )
    handoff_hour_utc: int
    current_oncall_user_id: str | None = None
    created_at: UTCDatetime
    updated_at: UTCDatetime


class OnCallSchedulePage(BaseSchema):
    items: list[OnCallScheduleRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


# ---------------------------------------------------------------------------
# Notification Channels & Deliveries
# ---------------------------------------------------------------------------


class NotificationChannelType(str, Enum):
    EMAIL = "email"
    SLACK = "slack"
    WEBHOOK = "webhook"
    PAGERDUTY = "pagerduty"
    TEAMS = "teams"
    OPSGENIE = "opsgenie"
    SMS = "sms"
    DISCORD = "discord"


class NotificationChannelCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    channel_type: NotificationChannelType
    config: dict[str, Any] = Field(default_factory=dict)
    severity_filter: list[AlertSeverity] = Field(default_factory=list)
    enabled: bool = True


class NotificationChannelUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    channel_type: NotificationChannelType | None = None
    config: dict[str, Any] | None = None
    severity_filter: list[AlertSeverity] | None = None
    enabled: bool | None = None


class NotificationChannelRead(BaseSchema):
    id: str
    org_id: str
    name: str
    channel_type: str
    severity_filter: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("severity_filter", "severity_filter_json"),
    )
    enabled: bool
    last_tested_at: UTCDatetime | None = None
    last_status: str | None = None
    config_redacted: dict[str, Any] = Field(default_factory=dict)
    created_at: UTCDatetime
    updated_at: UTCDatetime


class NotificationChannelPage(BaseSchema):
    items: list[NotificationChannelRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class NotificationChannelTestResult(BaseSchema):
    channel_id: str
    channel_type: str
    success: bool
    status: str
    message: str
    tested_at: UTCDatetime


class NotificationTemplateCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    template_type: str = Field(default="alert", min_length=1, max_length=50)
    subject_template: str = Field(default="NetPulse notification", min_length=1, max_length=255)
    body_template: str = Field(default="{{message}}", min_length=1, max_length=8000)
    metadata: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class NotificationTemplateUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    template_type: str | None = Field(default=None, min_length=1, max_length=50)
    subject_template: str | None = Field(default=None, min_length=1, max_length=255)
    body_template: str | None = Field(default=None, min_length=1, max_length=8000)
    metadata: dict[str, Any] | None = None
    enabled: bool | None = None


class NotificationTemplateRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    template_type: str
    subject_template: str
    body_template: str
    metadata_json: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("metadata_json", "metadata"),
        serialization_alias="metadata",
    )
    enabled: bool
    created_at: UTCDatetime
    updated_at: UTCDatetime


class NotificationTemplatePage(BaseSchema):
    items: list[NotificationTemplateRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class NotificationDeliveryRead(BaseSchema):
    id: str
    org_id: str
    channel_id: str
    alert_event_id: str | None = None
    incident_id: str | None = None
    status: str
    attempts: int
    response_code: int | None = None
    error_message: str | None = None
    sent_at: UTCDatetime | None = None
    created_at: UTCDatetime


class NotificationDeliveryPage(BaseSchema):
    items: list[NotificationDeliveryRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class NotificationDeadLetterRead(BaseSchema):
    id: str
    org_id: str
    delivery_id: str | None = None
    channel_id: str | None = None
    alert_event_id: str | None = None
    incident_id: str | None = None
    reason: str
    error_message: str | None = None
    payload_json: dict[str, Any] = Field(default_factory=dict)
    replayed_at: UTCDatetime | None = None
    created_at: UTCDatetime


class NotificationDeadLetterPage(BaseSchema):
    items: list[NotificationDeadLetterRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class NotificationDispatchRequest(BaseSchema):
    channel_ids: list[str] = Field(default_factory=list, max_length=50)
    alert_event_id: str | None = None
    incident_id: str | None = None
    severity: AlertSeverity | None = None
    template_id: str | None = Field(default=None, min_length=36, max_length=36)
    title: str = Field(default="NetPulse notification", min_length=1, max_length=255)
    message: str = Field(..., min_length=1, max_length=10_000)
    labels: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)


class NotificationDispatchResult(BaseSchema):
    delivery_id: str
    channel_id: str
    status: str
    attempts: int
    dead_letter_id: str | None = None
    error: str | None = None


class NotificationDispatchResponse(BaseSchema):
    deliveries: list[NotificationDispatchResult]
    total: int
    sent: int
    failed: int


class NotificationRoutingRuleCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    priority: int = Field(default=100, ge=0, le=10000)
    severities: list[AlertSeverity] = Field(default_factory=list)
    tag_match: dict[str, Any] = Field(default_factory=dict)
    channel_ids: list[str] = Field(default_factory=list, min_length=1, max_length=50)
    template_id: str | None = Field(default=None, min_length=36, max_length=36)
    stop_processing: bool = False


class NotificationRoutingRuleUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=0, le=10000)
    severities: list[AlertSeverity] | None = None
    tag_match: dict[str, Any] | None = None
    channel_ids: list[str] | None = Field(default=None, min_length=1, max_length=50)
    template_id: str | None = Field(default=None, min_length=36, max_length=36)
    stop_processing: bool | None = None


class NotificationRoutingRuleRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    enabled: bool
    priority: int
    severities: list[str] = Field(
        default_factory=list, validation_alias=AliasChoices("severities", "severities_json")
    )
    tag_match: dict[str, Any] = Field(
        default_factory=dict, validation_alias=AliasChoices("tag_match", "tag_match_json")
    )
    channel_ids: list[str] = Field(
        default_factory=list, validation_alias=AliasChoices("channel_ids", "channel_ids_json")
    )
    template_id: str | None = None
    stop_processing: bool
    created_at: UTCDatetime
    updated_at: UTCDatetime


class NotificationRoutingRulePage(BaseSchema):
    items: list[NotificationRoutingRuleRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class EscalationExecutionRead(BaseSchema):
    id: str
    org_id: str
    policy_id: str
    alert_event_id: str | None = None
    incident_id: str | None = None
    status: str
    current_step: int
    total_steps: int
    cycle: int
    last_executed_at: UTCDatetime | None = None
    next_due_at: UTCDatetime | None = None
    execution_log: list[dict[str, Any]] = Field(
        default_factory=list, validation_alias=AliasChoices("execution_log", "execution_log_json")
    )
    error_message: str | None = None
    created_at: UTCDatetime
    updated_at: UTCDatetime


class EscalationExecutionPage(BaseSchema):
    items: list[EscalationExecutionRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class EscalationExecuteRequest(BaseSchema):
    alert_event_id: str | None = Field(default=None, min_length=36, max_length=36)
    incident_id: str | None = Field(default=None, min_length=36, max_length=36)
    severity: AlertSeverity | None = None
    labels: dict[str, Any] = Field(default_factory=dict)
    message: str | None = Field(default=None, max_length=4000)


class AlertCorrelationRuleCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    priority: int = Field(default=100, ge=0, le=10000)
    match_severities: list[AlertSeverity] = Field(default_factory=list)
    match_rule_ids: list[str] = Field(default_factory=list)
    match_labels: dict[str, Any] = Field(default_factory=dict)
    incident_title_template: str = Field(default="Incident: {{title}}", min_length=1, max_length=255)
    incident_severity: str = Field(default="major", min_length=1, max_length=32)
    incident_priority: str = Field(default="P2", min_length=2, max_length=8)
    escalation_policy_id: str | None = Field(default=None, min_length=36, max_length=36)
    auto_assign_user_id: str | None = Field(default=None, min_length=36, max_length=36)
    stop_processing: bool = False


class AlertCorrelationRuleUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=0, le=10000)
    match_severities: list[AlertSeverity] | None = None
    match_rule_ids: list[str] | None = None
    match_labels: dict[str, Any] | None = None
    incident_title_template: str | None = Field(default=None, min_length=1, max_length=255)
    incident_severity: str | None = Field(default=None, min_length=1, max_length=32)
    incident_priority: str | None = Field(default=None, min_length=2, max_length=8)
    escalation_policy_id: str | None = Field(default=None, min_length=36, max_length=36)
    auto_assign_user_id: str | None = Field(default=None, min_length=36, max_length=36)
    stop_processing: bool | None = None


class AlertCorrelationRuleRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    enabled: bool
    priority: int
    match_severities: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_severities", "match_severities_json"))
    match_rule_ids: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_rule_ids", "match_rule_ids_json"))
    match_labels: dict[str, Any] = Field(default_factory=dict, validation_alias=AliasChoices("match_labels", "match_labels_json"))
    incident_title_template: str
    incident_severity: str
    incident_priority: str
    escalation_policy_id: str | None = None
    auto_assign_user_id: str | None = None
    stop_processing: bool
    created_at: UTCDatetime
    updated_at: UTCDatetime


class AlertCorrelationRulePage(BaseSchema):
    items: list[AlertCorrelationRuleRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


# ---------------------------------------------------------------------------
# SLO Definitions
# ---------------------------------------------------------------------------


class SloTargetType(str, Enum):
    AVAILABILITY = "availability"
    LATENCY = "latency"
    PACKET_LOSS = "packet_loss"
    ERROR_RATIO = "error_ratio"
    THROUGHPUT = "throughput"


class SloDefinitionCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    target_type: SloTargetType = SloTargetType.AVAILABILITY
    target_pct: float = Field(default=99.9, gt=0.0, le=100.0)
    window_days: int = Field(default=30, ge=1, le=365)
    scope_filter: dict[str, Any] = Field(default_factory=dict)
    metric_query: str = Field(..., min_length=1, max_length=2000)


class SloDefinitionUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    target_type: SloTargetType | None = None
    target_pct: float | None = Field(default=None, gt=0.0, le=100.0)
    window_days: int | None = Field(default=None, ge=1, le=365)
    scope_filter: dict[str, Any] | None = None
    metric_query: str | None = Field(default=None, min_length=1, max_length=2000)


class SloDefinitionRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    target_type: str
    target_pct: float
    window_days: int
    error_budget_minutes: float
    scope_filter: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("scope_filter", "scope_filter_json"),
    )
    metric_query: str
    current_sli_pct: float | None = None
    error_budget_remaining_pct: float | None = None
    burn_rate: float | None = None
    status: str
    created_at: UTCDatetime
    updated_at: UTCDatetime


class SloDefinitionPage(BaseSchema):
    items: list[SloDefinitionRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


class SloObservation(BaseSchema):
    sli_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    observed_at: datetime | None = None


class SloBurnRateReport(BaseSchema):
    slo_id: str
    slo_name: str
    target_pct: float
    window_days: int
    current_sli_pct: float | None = None
    error_budget_remaining_pct: float | None = None
    burn_rate: float | None = None
    status: str
    error_budget_minutes: float
    generated_at: UTCDatetime


class AlertSilenceCreate(BaseSchema):
    name: str = Field(..., min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    match_severities: list[AlertSeverity] = Field(default_factory=list)
    match_rule_ids: list[str] = Field(default_factory=list)
    match_labels: dict[str, Any] = Field(default_factory=dict)
    match_device_ids: list[str] = Field(default_factory=list)
    match_site_ids: list[str] = Field(default_factory=list)
    starts_at: datetime
    ends_at: datetime
    is_active: bool = True
    priority: int = Field(default=100, ge=0, le=10_000)
    reason: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _validate_window(self) -> Self:
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        return self


class AlertSilenceUpdate(BaseSchema):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    match_severities: list[AlertSeverity] | None = None
    match_rule_ids: list[str] | None = None
    match_labels: dict[str, Any] | None = None
    match_device_ids: list[str] | None = None
    match_site_ids: list[str] | None = None
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    is_active: bool | None = None
    priority: int | None = Field(default=None, ge=0, le=10_000)
    reason: str | None = Field(default=None, max_length=2000)


class AlertSilenceRead(BaseSchema):
    id: str
    org_id: str
    name: str
    description: str | None = None
    match_severities: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_severities", "match_severities_json"))
    match_rule_ids: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_rule_ids", "match_rule_ids_json"))
    match_labels: dict[str, Any] = Field(default_factory=dict, validation_alias=AliasChoices("match_labels", "match_labels_json"))
    match_device_ids: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_device_ids", "match_device_ids_json"))
    match_site_ids: list[str] = Field(default_factory=list, validation_alias=AliasChoices("match_site_ids", "match_site_ids_json"))
    starts_at: UTCDatetime
    ends_at: UTCDatetime
    is_active: bool
    priority: int
    reason: str | None = None
    created_by_user_id: str | None = None
    created_at: UTCDatetime
    updated_at: UTCDatetime


class AlertSilencePage(BaseSchema):
    items: list[AlertSilenceRead]
    total: int
    page: int
    page_size: int
    total_pages: int
    has_next: bool
    has_prev: bool


__all__ = [
    "AlertAcknowledgeRequest",
    "AlertEvaluationRequest",
    "AlertEvaluationResponse",
    "AlertEventPage",
    "AlertEventRead",
    "AlertObservation",
    "AlertOperator",
    "AlertResolveRequest",
    "AlertRuleCreate",
    "AlertRulePage",
    "AlertRuleRead",
    "AlertRuleTestRequest",
    "AlertRuleType",
    "AlertRuleUpdate",
    "AlertSeverity",
    "AlertSilenceCreate",
    "AlertSilencePage",
    "AlertSilenceRead",
    "AlertSilenceUpdate",
    "AlertStatsRead",
    "AlertStatus",
    "AlertSuppressRequest",
    "EscalationPolicyCreate",
    "EscalationPolicyPage",
    "EscalationPolicyRead",
    "EscalationPolicyUpdate",
    "EscalationStep",
    "EscalationTarget",
    "EscalationTargetType",
    "EscalationExecutionRead",
    "EscalationExecutionPage",
    "EscalationExecuteRequest",
    "AlertCorrelationRuleCreate",
    "AlertCorrelationRuleRead",
    "AlertCorrelationRuleUpdate",
    "AlertCorrelationRulePage",
    "EvaluationDecisionRead",
    "IncidentAssignRequest",
    "IncidentCreate",
    "IncidentPage",
    "IncidentPriority",
    "IncidentRead",
    "IncidentResolveRequest",
    "IncidentStatsRead",
    "IncidentStatus",
    "IncidentTimelineEntryCreate",
    "IncidentTimelineEntryRead",
    "IncidentTimelineEntryType",
    "IncidentUpdate",
    "MaintenanceWindowCreate",
    "MaintenanceWindowPage",
    "MaintenanceWindowRead",
    "MaintenanceWindowUpdate",
    "NotificationChannelCreate",
    "NotificationChannelPage",
    "NotificationChannelRead",
    "NotificationChannelTestResult",
    "NotificationChannelType",
    "NotificationChannelUpdate",
    "NotificationDeadLetterPage",
    "NotificationDeadLetterRead",
    "NotificationDeliveryPage",
    "NotificationDeliveryRead",
    "NotificationDispatchRequest",
    "NotificationDispatchResponse",
    "NotificationDispatchResult",
    "NotificationTemplateCreate",
    "NotificationTemplatePage",
    "NotificationTemplateRead",
    "NotificationTemplateUpdate",
    "NotificationRoutingRuleCreate",
    "NotificationRoutingRulePage",
    "NotificationRoutingRuleRead",
    "NotificationRoutingRuleUpdate",
    "OnCallScheduleCreate",
    "OnCallSchedulePage",
    "OnCallScheduleRead",
    "OnCallScheduleUpdate",
    "RotationType",
    "SloBurnRateReport",
    "SloDefinitionCreate",
    "SloDefinitionPage",
    "SloDefinitionRead",
    "SloDefinitionUpdate",
    "SloObservation",
    "SloTargetType",
]
