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
    maintenance_window_id: str
    reason: str | None = Field(default=None, max_length=2000)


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
    "AlertStatsRead",
    "AlertStatus",
    "AlertSuppressRequest",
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
]
