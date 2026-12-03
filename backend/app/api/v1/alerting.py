"""Alert rules, evaluation, alert lifecycle, and maintenance-window API (v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.alerting.lifecycle import AlertingService
from app.api.deps import (
    AuthContext,
    get_db_session,
    rate_limit_dependency,
    require_permission,
)
from app.core.security import Permission
from app.schemas.alerts import (
    AlertAcknowledgeRequest,
    AlertCorrelationRuleCreate,
    AlertCorrelationRulePage,
    AlertCorrelationRuleRead,
    AlertCorrelationRuleUpdate,
    AlertEvaluationRequest,
    AlertEvaluationResponse,
    AlertEventPage,
    AlertEventRead,
    AlertResolveRequest,
    AlertRuleCreate,
    AlertRulePage,
    AlertRuleRead,
    AlertRuleTestRequest,
    AlertRuleUpdate,
    AlertSilenceCreate,
    AlertSilencePage,
    AlertSilenceRead,
    AlertSilenceUpdate,
    AlertStatsRead,
    AlertSuppressRequest,
    EscalationPolicyCreate,
    EscalationPolicyPage,
    EscalationPolicyRead,
    EscalationPolicyUpdate,
    EscalationExecutionPage,
    EscalationExecutionRead,
    EscalationExecuteRequest,
    EvaluationDecisionRead,
    IncidentAssignRequest,
    IncidentCreate,
    IncidentPage,
    IncidentRead,
    IncidentResolveRequest,
    IncidentStatsRead,
    IncidentTimelineEntryRead,
    IncidentUpdate,
    MaintenanceWindowCreate,
    MaintenanceWindowPage,
    MaintenanceWindowRead,
    MaintenanceWindowUpdate,
    NotificationChannelCreate,
    NotificationChannelPage,
    NotificationChannelRead,
    NotificationChannelTestResult,
    NotificationChannelUpdate,
    NotificationDeadLetterPage,
    NotificationDeadLetterRead,
    NotificationDeliveryPage,
    NotificationDeliveryRead,
    NotificationDispatchRequest,
    NotificationDispatchResponse,
    NotificationDispatchResult,
    NotificationRoutingRuleCreate,
    NotificationRoutingRulePage,
    NotificationRoutingRuleRead,
    NotificationRoutingRuleUpdate,
    NotificationTemplateCreate,
    NotificationTemplatePage,
    NotificationTemplateRead,
    NotificationTemplateUpdate,
    OnCallScheduleCreate,
    OnCallSchedulePage,
    OnCallScheduleRead,
    OnCallScheduleUpdate,
    SloBurnRateReport,
    SloDefinitionCreate,
    SloDefinitionPage,
    SloDefinitionRead,
    SloDefinitionUpdate,
    SloObservation,
)

router = APIRouter(prefix="/alerting", tags=["Alerting & Incidents"])

ReadAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_READ))]
CreateAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_CREATE))]
UpdateAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_UPDATE))]
DeleteAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_DELETE))]
AckAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_ACKNOWLEDGE))]
ResolveAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_RESOLVE))]
SilenceAuth = Annotated[AuthContext, Depends(require_permission(Permission.ALERTS_SILENCE))]
IncidentReadAuth = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_READ))]
IncidentCreateAuth = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_CREATE))]
IncidentUpdateAuth = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_UPDATE))]
IncidentResolveIncidentAuth = Annotated[
    AuthContext,
    Depends(require_permission(Permission.INCIDENTS_RESOLVE)),
]


def _service(db: Session, auth: AuthContext) -> AlertingService:
    return AlertingService(
        db,
        org_id=auth.org_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )


def _rule_page(page: object) -> AlertRulePage:
    return AlertRulePage(
        items=[AlertRuleRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _event_page(page: object) -> AlertEventPage:
    return AlertEventPage(
        items=[AlertEventRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _window_page(page: object) -> MaintenanceWindowPage:
    return MaintenanceWindowPage(
        items=[MaintenanceWindowRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _incident_page(page: object) -> IncidentPage:
    return IncidentPage(
        items=[IncidentRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _escalation_page(page: object) -> EscalationPolicyPage:
    return EscalationPolicyPage(
        items=[EscalationPolicyRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _escalation_execution_page(page: object) -> EscalationExecutionPage:
    return EscalationExecutionPage(
        items=[EscalationExecutionRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _correlation_page(page: object) -> AlertCorrelationRulePage:
    return AlertCorrelationRulePage(
        items=[AlertCorrelationRuleRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _silence_page(page: object) -> AlertSilencePage:
    return AlertSilencePage(
        items=[AlertSilenceRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _oncall_page(page: object) -> OnCallSchedulePage:
    return OnCallSchedulePage(
        items=[OnCallScheduleRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _channel_page(page: object, service: AlertingService) -> NotificationChannelPage:
    items = []
    for item in page.items:
        data = service._serialize_channel(item)
        data.setdefault("id", item.id)
        data.setdefault("org_id", item.org_id)
        data.setdefault("name", item.name)
        data.setdefault("channel_type", item.channel_type)
        data.setdefault("enabled", item.enabled)
        data.setdefault("created_at", item.created_at)
        data.setdefault("updated_at", item.updated_at)
        items.append(NotificationChannelRead.model_validate(data))
    return NotificationChannelPage(
        items=items,
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _delivery_page(page: object) -> NotificationDeliveryPage:
    return NotificationDeliveryPage(
        items=[NotificationDeliveryRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _template_page(page: object) -> NotificationTemplatePage:
    return NotificationTemplatePage(
        items=[NotificationTemplateRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _dead_letter_page(page: object) -> NotificationDeadLetterPage:
    return NotificationDeadLetterPage(
        items=[NotificationDeadLetterRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _routing_rule_page(page: object) -> NotificationRoutingRulePage:
    return NotificationRoutingRulePage(
        items=[NotificationRoutingRuleRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


def _slo_page(page: object) -> SloDefinitionPage:
    return SloDefinitionPage(
        items=[SloDefinitionRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        total_pages=page.total_pages,
        has_next=page.has_next,
        has_prev=page.has_prev,
    )


# ---------------------------------------------------------------------------
# Alert rules
# ---------------------------------------------------------------------------


@router.get("/rules", response_model=AlertRulePage)
def list_rules(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
    enabled: bool | None = None,
    severity: str | None = None,
    rule_type: str | None = None,
    metric_name: str | None = None,
    search: str | None = None,
) -> AlertRulePage:
    result = _service(db, auth).list_rules(
        page=page,
        page_size=page_size,
        enabled=enabled,
        severity=severity,
        rule_type=rule_type,
        metric_name=metric_name,
        search=search,
    )
    return _rule_page(result)


@router.post("/rules", response_model=AlertRuleRead, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: AlertRuleCreate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: CreateAuth,
) -> AlertRuleRead:
    rule = _service(db, auth).create_rule(payload)
    db.commit()
    db.refresh(rule)
    return AlertRuleRead.model_validate(rule)


@router.get("/rules/{rule_id}", response_model=AlertRuleRead)
def get_rule(
    rule_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
) -> AlertRuleRead:
    rule = _service(db, auth).get_rule(rule_id)
    return AlertRuleRead.model_validate(rule)


@router.patch("/rules/{rule_id}", response_model=AlertRuleRead)
def update_rule(
    rule_id: str,
    payload: AlertRuleUpdate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: UpdateAuth,
) -> AlertRuleRead:
    rule = _service(db, auth).update_rule(rule_id, payload)
    db.commit()
    db.refresh(rule)
    return AlertRuleRead.model_validate(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: DeleteAuth,
) -> Response:
    _service(db, auth).delete_rule(rule_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/rules/{rule_id}/test", response_model=EvaluationDecisionRead)
def test_rule(
    rule_id: str,
    payload: AlertRuleTestRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
) -> EvaluationDecisionRead:
    decision = _service(db, auth).test_rule(rule_id, payload)
    return EvaluationDecisionRead.model_validate(decision)


@router.post(
    "/evaluate",
    response_model=AlertEvaluationResponse,
    dependencies=[Depends(rate_limit_dependency(120, scope="alerting:evaluate"))],
)
def evaluate_observations(
    payload: AlertEvaluationRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: UpdateAuth,
) -> AlertEvaluationResponse:
    result = _service(db, auth).evaluate(payload)
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Alert events
# ---------------------------------------------------------------------------


@router.get("/alerts/stats", response_model=AlertStatsRead)
def alert_stats(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
) -> AlertStatsRead:
    return _service(db, auth).alert_stats()


@router.get("/alerts", response_model=AlertEventPage)
def list_alerts(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    severity: str | None = None,
    device_id: str | None = None,
    rule_id: str | None = None,
    incident_id: str | None = None,
    search: str | None = None,
) -> AlertEventPage:
    result = _service(db, auth).list_alerts(
        page=page,
        page_size=page_size,
        status=status_filter,
        severity=severity,
        device_id=device_id,
        rule_id=rule_id,
        incident_id=incident_id,
        search=search,
    )
    return _event_page(result)


@router.get("/alerts/{alert_id}", response_model=AlertEventRead)
def get_alert(
    alert_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
) -> AlertEventRead:
    event = _service(db, auth).get_alert(alert_id)
    return AlertEventRead.model_validate(event)


@router.post("/alerts/{alert_id}/acknowledge", response_model=AlertEventRead)
def acknowledge_alert(
    alert_id: str,
    payload: AlertAcknowledgeRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: AckAuth,
) -> AlertEventRead:
    event = _service(db, auth).acknowledge_alert(alert_id, payload)
    db.commit()
    db.refresh(event)
    return AlertEventRead.model_validate(event)


@router.post("/alerts/{alert_id}/resolve", response_model=AlertEventRead)
def resolve_alert(
    alert_id: str,
    payload: AlertResolveRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: ResolveAuth,
) -> AlertEventRead:
    event = _service(db, auth).resolve_alert(alert_id, payload)
    db.commit()
    db.refresh(event)
    return AlertEventRead.model_validate(event)


@router.post("/alerts/{alert_id}/suppress", response_model=AlertEventRead)
def suppress_alert(
    alert_id: str,
    payload: AlertSuppressRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: SilenceAuth,
) -> AlertEventRead:
    event = _service(db, auth).suppress_alert(alert_id, payload)
    db.commit()
    db.refresh(event)
    return AlertEventRead.model_validate(event)


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------


@router.get("/incidents", response_model=IncidentPage)
def list_incidents(
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentReadAuth,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
    status: str | None = None,
    priority: str | None = None,
    severity: str | None = None,
    search: str | None = None,
) -> IncidentPage:
    result = _service(db, auth).list_incidents(
        page=page,
        page_size=page_size,
        status=status,
        priority=priority,
        severity=severity,
        search=search,
    )
    return _incident_page(result)


@router.post("/incidents", response_model=IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentCreateAuth,
) -> IncidentRead:
    incident = _service(db, auth).create_incident(payload)
    db.commit()
    db.refresh(incident)
    return IncidentRead.model_validate(incident)


@router.get("/incidents/stats", response_model=IncidentStatsRead)
def incident_stats(
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentReadAuth,
) -> IncidentStatsRead:
    return _service(db, auth).incident_stats()


@router.get("/incidents/{incident_id}", response_model=IncidentRead)
def get_incident(
    incident_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentReadAuth,
) -> IncidentRead:
    incident = _service(db, auth).get_incident(incident_id)
    return IncidentRead.model_validate(incident)


@router.patch("/incidents/{incident_id}", response_model=IncidentRead)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentUpdateAuth,
) -> IncidentRead:
    incident = _service(db, auth).update_incident(incident_id, payload)
    db.commit()
    db.refresh(incident)
    return IncidentRead.model_validate(incident)


@router.post("/incidents/{incident_id}/assign", response_model=IncidentRead)
def assign_incident(
    incident_id: str,
    payload: IncidentAssignRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentUpdateAuth,
) -> IncidentRead:
    incident = _service(db, auth).assign_incident(incident_id, payload)
    db.commit()
    db.refresh(incident)
    return IncidentRead.model_validate(incident)


@router.post("/incidents/{incident_id}/resolve", response_model=IncidentRead)
def resolve_incident(
    incident_id: str,
    payload: IncidentResolveRequest,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentResolveIncidentAuth,
) -> IncidentRead:
    incident = _service(db, auth).resolve_incident(incident_id, payload)
    db.commit()
    db.refresh(incident)
    return IncidentRead.model_validate(incident)


@router.get("/incidents/{incident_id}/timeline", response_model=list[IncidentTimelineEntryRead])
def get_incident_timeline(
    incident_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: IncidentReadAuth,
) -> list[IncidentTimelineEntryRead]:
    entries = _service(db, auth).get_incident_timeline(incident_id)
    return [IncidentTimelineEntryRead.model_validate(entry) for entry in entries]


# ---------------------------------------------------------------------------
# Maintenance windows
# ---------------------------------------------------------------------------


@router.get("/maintenance-windows/active", response_model=list[MaintenanceWindowRead])
def active_maintenance_windows(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
    at: datetime | None = None,
) -> list[MaintenanceWindowRead]:
    windows = _service(db, auth).active_windows(at=at)
    return [MaintenanceWindowRead.model_validate(window) for window in windows]


@router.get("/maintenance-windows/upcoming", response_model=list[MaintenanceWindowRead])
def upcoming_maintenance_windows(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
    within_days: Annotated[int, Query(ge=1, le=365)] = 14,
) -> list[MaintenanceWindowRead]:
    windows = _service(db, auth).upcoming_windows(within_days=within_days)
    return [MaintenanceWindowRead.model_validate(window) for window in windows]


@router.get("/maintenance-windows", response_model=MaintenanceWindowPage)
def list_maintenance_windows(
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
    active: bool | None = None,
    search: str | None = None,
) -> MaintenanceWindowPage:
    result = _service(db, auth).list_windows(
        page=page,
        page_size=page_size,
        active=active,
        search=search,
    )
    return _window_page(result)


@router.post(
    "/maintenance-windows",
    response_model=MaintenanceWindowRead,
    status_code=status.HTTP_201_CREATED,
)
def create_maintenance_window(
    payload: MaintenanceWindowCreate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: SilenceAuth,
) -> MaintenanceWindowRead:
    window = _service(db, auth).create_window(payload)
    db.commit()
    db.refresh(window)
    return MaintenanceWindowRead.model_validate(window)


@router.get("/maintenance-windows/{window_id}", response_model=MaintenanceWindowRead)
def get_maintenance_window(
    window_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: ReadAuth,
) -> MaintenanceWindowRead:
    window = _service(db, auth).get_window(window_id)
    return MaintenanceWindowRead.model_validate(window)


@router.patch("/maintenance-windows/{window_id}", response_model=MaintenanceWindowRead)
def update_maintenance_window(
    window_id: str,
    payload: MaintenanceWindowUpdate,
    db: Annotated[Session, Depends(get_db_session)],
    auth: SilenceAuth,
) -> MaintenanceWindowRead:
    window = _service(db, auth).update_window(window_id, payload)
    db.commit()
    db.refresh(window)
    return MaintenanceWindowRead.model_validate(window)


@router.delete("/maintenance-windows/{window_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_maintenance_window(
    window_id: str,
    db: Annotated[Session, Depends(get_db_session)],
    auth: SilenceAuth,
) -> Response:
    _service(db, auth).delete_window(window_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]


# ── Escalation Policies ──────────────────────────────────────────────────────


@router.get("/escalation-policies", response_model=EscalationPolicyPage)
def list_escalation_policies(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> EscalationPolicyPage:
    service = _service(db, auth)
    result = service.list_escalation_policies(page=page, page_size=page_size, search=search)
    return _escalation_page(result)


@router.post(
    "/escalation-policies",
    response_model=EscalationPolicyRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_escalation_policy(
    payload: EscalationPolicyCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> EscalationPolicyRead:
    service = _service(db, auth)
    policy = service.create_escalation_policy(payload)
    db.commit()
    db.refresh(policy)
    return EscalationPolicyRead.model_validate(policy)


@router.get("/escalation-policies/{policy_id}", response_model=EscalationPolicyRead)
def get_escalation_policy(
    policy_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> EscalationPolicyRead:
    service = _service(db, auth)
    policy = service.get_escalation_policy(policy_id)
    return EscalationPolicyRead.model_validate(policy)


@router.patch(
    "/escalation-policies/{policy_id}",
    response_model=EscalationPolicyRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_escalation_policy(
    policy_id: str,
    payload: EscalationPolicyUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> EscalationPolicyRead:
    service = _service(db, auth)
    policy = service.update_escalation_policy(policy_id, payload)
    db.commit()
    db.refresh(policy)
    return EscalationPolicyRead.model_validate(policy)


@router.delete(
    "/escalation-policies/{policy_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_escalation_policy(
    policy_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_escalation_policy(policy_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/escalation-executions", response_model=EscalationExecutionPage)
def list_escalation_executions(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    policy_id: str | None = Query(None),
    alert_event_id: str | None = Query(None),
    incident_id: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> EscalationExecutionPage:
    service = _service(db, auth)
    result = service.list_escalation_executions(
        page=page,
        page_size=page_size,
        policy_id=policy_id,
        alert_event_id=alert_event_id,
        incident_id=incident_id,
    )
    return _escalation_execution_page(result)


@router.post(
    "/escalation-policies/{policy_id}/execute",
    response_model=EscalationExecutionRead,
    dependencies=[Depends(rate_limit_dependency(30, scope="alerting:mutate"))],
)
def execute_escalation_policy(
    policy_id: str,
    payload: EscalationExecuteRequest,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> EscalationExecutionRead:
    service = _service(db, auth)
    execution = service.execute_escalation_policy(policy_id, payload)
    db.commit()
    db.refresh(execution)
    return EscalationExecutionRead.model_validate(execution)


# ── Correlation Rules ────────────────────────────────────────────────────────


@router.get("/correlation-rules", response_model=AlertCorrelationRulePage)
def list_correlation_rules(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    enabled: bool | None = Query(None),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> AlertCorrelationRulePage:
    service = _service(db, auth)
    result = service.list_correlation_rules(page=page, page_size=page_size, enabled=enabled, search=search)
    return _correlation_page(result)


@router.post(
    "/correlation-rules",
    response_model=AlertCorrelationRuleRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_correlation_rule(
    payload: AlertCorrelationRuleCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> AlertCorrelationRuleRead:
    service = _service(db, auth)
    rule = service.create_correlation_rule(payload)
    db.commit()
    db.refresh(rule)
    return AlertCorrelationRuleRead.model_validate(rule)


@router.get("/correlation-rules/{rule_id}", response_model=AlertCorrelationRuleRead)
def get_correlation_rule(
    rule_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> AlertCorrelationRuleRead:
    service = _service(db, auth)
    rule = service.get_correlation_rule(rule_id)
    return AlertCorrelationRuleRead.model_validate(rule)


@router.patch(
    "/correlation-rules/{rule_id}",
    response_model=AlertCorrelationRuleRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_correlation_rule(
    rule_id: str,
    payload: AlertCorrelationRuleUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> AlertCorrelationRuleRead:
    service = _service(db, auth)
    rule = service.update_correlation_rule(rule_id, payload)
    db.commit()
    db.refresh(rule)
    return AlertCorrelationRuleRead.model_validate(rule)


@router.delete(
    "/correlation-rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_correlation_rule(
    rule_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_correlation_rule(rule_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── Alert Silences ───────────────────────────────────────────────────────────


@router.get("/silences", response_model=AlertSilencePage)
def list_silences(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    active: bool | None = Query(None),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> AlertSilencePage:
    result = _service(db, auth).list_silences(
        page=page, page_size=page_size, active=active, search=search
    )
    return _silence_page(result)


@router.post(
    "/silences",
    response_model=AlertSilenceRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_silence(
    payload: AlertSilenceCreate,
    *,
    auth: SilenceAuth,
    db: Session = Depends(get_db_session),
) -> AlertSilenceRead:
    silence = _service(db, auth).create_silence(payload)
    db.commit()
    db.refresh(silence)
    return AlertSilenceRead.model_validate(silence)


@router.get("/silences/{silence_id}", response_model=AlertSilenceRead)
def get_silence(
    silence_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> AlertSilenceRead:
    return AlertSilenceRead.model_validate(_service(db, auth).get_silence(silence_id))


@router.patch(
    "/silences/{silence_id}",
    response_model=AlertSilenceRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_silence(
    silence_id: str,
    payload: AlertSilenceUpdate,
    *,
    auth: SilenceAuth,
    db: Session = Depends(get_db_session),
) -> AlertSilenceRead:
    silence = _service(db, auth).update_silence(silence_id, payload)
    db.commit()
    db.refresh(silence)
    return AlertSilenceRead.model_validate(silence)


@router.delete(
    "/silences/{silence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_silence(
    silence_id: str,
    *,
    auth: SilenceAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db, auth).delete_silence(silence_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── On-Call Schedules ────────────────────────────────────────────────────────


@router.get("/oncall-schedules", response_model=OnCallSchedulePage)
def list_oncall_schedules(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> OnCallSchedulePage:
    service = _service(db, auth)
    result = service.list_oncall_schedules(page=page, page_size=page_size, search=search)
    return _oncall_page(result)


@router.post(
    "/oncall-schedules",
    response_model=OnCallScheduleRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_oncall_schedule(
    payload: OnCallScheduleCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> OnCallScheduleRead:
    service = _service(db, auth)
    schedule = service.create_oncall_schedule(payload)
    db.commit()
    db.refresh(schedule)
    return OnCallScheduleRead.model_validate(schedule)


@router.get("/oncall-schedules/{schedule_id}", response_model=OnCallScheduleRead)
def get_oncall_schedule(
    schedule_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> OnCallScheduleRead:
    service = _service(db, auth)
    schedule = service.get_oncall_schedule(schedule_id)
    return OnCallScheduleRead.model_validate(schedule)


@router.patch(
    "/oncall-schedules/{schedule_id}",
    response_model=OnCallScheduleRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_oncall_schedule(
    schedule_id: str,
    payload: OnCallScheduleUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> OnCallScheduleRead:
    service = _service(db, auth)
    schedule = service.update_oncall_schedule(schedule_id, payload)
    db.commit()
    db.refresh(schedule)
    return OnCallScheduleRead.model_validate(schedule)


@router.delete(
    "/oncall-schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_oncall_schedule(
    schedule_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_oncall_schedule(schedule_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── Notification Channels ────────────────────────────────────────────────────


@router.get("/notification-channels", response_model=NotificationChannelPage)
def list_notification_channels(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    enabled: bool | None = Query(None),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationChannelPage:
    service = _service(db, auth)
    result = service.list_notification_channels(
        page=page, page_size=page_size, enabled=enabled, search=search
    )
    return _channel_page(result, service)


@router.post(
    "/notification-channels",
    response_model=NotificationChannelRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_notification_channel(
    payload: NotificationChannelCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationChannelRead:
    service = _service(db, auth)
    channel = service.create_notification_channel(payload)
    db.commit()
    db.refresh(channel)
    data = service._serialize_channel(channel)
    return NotificationChannelRead.model_validate(data)


@router.get("/notification-channels/{channel_id}", response_model=NotificationChannelRead)
def get_notification_channel(
    channel_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationChannelRead:
    service = _service(db, auth)
    channel = service.get_notification_channel(channel_id)
    return NotificationChannelRead.model_validate(service._serialize_channel(channel))


@router.patch(
    "/notification-channels/{channel_id}",
    response_model=NotificationChannelRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_notification_channel(
    channel_id: str,
    payload: NotificationChannelUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationChannelRead:
    service = _service(db, auth)
    channel = service.update_notification_channel(channel_id, payload)
    db.commit()
    db.refresh(channel)
    return NotificationChannelRead.model_validate(service._serialize_channel(channel))


@router.delete(
    "/notification-channels/{channel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_notification_channel(
    channel_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_notification_channel(channel_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/notification-channels/{channel_id}/test",
    response_model=NotificationChannelTestResult,
    dependencies=[Depends(rate_limit_dependency(30, scope="alerting:mutate"))],
)
def test_notification_channel(
    channel_id: str,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationChannelTestResult:
    service = _service(db, auth)
    result = service.test_notification_channel(channel_id)
    db.commit()
    return NotificationChannelTestResult.model_validate(result)


@router.get("/notification-deliveries", response_model=NotificationDeliveryPage)
def list_notification_deliveries(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    status: str | None = Query(None),
    channel_id: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationDeliveryPage:
    service = _service(db, auth)
    result = service.list_notification_deliveries(
        page=page, page_size=page_size, status=status, channel_id=channel_id
    )
    return _delivery_page(result)


@router.get("/notification-dead-letters", response_model=NotificationDeadLetterPage)
def list_notification_dead_letters(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    channel_id: str | None = Query(None),
    unreplayed_only: bool = Query(False),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationDeadLetterPage:
    service = _service(db, auth)
    result = service.list_notification_dead_letters(
        page=page, page_size=page_size, channel_id=channel_id, unreplayed_only=unreplayed_only
    )
    return _dead_letter_page(result)


@router.post(
    "/notification-dead-letters/{dead_letter_id}/replay",
    response_model=NotificationDispatchResponse,
    dependencies=[Depends(rate_limit_dependency(30, scope="alerting:mutate"))],
)
def replay_notification_dead_letter(
    dead_letter_id: str,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationDispatchResponse:
    service = _service(db, auth)
    result = service.replay_notification_dead_letter(dead_letter_id)
    db.commit()
    deliveries = [NotificationDispatchResult.model_validate(item) for item in result["results"]]
    return NotificationDispatchResponse(
        deliveries=deliveries,
        total=len(deliveries),
        sent=sum(1 for d in deliveries if d.status == "sent"),
        failed=sum(1 for d in deliveries if d.status != "sent"),
    )


@router.get("/notification-routing-rules", response_model=NotificationRoutingRulePage)
def list_notification_routing_rules(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    enabled: bool | None = Query(None),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationRoutingRulePage:
    service = _service(db, auth)
    result = service.list_notification_routing_rules(
        page=page, page_size=page_size, enabled=enabled, search=search
    )
    return _routing_rule_page(result)


@router.post(
    "/notification-routing-rules",
    response_model=NotificationRoutingRuleRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_notification_routing_rule(
    payload: NotificationRoutingRuleCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationRoutingRuleRead:
    service = _service(db, auth)
    rule = service.create_notification_routing_rule(payload)
    db.commit()
    db.refresh(rule)
    return NotificationRoutingRuleRead.model_validate(rule)


@router.get("/notification-routing-rules/{rule_id}", response_model=NotificationRoutingRuleRead)
def get_notification_routing_rule(
    rule_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationRoutingRuleRead:
    service = _service(db, auth)
    rule = service.get_notification_routing_rule(rule_id)
    return NotificationRoutingRuleRead.model_validate(rule)


@router.patch(
    "/notification-routing-rules/{rule_id}",
    response_model=NotificationRoutingRuleRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_notification_routing_rule(
    rule_id: str,
    payload: NotificationRoutingRuleUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationRoutingRuleRead:
    service = _service(db, auth)
    rule = service.update_notification_routing_rule(rule_id, payload)
    db.commit()
    db.refresh(rule)
    return NotificationRoutingRuleRead.model_validate(rule)


@router.delete(
    "/notification-routing-rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_notification_routing_rule(
    rule_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_notification_routing_rule(rule_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/notification-templates", response_model=NotificationTemplatePage)
def list_notification_templates(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    template_type: str | None = Query(None),
    enabled: bool | None = Query(None),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationTemplatePage:
    service = _service(db, auth)
    result = service.list_notification_templates(
        page=page, page_size=page_size, template_type=template_type, enabled=enabled, search=search
    )
    return _template_page(result)


@router.post(
    "/notification-templates",
    response_model=NotificationTemplateRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_notification_template(
    payload: NotificationTemplateCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationTemplateRead:
    service = _service(db, auth)
    template = service.create_notification_template(payload)
    db.commit()
    db.refresh(template)
    return NotificationTemplateRead.model_validate(template)


@router.get("/notification-templates/{template_id}", response_model=NotificationTemplateRead)
def get_notification_template(
    template_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> NotificationTemplateRead:
    service = _service(db, auth)
    template = service.get_notification_template(template_id)
    return NotificationTemplateRead.model_validate(template)


@router.patch(
    "/notification-templates/{template_id}",
    response_model=NotificationTemplateRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_notification_template(
    template_id: str,
    payload: NotificationTemplateUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationTemplateRead:
    service = _service(db, auth)
    template = service.update_notification_template(template_id, payload)
    db.commit()
    db.refresh(template)
    return NotificationTemplateRead.model_validate(template)


@router.delete(
    "/notification-templates/{template_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_notification_template(
    template_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_notification_template(template_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/notifications/dispatch",
    response_model=NotificationDispatchResponse,
    dependencies=[Depends(rate_limit_dependency(30, scope="alerting:mutate"))],
)
def dispatch_notification(
    payload: NotificationDispatchRequest,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> NotificationDispatchResponse:
    service = _service(db, auth)
    results = service.dispatch_notification(payload)
    db.commit()
    deliveries = [NotificationDispatchResult.model_validate(item) for item in results]
    return NotificationDispatchResponse(
        deliveries=deliveries,
        total=len(deliveries),
        sent=sum(1 for d in deliveries if d.status == "sent"),
        failed=sum(1 for d in deliveries if d.status != "sent"),
    )


# ── SLO Definitions ──────────────────────────────────────────────────────────


@router.get("/slos", response_model=SloDefinitionPage)
def list_slos(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    search: str | None = Query(None),
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> SloDefinitionPage:
    service = _service(db, auth)
    result = service.list_slos(page=page, page_size=page_size, search=search)
    return _slo_page(result)


@router.post(
    "/slos",
    response_model=SloDefinitionRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def create_slo(
    payload: SloDefinitionCreate,
    *,
    auth: CreateAuth,
    db: Session = Depends(get_db_session),
) -> SloDefinitionRead:
    service = _service(db, auth)
    slo = service.create_slo(payload)
    db.commit()
    db.refresh(slo)
    return SloDefinitionRead.model_validate(slo)


@router.get("/slos/{slo_id}", response_model=SloDefinitionRead)
def get_slo(
    slo_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> SloDefinitionRead:
    service = _service(db, auth)
    slo = service.get_slo(slo_id)
    return SloDefinitionRead.model_validate(slo)


@router.patch(
    "/slos/{slo_id}",
    response_model=SloDefinitionRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def update_slo(
    slo_id: str,
    payload: SloDefinitionUpdate,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> SloDefinitionRead:
    service = _service(db, auth)
    slo = service.update_slo(slo_id, payload)
    db.commit()
    db.refresh(slo)
    return SloDefinitionRead.model_validate(slo)


@router.delete(
    "/slos/{slo_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def delete_slo(
    slo_id: str,
    *,
    auth: DeleteAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    service = _service(db, auth)
    service.delete_slo(slo_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/slos/{slo_id}/observe",
    response_model=SloDefinitionRead,
    dependencies=[Depends(rate_limit_dependency(60, scope="alerting:mutate"))],
)
def record_slo_observation(
    slo_id: str,
    payload: SloObservation,
    *,
    auth: UpdateAuth,
    db: Session = Depends(get_db_session),
) -> SloDefinitionRead:
    service = _service(db, auth)
    slo = service.record_slo_observation(slo_id, payload)
    db.commit()
    db.refresh(slo)
    return SloDefinitionRead.model_validate(slo)


@router.get("/slos/{slo_id}/burn-rate", response_model=SloBurnRateReport)
def get_slo_burn_rate(
    slo_id: str,
    *,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> SloBurnRateReport:
    service = _service(db, auth)
    report = service.slo_burn_rate_report(slo_id)
    return SloBurnRateReport.model_validate(report)
