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
    AlertStatsRead,
    AlertSuppressRequest,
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
