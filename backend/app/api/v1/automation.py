"""Configuration management, compliance, playbook, report, and plugin API (v1).

Exposes the :class:`~app.automation.automation_service.AutomationService` domain
layer over HTTP:

- **Config snapshots & diffs** (``/config-snapshots``, ``/config-diffs``):
  versioned device configuration backups, SHA-256 drift detection, and unified
  diffs with risk scoring.
- **Compliance** (``/compliance``): CIS/NIST/PCI/custom policy CRUD, scored
  per-device evaluations, and fleet posture summaries.
- **Playbooks** (``/playbooks``): multi-step remediation workflows with a
  deterministic, side-effect-free step executor and run history.
- **Reports** (``/reports``): recurring schedules and generated artifacts.
- **Plugins** (``/plugins``): extensible platform extension registry with secret
  redaction.

All mutating handlers commit the request session; the service layer only flushes.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_db_session, require_permission
from app.automation.automation_service import AutomationService
from app.core.security import Permission
from app.schemas.common import PaginatedResponse

router = APIRouter(prefix="/automation", tags=["Automation & Governance"])

ReadConfig = Annotated[
    AuthContext, Depends(require_permission(Permission.CONFIG_BACKUP_READ))
]
WriteConfig = Annotated[
    AuthContext, Depends(require_permission(Permission.CONFIG_BACKUP_CREATE))
]
ReadCompliance = Annotated[
    AuthContext, Depends(require_permission(Permission.COMPLIANCE_READ))
]
CreateCompliance = Annotated[
    AuthContext, Depends(require_permission(Permission.COMPLIANCE_CREATE))
]
UpdateCompliance = Annotated[
    AuthContext, Depends(require_permission(Permission.COMPLIANCE_UPDATE))
]
DeleteCompliance = Annotated[
    AuthContext, Depends(require_permission(Permission.COMPLIANCE_DELETE))
]
AuditCompliance = Annotated[
    AuthContext, Depends(require_permission(Permission.COMPLIANCE_AUDIT))
]
ReadPlaybooks = Annotated[
    AuthContext, Depends(require_permission(Permission.PLAYBOOKS_READ))
]
CreatePlaybooks = Annotated[
    AuthContext, Depends(require_permission(Permission.PLAYBOOKS_CREATE))
]
UpdatePlaybooks = Annotated[
    AuthContext, Depends(require_permission(Permission.PLAYBOOKS_UPDATE))
]
DeletePlaybooks = Annotated[
    AuthContext, Depends(require_permission(Permission.PLAYBOOKS_DELETE))
]
ExecutePlaybooks = Annotated[
    AuthContext, Depends(require_permission(Permission.PLAYBOOKS_EXECUTE))
]
ReadAdmin = Annotated[
    AuthContext, Depends(require_permission(Permission.ADMIN_SYSTEM_READ))
]
ConfigAdmin = Annotated[
    AuthContext, Depends(require_permission(Permission.ADMIN_SYSTEM_CONFIG))
]


def _service(db: Session) -> AutomationService:
    return AutomationService(db)


def _page(result: Any) -> PaginatedResponse[Any]:
    return PaginatedResponse.create(
        items=list(result.items),
        total=result.total,
        page=result.page,
        page_size=result.page_size,
    )


# ---------------------------------------------------------------------------
# Configuration snapshots & diffs
# ---------------------------------------------------------------------------


@router.post(
    "/config-snapshots",
    status_code=status.HTTP_201_CREATED,
    summary="Capture a device configuration snapshot",
)
def capture_snapshot(
    payload: dict,
    auth: WriteConfig,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    snap = _service(db).capture_snapshot(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return snap


@router.get("/config-snapshots", summary="List configuration snapshots")
def list_snapshots(
    auth: ReadConfig,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    device_id: str | None = Query(default=None),
    config_type: str | None = Query(default=None),
) -> PaginatedResponse[Any]:
    result = _service(db).list_snapshots(
        auth.org_id,
        device_id=device_id,
        config_type=config_type,
        page=page,
        page_size=page_size,
    )
    return _page(result)


@router.get(
    "/config-snapshots/{snapshot_id}",
    summary="Get a configuration snapshot with full content",
)
def get_snapshot(
    snapshot_id: str,
    auth: ReadConfig,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_snapshot(auth.org_id, snapshot_id, include_content=True)


@router.delete(
    "/config-snapshots/{snapshot_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a configuration snapshot",
)
def delete_snapshot(
    snapshot_id: str,
    auth: WriteConfig,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_snapshot(
        auth.org_id,
        snapshot_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/config-diffs", summary="Compute a unified diff between two snapshots")
def diff_snapshots(
    payload: dict,
    auth: ReadConfig,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    diff = _service(db).diff_snapshots(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
        persist=bool(payload.get("persist", True)),
    )
    db.commit()
    return diff


# ---------------------------------------------------------------------------
# Compliance policies & evaluations
# ---------------------------------------------------------------------------


@router.post(
    "/compliance/policies",
    status_code=status.HTTP_201_CREATED,
    summary="Create a compliance policy",
)
def create_policy(
    payload: dict,
    auth: CreateCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    policy = _service(db).create_policy(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return policy


@router.get("/compliance/policies", summary="List compliance policies")
def list_policies(
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    framework: str | None = Query(default=None),
) -> PaginatedResponse[Any]:
    result = _service(db).list_policies(
        auth.org_id, framework=framework, page=page, page_size=page_size
    )
    return _page(result)


@router.get("/compliance/policies/{policy_id}", summary="Get a compliance policy")
def get_policy(
    policy_id: str,
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_policy(auth.org_id, policy_id)


@router.patch("/compliance/policies/{policy_id}", summary="Update a compliance policy")
def update_policy(
    policy_id: str,
    payload: dict,
    auth: UpdateCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    policy = _service(db).update_policy(
        auth.org_id,
        policy_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return policy


@router.delete(
    "/compliance/policies/{policy_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a compliance policy",
)
def delete_policy(
    policy_id: str,
    auth: DeleteCompliance,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_policy(
        auth.org_id,
        policy_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/compliance/evaluations", summary="Evaluate a policy across devices")
def evaluate_compliance(
    payload: dict,
    auth: AuditCompliance,
    db: Session = Depends(get_db_session),
) -> list[dict[str, Any]]:
    results = _service(db).evaluate_compliance(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return results


@router.get("/compliance/evaluations", summary="List compliance evaluation results")
def list_evaluations(
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
    policy_id: str | None = Query(default=None),
    device_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    return _service(db).list_evaluations(
        auth.org_id,
        policy_id=policy_id,
        device_id=device_id,
        status=status,
        limit=limit,
    )


@router.get("/compliance/posture", summary="Fleet compliance posture summary")
def posture_summary(
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).posture_summary(auth.org_id)


# ---------------------------------------------------------------------------
# Playbooks & runs
# ---------------------------------------------------------------------------


@router.post(
    "/playbooks",
    status_code=status.HTTP_201_CREATED,
    summary="Create an automation playbook",
)
def create_playbook(
    payload: dict,
    auth: CreatePlaybooks,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    playbook = _service(db).create_playbook(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return playbook


@router.get("/playbooks", summary="List automation playbooks")
def list_playbooks(
    auth: ReadPlaybooks,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    trigger_type: str | None = Query(default=None),
) -> PaginatedResponse[Any]:
    result = _service(db).list_playbooks(
        auth.org_id, trigger_type=trigger_type, page=page, page_size=page_size
    )
    return _page(result)


@router.get("/playbooks/{playbook_id}", summary="Get an automation playbook")
def get_playbook(
    playbook_id: str,
    auth: ReadPlaybooks,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_playbook(auth.org_id, playbook_id)


@router.patch("/playbooks/{playbook_id}", summary="Update an automation playbook")
def update_playbook(
    playbook_id: str,
    payload: dict,
    auth: UpdatePlaybooks,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    playbook = _service(db).update_playbook(
        auth.org_id,
        playbook_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return playbook


@router.delete(
    "/playbooks/{playbook_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an automation playbook",
)
def delete_playbook(
    playbook_id: str,
    auth: DeletePlaybooks,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_playbook(
        auth.org_id,
        playbook_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/playbooks/{playbook_id}/execute", summary="Execute a playbook")
def execute_playbook(
    playbook_id: str,
    payload: dict,
    auth: ExecutePlaybooks,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    run = _service(db).execute_playbook(
        auth.org_id,
        playbook_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return run


@router.get("/playbooks/{playbook_id}/runs", summary="List runs for a playbook")
def list_playbook_runs(
    playbook_id: str,
    auth: ReadPlaybooks,
    db: Session = Depends(get_db_session),
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    return _service(db).list_playbook_runs(
        auth.org_id, playbook_id=playbook_id, status=status, limit=limit
    )


# ---------------------------------------------------------------------------
# Report schedules & generated reports
# ---------------------------------------------------------------------------


@router.post(
    "/reports/schedules",
    status_code=status.HTTP_201_CREATED,
    summary="Create a recurring report schedule",
)
def create_schedule(
    payload: dict,
    auth: CreateCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    sched = _service(db).create_schedule(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return sched


@router.get("/reports/schedules", summary="List report schedules")
def list_schedules(
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
) -> PaginatedResponse[Any]:
    result = _service(db).list_schedules(
        auth.org_id, page=page, page_size=page_size
    )
    return _page(result)


@router.get("/reports/schedules/{schedule_id}", summary="Get a report schedule")
def get_schedule(
    schedule_id: str,
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_schedule(auth.org_id, schedule_id)


@router.delete(
    "/reports/schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a report schedule",
)
def delete_schedule(
    schedule_id: str,
    auth: CreateCompliance,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_schedule(
        auth.org_id,
        schedule_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/reports/generate", summary="Generate a report artifact")
def generate_report(
    payload: dict,
    auth: AuditCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    report = _service(db).generate_report(
        auth.org_id,
        payload.get("schedule_id"),
        report_type=payload.get("report_type"),
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return report


@router.get("/reports", summary="List generated report artifacts")
def list_generated_reports(
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
    schedule_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    return _service(db).list_generated_reports(
        auth.org_id, schedule_id=schedule_id, limit=limit
    )


@router.get("/reports/{report_id}/content", summary="Fetch a report's rendered content")
def get_report_content(
    report_id: str,
    auth: ReadCompliance,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_report_content(auth.org_id, report_id)


# ---------------------------------------------------------------------------
# Plugin registry
# ---------------------------------------------------------------------------


@router.post(
    "/plugins",
    status_code=status.HTTP_201_CREATED,
    summary="Register a platform plugin",
)
def register_plugin(
    payload: dict,
    auth: ConfigAdmin,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    plugin = _service(db).register_plugin(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return plugin


@router.get("/plugins", summary="List registered plugins")
def list_plugins(
    auth: ReadAdmin,
    db: Session = Depends(get_db_session),
    enabled_only: bool = Query(default=False),
) -> list[dict[str, Any]]:
    return _service(db).list_plugins(auth.org_id, enabled_only=enabled_only)


@router.delete(
    "/plugins/{plugin_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a registered plugin",
)
def delete_plugin(
    plugin_id: str,
    auth: ConfigAdmin,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_plugin(
        auth.org_id,
        plugin_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]