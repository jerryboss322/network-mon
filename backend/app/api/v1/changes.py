"""Network change-control API (v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.change.change_service import ChangeRisk, ChangeService, ChangeState
from app.change.communications import ChangeCommunications
from app.core.security import Permission
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/changes", tags=["Change Management"])

ReadAuth = Annotated[AuthContext, Depends(require_permission(Permission.PLAYBOOKS_READ))]
MutateAuth = Annotated[AuthContext, Depends(require_permission(Permission.PLAYBOOKS_UPDATE))]
ApproveAuth = Annotated[AuthContext, Depends(require_permission(Permission.PLAYBOOKS_APPROVE))]
ExecuteAuth = Annotated[AuthContext, Depends(require_permission(Permission.PLAYBOOKS_EXECUTE))]

_service = ChangeService()
_communications = ChangeCommunications()


class ChangeCreate(BaseSchema):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    device_ids: list[str] = Field(default_factory=list)
    site_ids: list[str] = Field(default_factory=list)
    risk: ChangeRisk = ChangeRisk.LOW
    window_start: datetime | None = None
    window_end: datetime | None = None
    tags: list[str] = Field(default_factory=list)


class ApproveRequest(BaseSchema):
    approver: str
    note: str | None = None


class ScheduleRequest(BaseSchema):
    start: datetime
    end: datetime


class ActorRequest(BaseSchema):
    actor: str = "system"


class CompleteRequest(BaseSchema):
    actor: str = "system"
    success: bool = True


class CancelRequest(BaseSchema):
    actor: str = "system"
    reason: str = ""


@router.get("")
def list_changes(
    _auth: ReadAuth,
    state: ChangeState | None = Query(default=None),
    risk: ChangeRisk | None = Query(default=None),
    device_id: str | None = Query(default=None),
    site_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return [
        item.to_dict()
        for item in _service.list(state=state, risk=risk, device_id=device_id, site_id=site_id)
    ]


@router.get("/summary")
def change_summary(_auth: ReadAuth) -> dict[str, Any]:
    return _service.audit_summary()


@router.post("", status_code=status.HTTP_201_CREATED)
def create_change(_auth: MutateAuth, payload: ChangeCreate) -> dict[str, Any]:
    change = _service.create(
        title=payload.title,
        description=payload.description,
        device_ids=payload.device_ids,
        site_ids=payload.site_ids,
        risk=payload.risk,
        requested_by=_auth.email or _auth.user_id,
        window_start=payload.window_start,
        window_end=payload.window_end,
        tags=payload.tags,
    )
    return change.to_dict()


@router.get("/{change_id}")
def get_change(_auth: ReadAuth, change_id: str) -> dict[str, Any]:
    return _service.get(change_id).to_dict()


@router.post("/{change_id}/submit")
def submit_change(_auth: MutateAuth, change_id: str) -> dict[str, Any]:
    return _service.submit(change_id).to_dict()


@router.post("/{change_id}/approve")
def approve_change(
    _auth: ApproveAuth,
    change_id: str,
    payload: ApproveRequest,
) -> dict[str, Any]:
    return _service.approve(change_id, approver=payload.approver, note=payload.note).to_dict()


@router.patch("/{change_id}/schedule")
def schedule_change(
    _auth: MutateAuth,
    change_id: str,
    payload: ScheduleRequest,
) -> dict[str, Any]:
    return _service.schedule(change_id, start=payload.start, end=payload.end).to_dict()


@router.post("/{change_id}/start")
def start_change(
    _auth: ExecuteAuth,
    change_id: str,
    payload: ActorRequest,
) -> dict[str, Any]:
    return _service.start(change_id, actor=payload.actor).to_dict()


@router.post("/{change_id}/complete")
def complete_change(
    _auth: ExecuteAuth,
    change_id: str,
    payload: CompleteRequest,
) -> dict[str, Any]:
    return _service.complete(
        change_id, actor=payload.actor, success=payload.success
    ).to_dict()


@router.post("/{change_id}/cancel")
def cancel_change(
    _auth: MutateAuth,
    change_id: str,
    payload: CancelRequest,
) -> dict[str, Any]:
    return _service.cancel(
        change_id, actor=payload.actor, reason=payload.reason
    ).to_dict()


@router.get("/{change_id}/messages")
def change_messages(
    _auth: ReadAuth,
    change_id: str,
    stage: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    change = _service.get(change_id)
    if stage:
        return [_communications.render(change, stage).to_dict()]
    return [item.to_dict() for item in _communications.plan(change)]
