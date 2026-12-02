"""Report rendering job and schedule API (v1).

Exposes the in-process :class:`~app.reporting.reporting_service.ReportingService`
over HTTP. Artifacts are returned as plain strings with the correct media type;
no files are written to disk, keeping the API safe for serverless deployment.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.core.security import Permission
from app.reporting.reporting_service import ReportingService
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/reports", tags=["Reporting & Exports"])

ExportAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.DEVICES_EXPORT))
]

_service = ReportingService()


class RenderRequest(BaseSchema):
    """Render arbitrary rows through a named report template."""

    name: str = Field(min_length=2, max_length=150)
    template_key: str
    format: str = "csv"
    rows: list[dict[str, Any]] = Field(default_factory=list)
    context: dict[str, Any] = Field(default_factory=dict)
    max_rows: int | None = Field(default=None, ge=1, le=10_000)


class ScheduleRequest(BaseSchema):
    """Create a recurring report schedule."""

    name: str = Field(min_length=2, max_length=150)
    template_key: str
    format: str = "csv"
    interval_minutes: int = Field(..., ge=1, le=525_600)
    enabled: bool = True


@router.get("/templates")
def list_templates(
    _auth: ExportAuth,
    tag: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return _service.list_templates(tag=tag)


@router.post("/render")
def render_report(
    _auth: ExportAuth,
    payload: RenderRequest,
) -> Response:
    artifact = _service.render_rows(
        name=payload.name,
        template_key=payload.template_key,
        rows=payload.rows,
        format=payload.format,
        context=payload.context,
        max_rows=payload.max_rows,
    )
    return Response(content=artifact.body, media_type=artifact.content_type)


@router.get("/jobs")
def list_jobs(
    _auth: ExportAuth,
    status: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return _service.list_jobs(status=status)


@router.get("/jobs/{job_id}")
def get_job(
    _auth: ExportAuth,
    job_id: str,
) -> dict[str, Any]:
    return _service.get_job(job_id).to_dict()


@router.get("/jobs/{job_id}/artifact")
def get_artifact(
    _auth: ExportAuth,
    job_id: str,
) -> Response:
    artifact = _service.artifact_for_job(job_id)
    return Response(content=artifact.body, media_type=artifact.content_type)


@router.get("/schedules")
def list_schedules(
    _auth: ExportAuth,
) -> list[dict[str, Any]]:
    return _service.list_schedules()


@router.post("/schedules", status_code=201)
def create_schedule(
    _auth: ExportAuth,
    payload: ScheduleRequest,
) -> dict[str, Any]:
    schedule = _service.create_schedule(
        name=payload.name,
        template_key=payload.template_key,
        format=payload.format,
        interval_minutes=payload.interval_minutes,
        enabled=payload.enabled,
    )
    return schedule.to_dict()


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(
    _auth: ExportAuth,
    schedule_id: str,
) -> Response:
    _service.delete_schedule(schedule_id)
    return Response(status_code=204)
