"""Report job orchestration, artifact history, and schedule evaluation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from app.core.exceptions import NotFoundError, ValidationError
from app.db.base import utcnow
from app.reporting.renderer import (
    ReportArtifact,
    ReportRenderer,
    ReportTable,
)
from app.reporting.templates import (
    ReportTemplate,
    ReportTemplateRegistry,
)


@dataclass(slots=True)
class ReportJob:
    """A queued or completed rendering request."""

    id: str
    name: str
    template_key: str
    format: str
    status: str = "pending"
    rows: int = 0
    artifact: ReportArtifact | None = None
    error: str | None = None
    requested_by: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    finished_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "template_key": self.template_key,
            "format": self.format,
            "status": self.status,
            "rows": self.rows,
            "error": self.error,
            "requested_by": self.requested_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "artifact": self.artifact.metadata() if self.artifact else None,
        }


@dataclass(frozen=True, slots=True)
class ReportSchedule:
    """Recurring report definition evaluated against wall-clock time."""

    id: str
    name: str
    template_key: str
    format: str
    interval_minutes: int
    last_run_at: datetime | None = None
    enabled: bool = True

    def is_due(self, *, at: datetime | None = None) -> bool:
        if not self.enabled or self.interval_minutes <= 0:
            return False
        reference = at or utcnow()
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=timezone.utc)
        last_run = self.last_run_at
        if last_run is None:
            return True
        if last_run.tzinfo is None:
            last_run = last_run.replace(tzinfo=timezone.utc)
        return reference - last_run >= timedelta(minutes=self.interval_minutes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "template_key": self.template_key,
            "format": self.format,
            "interval_minutes": self.interval_minutes,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "enabled": self.enabled,
        }


class ReportingService:
    """Render datasets with templates, track jobs, and evaluate schedules."""

    def __init__(
        self,
        *,
        templates: ReportTemplateRegistry | None = None,
        renderer: ReportRenderer | None = None,
        max_history: int = 50,
    ) -> None:
        self.templates = templates or ReportTemplateRegistry()
        self.renderer = renderer or ReportRenderer()
        self.max_history = max(1, max_history)
        self._jobs: dict[str, ReportJob] = {}
        self._artifacts: dict[str, ReportArtifact] = {}
        self._schedules: dict[str, ReportSchedule] = {}

    def list_templates(self, *, tag: str | None = None) -> list[dict[str, Any]]:
        return [template.to_dict() for template in self.templates.list(tag=tag)]

    def get_template(self, key: str) -> ReportTemplate:
        try:
            return self.templates.get(key)
        except KeyError as exc:
            raise NotFoundError(str(exc), error_code="REPORT_TEMPLATE_NOT_FOUND") from exc

    def register_template(self, template: ReportTemplate) -> dict[str, Any]:
        self.templates.register(template)
        return template.to_dict()

    def render_rows(
        self,
        *,
        name: str,
        template_key: str,
        rows: Sequence[Mapping[str, Any]],
        format: str = "csv",
        context: Mapping[str, Any] | None = None,
        max_rows: int | None = None,
        requested_by: str | None = None,
    ) -> ReportArtifact:
        template = self.get_template(template_key)
        projected = self.templates.project(template_key, list(rows))
        table = template.build_table(projected, context, max_rows=max_rows)
        return self._build_artifact(name, template, [table], format, requested_by)

    def render_tables(
        self,
        *,
        name: str,
        tables: Sequence[ReportTable],
        format: str = "csv",
        requested_by: str | None = None,
    ) -> ReportArtifact:
        return self._build_artifact(name, None, list(tables), format, requested_by)

    def _build_artifact(
        self,
        name: str,
        template: ReportTemplate | None,
        tables: list[ReportTable],
        format: str,
        requested_by: str | None,
    ) -> ReportArtifact:
        if format.strip().lower() not in ReportRenderer.supported_formats:
            raise ValidationError(
                f"Unsupported report format '{format}'", error_code="REPORT_FORMAT_INVALID"
            )
        artifact = self.renderer.render(
            name,
            tables,
            format=format,
        )
        self._artifacts[artifact.name] = artifact
        job = ReportJob(
            id=uuid4().hex,
            name=name,
            template_key=template.key if template else "custom",
            format=artifact.format,
            status="completed",
            rows=sum(len(table.rows) for table in tables),
            artifact=artifact,
            requested_by=requested_by,
            finished_at=utcnow(),
        )
        self._record_job(job)
        return artifact

    def _record_job(self, job: ReportJob) -> None:
        self._jobs[job.id] = job
        while len(self._jobs) > self.max_history:
            oldest = min(self._jobs.values(), key=lambda item: item.created_at)
            self._jobs.pop(oldest.id, None)

    def list_jobs(self, *, status: str | None = None) -> list[dict[str, Any]]:
        jobs = list(self._jobs.values())
        if status:
            jobs = [job for job in jobs if job.status == status]
        return [job.to_dict() for job in sorted(jobs, key=lambda item: item.created_at, reverse=True)]

    def get_job(self, job_id: str) -> ReportJob:
        job = self._jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Report job '{job_id}' not found", error_code="REPORT_JOB_NOT_FOUND")
        return job

    def artifact_for_job(self, job_id: str) -> ReportArtifact:
        job = self.get_job(job_id)
        if job.artifact is None:
            raise NotFoundError(
                f"Report job '{job_id}' has no artifact", error_code="REPORT_ARTIFACT_NOT_FOUND"
            )
        return job.artifact

    def create_schedule(
        self,
        *,
        name: str,
        template_key: str,
        format: str,
        interval_minutes: int,
        enabled: bool = True,
    ) -> ReportSchedule:
        self.get_template(template_key)
        if interval_minutes <= 0:
            raise ValidationError(
                "interval_minutes must be positive", error_code="REPORT_INTERVAL_INVALID"
            )
        schedule = ReportSchedule(
            id=uuid4().hex,
            name=name,
            template_key=template_key,
            format=format,
            interval_minutes=interval_minutes,
            enabled=enabled,
        )
        self._schedules[schedule.id] = schedule
        return schedule

    def list_schedules(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._schedules.values()]

    def due_schedules(self, *, at: datetime | None = None) -> list[ReportSchedule]:
        return [item for item in self._schedules.values() if item.is_due(at=at)]

    def mark_scheduled(self, schedule_id: str, *, at: datetime | None = None) -> ReportSchedule:
        schedule = self._schedules.get(schedule_id)
        if schedule is None:
            raise NotFoundError(
                f"Report schedule '{schedule_id}' not found", error_code="REPORT_SCHEDULE_NOT_FOUND"
            )
        updated = ReportSchedule(
            id=schedule.id,
            name=schedule.name,
            template_key=schedule.template_key,
            format=schedule.format,
            interval_minutes=schedule.interval_minutes,
            last_run_at=at or utcnow(),
            enabled=schedule.enabled,
        )
        self._schedules[schedule.id] = updated
        return updated

    def delete_schedule(self, schedule_id: str) -> None:
        if schedule_id not in self._schedules:
            raise NotFoundError(
                f"Report schedule '{schedule_id}' not found", error_code="REPORT_SCHEDULE_NOT_FOUND"
            )
        del self._schedules[schedule_id]
