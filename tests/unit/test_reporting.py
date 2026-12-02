"""Unit tests for deterministic report rendering, templates and jobs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.exceptions import NotFoundError, ValidationError
from app.reporting.renderer import (
    ReportColumn,
    ReportRenderer,
    ReportTable,
    flatten_records,
)
from app.reporting.reporting_service import ReportingService
from app.reporting.templates import (
    ReportTemplate,
    ReportTemplateRegistry,
    builtin_templates,
    render_template,
    resolve_path,
)


ROWS = [
    {"id": "d1", "hostname": "rtr-01", "status": True, "unused": "drop"},
    {"id": "d2", "hostname": "sw-01", "status": False, "unused": "drop"},
]


def _table() -> ReportTable:
    return ReportTable(
        title="Devices",
        columns=[
            ReportColumn("id", "ID"),
            ReportColumn("hostname", "Hostname"),
            ReportColumn("status", "Managed"),
        ],
        rows=[dict(row) for row in ROWS],
    )


class TestReportRenderer:
    @pytest.mark.parametrize("format", ["csv", "json", "html", "markdown"])
    def test_all_formats_render_content(self, format: str) -> None:
        artifact = ReportRenderer().render("Devices", [_table()], format=format)
        assert artifact.format == format
        assert artifact.body
        assert artifact.size_bytes > 0
        assert artifact.metadata()["tables"][0]["row_count"] == 2

    def test_csv_escapes_and_orders_rows(self) -> None:
        table = _table()
        table.order_by = "hostname"
        table.descending = True
        body = ReportRenderer().render("Devices", [table], format="csv").body
        lines = body.strip().splitlines()
        assert lines[0] == "# Devices"
        assert lines[1] == "ID,Hostname,Managed"
        assert lines[2].startswith("d2,sw-01")
        assert "no" in lines[2]

    def test_json_contains_projected_columns_only(self) -> None:
        import json

        body = ReportRenderer().render("Devices", [_table()], format="json").body
        payload = json.loads(body)
        row = payload["tables"][0]["rows"][0]
        assert set(row) == {"id", "hostname", "status"}
        assert "unused" not in row

    def test_html_escapes_content(self) -> None:
        table = ReportTable(
            title="<script>",
            columns=[ReportColumn("name", "Name")],
            rows=[{"name": "<img src=x onerror=alert(1)>"}],
        )
        body = ReportRenderer().render("Unsafe", [table], format="html").body
        assert "<script>" not in body
        assert "&lt;img" in body

    def test_unsupported_format_rejected(self) -> None:
        with pytest.raises(ValueError):
            ReportRenderer().render("Devices", [_table()], format="pdf")

    def test_flatten_records_uses_missing_default(self) -> None:
        projected = flatten_records([{"a": 1}], ["a", "b"], missing="-")
        assert projected == [{"a": 1, "b": "-"}]


class TestTemplates:
    def test_builtin_templates_are_registered(self) -> None:
        registry = ReportTemplateRegistry()
        keys = {item.key for item in registry.list()}
        assert {"inventory", "availability", "alerts", "incidents", "compliance", "audit"} <= keys
        assert {item.key for item in registry.list(tag="security")} >= {"compliance", "audit"}

    def test_variable_resolution(self) -> None:
        context = {"scope": "site-1", "meta": {"count": 7}}
        assert resolve_path(context, "scope") == "site-1"
        assert resolve_path(context, "meta.count") == 7
        assert resolve_path(context, "meta.missing") == ""
        assert render_template("{{count}} of {{scope}}", {"count": 3, "scope": "x"}) == "3 of x"

    def test_template_builds_table_with_title_context(self) -> None:
        template = ReportTemplate(
            key="custom",
            title="Devices in {{scope}}",
            description="Custom",
            columns=(ReportColumn("id", "ID"),),
            summary_template="{{count}} rows",
        )
        table = template.build_table([{"id": "d1"}], {"scope": "lab"})
        assert table.title == "Devices in lab"
        assert template.summary({"count": 1}) == "1 rows"

    def test_unknown_template_raises(self) -> None:
        with pytest.raises(KeyError):
            ReportTemplateRegistry().get("missing")


class TestReportingService:
    def test_render_creates_job_and_artifact(self) -> None:
        service = ReportingService()
        artifact = service.render_rows(
            name="Inventory",
            template_key="inventory",
            rows=[{"id": "d1", "hostname": "rtr-01"}],
            context={"scope": "lab"},
            format="markdown",
        )
        assert "# NetPulse report" in artifact.body
        assert "Device inventory — lab" in artifact.body
        jobs = service.list_jobs()
        assert len(jobs) == 1
        assert jobs[0]["status"] == "completed"
        assert jobs[0]["artifact"]["format"] == "markdown"
        assert service.artifact_for_job(jobs[0]["id"]).body == artifact.body

    def test_history_is_bounded(self) -> None:
        service = ReportingService(max_history=2)
        for index in range(4):
            service.render_rows(
                name=f"Report {index}",
                template_key="inventory",
                rows=[],
                format="json",
            )
        assert len(service.list_jobs()) == 2

    def test_unknown_template_mapping(self) -> None:
        with pytest.raises(NotFoundError):
            ReportingService().render_rows(name="Bad", template_key="missing", rows=[])

    def test_invalid_format_validation(self) -> None:
        with pytest.raises(ValidationError):
            ReportingService().render_rows(
                name="Bad", template_key="inventory", rows=[], format="xml"
            )

    def test_schedule_due_and_completion(self) -> None:
        service = ReportingService()
        schedule = service.create_schedule(
            name="Daily inventory",
            template_key="inventory",
            format="csv",
            interval_minutes=1440,
        )
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        assert [item.id for item in service.due_schedules(at=now)] == [schedule.id]
        service.mark_scheduled(schedule.id, at=now)
        assert service.due_schedules(at=now) == []
        assert service.due_schedules(at=now + timedelta(minutes=1441))
        service.delete_schedule(schedule.id)
        assert service.list_schedules() == []

    def test_invalid_schedule_interval(self) -> None:
        with pytest.raises(ValidationError):
            ReportingService().create_schedule(
                name="Bad", template_key="inventory", format="csv", interval_minutes=0
            )
