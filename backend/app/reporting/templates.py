"""Built-in report templates and deterministic variable substitution."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.reporting.renderer import ReportColumn, ReportTable, flatten_records

_VARIABLE_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*\}\}")


def resolve_path(context: Mapping[str, Any], path: str) -> Any:
    """Resolve a dotted variable path against a nested mapping."""
    current: Any = context
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return ""
        current = current[part]
    return current


def render_template(template: str, context: Mapping[str, Any]) -> str:
    """Replace ``{{variable}}`` placeholders with values from ``context``."""

    def substitute(match: re.Match[str]) -> str:
        value = resolve_path(context, match.group(1))
        if value is None:
            return ""
        if isinstance(value, bool):
            return "yes" if value else "no"
        return str(value)

    return _VARIABLE_RE.sub(substitute, template)


@dataclass(frozen=True, slots=True)
class ReportTemplate:
    """Reusable report definition with a title template and column layout."""

    key: str
    title: str
    description: str
    columns: tuple[ReportColumn, ...]
    summary_template: str = "{{count}} records for {{scope}}"
    tags: tuple[str, ...] = ()

    def build_table(
        self,
        rows: list[dict[str, Any]],
        context: Mapping[str, Any] | None = None,
        *,
        max_rows: int | None = None,
    ) -> ReportTable:
        ctx = dict(context or {})
        ctx.setdefault("count", len(rows))
        return ReportTable(
            title=render_template(self.title, ctx),
            columns=list(self.columns),
            rows=rows,
            max_rows=max_rows,
        )

    def summary(self, context: Mapping[str, Any] | None = None) -> str:
        ctx = dict(context or {})
        ctx.setdefault("count", 0)
        return render_template(self.summary_template, ctx)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "description": self.description,
            "columns": [
                {"key": column.key, "label": column.label} for column in self.columns
            ],
            "summary_template": self.summary_template,
            "tags": list(self.tags),
        }


class ReportTemplateRegistry:
    """In-memory registry with built-in operational report templates."""

    def __init__(self, templates: list[ReportTemplate] | None = None) -> None:
        self._templates: dict[str, ReportTemplate] = {}
        for template in templates or builtin_templates():
            self.register(template)

    def register(self, template: ReportTemplate) -> None:
        self._templates[template.key] = template

    def get(self, key: str) -> ReportTemplate:
        template = self._templates.get(key)
        if template is None:
            raise KeyError(f"Unknown report template '{key}'")
        return template

    def list(self, tag: str | None = None) -> list[ReportTemplate]:
        templates = list(self._templates.values())
        if tag:
            templates = [item for item in templates if tag in item.tags]
        return sorted(templates, key=lambda item: item.key)

    def project(self, key: str, records: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
        template = self.get(key)
        fields = [column.key for column in template.columns]
        return flatten_records(records, fields)


def builtin_templates() -> list[ReportTemplate]:
    """Return the shipped operational report templates."""
    return [
        ReportTemplate(
            key="inventory",
            title="Device inventory — {{scope}}",
            description="Filtered device inventory with lifecycle state.",
            columns=(
                ReportColumn("id", "ID"),
                ReportColumn("hostname", "Hostname"),
                ReportColumn("device_type", "Type"),
                ReportColumn("site_name", "Site"),
                ReportColumn("status", "Status"),
                ReportColumn("management_ip", "Management IP"),
            ),
            summary_template="{{count}} devices in {{scope}}",
            tags=("inventory", "operations"),
        ),
        ReportTemplate(
            key="availability",
            title="Availability report — {{scope}}",
            description="Reachability and latency by device over the reporting window.",
            columns=(
                ReportColumn("device_id", "Device"),
                ReportColumn("hostname", "Hostname"),
                ReportColumn("availability_pct", "Availability %"),
                ReportColumn("avg_rtt_ms", "Avg RTT (ms)"),
                ReportColumn("packet_loss_pct", "Loss %"),
            ),
            summary_template="{{count}} device samples, window {{window}}",
            tags=("telemetry", "slo"),
        ),
        ReportTemplate(
            key="alerts",
            title="Alert activity — {{scope}}",
            description="Firing and resolved alert events with severity.",
            columns=(
                ReportColumn("id", "Alert"),
                ReportColumn("title", "Title"),
                ReportColumn("severity", "Severity"),
                ReportColumn("status", "Status"),
                ReportColumn("rule_name", "Rule"),
                ReportColumn("triggered_at", "Triggered"),
            ),
            summary_template="{{count}} alerts for {{scope}}",
            tags=("alerting", "operations"),
        ),
        ReportTemplate(
            key="incidents",
            title="Incident register — {{scope}}",
            description="Open and resolved incidents with priority and duration.",
            columns=(
                ReportColumn("incident_number", "Number"),
                ReportColumn("title", "Title"),
                ReportColumn("priority", "Priority"),
                ReportColumn("severity", "Severity"),
                ReportColumn("status", "Status"),
                ReportColumn("mttr_minutes", "MTTR (min)"),
            ),
            summary_template="{{count}} incidents in {{scope}}",
            tags=("incidents", "operations"),
        ),
        ReportTemplate(
            key="compliance",
            title="Compliance posture — {{scope}}",
            description="Policy evaluation results with scores and failing checks.",
            columns=(
                ReportColumn("policy_name", "Policy"),
                ReportColumn("device_id", "Device"),
                ReportColumn("framework", "Framework"),
                ReportColumn("score", "Score"),
                ReportColumn("status", "Status"),
                ReportColumn("failed_checks", "Failed checks"),
            ),
            summary_template="{{count}} evaluations, posture {{posture}}",
            tags=("compliance", "security"),
        ),
        ReportTemplate(
            key="audit",
            title="Audit activity — {{scope}}",
            description="Actor-centric audit log summary for governance reviews.",
            columns=(
                ReportColumn("timestamp", "When"),
                ReportColumn("actor_email", "Actor"),
                ReportColumn("action", "Action"),
                ReportColumn("resource_type", "Resource"),
                ReportColumn("resource_id", "Resource ID"),
                ReportColumn("summary", "Summary"),
            ),
            summary_template="{{count}} audit entries for {{scope}}",
            tags=("governance", "security"),
        ),
    ]
