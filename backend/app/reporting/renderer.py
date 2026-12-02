"""Deterministic report rendering primitives (CSV, JSON, HTML).

The reporting domain deliberately avoids third-party rendering engines: report
artifacts are generated from plain tabular data so the same code runs inside a
serverless request handler without native dependencies or a browser.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.db.base import utcnow


def utc_iso(value: datetime | None = None) -> str:
    """Return an ISO-8601 UTC timestamp suitable for report metadata."""
    moment = value or utcnow()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class ReportColumn:
    """A single rendered column with a stable key and human-readable label."""

    key: str
    label: str
    width: int | None = None
    align: str = "left"

    def cell(self, row: Mapping[str, Any]) -> str:
        value = row.get(self.key, "")
        if value is None:
            return ""
        if isinstance(value, bool):
            return "yes" if value else "no"
        if isinstance(value, float):
            return f"{value:.2f}"
        if isinstance(value, (list, tuple, set)):
            return ", ".join(str(item) for item in value)
        if isinstance(value, dict):
            return json.dumps(value, sort_keys=True, separators=(",", ":"))
        return str(value)


@dataclass(slots=True)
class ReportTable:
    """Tabular dataset with ordering and row-limit controls."""

    title: str
    columns: list[ReportColumn]
    rows: list[dict[str, Any]] = field(default_factory=list)
    order_by: str | None = None
    descending: bool = False
    max_rows: int | None = None

    def sorted_rows(self) -> list[dict[str, Any]]:
        rows = list(self.rows)
        if self.order_by:
            rows.sort(
                key=lambda row: (row.get(self.order_by) is None, str(row.get(self.order_by, ""))),
                reverse=self.descending,
            )
        if self.max_rows is not None:
            rows = rows[: max(0, self.max_rows)]
        return rows

    def summary(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "columns": [column.key for column in self.columns],
            "row_count": len(self.rows),
            "order_by": self.order_by,
            "descending": self.descending,
        }


@dataclass(frozen=True, slots=True)
class ReportArtifact:
    """Rendered report bytes plus descriptive metadata."""

    name: str
    format: str
    content_type: str
    body: str
    generated_at: str
    table_summaries: tuple[dict[str, Any], ...] = ()

    @property
    def size_bytes(self) -> int:
        return len(self.body.encode("utf-8"))

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "format": self.format,
            "content_type": self.content_type,
            "generated_at": self.generated_at,
            "size_bytes": self.size_bytes,
            "tables": list(self.table_summaries),
        }


class ReportRenderer:
    """Render one or more :class:`ReportTable` objects into an artifact."""

    supported_formats = ("csv", "json", "html", "markdown")

    def render(
        self,
        name: str,
        tables: Sequence[ReportTable],
        *,
        format: str = "csv",
        generated_at: datetime | None = None,
    ) -> ReportArtifact:
        normalized = format.strip().lower()
        if normalized not in self.supported_formats:
            raise ValueError(
                f"Unsupported report format '{format}'. Expected one of {self.supported_formats}."
            )
        renderer = getattr(self, f"_render_{normalized}")
        body = renderer(tables)
        content_types = {
            "csv": "text/csv; charset=utf-8",
            "json": "application/json",
            "html": "text/html; charset=utf-8",
            "markdown": "text/markdown; charset=utf-8",
        }
        return ReportArtifact(
            name=name,
            format=normalized,
            content_type=content_types[normalized],
            body=body,
            generated_at=utc_iso(generated_at),
            table_summaries=tuple(table.summary() for table in tables),
        )

    @staticmethod
    def _render_csv(tables: Sequence[ReportTable]) -> str:
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        for index, table in enumerate(tables):
            if index:
                writer.writerow([])
            writer.writerow([f"# {table.title}"])
            writer.writerow([column.label for column in table.columns])
            for row in table.sorted_rows():
                writer.writerow([column.cell(row) for column in table.columns])
        return output.getvalue()

    @staticmethod
    def _render_json(tables: Sequence[ReportTable]) -> str:
        payload = {
            "generated_at": utc_iso(),
            "tables": [
                {
                    "title": table.title,
                    "columns": [
                        {"key": column.key, "label": column.label}
                        for column in table.columns
                    ],
                    "rows": [
                        {column.key: row.get(column.key) for column in table.columns}
                        for row in table.sorted_rows()
                    ],
                }
                for table in tables
            ],
        }
        return json.dumps(payload, indent=2, sort_keys=True, default=str)

    @staticmethod
    def _render_html(tables: Sequence[ReportTable]) -> str:
        parts = [
            "<!doctype html>",
            "<html lang='en'><head><meta charset='utf-8'>",
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#111}",
            "table{border-collapse:collapse;width:100%;margin-bottom:2rem}",
            "th,td{border:1px solid #ddd;padding:.5rem;text-align:left}</style>",
            "<title>NetPulse report</title></head><body>",
        ]
        for table in tables:
            parts.append(f"<h2>{html.escape(table.title)}</h2><table><thead><tr>")
            parts.extend(f"<th>{html.escape(column.label)}</th>" for column in table.columns)
            parts.append("</tr></thead><tbody>")
            for row in table.sorted_rows():
                parts.append("<tr>")
                parts.extend(
                    f"<td>{html.escape(column.cell(row))}</td>" for column in table.columns
                )
                parts.append("</tr>")
            parts.append("</tbody></table>")
        parts.append(f"<footer><small>Generated {utc_iso()}</small></footer></body></html>")
        return "\n".join(parts)

    @staticmethod
    def _render_markdown(tables: Sequence[ReportTable]) -> str:
        parts = [f"# NetPulse report", "", f"_Generated {utc_iso()}_", ""]
        for table in tables:
            parts.extend([f"## {table.title}", ""])
            parts.append("| " + " | ".join(column.label for column in table.columns) + " |")
            parts.append("| " + " | ".join("---" for _ in table.columns) + " |")
            for row in table.sorted_rows():
                cells = [column.cell(row).replace("|", "\\|") for column in table.columns]
                parts.append("| " + " | ".join(cells) + " |")
            parts.append("")
        return "\n".join(parts)


def flatten_records(
    records: Iterable[Mapping[str, Any]],
    fields: Sequence[str],
    *,
    missing: Any = "",
) -> list[dict[str, Any]]:
    """Project arbitrary mappings onto a fixed field list for stable rendering."""
    return [{field_name: record.get(field_name, missing) for field_name in fields} for record in records]
