"""Change communication templates and notification planning."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.change.change_service import ChangeRequest

_PLACEHOLDER = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")


def interpolate(template: str, values: Mapping[str, Any]) -> str:
    """Replace ``{{name}}`` placeholders with stringified values."""

    def replace(match: re.Match[str]) -> str:
        value = values.get(match.group(1), "")
        return "" if value is None else str(value)

    return _PLACEHOLDER.sub(replace, template)


@dataclass(frozen=True, slots=True)
class ChangeMessage:
    """A rendered communication for one change lifecycle stage."""

    stage: str
    audience: str
    subject: str
    body: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "audience": self.audience,
            "subject": self.subject,
            "body": self.body,
        }


class ChangeCommunications:
    """Build consistent stakeholder messages for change lifecycle events."""

    templates: dict[str, tuple[str, str, str]] = {
        "announce": (
            "operations",
            "Scheduled change: {{title}}",
            "Change {{id}} ({{risk}} risk) is scheduled for {{window_start}} to {{window_end}}.",
        ),
        "approval": (
            "approvers",
            "Approval required: {{title}}",
            "Please review high-risk change {{id}} requested by {{requested_by}}.",
        ),
        "start": (
            "operations",
            "Change started: {{title}}",
            "Change {{id}} is now in progress. Monitor affected devices closely.",
        ),
        "complete": (
            "stakeholders",
            "Change completed: {{title}}",
            "Change {{id}} completed successfully by {{actor}}.",
        ),
        "failure": (
            "stakeholders",
            "Change failed: {{title}}",
            "Change {{id}} failed. Investigation is required before retrying.",
        ),
        "cancel": (
            "stakeholders",
            "Change cancelled: {{title}}",
            "Change {{id}} was cancelled by {{actor}}. Reason: {{reason}}",
        ),
    }

    def render(
        self,
        change: ChangeRequest,
        stage: str,
        *,
        actor: str = "system",
        reason: str = "",
    ) -> ChangeMessage:
        if stage not in self.templates:
            raise KeyError(f"Unknown communication stage '{stage}'")
        audience, subject_template, body_template = self.templates[stage]
        values = {
            "id": change.id,
            "title": change.title,
            "risk": change.risk.value,
            "state": change.state.value,
            "requested_by": change.requested_by or "unknown",
            "actor": actor,
            "reason": reason or "not provided",
            "window_start": change.window_start.isoformat() if change.window_start else "TBD",
            "window_end": change.window_end.isoformat() if change.window_end else "TBD",
        }
        return ChangeMessage(
            stage=stage,
            audience=audience,
            subject=interpolate(subject_template, values),
            body=interpolate(body_template, values),
        )

    def plan(
        self,
        change: ChangeRequest,
        *,
        actor: str = "system",
        stages: list[str] | None = None,
    ) -> list[ChangeMessage]:
        selected = stages or ["announce", "start", "complete"]
        return [self.render(change, stage, actor=actor) for stage in selected]
