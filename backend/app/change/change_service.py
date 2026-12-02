"""Change management domain: windows, approvals, conflicts and communications.

This module implements the deterministic parts of network change control without
introducing new database tables. Change requests are plain data objects so they
can be created from API payloads, automation jobs, or import pipelines equally.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.db.base import utcnow


class ChangeState(str, Enum):
    """Lifecycle states for a network change request."""

    DRAFT = "draft"
    PENDING = "pending"
    APPROVED = "approved"
    SCHEDULED = "scheduled"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ChangeRisk(str, Enum):
    """Risk classification used to decide approval requirements."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


RISK_RANK: dict[ChangeRisk, int] = {
    ChangeRisk.LOW: 0,
    ChangeRisk.MEDIUM: 1,
    ChangeRisk.HIGH: 2,
}

APPROVAL_THRESHOLD = ChangeRisk.HIGH


def ensure_utc(value: datetime | None = None) -> datetime:
    """Return a timezone-aware UTC datetime."""
    moment = value or utcnow()
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


@dataclass(slots=True)
class ChangeRequest:
    """A scheduled or proposed configuration change."""

    id: str
    title: str
    description: str
    device_ids: tuple[str, ...]
    site_ids: tuple[str, ...]
    risk: ChangeRisk
    state: ChangeState = ChangeState.DRAFT
    requested_by: str | None = None
    approver: str | None = None
    window_start: datetime | None = None
    window_end: datetime | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    tags: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def needs_approval(self) -> bool:
        return RISK_RANK[self.risk] >= RISK_RANK[APPROVAL_THRESHOLD]

    @property
    def is_active(self) -> bool:
        return self.state in {ChangeState.SCHEDULED, ChangeState.IN_PROGRESS}

    @property
    def is_closed(self) -> bool:
        return self.state in {
            ChangeState.COMPLETED,
            ChangeState.FAILED,
            ChangeState.CANCELLED,
        }

    def overlaps(self, other: "ChangeRequest") -> bool:
        """Return True when two scheduled windows share any instant."""
        if not self.window_start or not self.window_end:
            return False
        if not other.window_start or not other.window_end:
            return False
        return self.window_start < other.window_end and other.window_start < self.window_end

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "device_ids": list(self.device_ids),
            "site_ids": list(self.site_ids),
            "risk": self.risk.value,
            "state": self.state.value,
            "requested_by": self.requested_by,
            "approver": self.approver,
            "window_start": self.window_start.isoformat() if self.window_start else None,
            "window_end": self.window_end.isoformat() if self.window_end else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "needs_approval": self.needs_approval,
            "tags": list(self.tags),
            "notes": list(self.notes),
        }


class ChangeConflictError(ConflictError):
    """Raised when a change overlaps another active change on the same asset."""

    def __init__(self, change_id: str, other_id: str) -> None:
        super().__init__(
            f"Change '{change_id}' conflicts with scheduled change '{other_id}'",
            error_code="CHANGE_WINDOW_CONFLICT",
            details={"change_id": change_id, "conflicting_change_id": other_id},
        )


class ChangeService:
    """Create, approve, schedule and execute deterministic change requests."""

    def __init__(self, *, max_history: int = 200) -> None:
        self._changes: dict[str, ChangeRequest] = {}
        self._max_history = max(1, max_history)

    def create(
        self,
        *,
        title: str,
        description: str = "",
        device_ids: Sequence[str] = (),
        site_ids: Sequence[str] = (),
        risk: ChangeRisk | str = ChangeRisk.LOW,
        requested_by: str | None = None,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        tags: Sequence[str] = (),
    ) -> ChangeRequest:
        normalized_risk = ChangeRisk(str(risk).split(".")[-1].lower())
        if window_start and window_end and ensure_utc(window_end) <= ensure_utc(window_start):
            raise ValidationError(
                "Change window end must be after start", error_code="CHANGE_WINDOW_INVALID"
            )
        change = ChangeRequest(
            id=uuid4().hex,
            title=title,
            description=description,
            device_ids=tuple(str(value) for value in device_ids),
            site_ids=tuple(str(value) for value in site_ids),
            risk=normalized_risk,
            requested_by=requested_by,
            window_start=ensure_utc(window_start) if window_start else None,
            window_end=ensure_utc(window_end) if window_end else None,
            tags=tuple(str(value) for value in tags),
        )
        self._changes[change.id] = change
        self._trim()
        return change

    def _trim(self) -> None:
        while len(self._changes) > self._max_history:
            oldest = min(self._changes.values(), key=lambda item: item.created_at)
            del self._changes[oldest.id]

    def get(self, change_id: str) -> ChangeRequest:
        change = self._changes.get(change_id)
        if change is None:
            raise NotFoundError(
                f"Change '{change_id}' not found", error_code="CHANGE_NOT_FOUND"
            )
        return change

    def list(
        self,
        *,
        state: ChangeState | str | None = None,
        risk: ChangeRisk | str | None = None,
        device_id: str | None = None,
        site_id: str | None = None,
    ) -> list[ChangeRequest]:
        changes = list(self._changes.values())
        if state is not None:
            changes = [item for item in changes if item.state.value == str(state)]
        if risk is not None:
            changes = [item for item in changes if item.risk.value == str(risk)]
        if device_id:
            changes = [item for item in changes if device_id in item.device_ids]
        if site_id:
            changes = [item for item in changes if site_id in item.site_ids]
        return sorted(changes, key=lambda item: item.created_at, reverse=True)

    def _replace(self, change: ChangeRequest, **updates: Any) -> ChangeRequest:
        updated = replace(change, **updates, updated_at=utcnow())
        self._changes[change.id] = updated
        return updated

    def approve(self, change_id: str, *, approver: str, note: str | None = None) -> ChangeRequest:
        change = self.get(change_id)
        if change.is_closed:
            raise ConflictError(
                f"Closed change '{change_id}' cannot be approved",
                error_code="CHANGE_ALREADY_CLOSED",
            )
        notes = tuple([*change.notes, note]) if note else change.notes
        return self._replace(change, state=ChangeState.APPROVED, approver=approver, notes=notes)

    def submit(self, change_id: str) -> ChangeRequest:
        change = self.get(change_id)
        if change.state not in {ChangeState.DRAFT, ChangeState.APPROVED}:
            raise ConflictError(
                f"Change '{change_id}' cannot be submitted from {change.state.value}",
                error_code="CHANGE_STATE_INVALID",
            )
        if change.window_start is None or change.window_end is None:
            raise ValidationError(
                "A change window is required before submission",
                error_code="CHANGE_WINDOW_MISSING",
            )
        target = (
            ChangeState.PENDING
            if change.needs_approval and change.approver is None
            else ChangeState.SCHEDULED
        )
        return self._replace(change, state=target)

    def check_conflicts(self, change_id: str) -> list[ChangeRequest]:
        change = self.get(change_id)
        conflicts: list[ChangeRequest] = []
        for other in self._changes.values():
            if other.id == change.id or not other.is_active:
                continue
            if not change.overlaps(other):
                continue
            shared_devices = set(change.device_ids) & set(other.device_ids)
            shared_sites = set(change.site_ids) & set(other.site_ids)
            if shared_devices or shared_sites:
                conflicts.append(other)
        return conflicts

    def schedule(
        self, change_id: str, *, start: datetime, end: datetime
    ) -> ChangeRequest:
        change = self.get(change_id)
        if ensure_utc(end) <= ensure_utc(start):
            raise ValidationError(
                "Change window end must be after start", error_code="CHANGE_WINDOW_INVALID"
            )
        updated = self._replace(
            change,
            window_start=ensure_utc(start),
            window_end=ensure_utc(end),
        )
        conflicts = self.check_conflicts(change_id)
        if conflicts:
            raise ChangeConflictError(change_id, conflicts[0].id)
        return updated

    def start(self, change_id: str, *, actor: str) -> ChangeRequest:
        change = self.get(change_id)
        if change.state not in {ChangeState.APPROVED, ChangeState.SCHEDULED}:
            raise ConflictError(
                f"Change '{change_id}' is not ready to start",
                error_code="CHANGE_STATE_INVALID",
            )
        if change.needs_approval and change.approver is None:
            raise ConflictError(
                "High-risk change requires an approver",
                error_code="CHANGE_APPROVAL_REQUIRED",
            )
        if self.check_conflicts(change_id):
            raise ChangeConflictError(change_id, self.check_conflicts(change_id)[0].id)
        note = f"Started by {actor}"
        return self._replace(
            change,
            state=ChangeState.IN_PROGRESS,
            notes=(*change.notes, note),
        )

    def complete(self, change_id: str, *, actor: str, success: bool = True) -> ChangeRequest:
        change = self.get(change_id)
        if change.state != ChangeState.IN_PROGRESS:
            raise ConflictError(
                f"Change '{change_id}' is not in progress",
                error_code="CHANGE_STATE_INVALID",
            )
        note = f"{'Completed' if success else 'Failed'} by {actor}"
        return self._replace(
            change,
            state=ChangeState.COMPLETED if success else ChangeState.FAILED,
            notes=(*change.notes, note),
        )

    def cancel(self, change_id: str, *, actor: str, reason: str = "") -> ChangeRequest:
        change = self.get(change_id)
        if change.is_closed:
            raise ConflictError(
                f"Change '{change_id}' is already closed",
                error_code="CHANGE_ALREADY_CLOSED",
            )
        note = f"Cancelled by {actor}" + (f": {reason}" if reason else "")
        return self._replace(
            change, state=ChangeState.CANCELLED, notes=(*change.notes, note)
        )

    def due_changes(self, *, at: datetime | None = None) -> list[ChangeRequest]:
        reference = ensure_utc(at)
        return [
            change
            for change in self._changes.values()
            if change.state == ChangeState.SCHEDULED
            and change.window_start is not None
            and change.window_start <= reference
        ]

    def audit_summary(self) -> dict[str, Any]:
        states: dict[str, int] = {}
        risks: dict[str, int] = {}
        for change in self._changes.values():
            states[change.state.value] = states.get(change.state.value, 0) + 1
            risks[change.risk.value] = risks.get(change.risk.value, 0) + 1
        return {
            "total": len(self._changes),
            "by_state": states,
            "by_risk": risks,
            "pending_approvals": len(
                [item for item in self._changes.values() if item.state == ChangeState.PENDING]
            ),
        }


def build_change_window(
    start: datetime,
    duration_minutes: int,
    *,
    buffer_minutes: int = 0,
) -> tuple[datetime, datetime]:
    """Build a UTC change window with an optional safety buffer."""
    if duration_minutes <= 0:
        raise ValidationError(
            "duration_minutes must be positive", error_code="CHANGE_DURATION_INVALID"
        )
    begin = ensure_utc(start)
    return begin, begin + timedelta(minutes=duration_minutes + max(0, buffer_minutes))
