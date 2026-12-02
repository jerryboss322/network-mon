"""Unit tests for deterministic change-control operations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.change.change_service import (
    ChangeConflictError,
    ChangeRisk,
    ChangeService,
    ChangeState,
    build_change_window,
)
from app.change.communications import ChangeCommunications
from app.core.exceptions import ConflictError, NotFoundError, ValidationError

NOW = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)


def _service() -> ChangeService:
    return ChangeService()


class TestChangeCreation:
    def test_create_and_list(self) -> None:
        service = _service()
        change = service.create(
            title="Upgrade core switch",
            description="IOS upgrade",
            device_ids=["dev-1"],
            site_ids=["site-1"],
            risk="high",
            requested_by="alice",
        )
        assert change.risk is ChangeRisk.HIGH
        assert change.needs_approval
        assert change.state is ChangeState.DRAFT
        assert service.get(change.id).id == change.id
        assert [item.id for item in service.list(device_id="dev-1")] == [change.id]
        assert not service.list(site_id="site-2")

    def test_invalid_window_rejected(self) -> None:
        with pytest.raises(ValidationError):
            _service().create(
                title="Bad window",
                window_start=NOW,
                window_end=NOW - timedelta(minutes=5),
            )

    def test_missing_change_raises(self) -> None:
        with pytest.raises(NotFoundError):
            _service().get("missing")

    def test_build_window(self) -> None:
        start, end = build_change_window(NOW, 30, buffer_minutes=10)
        assert end - start == timedelta(minutes=40)
        with pytest.raises(ValidationError):
            build_change_window(NOW, 0)


class TestChangeLifecycle:
    def test_low_risk_change_flow(self) -> None:
        service = _service()
        change = service.create(
            title="Restart interface", device_ids=["dev-1"], requested_by="alice"
        )
        service.schedule(change.id, start=NOW, end=NOW + timedelta(minutes=30))
        submitted = service.submit(change.id)
        assert submitted.state is ChangeState.SCHEDULED
        started = service.start(change.id, actor="bob")
        assert started.state is ChangeState.IN_PROGRESS
        finished = service.complete(change.id, actor="bob")
        assert finished.state is ChangeState.COMPLETED
        assert finished.is_closed
        assert "Completed by bob" in finished.notes

    def test_high_risk_requires_approval(self) -> None:
        service = _service()
        change = service.create(
            title="Core firmware", device_ids=["dev-1"], risk=ChangeRisk.HIGH
        )
        service.schedule(change.id, start=NOW, end=NOW + timedelta(minutes=30))
        pending = service.submit(change.id)
        assert pending.state is ChangeState.PENDING
        with pytest.raises(ConflictError):
            service.start(change.id, actor="bob")
        service.approve(change.id, approver="carol", note="Change board approved")
        service.submit(change.id)
        assert service.start(change.id, actor="bob").state is ChangeState.IN_PROGRESS

    def test_window_conflict_detected(self) -> None:
        service = _service()
        first = service.create(title="First", device_ids=["dev-1"])
        service.schedule(first.id, start=NOW, end=NOW + timedelta(minutes=60))
        service.submit(first.id)
        second = service.create(title="Second", device_ids=["dev-1"])
        with pytest.raises(ChangeConflictError):
            service.schedule(second.id, start=NOW + timedelta(minutes=30), end=NOW + timedelta(minutes=90))

    def test_due_changes(self) -> None:
        service = _service()
        change = service.create(title="Due", site_ids=["site-1"])
        service.schedule(change.id, start=NOW, end=NOW + timedelta(minutes=30))
        service.submit(change.id)
        assert [item.id for item in service.due_changes(at=NOW + timedelta(minutes=5))] == [change.id]

    def test_cancel_closed_change_rejected(self) -> None:
        service = _service()
        change = service.create(title="Cancel me")
        cancelled = service.cancel(change.id, actor="alice", reason="no longer needed")
        assert cancelled.state is ChangeState.CANCELLED
        with pytest.raises(ConflictError):
            service.cancel(change.id, actor="alice")

    def test_audit_summary(self) -> None:
        service = _service()
        service.create(title="Low", risk=ChangeRisk.LOW)
        service.create(title="High", risk=ChangeRisk.HIGH)
        summary = service.audit_summary()
        assert summary["total"] == 2
        assert summary["by_risk"]["high"] == 1
        assert summary["by_state"]["draft"] == 2


class TestChangeCommunications:
    def test_render_stage_messages(self) -> None:
        service = _service()
        change = service.create(title="Upgrade", device_ids=["dev-1"], requested_by="alice")
        service.schedule(change.id, start=NOW, end=NOW + timedelta(minutes=30))
        comms = ChangeCommunications()
        announce = comms.render(change, "announce")
        assert announce.audience == "operations"
        assert "Upgrade" in announce.subject
        assert change.id in announce.body
        plan = comms.plan(change)
        assert [item.stage for item in plan] == ["announce", "start", "complete"]

    def test_unknown_stage_raises(self) -> None:
        change = _service().create(title="Upgrade")
        with pytest.raises(KeyError):
            ChangeCommunications().render(change, "unknown")
