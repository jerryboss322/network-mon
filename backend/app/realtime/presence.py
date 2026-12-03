"""Presence tracking for operators, agents and realtime subscribers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from app.db.base import utcnow


class PresenceState(str, Enum):
    """Connection state of a tracked participant."""

    ONLINE = "online"
    AWAY = "away"
    OFFLINE = "offline"


def _as_utc(value: datetime | None) -> datetime:
    moment = value or utcnow()
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


@dataclass(slots=True)
class PresenceRecord:
    """Last-known state for one participant."""

    participant_id: str
    kind: str = "operator"
    state: PresenceState = PresenceState.ONLINE
    topics: tuple[str, ...] = ()
    last_seen_at: datetime = field(default_factory=utcnow)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, now: datetime | None = None) -> dict[str, Any]:
        return {
            "participant_id": self.participant_id,
            "kind": self.kind,
            "state": self.state.value,
            "topics": list(self.topics),
            "last_seen_at": _as_utc(self.last_seen_at).isoformat(),
            "metadata": dict(self.metadata),
            "stale": self.is_stale(now=now),
        }

    def is_stale(self, *, now: datetime | None = None, ttl_seconds: int = 60) -> bool:
        reference = _as_utc(now)
        return (reference - _as_utc(self.last_seen_at)) > timedelta(seconds=ttl_seconds)


class PresenceTracker:
    """In-memory presence registry with heartbeat and TTL expiry."""

    def __init__(self, *, stale_after_seconds: int = 60) -> None:
        self.stale_after_seconds = max(1, stale_after_seconds)
        self._records: dict[str, PresenceRecord] = {}

    def heartbeat(
        self,
        participant_id: str,
        *,
        kind: str = "operator",
        topics: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
        at: datetime | None = None,
    ) -> PresenceRecord:
        record = self._records.get(participant_id)
        if record is None:
            record = PresenceRecord(participant_id=participant_id, kind=kind)
            self._records[participant_id] = record
        record.kind = kind
        record.topics = tuple(dict.fromkeys([*record.topics, *topics]))
        record.state = PresenceState.ONLINE
        record.last_seen_at = _as_utc(at)
        record.metadata = dict(metadata or record.metadata)
        return record

    def mark_away(self, participant_id: str) -> PresenceRecord:
        record = self._records[participant_id]
        record.state = PresenceState.AWAY
        return record

    def disconnect(self, participant_id: str) -> PresenceRecord | None:
        record = self._records.pop(participant_id, None)
        return record

    def get(self, participant_id: str, *, now: datetime | None = None) -> PresenceRecord | None:
        record = self._records.get(participant_id)
        if record is None:
            return None
        if record.is_stale(now=now, ttl_seconds=self.stale_after_seconds):
            record.state = PresenceState.OFFLINE
        return record

    def list(
        self,
        *,
        now: datetime | None = None,
        topic: str | None = None,
        state: PresenceState | str | None = None,
    ) -> list[dict[str, Any]]:
        records = []
        for participant_id in sorted(self._records):
            record = self.get(participant_id, now=now)
            if record is None:
                continue
            if topic and topic not in record.topics:
                continue
            if state is not None and record.state.value != str(state).split(".")[-1].lower():
                continue
            records.append(record.to_dict(now=now))
        return records

    def expire(self, *, now: datetime | None = None) -> list[str]:
        """Mark stale participants offline and return their identifiers."""
        expired: list[str] = []
        for record in self._records.values():
            if record.is_stale(now=now, ttl_seconds=self.stale_after_seconds):
                record.state = PresenceState.OFFLINE
                expired.append(record.participant_id)
        return expired

    def stats(self, *, now: datetime | None = None) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for record in self._records.values():
            self.get(record.participant_id, now=now)
            counts[record.state.value] = counts.get(record.state.value, 0) + 1
        return {
            "total": len(self._records),
            "by_state": counts,
            "stale_after_seconds": self.stale_after_seconds,
        }
