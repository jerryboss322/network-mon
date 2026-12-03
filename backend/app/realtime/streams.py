"""Replayable per-topic streams for realtime consumers."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from app.core.exceptions import NotFoundError, ValidationError


@dataclass(frozen=True, slots=True)
class StreamEvent:
    """One immutable event stored in a topic stream."""

    id: str
    topic: str
    sequence: int
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "topic": self.topic,
            "sequence": self.sequence,
            "payload": dict(self.payload),
        }


class ReplayBuffer:
    """Bounded ring buffer of ordered events for one topic."""

    def __init__(self, topic: str, *, capacity: int = 200) -> None:
        if capacity < 1:
            raise ValidationError("capacity must be positive", error_code="REPLAY_CAPACITY_INVALID")
        self.topic = topic
        self.capacity = capacity
        self._events: deque[StreamEvent] = deque()
        self._sequence = 0

    @property
    def latest_sequence(self) -> int:
        return self._sequence

    @property
    def oldest_sequence(self) -> int:
        return self._events[0].sequence if self._events else 0

    def append(self, payload: Mapping[str, Any]) -> StreamEvent:
        self._sequence += 1
        event = StreamEvent(
            id=uuid4().hex,
            topic=self.topic,
            sequence=self._sequence,
            payload=dict(payload),
        )
        self._events.append(event)
        while len(self._events) > self.capacity:
            self._events.popleft()
        return event

    def since(self, sequence: int, *, limit: int = 100) -> list[dict[str, Any]]:
        return [
            event.to_dict()
            for event in self._events
            if event.sequence > sequence
        ][: max(0, limit)]

    def list(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return [event.to_dict() for event in list(self._events)[-max(0, limit) :]]

    def stats(self) -> dict[str, Any]:
        return {
            "topic": self.topic,
            "capacity": self.capacity,
            "size": len(self._events),
            "oldest_sequence": self.oldest_sequence,
            "latest_sequence": self.latest_sequence,
        }


class TopicStreamRegistry:
    """Registry of replay buffers with fan-out and bounded history."""

    def __init__(self, *, capacity: int = 200) -> None:
        self.capacity = capacity
        self._buffers: dict[str, ReplayBuffer] = defaultdict(
            lambda: ReplayBuffer("unknown", capacity=self.capacity)
        )

    def publish(self, topic: str, payload: Mapping[str, Any]) -> StreamEvent:
        return self.buffer(topic).append(payload)

    def publish_many(self, topic: str, payloads: Iterable[Mapping[str, Any]]) -> list[StreamEvent]:
        return [self.publish(topic, payload) for payload in payloads]

    def buffer(self, topic: str) -> ReplayBuffer:
        if topic not in self._buffers:
            buffer = ReplayBuffer(topic, capacity=self.capacity)
            self._buffers[topic] = buffer
        return self._buffers[topic]

    def get_event(self, topic: str, sequence: int) -> dict[str, Any]:
        for event in self.buffer(topic).list(limit=self.capacity):
            if event["sequence"] == sequence:
                return event
        raise NotFoundError(
            f"Event {sequence} not found on topic '{topic}'", error_code="STREAM_EVENT_NOT_FOUND"
        )

    def replay(self, topic: str, *, since: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        return self.buffer(topic).since(since, limit=limit)

    def topics(self) -> list[str]:
        return sorted(self._buffers)

    def stats(self) -> dict[str, Any]:
        return {topic: buffer.stats() for topic, buffer in sorted(self._buffers.items())}
