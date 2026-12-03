"""Backpressure controls for realtime stream fan-out."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class DropPolicy(str, Enum):
    """Behaviour when a bounded queue reaches capacity."""

    DROP_OLDEST = "drop_oldest"
    DROP_NEWEST = "drop_newest"
    BLOCK = "block"


@dataclass(slots=True)
class BackpressureDecision:
    """Result of attempting to enqueue one item."""

    accepted: bool
    dropped: bool
    evicted: int
    queue_size: int
    lag: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "dropped": self.dropped,
            "evicted": self.evicted,
            "queue_size": self.queue_size,
            "lag": self.lag,
        }


class BoundedStream:
    """Fixed-capacity queue with a deterministic drop policy."""

    def __init__(self, *, capacity: int = 100, policy: DropPolicy | str = DropPolicy.DROP_OLDEST) -> None:
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self.policy = DropPolicy(str(policy).split(".")[-1].lower())
        self._items: deque[Mapping[str, Any]] = deque()
        self.dropped_count = 0
        self.sent_count = 0

    @property
    def size(self) -> int:
        return len(self._items)

    def enqueue(self, item: Mapping[str, Any]) -> BackpressureDecision:
        if len(self._items) < self.capacity:
            self._items.append(dict(item))
            return BackpressureDecision(True, False, 0, self.size, 0)
        if self.policy is DropPolicy.BLOCK:
            return BackpressureDecision(False, False, 0, self.size, 1)
        if self.policy is DropPolicy.DROP_NEWEST:
            self.dropped_count += 1
            return BackpressureDecision(False, True, 0, self.size, 1)
        self._items.popleft()
        self._items.append(dict(item))
        self.dropped_count += 1
        return BackpressureDecision(True, True, 1, self.size, 1)

    def drain(self, limit: int | None = None) -> list[dict[str, Any]]:
        count = self.capacity if limit is None else max(0, min(limit, self.capacity))
        items = [dict(self._items.popleft()) for _ in range(min(count, len(self._items)))]
        self.sent_count += len(items)
        return items

    def peek(self) -> dict[str, Any] | None:
        if not self._items:
            return None
        return dict(self._items[0])

    def stats(self) -> dict[str, Any]:
        return {
            "capacity": self.capacity,
            "size": self.size,
            "policy": self.policy.value,
            "dropped": self.dropped_count,
            "sent": self.sent_count,
            "utilisation_pct": round(100 * self.size / self.capacity, 2),
        }


class BackpressureController:
    """Manage independent bounded streams per client or topic."""

    def __init__(self, *, capacity: int = 100, policy: DropPolicy | str = DropPolicy.DROP_OLDEST) -> None:
        self.capacity = capacity
        self.policy = policy
        self._streams: dict[str, BoundedStream] = {}

    def stream(self, key: str) -> BoundedStream:
        if key not in self._streams:
            self._streams[key] = BoundedStream(capacity=self.capacity, policy=self.policy)
        return self._streams[key]

    def publish(self, key: str, item: Mapping[str, Any]) -> BackpressureDecision:
        return self.stream(key).enqueue(item)

    def drain(self, key: str, *, limit: int | None = None) -> list[dict[str, Any]]:
        return self.stream(key).drain(limit)

    def remove(self, key: str) -> None:
        self._streams.pop(key, None)

    def stats(self) -> dict[str, Any]:
        return {key: stream.stats() for key, stream in sorted(self._streams.items())}


def merge_decisions(decisions: Iterable[BackpressureDecision]) -> dict[str, Any]:
    """Aggregate fan-out decisions into one summary."""
    items = list(decisions)
    accepted = sum(1 for item in items if item.accepted)
    dropped = sum(1 for item in items if item.dropped)
    evicted = sum(item.evicted for item in items)
    return {
        "attempted": len(items),
        "accepted": accepted,
        "dropped": dropped,
        "evicted": evicted,
        "max_lag": max((item.lag for item in items), default=0),
    }
