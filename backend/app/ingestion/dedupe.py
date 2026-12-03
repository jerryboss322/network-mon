"""Deterministic ingestion deduplication helpers."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any


def fingerprint(record: Mapping[str, Any], fields: Sequence[str]) -> str:
    """Build a stable fingerprint from the selected record fields."""
    payload = {key: record.get(key) for key in sorted(fields)}
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:40]


@dataclass(slots=True)
class DedupeResult:
    """Outcome of deduplicating one batch of records."""

    unique: list[dict[str, Any]]
    duplicates: list[dict[str, Any]]
    keys: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "unique_count": len(self.unique),
            "duplicate_count": len(self.duplicates),
            "keys": self.keys,
            "unique": self.unique,
        }


class Deduplicator:
    """Sliding-window deduplication keyed by a fingerprint."""

    def __init__(self, *, window_size: int = 1000) -> None:
        self.window_size = max(1, window_size)
        self._seen: dict[str, deque[Mapping[str, Any]]] = defaultdict(deque)
        self._order: deque[str] = deque()

    def dedupe(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        fields: Sequence[str] = ("source", "metric", "value"),
    ) -> DedupeResult:
        unique: list[dict[str, Any]] = []
        duplicates: list[dict[str, Any]] = []
        keys: list[str] = []
        for record in records:
            key = fingerprint(record, fields)
            bucket = self._seen[key]
            if bucket and self._same_payload(bucket[-1], record, fields):
                duplicates.append(dict(record))
                continue
            bucket.append(dict(record))
            self._order.append(key)
            while len(self._order) > self.window_size:
                oldest = self._order.popleft()
                self._seen.pop(oldest, None)
            unique.append(dict(record))
            keys.append(key)
        return DedupeResult(unique=unique, duplicates=duplicates, keys=keys)

    @staticmethod
    def _same_payload(
        left: Mapping[str, Any], right: Mapping[str, Any], fields: Sequence[str]
    ) -> bool:
        return all(left.get(field) == right.get(field) for field in fields)

    def stats(self) -> dict[str, Any]:
        return {
            "tracked_keys": len(self._seen),
            "window_size": self.window_size,
            "total_buffered": sum(len(bucket) for bucket in self._seen.values()),
            "tracked_order": len(self._order),
        }

    def clear(self) -> None:
        self._seen.clear()
        self._order.clear()
