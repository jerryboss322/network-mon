"""Batching and retry planning for ingestion workers."""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions import ValidationError


@dataclass(slots=True)
class Batch:
    """A bounded group of records ready for a single sink write."""

    index: int
    records: list[dict[str, Any]] = field(default_factory=list)
    flushed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "size": len(self.records),
            "flushed": self.flushed,
            "records": self.records,
        }


class BatchPlanner:
    """Partition a record stream into deterministic, bounded batches."""

    def __init__(self, *, max_size: int = 100) -> None:
        if max_size < 1:
            raise ValidationError(
                "max_size must be positive", error_code="INGEST_BATCH_SIZE_INVALID"
            )
        self.max_size = max_size

    def plan(self, records: Sequence[Mapping[str, Any]]) -> list[Batch]:
        batches: list[Batch] = []
        for offset in range(0, len(records), self.max_size):
            chunk = [dict(record) for record in records[offset : offset + self.max_size]]
            batches.append(Batch(index=len(batches), records=chunk, flushed=True))
        return batches

    def should_flush(self, pending: Sequence[Any], *, elapsed_seconds: float, interval: float) -> bool:
        return len(pending) >= self.max_size or elapsed_seconds >= interval


@dataclass(frozen=True, slots=True)
class RetryStep:
    """One planned retry attempt with a deterministic backoff."""

    attempt: int
    delay_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {"attempt": self.attempt, "delay_seconds": round(self.delay_seconds, 3)}


def retry_plan(
    *,
    max_attempts: int = 4,
    base_delay: float = 0.25,
    multiplier: float = 2.0,
    jitter: float = 0.1,
    seed: int = 7,
) -> list[RetryStep]:
    """Build a full-jitter retry schedule, deterministic for a given seed."""
    if max_attempts < 1 or base_delay <= 0:
        raise ValidationError(
            "Invalid retry parameters", error_code="INGEST_RETRY_PARAMS_INVALID"
        )
    rng = random.Random(seed)
    steps: list[RetryStep] = []
    for attempt in range(1, max_attempts + 1):
        nominal = base_delay * (multiplier ** (attempt - 1))
        delay = nominal * (1 + rng.uniform(-jitter, jitter))
        steps.append(RetryStep(attempt=attempt, delay_seconds=max(0.0, delay)))
    return steps


def estimate_throughput(record_count: int, elapsed_seconds: float) -> float:
    """Return records/second, guarding against zero elapsed time."""
    if elapsed_seconds <= 0:
        return 0.0
    return round(record_count / elapsed_seconds, 3)


def safe_parallelism(workers: int, *, max_workers: int = 16) -> int:
    """Clamp a requested worker count into a safe range."""
    return max(1, min(max_workers, int(workers)))


def chunk_evenly(total: int, parts: int) -> list[int]:
    """Split ``total`` items into ``parts`` near-equal chunk sizes."""
    if parts < 1 or total < 0:
        raise ValidationError("Invalid chunk parameters", error_code="INGEST_CHUNK_INVALID")
    base, remainder = divmod(total, parts)
    return [base + (1 if index < remainder else 0) for index in range(parts)]


def exponential_backoff_cap(step: RetryStep, *, cap_seconds: float = 30.0) -> float:
    """Cap a retry delay at a maximum value."""
    return round(min(step.delay_seconds, cap_seconds), 3)


def throughput_budget(rate_per_second: float, *, window_seconds: int = 60) -> int:
    """Compute an integer record budget for a time window."""
    if rate_per_second < 0 or window_seconds <= 0:
        raise ValidationError("Invalid budget parameters", error_code="INGEST_BUDGET_INVALID")
    return int(math.floor(rate_per_second * window_seconds))
