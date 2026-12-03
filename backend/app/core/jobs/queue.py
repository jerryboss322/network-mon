"""Async job queue with priorities, delayed execution, and retry/backoff policy.

A lightweight, dependency-free queue used by the worker and scheduler subsystems.
Jobs are plain :class:`Job` records carrying an async handler plus arguments. The
queue orders by priority (lower number runs first) and by insertion sequence, and
supports delayed jobs via ``run_at``. It is intentionally in-process: the
platform runs as a single modular monolith and uses the queue for background
work (report generation, retention purges, plugin health checks) rather than as a
durable cross-process broker.
"""

from __future__ import annotations

import asyncio
import heapq
import itertools
import random
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

JobHandler = Callable[..., Awaitable[Any]]


class JobStatus(str, Enum):
    """Terminal or transient state of a job execution."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    RETRY = "retry"
    CANCELLED = "cancelled"


@dataclass
class Job:
    """A unit of background work.

    ``handler`` is an async callable invoked with ``*args``/``**kwargs``. Lower
    ``priority`` values are dequeued first. ``run_at`` defers execution until a
    timezone-aware UTC datetime. ``max_retries`` bounds automatic retries.
    """

    name: str
    handler: JobHandler
    args: tuple[Any, ...] = field(default_factory=tuple)
    kwargs: dict[str, Any] = field(default_factory=dict)
    priority: int = 100
    max_retries: int = 0
    run_at: datetime | None = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: float = field(default_factory=time.monotonic)
    attempts: int = 0
    seq: int = field(default=0)

    def is_due(self, *, now: datetime | None = None) -> bool:
        """Return True when the job's scheduled time has arrived."""
        if self.run_at is None:
            return True
        ref = now or datetime.now(timezone.utc)
        return self.run_at <= ref

    def sort_key(self) -> tuple[int, int, float, str]:
        """Heap ordering key: priority, insertion sequence, then stable tiebreakers."""
        return (self.priority, self.seq, self.created_at, self.id)

    def __lt__(self, other: "Job") -> bool:
        return self.sort_key() < other.sort_key()


@dataclass(frozen=True)
class JobResult:
    """Outcome of a single job execution."""

    job_id: str
    name: str
    status: JobStatus
    attempts: int
    duration_ms: float
    error: str | None = None
    result: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "status": self.status.value,
            "attempts": self.attempts,
            "duration_ms": self.duration_ms,
            "error": self.error,
        }


def compute_backoff(
    attempt: int,
    *,
    base_seconds: float = 0.5,
    factor: float = 2.0,
    max_seconds: float = 300.0,
    jitter: bool = True,
) -> float:
    """Return the delay before retry number ``attempt`` (1-based).

    Uses exponential growth capped at ``max_seconds`` with optional full jitter
    to avoid thundering-herd retries.
    """
    if attempt < 1:
        attempt = 1
    raw = base_seconds * (factor ** (attempt - 1))
    capped = min(raw, max_seconds)
    if jitter:
        return capped * random.uniform(0.5, 1.0)
    return capped


class AsyncJobQueue:
    """Priority queue of :class:`Job` objects with delayed-execution support."""

    def __init__(self) -> None:
        self._heap: list[Job] = []
        self._seq = itertools.count()
        self._closed = False

    def __len__(self) -> int:
        return len(self._heap)

    @property
    def closed(self) -> bool:
        return self._closed

    def enqueue(
        self,
        job: Job,
        *,
        run_at: datetime | None = None,
        priority: int | None = None,
    ) -> str:
        """Insert ``job`` and return its id. Raises if the queue is closed."""
        if self._closed:
            raise RuntimeError("Cannot enqueue onto a closed queue")
        if run_at is not None:
            job.run_at = run_at
        if priority is not None:
            job.priority = priority
        job.seq = next(self._seq)
        heapq.heappush(self._heap, job)
        return job.id

    def schedule(
        self,
        job: Job,
        *,
        delay_seconds: float,
        priority: int | None = None,
    ) -> str:
        """Convenience wrapper to enqueue a job after ``delay_seconds``."""
        run_at = datetime.now(timezone.utc) + timedelta(seconds=delay_seconds)
        return self.enqueue(job, run_at=run_at, priority=priority)

    def pop_due(self, *, now: datetime | None = None) -> Job | None:
        """Remove and return the highest-priority due job, or ``None``.

        A future (not-yet-due) job at the head blocks the queue, so ``None`` is
        returned and the caller should re-check after the delay elapses.
        """
        if not self._heap:
            return None
        head = self._heap[0]
        if not head.is_due(now=now):
            return None
        return heapq.heappop(self._heap)

    def peek(self) -> Job | None:
        """Return the next job without removing it (may be a future job)."""
        return self._heap[0] if self._heap else None

    def close(self) -> None:
        """Mark the queue closed; the worker drains in-flight work then stops."""
        self._closed = True


__all__ = [
    "AsyncJobQueue",
    "Job",
    "JobHandler",
    "JobResult",
    "JobStatus",
    "compute_backoff",
]