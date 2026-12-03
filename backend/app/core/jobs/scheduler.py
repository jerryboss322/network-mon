"""Interval and cron-style scheduler that feeds due work onto an :class:`AsyncJobQueue`.

The :class:`Scheduler` keeps a set of named schedules (fixed interval or 5-field
cron) and, on :meth:`Scheduler.tick`, enqueues the jobs whose next run time has
elapsed, then advances their next-run cursor. It performs no sleeping itself; a
caller (worker loop or a periodic task) drives ``tick`` on a cadence, which keeps
it testable and serverless-friendly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.core.jobs.queue import AsyncJobQueue, Job
from app.core.logging import get_logger

logger = get_logger("netpulse.jobs.scheduler")

_CRON_FIELDS = ("minute", "hour", "day", "month", "weekday")
_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))


def _parse_cron_field(spec: str, low: int, high: int) -> set[int]:
    """Expand one cron field (``*``, ``a-b``, ``*/n``, ``a,b``) into a value set."""
    values: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if part == "*":
            values.update(range(low, high + 1))
            continue
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            step = int(step_str)
            if step <= 0:
                raise ValueError(f"Cron step must be positive: {part!r}")
        else:
            base = part
        if base == "*":
            start, end = low, high
        elif "-" in base:
            start_str, end_str = base.split("-", 1)
            start, end = int(start_str), int(end_str)
        else:
            start = end = int(base)
        if start < low or end > high or start > end:
            raise ValueError(f"Cron field out of range {low}-{high}: {part!r}")
        values.update(range(start, end + 1, step))
    return values


def parse_cron(expression: str) -> tuple[set[int], ...]:
    """Parse a 5-field cron expression into per-field allowed-value sets."""
    parts = expression.split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have exactly 5 fields")
    return tuple(
        _parse_cron_field(part, low, high)
        for part, (low, high) in zip(parts, _CRON_RANGES)
    )


def cron_next(expression: str, *, after: datetime | None = None) -> datetime:
    """Return the next timezone-aware UTC datetime matching ``expression``.

    Brute-force minute stepping is avoided; we scan forward minute-by-minute up
    to a bounded horizon (one year) which is more than sufficient for the
    scheduling cadences used here and keeps the implementation obviously correct.
    """
    fields = parse_cron(expression)
    ref = (after or datetime.now(timezone.utc)).replace(second=0, microsecond=0)
    # Start from the next whole minute.
    from datetime import timedelta

    candidate = ref + timedelta(minutes=1)
    limit = candidate + timedelta(days=366)
    while candidate <= limit:
        minute, hour, day, month, weekday = (
            candidate.minute,
            candidate.hour,
            candidate.day,
            candidate.month,
            (candidate.weekday() + 1) % 7,  # cron: Sunday=0
        )
        if (
            minute in fields[0]
            and hour in fields[1]
            and day in fields[2]
            and month in fields[3]
            and weekday in fields[4]
        ):
            return candidate
        candidate += timedelta(minutes=1)
    raise ValueError(f"Cron expression never matches within horizon: {expression!r}")


@dataclass
class ScheduledJob:
    """A recurring schedule bound to a job factory."""

    name: str
    job_factory: Any  # Callable[[], Job]
    interval_seconds: float | None = None
    cron: str | None = None
    next_run: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_run: datetime | None = None
    run_count: int = 0

    def advance(self, *, now: datetime) -> None:
        """Compute the following run time after ``now``."""
        self.last_run = now
        self.run_count += 1
        if self.cron:
            self.next_run = cron_next(self.cron, after=now)
        elif self.interval_seconds:
            from datetime import timedelta

            self.next_run = now + timedelta(seconds=self.interval_seconds)
        else:
            self.next_run = now


class Scheduler:
    """Registry of recurring schedules that enqueues due jobs onto a queue."""

    def __init__(self, queue: AsyncJobQueue) -> None:
        self.queue = queue
        self._schedules: dict[str, ScheduledJob] = {}

    def register_interval(
        self, name: str, job_factory: Any, *, interval_seconds: float
    ) -> ScheduledJob:
        """Register a fixed-interval schedule."""
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be > 0")
        entry = ScheduledJob(
            name=name, job_factory=job_factory, interval_seconds=interval_seconds
        )
        self._schedules[name] = entry
        return entry

    def register_cron(self, name: str, job_factory: Any, *, cron: str) -> ScheduledJob:
        """Register a cron schedule (validated eagerly)."""
        entry = ScheduledJob(name=name, job_factory=job_factory, cron=cron)
        entry.next_run = cron_next(cron)
        self._schedules[name] = entry
        return entry

    def tick(self, *, now: datetime | None = None) -> list[str]:
        """Enqueue every due schedule and return the ids of jobs enqueued."""
        ref = now or datetime.now(timezone.utc)
        enqueued: list[str] = []
        for entry in self._schedules.values():
            if entry.next_run <= ref:
                job = entry.job_factory()
                self.queue.enqueue(job)
                enqueued.append(job.id)
                entry.advance(now=ref)
        return enqueued

    def list_schedules(self) -> list[dict[str, Any]]:
        """Return a serialisable snapshot of all schedules."""
        return [
            {
                "name": e.name,
                "interval_seconds": e.interval_seconds,
                "cron": e.cron,
                "next_run": e.next_run.isoformat(),
                "last_run": e.last_run.isoformat() if e.last_run else None,
                "run_count": e.run_count,
            }
            for e in self._schedules.values()
        ]


__all__ = ["ScheduledJob", "Scheduler", "cron_next", "parse_cron"]