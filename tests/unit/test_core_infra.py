"""Unit tests for core infrastructure: jobs queue/worker/scheduler, flags, config validation."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import Settings
from app.core.config_validation import validate_settings
from app.core.features import FeatureFlag, FeatureFlagRegistry, reset_feature_flags
from app.core.jobs import (
    AsyncJobQueue,
    Job,
    Scheduler,
    Worker,
    compute_backoff,
    cron_next,
    parse_cron,
)


def test_queue_priority_and_fifo_order() -> None:
    q = AsyncJobQueue()
    order: list[str] = []

    async def handler(tag: str) -> None:
        order.append(tag)

    q.enqueue(Job(name="low", handler=handler, args=("low",), priority=50))
    q.enqueue(Job(name="high", handler=handler, args=("high",), priority=5))
    q.enqueue(Job(name="mid", handler=handler, args=("mid",), priority=20))

    due = [q.pop_due() for _ in range(3)]
    assert [j.name for j in due if j] == ["high", "mid", "low"]


def test_queue_respects_run_at_delay() -> None:
    q = AsyncJobQueue()
    future = datetime.now(timezone.utc) + timedelta(hours=1)

    async def handler() -> None:  # pragma: no cover - never run
        ...

    q.enqueue(Job(name="later", handler=handler), run_at=future)
    assert q.pop_due() is None
    assert q.peek() is not None


def test_compute_backoff_grows_and_caps() -> None:
    d1 = compute_backoff(1, base_seconds=1.0, factor=2.0, jitter=False)
    d2 = compute_backoff(2, base_seconds=1.0, factor=2.0, jitter=False)
    d3 = compute_backoff(3, base_seconds=1.0, factor=2.0, jitter=False)
    assert d1 == 1.0
    assert d2 == 2.0
    assert d3 == 4.0
    assert compute_backoff(99, base_seconds=1.0, max_seconds=10.0, jitter=False) == 10.0


async def _drain(worker: Worker, *, expected: int, timeout: float = 5.0) -> None:
    """Run the worker until ``expected`` jobs reach a terminal state, then stop."""
    worker.start()
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        terminal = worker.stats.succeeded + worker.stats.failed
        if terminal >= expected and not worker._tasks:
            break
        await asyncio.sleep(0.02)
    await worker.stop()


def test_worker_runs_job_and_records_success() -> None:
    async def scenario() -> None:
        q = AsyncJobQueue()
        results: list[int] = []

        async def handler(value: int) -> int:
            results.append(value)
            return value * 2

        q.enqueue(Job(name="double", handler=handler, args=(21,)))
        worker = Worker(q, concurrency=2)
        await _drain(worker, expected=1)
        assert results == [21]
        assert worker.stats.succeeded == 1

    asyncio.run(scenario())


def test_worker_retries_then_succeeds() -> None:
    async def scenario() -> None:
        q = AsyncJobQueue()
        attempts = {"n": 0}

        async def flaky() -> str:
            attempts["n"] += 1
            if attempts["n"] < 2:
                raise RuntimeError("boom")
            return "ok"

        q.enqueue(Job(name="flaky", handler=flaky, max_retries=3))
        worker = Worker(q, concurrency=1, retry_base_seconds=0.01, retry_max_seconds=0.02)
        await _drain(worker, expected=1)
        assert attempts["n"] == 2
        assert worker.stats.retries == 1
        assert worker.stats.succeeded == 1

    asyncio.run(scenario())


def test_worker_marks_failed_after_exhausting_retries() -> None:
    async def scenario() -> None:
        q = AsyncJobQueue()

        async def always_fail() -> None:
            raise ValueError("nope")

        q.enqueue(Job(name="bad", handler=always_fail, max_retries=1))
        worker = Worker(q, concurrency=1, retry_base_seconds=0.01, retry_max_seconds=0.01)
        await _drain(worker, expected=1)
        assert worker.stats.failed == 1
        assert worker.stats.retries == 1

    asyncio.run(scenario())


def test_scheduler_interval_enqueues_due_job() -> None:
    q = AsyncJobQueue()

    async def handler() -> None:  # pragma: no cover
        ...

    sched = Scheduler(q)
    # Schedule in the past so the first tick fires immediately.
    sched.register_interval("beat", lambda: Job(name="beat", handler=handler), interval_seconds=60)
    sched._schedules["beat"].next_run = datetime.now(timezone.utc) - timedelta(seconds=1)
    enqueued = sched.tick()
    assert len(enqueued) == 1
    assert len(q) == 1


def test_parse_cron_and_next() -> None:
    fields = parse_cron("*/15 * * * 1-5")
    assert 0 in fields[0] and 15 in fields[0] and 45 in fields[0]
    assert set(fields[4]) == {1, 2, 3, 4, 5}
    base = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    nxt = cron_next("0 8 * * *", after=base)
    assert nxt.hour == 8 and nxt.minute == 0


def test_feature_flag_rollout_is_deterministic() -> None:
    reg = FeatureFlagRegistry()
    reg.register(FeatureFlag(key="beta", enabled=True, rollout_pct=50.0))
    # Same context must always evaluate the same way.
    a = reg.is_enabled("beta", context="org-1")
    b = reg.is_enabled("beta", context="org-1")
    assert a == b
    # 0% and 100% are absolute.
    reg.register(FeatureFlag(key="off", enabled=True, rollout_pct=0.0))
    reg.register(FeatureFlag(key="on", enabled=True, rollout_pct=100.0))
    assert reg.is_enabled("off", context="x") is False
    assert reg.is_enabled("on", context="x") is True


def test_feature_flag_dependency_and_override() -> None:
    reg = FeatureFlagRegistry()
    reg.register(FeatureFlag(key="base", enabled=True))
    reg.register(FeatureFlag(key="child", enabled=True, depends_on=("base",)))
    assert reg.is_enabled("child") is True
    reg.set_override("base", False)
    assert reg.is_enabled("child") is False
    reg.set_override("child", True)
    assert reg.is_enabled("child") is True


def test_validate_settings_flags_insecure_prod() -> None:
    cfg = Settings(environment="production")  # type: ignore[arg-type]
    report = validate_settings(cfg)
    codes = {i.code for i in report.issues}
    assert "INSECURE_SECRET_KEY" in codes
    assert "WILDCARD_CORS" in codes
    assert report.ok is False


def test_validate_settings_clean_dev() -> None:
    cfg = Settings(environment="development")  # type: ignore[arg-type]
    report = validate_settings(cfg)
    assert report.ok is True


def test_reset_feature_flags_singleton() -> None:
    reset_feature_flags()
    from app.core.features import get_feature_flags

    assert get_feature_flags() is get_feature_flags()