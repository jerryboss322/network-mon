"""Background worker that consumes :class:`AsyncJobQueue` with bounded concurrency.

The :class:`Worker` runs jobs off the request path, retries failures with
exponential backoff (re-scheduling the job on the queue), and shuts down
gracefully: :meth:`Worker.stop` stops accepting new work, waits for in-flight
jobs to finish (bounded by ``shutdown_timeout``), then cancels stragglers.

It is deliberately simple and in-process. Production deployments that need
durability across processes should back the queue with an external broker; the
handler contract is unchanged.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from app.core.jobs.queue import (
    AsyncJobQueue,
    Job,
    JobResult,
    JobStatus,
    compute_backoff,
)
from app.core.logging import get_logger

logger = get_logger("netpulse.jobs.worker")


@dataclass
class WorkerStats:
    """Cumulative counters for a worker's lifetime."""

    processed: int = 0
    succeeded: int = 0
    failed: int = 0
    retries: int = 0
    cancelled: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "processed": self.processed,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "retries": self.retries,
            "cancelled": self.cancelled,
        }


class Worker:
    """Runs queued jobs with bounded concurrency and graceful shutdown."""

    def __init__(
        self,
        queue: AsyncJobQueue,
        *,
        concurrency: int = 4,
        shutdown_timeout: float = 10.0,
        retry_base_seconds: float = 0.5,
        retry_max_seconds: float = 300.0,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self.queue = queue
        self.concurrency = concurrency
        self.shutdown_timeout = shutdown_timeout
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds
        self.stats = WorkerStats()
        self._tasks: set[asyncio.Task[None]] = set()
        self._loop_task: asyncio.Task[None] | None = None
        self._stopping = False

    @property
    def running(self) -> bool:
        return self._loop_task is not None and not self._loop_task.done()

    def start(self) -> None:
        """Start the dispatch loop (idempotent)."""
        if self.running:
            return
        self._stopping = False
        self._loop_task = asyncio.create_task(self._run(), name="np-worker-loop")

    async def _run(self) -> None:
        while not self._stopping or self.queue:
            # Backpressure: wait for a free slot before pulling more work.
            while len(self._tasks) >= self.concurrency and not self._stopping:
                await asyncio.sleep(0.02)
            if self._stopping and len(self._tasks) >= self.concurrency:
                break
            job = self.queue.pop_due()
            if job is None:
                # Either empty or the head is a future job; wait briefly.
                await asyncio.sleep(0.05)
                continue
            if self._stopping:
                # Drain: requeue and stop pulling new work.
                self.queue.enqueue(job)
                break
            self._spawn(job)

    def _spawn(self, job: Job) -> None:
        task = asyncio.create_task(self._execute(job), name=f"np-job:{job.name}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _execute(self, job: Job) -> JobResult:
        job.attempts += 1
        started = time.perf_counter()
        self.stats.processed += 1
        try:
            result = await job.handler(*job.args, **job.kwargs)
        except asyncio.CancelledError:
            self.stats.cancelled += 1
            raise
        except Exception as exc:  # noqa: BLE001 - jobs must not crash the worker
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            if job.attempts <= job.max_retries:
                delay = compute_backoff(
                    job.attempts,
                    base_seconds=self.retry_base_seconds,
                    max_seconds=self.retry_max_seconds,
                )
                self.stats.retries += 1
                self.queue.schedule(job, delay_seconds=delay)
                logger.warning(
                    "Job %s attempt %d failed, retrying in %.2fs: %s",
                    job.name,
                    job.attempts,
                    delay,
                    exc,
                )
                return JobResult(
                    job_id=job.id,
                    name=job.name,
                    status=JobStatus.RETRY,
                    attempts=job.attempts,
                    duration_ms=duration_ms,
                    error=str(exc),
                )
            self.stats.failed += 1
            logger.error("Job %s failed after %d attempts: %s", job.name, job.attempts, exc)
            return JobResult(
                job_id=job.id,
                name=job.name,
                status=JobStatus.FAILED,
                attempts=job.attempts,
                duration_ms=duration_ms,
                error=str(exc),
            )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        self.stats.succeeded += 1
        return JobResult(
            job_id=job.id,
            name=job.name,
            status=JobStatus.SUCCEEDED,
            attempts=job.attempts,
            duration_ms=duration_ms,
            result=result,
        )

    async def stop(self) -> None:
        """Gracefully stop: stop dispatching, drain in-flight, cancel stragglers."""
        if self._stopping:
            return
        self._stopping = True
        if self._loop_task is not None:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass
        if self._tasks:
            done, pending = await asyncio.wait(
                self._tasks, timeout=self.shutdown_timeout
            )
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def join(self) -> None:
        """Wait until the dispatch loop and all in-flight jobs finish."""
        if self._loop_task is not None:
            await self._loop_task
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)


__all__ = ["Worker", "WorkerStats"]