"""Shared primitives for outbound integrations: retries, backoff, circuit breaking.

Every third-party client (webhook, email, Slack, PagerDuty, cloud APIs) wraps its
transport in :func:`run_with_retries` and a :class:`CircuitBreaker` so a flaky or
downstream service degrades gracefully instead of taking request handlers with it.
All clients are dependency-free and run blocking transports off the event loop via
``asyncio.to_thread``.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.core.logging import get_logger

logger = get_logger("netpulse.integrations")


class IntegrationError(Exception):
    """Raised when an integration call fails after exhausting retries."""

    def __init__(self, message: str, *, status: int | None = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.detail = detail


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """A minimal three-state circuit breaker.

    After ``failure_threshold`` consecutive failures the breaker opens and calls
    fail fast for ``reset_timeout`` seconds, then allows a single trial call
    (half-open). A success closes it; a failure re-opens it.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        reset_timeout: float = 30.0,
        name: str = "integration",
    ) -> None:
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self.name = name
        self._failures = 0
        self._opened_at: float | None = None
        self._state = CircuitState.CLOSED

    @property
    def state(self) -> CircuitState:
        if self._state is CircuitState.OPEN and self._opened_at is not None:
            if time.monotonic() - self._opened_at >= self.reset_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def allow(self) -> bool:
        """Return True if a call may proceed under the current state."""
        state = self.state
        if state is CircuitState.CLOSED:
            return True
        if state is CircuitState.HALF_OPEN:
            return True
        return False

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()
            logger.warning("Circuit %s opened after %d failures", self.name, self._failures)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state.value,
            "failures": self._failures,
            "failure_threshold": self.failure_threshold,
            "reset_timeout": self.reset_timeout,
        }


@dataclass
class RetryPolicy:
    """Exponential backoff with full jitter."""

    max_attempts: int = 3
    base_seconds: float = 0.5
    factor: float = 2.0
    max_seconds: float = 30.0
    jitter: bool = True

    def delay_for(self, attempt: int) -> float:
        raw = self.base_seconds * (self.factor ** max(0, attempt - 1))
        capped = min(raw, self.max_seconds)
        return capped * random.uniform(0.5, 1.0) if self.jitter else capped


async def run_with_retries(
    operation: Callable[[], Awaitable[Any]],
    *,
    policy: RetryPolicy | None = None,
    breaker: CircuitBreaker | None = None,
    name: str = "integration",
) -> Any:
    """Execute ``operation`` with retries and optional circuit breaking.

    Raises :class:`IntegrationError` after the final attempt or when the breaker
    is open.
    """
    policy = policy or RetryPolicy()
    if breaker is not None and not breaker.allow():
        raise IntegrationError(f"Circuit {breaker.name} is open; call rejected")

    last_exc: Exception | None = None
    for attempt in range(1, policy.max_attempts + 1):
        try:
            result = await operation()
            if breaker is not None:
                breaker.record_success()
            return result
        except Exception as exc:  # noqa: BLE001 - mapped to IntegrationError below
            last_exc = exc
            if breaker is not None:
                breaker.record_failure()
            if attempt >= policy.max_attempts:
                break
            delay = policy.delay_for(attempt)
            logger.warning(
                "%s attempt %d/%d failed, retrying in %.2fs: %s",
                name,
                attempt,
                policy.max_attempts,
                delay,
                exc,
            )
            await asyncio.sleep(delay)

    raise IntegrationError(
        f"{name} failed after {policy.max_attempts} attempt(s): {last_exc}",
        detail=last_exc,
    )


__all__ = [
    "CircuitBreaker",
    "CircuitState",
    "IntegrationError",
    "RetryPolicy",
    "run_with_retries",
]