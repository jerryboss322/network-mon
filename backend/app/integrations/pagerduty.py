"""PagerDuty Events API v2 client with retries and circuit breaking.

Triggers, acknowledges, and resolves PagerDuty incidents via the Events API. The
blocking HTTP call runs off the event loop and is wrapped in the shared
retry/circuit-breaker primitives. The routing key is a secret and is never logged.
"""

from __future__ import annotations

import asyncio
import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Literal

from app.core.logging import get_logger
from app.integrations.base import (
    CircuitBreaker,
    IntegrationError,
    RetryPolicy,
    run_with_retries,
)

logger = get_logger("netpulse.integrations.pagerduty")

_ENQUEUE_URL = "https://events.pagerduty.com/v2/enqueue"


@dataclass
class PagerDutyEvent:
    """A PagerDuty Events API payload."""

    routing_key: str
    event_action: Literal["trigger", "acknowledge", "resolve"]
    dedup_key: str
    summary: str
    source: str
    severity: Literal["critical", "error", "warning", "info"] = "critical"
    custom_details: dict[str, Any] | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "routing_key": self.routing_key,
            "event_action": self.event_action,
            "dedup_key": self.dedup_key,
            "payload": {
                "summary": self.summary,
                "source": self.source,
                "severity": self.severity,
            },
        }
        if self.custom_details:
            payload["payload"]["custom_details"] = self.custom_details
        return payload


@dataclass
class PagerDutyResult:
    """Outcome of a PagerDuty event."""

    dedup_key: str
    status: str
    attempts: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dedup_key": self.dedup_key,
            "status": self.status,
            "attempts": self.attempts,
            "error": self.error,
        }


class PagerDutyClient:
    """Sends events to the PagerDuty Events API v2."""

    def __init__(
        self,
        *,
        policy: RetryPolicy | None = None,
        breaker: CircuitBreaker | None = None,
        timeout_seconds: float = 10.0,
        enqueue_url: str = _ENQUEUE_URL,
    ) -> None:
        self.policy = policy or RetryPolicy(max_attempts=3)
        self.breaker = breaker or CircuitBreaker(name="pagerduty")
        self.timeout_seconds = timeout_seconds
        self.enqueue_url = enqueue_url

    def _post(self, body: bytes) -> int:
        request = urllib.request.Request(
            self.enqueue_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:  # noqa: S310
            return int(resp.status)

    async def send(self, event: PagerDutyEvent) -> PagerDutyResult:
        """Send ``event`` and return a delivery record."""
        body = json.dumps(event.to_payload(), separators=(",", ":")).encode("utf-8")
        attempts = {"n": 0}

        async def _operation() -> int:
            attempts["n"] += 1
            return await asyncio.to_thread(self._post, body)

        try:
            await run_with_retries(
                _operation,
                policy=self.policy,
                breaker=self.breaker,
                name=f"pagerduty:{event.dedup_key}",
            )
            return PagerDutyResult(
                dedup_key=event.dedup_key, status="sent", attempts=attempts["n"]
            )
        except IntegrationError as exc:
            logger.error("PagerDuty event %s failed: %s", event.dedup_key, exc)
            return PagerDutyResult(
                dedup_key=event.dedup_key,
                status="failed",
                attempts=attempts["n"],
                error=str(exc),
            )


__all__ = ["PagerDutyClient", "PagerDutyEvent", "PagerDutyResult"]