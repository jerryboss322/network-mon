"""Slack incoming-webhook delivery with retries and circuit breaking.

Posts message payloads to a Slack incoming webhook URL. Delivery reuses the shared
retry/circuit-breaker primitives and runs the blocking HTTP call off the event
loop. Slack always returns ``200`` with a plain-text body (``ok``) on success.
"""

from __future__ import annotations

import asyncio
import json
import urllib.request
from dataclasses import dataclass
from typing import Any

from app.core.logging import get_logger
from app.integrations.base import (
    CircuitBreaker,
    IntegrationError,
    RetryPolicy,
    run_with_retries,
)

logger = get_logger("netpulse.integrations.slack")


@dataclass
class SlackMessage:
    """A Slack message to deliver."""

    text: str
    channel: str | None = None
    blocks: list[dict[str, Any]] | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"text": self.text}
        if self.channel:
            payload["channel"] = self.channel
        if self.blocks:
            payload["blocks"] = self.blocks
        return payload


@dataclass
class SlackResult:
    """Outcome of a Slack delivery."""

    channel: str | None
    status: str
    attempts: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "status": self.status,
            "attempts": self.attempts,
            "error": self.error,
        }


class SlackClient:
    """Delivers messages to a Slack incoming webhook."""

    def __init__(
        self,
        webhook_url: str,
        *,
        policy: RetryPolicy | None = None,
        breaker: CircuitBreaker | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.webhook_url = webhook_url
        self.policy = policy or RetryPolicy(max_attempts=3)
        self.breaker = breaker or CircuitBreaker(name="slack")
        self.timeout_seconds = timeout_seconds

    def _post(self, body: bytes) -> int:
        request = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:  # noqa: S310
            return int(resp.status)

    async def send(self, message: SlackMessage) -> SlackResult:
        """Deliver ``message`` and return a delivery record."""
        body = json.dumps(message.to_payload(), separators=(",", ":")).encode("utf-8")
        attempts = {"n": 0}

        async def _operation() -> int:
            attempts["n"] += 1
            return await asyncio.to_thread(self._post, body)

        try:
            await run_with_retries(
                _operation,
                policy=self.policy,
                breaker=self.breaker,
                name="slack",
            )
            return SlackResult(channel=message.channel, status="sent", attempts=attempts["n"])
        except IntegrationError as exc:
            logger.error("Slack delivery failed: %s", exc)
            return SlackResult(
                channel=message.channel,
                status="failed",
                attempts=attempts["n"],
                error=str(exc),
            )


__all__ = ["SlackClient", "SlackMessage", "SlackResult"]