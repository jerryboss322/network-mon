"""Signed outbound webhook delivery with retries and circuit breaking.

The :class:`WebhookClient` POSTs JSON payloads to subscriber URLs, signing each
request with an HMAC-SHA256 header (``X-NetPulse-Signature``) so receivers can
verify authenticity. Delivery uses the stdlib ``urllib`` transport executed off
the event loop, wrapped in the shared retry/circuit-breaker primitives.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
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

logger = get_logger("netpulse.integrations.webhook")

_SIGNATURE_HEADER = "X-NetPulse-Signature"
_TIMESTAMP_HEADER = "X-NetPulse-Timestamp"


def sign_payload(secret: str, body: bytes, *, timestamp: int | None = None) -> str:
    """Return the ``sha256=`` HMAC signature for ``body`` (optionally timestamped)."""
    ts = timestamp if timestamp is not None else int(time.time())
    signed = f"{ts}.".encode("utf-8") + body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(secret: str, body: bytes, signature: str, *, timestamp: int) -> bool:
    """Constant-time check of a received signature against ``body``/``timestamp``."""
    expected = sign_payload(secret, body, timestamp=timestamp)
    return hmac.compare_digest(expected, signature)


@dataclass
class WebhookDelivery:
    """Result of a webhook delivery attempt sequence."""

    url: str
    event_id: str
    status: str
    attempts: int
    status_code: int | None = None
    signature: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "event_id": self.event_id,
            "status": self.status,
            "attempts": self.attempts,
            "status_code": self.status_code,
            "error": self.error,
        }


class WebhookClient:
    """Delivers signed JSON webhooks with retry and circuit-breaking semantics."""

    def __init__(
        self,
        *,
        policy: RetryPolicy | None = None,
        breaker: CircuitBreaker | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.policy = policy or RetryPolicy(max_attempts=4)
        self.breaker = breaker or CircuitBreaker(name="webhook")
        self.timeout_seconds = timeout_seconds

    def _post(self, url: str, body: bytes, headers: dict[str, str]) -> int:
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:  # noqa: S310
            return int(resp.status)

    async def deliver(
        self,
        *,
        url: str,
        payload: dict[str, Any],
        secret: str,
        event_id: str,
    ) -> WebhookDelivery:
        """Deliver ``payload`` to ``url`` and return a delivery record."""
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        timestamp = int(time.time())
        signature = sign_payload(secret, body, timestamp=timestamp)
        headers = {
            "Content-Type": "application/json",
            _SIGNATURE_HEADER: signature,
            _TIMESTAMP_HEADER: str(timestamp),
            "X-NetPulse-Event-Id": event_id,
        }

        attempts = {"n": 0}

        async def _operation() -> int:
            attempts["n"] += 1
            return await asyncio.to_thread(self._post, url, body, headers)

        try:
            status_code = await run_with_retries(
                _operation,
                policy=self.policy,
                breaker=self.breaker,
                name=f"webhook:{event_id}",
            )
            return WebhookDelivery(
                url=url,
                event_id=event_id,
                status="delivered",
                attempts=attempts["n"],
                status_code=status_code,
                signature=signature,
            )
        except IntegrationError as exc:
            logger.error("Webhook %s to %s failed: %s", event_id, url, exc)
            return WebhookDelivery(
                url=url,
                event_id=event_id,
                status="failed",
                attempts=attempts["n"],
                error=str(exc),
            )


__all__ = [
    "WebhookClient",
    "WebhookDelivery",
    "sign_payload",
    "verify_signature",
]