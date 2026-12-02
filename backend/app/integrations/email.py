"""Outbound email delivery over SMTP with retries and circuit breaking.

A thin, dependency-free wrapper around the stdlib :mod:`smtplib`. The blocking
SMTP conversation runs off the event loop via ``asyncio.to_thread`` and is wrapped
in the shared retry/circuit-breaker primitives so a down mail server degrades
gracefully.
"""

from __future__ import annotations

import asyncio
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

from app.core.logging import get_logger
from app.integrations.base import (
    CircuitBreaker,
    IntegrationError,
    RetryPolicy,
    run_with_retries,
)

logger = get_logger("netpulse.integrations.email")


@dataclass
class EmailConfig:
    """SMTP connection settings."""

    host: str
    port: int = 587
    username: str | None = None
    password: str | None = None
    use_tls: bool = True
    from_addr: str = "no-reply@netpulse.local"
    timeout_seconds: float = 15.0


@dataclass
class EmailResult:
    """Outcome of an email send."""

    to: list[str]
    subject: str
    status: str
    attempts: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "to": self.to,
            "subject": self.subject,
            "status": self.status,
            "attempts": self.attempts,
            "error": self.error,
        }


class EmailClient:
    """Sends email via SMTP with retry and circuit-breaking semantics."""

    def __init__(
        self,
        config: EmailConfig,
        *,
        policy: RetryPolicy | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.config = config
        self.policy = policy or RetryPolicy(max_attempts=3)
        self.breaker = breaker or CircuitBreaker(name="email")

    def _send(self, message: EmailMessage, recipients: list[str]) -> None:
        with smtplib.SMTP(self.config.host, self.config.port, timeout=self.config.timeout_seconds) as smtp:
            if self.config.use_tls:
                smtp.starttls()
            if self.config.username and self.config.password:
                smtp.login(self.config.username, self.config.password)
            smtp.send_message(message, to_addrs=recipients)

    async def send(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        html: bool = False,
    ) -> EmailResult:
        """Send an email and return a delivery record."""
        message = EmailMessage()
        message["From"] = self.config.from_addr
        message["To"] = ", ".join(to)
        message["Subject"] = subject
        if html:
            message.set_content(body)
            message.add_alternative(body, subtype="html")
        else:
            message.set_content(body)

        attempts = {"n": 0}

        async def _operation() -> None:
            attempts["n"] += 1
            await asyncio.to_thread(self._send, message, to)

        try:
            await run_with_retries(
                _operation,
                policy=self.policy,
                breaker=self.breaker,
                name=f"email:{subject}",
            )
            return EmailResult(to=to, subject=subject, status="sent", attempts=attempts["n"])
        except IntegrationError as exc:
            logger.error("Email to %s failed: %s", to, exc)
            return EmailResult(
                to=to,
                subject=subject,
                status="failed",
                attempts=attempts["n"],
                error=str(exc),
            )


__all__ = ["EmailClient", "EmailConfig", "EmailResult"]