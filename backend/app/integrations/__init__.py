"""Outbound integration clients (webhook, email, and shared retry primitives)."""

from __future__ import annotations

from app.integrations.base import (
    CircuitBreaker,
    CircuitState,
    IntegrationError,
    RetryPolicy,
    run_with_retries,
)
from app.integrations.email import EmailClient, EmailConfig, EmailResult
from app.integrations.pagerduty import PagerDutyClient, PagerDutyEvent, PagerDutyResult
from app.integrations.slack import SlackClient, SlackMessage, SlackResult
from app.integrations.webhook import (
    WebhookClient,
    WebhookDelivery,
    sign_payload,
    verify_signature,
)

__all__ = [
    "CircuitBreaker",
    "CircuitState",
    "EmailClient",
    "EmailConfig",
    "EmailResult",
    "IntegrationError",
    "PagerDutyClient",
    "PagerDutyEvent",
    "PagerDutyResult",
    "RetryPolicy",
    "SlackClient",
    "SlackMessage",
    "SlackResult",
    "WebhookClient",
    "WebhookDelivery",
    "run_with_retries",
    "sign_payload",
    "verify_signature",
]