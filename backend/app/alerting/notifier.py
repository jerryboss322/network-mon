"""Real notification delivery for alert channels.

The :class:`NotificationDispatcher` maps a persisted ``NotificationChannel`` to
the correct integration client (webhook, Slack, PagerDuty, or email) and performs
an actual outbound delivery. Clients are injected so the dispatcher can be unit
tested without network access and so the process can share circuit breakers.

The dispatcher never raises: every failure is normalised into a result mapping of
the shape ``{"status", "attempts", "response_code", "error"}`` so callers can
persist a :class:`~app.models.alerting.NotificationDelivery` and, on failure, a
dead-letter record.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.core.logging import get_logger
from app.integrations.email import EmailClient, EmailConfig
from app.integrations.pagerduty import PagerDutyClient, PagerDutyEvent
from app.integrations.slack import SlackClient, SlackMessage
from app.integrations.webhook import WebhookClient

logger = get_logger("netpulse.alerting.notifier")


@dataclass
class DispatchOutcome:
    """Normalised result of a single channel delivery."""

    status: str
    attempts: int = 1
    response_code: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "attempts": self.attempts,
            "response_code": self.response_code,
            "error": self.error,
        }


class _SupportsAsyncSend(Protocol):
    async def send(self, *args: Any, **kwargs: Any) -> Any: ...


@dataclass
class NotificationDispatcher:
    """Delivers a rendered notification to a channel using integration clients.

    ``webhook_client``/``slack_client``/``pagerduty_client``/``email_client`` are
    optional; when a channel needs a client that was not provided the dispatcher
    reports a ``failed`` outcome instead of raising.
    """

    webhook_client: WebhookClient | None = None
    slack_client: SlackClient | None = None
    pagerduty_client: PagerDutyClient | None = None
    email_client: EmailClient | None = None
    _email_clients: dict[str, EmailClient] = field(default_factory=dict, repr=False)

    # -- public API --------------------------------------------------------

    def dispatch(
        self,
        channel: Any,
        *,
        title: str,
        message: str,
        severity: str = "info",
        labels: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
        event_id: str | None = None,
    ) -> DispatchOutcome:
        """Deliver ``message`` to ``channel`` and return a normalised outcome."""
        cfg = _load_config(getattr(channel, "encrypted_config", None))
        channel_type = str(getattr(channel, "channel_type", "webhook") or "webhook").lower()
        payload = {
            "title": title,
            "message": message,
            "severity": severity,
            "labels": dict(labels or {}),
            "context": dict(context or {}),
        }
        try:
            if channel_type == "webhook":
                return self._dispatch_webhook(cfg, payload, event_id=event_id)
            if channel_type == "slack":
                return self._dispatch_slack(cfg, title, message, severity)
            if channel_type == "pagerduty":
                return self._dispatch_pagerduty(cfg, title, message, severity, event_id=event_id)
            if channel_type == "email":
                return self._dispatch_email(cfg, title, message)
            return DispatchOutcome(status="failed", error=f"Unsupported channel_type '{channel_type}'")
        except Exception as exc:  # noqa: BLE001 - never raise to caller
            logger.error("Notification dispatch to channel %s failed: %s", getattr(channel, "id", "?"), exc)
            return DispatchOutcome(status="failed", error=str(exc))

    # -- per-type handlers -------------------------------------------------

    def _dispatch_webhook(
        self, cfg: dict[str, Any], payload: dict[str, Any], *, event_id: str | None
    ) -> DispatchOutcome:
        url = str(cfg.get("url") or "").strip()
        if not url:
            return DispatchOutcome(status="failed", error="Missing webhook url")
        if self.webhook_client is None:
            return DispatchOutcome(status="failed", error="No webhook client configured")
        secret = str(cfg.get("secret") or "")
        result = _run(
            self.webhook_client.deliver(
                url=url,
                payload=payload,
                secret=secret,
                event_id=event_id or "manual",
            )
        )
        ok = result.status == "sent"
        return DispatchOutcome(
            status=result.status,
            attempts=result.attempts,
            response_code=result.status_code,
            error=result.error if not ok else None,
        )

    def _dispatch_slack(
        self, cfg: dict[str, Any], title: str, message: str, severity: str
    ) -> DispatchOutcome:
        url = str(cfg.get("url") or "").strip()
        if not url:
            return DispatchOutcome(status="failed", error="Missing slack webhook url")
        if self.slack_client is None:
            return DispatchOutcome(status="failed", error="No slack client configured")
        text = f"[{severity.upper()}] {title}: {message}"
        result = _run(self.slack_client.send(SlackMessage(text=text, channel=cfg.get("channel"))))
        ok = result.status == "sent"
        return DispatchOutcome(
            status=result.status, attempts=result.attempts, error=result.error if not ok else None
        )

    def _dispatch_pagerduty(
        self, cfg: dict[str, Any], title: str, message: str, severity: str, *, event_id: str | None
    ) -> DispatchOutcome:
        routing_key = str(cfg.get("routing_key") or "").strip()
        if not routing_key:
            return DispatchOutcome(status="failed", error="Missing pagerduty routing_key")
        if self.pagerduty_client is None:
            return DispatchOutcome(status="failed", error="No pagerduty client configured")
        event = PagerDutyEvent(
            routing_key=routing_key,
            event_action="trigger",
            dedup_key=event_id or cfg.get("dedup_key") or title,
            summary=f"{title}: {message}",
            source=str(cfg.get("source") or "netpulse"),
            severity=_map_severity(severity),
        )
        result = _run(self.pagerduty_client.send(event))
        ok = result.status == "sent"
        return DispatchOutcome(
            status=result.status, attempts=result.attempts, error=result.error if not ok else None
        )

    def _dispatch_email(self, cfg: dict[str, Any], title: str, message: str) -> DispatchOutcome:
        recipients = cfg.get("to") or []
        if isinstance(recipients, str):
            recipients = [r.strip() for r in recipients.split(",") if r.strip()]
        if not recipients:
            return DispatchOutcome(status="failed", error="Missing email recipients")
        client = self._email_client_for(cfg)
        if client is None:
            return DispatchOutcome(status="failed", error="No email client configured")
        result = _run(client.send(to=list(recipients), subject=title, body=message))
        ok = result.status == "sent"
        return DispatchOutcome(
            status=result.status, attempts=result.attempts, error=result.error if not ok else None
        )

    def _email_client_for(self, cfg: dict[str, Any]) -> EmailClient | None:
        if self.email_client is not None:
            return self.email_client
        host = str(cfg.get("host") or "").strip()
        if not host:
            return None
        key = f"{host}:{cfg.get('port', 587)}:{cfg.get('username', '')}"
        client = self._email_clients.get(key)
        if client is None:
            config = EmailConfig(
                host=host,
                port=int(cfg.get("port", 587)),
                username=cfg.get("username"),
                password=cfg.get("password"),
                use_tls=bool(cfg.get("use_tls", True)),
                from_addr=str(cfg.get("from_addr") or "no-reply@netpulse.local"),
            )
            client = EmailClient(config)
            self._email_clients[key] = client
        return client


def _load_config(raw: Any) -> dict[str, Any]:
    """Parse a channel's ``encrypted_config`` into a plain dict."""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            return {}
    return {}


def _map_severity(severity: str) -> str:
    value = (severity or "info").strip().lower()
    if value in {"critical", "fatal", "emergency"}:
        return "critical"
    if value in {"error", "high"}:
        return "error"
    if value in {"warning", "warn", "medium"}:
        return "warning"
    return "info"


def _run(coro: Any) -> Any:
    """Execute an async client call from synchronous code.

    Delivery is invoked from FastAPI's synchronous threadpool, so there is no
    running event loop in this thread and ``asyncio.run`` is safe.
    """
    return asyncio.run(coro)


def build_default_dispatcher() -> NotificationDispatcher:
    """Construct a dispatcher backed by the real integration clients."""
    return NotificationDispatcher(
        webhook_client=WebhookClient(),
        slack_client=SlackClient(webhook_url=""),
        pagerduty_client=PagerDutyClient(),
    )


__all__ = ["DispatchOutcome", "NotificationDispatcher", "build_default_dispatcher"]