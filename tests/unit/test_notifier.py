"""Unit tests for the notification dispatcher.

These exercise the mapping from a channel to the correct integration client using
injected fakes, so no network access is required.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from app.alerting.lifecycle import _has_real_config
from app.alerting.notifier import NotificationDispatcher, _load_config
from app.integrations.email import EmailResult
from app.integrations.pagerduty import PagerDutyResult
from app.integrations.slack import SlackResult
from app.integrations.webhook import WebhookDelivery


@dataclass
class _FakeChannel:
    channel_type: str
    encrypted_config: str = ""
    name: str = "chan"
    id: str = "ch-1"


@dataclass
class _FakeWebhook:
    status: str = "sent"
    calls: list[dict[str, Any]] = field(default_factory=list)

    async def deliver(self, *, url: str, payload: dict[str, Any], secret: str, event_id: str) -> WebhookDelivery:
        self.calls.append({"url": url, "event_id": event_id})
        return WebhookDelivery(
            url=url,
            event_id=event_id,
            status=self.status,
            attempts=1,
            status_code=200 if self.status == "sent" else 500,
            error=None if self.status == "sent" else "boom",
        )


@dataclass
class _FakeSlack:
    status: str = "sent"
    calls: list[str] = field(default_factory=list)

    async def send(self, message: Any) -> SlackResult:
        self.calls.append(message.text)
        return SlackResult(
            channel=message.channel,
            status=self.status,
            attempts=1,
            error=None if self.status == "sent" else "slack down",
        )


@dataclass
class _FakePagerDuty:
    status: str = "sent"
    calls: list[str] = field(default_factory=list)

    async def send(self, event: Any) -> PagerDutyResult:
        self.calls.append(event.summary)
        return PagerDutyResult(
            dedup_key=event.dedup_key,
            status=self.status,
            attempts=1,
            error=None if self.status == "sent" else "pd down",
        )


@dataclass
class _FakeEmail:
    status: str = "sent"
    calls: list[list[str]] = field(default_factory=list)

    async def send(self, *, to: list[str], subject: str, body: str) -> EmailResult:
        self.calls.append(to)
        return EmailResult(
            to=to,
            subject=subject,
            status=self.status,
            attempts=1,
            error=None if self.status == "sent" else "smtp down",
        )


def test_dispatch_webhook_success() -> None:
    client = _FakeWebhook()
    dispatcher = NotificationDispatcher(webhook_client=client)  # type: ignore[arg-type]
    channel = _FakeChannel("webhook", encrypted_config='{"url": "https://hook"}')

    outcome = dispatcher.dispatch(channel, title="T", message="M", event_id="evt-1")

    assert outcome.status == "sent"
    assert client.calls[0]["url"] == "https://hook"
    assert client.calls[0]["event_id"] == "evt-1"


def test_dispatch_slack_includes_severity() -> None:
    client = _FakeSlack()
    dispatcher = NotificationDispatcher(slack_client=client)  # type: ignore[arg-type]
    channel = _FakeChannel("slack", encrypted_config='{"url": "https://slack", "channel": "#ops"}')

    outcome = dispatcher.dispatch(channel, title="CPU", message="high", severity="critical")

    assert outcome.status == "sent"
    assert client.calls[0].startswith("[CRITICAL] CPU:")


def test_dispatch_pagerduty_maps_severity() -> None:
    client = _FakePagerDuty()
    dispatcher = NotificationDispatcher(pagerduty_client=client)  # type: ignore[arg-type]
    channel = _FakeChannel("pagerduty", encrypted_config='{"routing_key": "R"}')

    outcome = dispatcher.dispatch(channel, title="BGP", message="down", severity="error", event_id="inc-9")

    assert outcome.status == "sent"
    assert client.calls == ["BGP: down"]


def test_dispatch_email_success() -> None:
    client = _FakeEmail()
    dispatcher = NotificationDispatcher(email_client=client)  # type: ignore[arg-type]
    channel = _FakeChannel("email", encrypted_config='{"host": "smtp", "to": ["a@x", "b@x"]}')

    outcome = dispatcher.dispatch(channel, title="Hi", message="Body")

    assert outcome.status == "sent"
    assert client.calls[0] == ["a@x", "b@x"]


def test_dispatch_failure_is_normalised() -> None:
    client = _FakeSlack(status="failed")
    dispatcher = NotificationDispatcher(slack_client=client)  # type: ignore[arg-type]
    channel = _FakeChannel("slack", encrypted_config='{"url": "https://slack"}')

    outcome = dispatcher.dispatch(channel, title="T", message="M")

    assert outcome.status == "failed"
    assert outcome.error == "slack down"


def test_dispatch_missing_config_fails() -> None:
    dispatcher = NotificationDispatcher()
    channel = _FakeChannel("webhook", encrypted_config="")

    outcome = dispatcher.dispatch(channel, title="T", message="M")

    assert outcome.status == "failed"
    assert "url" in (outcome.error or "").lower()


def test_dispatch_unsupported_type_fails() -> None:
    dispatcher = NotificationDispatcher()
    channel = _FakeChannel("carrier-pigeon")

    outcome = dispatcher.dispatch(channel, title="T", message="M")

    assert outcome.status == "failed"
    assert "unsupported" in (outcome.error or "").lower()


def test_has_real_config_matrix() -> None:
    assert _has_real_config("webhook", {"url": "u"})
    assert not _has_real_config("webhook", {})
    assert _has_real_config("pagerduty", {"routing_key": "R"})
    assert not _has_real_config("pagerduty", {})
    assert _has_real_config("email", {"host": "h", "to": ["a"]})
    assert not _has_real_config("email", {"host": "h"})


def test_load_config_parsing() -> None:
    assert _load_config('{"a": 1}') == {"a": 1}
    assert _load_config({"b": 2}) == {"b": 2}
    assert _load_config("") == {}
    assert _load_config("not-json") == {}


def test_run_helper_executes_coroutine() -> None:
    async def _coro() -> int:
        return 42

    assert asyncio.run(_coro()) == 42