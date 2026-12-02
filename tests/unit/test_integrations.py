"""Unit tests for outbound integrations: retry/circuit-breaker, webhook, email."""

from __future__ import annotations

import asyncio

import pytest

from app.integrations.base import (
    CircuitBreaker,
    CircuitState,
    IntegrationError,
    RetryPolicy,
    run_with_retries,
)
from app.integrations.email import EmailClient, EmailConfig
from app.integrations.pagerduty import PagerDutyClient, PagerDutyEvent
from app.integrations.slack import SlackClient, SlackMessage
from app.integrations.webhook import sign_payload, verify_signature


def test_retry_succeeds_after_transient_failures() -> None:
    async def scenario() -> None:
        calls = {"n": 0}

        async def flaky() -> str:
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("transient")
            return "ok"

        result = await run_with_retries(
            flaky,
            policy=RetryPolicy(max_attempts=3, base_seconds=0.001, jitter=False),
        )
        assert result == "ok"
        assert calls["n"] == 3

    asyncio.run(scenario())


def test_retry_exhausts_and_raises_integration_error() -> None:
    async def scenario() -> None:
        async def always_fail() -> None:
            raise RuntimeError("down")

        with pytest.raises(IntegrationError):
            await run_with_retries(
                always_fail,
                policy=RetryPolicy(max_attempts=2, base_seconds=0.001, jitter=False),
            )

    asyncio.run(scenario())


def test_circuit_breaker_opens_after_threshold() -> None:
    breaker = CircuitBreaker(failure_threshold=2, reset_timeout=60.0)
    assert breaker.allow() is True
    breaker.record_failure()
    assert breaker.state is CircuitState.CLOSED
    breaker.record_failure()
    assert breaker.state is CircuitState.OPEN
    assert breaker.allow() is False


def test_circuit_breaker_half_open_after_timeout() -> None:
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout=0.0)
    breaker.record_failure()
    assert breaker.state is CircuitState.HALF_OPEN
    assert breaker.allow() is True


def test_run_with_retries_respects_open_circuit() -> None:
    async def scenario() -> None:
        breaker = CircuitBreaker(failure_threshold=1, reset_timeout=60.0)
        breaker.record_failure()

        async def op() -> None:  # pragma: no cover
            ...

        with pytest.raises(IntegrationError):
            await run_with_retries(op, breaker=breaker)

    asyncio.run(scenario())


def test_webhook_signature_roundtrip() -> None:
    body = b'{"hello":"world"}'
    sig = sign_payload("s3cret", body, timestamp=1700000000)
    assert sig.startswith("sha256=")
    assert verify_signature("s3cret", body, sig, timestamp=1700000000) is True
    assert verify_signature("wrong", body, sig, timestamp=1700000000) is False


def test_email_client_sends(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict] = []

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            sent.append({"host": host, "port": port})

        def __enter__(self) -> "FakeSMTP":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def starttls(self) -> None:
            return None

        def login(self, user: str, password: str) -> None:
            return None

        def send_message(self, message, to_addrs) -> None:  # noqa: ANN001
            sent.append({"to": to_addrs, "subject": message["Subject"]})

    monkeypatch.setattr("app.integrations.email.smtplib.SMTP", FakeSMTP)
    cfg = EmailConfig(host="smtp.example.com", port=587)
    client = EmailClient(cfg)

    async def scenario() -> None:
        result = await client.send(to=["a@example.com"], subject="Hi", body="Body")
        assert result.status == "sent"
        assert result.attempts == 1

    asyncio.run(scenario())
    assert sent[0]["host"] == "smtp.example.com"
    assert sent[1]["to"] == ["a@example.com"]


def test_email_client_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class BoomSMTP:
        def __init__(self, *a: object, **k: object) -> None:
            raise RuntimeError("smtp down")

    monkeypatch.setattr("app.integrations.email.smtplib.SMTP", BoomSMTP)
    client = EmailClient(EmailConfig(host="smtp.example.com"), policy=RetryPolicy(max_attempts=1))

    async def scenario() -> None:
        result = await client.send(to=["a@example.com"], subject="Hi", body="Body")
        assert result.status == "failed"
        assert result.error

    asyncio.run(scenario())


class _FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return b"ok"


def test_slack_client_sends(monkeypatch: pytest.MonkeyPatch) -> None:
    posted: list[bytes] = []

    def fake_urlopen(request, timeout):  # noqa: ANN001
        posted.append(request.data)
        return _FakeResponse(200)

    monkeypatch.setattr("app.integrations.slack.urllib.request.urlopen", fake_urlopen)
    client = SlackClient("https://hooks.slack.com/services/T/B/X")

    async def scenario() -> None:
        result = await client.send(SlackMessage(text="CPU high", channel="#netops"))
        assert result.status == "sent"
        assert result.attempts == 1

    asyncio.run(scenario())
    assert b"CPU high" in posted[0]


def test_pagerduty_client_sends(monkeypatch: pytest.MonkeyPatch) -> None:
    posted: list[bytes] = []

    def fake_urlopen(request, timeout):  # noqa: ANN001
        posted.append(request.data)
        return _FakeResponse(202)

    monkeypatch.setattr("app.integrations.pagerduty.urllib.request.urlopen", fake_urlopen)
    client = PagerDutyClient()

    async def scenario() -> None:
        event = PagerDutyEvent(
            routing_key="R",
            event_action="trigger",
            dedup_key="alert-1",
            summary="BGP down",
            source="rtr-01",
        )
        result = await client.send(event)
        assert result.status == "sent"
        assert result.dedup_key == "alert-1"

    asyncio.run(scenario())
    assert b"BGP down" in posted[0]


def test_pagerduty_client_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom_urlopen(request, timeout):  # noqa: ANN001
        raise RuntimeError("pagerduty down")

    monkeypatch.setattr("app.integrations.pagerduty.urllib.request.urlopen", boom_urlopen)
    client = PagerDutyClient(policy=RetryPolicy(max_attempts=1))

    async def scenario() -> None:
        event = PagerDutyEvent(
            routing_key="R",
            event_action="trigger",
            dedup_key="alert-2",
            summary="x",
            source="y",
        )
        result = await client.send(event)
        assert result.status == "failed"

    asyncio.run(scenario())