"""Unit tests for the NetPulse edge agent."""

from __future__ import annotations

from typing import Any

import pytest

from netpulse_agent import Agent, HostMetrics, SystemCollector
from netpulse_agent.agent import INGEST_PATH
from netpulse_sdk import NetPulseConnectionError


class _StubCollector:
    def __init__(self, metrics: HostMetrics) -> None:
        self.metrics = metrics
        self.calls = 0

    def collect(self) -> HostMetrics:
        self.calls += 1
        return self.metrics


class _RecordingTransport:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        self.calls.append((method, path, json_body))
        if self.error is not None:
            raise self.error
        return {"status": "created"}


def test_collect_once_pushes_payload() -> None:
    transport = _RecordingTransport()
    collector = _StubCollector(HostMetrics(cpu_pct=12.5, load_1m=0.4))
    agent = Agent("dev-1", transport=transport, collector=collector)  # type: ignore[arg-type]

    result = agent.collect_once()

    assert result.ok is True
    method, path, body = transport.calls[0]
    assert method == "POST"
    assert path == INGEST_PATH
    assert body is not None
    assert body["device_id"] == "dev-1"
    assert body["cpu_pct"] == 12.5


def test_collect_once_handles_failure() -> None:
    transport = _RecordingTransport(error=NetPulseConnectionError("down"))
    collector = _StubCollector(HostMetrics())
    agent = Agent("dev-1", transport=transport, collector=collector)  # type: ignore[arg-type]

    result = agent.collect_once()

    assert result.ok is False
    assert result.status == "failed"
    assert "down" in (result.error or "")


def test_run_iterations(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = _RecordingTransport()
    collector = _StubCollector(HostMetrics(cpu_pct=1.0))
    agent = Agent("dev-1", transport=transport, collector=collector)  # type: ignore[arg-type]

    slept: list[float] = []
    monkeypatch.setattr("netpulse_agent.agent.time.sleep", lambda s: slept.append(s))

    results = agent.run(interval_seconds=5.0, max_iterations=3)

    assert len(results) == 3
    assert collector.calls == 3
    assert slept == [5.0, 5.0]


def test_system_collector_returns_metrics() -> None:
    metrics = SystemCollector().collect()
    assert isinstance(metrics, HostMetrics)
    payload = metrics.to_payload()
    assert "device_id" not in payload


def test_host_metrics_payload_omits_none() -> None:
    payload = HostMetrics(cpu_pct=3.0).to_payload()
    assert payload == {"cpu_pct": 3.0}