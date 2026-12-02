"""The NetPulse edge agent.

The agent periodically collects host metrics and pushes them to the NetPulse
telemetry ingest endpoint. It is transport-agnostic (it uses the SDK
:class:`~netpulse_sdk.transport.Transport`) and collector-agnostic (any
:class:`~netpulse_agent.collector.Collector`), which makes it fully unit testable
without a network or real host.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from netpulse_agent.collector import Collector, SystemCollector
from netpulse_sdk.errors import NetPulseError
from netpulse_sdk.transport import Transport, UrllibTransport

INGEST_PATH = "/api/v1/telemetry/host"


@dataclass
class PushResult:
    """Outcome of a single push attempt."""

    ok: bool
    status: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "status": self.status, "error": self.error}


class Agent:
    """Collects and ships host telemetry to NetPulse."""

    def __init__(
        self,
        device_id: str,
        *,
        transport: Transport | None = None,
        collector: Collector | None = None,
        base_url: str = "http://127.0.0.1:8000",
        token: str | None = None,
    ) -> None:
        self.device_id = device_id
        self._transport: Transport = transport or UrllibTransport(base_url, token=token)
        self._collector: Collector = collector or SystemCollector()

    def collect_once(self) -> PushResult:
        """Collect a sample and push it once; return the push outcome."""
        metrics = self._collector.collect()
        payload = metrics.to_payload()
        payload["device_id"] = self.device_id
        try:
            self._transport.request("POST", INGEST_PATH, json_body=payload)
            return PushResult(ok=True, status="sent")
        except NetPulseError as exc:
            return PushResult(ok=False, status="failed", error=str(exc))

    def run(self, *, interval_seconds: float = 30.0, max_iterations: int | None = None) -> list[PushResult]:
        """Collect and push repeatedly.

        ``max_iterations`` bounds the loop (``None`` runs forever); tests always
        pass a finite value. ``interval_seconds`` sleeps between iterations.
        """
        results: list[PushResult] = []
        iteration = 0
        while max_iterations is None or iteration < max_iterations:
            results.append(self.collect_once())
            iteration += 1
            if max_iterations is not None and iteration >= max_iterations:
                break
            time.sleep(interval_seconds)
        return results


__all__ = ["INGEST_PATH", "Agent", "PushResult"]