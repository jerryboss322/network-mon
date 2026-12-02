"""Host metrics collection for the NetPulse edge agent.

The collector prefers :mod:`psutil` when it is installed and otherwise falls back
to the standard library (``os``/``shutil``) so the agent runs anywhere. Every
field is optional; a metric that cannot be read is simply omitted rather than
raising, which keeps the agent resilient on minimal hosts.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol


@dataclass
class HostMetrics:
    """A single host telemetry sample."""

    cpu_pct: float | None = None
    load_1m: float | None = None
    load_5m: float | None = None
    load_15m: float | None = None
    mem_used_pct: float | None = None
    swap_used_pct: float | None = None
    disk_used_pct: float | None = None
    process_count: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        """Return a dict suitable for the ``/telemetry/host`` ingest endpoint."""
        payload = {k: v for k, v in asdict(self).items() if k != "extra" and v is not None}
        payload.update(self.extra)
        return payload


class Collector(Protocol):
    """Contract for a metrics collector."""

    def collect(self) -> HostMetrics: ...


class SystemCollector:
    """Collects host metrics via psutil when available, else the stdlib."""

    def __init__(self, *, root: str = "/") -> None:
        self.root = root
        self._psutil: Any | None = self._load_psutil()

    @staticmethod
    def _load_psutil() -> Any | None:
        try:
            import psutil  # type: ignore

            return psutil
        except Exception:  # noqa: BLE001 - psutil is optional
            return None

    def collect(self) -> HostMetrics:
        metrics = HostMetrics()
        self._collect_load(metrics)
        self._collect_memory(metrics)
        self._collect_disk(metrics)
        self._collect_processes(metrics)
        return metrics

    # -- individual sources ------------------------------------------------

    def _collect_load(self, metrics: HostMetrics) -> None:
        try:
            load1, load5, load15 = os.getloadavg()
            metrics.load_1m = round(load1, 2)
            metrics.load_5m = round(load5, 2)
            metrics.load_15m = round(load15, 2)
        except (OSError, AttributeError):
            pass

    def _collect_memory(self, metrics: HostMetrics) -> None:
        if self._psutil is not None:
            try:
                vm = self._psutil.virtual_memory()
                metrics.mem_used_pct = round(vm.percent, 2)
                sm = self._psutil.swap_memory()
                metrics.swap_used_pct = round(sm.percent, 2)
                return
            except Exception:  # noqa: BLE001
                pass
        # stdlib fallback: total/used from sysconf (Linux only, best effort)
        try:
            page_size = os.sysconf("SC_PAGE_SIZE")
            total = os.sysconf("SC_PHYS_PAGES") * page_size
            avail = os.sysconf("SC_AVPHYS_PAGES") * page_size
            if total > 0:
                metrics.mem_used_pct = round((1 - avail / total) * 100, 2)
        except (OSError, ValueError, AttributeError):
            pass

    def _collect_disk(self, metrics: HostMetrics) -> None:
        try:
            usage = shutil.disk_usage(self.root)
            if usage.total > 0:
                metrics.disk_used_pct = round(usage.used / usage.total * 100, 2)
        except OSError:
            pass

    def _collect_processes(self, metrics: HostMetrics) -> None:
        if self._psutil is not None:
            try:
                metrics.process_count = len(self._psutil.pids())
            except Exception:  # noqa: BLE001
                pass


__all__ = ["Collector", "HostMetrics", "SystemCollector"]