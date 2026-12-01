"""Collector engine foundation: base abstractions, resilience, scheduling, and registry.

Provides the shared runtime infrastructure used by all NetPulse telemetry
collectors (SNMP, ICMP/MTR, Synthetic HTTP/TLS/DNS/TCP, Host OS, Syslog,
NetFlow/IPFIX, BGP/LLDP):

- :class:`CollectorStatus` & :class:`ProbeOutcome`: Canonical health and probe
  result enumerations.
- :class:`TargetSpec` & :class:`CollectorResult`: Immutable/structured contracts
  for target descriptors and emitted telemetry samples.
- :class:`CircuitBreaker`: Per-target CLOSED / OPEN / HALF_OPEN state machine
  with configurable failure thresholds, recovery timeout, and sliding-window
  failure tracking to isolate unreachable devices without stalling polls.
- :class:`ExponentialBackoff`: Full, equal, proportional, and decorrelated
  jitter backoff engine with async retry execution helper.
- :class:`BaseCollector`: Abstract base class with bounded concurrency batch
  collection, circuit-breaker integration, deterministic simulation support for
  serverless/Vercel runtimes, health diagnostics, and EventBus publishing.
- :class:`CronExpression` & :class:`AsyncCollectorScheduler`: Pure-Python
  interval and 5-field cron scheduler with semaphore concurrency capping,
  overlap protection, and graceful shutdown.
- :class:`CollectorRegistry`: Thread-safe process-wide registry for discovering
  and inspecting active collectors.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import math
import random
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any, Literal, TypeVar

from app.core.config import get_settings
from app.core.events import EventBus, get_event_bus, telemetry_ingested_event
from app.core.exceptions import CollectorError, ProtocolTimeoutError, ValidationError
from app.core.logging import get_logger, redact_secrets

logger = get_logger(__name__)

T = TypeVar("T")


def utcnow() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class CollectorStatus(StrEnum):
    """Operational health status reported by a collector or the scheduler."""

    IDLE = "idle"
    RUNNING = "running"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    CIRCUIT_OPEN = "circuit_open"
    STOPPED = "stopped"
    ERROR = "error"


class ProbeOutcome(StrEnum):
    """Fine-grained outcome classification for a single target collection."""

    SUCCESS = "success"
    PARTIAL = "partial"
    FAILURE = "failure"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"
    CIRCUIT_OPEN = "circuit_open"
    SIMULATED = "simulated"


class CircuitState(StrEnum):
    """Finite-state machine states for :class:`CircuitBreaker`."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


# ---------------------------------------------------------------------------
# Target & Result Data Contracts
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class TargetSpec:
    """Normalized descriptor for a device or endpoint polled by a collector."""

    device_id: str
    host: str
    org_id: str = "default"
    hostname: str = ""
    port: int | None = None
    device_type: str = "unknown"
    vendor: str = "unknown"
    model: str | None = None
    os_version: str | None = None
    site_id: str | None = None
    protocol: str = "generic"
    timeout_seconds: float = 3.0
    retries: int = 2
    interval_seconds: int = 60
    credentials: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    simulate: bool | None = None

    def __post_init__(self) -> None:
        self.device_id = str(self.device_id).strip()
        self.host = str(self.host).strip()
        self.org_id = str(self.org_id or "default").strip()
        if not self.hostname:
            self.hostname = self.host
        self.device_type = str(self.device_type or "unknown").strip().lower()
        self.vendor = str(self.vendor or "unknown").strip().lower()
        self.protocol = str(self.protocol or "generic").strip().lower()
        if self.timeout_seconds <= 0:
            self.timeout_seconds = 3.0
        if self.retries < 0:
            self.retries = 0
        if self.interval_seconds < 1:
            self.interval_seconds = 60

    @property
    def target_key(self) -> str:
        """Stable unique key identifying this target for circuit breaking and caching."""
        port_part = f":{self.port}" if self.port is not None else ""
        return f"{self.org_id}:{self.device_id}:{self.host}{port_part}"

    @property
    def effective_hostname(self) -> str:
        """Return hostname when available, falling back to host/IP."""
        return self.hostname or self.host

    @classmethod
    def from_device(
        cls,
        device: Any,
        *,
        protocol: str = "generic",
        port: int | None = None,
        credentials: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        retries: int | None = None,
        simulate: bool | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TargetSpec:
        """Build a :class:`TargetSpec` from a NetPulse ``Device`` ORM instance or dict."""
        if isinstance(device, Mapping):
            getter = device.get
        else:
            getter = lambda key, default=None: getattr(device, key, default)

        settings = get_settings()
        device_id = str(getter("id") or getter("device_id") or uuid.uuid4())
        host = str(getter("management_ip") or getter("ip_address") or getter("host") or "")
        hostname = str(getter("hostname") or host)
        org_id = str(getter("org_id") or "default")
        raw_tags = getter("tags_json") or getter("tags") or []
        raw_custom = getter("custom_fields_json") or getter("metadata") or {}
        merged_meta: dict[str, Any] = dict(raw_custom) if isinstance(raw_custom, Mapping) else {}
        if metadata:
            merged_meta.update(metadata)

        return cls(
            device_id=device_id,
            org_id=org_id,
            host=host,
            hostname=hostname,
            port=port,
            device_type=str(getter("device_type") or "unknown"),
            vendor=str(getter("vendor") or "unknown"),
            model=getter("model"),
            os_version=getter("os_version"),
            site_id=getter("site_id"),
            protocol=protocol,
            timeout_seconds=(
                timeout_seconds
                if timeout_seconds is not None
                else settings.collectors.default_timeout_seconds
            ),
            retries=retries if retries is not None else 2,
            interval_seconds=int(getter("polling_interval_seconds") or 60),
            credentials=dict(credentials or {}),
            tags=[str(t) for t in raw_tags] if isinstance(raw_tags, (list, tuple, set)) else [],
            metadata=merged_meta,
            enabled=bool(getter("polling_enabled", True)),
            simulate=simulate,
        )

    def to_dict(self, *, include_credentials: bool = False) -> dict[str, Any]:
        """Serialize the target spec with secrets automatically redacted."""
        creds = dict(self.credentials) if include_credentials else redact_secrets(self.credentials)
        return {
            "device_id": self.device_id,
            "org_id": self.org_id,
            "host": self.host,
            "hostname": self.hostname,
            "port": self.port,
            "device_type": self.device_type,
            "vendor": self.vendor,
            "model": self.model,
            "os_version": self.os_version,
            "site_id": self.site_id,
            "protocol": self.protocol,
            "timeout_seconds": self.timeout_seconds,
            "retries": self.retries,
            "interval_seconds": self.interval_seconds,
            "credentials": creds,
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
            "enabled": self.enabled,
            "simulate": self.simulate,
        }


@dataclass(slots=True)
class CollectorResult:
    """Structured result emitted by any collector for a single target poll."""

    collector_name: str
    target_id: str
    device_id: str
    org_id: str
    success: bool
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS
    timestamp: datetime = field(default_factory=utcnow)
    duration_ms: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None
    attempts: int = 1
    simulated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def ok(
        cls,
        *,
        collector_name: str,
        target: TargetSpec,
        data: dict[str, Any],
        duration_ms: float = 0.0,
        metrics: list[dict[str, Any]] | None = None,
        raw: dict[str, Any] | None = None,
        attempts: int = 1,
        simulated: bool = False,
        partial: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> CollectorResult:
        """Construct a successful or simulated :class:`CollectorResult`."""
        if partial:
            outcome = ProbeOutcome.PARTIAL
        elif simulated:
            outcome = ProbeOutcome.SIMULATED
        else:
            outcome = ProbeOutcome.SUCCESS
        return cls(
            collector_name=collector_name,
            target_id=target.target_key,
            device_id=target.device_id,
            org_id=target.org_id,
            success=True,
            outcome=outcome,
            duration_ms=round(max(0.0, duration_ms), 3),
            data=data,
            metrics=list(metrics or []),
            raw=dict(raw or {}),
            attempts=attempts,
            simulated=simulated,
            metadata=dict(metadata or {}),
        )

    @classmethod
    def failure(
        cls,
        *,
        collector_name: str,
        target: TargetSpec,
        error: str | BaseException,
        duration_ms: float = 0.0,
        outcome: ProbeOutcome = ProbeOutcome.FAILURE,
        attempts: int = 1,
        data: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> CollectorResult:
        """Construct a failed or timed-out :class:`CollectorResult`."""
        if isinstance(error, BaseException):
            err_msg = str(error) or type(error).__name__
            err_type = type(error).__name__
            if isinstance(error, (asyncio.TimeoutError, TimeoutError, ProtocolTimeoutError)):
                outcome = ProbeOutcome.TIMEOUT
        else:
            err_msg = str(error)
            err_type = "CollectorError"

        return cls(
            collector_name=collector_name,
            target_id=target.target_key,
            device_id=target.device_id,
            org_id=target.org_id,
            success=False,
            outcome=outcome,
            duration_ms=round(max(0.0, duration_ms), 3),
            data=dict(data or {}),
            error=err_msg,
            error_type=err_type,
            attempts=attempts,
            simulated=False,
            metadata=dict(metadata or {}),
        )

    @classmethod
    def skipped(
        cls,
        *,
        collector_name: str,
        target: TargetSpec,
        reason: str,
        outcome: ProbeOutcome = ProbeOutcome.SKIPPED,
    ) -> CollectorResult:
        """Construct a skipped or circuit-open :class:`CollectorResult`."""
        return cls(
            collector_name=collector_name,
            target_id=target.target_key,
            device_id=target.device_id,
            org_id=target.org_id,
            success=False,
            outcome=outcome,
            duration_ms=0.0,
            error=reason,
            error_type="Skipped" if outcome == ProbeOutcome.SKIPPED else "CircuitOpen",
            attempts=0,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize result to a JSON-compatible dictionary."""
        return {
            "collector_name": self.collector_name,
            "target_id": self.target_id,
            "device_id": self.device_id,
            "org_id": self.org_id,
            "success": self.success,
            "outcome": self.outcome.value,
            "timestamp": self.timestamp.isoformat(),
            "duration_ms": self.duration_ms,
            "data": self.data,
            "metrics": self.metrics,
            "error": self.error,
            "error_type": self.error_type,
            "attempts": self.attempts,
            "simulated": self.simulated,
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class BatchCollectionSummary:
    """Aggregated telemetry summary for a batch collection cycle."""

    collector_name: str
    started_at: datetime
    completed_at: datetime
    total_targets: int
    succeeded: int
    failed: int
    skipped: int
    circuit_open: int
    simulated: int
    duration_ms: float
    avg_target_ms: float
    p95_target_ms: float
    results: list[CollectorResult] = field(default_factory=list)

    @property
    def success_rate_pct(self) -> float:
        attempted = self.succeeded + self.failed
        if attempted <= 0:
            return 100.0
        return round((self.succeeded / attempted) * 100.0, 2)

    def to_dict(self, *, include_results: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "collector_name": self.collector_name,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "total_targets": self.total_targets,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "skipped": self.skipped,
            "circuit_open": self.circuit_open,
            "simulated": self.simulated,
            "success_rate_pct": self.success_rate_pct,
            "duration_ms": self.duration_ms,
            "avg_target_ms": self.avg_target_ms,
            "p95_target_ms": self.p95_target_ms,
        }
        if include_results:
            payload["results"] = [r.to_dict() for r in self.results]
        return payload


# ---------------------------------------------------------------------------
# Exponential Backoff with Jitter
# ---------------------------------------------------------------------------


@dataclass
class ExponentialBackoff:
    """Configurable exponential backoff with full, equal, proportional, or decorrelated jitter."""

    base_delay: float = 0.5
    max_delay: float = 30.0
    multiplier: float = 2.0
    jitter_ratio: float = 0.25
    max_attempts: int = 3
    jitter_mode: Literal["proportional", "full", "equal", "decorrelated", "none"] = "proportional"

    def __post_init__(self) -> None:
        if self.base_delay < 0:
            raise ValidationError("base_delay must be >= 0")
        if self.max_delay < self.base_delay:
            self.max_delay = self.base_delay
        if self.multiplier < 1.0:
            raise ValidationError("multiplier must be >= 1.0")
        if not (0.0 <= self.jitter_ratio <= 1.0):
            raise ValidationError("jitter_ratio must be within [0.0, 1.0]")
        if self.max_attempts < 1:
            self.max_attempts = 1

    def compute_delay(
        self,
        attempt: int,
        *,
        previous_delay: float | None = None,
        rng: random.Random | None = None,
    ) -> float:
        """Compute the sleep duration in seconds for 0-indexed retry ``attempt``."""
        if attempt < 0:
            attempt = 0
        rand = rng or random
        raw = min(self.max_delay, self.base_delay * (self.multiplier ** attempt))
        if raw <= 0.0 or self.jitter_mode == "none":
            return round(max(0.0, raw), 4)

        if self.jitter_mode == "full":
            delay = rand.uniform(0.0, raw)
        elif self.jitter_mode == "equal":
            half = raw * 0.5
            delay = half + rand.uniform(0.0, half)
        elif self.jitter_mode == "decorrelated":
            prev = previous_delay if previous_delay is not None else self.base_delay
            upper = max(self.base_delay, prev * 3.0)
            delay = min(self.max_delay, rand.uniform(self.base_delay, upper))
        else:
            # proportional jitter around raw delay (+/- jitter_ratio)
            spread = raw * self.jitter_ratio
            delay = rand.uniform(max(0.0, raw - spread), min(self.max_delay, raw + spread))

        return round(max(0.0, delay), 4)

    def schedule(self, attempts: int | None = None, *, rng: random.Random | None = None) -> list[float]:
        """Generate a sequence of retry delays for ``attempts`` retries."""
        count = attempts if attempts is not None else max(0, self.max_attempts - 1)
        delays: list[float] = []
        prev: float | None = None
        for idx in range(count):
            d = self.compute_delay(idx, previous_delay=prev, rng=rng)
            delays.append(d)
            prev = d
        return delays

    async def execute_async(
        self,
        func: Callable[[], Awaitable[T]],
        *,
        max_attempts: int | None = None,
        retry_exceptions: tuple[type[BaseException], ...] = (Exception,),
        on_retry: Callable[[int, BaseException, float], Any] | None = None,
    ) -> tuple[T, int]:
        """Execute an async callable with exponential backoff retries.

        Returns ``(result, attempts_used)``. Re-raises the final exception when
        all attempts are exhausted.
        """
        limit = max(1, max_attempts if max_attempts is not None else self.max_attempts)
        prev_delay: float | None = None
        last_exc: BaseException | None = None

        for attempt in range(1, limit + 1):
            try:
                return await func(), attempt
            except retry_exceptions as exc:
                last_exc = exc
                if attempt >= limit:
                    raise
                delay = self.compute_delay(attempt - 1, previous_delay=prev_delay)
                prev_delay = delay
                if on_retry is not None:
                    res = on_retry(attempt, exc, delay)
                    if inspect.isawaitable(res):
                        await res
                if delay > 0:
                    await asyncio.sleep(delay)

        assert last_exc is not None
        raise last_exc


# ---------------------------------------------------------------------------
# Per-Target Circuit Breaker
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CircuitTargetState:
    """Mutable circuit-breaker state tracked per target key."""

    target_key: str
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    half_open_in_flight: int = 0
    total_failures: int = 0
    total_successes: int = 0
    total_rejected: int = 0
    opened_at_monotonic: float | None = None
    last_failure_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    failure_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=64))

    def to_dict(self, *, recovery_timeout: float, now_monotonic: float) -> dict[str, Any]:
        remaining: float | None = None
        if self.state == CircuitState.OPEN and self.opened_at_monotonic is not None:
            remaining = round(max(0.0, recovery_timeout - (now_monotonic - self.opened_at_monotonic)), 2)
        return {
            "target_key": self.target_key,
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "consecutive_successes": self.consecutive_successes,
            "half_open_in_flight": self.half_open_in_flight,
            "total_failures": self.total_failures,
            "total_successes": self.total_successes,
            "total_rejected": self.total_rejected,
            "retry_in_seconds": remaining,
            "last_failure_at": self.last_failure_at.isoformat() if self.last_failure_at else None,
            "last_success_at": self.last_success_at.isoformat() if self.last_success_at else None,
            "last_error": self.last_error,
        }


class CircuitBreaker:
    """Per-target CLOSED / OPEN / HALF_OPEN circuit breaker for network collectors.

    Protects polling loops from repeatedly timing out against down or firewalled
    devices while automatically probing for recovery after ``recovery_timeout``.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        half_open_max_calls: int = 2,
        success_threshold: int = 2,
        failure_window_seconds: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValidationError("failure_threshold must be >= 1")
        if recovery_timeout <= 0:
            raise ValidationError("recovery_timeout must be > 0")
        if half_open_max_calls < 1:
            raise ValidationError("half_open_max_calls must be >= 1")
        if success_threshold < 1:
            raise ValidationError("success_threshold must be >= 1")

        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls
        self.success_threshold = success_threshold
        self.failure_window_seconds = failure_window_seconds
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._targets: dict[str, CircuitTargetState] = {}

    def _get_or_create(self, target_key: str) -> CircuitTargetState:
        entry = self._targets.get(target_key)
        if entry is None:
            entry = CircuitTargetState(target_key=target_key)
            self._targets[target_key] = entry
        return entry

    def _maybe_transition_to_half_open(self, entry: CircuitTargetState, now: float) -> None:
        if (
            entry.state == CircuitState.OPEN
            and entry.opened_at_monotonic is not None
            and (now - entry.opened_at_monotonic) >= self.recovery_timeout
        ):
            entry.state = CircuitState.HALF_OPEN
            entry.half_open_in_flight = 0
            entry.consecutive_successes = 0

    def get_state(self, target_key: str) -> CircuitState:
        """Return the current :class:`CircuitState` for ``target_key``."""
        with self._lock:
            entry = self._targets.get(target_key)
            if entry is None:
                return CircuitState.CLOSED
            self._maybe_transition_to_half_open(entry, self._clock())
            return entry.state

    def get_target_info(self, target_key: str) -> dict[str, Any]:
        """Return detailed telemetry for a single target circuit."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create(target_key)
            self._maybe_transition_to_half_open(entry, now)
            return entry.to_dict(recovery_timeout=self.recovery_timeout, now_monotonic=now)

    def allow_request(self, target_key: str) -> bool:
        """Determine whether a probe to ``target_key`` is permitted right now."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create(target_key)
            self._maybe_transition_to_half_open(entry, now)

            if entry.state == CircuitState.CLOSED:
                return True

            if entry.state == CircuitState.OPEN:
                entry.total_rejected += 1
                return False

            # HALF_OPEN: allow bounded concurrent recovery probes
            if entry.half_open_in_flight < self.half_open_max_calls:
                entry.half_open_in_flight += 1
                return True

            entry.total_rejected += 1
            return False

    def record_success(self, target_key: str) -> CircuitState:
        """Record a successful probe for ``target_key`` and update circuit state."""
        with self._lock:
            entry = self._get_or_create(target_key)
            entry.total_successes += 1
            entry.consecutive_successes += 1
            entry.consecutive_failures = 0
            entry.last_success_at = utcnow()
            entry.failure_timestamps.clear()

            if entry.state == CircuitState.HALF_OPEN:
                entry.half_open_in_flight = max(0, entry.half_open_in_flight - 1)
                if entry.consecutive_successes >= self.success_threshold:
                    entry.state = CircuitState.CLOSED
                    entry.opened_at_monotonic = None
                    entry.half_open_in_flight = 0
                    logger.info(
                        "Circuit breaker closed after recovery",
                        extra={"target_key": target_key},
                    )
            elif entry.state == CircuitState.OPEN:
                entry.state = CircuitState.CLOSED
                entry.opened_at_monotonic = None

            return entry.state

    def record_failure(self, target_key: str, error: str | None = None) -> CircuitState:
        """Record a failed probe for ``target_key`` and trip the circuit if threshold met."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create(target_key)
            entry.total_failures += 1
            entry.consecutive_failures += 1
            entry.consecutive_successes = 0
            entry.last_failure_at = utcnow()
            if error is not None:
                entry.last_error = error
            entry.failure_timestamps.append(now)

            if entry.state == CircuitState.HALF_OPEN:
                entry.half_open_in_flight = max(0, entry.half_open_in_flight - 1)
                entry.state = CircuitState.OPEN
                entry.opened_at_monotonic = now
                logger.warning(
                    "Circuit breaker re-opened during half-open probe",
                    extra={"target_key": target_key, "error": error},
                )
                return entry.state

            # Count failures within sliding window if configured
            if self.failure_window_seconds is not None:
                cutoff = now - self.failure_window_seconds
                while entry.failure_timestamps and entry.failure_timestamps[0] < cutoff:
                    entry.failure_timestamps.popleft()
                effective_failures = len(entry.failure_timestamps)
            else:
                effective_failures = entry.consecutive_failures

            if effective_failures >= self.failure_threshold:
                if entry.state != CircuitState.OPEN:
                    logger.warning(
                        "Circuit breaker opened for target",
                        extra={
                            "target_key": target_key,
                            "failures": effective_failures,
                            "recovery_timeout": self.recovery_timeout,
                        },
                    )
                entry.state = CircuitState.OPEN
                entry.opened_at_monotonic = now

            return entry.state

    def force_open(self, target_key: str, *, reason: str = "manually_opened") -> None:
        """Administratively trip the circuit for ``target_key``."""
        with self._lock:
            entry = self._get_or_create(target_key)
            entry.state = CircuitState.OPEN
            entry.opened_at_monotonic = self._clock()
            entry.last_error = reason
            entry.last_failure_at = utcnow()

    def reset(self, target_key: str | None = None) -> None:
        """Reset circuit state for a single target or all tracked targets."""
        with self._lock:
            if target_key is None:
                self._targets.clear()
            else:
                self._targets.pop(target_key, None)

    def open_targets(self) -> list[str]:
        """Return target keys whose circuits are currently OPEN."""
        with self._lock:
            now = self._clock()
            opened: list[str] = []
            for key, entry in self._targets.items():
                self._maybe_transition_to_half_open(entry, now)
                if entry.state == CircuitState.OPEN:
                    opened.append(key)
            return opened

    def summary(self) -> dict[str, Any]:
        """Return aggregate state counts across all tracked targets."""
        with self._lock:
            now = self._clock()
            counts = {
                CircuitState.CLOSED.value: 0,
                CircuitState.OPEN.value: 0,
                CircuitState.HALF_OPEN.value: 0,
            }
            total_rejected = 0
            for entry in self._targets.values():
                self._maybe_transition_to_half_open(entry, now)
                counts[entry.state.value] += 1
                total_rejected += entry.total_rejected
            return {
                "tracked_targets": len(self._targets),
                "states": counts,
                "total_rejected": total_rejected,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout_seconds": self.recovery_timeout,
                "half_open_max_calls": self.half_open_max_calls,
                "success_threshold": self.success_threshold,
            }

    @asynccontextmanager
    async def guard(self, target_key: str):
        """Async context manager enforcing circuit state around a probe coroutine."""
        if not self.allow_request(target_key):
            raise CollectorError(
                f"Circuit breaker OPEN for target {target_key}",
                error_code="CIRCUIT_BREAKER_OPEN",
                details={"target_key": target_key},
            )
        try:
            yield
        except Exception as exc:
            self.record_failure(target_key, str(exc))
            raise
        else:
            self.record_success(target_key)


# ---------------------------------------------------------------------------
# Collector Statistics & BaseCollector ABC
# ---------------------------------------------------------------------------


@dataclass
class CollectorStats:
    """Thread-safe operational counters and latency distribution for a collector."""

    runs_total: int = 0
    targets_attempted: int = 0
    targets_succeeded: int = 0
    targets_failed: int = 0
    targets_skipped: int = 0
    targets_circuit_open: int = 0
    targets_simulated: int = 0
    retries_total: int = 0
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    last_failure_at: datetime | None = None
    last_error: str | None = None
    _recent_durations_ms: deque[float] = field(default_factory=lambda: deque(maxlen=500))
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    def record_result(self, result: CollectorResult) -> None:
        with self._lock:
            self.last_run_at = result.timestamp
            if result.outcome == ProbeOutcome.CIRCUIT_OPEN:
                self.targets_circuit_open += 1
                return
            if result.outcome == ProbeOutcome.SKIPPED:
                self.targets_skipped += 1
                return

            self.targets_attempted += 1
            if result.attempts > 1:
                self.retries_total += result.attempts - 1
            if result.duration_ms >= 0:
                self._recent_durations_ms.append(result.duration_ms)

            if result.success:
                self.targets_succeeded += 1
                self.last_success_at = result.timestamp
                if result.simulated:
                    self.targets_simulated += 1
            else:
                self.targets_failed += 1
                self.last_failure_at = result.timestamp
                self.last_error = result.error

    def record_batch_run(self) -> None:
        with self._lock:
            self.runs_total += 1
            self.last_run_at = utcnow()

    def reset(self) -> None:
        with self._lock:
            self.runs_total = 0
            self.targets_attempted = 0
            self.targets_succeeded = 0
            self.targets_failed = 0
            self.targets_skipped = 0
            self.targets_circuit_open = 0
            self.targets_simulated = 0
            self.retries_total = 0
            self.last_run_at = None
            self.last_success_at = None
            self.last_failure_at = None
            self.last_error = None
            self._recent_durations_ms.clear()

    @property
    def success_rate_pct(self) -> float:
        with self._lock:
            if self.targets_attempted == 0:
                return 100.0
            return round((self.targets_succeeded / self.targets_attempted) * 100.0, 2)

    def _percentile(self, values: list[float], pct: float) -> float | None:
        if not values:
            return None
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
        return round(ordered[idx], 3)

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            durations = list(self._recent_durations_ms)
            avg_ms = round(sum(durations) / len(durations), 3) if durations else None
            return {
                "runs_total": self.runs_total,
                "targets_attempted": self.targets_attempted,
                "targets_succeeded": self.targets_succeeded,
                "targets_failed": self.targets_failed,
                "targets_skipped": self.targets_skipped,
                "targets_circuit_open": self.targets_circuit_open,
                "targets_simulated": self.targets_simulated,
                "retries_total": self.retries_total,
                "success_rate_pct": self.success_rate_pct,
                "avg_duration_ms": avg_ms,
                "p50_duration_ms": self._percentile(durations, 50.0),
                "p95_duration_ms": self._percentile(durations, 95.0),
                "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
                "last_success_at": self.last_success_at.isoformat() if self.last_success_at else None,
                "last_failure_at": self.last_failure_at.isoformat() if self.last_failure_at else None,
                "last_error": self.last_error,
            }


class BaseCollector(ABC):
    """Abstract base class for all NetPulse asynchronous telemetry collectors.

    Subclasses implement :meth:`collect_one` and inherit:
    - Bounded-concurrency batch execution via :meth:`collect_batch`.
    - Per-target circuit breaking and exponential backoff retries via
      :meth:`execute_one`.
    - Automatic serverless / deterministic simulation mode detection.
    - Health status reporting (:meth:`health`) and operational statistics
      (:meth:`stats`).
    - Optional EventBus integration emitting ``telemetry.ingested.<collector>``.
    """

    name: str = "base"
    protocol: str = "generic"
    description: str = "Base telemetry collector"
    default_interval_seconds: int = 60

    def __init__(
        self,
        *,
        max_concurrency: int | None = None,
        default_timeout: float | None = None,
        simulation_mode: bool | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        backoff: ExponentialBackoff | None = None,
        event_bus: EventBus | None = None,
        emit_events: bool = True,
    ) -> None:
        settings = get_settings()
        self.max_concurrency: int = max(
            1,
            max_concurrency
            if max_concurrency is not None
            else settings.collectors.max_concurrent_probes,
        )
        self.default_timeout: float = (
            default_timeout
            if default_timeout is not None
            else settings.collectors.default_timeout_seconds
        )
        self._simulation_mode_override: bool | None = simulation_mode
        self.circuit_breaker: CircuitBreaker = circuit_breaker or CircuitBreaker()
        self.backoff: ExponentialBackoff = backoff or ExponentialBackoff(
            base_delay=0.25,
            max_delay=5.0,
            max_attempts=2,
        )
        self._event_bus: EventBus | None = event_bus
        self.emit_events: bool = emit_events
        self._stats = CollectorStats()
        self._started_at: datetime = utcnow()
        self._active_polls: int = 0
        self._status_lock = threading.RLock()

    @property
    def simulation_mode(self) -> bool:
        """Return True if this collector defaults to deterministic simulation mode."""
        if self._simulation_mode_override is not None:
            return self._simulation_mode_override
        settings = get_settings()
        return bool(settings.is_vercel or settings.collectors.simulate_demo_telemetry)

    def should_simulate(self, target: TargetSpec | None = None) -> bool:
        """Resolve whether a specific target poll should execute in simulation mode."""
        if target is not None and target.simulate is not None:
            return target.simulate
        return self.simulation_mode

    @staticmethod
    def deterministic_rng(
        seed_key: str,
        *,
        time_bucket_seconds: int = 30,
        timestamp: datetime | None = None,
    ) -> random.Random:
        """Return a deterministic PRNG seeded by ``seed_key`` and a coarse time bucket.

        Ensures smooth, repeatable telemetry curves across serverless invocations
        while varying gently across polling intervals.
        """
        ts = timestamp or utcnow()
        bucket = int(ts.timestamp()) // max(1, time_bucket_seconds)
        digest = hashlib.sha256(f"{seed_key}:{bucket}".encode("utf-8")).digest()
        seed_int = int.from_bytes(digest[:8], "big")
        return random.Random(seed_int)

    @abstractmethod
    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Execute a single telemetry collection against ``target``."""

    async def execute_one(
        self,
        target: TargetSpec,
        *,
        use_circuit_breaker: bool = True,
        use_retries: bool = True,
    ) -> CollectorResult:
        """Execute :meth:`collect_one` wrapped with circuit breaker, backoff, and metrics."""
        if not target.enabled:
            res = CollectorResult.skipped(
                collector_name=self.name,
                target=target,
                reason="Target polling is disabled",
                outcome=ProbeOutcome.SKIPPED,
            )
            self._stats.record_result(res)
            return res

        if use_circuit_breaker and not self.circuit_breaker.allow_request(target.target_key):
            res = CollectorResult.skipped(
                collector_name=self.name,
                target=target,
                reason=f"Circuit breaker OPEN for {target.target_key}",
                outcome=ProbeOutcome.CIRCUIT_OPEN,
            )
            self._stats.record_result(res)
            return res

        with self._status_lock:
            self._active_polls += 1

        start_ns = time.perf_counter_ns()
        attempts = 1
        max_attempts = (
            max(1, target.retries + 1)
            if use_retries and not self.should_simulate(target)
            else 1
        )
        max_attempts = min(max_attempts, max(1, self.backoff.max_attempts))

        try:
            if max_attempts > 1:
                async def _attempt() -> CollectorResult:
                    result = await asyncio.wait_for(
                        self.collect_one(target),
                        timeout=max(0.5, target.timeout_seconds * 2.5),
                    )
                    if not result.success and result.outcome in {
                        ProbeOutcome.FAILURE,
                        ProbeOutcome.TIMEOUT,
                    }:
                        raise CollectorError(result.error or "Collection failed")
                    return result

                try:
                    result, attempts = await self.backoff.execute_async(
                        _attempt,
                        max_attempts=max_attempts,
                    )
                    result.attempts = attempts
                except Exception as exc:
                    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    result = CollectorResult.failure(
                        collector_name=self.name,
                        target=target,
                        error=exc,
                        duration_ms=elapsed_ms,
                        attempts=max_attempts,
                    )
            else:
                result = await asyncio.wait_for(
                    self.collect_one(target),
                    timeout=max(0.5, target.timeout_seconds * 2.5),
                )
                result.attempts = 1
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            result = CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=exc,
                duration_ms=elapsed_ms,
                attempts=attempts,
            )
        finally:
            with self._status_lock:
                self._active_polls = max(0, self._active_polls - 1)

        if result.duration_ms <= 0.0:
            result.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)

        if use_circuit_breaker:
            if result.success:
                self.circuit_breaker.record_success(target.target_key)
            else:
                self.circuit_breaker.record_failure(target.target_key, result.error)

        self._stats.record_result(result)

        if self.emit_events and result.success:
            await self._publish_ingested_event(result)

        return result

    async def _publish_ingested_event(self, result: CollectorResult) -> None:
        """Emit a lightweight telemetry ingested notification onto the EventBus."""
        try:
            bus = self._event_bus or get_event_bus()
            event = telemetry_ingested_event(
                device_id=result.device_id,
                collector=self.name,
                metric_count=max(1, len(result.metrics) or len(result.data)),
                metrics_summary={
                    "outcome": result.outcome.value,
                    "duration_ms": result.duration_ms,
                    "simulated": result.simulated,
                },
                org_id=result.org_id,
            )
            await bus.publish(event)
        except Exception as exc:  # pragma: no cover - never fail collection due to bus error
            logger.debug("Failed to publish telemetry event for %s: %s", self.name, exc)

    async def collect_batch(
        self,
        targets: Sequence[TargetSpec],
        *,
        concurrency: int | None = None,
        use_circuit_breaker: bool = True,
        use_retries: bool = True,
    ) -> list[CollectorResult]:
        """Collect telemetry across ``targets`` concurrently under a semaphore cap."""
        self._stats.record_batch_run()
        if not targets:
            return []

        cap = max(1, concurrency if concurrency is not None else self.max_concurrency)
        semaphore = asyncio.Semaphore(cap)

        async def _guarded(spec: TargetSpec) -> CollectorResult:
            async with semaphore:
                return await self.execute_one(
                    spec,
                    use_circuit_breaker=use_circuit_breaker,
                    use_retries=use_retries,
                )

        tasks = [asyncio.create_task(_guarded(spec)) for spec in targets]
        return list(await asyncio.gather(*tasks))

    async def collect_batch_summary(
        self,
        targets: Sequence[TargetSpec],
        *,
        concurrency: int | None = None,
        use_circuit_breaker: bool = True,
        use_retries: bool = True,
    ) -> BatchCollectionSummary:
        """Run :meth:`collect_batch` and return a structured :class:`BatchCollectionSummary`."""
        started_at = utcnow()
        start_ns = time.perf_counter_ns()
        results = await self.collect_batch(
            targets,
            concurrency=concurrency,
            use_circuit_breaker=use_circuit_breaker,
            use_retries=use_retries,
        )
        completed_at = utcnow()
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)

        succeeded = sum(1 for r in results if r.success)
        circuit_open = sum(1 for r in results if r.outcome == ProbeOutcome.CIRCUIT_OPEN)
        skipped = sum(1 for r in results if r.outcome == ProbeOutcome.SKIPPED)
        simulated = sum(1 for r in results if r.simulated)
        failed = len(results) - succeeded - circuit_open - skipped

        durations = sorted(r.duration_ms for r in results if r.attempts > 0)
        avg_target = round(sum(durations) / len(durations), 3) if durations else 0.0
        p95_target = (
            round(durations[min(len(durations) - 1, int(math.ceil(0.95 * len(durations))) - 1)], 3)
            if durations
            else 0.0
        )

        return BatchCollectionSummary(
            collector_name=self.name,
            started_at=started_at,
            completed_at=completed_at,
            total_targets=len(targets),
            succeeded=succeeded,
            failed=failed,
            skipped=skipped,
            circuit_open=circuit_open,
            simulated=simulated,
            duration_ms=elapsed_ms,
            avg_target_ms=avg_target,
            p95_target_ms=p95_target,
            results=results,
        )

    def health(self) -> dict[str, Any]:
        """Compute current health status and diagnostic metadata for this collector."""
        stats_data = self._stats.to_dict()
        cb_summary = self.circuit_breaker.summary()
        open_count = cb_summary["states"][CircuitState.OPEN.value]
        tracked = cb_summary["tracked_targets"]
        attempted = stats_data["targets_attempted"]
        success_rate = stats_data["success_rate_pct"]

        if attempted == 0 and self._active_polls == 0:
            status = CollectorStatus.IDLE
        elif tracked > 0 and open_count == tracked:
            status = CollectorStatus.CIRCUIT_OPEN
        elif attempted >= 5 and success_rate < 50.0:
            status = CollectorStatus.UNHEALTHY
        elif (attempted >= 5 and success_rate < 90.0) or open_count > 0:
            status = CollectorStatus.DEGRADED
        else:
            status = CollectorStatus.HEALTHY

        return {
            "collector": self.name,
            "protocol": self.protocol,
            "description": self.description,
            "status": status.value,
            "simulation_mode": self.simulation_mode,
            "active_polls": self._active_polls,
            "max_concurrency": self.max_concurrency,
            "default_timeout_seconds": self.default_timeout,
            "default_interval_seconds": self.default_interval_seconds,
            "started_at": self._started_at.isoformat(),
            "success_rate_pct": success_rate,
            "circuit_breaker": cb_summary,
            "last_error": stats_data["last_error"],
        }

    def stats(self) -> dict[str, Any]:
        """Return operational telemetry counters and latency percentiles."""
        return {
            "collector": self.name,
            "protocol": self.protocol,
            "simulation_mode": self.simulation_mode,
            **self._stats.to_dict(),
            "circuit_breaker": self.circuit_breaker.summary(),
        }

    def reset_stats(self) -> None:
        """Reset operational counters (does not reset circuit-breaker state)."""
        self._stats.reset()


# ---------------------------------------------------------------------------
# Pure-Python 5-Field Cron Parser & Async Collector Scheduler
# ---------------------------------------------------------------------------

_CRON_MACROS: dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
    "@every_minute": "* * * * *",
    "@every_5m": "*/5 * * * *",
    "@every_15m": "*/15 * * * *",
}


class CronExpression:
    """Minimal pure-Python 5-field cron expression evaluator (min hour dom month dow)."""

    def __init__(self, expression: str) -> None:
        raw = expression.strip()
        expanded = _CRON_MACROS.get(raw.lower(), raw)
        parts = expanded.split()
        if len(parts) != 5:
            raise ValidationError(
                f"Invalid cron expression {expression!r}: expected 5 fields (min hour dom month dow)"
            )
        self.expression = raw
        self.minutes = self._parse_field(parts[0], 0, 59)
        self.hours = self._parse_field(parts[1], 0, 23)
        self.days_of_month = self._parse_field(parts[2], 1, 31)
        self.months = self._parse_field(parts[3], 1, 12)
        # Support Sunday as either 0 or 7
        raw_dow = self._parse_field(parts[4], 0, 7)
        self.days_of_week = frozenset(0 if d == 7 else d for d in raw_dow)

    @staticmethod
    def _parse_field(token: str, minimum: int, maximum: int) -> frozenset[int]:
        values: set[int] = set()
        for segment in token.split(","):
            seg = segment.strip()
            if not seg:
                raise ValidationError(f"Empty cron segment in field {token!r}")
            step = 1
            if "/" in seg:
                base, step_str = seg.split("/", 1)
                step = int(step_str)
                if step <= 0:
                    raise ValidationError(f"Cron step must be positive in {token!r}")
            else:
                base = seg

            if base == "*":
                start, end = minimum, maximum
            elif "-" in base:
                s_str, e_str = base.split("-", 1)
                start, end = int(s_str), int(e_str)
            else:
                start = int(base)
                end = maximum if "/" in seg else start

            if start < minimum or end > maximum or start > end:
                raise ValidationError(
                    f"Cron value out of range [{minimum}..{maximum}] in {token!r}"
                )
            values.update(range(start, end + 1, step))
        return frozenset(values)

    def matches(self, dt: datetime) -> bool:
        """Return True if ``dt`` matches this cron schedule (minute precision)."""
        # Python weekday(): Monday=0..Sunday=6 -> cron: Sunday=0, Monday=1..Saturday=6
        cron_dow = (dt.weekday() + 1) % 7
        return (
            dt.minute in self.minutes
            and dt.hour in self.hours
            and dt.day in self.days_of_month
            and dt.month in self.months
            and cron_dow in self.days_of_week
        )

    def next_run(self, after: datetime | None = None, *, max_lookahead_days: int = 366) -> datetime:
        """Compute the next UTC datetime strictly after ``after`` matching this cron."""
        base = (after or utcnow()).astimezone(timezone.utc)
        candidate = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit = candidate + timedelta(days=max_lookahead_days)

        while candidate <= limit:
            if candidate.month not in self.months:
                # Jump to 1st of next month
                if candidate.month == 12:
                    candidate = candidate.replace(year=candidate.year + 1, month=1, day=1, hour=0, minute=0)
                else:
                    candidate = candidate.replace(month=candidate.month + 1, day=1, hour=0, minute=0)
                continue
            cron_dow = (candidate.weekday() + 1) % 7
            if candidate.day not in self.days_of_month or cron_dow not in self.days_of_week:
                candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if candidate.hour not in self.hours:
                candidate = (candidate + timedelta(hours=1)).replace(minute=0)
                continue
            if candidate.minute in self.minutes:
                return candidate
            candidate += timedelta(minutes=1)

        raise CollectorError(
            f"No matching run time found within {max_lookahead_days} days for cron {self.expression!r}"
        )


TargetsProvider = (
    Sequence[TargetSpec]
    | Callable[[], Sequence[TargetSpec]]
    | Callable[[], Awaitable[Sequence[TargetSpec]]]
)
ResultCallback = Callable[[BatchCollectionSummary], Any]


@dataclass
class ScheduledJob:
    """Configuration and runtime state for a scheduled collector polling job."""

    job_id: str
    collector: BaseCollector
    targets_provider: TargetsProvider
    interval_seconds: float | None = None
    cron_expression: CronExpression | None = None
    enabled: bool = True
    jitter_seconds: float = 0.0
    max_concurrency: int | None = None
    run_immediately: bool = False
    on_complete: ResultCallback | None = None
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_duration_ms: float | None = None
    run_count: int = 0
    error_count: int = 0
    last_error: str | None = None
    is_running: bool = False

    def compute_next_run(self, now: datetime | None = None) -> datetime:
        ref = now or utcnow()
        if self.cron_expression is not None:
            return self.cron_expression.next_run(ref)
        interval = max(0.1, float(self.interval_seconds or self.collector.default_interval_seconds))
        jitter = random.uniform(0.0, self.jitter_seconds) if self.jitter_seconds > 0 else 0.0
        return ref + timedelta(seconds=interval + jitter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "collector": self.collector.name,
            "interval_seconds": self.interval_seconds,
            "cron": self.cron_expression.expression if self.cron_expression else None,
            "enabled": self.enabled,
            "jitter_seconds": self.jitter_seconds,
            "max_concurrency": self.max_concurrency,
            "is_running": self.is_running,
            "run_count": self.run_count,
            "error_count": self.error_count,
            "last_duration_ms": self.last_duration_ms,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "next_run_at": self.next_run_at.isoformat() if self.next_run_at else None,
            "last_error": self.last_error,
        }


class AsyncCollectorScheduler:
    """Asynchronous interval and cron scheduler with global semaphore concurrency control."""

    def __init__(
        self,
        *,
        max_concurrent_jobs: int = 8,
        tick_seconds: float = 0.5,
    ) -> None:
        if max_concurrent_jobs < 1:
            raise ValidationError("max_concurrent_jobs must be >= 1")
        self.max_concurrent_jobs = max_concurrent_jobs
        self.tick_seconds = max(0.05, tick_seconds)
        self._jobs: dict[str, ScheduledJob] = {}
        self._lock = threading.RLock()
        self._semaphore: asyncio.Semaphore | None = None
        self._stop_event: asyncio.Event | None = None
        self._loop_task: asyncio.Task[None] | None = None
        self._inflight_tasks: set[asyncio.Task[Any]] = set()
        self._running: bool = False
        self._started_at: datetime | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    def add_job(
        self,
        collector: BaseCollector,
        targets_provider: TargetsProvider,
        *,
        job_id: str | None = None,
        interval_seconds: float | None = None,
        cron: str | None = None,
        enabled: bool = True,
        jitter_seconds: float = 0.0,
        max_concurrency: int | None = None,
        run_immediately: bool = False,
        on_complete: ResultCallback | None = None,
    ) -> ScheduledJob:
        """Register an interval-based or cron-based collection job."""
        if interval_seconds is not None and cron is not None:
            raise ValidationError("Specify either interval_seconds or cron, not both")
        cron_obj = CronExpression(cron) if cron is not None else None
        effective_interval = (
            float(interval_seconds)
            if interval_seconds is not None
            else (None if cron_obj is not None else float(collector.default_interval_seconds))
        )
        jid = job_id or f"job_{collector.name}_{uuid.uuid4().hex[:8]}"
        job = ScheduledJob(
            job_id=jid,
            collector=collector,
            targets_provider=targets_provider,
            interval_seconds=effective_interval,
            cron_expression=cron_obj,
            enabled=enabled,
            jitter_seconds=max(0.0, jitter_seconds),
            max_concurrency=max_concurrency,
            run_immediately=run_immediately,
            on_complete=on_complete,
        )
        now = utcnow()
        job.next_run_at = now if run_immediately else job.compute_next_run(now)
        with self._lock:
            self._jobs[jid] = job
        return job

    def remove_job(self, job_id: str) -> bool:
        """Remove a scheduled job by ID."""
        with self._lock:
            return self._jobs.pop(job_id, None) is not None

    def pause_job(self, job_id: str) -> bool:
        """Disable future runs of ``job_id`` without removing it."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            job.enabled = False
            return True

    def resume_job(self, job_id: str, *, run_immediately: bool = False) -> bool:
        """Re-enable a paused job and recalculate its next run time."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            job.enabled = True
            now = utcnow()
            job.next_run_at = now if run_immediately else job.compute_next_run(now)
            return True

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return serialized metadata for all registered jobs."""
        with self._lock:
            return [job.to_dict() for job in self._jobs.values()]

    async def _resolve_targets(self, provider: TargetsProvider) -> list[TargetSpec]:
        if callable(provider):
            resolved = provider()
            if inspect.isawaitable(resolved):
                resolved = await resolved
            return list(resolved)
        return list(provider)

    async def run_job_now(self, job_id: str) -> BatchCollectionSummary:
        """Execute a registered job immediately and return its :class:`BatchCollectionSummary`."""
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise CollectorError(f"Scheduled job not found: {job_id}", error_code="JOB_NOT_FOUND")
        return await self._execute_job(job)

    async def _execute_job(self, job: ScheduledJob) -> BatchCollectionSummary:
        sem = self._semaphore or asyncio.Semaphore(self.max_concurrent_jobs)
        async with sem:
            job.is_running = True
            started = utcnow()
            try:
                targets = await self._resolve_targets(job.targets_provider)
                summary = await job.collector.collect_batch_summary(
                    targets,
                    concurrency=job.max_concurrency,
                )
                job.last_run_at = started
                job.last_duration_ms = summary.duration_ms
                job.run_count += 1
                job.last_error = None
                if job.on_complete is not None:
                    cb_res = job.on_complete(summary)
                    if inspect.isawaitable(cb_res):
                        await cb_res
                return summary
            except Exception as exc:
                job.last_run_at = started
                job.error_count += 1
                job.last_error = str(exc)
                logger.error(
                    "Scheduled collector job %s failed: %s",
                    job.job_id,
                    exc,
                    extra={"job_id": job.job_id, "collector": job.collector.name},
                )
                raise
            finally:
                job.is_running = False
                job.next_run_at = job.compute_next_run(utcnow())

    async def _scheduler_loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            now = utcnow()
            with self._lock:
                due_jobs = [
                    job
                    for job in self._jobs.values()
                    if job.enabled
                    and not job.is_running
                    and job.next_run_at is not None
                    and job.next_run_at <= now
                ]

            for job in due_jobs:
                job.is_running = True
                task = asyncio.create_task(self._run_job_safe(job))
                self._inflight_tasks.add(task)
                task.add_done_callback(self._inflight_tasks.discard)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.tick_seconds)
            except asyncio.TimeoutError:
                continue

    async def _run_job_safe(self, job: ScheduledJob) -> None:
        try:
            await self._execute_job(job)
        except asyncio.CancelledError:
            job.is_running = False
            raise
        except Exception:
            # Already logged in _execute_job
            pass

    async def start(self) -> None:
        """Start the asynchronous scheduler loop."""
        if self._running:
            return
        self._semaphore = asyncio.Semaphore(self.max_concurrent_jobs)
        self._stop_event = asyncio.Event()
        self._running = True
        self._started_at = utcnow()
        self._loop_task = asyncio.create_task(self._scheduler_loop())
        logger.info(
            "AsyncCollectorScheduler started",
            extra={"jobs": len(self._jobs), "max_concurrent_jobs": self.max_concurrent_jobs},
        )

    async def stop(self, *, timeout: float = 10.0) -> None:
        """Gracefully stop scheduling new runs and await in-flight tasks."""
        if not self._running:
            return
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._loop_task is not None:
            try:
                await asyncio.wait_for(self._loop_task, timeout=min(2.0, timeout))
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._loop_task.cancel()
            self._loop_task = None

        if self._inflight_tasks:
            done, pending = await asyncio.wait(self._inflight_tasks, timeout=timeout)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            _ = done
            self._inflight_tasks.clear()

        logger.info("AsyncCollectorScheduler stopped")

    def status(self) -> dict[str, Any]:
        """Return scheduler status, job counts, and active task count."""
        with self._lock:
            enabled_count = sum(1 for j in self._jobs.values() if j.enabled)
            running_jobs = sum(1 for j in self._jobs.values() if j.is_running)
            return {
                "status": CollectorStatus.RUNNING.value if self._running else CollectorStatus.STOPPED.value,
                "running": self._running,
                "started_at": self._started_at.isoformat() if self._started_at else None,
                "total_jobs": len(self._jobs),
                "enabled_jobs": enabled_count,
                "running_jobs": running_jobs,
                "inflight_tasks": len(self._inflight_tasks),
                "max_concurrent_jobs": self.max_concurrent_jobs,
            }


# ---------------------------------------------------------------------------
# Collector Registry
# ---------------------------------------------------------------------------


class CollectorRegistry:
    """Thread-safe registry managing active collector instances and classes."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._collectors: dict[str, BaseCollector] = {}
        self._classes: dict[str, type[BaseCollector]] = {}

    def register(self, collector: BaseCollector, *, replace: bool = True) -> BaseCollector:
        """Register a collector instance by its ``name``."""
        key = collector.name.strip().lower()
        if not key:
            raise ValidationError("Collector name must not be empty")
        with self._lock:
            if not replace and key in self._collectors:
                raise CollectorError(f"Collector {key!r} is already registered")
            self._collectors[key] = collector
            self._classes[key] = type(collector)
        return collector

    def register_class(self, collector_cls: type[BaseCollector]) -> type[BaseCollector]:
        """Register a collector class for lazy instantiation."""
        key = collector_cls.name.strip().lower()
        if not key:
            raise ValidationError("Collector class name must not be empty")
        with self._lock:
            self._classes[key] = collector_cls
        return collector_cls

    def unregister(self, name: str) -> bool:
        """Remove a registered collector instance by name."""
        key = name.strip().lower()
        with self._lock:
            return self._collectors.pop(key, None) is not None

    def get(self, name: str) -> BaseCollector | None:
        """Look up a registered collector instance, lazily instantiating if class known."""
        key = name.strip().lower()
        with self._lock:
            instance = self._collectors.get(key)
            if instance is not None:
                return instance
            cls = self._classes.get(key)
            if cls is not None:
                instance = cls()
                self._collectors[key] = instance
                return instance
            return None

    def require(self, name: str) -> BaseCollector:
        """Return a registered collector or raise :class:`CollectorError`."""
        collector = self.get(name)
        if collector is None:
            raise CollectorError(f"Collector {name!r} is not registered", error_code="COLLECTOR_NOT_FOUND")
        return collector

    def list_names(self) -> list[str]:
        """Return sorted names of all registered collectors (instances and classes)."""
        with self._lock:
            return sorted(set(self._collectors.keys()) | set(self._classes.keys()))

    def list_collectors(self) -> list[BaseCollector]:
        """Return all instantiated collector objects."""
        with self._lock:
            return list(self._collectors.values())

    def health_report(self) -> dict[str, Any]:
        """Aggregate health diagnostics across all instantiated collectors."""
        collectors = self.list_collectors()
        reports = {c.name: c.health() for c in collectors}
        statuses = {r["status"] for r in reports.values()}
        if not reports:
            overall = CollectorStatus.IDLE.value
        elif CollectorStatus.UNHEALTHY.value in statuses or CollectorStatus.ERROR.value in statuses:
            overall = CollectorStatus.UNHEALTHY.value
        elif CollectorStatus.DEGRADED.value in statuses or CollectorStatus.CIRCUIT_OPEN.value in statuses:
            overall = CollectorStatus.DEGRADED.value
        else:
            overall = CollectorStatus.HEALTHY.value
        return {
            "status": overall,
            "collector_count": len(reports),
            "collectors": reports,
        }

    def stats_report(self) -> dict[str, Any]:
        """Aggregate operational statistics across all instantiated collectors."""
        return {c.name: c.stats() for c in self.list_collectors()}

    def clear(self) -> None:
        """Clear all registered collectors and classes (useful in unit tests)."""
        with self._lock:
            self._collectors.clear()
            self._classes.clear()


_registry_singleton: CollectorRegistry | None = None
_registry_lock = threading.Lock()


def get_collector_registry() -> CollectorRegistry:
    """Return the process-wide singleton :class:`CollectorRegistry`."""
    global _registry_singleton
    if _registry_singleton is None:
        with _registry_lock:
            if _registry_singleton is None:
                _registry_singleton = CollectorRegistry()
    return _registry_singleton


def reset_collector_registry() -> CollectorRegistry:
    """Replace the singleton :class:`CollectorRegistry` (useful in tests)."""
    global _registry_singleton
    with _registry_lock:
        _registry_singleton = CollectorRegistry()
        return _registry_singleton


__all__ = [
    "AsyncCollectorScheduler",
    "BaseCollector",
    "BatchCollectionSummary",
    "CircuitBreaker",
    "CircuitState",
    "CircuitTargetState",
    "CollectorRegistry",
    "CollectorResult",
    "CollectorStats",
    "CollectorStatus",
    "CronExpression",
    "ExponentialBackoff",
    "ProbeOutcome",
    "ScheduledJob",
    "TargetSpec",
    "get_collector_registry",
    "reset_collector_registry",
    "utcnow",
]
