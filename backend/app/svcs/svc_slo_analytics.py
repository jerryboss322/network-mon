"""Error-budget analytics for service level objectives.

An SLO declares a target ratio of successful requests.  The complement of
that target, multiplied by the request volume in a window, is the *error
budget*: how many failed requests the service may afford.  This module
computes budgets, burn rates and multi-window burn alerts with no external
dependencies and no clock reads, so results depend only on the supplied data.

The multi-window rule mirrors common SRE practice: a fast window detects a
live incident while a slow window confirms that the incident is material.
An alert is only raised when both windows exceed their threshold, which keeps
short spikes from paging without suppressing sustained outages.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.core.exceptions import ValidationError

BURN_THRESHOLDS = ((14.0, "critical"), (6.0, "high"), (3.0, "medium"), (1.0, "warning"))
SEVERITY_ORDER = {"ok": 0, "warning": 1, "medium": 2, "high": 3, "critical": 4}


class SLOStatus(str, Enum):
    """Lifecycle state of an SLO relative to its budget."""

    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    EXHAUSTED = "exhausted"


@dataclass(frozen=True, slots=True)
class SLODefinition:
    """A single service level objective."""

    slo_id: str
    service: str
    target: float
    rolling_hours: int
    description: str = ""

    def __post_init__(self) -> None:
        if not self.slo_id.strip() or not self.service.strip():
            raise ValidationError(
                "SLO id and service must not be empty", error_code="SLO_ID_INVALID"
            )
        if not 0.0 < self.target < 1.0:
            raise ValidationError(
                "target must be strictly between 0 and 1", error_code="SLO_TARGET_INVALID"
            )
        if self.rolling_hours < 1 or self.rolling_hours > 24 * 90:
            raise ValidationError(
                "rolling_hours must be between 1 and 2160", error_code="SLO_WINDOW_INVALID"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "slo_id": self.slo_id,
            "service": self.service,
            "target": self.target,
            "rolling_hours": self.rolling_hours,
        }


@dataclass(frozen=True, slots=True)
class SLIWindow:
    """Observed good/total request counts over a fixed duration."""

    label: str
    good: int
    total: int
    duration_hours: float

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise ValidationError(
                "Window label must not be empty", error_code="SLO_WINDOW_INVALID"
            )
        if self.total < 1 or self.good < 0:
            raise ValidationError(
                "Window counts must satisfy 0 <= good <= total", error_code="SLO_COUNTS_INVALID"
            )
        if self.good > self.total:
            raise ValidationError(
                "good cannot exceed total", error_code="SLO_COUNTS_INVALID"
            )
        if self.duration_hours <= 0:
            raise ValidationError(
                "duration_hours must be positive", error_code="SLO_WINDOW_INVALID"
            )

    @property
    def bad(self) -> int:
        """Number of failed requests in this window."""
        return self.total - self.good

    @property
    def availability(self) -> float:
        """Observed success ratio in ``[0, 1]``."""
        return self.good / self.total

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "good": self.good,
            "total": self.total,
            "bad": self.bad,
            "duration_hours": self.duration_hours,
            "availability": round(self.availability, 6),
        }


@dataclass(frozen=True, slots=True)
class ErrorBudget:
    """Allowed, consumed and remaining errors for an SLO window."""

    slo_id: str
    allowed_errors: float
    consumed_errors: int
    remaining_errors: float
    consumed_ratio: float
    exhausted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "slo_id": self.slo_id,
            "allowed_errors": round(self.allowed_errors, 3),
            "consumed_errors": self.consumed_errors,
            "remaining_errors": round(self.remaining_errors, 3),
            "consumed_ratio": round(self.consumed_ratio, 4),
            "exhausted": self.exhausted,
        }


def compute_error_budget(slo: SLODefinition, window: SLIWindow) -> ErrorBudget:
    """Compute the error budget consumed by one observation window."""
    allowed = window.total * (1.0 - slo.target)
    consumed = window.bad
    remaining = max(0.0, allowed - consumed)
    ratio = consumed / allowed if allowed > 0 else 0.0
    return ErrorBudget(
        slo_id=slo.slo_id,
        allowed_errors=round(allowed, 6),
        consumed_errors=consumed,
        remaining_errors=round(remaining, 6),
        consumed_ratio=round(ratio, 6),
        exhausted=remaining <= 0,
    )


def severity_for_burn(burn: float) -> str:
    """Classify a burn-rate multiplier using fixed escalation thresholds."""
    for limit, severity in BURN_THRESHOLDS:
        if burn >= limit:
            return severity
    return "ok"


@dataclass(frozen=True, slots=True)
class BurnRate:
    """How quickly a window is consuming its error budget."""

    label: str
    error_ratio: float
    burn_rate: float
    severity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "error_ratio": round(self.error_ratio, 6),
            "burn_rate": round(self.burn_rate, 3),
            "severity": self.severity,
        }


def compute_burn_rate(slo: SLODefinition, window: SLIWindow) -> BurnRate:
    """Return the burn rate: observed error ratio divided by budget ratio."""
    error_ratio = window.bad / window.total
    burn = round(error_ratio / (1.0 - slo.target), 6)
    return BurnRate(
        label=window.label,
        error_ratio=round(error_ratio, 6),
        burn_rate=round(burn, 6),
        severity=severity_for_burn(burn),
    )


def hours_to_exhaustion(
    slo: SLODefinition, window: SLIWindow, *, budget: ErrorBudget | None = None
) -> float | None:
    """Extrapolate hours until the budget is spent at the current error rate."""
    budget = budget or compute_error_budget(slo, window)
    if budget.exhausted:
        return 0.0
    bad_per_hour = window.bad / window.duration_hours
    if bad_per_hour <= 0:
        return None
    return round(budget.remaining_errors / bad_per_hour, 6)


@dataclass(frozen=True, slots=True)
class BurnAlert:
    """A confirmed multi-window budget burn incident."""

    slo_id: str
    service: str
    severity: str
    fast_label: str
    slow_label: str
    fast_burn: float
    slow_burn: float
    hours_to_exhaustion: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "slo_id": self.slo_id,
            "service": self.service,
            "severity": self.severity,
            "fast_window": self.fast_label,
            "slow_window": self.slow_label,
            "fast_burn": round(self.fast_burn, 3),
            "slow_burn": round(self.slow_burn, 3),
            "hours_to_exhaustion": self.hours_to_exhaustion,
        }


def multiwindow_alerts(
    slo: SLODefinition, windows: Sequence[SLIWindow], *, threshold: float = 3.0
) -> tuple[BurnAlert, ...]:
    """Raise alerts only when fast and slow windows both exceed a threshold.

    The slow window is the one with the longest duration; the fast window is
    the shortest.  With fewer than two windows no alert can be confirmed.
    """
    if threshold <= 0:
        raise ValidationError(
            "threshold must be positive", error_code="SLO_THRESHOLD_INVALID"
        )
    if len(windows) < 2:
        return ()
    fast = min(windows, key=lambda w: (w.duration_hours, w.label))
    slow = max(windows, key=lambda w: (w.duration_hours, -len(w.label)))
    fast_burn = compute_burn_rate(slo, fast)
    slow_burn = compute_burn_rate(slo, slow)
    if fast_burn.burn_rate < threshold or slow_burn.burn_rate < threshold:
        return ()
    severity = (
        severity_for_burn(slow_burn.burn_rate)
        if SEVERITY_ORDER[slow_burn.severity] < SEVERITY_ORDER[fast_burn.severity]
        else fast_burn.severity
    )
    alert = BurnAlert(
        slo_id=slo.slo_id,
        service=slo.service,
        severity=severity,
        fast_label=fast.label,
        slow_label=slow.label,
        fast_burn=fast_burn.burn_rate,
        slow_burn=slow_burn.burn_rate,
        hours_to_exhaustion=hours_to_exhaustion(slo, slow),
    )
    return (alert,)


@dataclass(frozen=True, slots=True)
class SLOReport:
    """Complete evaluation of one SLO against one window."""

    slo_id: str
    service: str
    status: SLOStatus
    availability: float
    target: float
    budget: ErrorBudget
    burn: BurnRate
    hours_to_exhaustion: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "slo_id": self.slo_id,
            "service": self.service,
            "status": self.status.value,
            "availability": round(self.availability, 6),
            "target": self.target,
            "budget": self.budget.to_dict(),
            "burn": self.burn.to_dict(),
            "hours_to_exhaustion": self.hours_to_exhaustion,
        }


def evaluate_slo(slo: SLODefinition, window: SLIWindow) -> SLOReport:
    """Evaluate an SLO window into a budget, burn rate and status."""
    budget = compute_error_budget(slo, window)
    burn = compute_burn_rate(slo, window)
    remaining_hours = hours_to_exhaustion(slo, window, budget=budget)
    if budget.exhausted:
        status = SLOStatus.EXHAUSTED
    elif budget.consumed_ratio >= 0.7 or burn.severity in {"critical", "high"}:
        status = SLOStatus.CRITICAL
    elif budget.consumed_ratio >= 0.4 or burn.severity in {"medium", "warning"}:
        status = SLOStatus.WARNING
    else:
        status = SLOStatus.HEALTHY
    return SLOReport(
        slo_id=slo.slo_id,
        service=slo.service,
        status=status,
        availability=window.availability,
        target=slo.target,
        budget=budget,
        burn=burn,
        hours_to_exhaustion=remaining_hours,
    )


def project_budget(budget: ErrorBudget, horizon_hours: int, *, burn_per_hour: float) -> tuple[float, ...]:
    """Project the remaining budget over a deterministic horizon."""
    if horizon_hours < 1 or horizon_hours > 24 * 90:
        raise ValidationError(
            "horizon_hours must be between 1 and 2160", error_code="SLO_HORIZON_INVALID"
        )
    if burn_per_hour < 0:
        raise ValidationError(
            "burn_per_hour must be non-negative", error_code="SLO_BURN_INVALID"
        )
    return tuple(
        round(max(0.0, budget.remaining_errors - burn_per_hour * hour), 6)
        for hour in range(1, horizon_hours + 1)
    )


def rank_reports(reports: Iterable[SLOReport]) -> tuple[SLOReport, ...]:
    """Order reports by budget consumption, then identifier."""
    return tuple(
        sorted(reports, key=lambda r: (-r.budget.consumed_ratio, -r.burn.burn_rate, r.slo_id))
    )


def budget_summary(reports: Sequence[SLOReport]) -> dict[str, Any]:
    """Return a compact fleet view of SLO health."""
    statuses = {status.value: 0 for status in SLOStatus}
    for report in reports:
        statuses[report.status.value] += 1
    average_availability = (
        sum(r.availability for r in reports) / len(reports) if reports else 0.0
    )
    return {
        "slo_count": len(reports),
        "statuses": statuses,
        "average_availability": round(average_availability, 6),
        "exhausted": [r.slo_id for r in reports if r.status is SLOStatus.EXHAUSTED],
    }
