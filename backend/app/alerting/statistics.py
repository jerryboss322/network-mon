"""Small, dependency-free statistics helpers for alert evaluation.

The alert engine needs rolling means, standard deviations, z-scores, EWMA,
percentiles, and simple trend detection. These helpers operate on ordinary
Python sequences so they are deterministic, easy to test, and safe to call from
request handlers or a local worker loop.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


class StatisticsError(ValueError):
    """Raised when a statistical input is invalid."""


def _validated(values: Sequence[float]) -> list[float]:
    try:
        result = [float(value) for value in values]
    except (TypeError, ValueError) as exc:
        raise StatisticsError("values must be numeric") from exc
    if not all(math.isfinite(value) for value in result):
        raise StatisticsError("values must be finite")
    return result


def mean(values: Sequence[float]) -> float:
    """Return the arithmetic mean, or ``0.0`` for an empty sequence."""
    data = _validated(values)
    if not data:
        return 0.0
    return sum(data) / len(data)


def stdev(values: Sequence[float], *, sample: bool = True) -> float:
    """Return the sample or population standard deviation.

    An empty sequence and a one-element sample return ``0.0``.
    """
    data = _validated(values)
    if not data:
        return 0.0
    if len(data) == 1:
        return 0.0
    avg = sum(data) / len(data)
    variance = sum((value - avg) ** 2 for value in data)
    divisor = len(data) - 1 if sample else len(data)
    if divisor <= 0:
        return 0.0
    return math.sqrt(variance / divisor)


def zscore(value: float, history: Sequence[float], *, sample: bool = True) -> float | None:
    """Return the z-score of ``value`` against ``history``.

    ``None`` is returned when there are fewer than two samples or the history
    has zero variance, because a z-score is undefined in those cases.
    """
    data = _validated(history)
    if len(data) < 2:
        return None
    deviation = stdev(data, sample=sample)
    if deviation == 0.0:
        return None
    return (float(value) - mean(data)) / deviation


@dataclass(frozen=True)
class AnomalyResult:
    """Outcome of a z-score anomaly check."""

    score: float | None
    is_anomaly: bool
    mean: float
    stdev: float
    sample_count: int
    insufficient_data: bool

    @property
    def distance(self) -> float:
        return abs(self.score) if self.score is not None else 0.0


def detect_anomaly(
    value: float,
    history: Sequence[float],
    *,
    sensitivity: float = 3.0,
    sample: bool = True,
    minimum_samples: int = 5,
) -> AnomalyResult:
    """Detect whether ``value`` is a z-score anomaly relative to ``history``.

    ``sensitivity`` is the absolute z-score threshold. A history shorter than
    ``minimum_samples`` is reported as insufficient data rather than healthy.
    """
    if sensitivity <= 0:
        raise StatisticsError("sensitivity must be positive")
    if minimum_samples < 2:
        raise StatisticsError("minimum_samples must be at least 2")
    data = _validated(history)
    avg = mean(data)
    deviation = stdev(data, sample=sample)
    if len(data) < minimum_samples or deviation == 0.0:
        return AnomalyResult(
            score=None,
            is_anomaly=False,
            mean=avg,
            stdev=deviation,
            sample_count=len(data),
            insufficient_data=True,
        )
    score = (float(value) - avg) / deviation
    return AnomalyResult(
        score=score,
        is_anomaly=abs(score) >= sensitivity,
        mean=avg,
        stdev=deviation,
        sample_count=len(data),
        insufficient_data=False,
    )


def ewma(values: Sequence[float], *, alpha: float = 0.3) -> float:
    """Return the exponentially weighted moving average of ``values``."""
    if not 0.0 < alpha <= 1.0:
        raise StatisticsError("alpha must be in (0, 1]")
    data = _validated(values)
    if not data:
        return 0.0
    result = data[0]
    for value in data[1:]:
        result = alpha * value + (1.0 - alpha) * result
    return result


def percentile(values: Sequence[float], p: float) -> float:
    """Return the linearly interpolated percentile ``p`` in the range 0-100."""
    if not 0.0 <= p <= 100.0:
        raise StatisticsError("percentile must be between 0 and 100")
    data = sorted(_validated(values))
    if not data:
        return 0.0
    if len(data) == 1:
        return data[0]
    position = (p / 100.0) * (len(data) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return data[lower]
    fraction = position - lower
    return data[lower] + (data[upper] - data[lower]) * fraction


@dataclass(frozen=True)
class LinearTrend:
    """Least-squares linear trend for an evenly spaced series."""

    slope: float
    intercept: float
    r_squared: float

    def predict(self, x: float) -> float:
        return self.slope * x + self.intercept


def linear_trend(values: Sequence[float]) -> LinearTrend:
    """Fit ``y = slope * x + intercept`` to ``values`` with ``x`` starting at 0."""
    data = _validated(values)
    if len(data) < 2:
        return LinearTrend(slope=0.0, intercept=data[0] if data else 0.0, r_squared=0.0)
    xs = list(range(len(data)))
    x_mean = mean(xs)
    y_mean = mean(data)
    numerator = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, data, strict=True))
    denominator = sum((x - x_mean) ** 2 for x in xs)
    slope = numerator / denominator if denominator else 0.0
    intercept = y_mean - slope * x_mean
    ss_total = sum((y - y_mean) ** 2 for y in data)
    ss_residual = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, data, strict=True))
    r_squared = 1.0 - (ss_residual / ss_total) if ss_total else 1.0
    return LinearTrend(slope=slope, intercept=intercept, r_squared=r_squared)


__all__ = [
    "AnomalyResult",
    "LinearTrend",
    "StatisticsError",
    "detect_anomaly",
    "ewma",
    "linear_trend",
    "mean",
    "percentile",
    "stdev",
    "zscore",
]
