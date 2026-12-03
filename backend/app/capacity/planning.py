"""Capacity planning with deterministic growth models and what-if scenarios."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.core.exceptions import ValidationError


class GrowthModel(str, Enum):
    """Supported projection curves for capacity planning."""

    LINEAR = "linear"
    EXPONENTIAL = "exponential"
    SEASONAL = "seasonal"


@dataclass(frozen=True, slots=True)
class CapacityPoint:
    """One observed utilisation sample."""

    period: int
    value: float


@dataclass(frozen=True, slots=True)
class ForecastResult:
    """Projection summary with headroom and breach estimate."""

    model: GrowthModel
    current: float
    projected: list[float]
    slope_per_period: float
    r_squared: float
    headroom_pct: float
    breach_period: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model.value,
            "current": round(self.current, 3),
            "projected": [round(value, 3) for value in self.projected],
            "slope_per_period": round(self.slope_per_period, 4),
            "r_squared": round(self.r_squared, 4),
            "headroom_pct": round(self.headroom_pct, 3),
            "breach_period": self.breach_period,
        }


def linear_regression(points: Sequence[CapacityPoint]) -> tuple[float, float, float]:
    """Return slope, intercept and R² for an ordinary least-squares fit."""
    if len(points) < 2:
        raise ValidationError(
            "At least two observations are required", error_code="CAPACITY_SAMPLES_REQUIRED"
        )
    xs = [float(point.period) for point in points]
    ys = [float(point.value) for point in points]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    ss_xx = sum((x - mean_x) ** 2 for x in xs)
    if ss_xx == 0:
        raise ValidationError(
            "Observation periods must vary", error_code="CAPACITY_PERIODS_CONSTANT"
        )
    ss_xy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    slope = ss_xy / ss_xx
    intercept = mean_y - slope * mean_x
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    r_squared = 1.0 - ss_res / ss_tot if ss_tot else 1.0
    return slope, intercept, max(0.0, min(1.0, r_squared))


def project_capacity(
    points: Sequence[CapacityPoint],
    *,
    horizon: int = 12,
    model: GrowthModel | str = GrowthModel.LINEAR,
    threshold: float = 100.0,
) -> ForecastResult:
    """Project utilisation and estimate the first period that breaches a threshold."""
    normalized = GrowthModel(str(model).split(".")[-1].lower())
    if horizon < 1 or horizon > 260:
        raise ValidationError(
            "horizon must be between 1 and 260", error_code="CAPACITY_HORIZON_INVALID"
        )
    slope, intercept, r_squared = linear_regression(points)
    current = float(points[-1].value)
    last_period = float(points[-1].period)

    if normalized is GrowthModel.LINEAR:
        projected = [
            max(0.0, intercept + slope * (last_period + step)) for step in range(1, horizon + 1)
        ]
    elif normalized is GrowthModel.EXPONENTIAL:
        positive = [max(1e-6, point.value) for point in points]
        log_slope, log_intercept, _ = linear_regression(
            [CapacityPoint(point.period, math.log(value)) for point, value in zip(points, positive)]
        )
        projected = [
            max(0.0, math.exp(log_intercept + log_slope * (last_period + step)))
            for step in range(1, horizon + 1)
        ]
    else:
        season = max(2, min(12, len(points)))
        recent = [point.value for point in points[-season:]]
        seasonal_index = [value - (intercept + slope * (last_period - season + i + 1)) for i, value in enumerate(recent)]
        projected = [
            max(
                0.0,
                intercept
                + slope * (last_period + step)
                + seasonal_index[(step - 1) % len(seasonal_index)],
            )
            for step in range(1, horizon + 1)
        ]

    breach_period: int | None = None
    for offset, value in enumerate(projected, start=1):
        if value >= threshold:
            breach_period = offset
            break
    headroom = threshold - projected[-1] if projected else threshold - current
    return ForecastResult(
        model=normalized,
        current=current,
        projected=projected,
        slope_per_period=slope,
        r_squared=r_squared,
        headroom_pct=headroom,
        breach_period=breach_period,
    )


@dataclass(frozen=True, slots=True)
class Scenario:
    """A what-if change applied to projected utilisation."""

    name: str
    multiplier: float = 1.0
    offset: float = 0.0
    start_period: int = 1

    def apply(self, values: Sequence[float]) -> list[float]:
        return [
            value * self.multiplier + self.offset
            if index + 1 >= self.start_period
            else value
            for index, value in enumerate(values)
        ]


def apply_scenarios(
    values: Sequence[float], scenarios: Sequence[Scenario | Mapping[str, Any]]
) -> dict[str, list[float]]:
    """Apply named what-if scenarios to a projected series without mutating input."""
    result: dict[str, list[float]] = {"baseline": list(values)}
    for raw in scenarios:
        scenario = raw if isinstance(raw, Scenario) else Scenario(**dict(raw))
        result[scenario.name] = scenario.apply(values)
    return result


def recommendation(result: ForecastResult, *, threshold: float = 100.0) -> list[str]:
    """Produce deterministic, human-readable capacity recommendations."""
    advice: list[str] = []
    if result.r_squared < 0.5:
        advice.append("Forecast confidence is low; collect more history before acting.")
    if result.breach_period is not None:
        advice.append(
            f"Projected to reach {threshold:.0f}% in {result.breach_period} periods; plan expansion."
        )
    elif result.headroom_pct < 15:
        advice.append("Headroom is below 15%; review growth assumptions.")
    else:
        advice.append("Capacity is within safe headroom for the projection horizon.")
    if result.slope_per_period <= 0:
        advice.append("Utilisation trend is flat or declining; defer new capacity.")
    return advice
