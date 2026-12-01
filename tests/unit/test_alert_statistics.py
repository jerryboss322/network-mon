"""Tests for alert evaluation statistics helpers."""

from __future__ import annotations

import pytest

from app.alerting.statistics import (
    StatisticsError,
    detect_anomaly,
    ewma,
    linear_trend,
    mean,
    percentile,
    stdev,
    zscore,
)


def test_mean_and_stdev() -> None:
    values = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]
    assert mean(values) == 5.0
    assert stdev(values, sample=True) == pytest.approx(2.13809, rel=1e-4)
    assert stdev(values, sample=False) == pytest.approx(2.0)
    assert mean([]) == 0.0
    assert stdev([]) == 0.0
    assert stdev([3.0]) == 0.0


def test_zscore_requires_variance_and_samples() -> None:
    assert zscore(10.0, [1.0]) is None
    assert zscore(10.0, [5.0, 5.0, 5.0]) is None
    assert zscore(10.0, [1.0, 3.0, 5.0, 7.0]) == pytest.approx(2.32379, rel=1e-4)


def test_anomaly_detection() -> None:
    history = [10.0, 10.5, 9.8, 10.2, 10.1, 9.9]
    normal = detect_anomaly(10.3, history, sensitivity=3.0)
    assert normal.insufficient_data is False
    assert normal.is_anomaly is False
    assert normal.score is not None

    spike = detect_anomaly(50.0, history, sensitivity=3.0)
    assert spike.is_anomaly is True
    assert spike.score is not None and spike.score > 3.0
    assert spike.distance == pytest.approx(abs(spike.score))

    short = detect_anomaly(50.0, [1.0, 2.0], sensitivity=3.0)
    assert short.insufficient_data is True
    assert short.is_anomaly is False
    assert short.score is None


def test_anomaly_validation() -> None:
    with pytest.raises(StatisticsError):
        detect_anomaly(1.0, [1.0, 2.0, 3.0], sensitivity=0)
    with pytest.raises(StatisticsError):
        detect_anomaly(1.0, [1.0, 2.0, 3.0], minimum_samples=1)


def test_ewma() -> None:
    assert ewma([], alpha=0.5) == 0.0
    assert ewma([10.0, 20.0, 30.0], alpha=0.5) == pytest.approx(22.5)
    assert ewma([5.0], alpha=1.0) == 5.0
    with pytest.raises(StatisticsError):
        ewma([1.0], alpha=0.0)
    with pytest.raises(StatisticsError):
        ewma([1.0], alpha=1.5)


def test_percentile() -> None:
    values = [1.0, 2.0, 3.0, 4.0, 5.0]
    assert percentile(values, 0) == 1.0
    assert percentile(values, 100) == 5.0
    assert percentile(values, 50) == 3.0
    assert percentile(values, 25) == 2.0
    assert percentile([], 50) == 0.0
    assert percentile([7.0], 90) == 7.0
    with pytest.raises(StatisticsError):
        percentile(values, 101)


def test_linear_trend() -> None:
    trend = linear_trend([1.0, 3.0, 5.0, 7.0])
    assert trend.slope == pytest.approx(2.0)
    assert trend.intercept == pytest.approx(1.0)
    assert trend.r_squared == pytest.approx(1.0)
    assert trend.predict(4) == pytest.approx(9.0)

    flat = linear_trend([4.0, 4.0, 4.0])
    assert flat.slope == 0.0
    assert flat.predict(100) == 4.0

    short = linear_trend([])
    assert short.slope == 0.0
    assert short.intercept == 0.0


def test_invalid_inputs_are_rejected() -> None:
    with pytest.raises(StatisticsError):
        mean([1.0, "x"])  # type: ignore[list-item]
    with pytest.raises(StatisticsError):
        mean([float("nan")])
