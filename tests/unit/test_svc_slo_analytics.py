"""Unit tests for SLO error-budget analytics."""

from __future__ import annotations

import pytest

from app.core.exceptions import ValidationError
from app.svcs.svc_slo_analytics import (
    BurnAlert,
    SLODefinition,
    SLOStatus,
    SLIWindow,
    budget_summary,
    compute_burn_rate,
    compute_error_budget,
    evaluate_slo,
    hours_to_exhaustion,
    multiwindow_alerts,
    project_budget,
    rank_reports,
    severity_for_burn,
)


def slo(target: float = 0.99) -> SLODefinition:
    return SLODefinition("checkout-availability", "checkout", target, 24)


def window(good: int, total: int, label: str = "1h", hours: float = 1.0) -> SLIWindow:
    return SLIWindow(label, good, total, hours)


class TestValidation:
    def test_invalid_target(self) -> None:
        with pytest.raises(ValidationError):
            slo(0)
        with pytest.raises(ValidationError):
            slo(1)

    def test_empty_identifiers(self) -> None:
        with pytest.raises(ValidationError):
            SLODefinition("", "svc", 0.99, 1)

    def test_invalid_rolling_hours(self) -> None:
        with pytest.raises(ValidationError):
            SLODefinition("s", "svc", 0.99, 0)

    def test_bad_windows(self) -> None:
        with pytest.raises(ValidationError):
            window(5, 4)
        with pytest.raises(ValidationError):
            window(-1, 10)
        with pytest.raises(ValidationError):
            window(1, 0)
        with pytest.raises(ValidationError):
            window(1, 10, hours=0)
        with pytest.raises(ValidationError):
            window(1, 10, label="")

    def test_window_properties(self) -> None:
        w = window(9950, 10000)
        assert w.bad == 50
        assert w.availability == pytest.approx(0.995)
        assert w.to_dict()["bad"] == 50


class TestBudgets:
    def test_healthy_budget(self) -> None:
        budget = compute_error_budget(slo(), window(9950, 10000))
        assert budget.allowed_errors == pytest.approx(100)
        assert budget.consumed_errors == 50
        assert budget.remaining_errors == pytest.approx(50)
        assert budget.consumed_ratio == pytest.approx(0.5)
        assert budget.exhausted is False
        assert budget.to_dict()["slo_id"] == "checkout-availability"

    def test_exhausted_budget(self) -> None:
        budget = compute_error_budget(slo(), window(9800, 10000))
        assert budget.exhausted is True
        assert budget.remaining_errors == 0.0
        assert budget.consumed_ratio > 1

    def test_burn_rates(self) -> None:
        at_budget = compute_burn_rate(slo(), window(9900, 10000))
        assert at_budget.burn_rate == pytest.approx(1.0)
        assert at_budget.severity == "warning"
        assert severity_for_burn(0.5) == "ok"
        assert severity_for_burn(3) == "medium"
        assert severity_for_burn(6) == "high"
        assert severity_for_burn(14) == "critical"
        assert compute_burn_rate(slo(), window(10000, 10000)).burn_rate == 0.0

    def test_time_to_exhaustion(self) -> None:
        w = window(9950, 10000, hours=2)
        assert hours_to_exhaustion(slo(), w) == pytest.approx(2.0)
        assert hours_to_exhaustion(slo(), window(10000, 10000)) is None
        assert hours_to_exhaustion(slo(), window(9900, 10000)) == 0.0

    def test_projection(self) -> None:
        budget = compute_error_budget(slo(), window(9950, 10000))
        projected = project_budget(budget, 4, burn_per_hour=20)
        assert projected == (30.0, 10.0, 0.0, 0.0)
        with pytest.raises(ValidationError):
            project_budget(budget, 0, burn_per_hour=1)
        with pytest.raises(ValidationError):
            project_budget(budget, 1, burn_per_hour=-1)


class TestEvaluation:
    def test_statuses(self) -> None:
        target = SLODefinition("wide", "svc", 0.9, 24)
        assert evaluate_slo(target, window(10000, 10000)).status is SLOStatus.HEALTHY
        assert evaluate_slo(target, window(9500, 10000)).status is SLOStatus.WARNING
        assert evaluate_slo(target, window(9200, 10000)).status is SLOStatus.CRITICAL
        assert evaluate_slo(target, window(9000, 10000)).status is SLOStatus.EXHAUSTED

    def test_report_shape(self) -> None:
        report = evaluate_slo(slo(), window(9950, 10000))
        assert report.availability == pytest.approx(0.995)
        assert report.target == pytest.approx(0.99)
        data = report.to_dict()
        assert data["budget"]["consumed_errors"] == 50
        assert data["burn"]["severity"] == "ok"
        assert data["status"] == "warning"

    def test_ranking(self) -> None:
        reports = [
            evaluate_slo(SLODefinition("s1", "svc", 0.99, 1), window(9990, 10000)),
            evaluate_slo(SLODefinition("s2", "svc", 0.99, 1), window(9800, 10000)),
        ]
        ranked = rank_reports(reports)
        assert ranked[0].slo_id == "s2"
        summary = budget_summary(ranked)
        assert summary["slo_count"] == 2
        assert summary["exhausted"] == ["s2"]
        assert summary["statuses"]["exhausted"] == 1
        assert budget_summary([])["slo_count"] == 0


class TestMultiwindow:
    def test_sustained_burn_alert(self) -> None:
        target_slo = SLODefinition("api", "api", 0.99, 6)
        windows = [
            window(850, 1000, "fast", 1),
            window(8500, 10000, "slow", 6),
        ]
        alerts = multiwindow_alerts(target_slo, windows, threshold=3)
        assert len(alerts) == 1
        alert = alerts[0]
        assert isinstance(alert, BurnAlert)
        assert alert.fast_label == "fast"
        assert alert.slow_label == "slow"
        assert alert.severity == "critical"
        assert alert.hours_to_exhaustion is not None
        assert alert.to_dict()["service"] == "api"

    def test_fast_only_is_suppressed(self) -> None:
        target_slo = SLODefinition("api", "api", 0.99, 6)
        windows = [window(940, 1000, "fast", 1), window(9950, 10000, "slow", 6)]
        assert multiwindow_alerts(target_slo, windows, threshold=3) == ()

    def test_requires_two_windows(self) -> None:
        assert multiwindow_alerts(slo(), [window(9999, 10000)]) == ()
        assert multiwindow_alerts(slo(), []) == ()

    def test_threshold_validation(self) -> None:
        with pytest.raises(ValidationError):
            multiwindow_alerts(slo(), [window(1, 2), window(1, 2)], threshold=0)
