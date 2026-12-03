"""Unit tests for change risk scoring and scheduling."""

from __future__ import annotations

import pytest

from app.core.exceptions import ConflictError, ValidationError
from app.svcs.svc_change_risk import (
    ChangeRecord,
    ChangeType,
    ChangeWindow,
    RiskBand,
    WindowKind,
    assess_change,
    band_for,
    dependency_order,
    failure_likelihood,
    mitigations_for,
    rank_changes,
    recommend_window,
    summarize_risks,
)


def make_change(**overrides: object) -> ChangeRecord:
    values: dict[str, object] = {
        "change_id": "CHG-1",
        "change_type": ChangeType.CONFIG_PUSH,
        "device_count": 4,
        "affected_users": 100,
        "criticality": 3,
    }
    values.update(overrides)
    return ChangeRecord(**values)  # type: ignore[arg-type]


class TestValidation:
    def test_empty_id(self) -> None:
        with pytest.raises(ValidationError):
            make_change(change_id="  ")

    def test_negative_counts(self) -> None:
        with pytest.raises(ValidationError):
            make_change(device_count=-1)

    def test_criticality_bounds(self) -> None:
        with pytest.raises(ValidationError):
            make_change(criticality=6)
        with pytest.raises(ValidationError):
            make_change(criticality=0)

    def test_failures_exceed_attempts(self) -> None:
        with pytest.raises(ValidationError):
            make_change(historical_attempts=2, historical_failures=3)

    def test_self_dependency(self) -> None:
        with pytest.raises(ValidationError):
            make_change(dependencies=("CHG-1",))

    def test_invalid_type(self) -> None:
        with pytest.raises(ValidationError):
            make_change(change_type="unknown")

    def test_to_dict(self) -> None:
        change = make_change(
            change_type="routing_change", window="off_hours", dependencies=("CHG-0", "CHG-0")
        )
        data = change.to_dict()
        assert data["change_type"] == "routing_change"
        assert data["window"] == "off_hours"
        assert data["dependencies"] == ["CHG-0"]


class TestScoring:
    def test_band_boundaries(self) -> None:
        assert band_for(0) is RiskBand.LOW
        assert band_for(24.99) is RiskBand.LOW
        assert band_for(25) is RiskBand.MEDIUM
        assert band_for(50) is RiskBand.HIGH
        assert band_for(75) is RiskBand.CRITICAL
        with pytest.raises(ValidationError):
            band_for(101)

    def test_smoothed_likelihood(self) -> None:
        assert failure_likelihood(make_change()) == pytest.approx(0.5)
        assert failure_likelihood(make_change(historical_attempts=8, historical_failures=2)) == (
            pytest.approx(0.3)
        )

    def test_score_is_explained(self) -> None:
        assessment = assess_change(make_change())
        assert assessment.score == pytest.approx(sum(f.contribution for f in assessment.factors))
        names = [factor.name for factor in assessment.factors]
        assert names == ["change_type", "blast_radius", "historical_failure", "window"]
        assert assessment.dominant_factor in names
        assert assessment.band in RiskBand
        assert "change_manager" in assessment.approvals

    def test_riskier_type_and_blast_radius(self) -> None:
        simple = assess_change(make_change())
        routing = assess_change(make_change(change_type=ChangeType.ROUTING_CHANGE))
        wide = assess_change(make_change(device_count=500, affected_users=50000))
        assert routing.score > simple.score
        assert wide.score > simple.score
        assert wide.factors[1].contribution <= 25.0

    def test_failures_increase_risk(self) -> None:
        clean = assess_change(make_change(historical_attempts=10))
        flaky = assess_change(make_change(historical_attempts=10, historical_failures=9))
        assert flaky.score > clean.score

    def test_mitigations_reduce_risk(self) -> None:
        raw = assess_change(make_change())
        safe = assess_change(make_change(rollback_ready=True, tested_in_staging=True))
        assert safe.score == pytest.approx(raw.score - 11)
        assert mitigations_for(raw) == (
            "Prepare and test a rollback plan (-6 risk)",
            "Rehearse the change in staging (-5 risk)",
        )
        assert mitigations_for(safe) == (
            "All standard mitigations applied; reduce scope or reschedule",
        )

    def test_window_override(self) -> None:
        freeze = assess_change(make_change(), window=WindowKind.CHANGE_FREEZE)
        maintenance = assess_change(make_change(), window="maintenance")
        assert freeze.score > maintenance.score
        assert "change_advisory_board" not in freeze.approvals

    def test_critical_approvals(self) -> None:
        change = make_change(
            change_type=ChangeType.ROUTING_CHANGE,
            criticality=5,
            device_count=200,
            affected_users=100000,
            historical_attempts=10,
            historical_failures=9,
            window=WindowKind.CHANGE_FREEZE,
        )
        assessment = assess_change(change)
        assert assessment.band is RiskBand.CRITICAL
        assert "change_advisory_board" in assessment.approvals
        assert "network_architect" in assessment.approvals
        data = assessment.to_dict()
        assert data["band"] == "critical"
        assert len(data["factors"]) == len(assessment.factors)

    def test_security_review(self) -> None:
        assessment = assess_change(make_change(change_type=ChangeType.FIREWALL_RULE))
        assert "security_review" in assessment.approvals

    def test_score_clamped(self) -> None:
        score = assess_change(
            make_change(criticality=5, device_count=10**6, affected_users=10**8)
        ).score
        assert 0 <= score <= 100


class TestWindows:
    def test_lowest_risk_window(self) -> None:
        change = make_change()
        candidates = [
            ChangeWindow("freeze", WindowKind.CHANGE_FREEZE),
            ChangeWindow("night", WindowKind.OFF_HOURS, "2026-01-02T02:00Z"),
            ChangeWindow("sunday", WindowKind.MAINTENANCE, "2026-01-04T02:00Z"),
        ]
        assert recommend_window(change, candidates).label == "sunday"
        assert recommend_window(change, []) is None

    def test_tie_break_on_label(self) -> None:
        candidates = [
            ChangeWindow("z", WindowKind.OFF_HOURS),
            ChangeWindow("a", WindowKind.OFF_HOURS),
        ]
        assert recommend_window(make_change(), candidates).label == "a"

    def test_window_validation(self) -> None:
        with pytest.raises(ValidationError):
            ChangeWindow("", WindowKind.OFF_HOURS)
        with pytest.raises(ValidationError):
            ChangeWindow("x", "unknown")


class TestScheduling:
    def test_dependency_order(self) -> None:
        changes = [
            make_change(change_id="C", dependencies=("A", "B")),
            make_change(change_id="B", dependencies=("A",)),
            make_change(change_id="A"),
            make_change(change_id="D"),
        ]
        order = dependency_order(changes)
        assert order.index("A") < order.index("B") < order.index("C")
        assert order[0] == "A"
        assert len(order) == 4

    def test_unknown_dependency_ignored(self) -> None:
        assert dependency_order([make_change(change_id="A", dependencies=("MISSING",))]) == ("A",)

    def test_cycle_detected(self) -> None:
        changes = [
            make_change(change_id="A", dependencies=("B",)),
            make_change(change_id="B", dependencies=("A",)),
        ]
        with pytest.raises(ConflictError):
            dependency_order(changes)

    def test_ranking(self) -> None:
        changes = [
            make_change(change_id="low", device_count=1, criticality=1),
            make_change(change_id="high", device_count=100, criticality=5),
        ]
        ranked = rank_changes(changes)
        assert ranked[0].change_id == "high"
        assert ranked[0].score >= ranked[1].score

    def test_summary(self) -> None:
        assessments = rank_changes(
            [
                make_change(change_id="a"),
                make_change(change_id="b", criticality=5, device_count=100),
            ]
        )
        summary = summarize_risks(assessments)
        assert summary.total == 2
        assert summary.band_counts["low"] + summary.band_counts["medium"] + summary.band_counts["high"] + summary.band_counts["critical"] == 2
        assert summary.maximum_score == max(a.score for a in assessments)
        assert summary.to_dict()["highest_id"] == summary.highest_id
        empty = summarize_risks([])
        assert empty.total == 0
        assert empty.highest_id is None
