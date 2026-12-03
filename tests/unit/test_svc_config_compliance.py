"""Unit tests for configuration compliance policy evaluation."""

from __future__ import annotations

import pytest

from app.core.exceptions import CompliancePolicyError, ValidationError
from app.svcs.svc_config_compliance import (
    ConfigRule,
    ConfigSnapshot,
    RuleKind,
    Severity,
    build_policy_report,
    diff_snapshots,
    evaluate_rule,
    evaluate_snapshot,
    grade_for,
    normalize_config,
    recommendations,
    snapshot_from_text,
    split_sections,
    summary,
)


class TestNormalisation:
    def test_strips_comments_and_blank_lines(self) -> None:
        config = "! header\n# note\n hostname sw-01   \n! separator\nip address 10.0.0.1 255.255.255.0 # edge\n"
        assert normalize_config(config) == (
            "hostname sw-01",
            "ip address 10.0.0.1 255.255.255.0",
        )

    def test_sequence_input_preserved(self) -> None:
        assert normalize_config(["  ntp server 10.0.0.1 ", "// comment", ""]) == (
            "ntp server 10.0.0.1",
        )

    def test_invalid_type(self) -> None:
        with pytest.raises(ValidationError):
            normalize_config(123)  # type: ignore[arg-type]

    def test_sections(self) -> None:
        lines = normalize_config(
            "ntp server 10.0.0.9\ninterface Eth1\n description uplink\n"
            " ip address 10.0.0.1 255.255.255.0\ninterface Eth2\n description access"
        )
        sections = split_sections(lines)
        assert sections["interface Eth1"] == (
            "description uplink",
            "ip address 10.0.0.1 255.255.255.0",
        )
        assert sections["interface Eth2"] == ("description access",)
        assert sections[""] == ("ntp server 10.0.0.9",)


class TestRuleValidation:
    def test_empty_name(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("  ", RuleKind.PRESENT, "ntp server")

    def test_empty_target(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", RuleKind.PRESENT, "")

    def test_invalid_weight(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", RuleKind.PRESENT, "ntp", weight=0)

    def test_invalid_enum(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", "bogus", "ntp")  # type: ignore[arg-type]

    def test_bad_regex(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", RuleKind.REGEX, "", expected="([unclosed")

    def test_min_count_requires_integer(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", RuleKind.MIN_COUNT, "ntp server", expected="many")

    def test_in_set_requires_choices(self) -> None:
        with pytest.raises(CompliancePolicyError):
            ConfigRule("r", RuleKind.IN_SET, "clock timezone")

    def test_to_dict(self) -> None:
        rule = ConfigRule(
            "ntp", RuleKind.PRESENT, "ntp server", severity=Severity.CRITICAL, weight=2.0
        )
        data = rule.to_dict()
        assert data["kind"] == "present"
        assert data["severity"] == "critical"
        assert data["weight"] == 2.0


class TestRuleEvaluation:
    @pytest.fixture()
    def snapshot(self) -> ConfigSnapshot:
        return snapshot_from_text(
            "sw-01",
            [
                "hostname sw-01",
                "ntp server 10.0.0.1",
                "ntp server 10.0.0.2",
                "clock timezone UTC",
                "interface Eth1",
                " login local",
                "interface Eth2",
                " ip address 10.1.0.1 255.255.255.0",
                "banner motd # restricted #",
            ],
        )

    def test_present_and_absent(self, snapshot: ConfigSnapshot) -> None:
        present = evaluate_rule(ConfigRule("ntp", RuleKind.PRESENT, "ntp server"), snapshot)
        absent = evaluate_rule(ConfigRule("telnet", RuleKind.ABSENT, "telnet enable"), snapshot)
        forbidden = evaluate_rule(ConfigRule("clock", RuleKind.ABSENT, "clock timezone"), snapshot)
        assert present.passed is True
        assert present.evidence[0] == "ntp server 10.0.0.1"
        assert absent.passed is True
        assert forbidden.passed is False

    def test_equals_and_in_set(self, snapshot: ConfigSnapshot) -> None:
        equals = evaluate_rule(
            ConfigRule("tz", RuleKind.EQUALS, "clock timezone", expected="UTC"), snapshot
        )
        wrong = evaluate_rule(
            ConfigRule("tz2", RuleKind.EQUALS, "clock timezone", expected="CET"), snapshot
        )
        in_set = evaluate_rule(
            ConfigRule(
                "servers",
                RuleKind.IN_SET,
                "ntp server",
                choices=("10.0.0.2", "10.0.0.3"),
            ),
            snapshot,
        )
        assert equals.passed is True
        assert wrong.passed is False
        assert in_set.passed is True
        assert "10.0.0.2" in in_set.evidence[0]

    def test_regex(self, snapshot: ConfigSnapshot) -> None:
        rule = ConfigRule("hostname", RuleKind.REGEX, "", expected=r"^hostname sw-\d+$")
        finding = evaluate_rule(rule, snapshot)
        assert finding.passed is True
        assert finding.evidence == ("hostname sw-01",)
        scoped = ConfigRule("addr", RuleKind.REGEX, "ip address", expected=r"^10\.1\.")
        assert evaluate_rule(scoped, snapshot).passed is True

    def test_min_count(self, snapshot: ConfigSnapshot) -> None:
        ok = evaluate_rule(
            ConfigRule("two-ntp", RuleKind.MIN_COUNT, "ntp server", expected="2"), snapshot
        )
        fail = evaluate_rule(
            ConfigRule("three-ntp", RuleKind.MIN_COUNT, "ntp server", expected="3"), snapshot
        )
        assert ok.passed is True
        assert fail.passed is False
        assert "only 2" in fail.detail

    def test_ordered(self, snapshot: ConfigSnapshot) -> None:
        rule = ConfigRule(
            "order", RuleKind.ORDERED, "", choices=("hostname sw-01", "clock timezone UTC")
        )
        reversed_rule = ConfigRule(
            "order-bad", RuleKind.ORDERED, "", choices=("clock timezone UTC", "hostname sw-01")
        )
        assert evaluate_rule(rule, snapshot).passed is True
        assert evaluate_rule(reversed_rule, snapshot).passed is False

    def test_section_scope(self, snapshot: ConfigSnapshot) -> None:
        found = evaluate_rule(
            ConfigRule("login", RuleKind.PRESENT, "login local", section="interface"), snapshot
        )
        missing = evaluate_rule(
            ConfigRule("telnet", RuleKind.PRESENT, "telnet", section="line vty"), snapshot
        )
        assert found.passed is True
        assert missing.passed is False
        assert "not found" in missing.detail

    def test_custom_message(self, snapshot: ConfigSnapshot) -> None:
        rule = ConfigRule("telnet", RuleKind.ABSENT, "telnet enable", message="remove telnet")
        finding = evaluate_rule(rule, snapshot)
        assert finding.passed is True
        assert finding.detail == "remove telnet"


class TestAggregation:
    @pytest.fixture()
    def rules(self) -> list[ConfigRule]:
        return [
            ConfigRule("ntp", RuleKind.PRESENT, "ntp server", weight=2.0),
            ConfigRule("telnet", RuleKind.ABSENT, "telnet enable", severity=Severity.CRITICAL),
            ConfigRule("tz", RuleKind.EQUALS, "clock timezone", expected="UTC"),
        ]

    def test_perfect_score(self, rules: list[ConfigRule]) -> None:
        snap = snapshot_from_text("r-01", "ntp server 10.0.0.1\nclock timezone UTC")
        report = evaluate_snapshot(snap, rules)
        assert report.score == pytest.approx(100.0)
        assert report.grade == "A"
        assert report.compliant is True
        assert report.critical_failures == 0
        assert len(report.findings) == 3

    def test_weighted_score_and_grade(self, rules: list[ConfigRule]) -> None:
        snap = snapshot_from_text("r-02", "clock timezone UTC\ntelnet enable")
        report = evaluate_snapshot(snap, rules)
        assert report.score == pytest.approx(100 / 4)
        assert report.grade == "F"
        assert report.compliant is False
        assert report.critical_failures == 1
        report_dict = report.to_dict()
        assert report_dict["device_id"] == "r-02"
        assert report_dict["critical_failures"] == 1

    def test_duplicate_rules_rejected(self, rules: list[ConfigRule]) -> None:
        snap = snapshot_from_text("r-03", "ntp server 10.0.0.1")
        with pytest.raises(CompliancePolicyError):
            evaluate_snapshot(snap, rules + [rules[0]])

    def test_disabled_rules_skipped(self) -> None:
        rule = ConfigRule("x", RuleKind.PRESENT, "nope", enabled=False)
        report = evaluate_snapshot(snapshot_from_text("r-04", "hostname x"), [rule])
        assert report.findings == ()
        assert report.score == 100.0

    def test_required_score_validation(self) -> None:
        with pytest.raises(ValidationError):
            evaluate_snapshot(snapshot_from_text("r", "x"), [], required_score=101)

    def test_grades(self) -> None:
        assert grade_for(95) == "A"
        assert grade_for(85) == "B"
        assert grade_for(70) == "C"
        assert grade_for(50) == "D"
        assert grade_for(49.9) == "F"
        with pytest.raises(ValidationError):
            grade_for(-1)


class TestFleetReporting:
    def test_report_rollup(self) -> None:
        rules = [
            ConfigRule("ntp", RuleKind.PRESENT, "ntp server"),
            ConfigRule("telnet", RuleKind.ABSENT, "telnet enable", severity=Severity.CRITICAL),
        ]
        snapshots = [
            snapshot_from_text("sw-01", "ntp server 10.0.0.1"),
            snapshot_from_text("sw-02", "telnet enable"),
            snapshot_from_text("sw-03", ""),
        ]
        report = build_policy_report(snapshots, rules)
        assert len(report.reports) == 3
        assert report.fleet_score == pytest.approx(50.0)
        assert report.non_compliant == ("sw-02", "sw-03")
        assert report.top_violations[0] == ("ntp", 2)
        data = report.to_dict()
        assert data["device_count"] == 3
        assert summary(report)["failed_findings"] == 3
        assert "critical" in recommendations(report)[0]

    def test_empty_fleet(self) -> None:
        report = build_policy_report([], [])
        assert report.fleet_score == 0.0
        assert recommendations(report) == ("Fleet is compliant; continue scheduled drift monitoring",)

    def test_recommendation_limit(self) -> None:
        with pytest.raises(ValidationError):
            recommendations(build_policy_report([], []), limit=0)


class TestDiff:
    def test_diff_and_drift(self) -> None:
        before = snapshot_from_text("sw-01", "hostname sw-01\nntp server 10.0.0.1")
        after = snapshot_from_text("sw-01", "hostname sw-01\nntp server 10.0.0.2")
        diff = diff_snapshots(before, after)
        assert diff.added == ("ntp server 10.0.0.2",)
        assert diff.removed == ("ntp server 10.0.0.1",)
        assert diff.drift == pytest.approx(2 / 3)
        assert diff.to_dict()["device_id"] == "sw-01"

    def test_identical(self) -> None:
        snap = snapshot_from_text("sw-01", "hostname sw-01")
        assert diff_snapshots(snap, snap).drift == 0.0

    def test_different_device_rejected(self) -> None:
        with pytest.raises(ValidationError):
            diff_snapshots(
                snapshot_from_text("a", "hostname a"), snapshot_from_text("b", "hostname b")
            )

    def test_snapshot_validation(self) -> None:
        with pytest.raises(ValidationError):
            ConfigSnapshot("", ("line",))
