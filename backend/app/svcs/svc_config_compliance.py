"""Policy-driven compliance checks over device configuration snapshots.

This module turns human-readable rule definitions into deterministic findings.
It is intentionally free of I/O: callers supply configuration snapshots (plain
text or pre-tokenised lines) and a set of :class:`ConfigRule` objects, and the
service returns immutable, serialisable reports.

The evaluation model has three layers:

1. **Normalisation** - comments and trailing whitespace are removed so that
   semantically identical snapshots produce identical findings.
2. **Evaluation** - each rule is applied against the (optionally section
   scoped) command lines and produces a :class:`RuleFinding` with evidence.
3. **Aggregation** - findings are weighted into a 0-100 score, mapped to a
   letter grade, and rolled up into a fleet-wide :class:`ComplianceReport`.

Typical use::

    rules = [
        ConfigRule("ntp-configured", RuleKind.PRESENT, "ntp server"),
        ConfigRule("no-telnet", RuleKind.ABSENT, "telnet enable",
                   severity=Severity.CRITICAL),
    ]
    snapshot = ConfigSnapshot("sw-01", ("ntp server 10.0.0.1", "line vty 0 4"))
    report = evaluate_snapshot(snapshot, rules)
    assert report.score == 100.0
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any

from app.core.exceptions import CompliancePolicyError, ValidationError

COMMENT_PREFIXES = ("#", "//", ";", "!")
GRADES = ((95.0, "A"), (85.0, "B"), (70.0, "C"), (50.0, "D"))


class RuleKind(str, Enum):
    """The comparison strategy applied by a :class:`ConfigRule`."""

    PRESENT = "present"
    ABSENT = "absent"
    EQUALS = "equals"
    IN_SET = "in_set"
    REGEX = "regex"
    MIN_COUNT = "min_count"
    ORDERED = "ordered"


class Severity(str, Enum):
    """Business impact of a single rule violation."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


def _coerce_enum(value: RuleKind | Severity | str, enum: type[Any]) -> Any:
    """Accept either enum members or their string values."""
    try:
        return enum(str(value).split(".")[-1].lower())
    except ValueError as exc:
        raise CompliancePolicyError(
            f"Unsupported {enum.__name__.lower()} value: {value!r}",
            error_code="COMPLIANCE_RULE_INVALID",
        ) from exc


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> re.Pattern[str]:
    """Compile and cache a regular expression used by ``REGEX`` rules."""
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise CompliancePolicyError(
            f"Invalid regular expression {pattern!r}: {exc}",
            error_code="COMPLIANCE_REGEX_INVALID",
        ) from exc


@dataclass(frozen=True, slots=True)
class ConfigRule:
    """A single declarative assertion about a device configuration.

    ``target`` is a command prefix: it matches a line when the line is exactly
    the prefix or begins with the prefix followed by a space.  ``expected``
    holds the value for ``EQUALS``/``MIN_COUNT`` or the pattern for ``REGEX``;
    ``choices`` holds accepted values for ``IN_SET`` and the required relative
    order for ``ORDERED``.
    """

    name: str
    kind: RuleKind
    target: str
    expected: str | None = None
    choices: tuple[str, ...] = ()
    severity: Severity = Severity.WARNING
    weight: float = 1.0
    section: str | None = None
    enabled: bool = True
    message: str = ""

    def __post_init__(self) -> None:
        name = self.name.strip()
        target = self.target.strip()
        if not name:
            raise CompliancePolicyError(
                "Rule name must not be empty", error_code="COMPLIANCE_RULE_NAME_EMPTY"
            )
        if not target and self.kind not in (RuleKind.REGEX, RuleKind.ORDERED):
            raise CompliancePolicyError(
                f"Rule {name!r} requires a non-empty target",
                error_code="COMPLIANCE_RULE_TARGET_EMPTY",
            )
        if self.weight <= 0 or not self.weight == self.weight:
            raise CompliancePolicyError(
                f"Rule {name!r} weight must be a positive finite number",
                error_code="COMPLIANCE_RULE_WEIGHT_INVALID",
            )
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "kind", _coerce_enum(self.kind, RuleKind))
        object.__setattr__(self, "severity", _coerce_enum(self.severity, Severity))
        object.__setattr__(self, "choices", tuple(c.strip() for c in self.choices))
        section = self.section.strip() if isinstance(self.section, str) else None
        object.__setattr__(self, "section", section or None)

        if self.kind is RuleKind.EQUALS and self.expected is None:
            raise CompliancePolicyError(
                f"Rule {name!r} needs an expected value", error_code="COMPLIANCE_RULE_VALUE_MISSING"
            )
        if self.kind is RuleKind.MIN_COUNT:
            try:
                count = int(self.expected or "")
            except (TypeError, ValueError) as exc:
                raise CompliancePolicyError(
                    f"Rule {name!r} needs an integer minimum", error_code="COMPLIANCE_RULE_VALUE_INVALID"
                ) from exc
            if count < 1:
                raise CompliancePolicyError(
                    f"Rule {name!r} minimum count must be positive",
                    error_code="COMPLIANCE_RULE_VALUE_INVALID",
                )
            object.__setattr__(self, "expected", str(count))
        if self.kind is RuleKind.IN_SET and not self.choices:
            raise CompliancePolicyError(
                f"Rule {name!r} needs at least one choice", error_code="COMPLIANCE_RULE_VALUE_MISSING"
            )
        if self.kind is RuleKind.ORDERED and len(self.choices) < 2:
            raise CompliancePolicyError(
                f"Rule {name!r} needs at least two ordered choices",
                error_code="COMPLIANCE_RULE_VALUE_INVALID",
            )
        if self.kind is RuleKind.REGEX:
            _compiled(self.expected or "")
        if not isinstance(self.message, str):
            raise CompliancePolicyError(
                f"Rule {name!r} message must be a string", error_code="COMPLIANCE_RULE_INVALID"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of the rule."""
        return {
            "name": self.name,
            "kind": self.kind.value,
            "target": self.target,
            "expected": self.expected,
            "choices": list(self.choices),
            "severity": self.severity.value,
            "weight": self.weight,
            "section": self.section,
            "enabled": self.enabled,
        }


@dataclass(frozen=True, slots=True)
class ConfigSnapshot:
    """An immutable capture of a device's running configuration."""

    device_id: str
    lines: tuple[str, ...]
    captured_at: str = ""

    def __post_init__(self) -> None:
        if not self.device_id or not self.device_id.strip():
            raise ValidationError(
                "Snapshot device_id must not be empty", error_code="COMPLIANCE_DEVICE_INVALID"
            )
        if not isinstance(self.lines, tuple):
            object.__setattr__(self, "lines", tuple(self.lines))

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "lines": list(self.lines),
            "captured_at": self.captured_at,
        }


@dataclass(frozen=True, slots=True)
class RuleFinding:
    """The outcome of evaluating one rule against one snapshot."""

    rule: str
    severity: Severity
    passed: bool
    detail: str
    evidence: tuple[str, ...] = ()
    weight: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity.value,
            "passed": self.passed,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "weight": self.weight,
        }


def normalize_config(config: str | Sequence[str]) -> tuple[str, ...]:
    """Normalise configuration input into meaningful, comparable lines.

    Blank lines, comment-only lines and separator markers are dropped.  Inline
    comments introduced by ``#`` are trimmed, and surrounding whitespace is
    stripped.  Passing a string splits it into lines; passing a sequence keeps
    one entry per element.
    """
    if isinstance(config, str):
        raw = config.splitlines()
    elif isinstance(config, Sequence):
        raw = list(config)
    else:
        raise ValidationError(
            "Configuration must be text or a sequence of lines",
            error_code="COMPLIANCE_CONFIG_INVALID",
        )
    result: list[str] = []
    for line in raw:
        if not isinstance(line, str):
            raise ValidationError(
                "Configuration lines must be strings", error_code="COMPLIANCE_CONFIG_INVALID"
            )
        text = line.strip()
        if not text or text == "!":
            continue
        if text.startswith(COMMENT_PREFIXES):
            continue
        if "#" in text:
            head, _, _ = text.partition("#")
            text = head.strip()
        if text and text != "!":
            result.append(text)
    return tuple(result)


def snapshot_from_text(
    device_id: str, config: str | Sequence[str], captured_at: str = ""
) -> ConfigSnapshot:
    """Build a :class:`ConfigSnapshot` from raw configuration text."""
    return ConfigSnapshot(device_id=device_id, lines=normalize_config(config), captured_at=captured_at)


def split_sections(lines: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """Group configuration lines by their top-level section header.

    A section header is a container command such as ``interface Ethernet1``.
    Commands that follow it belong to that section until another header is
    seen.  Lines outside any section are stored under the empty key.
    """
    headers = {"interface", "router", "vlan", "line", "policy-map", "class-map"}
    sections: dict[str, list[str]] = {"": []}
    current = ""
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if text.split(None, 1)[0] in headers:
            current = text
            sections.setdefault(current, [])
        else:
            sections.setdefault(current, []).append(text)
    return {key: tuple(value) for key, value in sections.items()}


def _scope_lines(rule: ConfigRule, lines: Sequence[str]) -> tuple[str, ...]:
    """Restrict evaluation to a named section when the rule requests it."""
    if rule.section is None:
        return tuple(lines)
    sections = split_sections(lines)
    matches = [body for header, body in sections.items() if header and header.startswith(rule.section)]
    if not matches:
        return ()
    return tuple(line for body in matches for line in body)


def _prefix_matches(lines: Sequence[str], target: str) -> list[tuple[int, str, str]]:
    """Return ``(index, line, remainder)`` for commands matching ``target``."""
    found: list[tuple[int, str, str]] = []
    if not target:
        return [(index, line, line) for index, line in enumerate(lines)]
    for index, line in enumerate(lines):
        if line == target:
            found.append((index, line, ""))
        elif line.startswith(target + " "):
            found.append((index, line, line[len(target) :].strip()))
    return found


def _finding(
    rule: ConfigRule, passed: bool, detail: str, evidence: Sequence[str] = ()
) -> RuleFinding:
    """Create a finding, substituting the custom message when configured."""
    text = rule.message or detail
    if not passed and rule.message:
        text = f"{rule.message} ({detail})"
    return RuleFinding(
        rule=rule.name,
        severity=rule.severity,
        passed=passed,
        detail=text,
        evidence=tuple(evidence[:3]),
        weight=rule.weight,
    )


def evaluate_rule(rule: ConfigRule, snapshot: ConfigSnapshot) -> RuleFinding:
    """Evaluate a single rule and return evidence-rich pass/fail information."""
    lines = _scope_lines(rule, snapshot.lines)
    if rule.section is not None and not lines:
        return _finding(rule, False, f"section {rule.section!r} not found")

    matches = _prefix_matches(lines, rule.target)
    kind = rule.kind

    if kind is RuleKind.PRESENT:
        ok = bool(matches)
        return _finding(rule, ok, "command present" if ok else "command missing", [m[1] for m in matches])

    if kind is RuleKind.ABSENT:
        ok = not matches
        return _finding(
            rule, ok, "command absent" if ok else "forbidden command present", [m[1] for m in matches]
        )

    if kind is RuleKind.EQUALS:
        expected = (rule.expected or "").strip()
        hits = [m for m in matches if m[2] == expected]
        ok = bool(hits)
        return _finding(
            rule,
            ok,
            f"expected value {expected!r}" if ok else f"value {expected!r} not found",
            [m[1] for m in hits] or [m[1] for m in matches],
        )

    if kind is RuleKind.IN_SET:
        allowed = set(rule.choices)
        hits = [m for m in matches if m[2] in allowed]
        ok = bool(hits)
        return _finding(
            rule,
            ok,
            f"value in {sorted(allowed)!r}" if ok else f"no value in {sorted(allowed)!r}",
            [m[1] for m in hits] or [m[1] for m in matches],
        )

    if kind is RuleKind.REGEX:
        pattern = _compiled(rule.expected or "")
        if rule.target:
            hits = [(i, line, rem) for i, line, rem in matches if pattern.search(rem)]
        else:
            hits = [(i, line, line) for i, line in enumerate(lines) if pattern.search(line)]
        ok = bool(hits)
        return _finding(
            rule,
            ok,
            f"pattern {rule.expected!r} matched" if ok else f"pattern {rule.expected!r} did not match",
            [m[1] for m in hits],
        )

    if kind is RuleKind.MIN_COUNT:
        minimum = int(rule.expected or "0")
        ok = len(matches) >= minimum
        return _finding(
            rule,
            ok,
            f"{len(matches)} occurrences (>= {minimum})" if ok else f"only {len(matches)} of {minimum}",
            [m[1] for m in matches],
        )

    positions: list[int] = []
    cursor = -1
    for choice in rule.choices:
        candidates = [m[0] for m in matches if m[2] == choice and m[0] > cursor]
        if not candidates:
            return _finding(rule, False, f"ordered value {choice!r} missing", [m[1] for m in matches])
        cursor = candidates[0]
        positions.append(cursor)
    return _finding(
        rule,
        True,
        f"order {list(rule.choices)!r} satisfied",
        [lines[p] for p in positions],
    )


@dataclass(frozen=True, slots=True)
class SnapshotReport:
    """Weighted compliance result for one device."""

    device_id: str
    findings: tuple[RuleFinding, ...]
    score: float
    grade: str
    compliant: bool
    critical_failures: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "score": round(self.score, 2),
            "grade": self.grade,
            "compliant": self.compliant,
            "critical_failures": self.critical_failures,
            "findings": [f.to_dict() for f in self.findings],
        }


def grade_for(score: float) -> str:
    """Map a 0-100 score to a letter grade using fixed cut-offs."""
    if not 0.0 <= score <= 100.0:
        raise ValidationError(
            "Score must be between 0 and 100", error_code="COMPLIANCE_SCORE_INVALID"
        )
    for threshold, grade in GRADES:
        if score >= threshold:
            return grade
    return "F"


def evaluate_snapshot(
    snapshot: ConfigSnapshot,
    rules: Iterable[ConfigRule],
    *,
    required_score: float = 95.0,
) -> SnapshotReport:
    """Evaluate all enabled rules and aggregate them into a scored report."""
    if not 0.0 <= required_score <= 100.0:
        raise ValidationError(
            "required_score must be between 0 and 100", error_code="COMPLIANCE_SCORE_INVALID"
        )
    enabled = [rule for rule in rules if rule.enabled]
    names = [rule.name for rule in enabled]
    duplicates = [name for name, count in Counter(names).items() if count > 1]
    if duplicates:
        raise CompliancePolicyError(
            f"Duplicate rule names: {sorted(duplicates)}", error_code="COMPLIANCE_RULE_DUPLICATE"
        )
    findings = tuple(evaluate_rule(rule, snapshot) for rule in enabled)
    total = sum(f.weight for f in findings)
    score = (sum(f.weight for f in findings if f.passed) / total * 100.0) if total else 100.0
    critical = sum(1 for f in findings if not f.passed and f.severity is Severity.CRITICAL)
    compliant = score >= required_score and critical == 0
    return SnapshotReport(
        device_id=snapshot.device_id,
        findings=findings,
        score=round(score, 6),
        grade=grade_for(score),
        compliant=compliant,
        critical_failures=critical,
    )


@dataclass(frozen=True, slots=True)
class ConfigDiff:
    """A deterministic set difference between two configuration snapshots."""

    device_id: str
    added: tuple[str, ...]
    removed: tuple[str, ...]
    drift: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "added": list(self.added),
            "removed": list(self.removed),
            "drift": round(self.drift, 4),
        }


def diff_snapshots(before: ConfigSnapshot, after: ConfigSnapshot) -> ConfigDiff:
    """Compare two snapshots of the same device and compute a drift ratio."""
    if before.device_id != after.device_id:
        raise ValidationError(
            "Cannot diff snapshots from different devices", error_code="COMPLIANCE_DIFF_DEVICE"
        )
    old = set(before.lines)
    new = set(after.lines)
    added = tuple(sorted(new - old))
    removed = tuple(sorted(old - new))
    union = len(old | new)
    drift = (len(added) + len(removed)) / union if union else 0.0
    return ConfigDiff(before.device_id, added, removed, round(drift, 6))


@dataclass(frozen=True, slots=True)
class ComplianceReport:
    """Fleet-wide aggregation of per-device compliance results."""

    reports: tuple[SnapshotReport, ...] = field(default_factory=tuple)
    fleet_score: float = 0.0
    non_compliant: tuple[str, ...] = ()
    top_violations: tuple[tuple[str, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "fleet_score": round(self.fleet_score, 2),
            "device_count": len(self.reports),
            "non_compliant": list(self.non_compliant),
            "top_violations": [{"rule": name, "count": count} for name, count in self.top_violations],
            "reports": [r.to_dict() for r in self.reports],
        }


def build_policy_report(
    snapshots: Sequence[ConfigSnapshot],
    rules: Iterable[ConfigRule],
    *,
    required_score: float = 95.0,
) -> ComplianceReport:
    """Evaluate every snapshot, then roll results up into a fleet report."""
    rule_list = tuple(rules)
    reports = tuple(
        evaluate_snapshot(snapshot, rule_list, required_score=required_score)
        for snapshot in snapshots
    )
    if not reports:
        return ComplianceReport()
    fleet_score = round(sum(r.score for r in reports) / len(reports), 6)
    non_compliant = tuple(sorted(r.device_id for r in reports if not r.compliant))
    violations = Counter(
        f.rule for report in reports for f in report.findings if not f.passed
    )
    top = tuple(sorted(violations.items(), key=lambda item: (-item[1], item[0]))[:5])
    return ComplianceReport(reports, fleet_score, non_compliant, top)


def recommendations(report: ComplianceReport, *, limit: int = 5) -> tuple[str, ...]:
    """Produce deterministic, prioritised remediation advice for a report."""
    if limit < 1:
        raise ValidationError("limit must be positive", error_code="COMPLIANCE_LIMIT_INVALID")
    advice: list[str] = []
    critical_devices = [r.device_id for r in report.reports if r.critical_failures]
    if critical_devices:
        advice.append(f"Immediately remediate critical violations on: {', '.join(critical_devices)}")
    for name, count in report.top_violations:
        advice.append(f"Rule {name!r} fails on {count} device(s); add a standard config template")
    low = [r.device_id for r in report.reports if r.grade in {"D", "F"}]
    if low:
        advice.append(f"Schedule a baseline refresh for low-scoring devices: {', '.join(sorted(low))}")
    if report.non_compliant and not advice:
        advice.append("Review non-compliant devices against the published hardening standard")
    if not advice:
        advice.append("Fleet is compliant; continue scheduled drift monitoring")
    return tuple(advice[:limit])


def summary(report: ComplianceReport) -> Mapping[str, Any]:
    """Return a compact summary suitable for dashboards and API responses."""
    total_findings = sum(len(r.findings) for r in report.reports)
    failed = sum(1 for r in report.reports for f in r.findings if not f.passed)
    return {
        "devices": len(report.reports),
        "fleet_score": round(report.fleet_score, 2),
        "compliant_devices": len(report.reports) - len(report.non_compliant),
        "non_compliant_devices": len(report.non_compliant),
        "findings": total_findings,
        "failed_findings": failed,
        "top_violations": [name for name, _ in report.top_violations],
    }
