"""Deterministic risk scoring and scheduling for planned network changes.

The score produced here is a transparent, additive model rather than an opaque
classifier.  Every contribution is surfaced as a :class:`RiskFactor` so change
advisors can explain *why* a change is rated highly and which mitigation would
reduce the rating most.

Scoring components:

* a baseline per change type (a routing rewrite is riskier than a banner),
* blast radius from device count, affected users and asset criticality,
* an empirically smoothed likelihood of failure from historical attempts,
* a window modifier (change freezes and business hours add risk),
* explicit mitigations (rollback plan, staging test) that subtract risk.

The module also supplies dependency ordering and window selection helpers so
that a set of changes can be sequenced without introducing cycles.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.core.exceptions import ConflictError, ValidationError

TYPE_BASELINE: dict[ChangeType, float] = {
    "config_push": 12.0,
    "firmware_upgrade": 28.0,
    "firewall_rule": 25.0,
    "routing_change": 32.0,
    "dns_change": 22.0,
    "acl_update": 18.0,
    "maintenance": 8.0,
}  # type: ignore[valid-type]

WINDOW_MODIFIER: dict[WindowKind, float] = {
    "business_hours": 8.0,
    "off_hours": 0.0,
    "change_freeze": 18.0,
    "maintenance": -4.0,
}  # type: ignore[valid-type]

BAND_LIMITS = ((25.0, "low"), (50.0, "medium"), (75.0, "high"))


class ChangeType(str, Enum):
    """Category of the modification being planned."""

    CONFIG_PUSH = "config_push"
    FIRMWARE_UPGRADE = "firmware_upgrade"
    FIREWALL_RULE = "firewall_rule"
    ROUTING_CHANGE = "routing_change"
    DNS_CHANGE = "dns_change"
    ACL_UPDATE = "acl_update"
    MAINTENANCE = "maintenance"


class RiskBand(str, Enum):
    """Escalation band derived from a numeric risk score."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class WindowKind(str, Enum):
    """Operational context of the execution window."""

    BUSINESS_HOURS = "business_hours"
    OFF_HOURS = "off_hours"
    CHANGE_FREEZE = "change_freeze"
    MAINTENANCE = "maintenance"


def _coerce(value: ChangeType | WindowKind | str, enum: type[Any]) -> Any:
    """Normalise string or enum input into the requested enum member."""
    try:
        return enum(str(value).split(".")[-1].lower())
    except ValueError as exc:
        raise ValidationError(
            f"Unsupported {enum.__name__.lower()}: {value!r}", error_code="CHANGE_VALUE_INVALID"
        ) from exc


def band_for(score: float) -> RiskBand:
    """Map a score in ``[0, 100]`` to its escalation band."""
    if not 0.0 <= score <= 100.0:
        raise ValidationError(
            "Risk score must be between 0 and 100", error_code="CHANGE_SCORE_INVALID"
        )
    for limit, band in BAND_LIMITS:
        if score < limit:
            return RiskBand(str(band))
    return RiskBand.CRITICAL


@dataclass(frozen=True, slots=True)
class ChangeRecord:
    """A planned change with the inputs needed to score its risk."""

    change_id: str
    change_type: ChangeType
    device_count: int
    affected_users: int
    criticality: int
    historical_attempts: int = 0
    historical_failures: int = 0
    rollback_ready: bool = False
    tested_in_staging: bool = False
    window: WindowKind = WindowKind.BUSINESS_HOURS
    dependencies: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.change_id or not self.change_id.strip():
            raise ValidationError(
                "change_id must not be empty", error_code="CHANGE_ID_INVALID"
            )
        for field_name in ("device_count", "affected_users", "criticality"):
            value = getattr(self, field_name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValidationError(
                    f"{field_name} must be a non-negative integer",
                    error_code="CHANGE_COUNT_INVALID",
                )
        if not 1 <= self.criticality <= 5:
            raise ValidationError(
                "criticality must be between 1 and 5", error_code="CHANGE_CRITICALITY_INVALID"
            )
        if self.historical_attempts < 0 or self.historical_failures < 0:
            raise ValidationError(
                "Historical counters must be non-negative", error_code="CHANGE_HISTORY_INVALID"
            )
        if self.historical_failures > self.historical_attempts:
            raise ValidationError(
                "Failures cannot exceed attempts", error_code="CHANGE_HISTORY_INVALID"
            )
        object.__setattr__(self, "change_type", _coerce(self.change_type, ChangeType))
        object.__setattr__(self, "window", _coerce(self.window, WindowKind))
        object.__setattr__(self, "dependencies", tuple(dict.fromkeys(self.dependencies)))
        if self.change_id in self.dependencies:
            raise ValidationError(
                "A change cannot depend on itself", error_code="CHANGE_DEPENDENCY_CYCLE"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "change_id": self.change_id,
            "change_type": self.change_type.value,
            "device_count": self.device_count,
            "affected_users": self.affected_users,
            "criticality": self.criticality,
            "historical_attempts": self.historical_attempts,
            "historical_failures": self.historical_failures,
            "rollback_ready": self.rollback_ready,
            "tested_in_staging": self.tested_in_staging,
            "window": self.window.value,
            "dependencies": list(self.dependencies),
        }


@dataclass(frozen=True, slots=True)
class RiskFactor:
    """One additive contribution to the overall risk score."""

    name: str
    contribution: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "contribution": round(self.contribution, 3),
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Score, band, explanation and required approvals for one change."""

    change_id: str
    score: float
    band: RiskBand
    factors: tuple[RiskFactor, ...]
    approvals: tuple[str, ...]
    dominant_factor: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "change_id": self.change_id,
            "score": round(self.score, 2),
            "band": self.band.value,
            "factors": [factor.to_dict() for factor in self.factors],
            "approvals": list(self.approvals),
            "dominant_factor": self.dominant_factor,
        }


def _factor(name: str, contribution: float, rationale: str) -> RiskFactor:
    """Build a factor with a rounded contribution for stable output."""
    return RiskFactor(name, round(contribution, 6), rationale)


def failure_likelihood(change: ChangeRecord) -> float:
    """Laplace-smoothed failure probability in ``(0, 1)``.

    Smoothing avoids both zero-risk and certain-risk conclusions when there is
    little or no history for a change type.
    """
    return (change.historical_failures + 1) / (change.historical_attempts + 2)


def assess_change(
    change: ChangeRecord, *, window: WindowKind | str | None = None
) -> RiskAssessment:
    """Compute an explained 0-100 risk score for a single change."""
    kind = _coerce(window, WindowKind) if window is not None else change.window
    factors = [
        _factor(
            "change_type",
            TYPE_BASELINE[change.change_type],
            f"baseline for {change.change_type.value}",
        )
    ]

    blast = (
        math.log10(1 + change.device_count) * 8.0
        + math.log10(1 + change.affected_users) * 6.0
        + change.criticality * 2.0
    )
    factors.append(
        _factor(
            "blast_radius",
            min(25.0, blast),
            f"{change.device_count} devices, {change.affected_users} users, "
            f"criticality {change.criticality}",
        )
    )

    likelihood = failure_likelihood(change) * 15.0
    factors.append(
        _factor(
            "historical_failure",
            likelihood,
            f"{change.historical_failures}/{change.historical_attempts} prior failures",
        )
    )

    window_effect = WINDOW_MODIFIER[kind]
    factors.append(_factor("window", window_effect, f"executed during {kind.value}"))

    if change.rollback_ready:
        factors.append(_factor("rollback", -6.0, "tested rollback plan available"))
    if change.tested_in_staging:
        factors.append(_factor("staging", -5.0, "validated in staging environment"))

    score = max(0.0, min(100.0, sum(f.contribution for f in factors)))
    band = band_for(score)
    approvals = ["change_manager"]
    if band in (RiskBand.MEDIUM, RiskBand.HIGH, RiskBand.CRITICAL):
        approvals.append("team_lead")
    if band in (RiskBand.HIGH, RiskBand.CRITICAL):
        approvals.append("network_architect")
    if change.change_type in (ChangeType.FIREWALL_RULE, ChangeType.ACL_UPDATE):
        approvals.append("security_review")
    if band is RiskBand.CRITICAL:
        approvals.append("change_advisory_board")
    dominant = max(factors, key=lambda f: abs(f.contribution)).name
    return RiskAssessment(
        change_id=change.change_id,
        score=round(score, 6),
        band=band,
        factors=tuple(factors),
        approvals=tuple(approvals),
        dominant_factor=dominant,
    )


@dataclass(frozen=True, slots=True)
class ChangeWindow:
    """A candidate execution slot described by kind and start label."""

    label: str
    kind: WindowKind
    starts_at: str = ""

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise ValidationError(
                "Window label must not be empty", error_code="CHANGE_WINDOW_INVALID"
            )
        object.__setattr__(self, "kind", _coerce(self.kind, WindowKind))


def recommend_window(
    change: ChangeRecord, candidates: Sequence[ChangeWindow]
) -> ChangeWindow | None:
    """Pick the lowest-risk candidate window, breaking ties by label."""
    if not candidates:
        return None
    scored = [(assess_change(change, window=c.kind).score, c.label, c) for c in candidates]
    return min(scored, key=lambda item: (item[0], item[1]))[2]


def rank_changes(changes: Iterable[ChangeRecord]) -> tuple[RiskAssessment, ...]:
    """Assess all changes, ordered by descending score then identifier."""
    assessed = [assess_change(change) for change in changes]
    return tuple(sorted(assessed, key=lambda a: (-a.score, a.change_id)))


def dependency_order(changes: Iterable[ChangeRecord]) -> tuple[str, ...]:
    """Return change identifiers in dependency-first topological order.

    A deterministic Kahn implementation uses identifier ordering as a
    tie-breaker, so identical inputs always yield identical plans.
    """
    records = list(changes)
    known = {record.change_id for record in records}
    graph: dict[str, tuple[str, ...]] = {
        record.change_id: tuple(dep for dep in record.dependencies if dep in known)
        for record in records
    }
    indegree = {node: len(deps) for node, deps in graph.items()}
    dependents: dict[str, list[str]] = {node: [] for node in graph}
    for node, deps in graph.items():
        for dep in deps:
            dependents[dep].append(node)
    ready = sorted(node for node, degree in indegree.items() if degree == 0)
    ordered: list[str] = []
    while ready:
        node = ready.pop(0)
        ordered.append(node)
        for child in sorted(dependents[node]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
                ready.sort()
    if len(ordered) != len(graph):
        remaining = sorted(node for node, degree in indegree.items() if degree > 0)
        raise ConflictError(
            f"Change dependency cycle involving: {', '.join(remaining)}",
            error_code="CHANGE_DEPENDENCY_CYCLE",
        )
    return tuple(ordered)


@dataclass(frozen=True, slots=True)
class RiskSummary:
    """Aggregate view over a batch of assessments."""

    total: int
    average_score: float
    maximum_score: float
    band_counts: Mapping[str, int]
    highest_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "average_score": round(self.average_score, 2),
            "maximum_score": round(self.maximum_score, 2),
            "band_counts": dict(self.band_counts),
            "highest_id": self.highest_id,
        }


def summarize_risks(assessments: Sequence[RiskAssessment]) -> RiskSummary:
    """Compute band distribution and extremes for an assessment batch."""
    if not assessments:
        return RiskSummary(0, 0.0, 0.0, {}, None)
    counts = Counter(a.band.value for a in assessments)
    scores = [a.score for a in assessments]
    highest = max(assessments, key=lambda a: (a.score, a.change_id))
    return RiskSummary(
        total=len(assessments),
        average_score=sum(scores) / len(scores),
        maximum_score=max(scores),
        band_counts={band.value: counts.get(band.value, 0) for band in RiskBand},
        highest_id=highest.change_id,
    )


def mitigations_for(assessment: RiskAssessment) -> tuple[str, ...]:
    """Suggest the most effective remaining mitigations for an assessment."""
    present = {factor.name for factor in assessment.factors}
    advice: list[str] = []
    if "rollback" not in present:
        advice.append("Prepare and test a rollback plan (-6 risk)")
    if "staging" not in present:
        advice.append("Rehearse the change in staging (-5 risk)")
    if not advice:
        advice.append("All standard mitigations applied; reduce scope or reschedule")
    return tuple(advice)
