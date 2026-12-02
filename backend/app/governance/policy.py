"""Governance policy simulation and audit analytics.

These helpers answer "what would happen" questions without mutating users or
roles. They are used by access reviews, policy what-if tooling and audit
reporting, and are intentionally deterministic so results can be asserted in
tests and reused in scheduled jobs.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from app.core.security import Permission, Role, get_role_permissions


class RiskLevel(str, Enum):
    """Risk classification for audit events and access findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}

SENSITIVE_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.ADMIN_VAULT_ROTATE,
        Permission.ADMIN_TENANTS_MANAGE,
        Permission.ADMIN_SYSTEM_CONFIG,
        Permission.ORG_MANAGE_ROLES,
        Permission.ORG_MANAGE_API_KEYS,
        Permission.DEVICES_EXECUTE_COMMANDS,
        Permission.DEVICES_MANAGE_CREDENTIALS,
    }
)

SENSITIVE_ACTIONS: frozenset[str] = frozenset(
    {
        "delete",
        "password_change",
        "credential_rotate",
        "api_key_revoke",
        "session_revoke",
        "permission_change",
        "config_restore",
        "export",
    }
)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of simulating a permission check for a subject."""

    subject: str
    role: str
    permission: str
    allowed: bool
    source: str
    risk: RiskLevel

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "role": self.role,
            "permission": self.permission,
            "allowed": self.allowed,
            "source": self.source,
            "risk": self.risk.value,
        }


class PolicySimulator:
    """Evaluate effective permissions for roles with explicit grants and denials."""

    def __init__(self) -> None:
        self._extra_grants: dict[str, set[str]] = {}
        self._denials: dict[str, set[str]] = {}

    def grant(self, subject: str, *permissions: str | Permission) -> None:
        bucket = self._extra_grants.setdefault(subject, set())
        bucket.update(item.value if isinstance(item, Permission) else str(item) for item in permissions)

    def deny(self, subject: str, *permissions: str | Permission) -> None:
        bucket = self._denials.setdefault(subject, set())
        bucket.update(item.value if isinstance(item, Permission) else str(item) for item in permissions)

    def evaluate(
        self,
        *,
        subject: str,
        role: Role | str,
        permission: str | Permission,
    ) -> PolicyDecision:
        normalized_role = Role(str(role).split(".")[-1].upper())
        normalized_permission = (
            permission.value if isinstance(permission, Permission) else str(permission)
        )
        try:
            sensitive = Permission(normalized_permission) in SENSITIVE_PERMISSIONS
        except ValueError:
            sensitive = normalized_permission in {item.value for item in SENSITIVE_PERMISSIONS}
        risk = RiskLevel.HIGH if sensitive else RiskLevel.LOW
        denied = self._denials.get(subject, set())
        if normalized_permission in denied or "*" in denied:
            return PolicyDecision(
                subject, normalized_role.value, normalized_permission, False, "explicit_deny", risk
            )
        role_permissions = {item.value for item in get_role_permissions(normalized_role)}
        if normalized_permission in role_permissions:
            return PolicyDecision(
                subject, normalized_role.value, normalized_permission, True, "role", risk
            )
        if normalized_permission in self._extra_grants.get(subject, set()):
            return PolicyDecision(
                subject, normalized_role.value, normalized_permission, True, "explicit_grant", risk
            )
        return PolicyDecision(
            subject, normalized_role.value, normalized_permission, False, "no_grant", risk
        )

    def review(self, *, subject: str, role: Role | str) -> list[PolicyDecision]:
        return [
            self.evaluate(subject=subject, role=role, permission=permission)
            for permission in sorted(Permission, key=lambda item: item.value)
            if self.evaluate(subject=subject, role=role, permission=permission).allowed
        ]


@dataclass(frozen=True, slots=True)
class AccessFinding:
    """A potential over-privilege or stale-access issue."""

    subject: str
    kind: str
    severity: RiskLevel
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "kind": self.kind,
            "severity": self.severity.value,
            "detail": self.detail,
        }


def review_access(
    subjects: Iterable[Mapping[str, Any]],
    *,
    stale_after_days: int = 90,
    now: datetime | None = None,
) -> list[AccessFinding]:
    """Flag sensitive permissions and stale accounts from a user snapshot.

    Each subject mapping may contain ``id``/``email``, ``role``, ``permissions``
    (an iterable of permission strings) and ``last_active_at`` (ISO string or
    datetime). The function never mutates its inputs.
    """
    reference = now or datetime.now(timezone.utc)
    findings: list[AccessFinding] = []
    for subject in subjects:
        name = str(subject.get("email") or subject.get("id") or "unknown")
        permissions = {str(value) for value in subject.get("permissions", [])}
        role = str(subject.get("role") or "")
        sensitive = sorted(
            permission
            for permission in permissions
            if permission in {item.value for item in SENSITIVE_PERMISSIONS}
        )
        if sensitive:
            findings.append(
                AccessFinding(
                    name,
                    "sensitive_permission",
                    RiskLevel.HIGH,
                    f"Sensitive permissions granted: {', '.join(sensitive)}",
                )
            )
        if role.upper() in {"SUPER_ADMIN", "ORG_ADMIN"}:
            findings.append(
                AccessFinding(
                    name,
                    "elevated_role",
                    RiskLevel.MEDIUM,
                    f"Administrative role assigned: {role}",
                )
            )
        last_active = subject.get("last_active_at")
        if isinstance(last_active, str):
            try:
                last_active = datetime.fromisoformat(last_active)
            except ValueError:
                last_active = None
        if isinstance(last_active, datetime):
            if last_active.tzinfo is None:
                last_active = last_active.replace(tzinfo=timezone.utc)
            if reference - last_active > timedelta(days=stale_after_days):
                findings.append(
                    AccessFinding(
                        name,
                        "stale_access",
                        RiskLevel.MEDIUM,
                        f"No activity for more than {stale_after_days} days",
                    )
                )
    return findings


@dataclass(frozen=True, slots=True)
class AuditEventStat:
    """Aggregated audit activity for one actor/action pair."""

    actor: str
    action: str
    count: int
    risk: RiskLevel

    def to_dict(self) -> dict[str, Any]:
        return {
            "actor": self.actor,
            "action": self.action,
            "count": self.count,
            "risk": self.risk.value,
        }


def analyze_audit_events(
    events: Sequence[Mapping[str, Any]],
    *,
    suspicious_threshold: int = 5,
) -> dict[str, Any]:
    """Summarise audit volume, risk mix and suspicious actor/action bursts."""
    counts: dict[tuple[str, str], int] = {}
    by_action: dict[str, int] = {}
    high_risk = 0
    for event in events:
        actor = str(event.get("actor_email") or event.get("actor_user_id") or "system")
        action = str(event.get("action") or "unknown")
        counts[(actor, action)] = counts.get((actor, action), 0) + 1
        by_action[action] = by_action.get(action, 0) + 1
        if action in SENSITIVE_ACTIONS or str(event.get("risk", "")).lower() in {"high", "critical"}:
            high_risk += 1
    stats = [
        AuditEventStat(
            actor=actor,
            action=action,
            count=count,
            risk=(
                RiskLevel.HIGH
                if action in SENSITIVE_ACTIONS
                else RiskLevel.MEDIUM
                if count >= suspicious_threshold
                else RiskLevel.LOW
            ),
        )
        for (actor, action), count in sorted(
            counts.items(), key=lambda item: (-item[1], item[0])
        )
    ]
    suspicious = [item for item in stats if item.count >= suspicious_threshold]
    return {
        "total": len(events),
        "high_risk_events": high_risk,
        "by_action": dict(sorted(by_action.items())),
        "actors": [item.to_dict() for item in stats],
        "suspicious": [item.to_dict() for item in suspicious],
    }
