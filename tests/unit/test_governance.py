"""Unit tests for governance policy simulation and audit analytics."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.security import Permission, Role
from app.governance.policy import (
    PolicySimulator,
    RiskLevel,
    analyze_audit_events,
    review_access,
)


class TestPolicySimulator:
    def test_role_grant_is_honoured(self) -> None:
        simulator = PolicySimulator()
        decision = simulator.evaluate(
            subject="alice", role=Role.VIEWER, permission=Permission.DEVICES_READ
        )
        assert decision.allowed
        assert decision.source == "role"
        assert decision.risk is RiskLevel.LOW

    def test_explicit_deny_overrides_role(self) -> None:
        simulator = PolicySimulator()
        simulator.deny("alice", Permission.DEVICES_READ)
        decision = simulator.evaluate(
            subject="alice", role=Role.VIEWER, permission=Permission.DEVICES_READ
        )
        assert not decision.allowed
        assert decision.source == "explicit_deny"

    def test_wildcard_deny(self) -> None:
        simulator = PolicySimulator()
        simulator.deny("bob", "*")
        assert not simulator.evaluate(
            subject="bob", role=Role.SUPER_ADMIN, permission=Permission.DEVICES_READ
        ).allowed

    def test_explicit_grant_for_custom_permission(self) -> None:
        simulator = PolicySimulator()
        simulator.grant("carol", "custom:report")
        decision = simulator.evaluate(
            subject="carol", role=Role.VIEWER, permission="custom:report"
        )
        assert decision.allowed
        assert decision.source == "explicit_grant"

    def test_sensitive_permission_risk(self) -> None:
        decision = PolicySimulator().evaluate(
            subject="dave", role=Role.ORG_ADMIN, permission=Permission.ADMIN_VAULT_ROTATE
        )
        assert decision.risk is RiskLevel.HIGH

    def test_review_lists_allowed_permissions(self) -> None:
        decisions = PolicySimulator().review(subject="erin", role=Role.VIEWER)
        assert decisions
        assert all(item.allowed for item in decisions)


class TestAccessReview:
    def test_flags_sensitive_role_and_stale_account(self) -> None:
        old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        findings = review_access(
            [
                {
                    "email": "admin@example.com",
                    "role": "ORG_ADMIN",
                    "permissions": ["admin:vault_rotate"],
                    "last_active_at": old,
                }
            ]
        )
        kinds = {item.kind for item in findings}
        assert {"sensitive_permission", "elevated_role", "stale_access"} <= kinds
        assert all(item.to_dict()["severity"] in {"low", "medium", "high", "critical"} for item in findings)

    def test_clean_subject_has_no_findings(self) -> None:
        assert review_access(
            [
                {
                    "email": "viewer@example.com",
                    "role": "VIEWER",
                    "permissions": ["devices:read"],
                    "last_active_at": datetime.now(timezone.utc).isoformat(),
                }
            ]
        ) == []


class TestAuditAnalytics:
    def test_aggregates_actions_and_suspicious_bursts(self) -> None:
        events = [
            {"actor_email": "alice@example.com", "action": "delete"} for _ in range(6)
        ] + [
            {"actor_email": "bob@example.com", "action": "login"} for _ in range(2)
        ]
        result = analyze_audit_events(events)
        assert result["total"] == 8
        assert result["high_risk_events"] == 6
        assert result["by_action"] == {"delete": 6, "login": 2}
        assert any(item["actor"] == "alice@example.com" for item in result["suspicious"])

    def test_empty_input(self) -> None:
        result = analyze_audit_events([])
        assert result["total"] == 0
        assert result["suspicious"] == []
