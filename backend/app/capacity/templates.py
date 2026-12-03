"""Vendor-neutral configuration templates and drift remediation plans."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions import ValidationError

_PLACEHOLDER = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*\}\}")


def _lookup(context: Mapping[str, Any], path: str) -> Any:
    current: Any = context
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def render_config(template: str, context: Mapping[str, Any]) -> str:
    """Render a configuration template, leaving unknown placeholders unchanged."""

    def replace(match: re.Match[str]) -> str:
        value = _lookup(context, match.group(1))
        return match.group(0) if value is None else str(value)

    return _PLACEHOLDER.sub(replace, template)


def missing_variables(template: str, context: Mapping[str, Any]) -> list[str]:
    """List dotted template variables that have no value in ``context``."""
    found = {match.group(1) for match in _PLACEHOLDER.finditer(template)}
    return sorted(name for name in found if _lookup(context, name) is None)


@dataclass(frozen=True, slots=True)
class ConfigTemplate:
    """Reusable device configuration snippet with declared variables."""

    key: str
    title: str
    body: str
    variables: tuple[str, ...] = field(default_factory=tuple)
    vendor: str = "generic"

    def validate(self) -> None:
        placeholders = {match.group(1) for match in _PLACEHOLDER.finditer(self.body)}
        declared = set(self.variables)
        if placeholders - declared:
            raise ValidationError(
                f"Undeclared template variables: {', '.join(sorted(placeholders - declared))}",
                error_code="CONFIG_TEMPLATE_UNDECLARED_VARIABLE",
            )

    def render(self, context: Mapping[str, Any]) -> str:
        remaining = missing_variables(self.body, context)
        if remaining:
            raise ValidationError(
                f"Missing template variables: {', '.join(remaining)}",
                error_code="CONFIG_TEMPLATE_MISSING_VARIABLE",
            )
        return render_config(self.body, context)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "vendor": self.vendor,
            "variables": list(self.variables),
            "body": self.body,
        }


def builtin_templates() -> list[ConfigTemplate]:
    """Return a small set of vendor-neutral configuration templates."""
    return [
        ConfigTemplate(
            key="snmp-v3",
            title="SNMPv3 monitoring",
            vendor="generic",
            variables=("snmp.user", "snmp.auth_key", "monitor.host"),
            body=(
                "snmp-server user {{snmp.user}} netpulse v3 auth sha {{snmp.auth_key}}\n"
                "snmp-server host {{monitor.host}} version 3 auth {{snmp.user}}"
            ),
        ),
        ConfigTemplate(
            key="syslog",
            title="Central syslog",
            vendor="generic",
            variables=("syslog.host", "syslog.port"),
            body="logging host {{syslog.host}} transport udp port {{syslog.port}}\nlogging trap informational",
        ),
        ConfigTemplate(
            key="ntp",
            title="Time synchronisation",
            vendor="generic",
            variables=("ntp.primary", "ntp.secondary"),
            body="ntp server {{ntp.primary}} prefer\nntp server {{ntp.secondary}}",
        ),
    ]


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """A single configuration line that diverges from the desired state."""

    path: str
    actual: str | None
    expected: str | None
    risk: str = "medium"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "actual": self.actual,
            "expected": self.expected,
            "risk": self.risk,
        }


@dataclass(frozen=True, slots=True)
class RemediationStep:
    """One ordered remediation action for a drift finding."""

    order: int
    action: str
    path: str
    command: str
    requires_approval: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "action": self.action,
            "path": self.path,
            "command": self.command,
            "requires_approval": self.requires_approval,
        }


def compare_config(actual: Mapping[str, Any], desired: Mapping[str, Any]) -> list[DriftFinding]:
    """Find missing, removed and changed keys between two flattened configs."""
    keys = sorted(set(actual) | set(desired))
    findings: list[DriftFinding] = []
    for key in keys:
        current = actual.get(key)
        target = desired.get(key)
        if current == target:
            continue
        if key not in actual:
            risk = "high" if any(token in key.lower() for token in ("password", "secret", "acl", "user", "community")) else "medium"
        elif key not in desired:
            risk = "low"
        else:
            risk = "high" if any(token in key.lower() for token in ("password", "secret", "acl", "user", "community")) else "medium"
        findings.append(DriftFinding(key, None if key not in actual else str(current), None if key not in desired else str(target), risk))
    return findings


def build_remediation(findings: Sequence[DriftFinding], *, apply: bool = True) -> list[RemediationStep]:
    """Build ordered remediation steps from drift findings."""
    steps: list[RemediationStep] = []
    for order, finding in enumerate(findings, start=1):
        if finding.expected is None:
            action = "remove"
            command = f"no {finding.path}"
        elif finding.actual is None:
            action = "add"
            command = f"{finding.path} {finding.expected}"
        else:
            action = "replace"
            command = f"{finding.path} {finding.expected}"
        steps.append(
            RemediationStep(
                order=order,
                action=action,
                path=finding.path,
                command=command if apply else f"# dry-run: {command}",
                requires_approval=finding.risk == "high",
            )
        )
    return steps
