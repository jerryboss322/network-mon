"""Environment-aware configuration validation and hardening checks.

:func:`validate_settings` inspects a :class:`~app.core.config.Settings` instance
and returns a :class:`ValidationReport` of errors and warnings. It is used at
startup to fail fast on dangerous production misconfigurations (default secrets,
wildcard CORS, debug mode) and to surface advisory issues (short retention,
weak password policy) without blocking boot.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.config import Settings

_DEFAULT_SECRET = "dev-netpulse-change-in-production-9f8e7d6c5b4a"
_DEFAULT_VAULT_KEY = "netpulse-vault-default-dev-key-32b"


@dataclass
class ValidationIssue:
    """A single validation finding."""

    code: str
    message: str
    severity: str  # "error" | "warning"

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "severity": self.severity}


@dataclass
class ValidationReport:
    """Aggregated validation outcome."""

    issues: list[ValidationIssue] = field(default_factory=list)

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "issues": [i.to_dict() for i in self.issues],
        }


def validate_settings(cfg: Settings) -> ValidationReport:
    """Validate ``cfg`` and return a report of errors and warnings."""
    report = ValidationReport()
    is_prod = cfg.environment == "production"

    if is_prod:
        if cfg.security.secret_key == _DEFAULT_SECRET:
            report.issues.append(
                ValidationIssue(
                    "INSECURE_SECRET_KEY",
                    "Default secret key is in use in production; set NETMON_SECRET_KEY.",
                    "error",
                )
            )
        if cfg.security.encryption_key == _DEFAULT_VAULT_KEY:
            report.issues.append(
                ValidationIssue(
                    "INSECURE_VAULT_KEY",
                    "Default vault key is in use in production; set NETMON_VAULT_KEY.",
                    "error",
                )
            )
        if "*" in cfg.security.cors_origins:
            report.issues.append(
                ValidationIssue(
                    "WILDCARD_CORS",
                    "CORS allows '*' in production; restrict NETMON_CORS_ORIGINS.",
                    "error",
                )
            )
        if cfg.debug:
            report.issues.append(
                ValidationIssue(
                    "DEBUG_IN_PRODUCTION",
                    "Debug mode is enabled in production.",
                    "error",
                )
            )
        if cfg.security.password_min_length < 10:
            report.issues.append(
                ValidationIssue(
                    "WEAK_PASSWORD_POLICY",
                    "Production password minimum length is below 10.",
                    "warning",
                )
            )

    if cfg.security.password_min_length < 8:
        report.issues.append(
            ValidationIssue(
                "PASSWORD_TOO_SHORT",
                "Password minimum length is below the platform minimum of 8.",
                "error",
            )
        )

    if cfg.retention.raw_metrics_days < 1:
        report.issues.append(
            ValidationIssue(
                "RETENTION_INVALID",
                "Raw metric retention must be at least 1 day.",
                "error",
            )
        )

    if cfg.is_sqlite and is_prod:
        report.issues.append(
            ValidationIssue(
                "SQLITE_IN_PRODUCTION",
                "SQLite is configured in production; use PostgreSQL for durability.",
                "warning",
            )
        )

    if cfg.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        report.issues.append(
            ValidationIssue(
                "LOG_LEVEL_INVALID",
                f"Unrecognised log level {cfg.log_level!r}.",
                "warning",
            )
        )

    return report


__all__ = ["ValidationIssue", "ValidationReport", "validate_settings"]