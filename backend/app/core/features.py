"""Runtime feature flags with percentage rollout, dependencies, and env overrides.

Flags let the platform ship dark launches and gradual rollouts without redeploys.
Each :class:`FeatureFlag` has a stable ``key``, a default ``enabled`` state, an
optional ``rollout_pct`` (0-100) evaluated deterministically against a context
string (e.g. an org id), and optional ``depends_on`` keys that must be enabled
first. Environment variable ``NETMON_FLAGS`` (``key=on,other=off``) overrides
registration defaults, which is how operators toggle flags per deployment.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any

from app.core.logging import get_logger

logger = get_logger("netpulse.features")

_ENV_VAR = "NETMON_FLAGS"


@dataclass
class FeatureFlag:
    """A single feature toggle."""

    key: str
    enabled: bool = False
    rollout_pct: float = 100.0
    depends_on: tuple[str, ...] = field(default_factory=tuple)
    description: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.rollout_pct <= 100.0:
            raise ValueError(f"rollout_pct must be 0-100 for flag {self.key!r}")
        self.rollout_pct = float(self.rollout_pct)


def _bucket(key: str, context: str) -> int:
    """Deterministically map (key, context) into 0-99 for stable rollouts."""
    digest = hashlib.sha256(f"{key}:{context}".encode("utf-8")).hexdigest()
    return int(digest[:8], 16) % 100


class FeatureFlagRegistry:
    """Holds flags and evaluates them against a runtime context."""

    def __init__(self) -> None:
        self._flags: dict[str, FeatureFlag] = {}
        self._overrides: dict[str, bool] = {}
        self._load_env_overrides()

    def _load_env_overrides(self) -> None:
        raw = os.getenv(_ENV_VAR, "")
        for pair in raw.split(","):
            pair = pair.strip()
            if not pair or "=" not in pair:
                continue
            key, value = pair.split("=", 1)
            self._overrides[key.strip()] = value.strip().lower() in {"1", "on", "true", "yes"}

    def register(self, flag: FeatureFlag) -> FeatureFlag:
        """Register (or replace) a flag definition."""
        self._flags[flag.key] = flag
        return flag

    def register_many(self, flags: list[FeatureFlag]) -> None:
        for flag in flags:
            self.register(flag)

    def is_enabled(self, key: str, *, context: str = "") -> bool:
        """Evaluate ``key`` for ``context``, honouring overrides and dependencies."""
        if key in self._overrides:
            return self._overrides[key]
        flag = self._flags.get(key)
        if flag is None:
            logger.debug("Unknown feature flag requested: %s", key)
            return False
        for dep in flag.depends_on:
            if not self.is_enabled(dep, context=context):
                return False
        if flag.rollout_pct >= 100.0:
            return flag.enabled
        if flag.rollout_pct <= 0.0:
            return False
        if not flag.enabled:
            return False
        return _bucket(key, context) < int(flag.rollout_pct)

    def set_override(self, key: str, value: bool) -> None:
        """Set a runtime override (used by tests and admin toggles)."""
        self._overrides[key] = value

    def clear_overrides(self) -> None:
        self._overrides.clear()

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Return a serialisable view of every flag and its evaluated state."""
        return {
            key: {
                "enabled": flag.enabled,
                "rollout_pct": flag.rollout_pct,
                "depends_on": list(flag.depends_on),
                "description": flag.description,
                "override": self._overrides.get(key),
            }
            for key, flag in self._flags.items()
        }


_registry: FeatureFlagRegistry | None = None


def get_feature_flags() -> FeatureFlagRegistry:
    """Return the process-wide flag registry singleton."""
    global _registry
    if _registry is None:
        _registry = FeatureFlagRegistry()
    return _registry


def reset_feature_flags() -> None:
    """Reset the singleton (tests)."""
    global _registry
    _registry = None


__all__ = [
    "FeatureFlag",
    "FeatureFlagRegistry",
    "get_feature_flags",
    "reset_feature_flags",
]