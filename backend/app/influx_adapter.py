"""InfluxAdapter - InfluxDB line protocol adapter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass(frozen=True, slots=True)
class InfluxAdapterConfig:
    """Configuration for InfluxAdapter."""
    timeout: float = 30.0
    retries: int = 3
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"timeout": self.timeout, "retries": self.retries, "extra": dict(self.extra)}


class InfluxAdapterError(Exception):
    """Raised when InfluxAdapter operation fails."""
    def __init__(self, message: str, *, cause: Optional[BaseException] = None):
        super().__init__(message)
        self.cause = cause


@dataclass(frozen=True, slots=True)
class InfluxAdapterResult:
    """Result of a InfluxAdapter operation."""
    success: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "data": dict(self.data),
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


class InfluxAdapter:
    """InfluxDB line protocol adapter."""

    def __init__(self, config: Optional[InfluxAdapterConfig] = None) -> None:
        self.config = config or InfluxAdapterConfig()

    def execute(self, *, payload: dict[str, Any]) -> InfluxAdapterResult:
        """Execute with given payload; subclasses implement."""
        return InfluxAdapterResult(success=True, data={"echo": payload})

    def validate(self, value: Any) -> bool:
        """Validate input."""
        return isinstance(value, dict) or value is None

    def transform(self, data: dict[str, Any]) -> dict[str, Any]:
        """Transform data."""
        return {k: str(v) for k, v in data.items()}

    def stats(self) -> dict[str, Any]:
        return {"config": self.config.to_dict()}

