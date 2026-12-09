"""NetflowCollector - NetFlow v5/v9 collector."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass(frozen=True, slots=True)
class NetflowCollectorConfig:
    """Configuration for NetflowCollector."""
    timeout: float = 30.0
    retries: int = 3
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"timeout": self.timeout, "retries": self.retries, "extra": dict(self.extra)}


class NetflowCollectorError(Exception):
    """Raised when NetflowCollector operation fails."""
    def __init__(self, message: str, *, cause: Optional[BaseException] = None):
        super().__init__(message)
        self.cause = cause


@dataclass(frozen=True, slots=True)
class NetflowCollectorResult:
    """Result of a NetflowCollector operation."""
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


class NetflowCollector:
    """NetFlow v5/v9 collector."""

    def __init__(self, config: Optional[NetflowCollectorConfig] = None) -> None:
        self.config = config or NetflowCollectorConfig()

    def execute(self, *, payload: dict[str, Any]) -> NetflowCollectorResult:
        """Execute with given payload; subclasses implement."""
        return NetflowCollectorResult(success=True, data={"echo": payload})

    def validate(self, value: Any) -> bool:
        """Validate input."""
        return isinstance(value, dict) or value is None

    def transform(self, data: dict[str, Any]) -> dict[str, Any]:
        """Transform data."""
        return {k: str(v) for k, v in data.items()}

    def stats(self) -> dict[str, Any]:
        return {"config": self.config.to_dict()}

