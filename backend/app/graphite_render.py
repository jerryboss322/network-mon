"""GraphiteRender - Graphite render API client."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass(frozen=True, slots=True)
class GraphiteRenderConfig:
    """Configuration for GraphiteRender."""
    timeout: float = 30.0
    retries: int = 3
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"timeout": self.timeout, "retries": self.retries, "extra": dict(self.extra)}


class GraphiteRenderError(Exception):
    """Raised when GraphiteRender operation fails."""
    def __init__(self, message: str, *, cause: Optional[BaseException] = None):
        super().__init__(message)
        self.cause = cause


@dataclass(frozen=True, slots=True)
class GraphiteRenderResult:
    """Result of a GraphiteRender operation."""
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


class GraphiteRender:
    """Graphite render API client."""

    def __init__(self, config: Optional[GraphiteRenderConfig] = None) -> None:
        self.config = config or GraphiteRenderConfig()

    def execute(self, *, payload: dict[str, Any]) -> GraphiteRenderResult:
        """Execute with given payload; subclasses implement."""
        return GraphiteRenderResult(success=True, data={"echo": payload})

    def validate(self, value: Any) -> bool:
        """Validate input."""
        return isinstance(value, dict) or value is None

    def transform(self, data: dict[str, Any]) -> dict[str, Any]:
        """Transform data."""
        return {k: str(v) for k, v in data.items()}

    def stats(self) -> dict[str, Any]:
        return {"config": self.config.to_dict()}

