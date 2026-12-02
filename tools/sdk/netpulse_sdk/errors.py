"""Error hierarchy for the NetPulse Python SDK."""

from __future__ import annotations

from typing import Any


class NetPulseError(Exception):
    """Base class for every error raised by the SDK."""


class NetPulseConnectionError(NetPulseError):
    """Raised when the API is unreachable or returns a non-JSON body."""


class NetPulseAuthError(NetPulseError):
    """Raised on 401/403 responses."""

    def __init__(self, message: str, *, status: int) -> None:
        super().__init__(message)
        self.status = status


class NetPulseAPIError(NetPulseError):
    """Raised for non-2xx responses other than authentication failures."""

    def __init__(self, message: str, *, status: int, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


__all__ = [
    "NetPulseAPIError",
    "NetPulseAuthError",
    "NetPulseConnectionError",
    "NetPulseError",
]