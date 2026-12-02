"""HTTP transport for the NetPulse SDK.

The transport isolates all network concerns (URL building, auth headers, JSON
encoding, error mapping) so the client and tests can swap it out. The default
implementation uses only the standard library (``urllib``) to keep the SDK
dependency-free.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Protocol, runtime_checkable

from netpulse_sdk.errors import (
    NetPulseAPIError,
    NetPulseAuthError,
    NetPulseConnectionError,
)


@runtime_checkable
class Transport(Protocol):
    """Minimal request contract used by :class:`~netpulse_sdk.client.NetPulseClient`."""

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any: ...


class UrllibTransport:
    """Default transport backed by :mod:`urllib`."""

    def __init__(self, base_url: str, *, token: str | None = None, timeout: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                url = f"{url}?{urllib.parse.urlencode(clean)}"

        data: bytes | None = None
        headers: dict[str, str] = {"Accept": "application/json"}
        if json_body is not None:
            data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        request = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:  # noqa: S310
                raw = resp.read()
        except urllib.error.HTTPError as exc:  # noqa: PERF203
            body = _safe_json(exc.read())
            message = _extract_message(body) or f"HTTP {exc.code}"
            if exc.code in (401, 403):
                raise NetPulseAuthError(message, status=exc.code) from exc
            raise NetPulseAPIError(message, status=exc.code, body=body) from exc
        except urllib.error.URLError as exc:
            raise NetPulseConnectionError(f"Cannot reach {self.base_url}: {exc.reason}") from exc

        if not raw:
            return None
        try:
            return json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise NetPulseConnectionError("Response was not valid JSON") from exc


def _safe_json(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _extract_message(body: Any) -> str | None:
    if isinstance(body, dict):
        for key in ("detail", "message", "error"):
            value = body.get(key)
            if isinstance(value, str) and value:
                return value
    return None


__all__ = ["Transport", "UrllibTransport"]