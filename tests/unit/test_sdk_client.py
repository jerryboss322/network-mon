"""Unit tests for the NetPulse Python SDK client and transport."""

from __future__ import annotations

from typing import Any

import pytest

from netpulse_sdk import (
    NetPulseAPIError,
    NetPulseAuthError,
    NetPulseClient,
    NetPulseConnectionError,
)
from netpulse_sdk.transport import Transport


class _RecordingTransport:
    """Transport double that records calls and returns queued responses."""

    def __init__(self, responses: list[Any] | None = None) -> None:
        self.responses = responses or []
        self.calls: list[tuple[str, str, dict[str, Any] | None, dict[str, Any] | None]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        self.calls.append((method, path, params, json_body))
        if self.responses:
            return self.responses.pop(0)
        return {}


def test_client_builds_paths_and_params() -> None:
    transport = _RecordingTransport([{"items": []}])
    client = NetPulseClient("http://api.test", transport=transport)  # type: ignore[arg-type]

    client.list_devices(page_size=10, page=2)

    method, path, params, _ = transport.calls[0]
    assert method == "GET"
    assert path == "/api/v1/devices"
    assert params == {"page": 2, "page_size": 10}


def test_client_posts_alert_actions() -> None:
    transport = _RecordingTransport([{}, {}])
    client = NetPulseClient("http://api.test", transport=transport)  # type: ignore[arg-type]

    client.acknowledge_alert("a1")
    client.resolve_alert("a1")

    assert transport.calls[0][1] == "/api/v1/alerting/alerts/a1/acknowledge"
    assert transport.calls[1][1] == "/api/v1/alerting/alerts/a1/resolve"


def test_client_timeseries_series_params() -> None:
    transport = _RecordingTransport([{"points": []}])
    client = NetPulseClient("http://api.test", transport=transport)  # type: ignore[arg-type]

    client.timeseries_series(metric_name="snmp.cpu_pct", granularity="1h", limit=5)

    _, path, params, _ = transport.calls[0]
    assert path == "/api/v1/timeseries/series"
    assert params == {"metric_name": "snmp.cpu_pct", "granularity": "1h", "limit": 5}


def test_client_health_uses_root_path() -> None:
    transport = _RecordingTransport([{"status": "ok"}])
    client = NetPulseClient("http://api.test", transport=transport)  # type: ignore[arg-type]

    assert client.health() == {"status": "ok"}
    assert transport.calls[0][1] == "/health"


class _FakeHTTPError:
    def __init__(self, code: int, body: bytes) -> None:
        self.code = code
        self._body = body

    def read(self) -> bytes:
        return self._body


def test_transport_maps_auth_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    from netpulse_sdk.transport import UrllibTransport

    def boom(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr("netpulse_sdk.transport.urllib.request.urlopen", boom)
    transport = UrllibTransport("http://api.test")

    with pytest.raises(NetPulseAuthError) as excinfo:
        transport.request("GET", "/api/v1/devices")
    assert excinfo.value.status == 401


def test_transport_maps_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    from netpulse_sdk.transport import UrllibTransport

    def boom(request: Any, timeout: float) -> Any:
        raise urllib.error.URLError("refused")

    monkeypatch.setattr("netpulse_sdk.transport.urllib.request.urlopen", boom)
    transport = UrllibTransport("http://api.test")

    with pytest.raises(NetPulseConnectionError):
        transport.request("GET", "/api/v1/devices")


def test_transport_parses_json(monkeypatch: pytest.MonkeyPatch) -> None:
    from netpulse_sdk.transport import UrllibTransport

    class _Resp:
        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"ok": true}'

    monkeypatch.setattr(
        "netpulse_sdk.transport.urllib.request.urlopen", lambda request, timeout: _Resp()
    )
    transport = UrllibTransport("http://api.test", token="secret")

    assert transport.request("GET", "/api/v1/meta") == {"ok": True}


def test_transport_is_protocol_compliant() -> None:
    assert isinstance(_RecordingTransport(), Transport)