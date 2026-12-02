"""High-level client for the NetPulse REST API.

The client is a thin, typed wrapper over the ``/api/v1`` surface. It delegates
all I/O to a :class:`~netpulse_sdk.transport.Transport`, so it is fully testable
without a live server. Every method returns parsed JSON (usually a ``dict`` or
``list``) and raises a subclass of :class:`~netpulse_sdk.errors.NetPulseError` on
failure.
"""

from __future__ import annotations

from typing import Any

from netpulse_sdk.transport import Transport, UrllibTransport

API_PREFIX = "/api/v1"


class NetPulseClient:
    """Client for the NetPulse observability API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        token: str | None = None,
        transport: Transport | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._transport: Transport = transport or UrllibTransport(
            self.base_url, token=token, timeout=timeout
        )

    # -- low-level helpers -------------------------------------------------

    def _get(self, path: str, **params: Any) -> Any:
        return self._transport.request("GET", f"{API_PREFIX}{path}", params=params or None)

    def _post(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        return self._transport.request("POST", f"{API_PREFIX}{path}", json_body=json_body)

    # -- health & metadata -------------------------------------------------

    def health(self) -> Any:
        """Return the service health payload."""
        return self._transport.request("GET", "/health")

    def meta(self) -> Any:
        """Return API metadata (version, feature flags)."""
        return self._get("/meta")

    # -- inventory ---------------------------------------------------------

    def list_devices(self, *, page_size: int = 50, page: int = 1) -> Any:
        """Return a page of devices."""
        return self._get("/devices", page=page, page_size=page_size)

    def get_device(self, device_id: str) -> Any:
        """Return a single device by id."""
        return self._get(f"/devices/{device_id}")

    def list_subnets(self, *, page_size: int = 50, page: int = 1) -> Any:
        """Return a page of IPAM subnets."""
        return self._get("/subnets", page=page, page_size=page_size)

    # -- alerting ----------------------------------------------------------

    def list_alerts(
        self, *, page_size: int = 50, page: int = 1, status: str | None = None
    ) -> Any:
        """Return a page of alert events, optionally filtered by status."""
        return self._get("/alerting/alerts", page=page, page_size=page_size, status=status)

    def acknowledge_alert(self, alert_id: str) -> Any:
        """Acknowledge an alert event."""
        return self._post(f"/alerting/alerts/{alert_id}/acknowledge")

    def resolve_alert(self, alert_id: str) -> Any:
        """Resolve an alert event."""
        return self._post(f"/alerting/alerts/{alert_id}/resolve")

    # -- topology & telemetry ---------------------------------------------

    def topology_graph(self) -> Any:
        """Return the topology graph."""
        return self._get("/topology/graph")

    def timeseries_status(self) -> Any:
        """Return metric rollup status."""
        return self._get("/timeseries/status")

    def timeseries_series(
        self, *, metric_name: str, granularity: str = "1h", limit: int = 100
    ) -> Any:
        """Return a metric series."""
        return self._get(
            "/timeseries/series",
            metric_name=metric_name,
            granularity=granularity,
            limit=limit,
        )


__all__ = ["API_PREFIX", "NetPulseClient"]