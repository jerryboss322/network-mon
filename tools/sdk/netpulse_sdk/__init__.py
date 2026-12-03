"""NetPulse Python SDK.

A dependency-free client for the NetPulse observability REST API.

    from netpulse_sdk import NetPulseClient

    client = NetPulseClient("http://127.0.0.1:8000", token="...")
    devices = client.list_devices(page_size=10)
"""

from __future__ import annotations

from netpulse_sdk.client import API_PREFIX, NetPulseClient
from netpulse_sdk.errors import (
    NetPulseAPIError,
    NetPulseAuthError,
    NetPulseConnectionError,
    NetPulseError,
)
from netpulse_sdk.transport import Transport, UrllibTransport

__version__ = "2.0.0"

__all__ = [
    "API_PREFIX",
    "NetPulseAPIError",
    "NetPulseAuthError",
    "NetPulseClient",
    "NetPulseConnectionError",
    "NetPulseError",
    "Transport",
    "UrllibTransport",
    "__version__",
]