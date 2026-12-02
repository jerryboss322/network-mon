"""Command-line interface for NetPulse.

The CLI is a thin, argparse-based front end over :class:`NetPulseClient`. It
reads connection settings from flags or the ``NETPULSE_BASE_URL`` /
``NETPULSE_TOKEN`` environment variables and prints either a human summary or
raw JSON (``--json``).

Exit codes: ``0`` success, ``1`` API/auth/connection error, ``2`` usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Sequence

from netpulse_sdk import NetPulseClient, NetPulseError

DEFAULT_BASE_URL = "http://127.0.0.1:8000"


def _build_client(args: argparse.Namespace) -> NetPulseClient:
    base_url = args.base_url or os.environ.get("NETPULSE_BASE_URL") or DEFAULT_BASE_URL
    token = args.token or os.environ.get("NETPULSE_TOKEN")
    return NetPulseClient(base_url, token=token)


def _emit(args: argparse.Namespace, data: Any, *, summary: str) -> int:
    if args.json:
        print(json.dumps(data, indent=2, default=str))
    else:
        print(summary)
    return 0


def _cmd_health(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.health()
    status = data.get("status", "unknown") if isinstance(data, dict) else "unknown"
    return _emit(args, data, summary=f"NetPulse status: {status}")


def _cmd_meta(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.meta()
    version = data.get("version", "?") if isinstance(data, dict) else "?"
    return _emit(args, data, summary=f"NetPulse API version: {version}")


def _cmd_devices(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.list_devices(page_size=args.page_size)
    items = data.get("items", []) if isinstance(data, dict) else data
    summary = f"{len(items)} device(s)"
    return _emit(args, data, summary=summary)


def _cmd_subnets(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.list_subnets(page_size=args.page_size)
    items = data.get("items", []) if isinstance(data, dict) else data
    return _emit(args, data, summary=f"{len(items)} subnet(s)")


def _cmd_alerts(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.list_alerts(page_size=args.page_size, status=args.status)
    items = data.get("items", []) if isinstance(data, dict) else data
    return _emit(args, data, summary=f"{len(items)} alert(s)")


def _cmd_topology(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.topology_graph()
    nodes = data.get("nodes", []) if isinstance(data, dict) else []
    links = data.get("links", []) if isinstance(data, dict) else []
    return _emit(args, data, summary=f"{len(nodes)} node(s), {len(links)} link(s)")


def _cmd_timeseries(client: NetPulseClient, args: argparse.Namespace) -> int:
    data = client.timeseries_status()
    return _emit(args, data, summary="Timeseries status retrieved")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netpulse", description="NetPulse observability CLI")
    parser.add_argument("--base-url", help="API base URL (env NETPULSE_BASE_URL)")
    parser.add_argument("--token", help="Bearer token (env NETPULSE_TOKEN)")
    parser.add_argument("--json", action="store_true", help="Emit raw JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health", help="Service health")
    sub.add_parser("meta", help="API metadata")

    p_devices = sub.add_parser("devices", help="List devices")
    p_devices.add_argument("--page-size", type=int, default=50)

    p_subnets = sub.add_parser("subnets", help="List subnets")
    p_subnets.add_argument("--page-size", type=int, default=50)

    p_alerts = sub.add_parser("alerts", help="List alerts")
    p_alerts.add_argument("--page-size", type=int, default=50)
    p_alerts.add_argument("--status", default=None)

    sub.add_parser("topology", help="Topology graph")
    sub.add_parser("timeseries", help="Timeseries status")

    return parser


_COMMANDS = {
    "health": _cmd_health,
    "meta": _cmd_meta,
    "devices": _cmd_devices,
    "subnets": _cmd_subnets,
    "alerts": _cmd_alerts,
    "topology": _cmd_topology,
    "timeseries": _cmd_timeseries,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    client = _build_client(args)
    handler = _COMMANDS.get(args.command)
    if handler is None:  # pragma: no cover - argparse enforces valid commands
        parser.error(f"unknown command: {args.command}")
        return 2
    try:
        return handler(client, args)
    except NetPulseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["build_parser", "main"]