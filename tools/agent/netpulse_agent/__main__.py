"""Entry point for ``python -m netpulse_agent``.

Usage:
    netpulse-agent --device-id <id> [--base-url URL] [--token T] \
        [--interval 30] [--iterations 1]
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Sequence

from netpulse_agent.agent import Agent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netpulse-agent", description="NetPulse edge agent")
    parser.add_argument("--device-id", required=True, help="Target device id")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("NETPULSE_BASE_URL", "http://127.0.0.1:8000"),
        help="API base URL (env NETPULSE_BASE_URL)",
    )
    parser.add_argument("--token", default=os.environ.get("NETPULSE_TOKEN"), help="Bearer token")
    parser.add_argument("--interval", type=float, default=30.0, help="Seconds between pushes")
    parser.add_argument(
        "--iterations", type=int, default=1, help="Number of pushes (0 = run forever)"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    agent = Agent(args.device_id, base_url=args.base_url, token=args.token)
    max_iterations = None if args.iterations == 0 else args.iterations
    results = agent.run(interval_seconds=args.interval, max_iterations=max_iterations)
    failures = [r for r in results if not r.ok]
    for r in failures:
        print(f"push failed: {r.error}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["build_parser", "main"]