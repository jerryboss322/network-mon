#!/usr/bin/env python3
"""Report delivery progress: commits, merged pull requests, and LOC.

The delivery target for this repository is 200,000 authored code lines, more
than 100 commits on the delivery branch, and 100 or more merged pull requests.
Commit and pull-request counts are read from git and the GitHub CLI. When
``gh`` is unavailable or unauthenticated, the report still renders git and LOC
data and marks the pull-request count as unknown.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:  # Support both ``python3 -m scripts.delivery_report`` and direct execution.
    from scripts.loc_report import (
        DEFAULT_TARGET_CODE_LINES,
        LocReportError,
        parse_cloc_json,
        run_cloc,
    )
except ModuleNotFoundError:  # pragma: no cover - exercised by direct invocation
    from loc_report import (  # type: ignore[no-redef]
        DEFAULT_TARGET_CODE_LINES,
        LocReportError,
        parse_cloc_json,
        run_cloc,
    )

DEFAULT_TARGET_COMMITS = 100
DEFAULT_TARGET_PULL_REQUESTS = 100
COMMAND_TIMEOUT_SECONDS = 60


@dataclass(frozen=True)
class DeliveryCounts:
    """Raw delivery counters."""

    commits: int
    merged_pull_requests: int | None
    code_lines: int


@dataclass(frozen=True)
class DeliveryTarget:
    """Delivery goals for the current milestone."""

    commits: int = DEFAULT_TARGET_COMMITS
    pull_requests: int = DEFAULT_TARGET_PULL_REQUESTS
    code_lines: int = DEFAULT_TARGET_CODE_LINES

    def __post_init__(self) -> None:
        if self.commits < 0 or self.pull_requests < 0 or self.code_lines < 0:
            raise ValueError("delivery targets must be non-negative")


@dataclass(frozen=True)
class DeliveryMetric:
    """One metric and its progress toward a target."""

    name: str
    current: int | None
    target: int

    @property
    def known(self) -> bool:
        return self.current is not None

    @property
    def remaining(self) -> int | None:
        if self.current is None:
            return None
        return max(self.target - self.current, 0)

    @property
    def complete(self) -> bool:
        if self.current is None:
            return False
        return self.current >= self.target

    @property
    def percent(self) -> float | None:
        if self.current is None:
            return None
        if self.target <= 0:
            return 100.0
        return min(self.current / self.target * 100.0, 100.0)


@dataclass(frozen=True)
class DeliveryReport:
    """Combined delivery progress report."""

    branch: str
    metrics: tuple[DeliveryMetric, ...]

    def metric(self, name: str) -> DeliveryMetric:
        for metric in self.metrics:
            if metric.name == name:
                return metric
        raise KeyError(name)

    @property
    def complete(self) -> bool:
        return all(metric.complete for metric in self.metrics)

    @property
    def known_complete(self) -> bool:
        known = [metric for metric in self.metrics if metric.known]
        return bool(known) and all(metric.complete for metric in known)


def parse_count(value: str) -> int:
    """Parse a non-negative integer command result."""
    stripped = value.strip()
    if not stripped:
        raise ValueError("empty count")
    count = int(stripped)
    if count < 0:
        raise ValueError("count must be non-negative")
    return count


def parse_merged_pr_numbers(payload: Any) -> int:
    """Count merged PRs from ``gh pr list --json`` output."""
    if not isinstance(payload, list):
        raise ValueError("expected a JSON list of pull requests")
    numbers = set()
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError("pull request entries must be objects")
        number = item.get("number")
        if not isinstance(number, int) or number <= 0:
            raise ValueError("pull request entries must contain a positive number")
        numbers.add(number)
    return len(numbers)


def build_report(
    branch: str,
    counts: DeliveryCounts,
    target: DeliveryTarget | None = None,
) -> DeliveryReport:
    """Build a delivery report from raw counters and a target."""
    goals = target or DeliveryTarget()
    return DeliveryReport(
        branch=branch,
        metrics=(
            DeliveryMetric("commits", counts.commits, goals.commits),
            DeliveryMetric("merged PRs", counts.merged_pull_requests, goals.pull_requests),
            DeliveryMetric("code lines", counts.code_lines, goals.code_lines),
        ),
    )


def format_report(report: DeliveryReport) -> str:
    """Render a human-readable delivery report."""
    lines = [
        "NetPulse delivery report",
        "=" * 64,
        f"Branch: {report.branch}",
        "",
    ]
    for metric in report.metrics:
        if not metric.known:
            lines.append(f"{metric.name:<14} unknown (target {metric.target:,})")
            continue
        marker = "complete" if metric.complete else "in progress"
        percent = metric.percent or 0.0
        remaining = metric.remaining or 0
        lines.append(
            f"{metric.name:<14} {metric.current:>9,} / {metric.target:<9,} "
            f"{percent:6.2f}%  {marker:<11} remaining {remaining:,}"
        )
    return "\n".join(lines)


def report_to_dict(report: DeliveryReport) -> dict[str, Any]:
    """Serialize a delivery report to a JSON-friendly dictionary."""
    return {
        "branch": report.branch,
        "complete": report.complete,
        "metrics": [
            {
                "name": metric.name,
                "current": metric.current,
                "target": metric.target,
                "remaining": metric.remaining,
                "percent": None if metric.percent is None else round(metric.percent, 2),
                "complete": metric.complete,
                "known": metric.known,
            }
            for metric in report.metrics
        ],
    }


def _run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
    )


def collect_commits(repo: Path, branch: str) -> int:
    """Return the number of commits reachable from ``branch``."""
    completed = _run(["git", "rev-list", "--count", branch], repo)
    return parse_count(completed.stdout)


def collect_merged_pull_requests(repo: Path, base: str) -> int | None:
    """Return merged PR count for ``base``, or ``None`` when gh is unavailable."""
    gh = shutil.which("gh")
    if gh is None:
        return None
    command = [
        gh,
        "pr",
        "list",
        "--base",
        base,
        "--state",
        "merged",
        "--json",
        "number",
        "--limit",
        "1000",
    ]
    try:
        completed = _run(command, repo)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    try:
        return parse_merged_pr_numbers(json.loads(completed.stdout))
    except (json.JSONDecodeError, ValueError):
        return None


def collect_code_lines(repo: Path, cloc_bin: str = "cloc") -> int | None:
    """Return the cloc code-line count, or ``None`` when cloc is unavailable."""
    try:
        payload = run_cloc(repo, cloc_bin=cloc_bin)
        return parse_cloc_json(payload).total_code
    except LocReportError:
        return None


def current_branch(repo: Path) -> str:
    """Return the current git branch name."""
    completed = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo)
    return completed.stdout.strip() or "HEAD"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".", help="repository path (default: .)")
    parser.add_argument("--branch", default=None, help="branch to measure (default: current)")
    parser.add_argument("--base", default="develop", help="PR base branch (default: develop)")
    parser.add_argument("--cloc-bin", default="cloc", help="cloc executable")
    parser.add_argument("--target-commits", type=int, default=DEFAULT_TARGET_COMMITS)
    parser.add_argument("--target-prs", type=int, default=DEFAULT_TARGET_PULL_REQUESTS)
    parser.add_argument("--target-loc", type=int, default=DEFAULT_TARGET_CODE_LINES)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--fail-under", action="store_true", help="exit non-zero when incomplete")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        branch = args.branch or current_branch(repo)
        commits = collect_commits(repo, branch)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as exc:
        print(f"error: unable to read git data: {exc}", file=sys.stderr)
        return 2

    prs = collect_merged_pull_requests(repo, args.base)
    code_lines = collect_code_lines(repo, cloc_bin=args.cloc_bin)
    counts = DeliveryCounts(
        commits=commits,
        merged_pull_requests=prs,
        code_lines=code_lines or 0,
    )
    target = DeliveryTarget(
        commits=args.target_commits,
        pull_requests=args.target_prs,
        code_lines=args.target_loc,
    )
    report = build_report(branch, counts, target)

    if args.json:
        print(json.dumps(report_to_dict(report), indent=2))
    else:
        print(format_report(report))
        if code_lines is None:
            print("\nnote: cloc is unavailable; code-line progress is hidden", file=sys.stderr)
        if prs is None:
            print("note: gh is unavailable; PR progress is hidden", file=sys.stderr)

    if args.fail_under and not report.complete:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
