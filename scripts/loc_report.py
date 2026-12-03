#!/usr/bin/env python3
"""Report authored source-code lines using the canonical ``cloc`` metric.

The repository target is measured with::

    cloc . --exclude-dir=node_modules,dist,build,.next,.git,coverage,vendor

This script wraps that command, parses its JSON output, and reports progress
toward the delivery target. ``cloc`` must be installed (for example
``apt install cloc``) when running against a real checkout. The parsing and
formatting functions are pure so they can be tested without the binary.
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

DEFAULT_TARGET_CODE_LINES = 200_000
CLOC_EXCLUDE_DIRS = "node_modules,dist,build,.next,.git,coverage,vendor"
CLOC_TIMEOUT_SECONDS = 300


class LocReportError(RuntimeError):
    """Raised when a LOC report cannot be produced."""


@dataclass(frozen=True)
class LanguageStat:
    """Code statistics for one language."""

    language: str
    files: int
    blank: int
    comment: int
    code: int

    @property
    def total_lines(self) -> int:
        return self.blank + self.comment + self.code


@dataclass(frozen=True)
class LocReport:
    """Parsed ``cloc`` output for a repository."""

    languages: tuple[LanguageStat, ...]
    total_files: int
    total_blank: int
    total_comment: int
    total_code: int

    @property
    def total_lines(self) -> int:
        return self.total_blank + self.total_comment + self.total_code

    def code_share(self, language: str) -> float:
        """Return the share of code lines owned by ``language`` (0.0-1.0)."""
        if self.total_code <= 0:
            return 0.0
        for stat in self.languages:
            if stat.language == language:
                return stat.code / self.total_code
        return 0.0


@dataclass(frozen=True)
class LocProgress:
    """Progress toward a target code-line count."""

    current: int
    target: int

    @property
    def remaining(self) -> int:
        return max(self.target - self.current, 0)

    @property
    def complete(self) -> bool:
        return self.current >= self.target

    @property
    def percent(self) -> float:
        if self.target <= 0:
            return 100.0
        return min(self.current / self.target * 100.0, 100.0)

    @property
    def ratio(self) -> float:
        if self.target <= 0:
            return 1.0
        return self.current / self.target


def parse_cloc_json(payload: Any) -> LocReport:
    """Parse ``cloc --json`` output into a :class:`LocReport`.

    ``cloc`` places a ``header`` object and a ``SUM`` object alongside one
    object per language. The parser tolerates numeric values encoded as strings
    because cloc's JSON encoder has changed across releases.
    """
    if not isinstance(payload, dict):
        raise LocReportError("cloc JSON payload must be an object")

    languages: list[LanguageStat] = []
    for name, raw in payload.items():
        if name in {"header", "SUM"} or not isinstance(raw, dict):
            continue
        try:
            stat = LanguageStat(
                language=str(name),
                files=int(raw.get("nFiles", 0)),
                blank=int(raw.get("blank", 0)),
                comment=int(raw.get("comment", 0)),
                code=int(raw.get("code", 0)),
            )
        except (TypeError, ValueError) as exc:
            raise LocReportError(f"invalid cloc stats for {name!r}: {exc}") from exc
        languages.append(stat)

    languages.sort(key=lambda item: (-item.code, item.language))

    summary = payload.get("SUM")
    if not isinstance(summary, dict):
        summary = {}
    total_code = int(summary.get("code", sum(item.code for item in languages)))
    total_blank = int(summary.get("blank", sum(item.blank for item in languages)))
    total_comment = int(summary.get("comment", sum(item.comment for item in languages)))
    total_files = int(summary.get("nFiles", sum(item.files for item in languages)))

    return LocReport(
        languages=tuple(languages),
        total_files=total_files,
        total_blank=total_blank,
        total_comment=total_comment,
        total_code=total_code,
    )


def build_progress(report: LocReport, target: int = DEFAULT_TARGET_CODE_LINES) -> LocProgress:
    """Return delivery progress for a parsed report."""
    if target < 0:
        raise ValueError("target must be non-negative")
    return LocProgress(current=report.total_code, target=target)


def run_cloc(root: Path, cloc_bin: str = "cloc") -> dict[str, Any]:
    """Run ``cloc`` against ``root`` and return its JSON payload."""
    executable = shutil.which(cloc_bin)
    if executable is None:
        raise LocReportError(
            "cloc is not installed. Install it with 'apt install cloc' or "
            "'brew install cloc', or pass --cloc-bin."
        )
    if not root.is_dir():
        raise LocReportError(f"repository root does not exist: {root}")

    command = [
        executable,
        str(root),
        f"--exclude-dir={CLOC_EXCLUDE_DIRS}",
        "--json",
        "--quiet",
    ]
    try:
        completed = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=CLOC_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise LocReportError(f"cloc timed out after {CLOC_TIMEOUT_SECONDS}s") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise LocReportError(f"cloc failed: {detail or exc.returncode}") from exc

    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise LocReportError(f"cloc produced invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise LocReportError("cloc produced a non-object JSON payload")
    return payload


def format_report(report: LocReport, progress: LocProgress) -> str:
    """Render a human-readable LOC report."""
    lines: list[str] = []
    lines.append("NetPulse source-line report (cloc)")
    lines.append("=" * 64)
    lines.append(f"Files              : {report.total_files:,}")
    lines.append(f"Blank lines        : {report.total_blank:,}")
    lines.append(f"Comment lines      : {report.total_comment:,}")
    lines.append(f"Code lines         : {report.total_code:,}")
    lines.append(f"Total lines        : {report.total_lines:,}")
    lines.append("")
    lines.append(f"Target             : {progress.target:,}")
    lines.append(f"Remaining          : {progress.remaining:,}")
    lines.append(f"Progress           : {progress.percent:6.2f}%")
    lines.append("")
    lines.append("By language:")
    for stat in report.languages:
        share = (stat.code / report.total_code * 100.0) if report.total_code else 0.0
        lines.append(
            f"  {stat.language:<24} {stat.files:6,d} files "
            f"{stat.code:10,d} code {share:6.2f}%"
        )
    return "\n".join(lines)


def report_to_dict(report: LocReport, progress: LocProgress) -> dict[str, Any]:
    """Serialize a report and progress to a JSON-friendly dictionary."""
    return {
        "total_files": report.total_files,
        "total_blank": report.total_blank,
        "total_comment": report.total_comment,
        "total_code": report.total_code,
        "total_lines": report.total_lines,
        "by_language": [
            {
                "language": stat.language,
                "files": stat.files,
                "blank": stat.blank,
                "comment": stat.comment,
                "code": stat.code,
            }
            for stat in report.languages
        ],
        "target": progress.target,
        "remaining": progress.remaining,
        "percent": round(progress.percent, 2),
        "complete": progress.complete,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root (default: .)")
    parser.add_argument(
        "--target",
        type=int,
        default=DEFAULT_TARGET_CODE_LINES,
        help=f"target code lines (default: {DEFAULT_TARGET_CODE_LINES:,})",
    )
    parser.add_argument("--cloc-bin", default="cloc", help="cloc executable name or path")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--fail-under",
        type=int,
        default=None,
        help="exit non-zero when code lines are below this value",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        payload = run_cloc(Path(args.root).resolve(), cloc_bin=args.cloc_bin)
        report = parse_cloc_json(payload)
        progress = build_progress(report, target=args.target)
    except LocReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report_to_dict(report, progress), indent=2))
    else:
        print(format_report(report, progress))

    if args.fail_under is not None and report.total_code < args.fail_under:
        print(
            f"error: {report.total_code:,} code lines is below --fail-under "
            f"{args.fail_under:,}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
