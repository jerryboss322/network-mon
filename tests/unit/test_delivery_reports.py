"""Tests for the LOC and delivery reporting scripts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts import delivery_report, loc_report
from scripts.delivery_report import (
    DeliveryCounts,
    DeliveryTarget,
    build_report,
    format_report,
    parse_count,
    parse_merged_pr_numbers,
    report_to_dict,
)
from scripts.loc_report import (
    LocProgress,
    LocReportError,
    build_progress,
    format_report as format_loc_report,
    parse_cloc_json,
    report_to_dict as loc_report_to_dict,
)

SAMPLE_CLOC = {
    "header": {"cloc_url": "github.com/AlDanial/cloc"},
    "Python": {"nFiles": 10, "blank": 100, "comment": 50, "code": 900},
    "TypeScript": {"nFiles": 5, "blank": 20, "comment": 10, "code": 400},
    "SUM": {"nFiles": 15, "blank": 120, "comment": 60, "code": 1300},
}


def test_parse_cloc_json_reads_languages_and_summary() -> None:
    report = parse_cloc_json(SAMPLE_CLOC)

    assert report.total_files == 15
    assert report.total_blank == 120
    assert report.total_comment == 60
    assert report.total_code == 1300
    assert report.total_lines == 1480
    assert [item.language for item in report.languages] == ["Python", "TypeScript"]
    assert report.code_share("Python") == pytest.approx(900 / 1300)
    assert report.code_share("Rust") == 0.0


def test_parse_cloc_json_accepts_string_numbers_and_missing_sum() -> None:
    payload = {
        "Python": {"nFiles": "2", "blank": "3", "comment": "4", "code": "5"},
    }

    report = parse_cloc_json(payload)

    assert report.total_files == 2
    assert report.total_code == 5
    assert report.total_blank == 3
    assert report.total_comment == 4


def test_parse_cloc_json_rejects_bad_payloads() -> None:
    with pytest.raises(LocReportError):
        parse_cloc_json([])
    with pytest.raises(LocReportError):
        parse_cloc_json({"Python": {"code": "not-a-number"}})


def test_progress_math_and_clamping() -> None:
    report = parse_cloc_json(SAMPLE_CLOC)
    progress = build_progress(report, target=2000)

    assert progress.current == 1300
    assert progress.remaining == 700
    assert progress.percent == pytest.approx(65.0)
    assert progress.complete is False

    complete = build_progress(report, target=1000)
    assert complete.percent == 100.0
    assert complete.complete is True
    assert complete.remaining == 0

    zero = LocProgress(current=10, target=0)
    assert zero.percent == 100.0
    assert zero.ratio == 1.0

    with pytest.raises(ValueError):
        build_progress(report, target=-1)


def test_loc_formatting_and_serialization() -> None:
    report = parse_cloc_json(SAMPLE_CLOC)
    progress = build_progress(report, target=2000)

    text = format_loc_report(report, progress)
    assert "NetPulse source-line report" in text
    assert "1,300" in text
    assert "65.00%" in text
    assert "Python" in text

    payload = loc_report_to_dict(report, progress)
    assert json.loads(json.dumps(payload))["total_code"] == 1300
    assert payload["remaining"] == 700
    assert payload["complete"] is False
    assert payload["by_language"][0]["language"] == "Python"


def test_run_cloc_reports_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loc_report.shutil, "which", lambda _: None)

    with pytest.raises(LocReportError, match="not installed"):
        loc_report.run_cloc(Path("."))


def test_run_cloc_reports_missing_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loc_report.shutil, "which", lambda _: "/usr/bin/cloc")

    with pytest.raises(LocReportError, match="does not exist"):
        loc_report.run_cloc(Path("/definitely/not/a/repo"))


def test_loc_main_emits_json_and_honors_fail_under(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(loc_report, "run_cloc", lambda *args, **kwargs: SAMPLE_CLOC)

    exit_code = loc_report.main(["--json", "--target", "2000", "--fail-under", "2000"])
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert payload["total_code"] == 1300
    assert payload["percent"] == 65.0


def test_loc_main_handles_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> dict:
        raise LocReportError("boom")

    monkeypatch.setattr(loc_report, "run_cloc", fail)

    assert loc_report.main([]) == 2
    assert "boom" in capsys.readouterr().err


def test_parse_count_and_pr_numbers() -> None:
    assert parse_count(" 42\n") == 42
    with pytest.raises(ValueError):
        parse_count("")
    with pytest.raises(ValueError):
        parse_count("-1")

    assert parse_merged_pr_numbers([{"number": 3}, {"number": 3}, {"number": 9}]) == 2
    with pytest.raises(ValueError):
        parse_merged_pr_numbers({"number": 3})
    with pytest.raises(ValueError):
        parse_merged_pr_numbers([{"number": 0}])
    with pytest.raises(ValueError):
        parse_merged_pr_numbers([{"number": "3"}])


def test_build_and_format_delivery_report() -> None:
    counts = DeliveryCounts(commits=40, merged_pull_requests=12, code_lines=65_000)
    report = build_report(
        "develop",
        counts,
        DeliveryTarget(commits=100, pull_requests=100, code_lines=200_000),
    )

    assert report.complete is False
    assert report.known_complete is False
    assert report.metric("commits").remaining == 60
    assert report.metric("merged PRs").percent == pytest.approx(12.0)
    assert report.metric("code lines").complete is False

    text = format_report(report)
    assert "NetPulse delivery report" in text
    assert "develop" in text
    assert "40" in text
    assert "65,000" in text

    payload = report_to_dict(report)
    assert payload["complete"] is False
    assert payload["metrics"][1]["name"] == "merged PRs"


def test_delivery_report_with_unknown_pr_count() -> None:
    counts = DeliveryCounts(commits=5, merged_pull_requests=None, code_lines=10)
    report = build_report("feature", counts, DeliveryTarget(commits=1, pull_requests=1, code_lines=1))

    assert report.complete is False
    assert report.known_complete is True
    assert report.metric("merged PRs").known is False
    assert "unknown" in format_report(report)
    assert report_to_dict(report)["metrics"][1]["known"] is False


def test_delivery_target_rejects_negative_values() -> None:
    with pytest.raises(ValueError):
        DeliveryTarget(commits=-1)


def test_delivery_main_with_injected_collectors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(delivery_report, "collect_commits", lambda *args: 150)
    monkeypatch.setattr(delivery_report, "collect_merged_pull_requests", lambda *args: 120)
    monkeypatch.setattr(delivery_report, "collect_code_lines", lambda *args, **kwargs: 210_000)

    exit_code = delivery_report.main(["--branch", "develop", "--fail-under"])
    text_output = capsys.readouterr().out

    json_exit_code = delivery_report.main(
        [
            "--branch",
            "develop",
            "--json",
            "--target-commits",
            "100",
            "--target-prs",
            "100",
            "--target-loc",
            "200000",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert json_exit_code == 0
    assert "NetPulse delivery report" in text_output
    assert payload["complete"] is True
