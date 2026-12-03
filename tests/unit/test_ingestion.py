"""Unit tests for ingestion dedupe, batching and pipelines."""

from __future__ import annotations

import pytest

from app.core.exceptions import ValidationError
from app.ingestion.batch import (
    BatchPlanner,
    chunk_evenly,
    estimate_throughput,
    exponential_backoff_cap,
    retry_plan,
    safe_parallelism,
    throughput_budget,
)
from app.ingestion.dedupe import Deduplicator, fingerprint
from app.ingestion.pipeline import (
    IngestionPipeline,
    add_metadata,
    build_default_pipeline,
    drop_when,
    normalize_fields,
    require_fields,
)


class TestDedupe:
    def test_fingerprint_is_stable(self) -> None:
        record = {"source": "snmp", "metric": "cpu", "value": 10}
        assert fingerprint(record, ("source", "metric", "value")) == fingerprint(
            dict(record), ("source", "metric", "value")
        )

    def test_duplicates_are_removed(self) -> None:
        records = [
            {"source": "snmp", "metric": "cpu", "value": 10},
            {"source": "snmp", "metric": "cpu", "value": 10},
            {"source": "snmp", "metric": "cpu", "value": 11},
        ]
        result = Deduplicator().dedupe(records)
        assert len(result.unique) == 2
        assert len(result.duplicates) == 1
        assert len(result.keys) == 2

    def test_window_and_stats(self) -> None:
        deduper = Deduplicator(window_size=2)
        for value in (1, 2, 3):
            deduper.dedupe([{"source": "s", "metric": "m", "value": value}])
        assert deduper.stats()["total_buffered"] == 2
        deduper.clear()
        assert deduper.stats()["tracked_keys"] == 0


class TestBatch:
    def test_plan_partitions_records(self) -> None:
        batches = BatchPlanner(max_size=2).plan([{"i": i} for i in range(5)])
        assert [len(batch.records) for batch in batches] == [2, 2, 1]
        assert all(batch.flushed for batch in batches)

    def test_should_flush(self) -> None:
        planner = BatchPlanner(max_size=2)
        assert planner.should_flush([1, 2], elapsed_seconds=0, interval=10)
        assert planner.should_flush([1], elapsed_seconds=11, interval=10)
        assert not planner.should_flush([1], elapsed_seconds=1, interval=10)

    def test_invalid_size(self) -> None:
        with pytest.raises(ValidationError):
            BatchPlanner(max_size=0)

    def test_retry_plan_is_deterministic(self) -> None:
        first = [item.delay_seconds for item in retry_plan(seed=3)]
        second = [item.delay_seconds for item in retry_plan(seed=3)]
        assert first == second
        assert first[0] < first[-1]
        assert all(item.attempt == index + 1 for index, item in enumerate(retry_plan()))

    def test_helpers(self) -> None:
        assert estimate_throughput(100, 2) == 50
        assert estimate_throughput(10, 0) == 0
        assert safe_parallelism(99, max_workers=4) == 4
        assert safe_parallelism(0) == 1
        assert chunk_evenly(5, 2) == [3, 2]
        assert throughput_budget(2.5, window_seconds=60) == 150
        step = retry_plan(base_delay=100, max_attempts=1)[0]
        assert exponential_backoff_cap(step, cap_seconds=30) == 30


class TestPipeline:
    def test_default_pipeline(self) -> None:
        report = build_default_pipeline().run(
            [
                {"source": "snmp", "metric": "cpu", "value": 10, "ts": "now"},
                {"source": "snmp", "value": 11},
                {"source": "snmp", "metric": "cpu"},
            ]
        )
        assert report.results[0].output_count == 2
        assert report.output[0]["measurement"] == 10
        assert report.output[0]["pipeline"] == "telemetry"
        assert report.output[0]["timestamp"] == "now"

    def test_validator_errors_are_isolated(self) -> None:
        def broken(_record: dict) -> bool:
            raise RuntimeError("bad")

        pipeline = IngestionPipeline("test").validate("broken", broken)
        report = pipeline.run([{"a": 1}, {"a": 2}])
        assert report.results[0].output_count == 0
        assert len(report.results[0].errors) == 2

    def test_transform_can_drop_records(self) -> None:
        pipeline = (
            IngestionPipeline("test")
            .transform("rename", normalize_fields({"old": "new"}))
            .transform("drop", drop_when(lambda record: record.get("skip")))
            .transform("tag", add_metadata({"source": "unit"}))
        )
        report = pipeline.run([{"old": 1}, {"old": 2, "skip": True}])
        assert report.output == [{"new": 1, "source": "unit"}]
        assert [stage.name for stage in report.results] == ["rename", "drop", "tag"]

    def test_describe(self) -> None:
        description = build_default_pipeline().describe()
        assert description["name"] == "telemetry"
        assert "required" in description["validators"]

    def test_require_fields(self) -> None:
        validator = require_fields("a", "b")
        assert validator({"a": 1, "b": 2})
        assert not validator({"a": 1})
