"""Stage-based ingestion pipelines with validation, transforms and sinks."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions import ValidationError


@dataclass(frozen=True, slots=True)
class StageResult:
    """Outcome of applying one pipeline stage."""

    name: str
    input_count: int
    output_count: int
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "input_count": self.input_count,
            "output_count": self.output_count,
            "errors": list(self.errors),
        }


@dataclass(slots=True)
class PipelineReport:
    """Aggregate telemetry for one pipeline execution."""

    results: list[StageResult] = field(default_factory=list)
    output: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stages": [item.to_dict() for item in self.results],
            "output_count": len(self.output),
            "output": self.output,
        }


Transform = Callable[[dict[str, Any]], dict[str, Any] | None]
Validator = Callable[[dict[str, Any]], bool]

_VALIDATOR_ERROR = "record rejected by validator"


class IngestionPipeline:
    """Compose validators and transforms into a deterministic pipeline."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._validators: list[tuple[str, Validator]] = []
        self._transforms: list[tuple[str, Transform]] = []

    def validate(self, name: str, predicate: Validator) -> "IngestionPipeline":
        self._validators.append((name, predicate))
        return self

    def transform(self, name: str, fn: Transform) -> "IngestionPipeline":
        self._transforms.append((name, fn))
        return self

    def run(self, records: Sequence[Mapping[str, Any]]) -> PipelineReport:
        report = PipelineReport()
        current = [dict(record) for record in records]

        for name, predicate in self._validators:
            accepted: list[dict[str, Any]] = []
            errors: list[str] = []
            for record in current:
                try:
                    if predicate(record):
                        accepted.append(record)
                    else:
                        errors.append(_VALIDATOR_ERROR)
                except Exception as exc:
                    errors.append(str(exc))
            report.results.append(
                StageResult(name, len(current), len(accepted), tuple(errors))
            )
            current = accepted

        for name, fn in self._transforms:
            transformed: list[dict[str, Any]] = []
            errors = []
            for record in current:
                try:
                    result = fn(record)
                    if result is not None:
                        transformed.append(result)
                    else:
                        errors.append("transform dropped record")
                except Exception as exc:
                    errors.append(str(exc))
            report.results.append(
                StageResult(name, len(current), len(transformed), tuple(errors))
            )
            current = transformed

        report.output = current
        return report

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "validators": [name for name, _ in self._validators],
            "transforms": [name for name, _ in self._transforms],
        }


def require_fields(*fields: str) -> Validator:
    """Build a validator that requires non-empty values for named fields."""

    def validate(record: Mapping[str, Any]) -> bool:
        return all(record.get(field) not in (None, "") for field in fields)

    return validate


def normalize_fields(mapping: Mapping[str, str]) -> Transform:
    """Build a transform that renames fields according to ``mapping``."""

    def transform(record: dict[str, Any]) -> dict[str, Any]:
        output = dict(record)
        for source, target in mapping.items():
            if source in output:
                output[target] = output.pop(source)
        return output

    return transform


def add_metadata(values: Mapping[str, Any]) -> Transform:
    """Build a transform that adds constant metadata to each record."""

    def transform(record: dict[str, Any]) -> dict[str, Any]:
        return {**record, **values}

    return transform


def drop_when(predicate: Validator) -> Transform:
    """Build a transform that drops records matching ``predicate``."""

    def transform(record: dict[str, Any]) -> dict[str, Any] | None:
        return None if predicate(record) else record

    return transform


def build_default_pipeline() -> IngestionPipeline:
    """Return a reusable telemetry ingestion pipeline."""
    return (
        IngestionPipeline("telemetry")
        .validate("required", require_fields("source", "metric"))
        .transform("normalize", normalize_fields({"value": "measurement", "ts": "timestamp"}))
        .transform("tag", add_metadata({"pipeline": "telemetry"}))
        .transform("drop-empty", drop_when(lambda record: record.get("measurement") is None))
    )
