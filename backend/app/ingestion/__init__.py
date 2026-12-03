"""Ingestion pipeline, batching and deduplication package."""

from app.ingestion.batch import (
    Batch,
    BatchPlanner,
    RetryStep,
    chunk_evenly,
    estimate_throughput,
    exponential_backoff_cap,
    retry_plan,
    safe_parallelism,
    throughput_budget,
)
from app.ingestion.dedupe import DedupeResult, Deduplicator, fingerprint
from app.ingestion.pipeline import (
    IngestionPipeline,
    PipelineReport,
    StageResult,
    add_metadata,
    build_default_pipeline,
    drop_when,
    normalize_fields,
    require_fields,
)

__all__ = [
    "Batch",
    "BatchPlanner",
    "DedupeResult",
    "Deduplicator",
    "IngestionPipeline",
    "PipelineReport",
    "RetryStep",
    "StageResult",
    "add_metadata",
    "build_default_pipeline",
    "chunk_evenly",
    "drop_when",
    "estimate_throughput",
    "exponential_backoff_cap",
    "fingerprint",
    "normalize_fields",
    "require_fields",
    "retry_plan",
    "safe_parallelism",
    "throughput_budget",
]
