"""Ingestion pipeline simulation API (v1)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.core.security import Permission
from app.ingestion.batch import BatchPlanner, chunk_evenly, retry_plan, throughput_budget
from app.ingestion.dedupe import Deduplicator
from app.ingestion.pipeline import build_default_pipeline
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/ingestion", tags=["Ingestion Pipelines"])

ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_WRITE))
]


class RecordRequest(BaseSchema):
    records: list[dict[str, Any]] = Field(default_factory=list)
    fields: list[str] = Field(default_factory=lambda: ["source", "metric", "value"])


class BatchRequest(BaseSchema):
    records: list[dict[str, Any]] = Field(default_factory=list)
    max_size: int = Field(default=100, ge=1, le=10_000)


class RetryRequest(BaseSchema):
    max_attempts: int = Field(default=4, ge=1, le=10)
    base_delay: float = Field(default=0.25, gt=0)
    seed: int = 7


@router.post("/dedupe")
def dedupe(_auth: ReadAuth, payload: RecordRequest) -> dict[str, Any]:
    return Deduplicator().dedupe(payload.records, fields=payload.fields).to_dict()


@router.post("/pipeline")
def pipeline(_auth: ReadAuth, payload: RecordRequest) -> dict[str, Any]:
    return build_default_pipeline().run(payload.records).to_dict()


@router.post("/batch")
def batch(_auth: ReadAuth, payload: BatchRequest) -> list[dict[str, Any]]:
    return [item.to_dict() for item in BatchPlanner(max_size=payload.max_size).plan(payload.records)]


@router.post("/retry-plan")
def retries(_auth: ReadAuth, payload: RetryRequest) -> list[dict[str, Any]]:
    return [
        item.to_dict()
        for item in retry_plan(max_attempts=payload.max_attempts, base_delay=payload.base_delay, seed=payload.seed)
    ]


@router.get("/budget")
def budget(_auth: ReadAuth, rate_per_second: float, window_seconds: int = 60) -> dict[str, Any]:
    return {
        "budget": throughput_budget(rate_per_second, window_seconds=window_seconds),
        "chunks": chunk_evenly(throughput_budget(rate_per_second, window_seconds=window_seconds), 4),
    }
