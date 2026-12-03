"""Time-series query, retention, forecasting, anomaly, and status API (v1).

Exposes :class:`~app.timeseries.timeseries_service.TimeSeriesService` over HTTP:

- ``/series`` — query (and optionally downsample) a metric rollup series.
- ``/metrics`` — list the metric catalog and read/update retention governance.
- ``/metrics/{name}/retention`` — get or set per-metric retention days.
- ``/retention/purge`` — purge expired rollup buckets for a granularity.
- ``/forecast`` — least-squares capacity forecast with R² and projected buckets.
- ``/anomalies`` — z-score anomaly detection over a metric series.
- ``/status`` — fleet availability status page from ICMP telemetry.

All endpoints are read-only except retention updates and purges, which commit.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_db_session, require_permission
from app.core.security import Permission
from app.schemas.common import BaseSchema
from app.timeseries.timeseries_service import TimeSeriesService

router = APIRouter(prefix="/timeseries", tags=["Time Series & Operations"])

QueryAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_QUERY))
]
ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_READ))
]
RetentionAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_MANAGE_RETENTION))
]


def _service(db: Session) -> TimeSeriesService:
    return TimeSeriesService(db)


class RetentionUpdate(BaseSchema):
    """Body for updating a metric's retention window."""

    retention_days: int


class PurgeRequest(BaseSchema):
    """Body for purging expired rollup buckets."""

    granularity: str = "1d"
    retention_days: int | None = None


# ---------------------------------------------------------------------------
# Series query
# ---------------------------------------------------------------------------


@router.get("/series", summary="Query a metric rollup series (optionally downsampled)")
def query_series(
    auth: QueryAuth,
    db: Session = Depends(get_db_session),
    metric_name: str = Query(...),
    device_id: str | None = Query(default=None),
    granularity: str = Query(default="5m"),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=20000),
    target_points: int = Query(default=120, ge=1, le=2000),
) -> dict[str, Any]:
    return _service(db).query_series(
        auth.org_id,
        metric_name=metric_name,
        device_id=device_id,
        granularity=granularity,
        start=start,
        end=end,
        limit=limit,
        target_points=target_points,
    )


# ---------------------------------------------------------------------------
# Metric catalog & retention
# ---------------------------------------------------------------------------


@router.get("/metrics", summary="List the metric catalog with retention governance")
def list_metrics(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    category: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return _service(db).list_metrics(auth.org_id, category=category)


@router.get("/metrics/{metric_name}/retention", summary="Get a metric's retention policy")
def get_retention(
    metric_name: str,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    return _service(db).get_retention(auth.org_id, metric_name)


@router.put(
    "/metrics/{metric_name}/retention",
    summary="Update a metric's retention window",
)
def set_retention(
    metric_name: str,
    payload: RetentionUpdate,
    auth: RetentionAuth,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    result = _service(db).set_retention(
        auth.org_id, metric_name, payload.retention_days
    )
    db.commit()
    return result


@router.post(
    "/retention/purge",
    summary="Purge expired rollup buckets for a granularity",
)
def purge_expired(
    payload: PurgeRequest,
    auth: RetentionAuth,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    result = _service(db).purge_expired(
        auth.org_id,
        granularity=payload.granularity,
        retention_days=payload.retention_days,
    )
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Forecasting & anomalies
# ---------------------------------------------------------------------------


@router.get("/forecast", summary="Least-squares capacity forecast for a metric")
def forecast(
    auth: QueryAuth,
    db: Session = Depends(get_db_session),
    metric_name: str = Query(...),
    device_id: str | None = Query(default=None),
    granularity: str = Query(default="5m"),
    horizon: int = Query(default=6, ge=1, le=500),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
) -> dict[str, Any]:
    return _service(db).forecast(
        auth.org_id,
        metric_name=metric_name,
        device_id=device_id,
        granularity=granularity,
        horizon=horizon,
        start=start,
        end=end,
    )


@router.get("/anomalies", summary="Z-score anomaly detection over a metric series")
def detect_anomalies(
    auth: QueryAuth,
    db: Session = Depends(get_db_session),
    metric_name: str = Query(...),
    device_id: str | None = Query(default=None),
    granularity: str = Query(default="5m"),
    z_threshold: float = Query(default=3.0, gt=0.0, le=20.0),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
) -> dict[str, Any]:
    return _service(db).detect_anomalies(
        auth.org_id,
        metric_name=metric_name,
        device_id=device_id,
        granularity=granularity,
        z_threshold=z_threshold,
        start=start,
        end=end,
    )


# ---------------------------------------------------------------------------
# Status page
# ---------------------------------------------------------------------------


@router.get("/status", summary="Fleet availability status page from ICMP telemetry")
def status_page(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    device_id: str | None = Query(default=None),
    rtt_threshold_ms: float = Query(default=100.0, gt=0.0),
    loss_threshold_pct: float = Query(default=5.0, ge=0.0, le=100.0),
) -> dict[str, Any]:
    device_ids = [device_id] if device_id else None
    return _service(db).status_page(
        auth.org_id,
        device_ids=device_ids,
        rtt_threshold_ms=rtt_threshold_ms,
        loss_threshold_pct=loss_threshold_pct,
    )


__all__ = ["router"]