"""Time-series query, retention, forecasting, anomaly, and status operations.

:class:`TimeSeriesService` is the read/analysis domain layer behind the
``/api/v1/timeseries`` HTTP router. It sits on top of the existing telemetry
persistence layer (``app.db.repositories.telemetry``) and adds the Phase 5
"Time series and operations" capabilities without introducing new tables:

- **Series query & downsampling** — fetch :class:`MetricRollup` buckets for a
  metric and, when the raw bucket count exceeds a target, deterministically
  downsample into a bounded number of chart points (min-of-mins, max-of-maxes,
  sample-weighted average, max p95).
- **Metric catalog & retention** — list :class:`MetricDefinition` entries and
  read/update per-metric ``retention_days`` governance.
- **Capacity forecasting** — ordinary least-squares linear regression over a
  metric's average series with an R² goodness-of-fit and projected buckets.
- **Anomaly detection** — z-score based outlier detection over the average
  series with configurable threshold.
- **Status page** — fleet availability (from ICMP rollups) plus degraded-device
  detection against RTT/loss SLO thresholds.

The service performs no writes except retention updates and never mutates
devices, so it is safe inside serverless request handlers.
"""

from __future__ import annotations

import statistics
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError, ValidationError
from app.db.base import utcnow
from app.db.repositories.base import BaseRepository, resolve_model
from app.db.repositories.telemetry import (
    IcmpSampleRepository,
    MetricRollupRepository,
    SnmpSampleRepository,
)

_VALID_GRANULARITIES = ("1m", "5m", "15m", "1h", "1d")
_GRANULARITY_SECONDS = {"1m": 60, "5m": 300, "15m": 900, "1h": 3600, "1d": 86400}


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _rollup_point(rollup: Any) -> dict[str, Any]:
    return {
        "timestamp": getattr(rollup, "bucket_start", None),
        "min": _to_float(getattr(rollup, "min_val", 0.0)),
        "max": _to_float(getattr(rollup, "max_val", 0.0)),
        "avg": _to_float(getattr(rollup, "avg_val", 0.0)),
        "p95": getattr(rollup, "p95_val", None),
        "samples": int(getattr(rollup, "sample_count", 0) or 0),
    }


def _serialize_point(point: Mapping[str, Any]) -> dict[str, Any]:
    ts = point["timestamp"]
    return {
        "timestamp": ts.isoformat() if isinstance(ts, datetime) else ts,
        "min": round(point["min"], 3),
        "max": round(point["max"], 3),
        "avg": round(point["avg"], 3),
        "p95": round(point["p95"], 3) if point.get("p95") is not None else None,
        "samples": point["samples"],
    }


class TimeSeriesService:
    """Query, forecast, anomaly, retention, and status operations over rollups."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.rollups = MetricRollupRepository(db)
        self.snmp = SnmpSampleRepository(db)
        self.icmp = IcmpSampleRepository(db)

    # ------------------------------------------------------------------
    # Series query & downsampling
    # ------------------------------------------------------------------

    def query_series(
        self,
        org_id: str,
        *,
        metric_name: str,
        device_id: str | None = None,
        granularity: str = "5m",
        start: datetime | None = None,
        end: datetime | None = None,
        limit: int = 5000,
        target_points: int = 120,
    ) -> dict[str, Any]:
        """Return a (optionally downsampled) metric series for charting."""
        granularity = self._validate_granularity(granularity)
        if target_points < 1:
            raise ValidationError("'target_points' must be >= 1")
        rows = self.rollups.list_rollups(
            device_id=device_id,
            metric_name=metric_name,
            granularity=granularity,
            start=start,
            end=end,
            limit=limit,
            org_id=org_id,
        )
        raw_points = [_rollup_point(r) for r in rows]
        points = self._downsample(raw_points, target_points)
        return {
            "metric_name": metric_name,
            "device_id": device_id,
            "granularity": granularity,
            "bucket_count": len(raw_points),
            "point_count": len(points),
            "points": [_serialize_point(p) for p in points],
            "start": start.isoformat() if start else None,
            "end": end.isoformat() if end else None,
        }

    @staticmethod
    def _validate_granularity(granularity: str) -> str:
        normalized = str(granularity or "5m").lower()
        if normalized not in _VALID_GRANULARITIES:
            raise ValidationError(
                f"Invalid granularity '{granularity}'. Expected one of {list(_VALID_GRANULARITIES)}."
            )
        return normalized

    @staticmethod
    def _downsample(
        points: Sequence[Mapping[str, Any]], target_points: int
    ) -> list[dict[str, Any]]:
        """Downsample ``points`` to at most ``target_points`` aggregated buckets."""
        if len(points) <= target_points:
            return [dict(p) for p in points]
        bucket_size = (len(points) + target_points - 1) // target_points
        out: list[dict[str, Any]] = []
        for i in range(0, len(points), bucket_size):
            chunk = points[i : i + bucket_size]
            total_samples = sum(p["samples"] for p in chunk) or len(chunk)
            weighted_avg = (
                sum(p["avg"] * (p["samples"] or 1) for p in chunk) / total_samples
                if total_samples
                else sum(p["avg"] for p in chunk) / len(chunk)
            )
            p95_values = [p["p95"] for p in chunk if p.get("p95") is not None]
            out.append(
                {
                    "timestamp": chunk[0]["timestamp"],
                    "min": min(p["min"] for p in chunk),
                    "max": max(p["max"] for p in chunk),
                    "avg": weighted_avg,
                    "p95": max(p95_values) if p95_values else None,
                    "samples": sum(p["samples"] for p in chunk),
                }
            )
        return out

    # ------------------------------------------------------------------
    # Metric catalog & retention
    # ------------------------------------------------------------------

    def list_metrics(self, org_id: str, *, category: str | None = None) -> list[dict[str, Any]]:
        defs = self.snmp.list_definitions(category=category, org_id=org_id)
        return [self._definition_to_dict(d) for d in defs]

    @staticmethod
    def _definition_to_dict(defn: Any) -> dict[str, Any]:
        return {
            "id": defn.id,
            "name": defn.name,
            "category": getattr(defn, "category", None),
            "unit": getattr(defn, "unit", None),
            "description": getattr(defn, "description", None),
            "aggregation_default": getattr(defn, "aggregation_default", "avg"),
            "retention_days": int(getattr(defn, "retention_days", 30) or 30),
            "is_counter": bool(getattr(defn, "is_counter", False)),
        }

    def _definition_repo(self, org_id: str) -> BaseRepository[Any]:
        return BaseRepository(
            self.db,
            model=resolve_model("app.models.telemetry", "MetricDefinition"),
            org_id=org_id,
        )

    def get_retention(self, org_id: str, metric_name: str) -> dict[str, Any]:
        repo = self._definition_repo(org_id)
        matches = repo.list(filters={"name": metric_name}, limit=1, org_id=org_id)
        if not matches:
            raise NotFoundError(f"Metric definition '{metric_name}' not found")
        return self._definition_to_dict(matches[0])

    def set_retention(
        self, org_id: str, metric_name: str, retention_days: int
    ) -> dict[str, Any]:
        if retention_days < 1 or retention_days > 3650:
            raise ValidationError("'retention_days' must be between 1 and 3650")
        repo = self._definition_repo(org_id)
        matches = repo.list(filters={"name": metric_name}, limit=1, org_id=org_id)
        if not matches:
            raise NotFoundError(f"Metric definition '{metric_name}' not found")
        updated = repo.update(
            matches[0].id, {"retention_days": retention_days}, org_id=org_id
        )
        return self._definition_to_dict(updated)

    def purge_expired(
        self, org_id: str, *, granularity: str = "1d", retention_days: int | None = None
    ) -> dict[str, Any]:
        """Purge rollup buckets older than the retention window for a granularity."""
        granularity = self._validate_granularity(granularity)
        days = retention_days if retention_days is not None else 30
        if days < 1:
            raise ValidationError("'retention_days' must be >= 1")
        cutoff = utcnow() - timedelta(days=days)
        removed = self.rollups.purge_by_granularity(
            granularity, cutoff, org_id=org_id, flush=False
        )
        return {
            "granularity": granularity,
            "cutoff": cutoff.isoformat(),
            "retention_days": days,
            "removed": removed,
        }

    # ------------------------------------------------------------------
    # Forecasting & anomalies
    # ------------------------------------------------------------------

    def forecast(
        self,
        org_id: str,
        *,
        metric_name: str,
        device_id: str | None = None,
        granularity: str = "5m",
        horizon: int = 6,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> dict[str, Any]:
        """Project a metric forward using least-squares linear regression."""
        granularity = self._validate_granularity(granularity)
        if horizon < 1 or horizon > 500:
            raise ValidationError("'horizon' must be between 1 and 500")
        rows = self.rollups.list_rollups(
            device_id=device_id,
            metric_name=metric_name,
            granularity=granularity,
            start=start,
            end=end,
            limit=5000,
            org_id=org_id,
        )
        series = [_to_float(getattr(r, "avg_val", 0.0)) for r in rows]
        timestamps = [getattr(r, "bucket_start", None) for r in rows]
        if len(series) < 2:
            raise ValidationError("Forecast requires at least two data points")

        n = len(series)
        xs = list(range(n))
        mean_x = sum(xs) / n
        mean_y = sum(series) / n
        denom = sum((x - mean_x) ** 2 for x in xs) or 1.0
        slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, series)) / denom
        intercept = mean_y - slope * mean_x
        ss_tot = sum((y - mean_y) ** 2 for y in series) or 1.0
        ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, series))
        r_squared = max(0.0, min(1.0, 1.0 - ss_res / ss_tot))

        step_seconds = _GRANULARITY_SECONDS[granularity]
        last_ts = timestamps[-1] if timestamps else utcnow()
        projected: list[dict[str, Any]] = []
        for h in range(1, horizon + 1):
            projected.append(
                {
                    "offset": h,
                    "timestamp": (last_ts + timedelta(seconds=step_seconds * h)).isoformat()
                    if isinstance(last_ts, datetime)
                    else None,
                    "value": round(slope * (n - 1 + h) + intercept, 3),
                }
            )
        trend = "increasing" if slope > 0 else "decreasing" if slope < 0 else "flat"
        return {
            "metric_name": metric_name,
            "device_id": device_id,
            "granularity": granularity,
            "data_points": n,
            "slope_per_bucket": round(slope, 4),
            "intercept": round(intercept, 4),
            "r_squared": round(r_squared, 4),
            "trend": trend,
            "projected": projected,
        }

    def detect_anomalies(
        self,
        org_id: str,
        *,
        metric_name: str,
        device_id: str | None = None,
        granularity: str = "5m",
        z_threshold: float = 3.0,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> dict[str, Any]:
        """Flag z-score outliers in a metric's average series."""
        granularity = self._validate_granularity(granularity)
        if z_threshold <= 0:
            raise ValidationError("'z_threshold' must be > 0")
        rows = self.rollups.list_rollups(
            device_id=device_id,
            metric_name=metric_name,
            granularity=granularity,
            start=start,
            end=end,
            limit=5000,
            org_id=org_id,
        )
        points = [_rollup_point(r) for r in rows]
        values = [p["avg"] for p in points]
        if len(values) < 3:
            return {
                "metric_name": metric_name,
                "device_id": device_id,
                "granularity": granularity,
                "mean": round(statistics.fmean(values), 3) if values else None,
                "stddev": 0.0,
                "anomaly_count": 0,
                "anomalies": [],
            }
        mean = statistics.fmean(values)
        stddev = statistics.pstdev(values)
        anomalies: list[dict[str, Any]] = []
        if stddev > 0:
            for point in points:
                z = (point["avg"] - mean) / stddev
                if abs(z) >= z_threshold:
                    anomalies.append(
                        {
                            "timestamp": point["timestamp"].isoformat()
                            if isinstance(point["timestamp"], datetime)
                            else point["timestamp"],
                            "value": round(point["avg"], 3),
                            "z_score": round(z, 3),
                            "direction": "high" if z > 0 else "low",
                        }
                    )
        return {
            "metric_name": metric_name,
            "device_id": device_id,
            "granularity": granularity,
            "mean": round(mean, 3),
            "stddev": round(stddev, 3),
            "z_threshold": z_threshold,
            "anomaly_count": len(anomalies),
            "anomalies": anomalies,
        }

    # ------------------------------------------------------------------
    # Status page
    # ------------------------------------------------------------------

    def status_page(
        self,
        org_id: str,
        *,
        device_ids: Sequence[str] | None = None,
        rtt_threshold_ms: float = 100.0,
        loss_threshold_pct: float = 5.0,
    ) -> dict[str, Any]:
        """Compute a fleet availability status page from ICMP telemetry."""
        degraded = self.icmp.list_degraded_devices(
            rtt_threshold_ms=rtt_threshold_ms,
            loss_threshold_pct=loss_threshold_pct,
            org_id=org_id,
        )
        per_device: list[dict[str, Any]] = []
        for device_id in device_ids or []:
            per_device.append(self.icmp.availability_summary(device_id, org_id=org_id))

        availabilities = [
            d["availability_pct"]
            for d in per_device
            if d.get("availability_pct") is not None
        ]
        overall = round(sum(availabilities) / len(availabilities), 3) if availabilities else None
        if overall is None:
            state = "unknown"
        elif overall >= 99.9:
            state = "operational"
        elif overall >= 99.0:
            state = "degraded"
        else:
            state = "outage"
        return {
            "state": state,
            "overall_availability_pct": overall,
            "devices_checked": len(per_device),
            "degraded_device_count": len(degraded),
            "degraded_devices": degraded,
            "devices": per_device,
            "thresholds": {
                "rtt_ms": rtt_threshold_ms,
                "loss_pct": loss_threshold_pct,
            },
            "generated_at": utcnow().isoformat(),
        }


__all__ = ["TimeSeriesService"]