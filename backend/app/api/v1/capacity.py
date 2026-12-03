"""Capacity planning and configuration governance API (v1)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.capacity.planning import (
    CapacityPoint,
    GrowthModel,
    Scenario,
    apply_scenarios,
    project_capacity,
    recommendation,
)
from app.capacity.templates import (
    builtin_templates,
    compare_config,
    build_remediation,
)
from app.core.security import Permission
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/capacity", tags=["Capacity & Configuration"])

ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_QUERY))
]
ConfigAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.CONFIG_BACKUP_READ))
]


class ForecastRequest(BaseSchema):
    points: list[CapacityPoint] = Field(min_length=2)
    horizon: int = Field(default=12, ge=1, le=260)
    model: GrowthModel = GrowthModel.LINEAR
    threshold: float = Field(default=100.0, gt=0)


class WhatIfRequest(BaseSchema):
    values: list[float] = Field(default_factory=list)
    scenarios: list[dict[str, Any]] = Field(default_factory=list)


class ConfigRenderRequest(BaseSchema):
    key: str
    context: dict[str, Any] = Field(default_factory=dict)


class DriftRequest(BaseSchema):
    actual: dict[str, Any] = Field(default_factory=dict)
    desired: dict[str, Any] = Field(default_factory=dict)
    apply: bool = True


@router.post("/forecast")
def forecast(_auth: ReadAuth, payload: ForecastRequest) -> dict[str, Any]:
    result = project_capacity(
        payload.points,
        horizon=payload.horizon,
        model=payload.model,
        threshold=payload.threshold,
    )
    return {
        **result.to_dict(),
        "recommendations": recommendation(result, threshold=payload.threshold),
    }


@router.post("/what-if")
def what_if(_auth: ReadAuth, payload: WhatIfRequest) -> dict[str, list[float]]:
    scenarios = [Scenario(**item) for item in payload.scenarios]
    return apply_scenarios(payload.values, scenarios)


@router.get("/templates")
def list_templates(_auth: ConfigAuth) -> list[dict[str, Any]]:
    return [template.to_dict() for template in builtin_templates()]


@router.post("/templates/render")
def render_template(_auth: ConfigAuth, payload: ConfigRenderRequest) -> dict[str, Any]:
    template = next(
        (item for item in builtin_templates() if item.key == payload.key), None
    )
    if template is None:
        return {"error": "unknown_template", "key": payload.key}
    try:
        return {"key": payload.key, "config": template.render(payload.context)}
    except Exception as exc:
        return {"error": "render_failed", "key": payload.key, "detail": str(exc)}


@router.post("/drift")
def drift(_auth: ConfigAuth, payload: DriftRequest) -> dict[str, Any]:
    findings = compare_config(payload.actual, payload.desired)
    return {
        "findings": [item.to_dict() for item in findings],
        "remediation": [item.to_dict() for item in build_remediation(findings, apply=payload.apply)],
    }
