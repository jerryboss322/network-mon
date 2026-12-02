"""Governance simulation and audit analytics API (v1)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.core.security import Permission
from app.governance.policy import (
    PolicySimulator,
    analyze_audit_events,
    review_access,
)
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/governance", tags=["Governance & Access Review"])

ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.ADMIN_AUDIT_LOGS_READ))
]

_simulator = PolicySimulator()


class EvaluateRequest(BaseSchema):
    subject: str = Field(min_length=1, max_length=150)
    role: str
    permission: str


class AccessReviewRequest(BaseSchema):
    subjects: list[dict[str, Any]] = Field(default_factory=list)
    stale_after_days: int = Field(default=90, ge=1, le=3650)


class AuditAnalysisRequest(BaseSchema):
    events: list[dict[str, Any]] = Field(default_factory=list)
    suspicious_threshold: int = Field(default=5, ge=1, le=1000)


@router.post("/policies/evaluate")
def evaluate_policy(_auth: ReadAuth, payload: EvaluateRequest) -> dict[str, Any]:
    return _simulator.evaluate(
        subject=payload.subject,
        role=payload.role,
        permission=payload.permission,
    ).to_dict()


@router.get("/policies/review")
def review_policy(_auth: ReadAuth, subject: str, role: str) -> list[dict[str, Any]]:
    return [item.to_dict() for item in _simulator.review(subject=subject, role=role)]


@router.post("/policies/grant")
def grant_policy(
    _auth: ReadAuth,
    subject: str,
    permissions: list[str],
) -> dict[str, Any]:
    _simulator.grant(subject, *permissions)
    return {"subject": subject, "granted": permissions}


@router.post("/policies/deny")
def deny_policy(
    _auth: ReadAuth,
    subject: str,
    permissions: list[str],
) -> dict[str, Any]:
    _simulator.deny(subject, *permissions)
    return {"subject": subject, "denied": permissions}


@router.post("/access-review")
def access_review(
    _auth: ReadAuth,
    payload: AccessReviewRequest,
) -> list[dict[str, Any]]:
    return [
        item.to_dict()
        for item in review_access(
            payload.subjects, stale_after_days=payload.stale_after_days
        )
    ]


@router.post("/audit-analysis")
def audit_analysis(
    _auth: ReadAuth,
    payload: AuditAnalysisRequest,
) -> dict[str, Any]:
    return analyze_audit_events(
        payload.events, suspicious_threshold=payload.suspicious_threshold
    )
