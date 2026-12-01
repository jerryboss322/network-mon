"""Distributed Edge Collector Agents & High-Throughput Batch Ingestion router (v1).

Manages remote Rust/Go/Python edge collector nodes deployed across sites and VPCs:
- **Agent Lifecycle**: Paginated listing with live staleness status, registration
  issuing a one-time SHA-256 hashed ``npa_...`` agent auth token, detail view,
  partial updates (status/region/capabilities), and soft deletion.
- **Heartbeat Telemetry**: Liveness check-in updating ``status``, ``cpu_pct``,
  ``mem_mb``, ``buffer_depth``, and ``last_heartbeat_at``.
- **Batch Ingestion (``POST /agents/ingest``)**: High-throughput multi-type
  ingestion accepting ICMP, SNMP, Host OS, Synthetic probe results, Syslog
  events, and NetFlow records from edge agents; persists valid samples, isolates
  bad items with per-record diagnostics, updates ``metrics_sent_total``, and
  publishes EventBus notifications.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import AliasChoices, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db_session,
    rate_limit_dependency,
    require_permission,
)
from app.api.v1.telemetry import (
    HostIngestRequest,
    IcmpIngestRequest,
    NetFlowIngestRequest,
    SnmpIngestRequest,
    SyslogIngestRequest,
    _build_host_sample,
    _build_icmp_sample,
    _build_snmp_sample,
    _normalize_iana_protocol,
    _normalize_syslog_facility,
    _normalize_syslog_severity,
    _parse_syslog_line,
    _publish_event_bg,
)
from app.core.events import Event, EventSeverity, telemetry_ingested_event
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationError,
)
from app.core.logging import get_logger
from app.core.security import Permission
from app.db.repositories.identity import AuditLogRepository
from app.db.repositories.inventory import DeviceRepository
from app.db.repositories.telemetry import EdgeAgentRepository, SyntheticProbeRepository
from app.models.enums import AuditAction
from app.models.inventory import Device
from app.models.telemetry import (
    EdgeAgent,
    NetFlowRecord,
    SyntheticProbeResult,
    SyslogEvent,
)
from app.schemas.common import BaseSchema, UTCDatetime, ensure_utc, utcnow

logger = get_logger("netpulse.api.agents")

router = APIRouter(prefix="/agents", tags=["Edge Agents & Ingestion"])

_VALID_AGENT_STATUSES: frozenset[str] = frozenset(
    {"pending", "online", "degraded", "offline", "draining", "revoked"}
)

_AGENT_TOKEN_PREFIX = "npa_"


# ---------------------------------------------------------------------------
# Token & Agent Auth Helpers
# ---------------------------------------------------------------------------


def _hash_agent_token(raw_token: str) -> str:
    """Hash a plaintext edge agent token with SHA-256."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _generate_agent_token() -> tuple[str, str, str]:
    """Generate ``(plaintext_token, token_prefix, sha256_hash)`` for a new edge agent."""
    prefix_part = secrets.token_hex(4)
    secret_part = secrets.token_urlsafe(24)
    plaintext = f"{_AGENT_TOKEN_PREFIX}{prefix_part}_{secret_part}"
    return plaintext, f"{_AGENT_TOKEN_PREFIX}{prefix_part}", _hash_agent_token(plaintext)


def _extract_agent_token(request: Request) -> str | None:
    """Extract an edge agent token from ``X-Agent-Token`` or ``Authorization``."""
    header_tok = request.headers.get("x-agent-token")
    if header_tok and header_tok.strip():
        return header_tok.strip()
    auth_header = request.headers.get("authorization")
    if auth_header:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() in {"agent", "bearer"}:
            candidate = parts[1].strip()
            if candidate.startswith(_AGENT_TOKEN_PREFIX) or parts[0].lower() == "agent":
                return candidate
    return None


def _resolve_agent_or_user_auth(
    request: Request,
    db: Session,
    *,
    agent_id: str | None = None,
    required_permission: Permission = Permission.TELEMETRY_WRITE,
) -> tuple[str, EdgeAgent | None, AuthContext | None]:
    """Authenticate an edge agent endpoint via either ``X-Agent-Token`` or standard user/API-key auth.

    Returns ``(org_id, authenticated_agent_or_none, user_auth_or_none)``.
    """
    raw_agent_token = _extract_agent_token(request)
    if raw_agent_token is not None:
        token_hash = _hash_agent_token(raw_agent_token)
        stmt = select(EdgeAgent).where(EdgeAgent.is_deleted.is_(False))
        if agent_id:
            stmt = stmt.where(EdgeAgent.id == agent_id)
        candidates = list(db.execute(stmt).scalars().all())
        matched: EdgeAgent | None = None
        for cand in candidates:
            if hmac.compare_digest(cand.auth_token_hash or "", token_hash):
                matched = cand
                break
        if matched is None:
            raise AuthenticationError(
                "Invalid edge agent authentication token",
                error_code="INVALID_AGENT_TOKEN",
            )
        if matched.status == "revoked":
            raise AuthorizationError(
                "Edge agent credentials have been revoked",
                error_code="AGENT_REVOKED",
                details={"agent_id": matched.id},
            )
        return matched.org_id, matched, None

    auth = get_current_auth(request, db)
    if not auth.is_authenticated:
        raise AuthenticationError(
            "Explicit authentication (Bearer JWT, X-API-Key, or X-Agent-Token) is required",
            error_code="AUTHENTICATION_REQUIRED",
        )
    if not auth.has_permission(required_permission) and not auth.has_permission(
        Permission.ADMIN_COLLECTORS_MANAGE
    ):
        raise AuthorizationError(
            f"Insufficient permissions; requires '{required_permission.value}'",
            error_code="INSUFFICIENT_PERMISSIONS",
        )
    return auth.org_id, None, auth


def _serialize_agent(agent: EdgeAgent, *, stale_after_seconds: int = 90) -> dict[str, Any]:
    data = agent.to_dict(include_sensitive=False)
    data["capabilities"] = list(agent.capabilities_json or [])
    data["is_stale"] = agent.is_stale(stale_after_seconds=stale_after_seconds)
    effective_status = agent.status
    if effective_status in {"online", "degraded"} and data["is_stale"]:
        effective_status = "offline"
    data["effective_status"] = effective_status
    return data


def _record_agent_audit(
    db: Session,
    *,
    org_id: str,
    auth: AuthContext | None,
    action: AuditAction | str,
    agent_id: str,
    summary: str,
    details: dict[str, Any] | None = None,
) -> None:
    try:
        AuditLogRepository(db, org_id=org_id).record(
            action=action.value if isinstance(action, AuditAction) else str(action),
            resource_type="edge_agent",
            resource_id=agent_id,
            org_id=org_id,
            actor_user_id=auth.user_id if auth else None,
            actor_email=auth.email if auth else "edge-agent",
            summary=summary,
            ip_address=auth.client_ip if auth else None,
            user_agent=auth.user_agent if auth else None,
            details=details,
            flush=False,
        )
    except Exception:
        logger.debug("Agent audit log skipped for %s", agent_id, exc_info=True)


# ---------------------------------------------------------------------------
# Request / Response Schemas
# ---------------------------------------------------------------------------


class AgentRegisterRequest(BaseSchema):
    """Registration payload for a new distributed edge collector agent."""

    name: str = Field(..., min_length=2, max_length=150)
    hostname: str = Field(..., min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    region: str = Field(
        default="default",
        min_length=1,
        max_length=80,
        validation_alias=AliasChoices("region", "site_id"),
    )
    agent_version: str = Field(default="1.0.0", min_length=1, max_length=50)
    capabilities: list[str] = Field(
        default_factory=lambda: ["icmp", "snmp", "host", "synthetic", "syslog"],
        validation_alias=AliasChoices("capabilities", "capabilities_json"),
    )


class AgentUpdateRequest(BaseSchema):
    """Partial update payload for an existing edge collector agent."""

    name: str | None = Field(default=None, min_length=2, max_length=150)
    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    region: str | None = Field(default=None, min_length=1, max_length=80)
    agent_version: str | None = Field(default=None, min_length=1, max_length=50)
    status: str | None = Field(default=None, max_length=50)
    capabilities: list[str] | None = Field(
        default=None,
        validation_alias=AliasChoices("capabilities", "capabilities_json"),
    )
    buffer_depth: int | None = Field(default=None, ge=0)


class AgentHeartbeatRequest(BaseSchema):
    """Periodic liveness and resource telemetry emitted by an edge agent."""

    status: str | None = Field(default=None, max_length=50)
    agent_version: str | None = Field(default=None, max_length=50)
    ip_address: str | None = Field(default=None, max_length=64)
    cpu_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    mem_mb: float | None = Field(default=None, ge=0.0)
    memory_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    buffer_depth: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("buffer_depth", "queue_depth", "samples_buffered"),
    )
    metrics_sent_delta: int = Field(default=0, ge=0)
    reported_at: UTCDatetime | None = None


class AgentSyntheticResultIn(BaseSchema):
    """Synthetic probe execution result uploaded by an edge agent."""

    probe_id: str
    timestamp: UTCDatetime = Field(default_factory=utcnow)
    location: str = Field(default="edge", max_length=80)
    success: bool = True
    status_code: int | None = Field(default=None, ge=100, le=599)
    dns_ms: float | None = Field(default=None, ge=0.0)
    connect_ms: float | None = Field(
        default=None,
        ge=0.0,
        validation_alias=AliasChoices("connect_ms", "tcp_connect_ms"),
    )
    tls_ms: float | None = Field(
        default=None,
        ge=0.0,
        validation_alias=AliasChoices("tls_ms", "tls_handshake_ms"),
    )
    ttfb_ms: float | None = Field(default=None, ge=0.0)
    total_ms: float | None = Field(default=None, ge=0.0)
    tls_days_remaining: int | None = None
    tls_issuer: str | None = Field(default=None, max_length=255)
    response_size_bytes: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("response_size_bytes", "response_bytes"),
    )
    error_message: str | None = None


class AgentBatchIngestRequest(BaseSchema):
    """High-throughput multi-type telemetry batch submitted by an edge collector agent."""

    agent_id: str | None = None
    batch_id: str = Field(default_factory=lambda: f"batch_{uuid.uuid4().hex[:12]}", max_length=128)
    sent_at: UTCDatetime = Field(default_factory=utcnow)
    icmp: list[IcmpIngestRequest] = Field(
        default_factory=list,
        max_length=5000,
        validation_alias=AliasChoices("icmp", "icmp_samples"),
    )
    snmp: list[SnmpIngestRequest] = Field(
        default_factory=list,
        max_length=2000,
        validation_alias=AliasChoices("snmp", "snmp_samples"),
    )
    host: list[HostIngestRequest] = Field(
        default_factory=list,
        max_length=2000,
        validation_alias=AliasChoices("host", "host_samples"),
    )
    synthetic: list[AgentSyntheticResultIn] = Field(
        default_factory=list,
        max_length=2000,
        validation_alias=AliasChoices("synthetic", "synthetic_results"),
    )
    syslog: list[SyslogIngestRequest] = Field(
        default_factory=list,
        max_length=5000,
        validation_alias=AliasChoices("syslog", "syslog_events"),
    )
    netflow: list[NetFlowIngestRequest] = Field(
        default_factory=list,
        max_length=5000,
        validation_alias=AliasChoices("netflow", "netflow_records"),
    )


# ---------------------------------------------------------------------------
# Edge Agent CRUD & Heartbeat Endpoints
# ---------------------------------------------------------------------------


@router.get(
    "",
    summary="List registered distributed edge collector agents",
)
def list_agents(
    agent_status: str | None = Query(default=None, alias="status"),
    region: str | None = Query(default=None),
    capability: str | None = Query(default=None),
    search: str | None = Query(default=None),
    stale_after_seconds: int = Query(default=90, ge=15, le=3600),
    auth: AuthContext = Depends(require_permission(Permission.TELEMETRY_READ)),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """List edge collector agents scoped to the organization with live liveness evaluation."""
    repo = EdgeAgentRepository(db, org_id=auth.org_id)
    filters: dict[str, Any] = {}
    if region:
        filters["region"] = region.strip()
    agents = repo.list(filters=filters, org_id=auth.org_id)

    serialized = [_serialize_agent(a, stale_after_seconds=stale_after_seconds) for a in agents]

    if agent_status:
        st_norm = agent_status.strip().lower()
        serialized = [
            a
            for a in serialized
            if a["status"].lower() == st_norm or a["effective_status"].lower() == st_norm
        ]
    if capability:
        cap_norm = capability.strip().lower()
        serialized = [
            a
            for a in serialized
            if cap_norm in {c.lower() for c in a.get("capabilities", [])}
        ]
    if search:
        needle = search.strip().lower()
        serialized = [
            a
            for a in serialized
            if needle in a["name"].lower()
            or needle in a["hostname"].lower()
            or needle in str(a.get("ip_address") or "").lower()
            or needle in a["region"].lower()
        ]

    online_count = sum(1 for a in serialized if a["effective_status"] == "online")
    degraded_count = sum(1 for a in serialized if a["effective_status"] == "degraded")
    offline_count = sum(1 for a in serialized if a["effective_status"] in {"offline", "pending"})

    return {
        "items": serialized,
        "count": len(serialized),
        "summary": {
            "total": len(serialized),
            "online": online_count,
            "degraded": degraded_count,
            "offline": offline_count,
            "total_metrics_ingested": sum(int(a.get("metrics_sent_total") or 0) for a in serialized),
        },
    }


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    summary="Register a new edge collector agent and issue a one-time auth token",
)
def register_agent(
    payload: AgentRegisterRequest,
    request: Request,
    auth: AuthContext = Depends(require_permission(Permission.ADMIN_COLLECTORS_MANAGE)),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Register an edge collector agent and return its one-time plaintext auth token."""
    repo = EdgeAgentRepository(db, org_id=auth.org_id)
    existing = repo.get_by_name(payload.name, org_id=auth.org_id)
    if existing is not None:
        raise ConflictError(
            f"An edge agent named '{payload.name}' is already registered in this organization",
            details={"name": payload.name, "agent_id": existing.id},
        )

    plaintext_token, token_prefix, token_hash = _generate_agent_token()
    agent = EdgeAgent(
        id=str(uuid.uuid4()),
        org_id=auth.org_id,
        name=payload.name.strip(),
        hostname=payload.hostname.strip(),
        agent_version=payload.agent_version.strip(),
        ip_address=payload.ip_address or get_client_ip(request),
        region=payload.region.strip(),
        status="pending",
        capabilities_json=list(dict.fromkeys(c.strip().lower() for c in payload.capabilities if c.strip())),
        auth_token_hash=token_hash,
        metrics_sent_total=0,
        buffer_depth=0,
    )
    db.add(agent)
    _record_agent_audit(
        db,
        org_id=auth.org_id,
        auth=auth,
        action=AuditAction.CREATE,
        agent_id=agent.id,
        summary=f"Registered edge agent '{agent.name}' in region '{agent.region}'",
        details={"hostname": agent.hostname, "capabilities": agent.capabilities_json},
    )
    db.commit()
    db.refresh(agent)

    _publish_event_bg(
        Event(
            topic="agent.registered",
            source="netpulse.agents",
            org_id=auth.org_id,
            severity=EventSeverity.INFO,
            payload=_serialize_agent(agent),
        )
    )

    return {
        "agent": _serialize_agent(agent),
        "auth_token": plaintext_token,
        "token_prefix": token_prefix,
        "token_header": "X-Agent-Token",
        "note": "Store this one-time auth token securely; it cannot be retrieved again.",
    }


@router.get(
    "/{agent_id}",
    summary="Get edge collector agent details",
)
def get_agent(
    agent_id: str,
    auth: AuthContext = Depends(require_permission(Permission.TELEMETRY_READ)),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Fetch a single registered edge collector agent by ID."""
    repo = EdgeAgentRepository(db, org_id=auth.org_id)
    agent = repo.get_by_id_or_raise(agent_id, org_id=auth.org_id)
    return _serialize_agent(agent)


@router.patch(
    "/{agent_id}",
    summary="Update edge collector agent metadata or operational state",
)
def update_agent(
    agent_id: str,
    payload: AgentUpdateRequest,
    auth: AuthContext = Depends(require_permission(Permission.ADMIN_COLLECTORS_MANAGE)),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Partially update an edge agent's name, region, capabilities, or status."""
    repo = EdgeAgentRepository(db, org_id=auth.org_id)
    agent = repo.get_by_id_or_raise(agent_id, org_id=auth.org_id)
    updates = payload.model_dump(exclude_unset=True)

    if "name" in updates and updates["name"] is not None:
        new_name = str(updates["name"]).strip()
        dup = repo.get_by_name(new_name, org_id=auth.org_id)
        if dup is not None and dup.id != agent.id:
            raise ConflictError(
                f"Another edge agent named '{new_name}' already exists",
                details={"name": new_name},
            )
        updates["name"] = new_name

    if "status" in updates and updates["status"] is not None:
        st = str(updates["status"]).strip().lower()
        if st not in _VALID_AGENT_STATUSES:
            raise ValidationError(
                f"Invalid agent status '{st}'; expected one of {sorted(_VALID_AGENT_STATUSES)}"
            )
        updates["status"] = st

    if "capabilities" in updates:
        caps = updates.pop("capabilities")
        if caps is not None:
            updates["capabilities_json"] = [str(c).strip().lower() for c in caps if str(c).strip()]

    updated = repo.update(agent, updates, org_id=auth.org_id, flush=True)
    _record_agent_audit(
        db,
        org_id=auth.org_id,
        auth=auth,
        action=AuditAction.UPDATE,
        agent_id=agent.id,
        summary=f"Updated edge agent '{updated.name}'",
        details={"updated_fields": sorted(updates.keys())},
    )
    db.commit()
    db.refresh(updated)
    return _serialize_agent(updated)


@router.delete(
    "/{agent_id}",
    status_code=status.HTTP_200_OK,
    summary="Decommission and soft-delete an edge collector agent",
)
def delete_agent(
    agent_id: str,
    auth: AuthContext = Depends(require_permission(Permission.ADMIN_COLLECTORS_MANAGE)),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Revoke and soft-delete an edge collector agent."""
    repo = EdgeAgentRepository(db, org_id=auth.org_id)
    agent = repo.get_by_id_or_raise(agent_id, org_id=auth.org_id)
    agent.status = "revoked"
    repo.soft_delete(agent, org_id=auth.org_id, flush=True)
    _record_agent_audit(
        db,
        org_id=auth.org_id,
        auth=auth,
        action=AuditAction.DELETE,
        agent_id=agent.id,
        summary=f"Deleted edge agent '{agent.name}'",
    )
    db.commit()

    _publish_event_bg(
        Event(
            topic="agent.deleted",
            source="netpulse.agents",
            org_id=auth.org_id,
            severity=EventSeverity.INFO,
            payload={"agent_id": agent.id, "name": agent.name},
        )
    )
    return {"deleted": True, "agent_id": agent.id}


@router.post(
    "/{agent_id}/heartbeat",
    summary="Report edge agent liveness heartbeat and resource metrics",
)
def agent_heartbeat(
    agent_id: str,
    payload: AgentHeartbeatRequest,
    request: Request,
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Update edge agent status, CPU, memory, buffer depth, and last_heartbeat_at."""
    org_id, token_agent, _auth = _resolve_agent_or_user_auth(
        request, db, agent_id=agent_id, required_permission=Permission.TELEMETRY_WRITE
    )
    repo = EdgeAgentRepository(db, org_id=org_id)
    agent = token_agent or repo.get_by_id_or_raise(agent_id, org_id=org_id)

    if agent.status == "revoked":
        raise AuthorizationError(
            "Revoked edge agent cannot send heartbeats",
            error_code="AGENT_REVOKED",
            details={"agent_id": agent.id},
        )

    mem_mb = payload.mem_mb
    if mem_mb is None and payload.memory_pct is not None:
        # Store approximate MB if agent only reports memory percentage
        mem_mb = round(payload.memory_pct * 10.0, 2)

    agent.record_heartbeat(
        metrics_sent_delta=payload.metrics_sent_delta,
        buffer_depth=payload.buffer_depth,
        cpu_pct=payload.cpu_pct,
        mem_mb=mem_mb,
        agent_version=payload.agent_version,
        ip_address=payload.ip_address or get_client_ip(request),
        at=ensure_utc(payload.reported_at) if payload.reported_at else utcnow(),
    )
    if payload.status is not None:
        requested_status = payload.status.strip().lower()
        if requested_status not in _VALID_AGENT_STATUSES:
            raise ValidationError(
                f"Invalid agent status '{requested_status}'; expected one of {sorted(_VALID_AGENT_STATUSES)}"
            )
        agent.status = requested_status

    db.commit()
    db.refresh(agent)

    serialized = _serialize_agent(agent)
    _publish_event_bg(
        Event(
            topic="agent.heartbeat",
            source="netpulse.agents",
            org_id=org_id,
            severity=EventSeverity.WARNING if agent.status == "degraded" else EventSeverity.DEBUG,
            payload=serialized,
        )
    )
    return serialized


# ---------------------------------------------------------------------------
# High-Throughput Batch Ingestion (POST /agents/ingest)
# ---------------------------------------------------------------------------


@router.post(
    "/ingest",
    status_code=status.HTTP_202_ACCEPTED,
    summary="High-throughput batch telemetry ingestion for edge collector agents",
)
def ingest_agent_batch(
    payload: AgentBatchIngestRequest,
    request: Request,
    _limiter: None = Depends(rate_limit_dependency(300, scope="agents:ingest")),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Ingest batched ICMP, SNMP, Host, Synthetic, Syslog, and NetFlow samples from an edge agent.

    Isolates invalid/unknown-device items per record so valid telemetry in the
    same batch is committed cleanly, updates ``metrics_sent_total``, and
    publishes EventBus fan-out notifications.
    """
    t0 = time.perf_counter()
    org_id, token_agent, _auth = _resolve_agent_or_user_auth(
        request,
        db,
        agent_id=payload.agent_id,
        required_permission=Permission.TELEMETRY_WRITE,
    )

    agent: EdgeAgent | None = token_agent
    if agent is None and payload.agent_id:
        agent = EdgeAgentRepository(db, org_id=org_id).get_by_id(payload.agent_id, org_id=org_id)
        if agent is None:
            raise NotFoundError(
                f"Edge agent '{payload.agent_id}' was not found",
                details={"agent_id": payload.agent_id},
            )
    if agent is not None and agent.status == "revoked":
        raise AuthorizationError(
            "Revoked edge agent cannot ingest telemetry",
            error_code="AGENT_REVOKED",
            details={"agent_id": agent.id},
        )

    # Preload organization device lookup maps to validate foreign keys in O(1)
    org_devices = list(
        db.execute(
            select(Device).where(Device.org_id == org_id, Device.is_deleted.is_(False))
        )
        .scalars()
        .all()
    )
    devices_by_id: dict[str, Device] = {d.id: d for d in org_devices}
    devices_by_ip: dict[str, Device] = {d.management_ip: d for d in org_devices if d.management_ip}

    probe_repo = SyntheticProbeRepository(db, org_id=org_id)
    valid_probe_ids: set[str] = {p.id for p in probe_repo.list(org_id=org_id)}

    accepted_by_type: dict[str, int] = {
        "icmp": 0,
        "snmp": 0,
        "host": 0,
        "synthetic": 0,
        "syslog": 0,
        "netflow": 0,
    }
    rejected_by_type: dict[str, int] = {k: 0 for k in accepted_by_type}
    errors: list[dict[str, Any]] = []
    touched_device_ids: set[str] = set()
    now = utcnow()

    def _record_error(sample_type: str, idx: int, reason: str) -> None:
        rejected_by_type[sample_type] += 1
        if len(errors) < 50:
            errors.append({"type": sample_type, "index": idx, "error": reason})

    # 1. ICMP samples
    for idx, item in enumerate(payload.icmp):
        dev = devices_by_id.get(item.device_id)
        if dev is None:
            _record_error("icmp", idx, f"Unknown device_id '{item.device_id}'")
            continue
        try:
            sample = _build_icmp_sample(org_id, item, fallback_ip=dev.management_ip)
            db.add(sample)
            accepted_by_type["icmp"] += 1
            touched_device_ids.add(dev.id)
        except Exception as exc:
            _record_error("icmp", idx, str(exc))

    # 2. SNMP samples
    for idx, item in enumerate(payload.snmp):
        dev = devices_by_id.get(item.device_id)
        if dev is None:
            _record_error("snmp", idx, f"Unknown device_id '{item.device_id}'")
            continue
        try:
            sample = _build_snmp_sample(org_id, item)
            db.add(sample)
            accepted_by_type["snmp"] += 1
            touched_device_ids.add(dev.id)
        except Exception as exc:
            _record_error("snmp", idx, str(exc))

    # 3. Host OS samples
    for idx, item in enumerate(payload.host):
        dev = devices_by_id.get(item.device_id)
        if dev is None:
            _record_error("host", idx, f"Unknown device_id '{item.device_id}'")
            continue
        try:
            sample = _build_host_sample(org_id, item)
            db.add(sample)
            accepted_by_type["host"] += 1
            touched_device_ids.add(dev.id)
        except Exception as exc:
            _record_error("host", idx, str(exc))

    # 4. Synthetic probe results
    for idx, item in enumerate(payload.synthetic):
        if item.probe_id not in valid_probe_ids:
            _record_error("synthetic", idx, f"Unknown probe_id '{item.probe_id}'")
            continue
        try:
            res_row = SyntheticProbeResult(
                id=str(uuid.uuid4()),
                org_id=org_id,
                probe_id=item.probe_id,
                timestamp=ensure_utc(item.timestamp),
                location=item.location,
                success=item.success,
                status_code=item.status_code,
                dns_ms=item.dns_ms,
                connect_ms=item.connect_ms,
                tls_ms=item.tls_ms,
                ttfb_ms=item.ttfb_ms,
                total_ms=item.total_ms,
                tls_days_remaining=item.tls_days_remaining,
                tls_issuer=item.tls_issuer,
                response_size_bytes=item.response_size_bytes,
                error_message=item.error_message,
            )
            db.add(res_row)
            accepted_by_type["synthetic"] += 1
        except Exception as exc:
            _record_error("synthetic", idx, str(exc))

    # 5. Syslog events
    critical_syslogs: list[dict[str, Any]] = []
    for idx, item in enumerate(payload.syslog):
        try:
            parsed = (
                _parse_syslog_line(item.raw_line, default_source_ip=item.source_ip or "0.0.0.0")
                if item.raw_line
                else {}
            )
            source_ip = item.source_ip or parsed.get("source_ip") or "0.0.0.0"
            message = item.message or parsed.get("message")
            if not message:
                _record_error("syslog", idx, "Missing message and raw_line")
                continue
            dev_id = item.device_id
            if dev_id and dev_id not in devices_by_id:
                _record_error("syslog", idx, f"Unknown device_id '{dev_id}'")
                continue
            if dev_id is None and source_ip in devices_by_ip:
                dev_id = devices_by_ip[source_ip].id

            facility = (
                _normalize_syslog_facility(item.facility)
                if item.facility is not None
                else int(parsed.get("facility", 16))
            )
            severity = (
                _normalize_syslog_severity(item.severity)
                if item.severity is not None
                else int(parsed.get("severity", 6))
            )
            app_name = item.app_name or parsed.get("app_name")
            ts = item.timestamp or utcnow()
            ev = SyslogEvent(
                id=str(uuid.uuid4()),
                org_id=org_id,
                device_id=dev_id,
                source_ip=source_ip,
                timestamp=ensure_utc(ts),
                received_at=now,
                facility=facility if facility is not None else 16,
                severity=severity if severity is not None else 6,
                app_name=app_name,
                proc_id=item.proc_id or parsed.get("proc_id"),
                msg_id=item.msg_id or parsed.get("msg_id"),
                message=message,
                parsed_fields_json={**(parsed.get("parsed_fields") or {}), **(item.parsed_fields_json or {})},
                fingerprint=SyslogEvent.compute_fingerprint(source_ip, app_name, message),
            )
            db.add(ev)
            accepted_by_type["syslog"] += 1
            if ev.is_error_or_higher:
                critical_syslogs.append(ev.to_dict())
        except Exception as exc:
            _record_error("syslog", idx, str(exc))

    # 6. NetFlow records
    for idx, item in enumerate(payload.netflow):
        try:
            exp_dev_id = item.exporter_device_id
            if exp_dev_id and exp_dev_id not in devices_by_id:
                _record_error("netflow", idx, f"Unknown exporter_device_id '{exp_dev_id}'")
                continue
            if exp_dev_id is None and item.exporter_ip and item.exporter_ip in devices_by_ip:
                exp_dev_id = devices_by_ip[item.exporter_ip].id
            proto_num = (
                item.protocol_number
                if item.protocol_number is not None
                else (_normalize_iana_protocol(item.protocol) or 6)
            )
            nf = NetFlowRecord(
                id=str(uuid.uuid4()),
                org_id=org_id,
                exporter_device_id=exp_dev_id,
                timestamp=ensure_utc(item.timestamp),
                src_ip=item.src_ip,
                dst_ip=item.dst_ip,
                src_port=item.src_port,
                dst_port=item.dst_port,
                protocol=proto_num,
                bytes_count=item.bytes_count,
                packets_count=item.packets_count,
                tcp_flags=item.tcp_flags,
                tos=item.tos,
                input_if_index=item.input_if_index,
                output_if_index=item.output_if_index,
                src_asn=item.src_asn,
                dst_asn=item.dst_asn,
                flow_duration_ms=item.flow_duration_ms,
                application_tag=item.application_tag,
            )
            db.add(nf)
            accepted_by_type["netflow"] += 1
        except Exception as exc:
            _record_error("netflow", idx, str(exc))

    # Update device timestamps & edge agent counters
    for dev_id in touched_device_ids:
        dev = devices_by_id.get(dev_id)
        if dev is not None:
            dev.last_polled_at = now
            dev.last_seen_at = now

    total_accepted = sum(accepted_by_type.values())
    total_rejected = sum(rejected_by_type.values())

    if agent is not None:
        agent.record_heartbeat(
            metrics_sent_delta=total_accepted,
            ip_address=get_client_ip(request),
            at=now,
        )

    db.commit()

    # Publish EventBus telemetry & syslog notifications
    if total_accepted > 0:
        _publish_event_bg(
            telemetry_ingested_event(
                device_id=agent.id if agent else org_id,
                collector="edge_agent",
                metric_count=total_accepted,
                metrics_summary={
                    "batch_id": payload.batch_id,
                    "agent_id": agent.id if agent else payload.agent_id,
                    "accepted_by_type": accepted_by_type,
                    "rejected": total_rejected,
                },
                org_id=org_id,
            )
        )
    for slog in critical_syslogs[:10]:
        _publish_event_bg(
            Event(
                topic="syslog.event.received",
                source="netpulse.agents.syslog",
                org_id=org_id,
                severity=EventSeverity.ERROR,
                payload=slog,
            )
        )

    processing_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "batch_id": payload.batch_id,
        "agent_id": agent.id if agent else payload.agent_id,
        "accepted": total_accepted,
        "rejected": total_rejected,
        "accepted_by_type": accepted_by_type,
        "rejected_by_type": rejected_by_type,
        "metrics_sent_total": agent.metrics_sent_total if agent else None,
        "processing_ms": processing_ms,
        "errors": errors,
    }
