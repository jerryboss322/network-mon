"""Realtime operations API: presence, replay and backpressure simulation."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import Field

from app.api.deps import AuthContext, require_permission
from app.core.security import Permission
from app.realtime.backpressure import BackpressureController, DropPolicy, merge_decisions
from app.realtime.presence import PresenceTracker
from app.realtime.streams import TopicStreamRegistry
from app.schemas.common import BaseSchema

router = APIRouter(prefix="/realtime-ops", tags=["Realtime Operations"])

ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.TELEMETRY_READ))
]

presence = PresenceTracker()
streams = TopicStreamRegistry()
backpressure = BackpressureController()


class HeartbeatRequest(BaseSchema):
    participant_id: str
    kind: str = "operator"
    topics: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class StreamPublishRequest(BaseSchema):
    topic: str
    events: list[dict[str, Any]] = Field(default_factory=list)


class PressureRequest(BaseSchema):
    key: str
    items: list[dict[str, Any]] = Field(default_factory=list)
    capacity: int = Field(default=5, ge=1, le=1000)
    policy: DropPolicy = DropPolicy.DROP_OLDEST


@router.post("/presence/heartbeat")
def heartbeat(_auth: ReadAuth, payload: HeartbeatRequest) -> dict[str, Any]:
    record = presence.heartbeat(
        payload.participant_id,
        kind=payload.kind,
        topics=payload.topics,
        metadata=payload.metadata,
    )
    return record.to_dict()


@router.get("/presence")
def list_presence(
    _auth: ReadAuth,
    topic: str | None = None,
    state: str | None = None,
    at: datetime | None = None,
) -> list[dict[str, Any]]:
    return presence.list(topic=topic, state=state, now=at)


@router.get("/presence/stats")
def presence_stats(_auth: ReadAuth, at: datetime | None = None) -> dict[str, Any]:
    return presence.stats(now=at)


@router.post("/streams/publish")
def publish(_auth: ReadAuth, payload: StreamPublishRequest) -> dict[str, Any]:
    events = streams.publish_many(payload.topic, payload.events)
    return {"published": len(events), "latest_sequence": streams.buffer(payload.topic).latest_sequence}


@router.get("/streams/replay")
def replay(
    _auth: ReadAuth,
    topic: str,
    since: int = 0,
    limit: int = 100,
) -> list[dict[str, Any]]:
    return streams.replay(topic, since=since, limit=limit)


@router.get("/streams/stats")
def stream_stats(_auth: ReadAuth) -> dict[str, Any]:
    return streams.stats()


@router.post("/backpressure/simulate")
def simulate_pressure(_auth: ReadAuth, payload: PressureRequest) -> dict[str, Any]:
    controller = BackpressureController(capacity=payload.capacity, policy=payload.policy)
    decisions = [controller.publish(payload.key, item) for item in payload.items]
    return {
        **merge_decisions(decisions),
        "stream": controller.stream(payload.key).stats(),
    }
