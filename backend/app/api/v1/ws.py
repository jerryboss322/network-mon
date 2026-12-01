"""Real-time WebSocket streaming and serverless HTTP polling snapshot router (v1).

Provides dual-mode real-time observability delivery:
1. **Persistent WebSocket Stream (``WS /api/v1/ws/stream``)**:
   Managed by :class:`WebSocketConnectionManager` supporting multi-tenant
   per-org isolation, per-topic subscriptions (``telemetry``, ``alerts``,
   ``incidents``, ``syslog``, ``topology``, ``agents``, ``*``), live
   :class:`EventBus` fan-out, client ``subscribe``/``unsubscribe``/``ping`` JSON
   commands, server keepalive pings, and connection diagnostics.
2. **Serverless Snapshot Polling Fallback (``GET /api/v1/ws/snapshot``)**:
   Designed for ephemeral runtimes such as Vercel Python Functions where
   long-lived WebSockets are unavailable. Returns recent EventBus events
   (with ``after_event_id`` cursor), live fleet KPIs, active alerts, open
   incidents, latest telemetry ticks, and recent syslog messages in one call.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    ensure_database_ready,
    get_current_auth,
    get_db_session,
    normalize_security_role,
    resolve_permissions_for_role,
)
from app.core.config import get_settings
from app.core.events import Event, get_event_bus, match_topic
from app.core.logging import get_logger
from app.core.security import Permission, hash_api_key, verify_access_token
from app.db.repositories.identity import ApiKeyRepository, OrganizationRepository, UserRepository
from app.db.seed import DEFAULT_ORG_SLUG
from app.db.session import get_session_factory
from app.models.alerting import AlertEvent, Incident
from app.models.inventory import Device
from app.models.telemetry import (
    BgpPeerSession,
    EdgeAgent,
    HostMetricSample,
    IcmpMetricSample,
    SnmpMetricSample,
    SyslogEvent,
)
from app.schemas.common import ensure_utc, utcnow

logger = get_logger("netpulse.api.ws")

router = APIRouter(prefix="/ws", tags=["Real-Time Streaming & Snapshots"])

CANONICAL_TOPICS: frozenset[str] = frozenset(
    {"telemetry", "alerts", "incidents", "syslog", "topology", "agents", "*"}
)

_EVENT_TOPIC_TO_CHANNEL: tuple[tuple[str, str], ...] = (
    ("telemetry.#", "telemetry"),
    ("device.#", "telemetry"),
    ("alert.#", "alerts"),
    ("incident.#", "incidents"),
    ("syslog.#", "syslog"),
    ("topology.#", "topology"),
    ("agent.#", "agents"),
)


def map_event_to_channels(event_topic: str) -> set[str]:
    """Map an internal EventBus topic (e.g. ``telemetry.ingested.icmp``) to WS channels."""
    channels: set[str] = {event_topic}
    for pattern, channel in _EVENT_TOPIC_TO_CHANNEL:
        if match_topic(pattern, event_topic):
            channels.add(channel)
    return channels


def _parse_topics_arg(raw_topics: str | list[str] | None) -> set[str]:
    if raw_topics is None:
        return {"*"}
    if isinstance(raw_topics, str):
        items = [t.strip().lower() for t in raw_topics.split(",") if t.strip()]
    else:
        items = [str(t).strip().lower() for t in raw_topics if str(t).strip()]
    return set(items) if items else {"*"}


# ---------------------------------------------------------------------------
# WebSocket Connection Manager
# ---------------------------------------------------------------------------


@dataclass
class _ClientSession:
    client_id: str
    websocket: WebSocket
    org_id: str
    user_id: str | None
    topics: set[str] = field(default_factory=lambda: {"*"})
    queue: asyncio.Queue[dict[str, Any]] = field(default_factory=lambda: asyncio.Queue(maxsize=256))
    connected_at: datetime = field(default_factory=utcnow)
    last_pong_at: datetime = field(default_factory=utcnow)
    messages_sent: int = 0
    messages_dropped: int = 0

    def matches_channels(self, event_topic: str, channels: set[str]) -> bool:
        if "*" in self.topics or "#" in self.topics:
            return True
        for sub in self.topics:
            if sub in channels or match_topic(sub, event_topic):
                return True
        return False


class WebSocketConnectionManager:
    """Thread-safe, multi-tenant, per-topic WebSocket fan-out manager."""

    def __init__(self, *, keepalive_seconds: float = 25.0) -> None:
        self._lock = threading.RLock()
        self._clients: dict[str, _ClientSession] = {}
        self._org_clients: defaultdict[str, set[str]] = defaultdict(set)
        self._keepalive_seconds = max(5.0, keepalive_seconds)
        self._bus_subscription_id: str | None = None
        self._total_broadcasts: int = 0
        self._total_messages_delivered: int = 0

    def ensure_bus_hook(self) -> None:
        """Lazily attach an EventBus listener so domain events fan out to WS clients."""
        with self._lock:
            if self._bus_subscription_id is not None:
                return
            bus = get_event_bus()
            sub = bus.subscribe(
                "*",
                self._on_bus_event,
                name="ws_manager_fanout",
                priority=-10,
            )
            self._bus_subscription_id = sub.id

    def _on_bus_event(self, event: Event) -> None:
        """Forward an EventBus event into all matching WebSocket client queues."""
        channels = map_event_to_channels(event.topic)
        frame = {
            "type": "event",
            "topic": event.topic,
            "channels": sorted(c for c in channels if c != event.topic),
            "event": event.to_dict(),
        }
        with self._lock:
            targets = (
                [self._clients[cid] for cid in self._org_clients.get(event.org_id, set()) if cid in self._clients]
                if event.org_id is not None
                else list(self._clients.values())
            )
        for client in targets:
            if not client.matches_channels(event.topic, channels):
                continue
            self._enqueue_for_client(client, frame)

    @staticmethod
    def _enqueue_for_client(client: _ClientSession, payload: dict[str, Any]) -> None:
        try:
            client.queue.put_nowait(payload)
        except asyncio.QueueFull:
            client.messages_dropped += 1
            try:
                client.queue.get_nowait()
                client.queue.put_nowait(payload)
            except asyncio.QueueEmpty:
                pass

    async def connect(
        self,
        websocket: WebSocket,
        *,
        org_id: str,
        user_id: str | None = None,
        topics: set[str] | None = None,
    ) -> _ClientSession:
        """Accept a WebSocket connection and register its client session."""
        await websocket.accept()
        self.ensure_bus_hook()
        client_id = f"ws_{uuid.uuid4().hex[:12]}"
        session = _ClientSession(
            client_id=client_id,
            websocket=websocket,
            org_id=org_id,
            user_id=user_id,
            topics=set(topics) if topics else {"*"},
        )
        with self._lock:
            self._clients[client_id] = session
            self._org_clients[org_id].add(client_id)
        logger.debug("WebSocket connected: client=%s org=%s topics=%s", client_id, org_id, sorted(session.topics))
        return session

    def disconnect(self, client_id: str) -> None:
        """Remove a client session from active registries."""
        with self._lock:
            session = self._clients.pop(client_id, None)
            if session is not None:
                org_set = self._org_clients.get(session.org_id)
                if org_set is not None:
                    org_set.discard(client_id)
                    if not org_set:
                        self._org_clients.pop(session.org_id, None)

    def subscribe(self, client_id: str, topics: set[str] | list[str]) -> list[str]:
        """Add topic subscriptions for ``client_id`` and return updated sorted topics."""
        with self._lock:
            session = self._clients.get(client_id)
            if session is None:
                return []
            for t in topics:
                cleaned = str(t).strip().lower()
                if cleaned:
                    session.topics.add(cleaned)
            return sorted(session.topics)

    def unsubscribe(self, client_id: str, topics: set[str] | list[str]) -> list[str]:
        """Remove topic subscriptions for ``client_id`` and return updated sorted topics."""
        with self._lock:
            session = self._clients.get(client_id)
            if session is None:
                return []
            for t in topics:
                session.topics.discard(str(t).strip().lower())
            return sorted(session.topics)

    async def send_personal(self, client_id: str, payload: dict[str, Any]) -> bool:
        """Send a JSON frame directly to a single connected client."""
        with self._lock:
            session = self._clients.get(client_id)
        if session is None:
            return False
        try:
            await session.websocket.send_json(payload)
            session.messages_sent += 1
            self._total_messages_delivered += 1
            return True
        except Exception:
            self.disconnect(client_id)
            return False

    async def broadcast(
        self,
        payload: dict[str, Any],
        *,
        org_id: str | None = None,
        topic: str = "*",
    ) -> int:
        """Broadcast a JSON message to all matching connected clients."""
        channels = map_event_to_channels(topic)
        with self._lock:
            self._total_broadcasts += 1
            if org_id is not None:
                candidates = [
                    self._clients[cid]
                    for cid in self._org_clients.get(org_id, set())
                    if cid in self._clients
                ]
            else:
                candidates = list(self._clients.values())

        queued = 0
        for client in candidates:
            if topic == "*" or client.matches_channels(topic, channels):
                self._enqueue_for_client(client, payload)
                queued += 1
        return queued

    async def ping_all(self) -> int:
        """Send a heartbeat ping frame to all connected clients."""
        frame = {"type": "ping", "timestamp": utcnow().isoformat()}
        with self._lock:
            clients = list(self._clients.values())
        for client in clients:
            self._enqueue_for_client(client, frame)
        return len(clients)

    def stats(self) -> dict[str, Any]:
        """Return active WebSocket connection and per-topic/per-org statistics."""
        with self._lock:
            by_org = {org: len(cids) for org, cids in self._org_clients.items()}
            by_topic: defaultdict[str, int] = defaultdict(int)
            for client in self._clients.values():
                for t in client.topics:
                    by_topic[t] += 1
            return {
                "active_connections": len(self._clients),
                "organizations": len(self._org_clients),
                "by_org": by_org,
                "by_topic": dict(by_topic),
                "total_broadcasts": self._total_broadcasts,
                "total_messages_delivered": self._total_messages_delivered,
                "keepalive_seconds": self._keepalive_seconds,
                "supported_topics": sorted(CANONICAL_TOPICS),
            }


_ws_manager: WebSocketConnectionManager | None = None
_ws_lock = threading.Lock()


def get_ws_manager() -> WebSocketConnectionManager:
    """Return the process-wide singleton :class:`WebSocketConnectionManager`."""
    global _ws_manager
    if _ws_manager is None:
        with _ws_lock:
            if _ws_manager is None:
                _ws_manager = WebSocketConnectionManager()
    return _ws_manager


# ---------------------------------------------------------------------------
# WebSocket Authentication Helper
# ---------------------------------------------------------------------------


def _authenticate_websocket(
    websocket: WebSocket,
    *,
    token: str | None,
    api_key: str | None,
    requested_org_id: str | None,
) -> tuple[str, str | None]:
    """Authenticate a WebSocket handshake via token, API key, or demo fallback."""
    ensure_database_ready()
    settings = get_settings()
    db = get_session_factory()()
    try:
        raw_token = token
        if not raw_token:
            auth_hdr = websocket.headers.get("authorization")
            if auth_hdr and auth_hdr.lower().startswith("bearer "):
                raw_token = auth_hdr[7:].strip()

        raw_key = api_key or websocket.headers.get("x-api-key")

        if raw_token:
            payload = verify_access_token(raw_token)
            user = UserRepository(db).get_by_id(payload.sub)
            if user is None or not user.is_active:
                raise ValueError("User account inactive or missing")
            return (user.org_id or payload.org_id), user.id

        if raw_key:
            key_row = ApiKeyRepository(db).get_valid_by_hash(hash_api_key(raw_key.strip()))
            if key_row is None or not key_row.is_valid():
                raise ValueError("Invalid API key")
            return key_row.org_id, key_row.created_by_user_id

        # Demo / Vercel fallback
        if settings.is_vercel or settings.collectors.simulate_demo_telemetry or settings.environment in {"development", "test"}:
            org_repo = OrganizationRepository(db)
            if requested_org_id:
                org = org_repo.get_by_id(requested_org_id)
                if org is not None:
                    return org.id, None
            org = org_repo.get_by_slug(DEFAULT_ORG_SLUG)
            if org is None:
                active = org_repo.list_active(limit=1)
                org = active[0] if active else None
            if org is not None:
                return org.id, None

        raise ValueError("Authentication required")
    finally:
        db.close()


# ---------------------------------------------------------------------------
# WebSocket Stream Endpoint (WS /ws/stream)
# ---------------------------------------------------------------------------


@router.websocket("/stream")
async def websocket_stream(
    websocket: WebSocket,
    token: str | None = Query(default=None),
    api_key: str | None = Query(default=None),
    topics: str | None = Query(default="*", description="Comma-separated topics (telemetry,alerts,incidents,syslog,topology,agents,*)"),
    org_id: str | None = Query(default=None),
    replay: int = Query(default=10, ge=0, le=100),
) -> None:
    """Real-time bidirectional WebSocket stream with topic subscriptions and EventBus fan-out."""
    try:
        resolved_org_id, user_id = _authenticate_websocket(
            websocket,
            token=token,
            api_key=api_key,
            requested_org_id=org_id,
        )
    except Exception as exc:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason=str(exc)[:120])
        return

    manager = get_ws_manager()
    sub_topics = _parse_topics_arg(topics)
    session = await manager.connect(
        websocket,
        org_id=resolved_org_id,
        user_id=user_id,
        topics=sub_topics,
    )

    # Send initial welcome frame + optional replay events
    bus = get_event_bus()
    replay_events: list[dict[str, Any]] = []
    if replay > 0:
        history = bus.get_history(org_id=resolved_org_id, limit=replay)
        for ev in history:
            channels = map_event_to_channels(ev.topic)
            if session.matches_channels(ev.topic, channels):
                replay_events.append(ev.to_dict())

    await manager.send_personal(
        session.client_id,
        {
            "type": "connected",
            "client_id": session.client_id,
            "org_id": resolved_org_id,
            "subscribed_topics": sorted(session.topics),
            "replay": replay_events,
            "timestamp": utcnow().isoformat(),
        },
    )

    async def _sender_loop() -> None:
        while True:
            try:
                frame = await asyncio.wait_for(
                    session.queue.get(),
                    timeout=manager._keepalive_seconds,
                )
            except asyncio.TimeoutError:
                frame = {"type": "ping", "timestamp": utcnow().isoformat()}
            await websocket.send_json(frame)
            session.messages_sent += 1
            manager._total_messages_delivered += 1

    sender_task = asyncio.create_task(_sender_loop())
    try:
        while True:
            raw_text = await websocket.receive_text()
            try:
                cmd = json.loads(raw_text)
            except json.JSONDecodeError:
                await manager.send_personal(
                    session.client_id,
                    {"type": "error", "message": "Invalid JSON command"},
                )
                continue

            if not isinstance(cmd, dict):
                continue

            action = str(cmd.get("action") or cmd.get("type") or "").strip().lower()
            if action == "ping":
                session.last_pong_at = utcnow()
                await manager.send_personal(
                    session.client_id,
                    {"type": "pong", "timestamp": utcnow().isoformat()},
                )
            elif action == "pong":
                session.last_pong_at = utcnow()
            elif action == "subscribe":
                req_topics = cmd.get("topics") or (
                    [cmd["topic"]] if cmd.get("topic") else []
                )
                updated = manager.subscribe(session.client_id, req_topics)
                await manager.send_personal(
                    session.client_id,
                    {"type": "subscribed", "topics": updated},
                )
            elif action == "unsubscribe":
                req_topics = cmd.get("topics") or (
                    [cmd["topic"]] if cmd.get("topic") else []
                )
                updated = manager.unsubscribe(session.client_id, req_topics)
                await manager.send_personal(
                    session.client_id,
                    {"type": "unsubscribed", "topics": updated},
                )
            elif action == "stats":
                await manager.send_personal(
                    session.client_id,
                    {"type": "stats", "stats": manager.stats()},
                )
            else:
                await manager.send_personal(
                    session.client_id,
                    {
                        "type": "error",
                        "message": f"Unsupported action '{action}'",
                        "supported_actions": ["subscribe", "unsubscribe", "ping", "pong", "stats"],
                    },
                )
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.debug("WebSocket session %s closed with error: %s", session.client_id, exc)
    finally:
        sender_task.cancel()
        try:
            await sender_task
        except (asyncio.CancelledError, Exception):
            pass
        manager.disconnect(session.client_id)


# ---------------------------------------------------------------------------
# Serverless Polling Fallback Endpoint (GET /ws/snapshot)
# ---------------------------------------------------------------------------


@router.get(
    "/snapshot",
    summary="Serverless-friendly real-time state & EventBus snapshot",
)
def get_realtime_snapshot(
    topics: str | None = Query(default="*", description="Comma-separated topics to filter EventBus replay"),
    after_event_id: str | None = Query(default=None, description="Cursor to return only newer EventBus events"),
    since: datetime | None = Query(default=None, description="ISO-8601 UTC lower bound for events"),
    event_limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Return recent EventBus events, live KPIs, active alerts, incidents, and latest telemetry ticks.

    Designed as a drop-in HTTP polling fallback for Vercel serverless deployments
    where persistent WebSocket connections are not supported.
    """
    settings = get_settings()
    org_id = auth.org_id
    now = utcnow()
    lookback_1h = now - timedelta(hours=1)
    requested_topics = _parse_topics_arg(topics)

    # 1. EventBus replay slice
    bus = get_event_bus()
    raw_events = bus.get_history(
        pattern="*",
        org_id=org_id,
        since=ensure_utc(since) if since else None,
        after_event_id=after_event_id,
        limit=200,
    )
    filtered_events: list[dict[str, Any]] = []
    for ev in raw_events:
        channels = map_event_to_channels(ev.topic)
        if "*" in requested_topics or any(
            t in channels or match_topic(t, ev.topic) for t in requested_topics
        ):
            filtered_events.append(ev.to_dict())
    if len(filtered_events) > event_limit:
        filtered_events = filtered_events[-event_limit:]
    last_event_id = filtered_events[-1]["id"] if filtered_events else after_event_id

    # 2. Fleet Device & ICMP/SNMP KPIs
    devices = list(
        db.execute(
            select(Device).where(Device.org_id == org_id, Device.is_deleted.is_(False))
        )
        .scalars()
        .all()
    )
    dev_map = {d.id: d for d in devices}
    status_counts: defaultdict[str, int] = defaultdict(int)
    for d in devices:
        status_counts[str(d.status).lower()] += 1

    recent_icmp = list(
        db.execute(
            select(IcmpMetricSample)
            .where(IcmpMetricSample.org_id == org_id, IcmpMetricSample.timestamp >= lookback_1h)
            .order_by(desc(IcmpMetricSample.timestamp))
            .limit(200)
        )
        .scalars()
        .all()
    )
    latest_icmp_by_dev: dict[str, IcmpMetricSample] = {}
    for s in recent_icmp:
        if s.device_id not in latest_icmp_by_dev:
            latest_icmp_by_dev[s.device_id] = s

    recent_snmp = list(
        db.execute(
            select(SnmpMetricSample)
            .where(SnmpMetricSample.org_id == org_id, SnmpMetricSample.timestamp >= lookback_1h)
            .order_by(desc(SnmpMetricSample.timestamp))
            .limit(200)
        )
        .scalars()
        .all()
    )
    latest_snmp_by_dev: dict[str, SnmpMetricSample] = {}
    for s in recent_snmp:
        if s.device_id not in latest_snmp_by_dev:
            latest_snmp_by_dev[s.device_id] = s

    recent_host = list(
        db.execute(
            select(HostMetricSample)
            .where(HostMetricSample.org_id == org_id, HostMetricSample.timestamp >= lookback_1h)
            .order_by(desc(HostMetricSample.timestamp))
            .limit(100)
        )
        .scalars()
        .all()
    )
    latest_host_by_dev: dict[str, HostMetricSample] = {}
    for s in recent_host:
        if s.device_id not in latest_host_by_dev:
            latest_host_by_dev[s.device_id] = s

    rtts = [float(s.avg_rtt_ms) for s in latest_icmp_by_dev.values() if s.avg_rtt_ms is not None]
    losses = [float(s.packet_loss_pct) for s in latest_icmp_by_dev.values() if s.packet_loss_pct is not None]
    cpus = [float(s.cpu_pct) for s in latest_snmp_by_dev.values() if s.cpu_pct is not None]
    mems = [float(s.effective_mem_pct) for s in latest_snmp_by_dev.values() if s.effective_mem_pct is not None]
    total_in_mbps = sum(float(s.if_in_mbps or 0.0) for s in latest_snmp_by_dev.values())
    total_out_mbps = sum(float(s.if_out_mbps or 0.0) for s in latest_snmp_by_dev.values())

    # 3. Active Alerts & Open Incidents
    active_alerts = list(
        db.execute(
            select(AlertEvent)
            .where(
                AlertEvent.org_id == org_id,
                AlertEvent.status.in_(["firing", "acknowledged"]),
            )
            .order_by(desc(AlertEvent.triggered_at))
            .limit(25)
        )
        .scalars()
        .all()
    )
    open_incidents = list(
        db.execute(
            select(Incident)
            .where(
                Incident.org_id == org_id,
                Incident.status.notin_(["resolved", "closed"]),
            )
            .order_by(desc(Incident.started_at))
            .limit(15)
        )
        .scalars()
        .all()
    )

    # 4. BGP & Edge Agent KPIs
    bgp_sessions = list(
        db.execute(select(BgpPeerSession).where(BgpPeerSession.org_id == org_id))
        .scalars()
        .all()
    )
    bgp_established = sum(1 for b in bgp_sessions if b.is_established)

    agents = list(
        db.execute(
            select(EdgeAgent).where(EdgeAgent.org_id == org_id, EdgeAgent.is_deleted.is_(False))
        )
        .scalars()
        .all()
    )
    agents_online = sum(1 for a in agents if not a.is_stale(stale_after_seconds=120) and a.status in {"online", "degraded"})

    # 5. Recent Syslog Ticks
    recent_syslog = list(
        db.execute(
            select(SyslogEvent)
            .where(SyslogEvent.org_id == org_id)
            .order_by(desc(SyslogEvent.timestamp))
            .limit(15)
        )
        .scalars()
        .all()
    )

    # 6. Latest per-device telemetry ticks
    telemetry_ticks: list[dict[str, Any]] = []
    for dev in devices[:25]:
        icmp_s = latest_icmp_by_dev.get(dev.id)
        snmp_s = latest_snmp_by_dev.get(dev.id)
        host_s = latest_host_by_dev.get(dev.id)
        telemetry_ticks.append(
            {
                "device_id": dev.id,
                "hostname": dev.hostname,
                "management_ip": dev.management_ip,
                "status": dev.status,
                "icmp": {
                    "avg_rtt_ms": icmp_s.avg_rtt_ms if icmp_s else None,
                    "packet_loss_pct": icmp_s.packet_loss_pct if icmp_s else None,
                    "status": icmp_s.status if icmp_s else None,
                    "timestamp": icmp_s.timestamp.isoformat() if icmp_s and icmp_s.timestamp else None,
                }
                if icmp_s
                else None,
                "snmp": {
                    "cpu_pct": snmp_s.cpu_pct if snmp_s else None,
                    "mem_pct": snmp_s.effective_mem_pct if snmp_s else None,
                    "if_in_mbps": snmp_s.if_in_mbps if snmp_s else None,
                    "if_out_mbps": snmp_s.if_out_mbps if snmp_s else None,
                    "timestamp": snmp_s.timestamp.isoformat() if snmp_s and snmp_s.timestamp else None,
                }
                if snmp_s
                else None,
                "host": {
                    "cpu_total_pct": host_s.cpu_total_pct if host_s else None,
                    "mem_used_pct": host_s.mem_used_pct if host_s else None,
                    "load_1m": host_s.load_1m if host_s else None,
                    "timestamp": host_s.timestamp.isoformat() if host_s and host_s.timestamp else None,
                }
                if host_s
                else None,
            }
        )

    critical_alerts = sum(
        1 for a in active_alerts if str(a.severity).lower() in {"critical", "emergency"}
    )

    return {
        "generated_at": now.isoformat(),
        "org_id": org_id,
        "runtime": "vercel-serverless" if settings.is_vercel else "standard",
        "websocket_supported": not settings.is_vercel,
        "cursor": last_event_id,
        "events": filtered_events,
        "event_bus": bus.stats(),
        "ws_stats": get_ws_manager().stats(),
        "kpis": {
            "devices_total": len(devices),
            "devices_up": status_counts.get("up", 0),
            "devices_warning": status_counts.get("warning", 0),
            "devices_degraded": status_counts.get("degraded", 0),
            "devices_down": status_counts.get("down", 0) + status_counts.get("unreachable", 0),
            "avg_rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "avg_packet_loss_pct": round(sum(losses) / len(losses), 2) if losses else 0.0,
            "avg_cpu_pct": round(sum(cpus) / len(cpus), 2) if cpus else None,
            "avg_mem_pct": round(sum(mems) / len(mems), 2) if mems else None,
            "total_ingress_mbps": round(total_in_mbps, 2),
            "total_egress_mbps": round(total_out_mbps, 2),
            "active_alerts_count": len(active_alerts),
            "critical_alerts_count": critical_alerts,
            "open_incidents_count": len(open_incidents),
            "bgp_sessions_total": len(bgp_sessions),
            "bgp_sessions_established": bgp_established,
            "edge_agents_total": len(agents),
            "edge_agents_online": agents_online,
        },
        "active_alerts": [
            {
                **a.to_dict(),
                "device_hostname": dev_map[a.device_id].hostname if a.device_id in dev_map else None,
            }
            for a in active_alerts
        ],
        "open_incidents": [inc.to_dict() for inc in open_incidents],
        "latest_telemetry": telemetry_ticks,
        "recent_syslog": [s.to_dict() for s in recent_syslog],
    }
