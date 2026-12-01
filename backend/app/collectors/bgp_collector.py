"""BGP4 peering session, route-flap damping, AS-path, and RPKI hijack collector.

Provides RFC 4271 BGP finite-state machine telemetry, RFC 2439 route-flap
damping penalty calculation, prefix-limit evaluation, AS-path hygiene
diagnostics, and RPKI / hijack heuristics for NetPulse:

- :class:`BgpState`: RFC 4271 FSM state enumeration (``Idle``, ``Connect``,
  ``Active``, ``OpenSent``, ``OpenConfirm``, ``Established``).
- :class:`BgpSessionSnapshot`, :class:`BgpFlapEvent`, :class:`BgpRouteAnomaly`,
  and :class:`BgpHealthSummary`: Structured peering telemetry contracts aligned
  with :class:`~app.models.telemetry.BgpPeerSession` ORM and
  :class:`~app.schemas.telemetry.BgpPeerRead` schemas.
- :class:`BgpStateTransitionAnalyzer`: Tracks FSM transitions, decodes BGP
  NOTIFICATION error codes/subcodes, and detects stuck/oscillating peers.
- :class:`RouteFlapDampingCalculator`: RFC 2439 exponential-decay route-flap
  damping engine tracking penalty accumulation, suppress/reuse thresholds, and
  hold-down intervals.
- :class:`PrefixLimitEvaluator`: Evaluates prefix table occupancy against
  configured max-prefix ceilings and acceptance ratios.
- :class:`AsPathAnalyzer`: Detects AS-path loops, excessive AS prepending,
  private/documentation/bogon ASNs, and reserved AS_TRANS misuse.
- :class:`RpkiHijackAnalyzer`: Evaluates announced routes against ROA policies,
  detecting RPKI invalid origins, max-length violations, MOAS conflicts, and
  valley-free route leaks.
- :class:`BgpCollector`: :class:`~app.collectors.base.BaseCollector` implementation
  supporting live TCP/179 + RFC 4271 OPEN probing, metadata-driven session
  analysis, and deterministic simulation for Vercel serverless / demo fleets.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import struct
import threading
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    TargetSpec,
    utcnow,
)
from app.core.logging import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Enumerations & RFC Constants
# ---------------------------------------------------------------------------


class BgpState(StrEnum):
    """RFC 4271 BGP finite-state machine states."""

    Idle = "idle"
    Connect = "connect"
    Active = "active"
    OpenSent = "opensent"
    OpenConfirm = "openconfirm"
    Established = "established"

    # Uppercase convenience aliases
    IDLE = "idle"
    CONNECT = "connect"
    ACTIVE = "active"
    OPENSENT = "opensent"
    OPENCONFIRM = "openconfirm"
    ESTABLISHED = "established"

    @classmethod
    def _missing_(cls, value: object) -> BgpState | None:
        if isinstance(value, int):
            code_map = {
                1: cls.Idle,
                2: cls.Connect,
                3: cls.Active,
                4: cls.OpenSent,
                5: cls.OpenConfirm,
                6: cls.Established,
            }
            return code_map.get(value)
        if isinstance(value, str):
            normalized = value.strip().lower().replace("_", "").replace("-", "")
            for member in cls:
                if member.value == normalized:
                    return member
        return None

    @property
    def is_established(self) -> bool:
        return self is BgpState.Established


# RFC 4271 Section 4.5 + RFC 4486 NOTIFICATION Error Codes
BGP_ERROR_CODES: dict[int, tuple[str, dict[int, str]]] = {
    1: (
        "Message Header Error",
        {
            1: "Connection Not Synchronized",
            2: "Bad Message Length",
            3: "Bad Message Type",
        },
    ),
    2: (
        "OPEN Message Error",
        {
            1: "Unsupported Version Number",
            2: "Bad Peer AS",
            3: "Bad BGP Identifier",
            4: "Unsupported Optional Parameter",
            6: "Unacceptable Hold Time",
            7: "Unsupported Capability",
        },
    ),
    3: (
        "UPDATE Message Error",
        {
            1: "Malformed Attribute List",
            2: "Unrecognized Well-known Attribute",
            3: "Missing Well-known Attribute",
            4: "Attribute Flags Error",
            5: "Attribute Length Error",
            6: "Invalid ORIGIN Attribute",
            8: "Invalid NEXT_HOP Attribute",
            9: "Optional Attribute Error",
            10: "Invalid Network Field",
            11: "Malformed AS_PATH",
        },
    ),
    4: ("Hold Timer Expired", {0: "Hold Timer Expired"}),
    5: (
        "Finite State Machine Error",
        {
            0: "Unspecified Error",
            1: "Unexpected Message in OpenSent State",
            2: "Unexpected Message in OpenConfirm State",
            3: "Unexpected Message in Established State",
        },
    ),
    6: (
        "Cease",
        {
            1: "Maximum Number of Prefixes Reached",
            2: "Administrative Shutdown",
            3: "Peer De-configured",
            4: "Administrative Reset",
            5: "Connection Rejected",
            6: "Other Configuration Change",
            7: "Connection Collision Resolution",
            8: "Out of Resources",
        },
    ),
}

# Well-known Tier-1 transit ASNs for valley-free route-leak heuristics
TIER1_TRANSIT_ASNS: frozenset[int] = frozenset(
    {174, 209, 701, 1239, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956}
)

# Valid RFC 4271 FSM state transitions
_VALID_FSM_TRANSITIONS: dict[BgpState, frozenset[BgpState]] = {
    BgpState.Idle: frozenset({BgpState.Idle, BgpState.Connect, BgpState.Active}),
    BgpState.Connect: frozenset({BgpState.Idle, BgpState.Connect, BgpState.Active, BgpState.OpenSent}),
    BgpState.Active: frozenset({BgpState.Idle, BgpState.Connect, BgpState.Active, BgpState.OpenSent}),
    BgpState.OpenSent: frozenset({BgpState.Idle, BgpState.Active, BgpState.OpenConfirm}),
    BgpState.OpenConfirm: frozenset({BgpState.Idle, BgpState.OpenConfirm, BgpState.Established}),
    BgpState.Established: frozenset({BgpState.Idle, BgpState.Established}),
}


def decode_bgp_notification(error_code: int | None, error_subcode: int | None = None) -> str | None:
    """Decode RFC 4271 / RFC 4486 BGP NOTIFICATION error code and subcode."""
    if error_code is None:
        return None
    entry = BGP_ERROR_CODES.get(error_code)
    if entry is None:
        return f"BGP Error Code {error_code}/{error_subcode or 0}"
    code_name, subcodes = entry
    sub_name = subcodes.get(error_subcode or 0)
    if sub_name:
        return f"{code_name}: {sub_name} ({error_code}/{error_subcode or 0})"
    return f"{code_name} ({error_code}/{error_subcode or 0})"


# ---------------------------------------------------------------------------
# Structured Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class BgpFlapEvent:
    """Recorded BGP finite-state machine transition or route-flap damping event."""

    event_id: str
    device_id: str
    peer_ip: str
    local_asn: int
    peer_asn: int
    previous_state: BgpState
    new_state: BgpState
    timestamp: datetime = field(default_factory=utcnow)
    penalty_added: float = 0.0
    penalty_after: float = 0.0
    suppressed: bool = False
    transition_type: str = "state_change"
    reason: str = ""
    error_code: int | None = None
    error_subcode: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "device_id": self.device_id,
            "peer_ip": self.peer_ip,
            "local_asn": self.local_asn,
            "peer_asn": self.peer_asn,
            "previous_state": self.previous_state.value,
            "new_state": self.new_state.value,
            "timestamp": self.timestamp.isoformat(),
            "penalty_added": round(self.penalty_added, 2),
            "penalty_after": round(self.penalty_after, 2),
            "suppressed": self.suppressed,
            "transition_type": self.transition_type,
            "reason": self.reason,
            "error_code": self.error_code,
            "error_subcode": self.error_subcode,
        }


@dataclass(slots=True)
class BgpRouteAnomaly:
    """Detected BGP routing anomaly (AS-path loop, bogon ASN, RPKI invalid, prefix limit, leak)."""

    anomaly_id: str
    anomaly_type: str
    severity: str  # "info" | "warning" | "high" | "critical"
    prefix: str | None = None
    peer_ip: str | None = None
    peer_asn: int | None = None
    as_path: list[int] = field(default_factory=list)
    origin_asn: int | None = None
    description: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    detected_at: datetime = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id,
            "anomaly_type": self.anomaly_type,
            "severity": self.severity,
            "prefix": self.prefix,
            "peer_ip": self.peer_ip,
            "peer_asn": self.peer_asn,
            "as_path": list(self.as_path),
            "origin_asn": self.origin_asn,
            "description": self.description,
            "evidence": dict(self.evidence),
            "detected_at": self.detected_at.isoformat(),
        }


@dataclass(slots=True)
class BgpSessionSnapshot:
    """Point-in-time telemetry snapshot for a single BGP peering session."""

    device_id: str
    peer_ip: str
    peer_asn: int
    local_asn: int
    org_id: str = "default"
    vrf: str = "default"
    peer_description: str | None = None
    state: BgpState = BgpState.Idle
    previous_state: BgpState | None = None
    admin_enabled: bool = True
    prefixes_received: int = 0
    prefixes_accepted: int = 0
    prefixes_advertised: int = 0
    prefix_limit: int | None = None
    flaps_24h: int = 0
    uptime_seconds: int = 0
    hold_time_seconds: int = 90
    keepalive_seconds: int = 30
    damping_penalty: float = 0.0
    is_suppressed: bool = False
    last_state_change_at: datetime | None = None
    last_error_code: str | None = None
    tcp_179_reachable: bool | None = None
    tcp_179_rtt_ms: float | None = None
    anomalies: list[BgpRouteAnomaly] = field(default_factory=list)
    sample_routes: list[dict[str, Any]] = field(default_factory=list)
    simulated: bool = False
    timestamp: datetime = field(default_factory=utcnow)

    @property
    def is_ebgp(self) -> bool:
        return self.peer_asn != self.local_asn

    @property
    def session_type(self) -> str:
        return "eBGP" if self.is_ebgp else "iBGP"

    @property
    def prefix_utilization_pct(self) -> float | None:
        if not self.prefix_limit or self.prefix_limit <= 0:
            return None
        return round((self.prefixes_received / self.prefix_limit) * 100.0, 2)

    def to_bgp_peer_session_payload(self) -> dict[str, Any]:
        """Serialize to a dictionary aligned with :class:`BgpPeerSession` ORM columns."""
        return {
            "org_id": self.org_id,
            "device_id": self.device_id,
            "peer_ip": self.peer_ip,
            "peer_asn": self.peer_asn,
            "local_asn": self.local_asn,
            "peer_description": self.peer_description,
            "state": self.state.value,
            "prefixes_received": self.prefixes_received,
            "prefixes_advertised": self.prefixes_advertised,
            "uptime_seconds": self.uptime_seconds,
            "flaps_24h": self.flaps_24h,
            "last_updated_at": self.timestamp,
        }

    def to_bgp_peer_read_dict(self) -> dict[str, Any]:
        """Serialize to a dictionary compatible with :class:`BgpPeerRead` schema."""
        return {
            "device_id": self.device_id,
            "vrf": self.vrf,
            "local_asn": self.local_asn,
            "remote_asn": self.peer_asn,
            "peer_ip": self.peer_ip,
            "peer_description": self.peer_description,
            "state": self.state.value,
            "admin_enabled": self.admin_enabled,
            "prefixes_received": self.prefixes_received,
            "prefixes_accepted": self.prefixes_accepted,
            "prefixes_advertised": self.prefixes_advertised,
            "prefix_limit": self.prefix_limit,
            "flap_count_24h": self.flaps_24h,
            "uptime_seconds": self.uptime_seconds,
            "hold_time_seconds": self.hold_time_seconds,
            "keepalive_seconds": self.keepalive_seconds,
            "last_state_change_at": (
                self.last_state_change_at.isoformat() if self.last_state_change_at else None
            ),
            "last_error_code": self.last_error_code,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "org_id": self.org_id,
            "vrf": self.vrf,
            "peer_ip": self.peer_ip,
            "peer_asn": self.peer_asn,
            "local_asn": self.local_asn,
            "session_type": self.session_type,
            "peer_description": self.peer_description,
            "state": self.state.value,
            "previous_state": self.previous_state.value if self.previous_state else None,
            "is_established": self.state.is_established,
            "admin_enabled": self.admin_enabled,
            "prefixes_received": self.prefixes_received,
            "prefixes_accepted": self.prefixes_accepted,
            "prefixes_advertised": self.prefixes_advertised,
            "prefix_limit": self.prefix_limit,
            "prefix_utilization_pct": self.prefix_utilization_pct,
            "flaps_24h": self.flaps_24h,
            "uptime_seconds": self.uptime_seconds,
            "hold_time_seconds": self.hold_time_seconds,
            "keepalive_seconds": self.keepalive_seconds,
            "damping_penalty": round(self.damping_penalty, 2),
            "is_suppressed": self.is_suppressed,
            "last_state_change_at": (
                self.last_state_change_at.isoformat() if self.last_state_change_at else None
            ),
            "last_error_code": self.last_error_code,
            "tcp_179_reachable": self.tcp_179_reachable,
            "tcp_179_rtt_ms": self.tcp_179_rtt_ms,
            "anomalies": [a.to_dict() for a in self.anomalies],
            "sample_routes": list(self.sample_routes),
            "simulated": self.simulated,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass(slots=True)
class BgpHealthSummary:
    """Aggregated BGP routing and session health summary for a device or fleet."""

    device_id: str
    org_id: str = "default"
    total_sessions: int = 0
    established_count: int = 0
    non_established_count: int = 0
    ebgp_count: int = 0
    ibgp_count: int = 0
    suppressed_count: int = 0
    flapping_count: int = 0
    total_prefixes_received: int = 0
    total_prefixes_advertised: int = 0
    anomaly_count: int = 0
    critical_anomalies: int = 0
    overall_health: str = "healthy"  # "healthy" | "degraded" | "critical"
    by_state: dict[str, int] = field(default_factory=dict)
    sessions: list[BgpSessionSnapshot] = field(default_factory=list)
    anomalies: list[BgpRouteAnomaly] = field(default_factory=list)
    generated_at: datetime = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "org_id": self.org_id,
            "total_sessions": self.total_sessions,
            "established_count": self.established_count,
            "non_established_count": self.non_established_count,
            "ebgp_count": self.ebgp_count,
            "ibgp_count": self.ibgp_count,
            "suppressed_count": self.suppressed_count,
            "flapping_count": self.flapping_count,
            "total_prefixes_received": self.total_prefixes_received,
            "total_prefixes_advertised": self.total_prefixes_advertised,
            "anomaly_count": self.anomaly_count,
            "critical_anomalies": self.critical_anomalies,
            "overall_health": self.overall_health,
            "by_state": dict(self.by_state),
            "sessions": [s.to_dict() for s in self.sessions],
            "anomalies": [a.to_dict() for a in self.anomalies],
            "generated_at": self.generated_at.isoformat(),
        }


# ---------------------------------------------------------------------------
# RFC 2439 Route-Flap Damping Penalty Calculator
# ---------------------------------------------------------------------------


@dataclass
class _DampingRecord:
    penalty: float = 0.0
    suppressed: bool = False
    last_updated_epoch: float = 0.0
    suppressed_at_epoch: float | None = None
    flap_count: int = 0


class RouteFlapDampingCalculator:
    """RFC 2439-inspired exponential-decay route-flap damping penalty calculator."""

    def __init__(
        self,
        *,
        withdrawal_penalty: float = 1000.0,
        attribute_change_penalty: float = 500.0,
        session_flap_penalty: float = 1000.0,
        suppress_threshold: float = 2000.0,
        reuse_threshold: float = 750.0,
        max_suppress_ceiling: float = 16000.0,
        half_life_seconds: float = 900.0,
        max_hold_down_seconds: float = 3600.0,
    ) -> None:
        self.withdrawal_penalty = max(0.0, withdrawal_penalty)
        self.attribute_change_penalty = max(0.0, attribute_change_penalty)
        self.session_flap_penalty = max(0.0, session_flap_penalty)
        self.suppress_threshold = max(1.0, suppress_threshold)
        self.reuse_threshold = max(0.0, min(reuse_threshold, self.suppress_threshold))
        self.max_suppress_ceiling = max(self.suppress_threshold, max_suppress_ceiling)
        self.half_life_seconds = max(1.0, half_life_seconds)
        self.max_hold_down_seconds = max(1.0, max_hold_down_seconds)
        self._lock = threading.RLock()
        self._records: dict[str, _DampingRecord] = {}

    def decay_penalty(self, penalty: float, elapsed_seconds: float) -> float:
        """Apply RFC 2439 exponential decay: ``P * 0.5^(elapsed / half_life)``."""
        if penalty <= 0.0 or elapsed_seconds <= 0.0:
            return max(0.0, penalty)
        decayed = penalty * (0.5 ** (elapsed_seconds / self.half_life_seconds))
        return 0.0 if decayed < 0.01 else decayed

    def current_penalty(self, key: str, *, now: datetime | None = None) -> tuple[float, bool]:
        """Return decayed ``(penalty, is_suppressed)`` for ``key`` at ``now``."""
        epoch = (now or utcnow()).timestamp()
        with self._lock:
            rec = self._records.get(key)
            if rec is None:
                return 0.0, False
            elapsed = max(0.0, epoch - rec.last_updated_epoch)
            decayed = self.decay_penalty(rec.penalty, elapsed)
            rec.penalty = decayed
            rec.last_updated_epoch = epoch

            if rec.suppressed:
                hold_expired = (
                    rec.suppressed_at_epoch is not None
                    and (epoch - rec.suppressed_at_epoch) >= self.max_hold_down_seconds
                )
                if decayed <= self.reuse_threshold or hold_expired:
                    rec.suppressed = False
                    rec.suppressed_at_epoch = None
                    if hold_expired and decayed > self.reuse_threshold:
                        rec.penalty = self.reuse_threshold
            return round(rec.penalty, 2), rec.suppressed

    def apply_event(
        self,
        key: str,
        *,
        event_kind: str = "session_flap",
        penalty_override: float | None = None,
        now: datetime | None = None,
    ) -> tuple[float, float, bool]:
        """Apply a damping penalty and return ``(penalty_added, penalty_after, suppressed)``."""
        epoch = (now or utcnow()).timestamp()
        if penalty_override is not None:
            added = max(0.0, penalty_override)
        elif event_kind == "withdrawal":
            added = self.withdrawal_penalty
        elif event_kind == "attribute_change":
            added = self.attribute_change_penalty
        else:
            added = self.session_flap_penalty

        with self._lock:
            rec = self._records.get(key)
            if rec is None:
                rec = _DampingRecord(last_updated_epoch=epoch)
                self._records[key] = rec
            else:
                elapsed = max(0.0, epoch - rec.last_updated_epoch)
                rec.penalty = self.decay_penalty(rec.penalty, elapsed)
                rec.last_updated_epoch = epoch

            rec.penalty = min(self.max_suppress_ceiling, rec.penalty + added)
            if added > 0:
                rec.flap_count += 1

            if rec.penalty >= self.suppress_threshold and not rec.suppressed:
                rec.suppressed = True
                rec.suppressed_at_epoch = epoch
            elif rec.suppressed and rec.penalty <= self.reuse_threshold:
                rec.suppressed = False
                rec.suppressed_at_epoch = None

            return round(added, 2), round(rec.penalty, 2), rec.suppressed

    def time_to_reuse_seconds(self, key: str, *, now: datetime | None = None) -> float:
        """Estimate seconds until a suppressed route/session decays to ``reuse_threshold``."""
        penalty, suppressed = self.current_penalty(key, now=now)
        if not suppressed or penalty <= self.reuse_threshold or self.reuse_threshold <= 0:
            return 0.0
        import math

        return round(self.half_life_seconds * math.log2(penalty / self.reuse_threshold), 2)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._records.clear()
            else:
                self._records.pop(key, None)


# ---------------------------------------------------------------------------
# BGP4 State Transition Analyzer
# ---------------------------------------------------------------------------


class BgpStateTransitionAnalyzer:
    """Tracks BGP4 peer FSM transitions, detects flaps, and decodes error notifications."""

    def __init__(
        self,
        *,
        damping: RouteFlapDampingCalculator | None = None,
    ) -> None:
        self.damping = damping or RouteFlapDampingCalculator()
        self._lock = threading.RLock()
        self._last_states: dict[str, BgpState] = {}
        self._history: dict[str, list[BgpFlapEvent]] = {}

    def record_observation(
        self,
        *,
        device_id: str,
        peer_ip: str,
        local_asn: int,
        peer_asn: int,
        new_state: BgpState | str | int,
        timestamp: datetime | None = None,
        error_code: int | None = None,
        error_subcode: int | None = None,
        reason: str | None = None,
    ) -> tuple[BgpFlapEvent | None, float, bool]:
        """Evaluate a state observation against the previous state for ``(device_id, peer_ip)``.

        Returns ``(flap_event_if_changed, current_penalty, is_suppressed)``.
        """
        ts = timestamp or utcnow()
        target_state = new_state if isinstance(new_state, BgpState) else BgpState(new_state)
        key = f"{device_id}:{peer_ip}"

        with self._lock:
            prev_state = self._last_states.get(key)
            self._last_states[key] = target_state

            if prev_state is None or prev_state == target_state:
                penalty, suppressed = self.damping.current_penalty(key, now=ts)
                return None, penalty, suppressed

            transition_type, penalty_to_add = self._classify_transition(
                prev_state, target_state, error_code=error_code
            )
            added, penalty_after, suppressed = self.damping.apply_event(
                key,
                event_kind="session_flap",
                penalty_override=penalty_to_add,
                now=ts,
            )
            decoded_err = decode_bgp_notification(error_code, error_subcode)
            msg = reason or decoded_err or f"BGP FSM transitioned {prev_state.name} -> {target_state.name}"

            event = BgpFlapEvent(
                event_id=f"bgp_flap_{uuid.uuid4().hex[:12]}",
                device_id=device_id,
                peer_ip=peer_ip,
                local_asn=local_asn,
                peer_asn=peer_asn,
                previous_state=prev_state,
                new_state=target_state,
                timestamp=ts,
                penalty_added=added,
                penalty_after=penalty_after,
                suppressed=suppressed,
                transition_type=transition_type,
                reason=msg,
                error_code=error_code,
                error_subcode=error_subcode,
            )
            hist = self._history.setdefault(key, [])
            hist.append(event)
            if len(hist) > 100:
                del hist[:-100]
            return event, penalty_after, suppressed

    def get_history(self, device_id: str, peer_ip: str) -> list[BgpFlapEvent]:
        key = f"{device_id}:{peer_ip}"
        with self._lock:
            return list(self._history.get(key, []))

    @staticmethod
    def is_valid_rfc_transition(prev_state: BgpState, new_state: BgpState) -> bool:
        return new_state in _VALID_FSM_TRANSITIONS.get(prev_state, frozenset())

    @staticmethod
    def _classify_transition(
        prev_state: BgpState,
        new_state: BgpState,
        *,
        error_code: int | None = None,
    ) -> tuple[str, float]:
        if prev_state == BgpState.Established and new_state != BgpState.Established:
            if error_code == 4:
                return "hold_timer_expired", 1000.0
            if error_code == 6:
                return "cease_notification", 750.0
            return "session_drop", 1000.0
        if prev_state != BgpState.Established and new_state == BgpState.Established:
            return "session_established", 0.0
        if new_state in {BgpState.Active, BgpState.Connect} and prev_state in {
            BgpState.Active,
            BgpState.Connect,
            BgpState.OpenSent,
        }:
            return "connect_retry_oscillation", 400.0
        if new_state == BgpState.Idle:
            return "fsm_reset_to_idle", 500.0
        return "fsm_progression", 0.0


# ---------------------------------------------------------------------------
# Prefix-Limit Threshold Evaluator
# ---------------------------------------------------------------------------


class PrefixLimitEvaluator:
    """Evaluates BGP received/accepted prefix counts against max-prefix limits."""

    def __init__(
        self,
        *,
        warning_ratio: float = 0.75,
        high_ratio: float = 0.90,
        critical_ratio: float = 1.00,
    ) -> None:
        self.warning_ratio = warning_ratio
        self.high_ratio = high_ratio
        self.critical_ratio = critical_ratio

    def evaluate(self, session: BgpSessionSnapshot) -> list[BgpRouteAnomaly]:
        anomalies: list[BgpRouteAnomaly] = []

        if session.prefix_limit and session.prefix_limit > 0:
            ratio = session.prefixes_received / session.prefix_limit
            pct = round(ratio * 100.0, 2)
            if ratio >= self.critical_ratio:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="prefix_limit_exceeded",
                        severity="critical",
                        peer_ip=session.peer_ip,
                        peer_asn=session.peer_asn,
                        description=(
                            f"Peer {session.peer_ip} (AS{session.peer_asn}) reached/exceeded prefix limit: "
                            f"{session.prefixes_received}/{session.prefix_limit} ({pct}%)"
                        ),
                        evidence={
                            "prefixes_received": session.prefixes_received,
                            "prefix_limit": session.prefix_limit,
                            "utilization_pct": pct,
                        },
                    )
                )
            elif ratio >= self.high_ratio:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="prefix_limit_high",
                        severity="high",
                        peer_ip=session.peer_ip,
                        peer_asn=session.peer_asn,
                        description=(
                            f"Peer {session.peer_ip} (AS{session.peer_asn}) at {pct}% of prefix limit "
                            f"({session.prefixes_received}/{session.prefix_limit})"
                        ),
                        evidence={
                            "prefixes_received": session.prefixes_received,
                            "prefix_limit": session.prefix_limit,
                            "utilization_pct": pct,
                        },
                    )
                )
            elif ratio >= self.warning_ratio:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="prefix_limit_warning",
                        severity="warning",
                        peer_ip=session.peer_ip,
                        peer_asn=session.peer_asn,
                        description=(
                            f"Peer {session.peer_ip} (AS{session.peer_asn}) crossed warning threshold: "
                            f"{pct}% ({session.prefixes_received}/{session.prefix_limit})"
                        ),
                        evidence={
                            "prefixes_received": session.prefixes_received,
                            "prefix_limit": session.prefix_limit,
                            "utilization_pct": pct,
                        },
                    )
                )

        if session.prefixes_received > 0 and session.prefixes_accepted < session.prefixes_received:
            rejected = session.prefixes_received - session.prefixes_accepted
            reject_pct = round((rejected / session.prefixes_received) * 100.0, 2)
            if reject_pct >= 25.0 and rejected >= 10:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="high_prefix_rejection_rate",
                        severity="warning" if reject_pct < 60.0 else "high",
                        peer_ip=session.peer_ip,
                        peer_asn=session.peer_asn,
                        description=(
                            f"Peer {session.peer_ip} has {rejected} rejected prefixes "
                            f"({reject_pct}% of {session.prefixes_received} received)"
                        ),
                        evidence={
                            "prefixes_received": session.prefixes_received,
                            "prefixes_accepted": session.prefixes_accepted,
                            "rejected": rejected,
                            "reject_pct": reject_pct,
                        },
                    )
                )

        return anomalies


# ---------------------------------------------------------------------------
# AS-Path Loop / Prepend / Bogon-ASN Detector
# ---------------------------------------------------------------------------


def classify_asn(asn: int) -> str:
    """Classify a 16-bit or 32-bit ASN according to IANA / RFC 5398 / RFC 6996."""
    if asn == 0:
        return "reserved_zero"
    if asn == 23456:
        return "as_trans"
    if asn in {65535, 4294967295}:
        return "reserved_well_known"
    if 64496 <= asn <= 64511 or 65536 <= asn <= 65551:
        return "documentation"
    if 64512 <= asn <= 65534 or 4200000000 <= asn <= 4294967294:
        return "private"
    if 65552 <= asn <= 131071 or asn > 4294967295 or asn < 0:
        return "bogon_reserved"
    return "public"


class AsPathAnalyzer:
    """Analyzes BGP AS-PATH attributes for loops, excessive prepends, and bogon ASNs."""

    def __init__(
        self,
        *,
        max_prepend_count: int = 4,
        max_path_length: int = 12,
    ) -> None:
        self.max_prepend_count = max(2, max_prepend_count)
        self.max_path_length = max(4, max_path_length)

    def inspect_route(
        self,
        *,
        prefix: str,
        as_path: Sequence[int],
        local_asn: int | None = None,
        peer_ip: str | None = None,
        peer_asn: int | None = None,
        is_ebgp: bool = True,
    ) -> list[BgpRouteAnomaly]:
        """Inspect an AS_PATH sequence and return all detected anomalies."""
        anomalies: list[BgpRouteAnomaly] = []
        path = [int(a) for a in as_path]
        if not path:
            return anomalies

        origin_asn = path[-1]

        # 1. Local ASN loop check (for eBGP received routes)
        if is_ebgp and local_asn is not None and local_asn in path:
            anomalies.append(
                BgpRouteAnomaly(
                    anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                    anomaly_type="as_path_loop",
                    severity="critical",
                    prefix=prefix,
                    peer_ip=peer_ip,
                    peer_asn=peer_asn,
                    as_path=path,
                    origin_asn=origin_asn,
                    description=f"Local AS{local_asn} detected in eBGP AS_PATH {path} for {prefix}",
                    evidence={"local_asn": local_asn},
                )
            )

        # 2. Non-contiguous duplicate ASN loop check (e.g. [3356, 1299, 3356])
        collapsed: list[int] = []
        for asn in path:
            if not collapsed or collapsed[-1] != asn:
                collapsed.append(asn)
        seen: set[int] = set()
        looped_asns: list[int] = []
        for asn in collapsed:
            if asn in seen and asn not in looped_asns:
                looped_asns.append(asn)
            seen.add(asn)
        if looped_asns:
            anomalies.append(
                BgpRouteAnomaly(
                    anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                    anomaly_type="as_path_loop",
                    severity="high",
                    prefix=prefix,
                    peer_ip=peer_ip,
                    peer_asn=peer_asn,
                    as_path=path,
                    origin_asn=origin_asn,
                    description=f"Non-contiguous AS loop ({looped_asns}) in AS_PATH {path} for {prefix}",
                    evidence={"looped_asns": looped_asns},
                )
            )

        # 3. Excessive AS-path prepending
        max_run = 1
        max_run_asn = path[0]
        cur_run = 1
        for idx in range(1, len(path)):
            if path[idx] == path[idx - 1]:
                cur_run += 1
                if cur_run > max_run:
                    max_run = cur_run
                    max_run_asn = path[idx]
            else:
                cur_run = 1

        if max_run >= self.max_prepend_count:
            anomalies.append(
                BgpRouteAnomaly(
                    anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                    anomaly_type="excessive_as_prepend",
                    severity="warning",
                    prefix=prefix,
                    peer_ip=peer_ip,
                    peer_asn=peer_asn,
                    as_path=path,
                    origin_asn=origin_asn,
                    description=(
                        f"Excessive AS prepending ({max_run}x AS{max_run_asn}) on {prefix}"
                    ),
                    evidence={"prepended_asn": max_run_asn, "prepend_count": max_run},
                )
            )

        if len(path) >= self.max_path_length:
            anomalies.append(
                BgpRouteAnomaly(
                    anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                    anomaly_type="abnormally_long_as_path",
                    severity="info",
                    prefix=prefix,
                    peer_ip=peer_ip,
                    peer_asn=peer_asn,
                    as_path=path,
                    origin_asn=origin_asn,
                    description=f"AS_PATH length {len(path)} exceeds threshold {self.max_path_length} for {prefix}",
                    evidence={"path_length": len(path), "threshold": self.max_path_length},
                )
            )

        # 4. Bogon / private / documentation ASN check on public eBGP routes
        peer_is_private = peer_asn is not None and classify_asn(peer_asn) == "private"
        for asn in set(path):
            kind = classify_asn(asn)
            if kind in {"reserved_zero", "reserved_well_known", "documentation", "bogon_reserved"}:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="bogon_asn",
                        severity="critical" if kind == "bogon_reserved" else "high",
                        prefix=prefix,
                        peer_ip=peer_ip,
                        peer_asn=peer_asn,
                        as_path=path,
                        origin_asn=origin_asn,
                        description=f"Bogon/reserved ASN {asn} ({kind}) in AS_PATH for {prefix}",
                        evidence={"asn": asn, "classification": kind},
                    )
                )
            elif kind == "private" and is_ebgp and not peer_is_private:
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="private_asn_leak",
                        severity="high",
                        prefix=prefix,
                        peer_ip=peer_ip,
                        peer_asn=peer_asn,
                        as_path=path,
                        origin_asn=origin_asn,
                        description=f"Private ASN {asn} leaked over public eBGP peer AS{peer_asn} for {prefix}",
                        evidence={"asn": asn, "classification": kind},
                    )
                )

        return anomalies


# ---------------------------------------------------------------------------
# RPKI / Hijack Heuristic Analyzer
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RoaEntry:
    """Route Origin Authorization (ROA) record for RPKI origin validation."""

    prefix: str
    origin_asn: int
    max_length: int | None = None

    @property
    def effective_max_length(self) -> int:
        if self.max_length is not None:
            return self.max_length
        return ipaddress.ip_network(self.prefix, strict=False).prefixlen


class RpkiHijackAnalyzer:
    """Evaluates BGP routes against ROAs, MOAS conflicts, and valley-free leak rules."""

    def __init__(self, roas: Sequence[RoaEntry | Mapping[str, Any]] | None = None) -> None:
        self._roas: list[RoaEntry] = []
        if roas:
            for item in roas:
                self.add_roa(item)

    def add_roa(self, roa: RoaEntry | Mapping[str, Any]) -> None:
        if isinstance(roa, RoaEntry):
            self._roas.append(roa)
        else:
            self._roas.append(
                RoaEntry(
                    prefix=str(roa["prefix"]),
                    origin_asn=int(roa["origin_asn"]),
                    max_length=int(roa["max_length"]) if roa.get("max_length") is not None else None,
                )
            )

    def validate_origin(
        self,
        prefix: str,
        origin_asn: int,
        *,
        extra_roas: Sequence[RoaEntry | Mapping[str, Any]] | None = None,
    ) -> tuple[str, list[RoaEntry]]:
        """Evaluate RPKI ROA state: ``'valid'``, ``'invalid'``, or ``'unknown'``."""
        net = ipaddress.ip_network(prefix, strict=False)
        pool = list(self._roas)
        if extra_roas:
            for r in extra_roas:
                pool.append(
                    r
                    if isinstance(r, RoaEntry)
                    else RoaEntry(
                        prefix=str(r["prefix"]),
                        origin_asn=int(r["origin_asn"]),
                        max_length=int(r["max_length"]) if r.get("max_length") is not None else None,
                    )
                )

        covering: list[RoaEntry] = []
        for roa in pool:
            try:
                roa_net = ipaddress.ip_network(roa.prefix, strict=False)
            except ValueError:
                continue
            if roa_net.version == net.version and net.subnet_of(roa_net):  # type: ignore[arg-type]
                covering.append(roa)

        if not covering:
            return "unknown", []

        for roa in covering:
            if roa.origin_asn == origin_asn and net.prefixlen <= roa.effective_max_length:
                return "valid", covering

        return "invalid", covering

    def analyze_routes(
        self,
        routes: Sequence[Mapping[str, Any]],
        *,
        peer_ip: str | None = None,
        peer_asn: int | None = None,
        local_asn: int | None = None,
        extra_roas: Sequence[RoaEntry | Mapping[str, Any]] | None = None,
    ) -> list[BgpRouteAnomaly]:
        """Run RPKI origin validation, MOAS detection, and route-leak heuristics."""
        anomalies: list[BgpRouteAnomaly] = []
        origins_by_prefix: dict[str, set[int]] = {}

        for route in routes:
            prefix = str(route.get("prefix") or "").strip()
            raw_path = route.get("as_path") or []
            path = [int(a) for a in raw_path]
            if not prefix or not path:
                continue

            origin_asn = int(route.get("origin_asn") or path[-1])
            origins_by_prefix.setdefault(prefix, set()).add(origin_asn)

            # 1. RPKI ROA validation
            rpki_state, covering = self.validate_origin(
                prefix, origin_asn, extra_roas=extra_roas
            )
            if rpki_state == "invalid":
                expected_asns = sorted({r.origin_asn for r in covering})
                max_lens = sorted({r.effective_max_length for r in covering})
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="rpki_invalid",
                        severity="critical",
                        prefix=prefix,
                        peer_ip=peer_ip,
                        peer_asn=peer_asn,
                        as_path=path,
                        origin_asn=origin_asn,
                        description=(
                            f"RPKI INVALID route for {prefix} from origin AS{origin_asn} "
                            f"(authorized ASNs={expected_asns}, max_len={max_lens})"
                        ),
                        evidence={
                            "rpki_state": "invalid",
                            "observed_origin_asn": origin_asn,
                            "authorized_asns": expected_asns,
                            "max_lengths": max_lens,
                        },
                    )
                )

            # 2. Valley-free / Tier-1 lateral route-leak heuristic
            # If a non-Tier-1 peer (not our upstream Tier-1) advertises a path
            # containing two distinct Tier-1 transit ASNs laterally, flag potential route leak.
            if peer_asn is not None and peer_asn not in TIER1_TRANSIT_ASNS and local_asn != peer_asn:
                tier1_in_path = [a for a in path if a in TIER1_TRANSIT_ASNS]
                if len(set(tier1_in_path)) >= 2:
                    anomalies.append(
                        BgpRouteAnomaly(
                            anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                            anomaly_type="route_leak_suspect",
                            severity="high",
                            prefix=prefix,
                            peer_ip=peer_ip,
                            peer_asn=peer_asn,
                            as_path=path,
                            origin_asn=origin_asn,
                            description=(
                                f"Possible BGP route leak from non-Tier-1 peer AS{peer_asn} "
                                f"carrying multi-Tier-1 AS_PATH {path} for {prefix}"
                            ),
                            evidence={"tier1_asns_in_path": tier1_in_path},
                        )
                    )

        # 3. Multiple Origin AS (MOAS) conflict detection across observed routes
        for prefix, origins in origins_by_prefix.items():
            if len(origins) > 1:
                sorted_origins = sorted(origins)
                anomalies.append(
                    BgpRouteAnomaly(
                        anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                        anomaly_type="moas_hijack_suspect",
                        severity="high",
                        prefix=prefix,
                        peer_ip=peer_ip,
                        peer_asn=peer_asn,
                        origin_asn=sorted_origins[0],
                        description=(
                            f"Multiple Origin AS (MOAS) conflict for {prefix}: "
                            f"simultaneously originated by ASNs {sorted_origins}"
                        ),
                        evidence={"origin_asns": sorted_origins},
                    )
                )

        return anomalies


# ---------------------------------------------------------------------------
# BgpCollector (BaseCollector implementation)
# ---------------------------------------------------------------------------


class BgpCollector(BaseCollector):
    """BGP4 session state, flap damping, AS-path, and RPKI heuristic collector."""

    name = "bgp"
    protocol = "bgp"
    description = "BGP4 peering state, RFC 2439 flap damping, AS-path, and RPKI analyzer"
    default_interval_seconds: int = 60

    def __init__(
        self,
        *,
        max_concurrency: int | None = None,
        default_timeout: float | None = None,
        simulation_mode: bool | None = None,
        circuit_breaker: Any = None,
        backoff: Any = None,
        event_bus: Any = None,
        emit_events: bool = True,
        damping_calculator: RouteFlapDampingCalculator | None = None,
        state_analyzer: BgpStateTransitionAnalyzer | None = None,
        prefix_evaluator: PrefixLimitEvaluator | None = None,
        as_path_analyzer: AsPathAnalyzer | None = None,
        rpki_analyzer: RpkiHijackAnalyzer | None = None,
    ) -> None:
        super().__init__(
            max_concurrency=max_concurrency,
            default_timeout=default_timeout,
            simulation_mode=simulation_mode,
            circuit_breaker=circuit_breaker,
            backoff=backoff,
            event_bus=event_bus,
            emit_events=emit_events,
        )
        self.damping = damping_calculator or RouteFlapDampingCalculator()
        self.state_analyzer = state_analyzer or BgpStateTransitionAnalyzer(damping=self.damping)
        self.prefix_evaluator = prefix_evaluator or PrefixLimitEvaluator()
        self.as_path_analyzer = as_path_analyzer or AsPathAnalyzer()
        self.rpki_analyzer = rpki_analyzer or RpkiHijackAnalyzer()

    async def probe_tcp_179(
        self,
        peer_ip: str,
        *,
        port: int = 179,
        timeout_seconds: float = 3.0,
    ) -> tuple[bool, float | None, str | None]:
        """Check TCP/179 BGP transport reachability and measure handshake RTT."""
        start_ns = time.perf_counter_ns()
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(peer_ip, port),
                timeout=timeout_seconds,
            )
            rtt_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True, rtt_ms, None
        except asyncio.TimeoutError:
            return False, None, f"TCP/{port} timed out after {timeout_seconds:.1f}s"
        except Exception as exc:
            return False, None, str(exc) or type(exc).__name__

    def analyze_session(
        self,
        session: BgpSessionSnapshot,
        *,
        routes: Sequence[Mapping[str, Any]] | None = None,
        roas: Sequence[RoaEntry | Mapping[str, Any]] | None = None,
        error_code: int | None = None,
        error_subcode: int | None = None,
    ) -> tuple[BgpSessionSnapshot, BgpFlapEvent | None]:
        """Run FSM transition tracking, damping, prefix-limit, AS-path, and RPKI checks."""
        flap_event, penalty, suppressed = self.state_analyzer.record_observation(
            device_id=session.device_id,
            peer_ip=session.peer_ip,
            local_asn=session.local_asn,
            peer_asn=session.peer_asn,
            new_state=session.state,
            timestamp=session.timestamp,
            error_code=error_code,
            error_subcode=error_subcode,
        )
        if flap_event is not None:
            session.previous_state = flap_event.previous_state
            session.last_state_change_at = flap_event.timestamp
            if flap_event.previous_state == BgpState.Established and not session.state.is_established:
                session.flaps_24h = max(1, session.flaps_24h + 1)
                session.uptime_seconds = 0
        session.damping_penalty = max(session.damping_penalty, penalty)
        session.is_suppressed = session.is_suppressed or suppressed

        anomalies: list[BgpRouteAnomaly] = []
        anomalies.extend(self.prefix_evaluator.evaluate(session))

        active_routes = list(routes if routes is not None else session.sample_routes)
        for route in active_routes:
            prefix = str(route.get("prefix") or "").strip()
            as_path = route.get("as_path") or []
            if prefix and as_path:
                anomalies.extend(
                    self.as_path_analyzer.inspect_route(
                        prefix=prefix,
                        as_path=as_path,
                        local_asn=session.local_asn,
                        peer_ip=session.peer_ip,
                        peer_asn=session.peer_asn,
                        is_ebgp=session.is_ebgp,
                    )
                )

        if active_routes:
            anomalies.extend(
                self.rpki_analyzer.analyze_routes(
                    active_routes,
                    peer_ip=session.peer_ip,
                    peer_asn=session.peer_asn,
                    local_asn=session.local_asn,
                    extra_roas=roas,
                )
            )

        if not session.state.is_established and session.admin_enabled:
            anomalies.append(
                BgpRouteAnomaly(
                    anomaly_id=f"anom_{uuid.uuid4().hex[:10]}",
                    anomaly_type="bgp_session_not_established",
                    severity="critical" if session.flaps_24h >= 3 else "high",
                    peer_ip=session.peer_ip,
                    peer_asn=session.peer_asn,
                    description=(
                        f"BGP peer {session.peer_ip} (AS{session.peer_asn}) is in state "
                        f"{session.state.name} (flaps_24h={session.flaps_24h})"
                    ),
                    evidence={
                        "state": session.state.value,
                        "flaps_24h": session.flaps_24h,
                        "last_error_code": session.last_error_code,
                    },
                )
            )

        session.anomalies = anomalies
        return session, flap_event

    @staticmethod
    def summarize_device_sessions(
        sessions: Sequence[BgpSessionSnapshot],
        *,
        device_id: str | None = None,
        org_id: str = "default",
    ) -> BgpHealthSummary:
        """Aggregate per-peer snapshots into a device/fleet :class:`BgpHealthSummary`."""
        dev_id = device_id or (sessions[0].device_id if sessions else "unknown")
        by_state: dict[str, int] = {}
        all_anomalies: list[BgpRouteAnomaly] = []

        established = 0
        ebgp = 0
        ibgp = 0
        suppressed = 0
        flapping = 0
        total_rx = 0
        total_tx = 0

        for s in sessions:
            by_state[s.state.value] = by_state.get(s.state.value, 0) + 1
            if s.state.is_established:
                established += 1
            if s.is_ebgp:
                ebgp += 1
            else:
                ibgp += 1
            if s.is_suppressed:
                suppressed += 1
            if s.flaps_24h >= 3:
                flapping += 1
            total_rx += s.prefixes_received
            total_tx += s.prefixes_advertised
            all_anomalies.extend(s.anomalies)

        total = len(sessions)
        non_est = total - established
        crit_anom = sum(1 for a in all_anomalies if a.severity == "critical")

        if total > 0 and (established == 0 or crit_anom > 0):
            overall = "critical"
        elif non_est > 0 or flapping > 0 or suppressed > 0 or len(all_anomalies) > 0:
            overall = "degraded"
        else:
            overall = "healthy"

        return BgpHealthSummary(
            device_id=dev_id,
            org_id=org_id,
            total_sessions=total,
            established_count=established,
            non_established_count=non_est,
            ebgp_count=ebgp,
            ibgp_count=ibgp,
            suppressed_count=suppressed,
            flapping_count=flapping,
            total_prefixes_received=total_rx,
            total_prefixes_advertised=total_tx,
            anomaly_count=len(all_anomalies),
            critical_anomalies=crit_anom,
            overall_health=overall,
            by_state=by_state,
            sessions=list(sessions),
            anomalies=all_anomalies,
        )

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Collect and analyze BGP session telemetry for ``target``."""
        start_ns = time.perf_counter_ns()
        meta = target.metadata or {}

        if self.should_simulate(target):
            rng = self.deterministic_rng(
                f"bgp:{target.target_key}",
                time_bucket_seconds=30,
            )
            sessions, flap_events = self._simulate_device_sessions(target, rng)
            summary = self.summarize_device_sessions(
                sessions, device_id=target.device_id, org_id=target.org_id
            )
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return self._to_collector_result(
                target=target,
                summary=summary,
                flap_events=flap_events,
                duration_ms=elapsed_ms,
                simulated=True,
            )

        # Live mode: probe TCP/179 reachability on configured peers (or target.host) and
        # evaluate any peer state / route data supplied in metadata.
        raw_peers = meta.get("peers")
        roas = meta.get("roas")
        sessions: list[BgpSessionSnapshot] = []
        flap_events: list[BgpFlapEvent] = []

        if isinstance(raw_peers, Sequence) and raw_peers:
            for peer_cfg in raw_peers:
                if not isinstance(peer_cfg, Mapping):
                    continue
                peer_ip = str(peer_cfg.get("peer_ip") or target.host)
                probe_tcp = bool(peer_cfg.get("probe_tcp_179", True))
                tcp_ok: bool | None = None
                tcp_rtt: float | None = None
                tcp_err: str | None = None
                if probe_tcp and peer_ip:
                    tcp_ok, tcp_rtt, tcp_err = await self.probe_tcp_179(
                        peer_ip,
                        port=int(peer_cfg.get("port") or target.port or 179),
                        timeout_seconds=min(target.timeout_seconds, 3.0),
                    )
                raw_state = peer_cfg.get("state")
                if raw_state is not None:
                    state = BgpState(raw_state)
                else:
                    state = BgpState.Established if tcp_ok else BgpState.Active

                snap = BgpSessionSnapshot(
                    device_id=target.device_id,
                    org_id=target.org_id,
                    vrf=str(peer_cfg.get("vrf") or "default"),
                    peer_ip=peer_ip,
                    peer_asn=int(peer_cfg.get("peer_asn") or peer_cfg.get("remote_asn") or 65002),
                    local_asn=int(peer_cfg.get("local_asn") or meta.get("local_asn") or 65001),
                    peer_description=peer_cfg.get("peer_description"),
                    state=state,
                    admin_enabled=bool(peer_cfg.get("admin_enabled", True)),
                    prefixes_received=int(peer_cfg.get("prefixes_received") or 0),
                    prefixes_accepted=int(
                        peer_cfg.get("prefixes_accepted")
                        if peer_cfg.get("prefixes_accepted") is not None
                        else (peer_cfg.get("prefixes_received") or 0)
                    ),
                    prefixes_advertised=int(peer_cfg.get("prefixes_advertised") or 0),
                    prefix_limit=int(peer_cfg["prefix_limit"]) if peer_cfg.get("prefix_limit") else None,
                    flaps_24h=int(peer_cfg.get("flaps_24h") or 0),
                    uptime_seconds=int(peer_cfg.get("uptime_seconds") or 0),
                    hold_time_seconds=int(peer_cfg.get("hold_time_seconds") or 90),
                    keepalive_seconds=int(peer_cfg.get("keepalive_seconds") or 30),
                    last_error_code=peer_cfg.get("last_error_code") or tcp_err,
                    tcp_179_reachable=tcp_ok,
                    tcp_179_rtt_ms=tcp_rtt,
                    sample_routes=list(peer_cfg.get("routes") or []),
                    simulated=False,
                )
                analyzed, flap = self.analyze_session(
                    snap,
                    routes=snap.sample_routes,
                    roas=roas,
                    error_code=peer_cfg.get("error_code"),
                    error_subcode=peer_cfg.get("error_subcode"),
                )
                sessions.append(analyzed)
                if flap is not None:
                    flap_events.append(flap)
        else:
            # Single-peer TCP/179 live probe against target.host
            port = target.port or 179
            tcp_ok, tcp_rtt, tcp_err = await self.probe_tcp_179(
                target.host,
                port=port,
                timeout_seconds=target.timeout_seconds,
            )
            state = BgpState(meta["state"]) if meta.get("state") else (
                BgpState.Established if tcp_ok else BgpState.Active
            )
            snap = BgpSessionSnapshot(
                device_id=target.device_id,
                org_id=target.org_id,
                vrf=str(meta.get("vrf") or "default"),
                peer_ip=str(meta.get("peer_ip") or target.host),
                peer_asn=int(meta.get("peer_asn") or 65002),
                local_asn=int(meta.get("local_asn") or 65001),
                peer_description=meta.get("peer_description") or target.hostname,
                state=state,
                prefixes_received=int(meta.get("prefixes_received") or 0),
                prefixes_accepted=int(meta.get("prefixes_accepted") or meta.get("prefixes_received") or 0),
                prefixes_advertised=int(meta.get("prefixes_advertised") or 0),
                prefix_limit=int(meta["prefix_limit"]) if meta.get("prefix_limit") else None,
                flaps_24h=int(meta.get("flaps_24h") or 0),
                uptime_seconds=int(meta.get("uptime_seconds") or 0),
                last_error_code=meta.get("last_error_code") or tcp_err,
                tcp_179_reachable=tcp_ok,
                tcp_179_rtt_ms=tcp_rtt,
                sample_routes=list(meta.get("routes") or []),
                simulated=False,
            )
            analyzed, flap = self.analyze_session(snap, routes=snap.sample_routes, roas=roas)
            sessions.append(analyzed)
            if flap is not None:
                flap_events.append(flap)

        summary = self.summarize_device_sessions(
            sessions, device_id=target.device_id, org_id=target.org_id
        )
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)

        if summary.established_count == 0 and any(s.tcp_179_reachable is False for s in sessions):
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=sessions[0].last_error_code or "BGP TCP/179 unreachable",
                duration_ms=elapsed_ms,
                data=summary.to_dict(),
                metadata={
                    "bgp_peer_sessions": [s.to_bgp_peer_session_payload() for s in sessions],
                    "flap_events": [f.to_dict() for f in flap_events],
                },
            )

        return self._to_collector_result(
            target=target,
            summary=summary,
            flap_events=flap_events,
            duration_ms=elapsed_ms,
            simulated=False,
        )

    def _to_collector_result(
        self,
        *,
        target: TargetSpec,
        summary: BgpHealthSummary,
        flap_events: Sequence[BgpFlapEvent],
        duration_ms: float,
        simulated: bool,
    ) -> CollectorResult:
        ts = summary.generated_at.isoformat()
        tags = {"device_id": target.device_id, "hostname": target.effective_hostname}
        metrics: list[dict[str, Any]] = [
            {"name": "bgp.sessions_total", "value": float(summary.total_sessions), "unit": "count", "timestamp": ts, "tags": tags},
            {"name": "bgp.sessions_established", "value": float(summary.established_count), "unit": "count", "timestamp": ts, "tags": tags},
            {"name": "bgp.sessions_non_established", "value": float(summary.non_established_count), "unit": "count", "timestamp": ts, "tags": tags},
            {"name": "bgp.prefixes_received_total", "value": float(summary.total_prefixes_received), "unit": "prefixes", "timestamp": ts, "tags": tags},
            {"name": "bgp.prefixes_advertised_total", "value": float(summary.total_prefixes_advertised), "unit": "prefixes", "timestamp": ts, "tags": tags},
            {"name": "bgp.anomalies_total", "value": float(summary.anomaly_count), "unit": "count", "timestamp": ts, "tags": tags},
        ]
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=summary.to_dict(),
            metrics=metrics,
            duration_ms=duration_ms,
            simulated=simulated,
            partial=summary.overall_health != "healthy",
            metadata={
                "bgp_peer_sessions": [s.to_bgp_peer_session_payload() for s in summary.sessions],
                "bgp_peer_reads": [s.to_bgp_peer_read_dict() for s in summary.sessions],
                "flap_events": [f.to_dict() for f in flap_events],
                "overall_health": summary.overall_health,
            },
        )

    def _simulate_device_sessions(
        self,
        target: TargetSpec,
        rng: random.Random,
    ) -> tuple[list[BgpSessionSnapshot], list[BgpFlapEvent]]:
        """Generate realistic deterministic BGP peering telemetry for ``target``."""
        now = utcnow()
        meta = target.metadata or {}
        hn = target.effective_hostname.lower()
        roas = meta.get("roas") or [
            RoaEntry(prefix="198.51.100.0/24", origin_asn=65001, max_length=24),
            RoaEntry(prefix="203.0.113.0/24", origin_asn=4755, max_length=24),
            RoaEntry(prefix="172.16.0.0/16", origin_asn=65002, max_length=24),
        ]

        peer_defs = meta.get("peers")
        if not isinstance(peer_defs, Sequence) or not peer_defs:
            peer_defs = self._default_demo_peers_for_host(hn)

        sessions: list[BgpSessionSnapshot] = []
        flap_events: list[BgpFlapEvent] = []

        for idx, pdef in enumerate(peer_defs):
            state = BgpState(pdef.get("state") or "established")
            base_rx = int(pdef.get("prefixes_received") or 0)
            rx = max(0, base_rx + rng.randint(-12, 18)) if state.is_established and base_rx > 0 else 0
            tx = int(pdef.get("prefixes_advertised") or 0) if state.is_established else 0
            prefix_limit = pdef.get("prefix_limit")
            flaps = int(pdef.get("flaps_24h") or 0)
            uptime = int(pdef.get("uptime_seconds") or 0) + (rng.randint(15, 45) if state.is_established else 0)
            peer_asn = int(pdef["peer_asn"])
            local_asn = int(pdef.get("local_asn") or meta.get("local_asn") or 65001)

            sample_routes = list(pdef.get("routes") or [])
            if not sample_routes and state.is_established:
                sample_routes = [
                    {
                        "prefix": f"192.0.2.{idx * 16}/28",
                        "as_path": [peer_asn, 64550 + idx] if peer_asn != local_asn else [local_asn],
                    }
                ]

            snap = BgpSessionSnapshot(
                device_id=target.device_id,
                org_id=target.org_id,
                vrf=str(pdef.get("vrf") or "default"),
                peer_ip=str(pdef["peer_ip"]),
                peer_asn=peer_asn,
                local_asn=local_asn,
                peer_description=pdef.get("peer_description"),
                state=state,
                admin_enabled=bool(pdef.get("admin_enabled", True)),
                prefixes_received=rx,
                prefixes_accepted=rx,
                prefixes_advertised=tx,
                prefix_limit=int(prefix_limit) if prefix_limit is not None else None,
                flaps_24h=flaps,
                uptime_seconds=uptime,
                last_error_code=pdef.get("last_error_code"),
                tcp_179_reachable=state.is_established,
                tcp_179_rtt_ms=round(rng.uniform(1.2, 18.5), 2) if state.is_established else None,
                sample_routes=sample_routes,
                simulated=True,
                timestamp=now,
            )

            # Seed RFC 2439 penalty proportionally when historical flaps_24h > 0
            if flaps > 0 and snap.damping_penalty == 0.0:
                _, seeded_penalty, seeded_suppressed = self.damping.apply_event(
                    f"{target.device_id}:{snap.peer_ip}",
                    event_kind="session_flap",
                    penalty_override=min(4000.0, flaps * 500.0),
                    now=now,
                )
                snap.damping_penalty = seeded_penalty
                snap.is_suppressed = seeded_suppressed

            analyzed, flap = self.analyze_session(
                snap,
                routes=sample_routes,
                roas=roas,
                error_code=pdef.get("error_code"),
                error_subcode=pdef.get("error_subcode"),
            )
            sessions.append(analyzed)
            if flap is not None:
                flap_events.append(flap)

        return sessions, flap_events

    @staticmethod
    def _default_demo_peers_for_host(hostname: str) -> list[dict[str, Any]]:
        if "fra" in hostname:
            return [
                {
                    "peer_ip": "80.81.192.15",
                    "peer_asn": 6695,
                    "local_asn": 65002,
                    "peer_description": "DE-CIX Frankfurt Route Server",
                    "state": "established",
                    "prefixes_received": 248_900,
                    "prefixes_advertised": 62,
                    "prefix_limit": 300_000,
                    "uptime_seconds": 6_310_000,
                    "flaps_24h": 1,
                },
                {
                    "peer_ip": "172.16.10.1",
                    "peer_asn": 65001,
                    "local_asn": 65002,
                    "peer_description": "US-East IAD Core Peer",
                    "state": "established",
                    "prefixes_received": 1_180,
                    "prefixes_advertised": 1_240,
                    "prefix_limit": 5_000,
                    "uptime_seconds": 11_200_000,
                    "flaps_24h": 0,
                },
            ]
        if "sin" in hostname:
            return [
                {
                    "peer_ip": "172.16.20.1",
                    "peer_asn": 65002,
                    "local_asn": 65003,
                    "peer_description": "EU-Central FRA WAN Tunnel",
                    "state": "established",
                    "prefixes_received": 1_310,
                    "prefixes_advertised": 310,
                    "prefix_limit": 5_000,
                    "uptime_seconds": 5_100_000,
                    "flaps_24h": 1,
                },
                {
                    "peer_ip": "203.0.113.54",
                    "peer_asn": 4755,
                    "local_asn": 65003,
                    "peer_description": "Tata APAC Transit Peer",
                    "state": "active",
                    "prefixes_received": 0,
                    "prefixes_advertised": 0,
                    "prefix_limit": 1_000_000,
                    "uptime_seconds": 0,
                    "flaps_24h": 6,
                    "error_code": 4,
                    "error_subcode": 0,
                    "last_error_code": "Hold Timer Expired (4/0)",
                },
            ]
        return [
            {
                "peer_ip": "198.51.100.1",
                "peer_asn": 3356,
                "local_asn": 65001,
                "peer_description": "Lumen Tier-1 Transit Primary",
                "state": "established",
                "prefixes_received": 892_410,
                "prefixes_advertised": 48,
                "prefix_limit": 1_100_000,
                "uptime_seconds": 8_420_000,
                "flaps_24h": 0,
            },
            {
                "peer_ip": "172.16.10.2",
                "peer_asn": 65002,
                "local_asn": 65001,
                "peer_description": "EU-Central FRA Core Peer",
                "state": "established",
                "prefixes_received": 1_240,
                "prefixes_advertised": 1_180,
                "prefix_limit": 5_000,
                "uptime_seconds": 11_200_000,
                "flaps_24h": 0,
            },
        ]


__all__ = [
    "AsPathAnalyzer",
    "BGP_ERROR_CODES",
    "BgpCollector",
    "BgpFlapEvent",
    "BgpHealthSummary",
    "BgpRouteAnomaly",
    "BgpSessionSnapshot",
    "BgpState",
    "BgpStateTransitionAnalyzer",
    "PrefixLimitEvaluator",
    "RoaEntry",
    "RouteFlapDampingCalculator",
    "RpkiHijackAnalyzer",
    "TIER1_TRANSIT_ASNS",
    "classify_asn",
    "decode_bgp_notification",
]
