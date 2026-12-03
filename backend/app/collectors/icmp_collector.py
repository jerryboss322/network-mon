"""Async ICMP Ping, Traceroute, and MTR collector with deterministic simulation.

Provides comprehensive Layer-3 reachability and path diagnostics for NetPulse
with zero external Python dependencies:

- Structured result contracts: :class:`IcmpProbeResult`, :class:`TracerouteHop`,
  :class:`TracerouteResult`, :class:`MtrHopStats`, and :class:`MtrReport`.
- Cross-platform asynchronous ``ping`` runner using
  ``asyncio.create_subprocess_exec`` with robust parsers for Linux (iputils),
  macOS (BSD), and Windows output formats.
- Non-privileged async TCP-echo handshake fallback when raw ICMP sockets or
  setuid ``ping`` binaries are blocked (e.g. serverless / restricted containers).
- Complete RTT statistical suite: min, avg, max, p50, p95, p99, sample stddev,
  RFC 3550 inter-packet jitter, and ITU-T G.107 E-Model MOS voice quality score.
- Hop-by-hop ``traceroute`` and multi-cycle ``mtr`` runner & parser with
  automatic traceroute/ping synthesis fallback.
- Deterministic profile-driven simulation mode for Vercel/serverless runtimes.
- :class:`IcmpCollector` inheriting :class:`app.collectors.base.BaseCollector`
  and emitting :class:`app.models.telemetry.IcmpMetricSample`-compatible dicts.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import shutil
import socket
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from app.collectors.base import BaseCollector, CollectorResult, TargetSpec, utcnow
from app.core.config import get_settings
from app.core.exceptions import ProtocolTimeoutError
from app.core.logging import get_logger
from app.core.network_utils import calculate_jitter_ms, calculate_packet_loss_pct

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Regex Patterns for Cross-Platform Ping, Traceroute, and MTR Parsers
# ---------------------------------------------------------------------------

_PING_REPLY_RTT_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
_PING_REPLY_TTL_RE = re.compile(r"\bttl[=:]\s*(\d+)\b", re.IGNORECASE)
_PING_UNIX_LOSS_RE = re.compile(
    r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received",
    re.IGNORECASE,
)
_PING_WIN_STATS_RE = re.compile(
    r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+),\s*Lost\s*=\s*(\d+)",
    re.IGNORECASE,
)
_PING_UNIX_SUMMARY_RE = re.compile(
    r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
    r"([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms",
    re.IGNORECASE,
)
_PING_WIN_SUMMARY_RE = re.compile(
    r"Minimum\s*=\s*(\d+)ms,\s*Maximum\s*=\s*(\d+)ms,\s*Average\s*=\s*(\d+)ms",
    re.IGNORECASE,
)

_TRACEROUTE_HOP_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_TRACEROUTE_RTT_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*ms")
_TRACEROUTE_IP_PAREN_RE = re.compile(r"\(([0-9a-fA-F:.]+)\)")
_TRACEROUTE_BARE_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\b")

_MTR_REPORT_LINE_RE = re.compile(
    r"^\s*(\d+)\.\|\-\-\s+(\S+)\s+([0-9.]+)%\s+(\d+)\s+"
    r"([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)"
)


# ---------------------------------------------------------------------------
# Data Contracts
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class IcmpProbeResult:
    """Comprehensive ICMP/TCP reachability and latency statistics for a probe cycle."""

    device_id: str
    org_id: str
    target_ip: str
    hostname: str = ""
    timestamp: datetime = field(default_factory=utcnow)
    packets_sent: int = 4
    packets_received: int = 4
    packet_loss_pct: float = 0.0
    min_rtt_ms: float | None = None
    avg_rtt_ms: float | None = None
    max_rtt_ms: float | None = None
    p50_rtt_ms: float | None = None
    p95_rtt_ms: float | None = None
    p99_rtt_ms: float | None = None
    stddev_rtt_ms: float | None = None
    jitter_ms: float | None = None
    mos_score: float | None = None
    ttl: int | None = None
    status: Literal["up", "degraded", "down"] = "up"
    reachable: bool = True
    probe_method: str = "icmp"
    rtts_ms: list[float] = field(default_factory=list)
    simulated: bool = False
    error: str | None = None

    def to_sample_dict(self) -> dict[str, Any]:
        """Return a dictionary matching :class:`app.models.telemetry.IcmpMetricSample` columns."""
        return {
            "org_id": self.org_id,
            "device_id": self.device_id,
            "target_ip": self.target_ip,
            "timestamp": self.timestamp,
            "avg_rtt_ms": self.avg_rtt_ms,
            "min_rtt_ms": self.min_rtt_ms,
            "max_rtt_ms": self.max_rtt_ms,
            "p95_rtt_ms": self.p95_rtt_ms,
            "packet_loss_pct": self.packet_loss_pct,
            "jitter_ms": self.jitter_ms,
            "ttl": self.ttl,
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "status": self.status,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full probe result including quantiles and MOS score."""
        payload = self.to_sample_dict()
        payload["timestamp"] = self.timestamp.isoformat()
        payload.update(
            {
                "hostname": self.hostname,
                "p50_rtt_ms": self.p50_rtt_ms,
                "p99_rtt_ms": self.p99_rtt_ms,
                "stddev_rtt_ms": self.stddev_rtt_ms,
                "mos_score": self.mos_score,
                "reachable": self.reachable,
                "probe_method": self.probe_method,
                "rtts_ms": list(self.rtts_ms),
                "simulated": self.simulated,
                "error": self.error,
            }
        )
        return payload


@dataclass(slots=True)
class TracerouteHop:
    """Single hop observed along an L3 traceroute path."""

    hop_number: int
    ip_address: str | None = None
    hostname: str | None = None
    rtts_ms: list[float] = field(default_factory=list)
    avg_rtt_ms: float | None = None
    loss_pct: float = 0.0
    asn: str | None = None
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop_number": self.hop_number,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "rtts_ms": list(self.rtts_ms),
            "avg_rtt_ms": self.avg_rtt_ms,
            "loss_pct": self.loss_pct,
            "asn": self.asn,
            "timed_out": self.timed_out,
        }


@dataclass(slots=True)
class TracerouteResult:
    """End-to-end traceroute path capture."""

    target: str
    target_ip: str
    timestamp: datetime = field(default_factory=utcnow)
    max_hops: int = 30
    reached_destination: bool = False
    total_hops: int = 0
    hops: list[TracerouteHop] = field(default_factory=list)
    duration_ms: float = 0.0
    simulated: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_ip": self.target_ip,
            "timestamp": self.timestamp.isoformat(),
            "max_hops": self.max_hops,
            "reached_destination": self.reached_destination,
            "total_hops": self.total_hops,
            "hops": [hop.to_dict() for hop in self.hops],
            "duration_ms": round(self.duration_ms, 3),
            "simulated": self.simulated,
            "error": self.error,
        }


@dataclass(slots=True)
class MtrHopStats:
    """Aggregated multi-cycle MTR loss and RTT statistics for a single path hop."""

    hop_number: int
    host: str | None = None
    ip_address: str | None = None
    asn: str | None = None
    packets_sent: int = 0
    packets_received: int = 0
    loss_pct: float = 0.0
    last_rtt_ms: float | None = None
    best_rtt_ms: float | None = None
    avg_rtt_ms: float | None = None
    worst_rtt_ms: float | None = None
    stddev_rtt_ms: float | None = None
    jitter_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop_number": self.hop_number,
            "host": self.host,
            "ip_address": self.ip_address,
            "asn": self.asn,
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "loss_pct": self.loss_pct,
            "last_rtt_ms": self.last_rtt_ms,
            "best_rtt_ms": self.best_rtt_ms,
            "avg_rtt_ms": self.avg_rtt_ms,
            "worst_rtt_ms": self.worst_rtt_ms,
            "stddev_rtt_ms": self.stddev_rtt_ms,
            "jitter_ms": self.jitter_ms,
        }


@dataclass(slots=True)
class MtrReport:
    """Multi-cycle My Traceroute (MTR) diagnostic report."""

    target: str
    target_ip: str
    cycles: int = 10
    timestamp: datetime = field(default_factory=utcnow)
    hops: list[MtrHopStats] = field(default_factory=list)
    reached_destination: bool = False
    end_to_end_loss_pct: float = 0.0
    end_to_end_avg_rtt_ms: float | None = None
    duration_ms: float = 0.0
    simulated: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_ip": self.target_ip,
            "cycles": self.cycles,
            "timestamp": self.timestamp.isoformat(),
            "hops": [hop.to_dict() for hop in self.hops],
            "reached_destination": self.reached_destination,
            "end_to_end_loss_pct": self.end_to_end_loss_pct,
            "end_to_end_avg_rtt_ms": self.end_to_end_avg_rtt_ms,
            "duration_ms": round(self.duration_ms, 3),
            "simulated": self.simulated,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# RTT Statistics, Jitter, MOS Quality & Status Classification
# ---------------------------------------------------------------------------


def compute_percentile(values: Sequence[float], pct: float) -> float | None:
    """Compute a linearly interpolated percentile (0..100) over ``values``."""
    if not values:
        return None
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    clamped = min(100.0, max(0.0, pct))
    pos = (clamped / 100.0) * (len(ordered) - 1)
    lower = int(math.floor(pos))
    upper = int(math.ceil(pos))
    if lower == upper:
        return round(ordered[lower], 3)
    frac = pos - lower
    interp = ordered[lower] + (ordered[upper] - ordered[lower]) * frac
    return round(interp, 3)


def compute_rtt_statistics(rtts_ms: Sequence[float]) -> dict[str, float | None]:
    """Compute min, avg, max, p50, p95, p99, sample stddev, and RFC 3550 jitter."""
    if not rtts_ms:
        return {
            "min": None,
            "avg": None,
            "max": None,
            "p50": None,
            "p95": None,
            "p99": None,
            "stddev": None,
            "jitter": None,
        }

    vals = [max(0.0, float(v)) for v in rtts_ms]
    n = len(vals)
    avg = sum(vals) / n
    if n > 1:
        variance = sum((v - avg) ** 2 for v in vals) / (n - 1)
        stddev = math.sqrt(max(0.0, variance))
    else:
        stddev = 0.0

    jitter = calculate_jitter_ms(vals)
    return {
        "min": round(min(vals), 3),
        "avg": round(avg, 3),
        "max": round(max(vals), 3),
        "p50": compute_percentile(vals, 50.0),
        "p95": compute_percentile(vals, 95.0),
        "p99": compute_percentile(vals, 99.0),
        "stddev": round(stddev, 3),
        "jitter": round(jitter, 3),
    }


def estimate_mos_score(
    avg_rtt_ms: float | None,
    jitter_ms: float | None,
    packet_loss_pct: float,
) -> float:
    """Estimate Mean Opinion Score (MOS 1.0..4.5) using ITU-T G.107 simplified E-Model.

    Uses one-way effective delay (``avg_rtt / 2 + 2 * jitter + 10ms codec buffer``)
    and packet-loss impairment to calculate the R-factor before mapping to MOS.
    """
    if avg_rtt_ms is None or packet_loss_pct >= 100.0:
        return 1.0

    effective_latency = (max(0.0, avg_rtt_ms) * 0.5) + (max(0.0, jitter_ms or 0.0) * 2.0) + 10.0
    if effective_latency < 160.0:
        r_factor = 93.2 - (effective_latency / 40.0)
    else:
        r_factor = 93.2 - ((effective_latency - 120.0) / 10.0)

    # Packet-loss degradation factor (G.711-like sensitivity)
    r_factor -= max(0.0, packet_loss_pct) * 2.5
    r_factor = min(100.0, max(0.0, r_factor))

    if r_factor <= 0.0:
        return 1.0
    mos = 1.0 + 0.035 * r_factor + r_factor * (r_factor - 60.0) * (100.0 - r_factor) * 7e-6
    return round(min(4.5, max(1.0, mos)), 2)


def classify_icmp_status(
    packets_sent: int,
    packets_received: int,
    packet_loss_pct: float,
    avg_rtt_ms: float | None,
    *,
    degraded_loss_pct: float = 5.0,
    degraded_rtt_ms: float = 150.0,
) -> Literal["up", "degraded", "down"]:
    """Classify target reachability status into ``up``, ``degraded``, or ``down``."""
    if packets_sent <= 0 or packets_received <= 0 or packet_loss_pct >= 100.0:
        return "down"
    if packet_loss_pct >= degraded_loss_pct:
        return "degraded"
    if avg_rtt_ms is not None and avg_rtt_ms >= degraded_rtt_ms:
        return "degraded"
    return "up"


# ---------------------------------------------------------------------------
# Cross-Platform Ping Command Builder, Runner, Output Parser & TCP Fallback
# ---------------------------------------------------------------------------


def build_ping_command(
    host: str,
    *,
    count: int = 4,
    timeout_seconds: float = 3.0,
    interval_seconds: float = 0.2,
    packet_size: int = 56,
    platform_name: str | None = None,
) -> list[str]:
    """Construct a safe argv list for the host OS ``ping`` utility."""
    plat = (platform_name or sys.platform).lower()
    cnt = max(1, int(count))
    size = max(16, min(1472, int(packet_size)))
    timeout_s = max(1, int(math.ceil(timeout_seconds)))

    if plat.startswith("win"):
        timeout_ms = max(500, int(timeout_seconds * 1000))
        return ["ping", "-n", str(cnt), "-w", str(timeout_ms), "-l", str(size), host]

    if plat == "darwin":
        # macOS ping -W is milliseconds; -i supports fractional seconds >= 0.1
        timeout_ms = max(500, int(timeout_seconds * 1000))
        interval = max(0.2, interval_seconds)
        return ["ping", "-c", str(cnt), "-W", str(timeout_ms), "-i", f"{interval:.2f}", "-s", str(size), host]

    # Linux iputils-ping: -W in seconds, -i >= 0.2 for unprivileged users
    interval = max(0.2, interval_seconds)
    return [
        "ping",
        "-n",
        "-c",
        str(cnt),
        "-W",
        str(timeout_s),
        "-i",
        f"{interval:.2f}",
        "-s",
        str(size),
        host,
    ]


def parse_ping_output(
    stdout: str,
    *,
    packets_sent_expected: int = 4,
) -> dict[str, Any]:
    """Parse Linux, macOS, and Windows ``ping`` output into normalized counters and RTTs."""
    rtts: list[float] = []
    ttls: list[int] = []

    for line in stdout.splitlines():
        rtt_match = _PING_REPLY_RTT_RE.search(line)
        if rtt_match:
            val = float(rtt_match.group(1))
            if "time<" in line.lower() and val == 1.0:
                val = 0.5
            rtts.append(round(val, 3))
        ttl_match = _PING_REPLY_TTL_RE.search(line)
        if ttl_match:
            ttls.append(int(ttl_match.group(1)))

    packets_sent = packets_sent_expected
    packets_received = len(rtts)

    unix_loss = _PING_UNIX_LOSS_RE.search(stdout)
    win_loss = _PING_WIN_STATS_RE.search(stdout)
    if unix_loss:
        packets_sent = int(unix_loss.group(1))
        packets_received = int(unix_loss.group(2))
    elif win_loss:
        packets_sent = int(win_loss.group(1))
        packets_received = int(win_loss.group(2))

    packets_received = min(packets_sent, max(0, packets_received))
    loss_pct = calculate_packet_loss_pct(packets_sent, packets_received)

    stats = compute_rtt_statistics(rtts)
    # Fallback to summary line if per-packet lines were suppressed (e.g. -q)
    if stats["avg"] is None and packets_received > 0:
        unix_sum = _PING_UNIX_SUMMARY_RE.search(stdout)
        win_sum = _PING_WIN_SUMMARY_RE.search(stdout)
        if unix_sum:
            stats["min"] = round(float(unix_sum.group(1)), 3)
            stats["avg"] = round(float(unix_sum.group(2)), 3)
            stats["max"] = round(float(unix_sum.group(3)), 3)
            stats["stddev"] = round(float(unix_sum.group(4)), 3)
            stats["p50"] = stats["avg"]
            stats["p95"] = stats["max"]
            stats["p99"] = stats["max"]
            stats["jitter"] = stats["stddev"]
        elif win_sum:
            stats["min"] = round(float(win_sum.group(1)), 3)
            stats["max"] = round(float(win_sum.group(2)), 3)
            stats["avg"] = round(float(win_sum.group(3)), 3)
            stats["p50"] = stats["avg"]
            stats["p95"] = stats["max"]
            stats["p99"] = stats["max"]

    return {
        "packets_sent": packets_sent,
        "packets_received": packets_received,
        "packet_loss_pct": loss_pct,
        "rtts_ms": rtts,
        "ttl": ttls[-1] if ttls else None,
        "stats": stats,
    }


async def run_system_ping(
    host: str,
    *,
    count: int = 4,
    timeout_seconds: float = 3.0,
    interval_seconds: float = 0.2,
    packet_size: int = 56,
) -> dict[str, Any]:
    """Execute the OS ``ping`` binary asynchronously via ``create_subprocess_exec``."""
    ping_bin = shutil.which("ping")
    if not ping_bin:
        raise FileNotFoundError("System 'ping' binary is not available on PATH")

    cmd = build_ping_command(
        host,
        count=count,
        timeout_seconds=timeout_seconds,
        interval_seconds=interval_seconds,
        packet_size=packet_size,
    )
    cmd[0] = ping_bin

    total_budget = max(2.0, (count * interval_seconds) + timeout_seconds + 2.0)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=total_budget)
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise ProtocolTimeoutError(
            f"ICMP ping to {host} exceeded {total_budget:.1f}s timeout",
            details={"host": host},
        ) from exc

    stdout = stdout_b.decode("utf-8", errors="replace")
    stderr = stderr_b.decode("utf-8", errors="replace")
    parsed = parse_ping_output(stdout, packets_sent_expected=count)
    if proc.returncode not in (0, 1) and parsed["packets_received"] == 0 and stderr.strip():
        raise OSError(stderr.strip())
    parsed["stderr"] = stderr.strip() or None
    return parsed


async def tcp_echo_probe(
    host: str,
    *,
    ports: Sequence[int] = (443, 80, 22, 161),
    count: int = 4,
    timeout_seconds: float = 2.0,
) -> dict[str, Any]:
    """Measure TCP SYN/ACK handshake RTTs as an unprivileged reachability fallback."""
    chosen_port: int | None = None
    rtts: list[float] = []

    # Probe candidate ports once to identify a responsive TCP port
    for port in ports:
        t0 = time.perf_counter_ns()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=max(0.3, timeout_seconds),
            )
            rtt = (time.perf_counter_ns() - t0) / 1_000_000.0
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            chosen_port = port
            rtts.append(round(rtt, 3))
            break
        except ConnectionRefusedError:
            # Host actively responded with TCP RST -> reachable!
            rtt = (time.perf_counter_ns() - t0) / 1_000_000.0
            chosen_port = port
            rtts.append(round(rtt, 3))
            break
        except (asyncio.TimeoutError, OSError):
            continue

    if chosen_port is not None:
        for _ in range(max(0, count - 1)):
            t0 = time.perf_counter_ns()
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, chosen_port),
                    timeout=max(0.3, timeout_seconds),
                )
                rtts.append(round((time.perf_counter_ns() - t0) / 1_000_000.0, 3))
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except ConnectionRefusedError:
                rtts.append(round((time.perf_counter_ns() - t0) / 1_000_000.0, 3))
            except (asyncio.TimeoutError, OSError):
                continue

    received = len(rtts)
    loss_pct = calculate_packet_loss_pct(count, received)
    return {
        "packets_sent": count,
        "packets_received": received,
        "packet_loss_pct": loss_pct,
        "rtts_ms": rtts,
        "ttl": None,
        "tcp_port": chosen_port,
        "stats": compute_rtt_statistics(rtts),
    }


# ---------------------------------------------------------------------------
# Traceroute & MTR Parsers and Runners
# ---------------------------------------------------------------------------


def parse_traceroute_output(stdout: str, *, target: str, max_hops: int = 30) -> TracerouteResult:
    """Parse standard Unix/Linux ``traceroute`` output into :class:`TracerouteResult`."""
    hops: list[TracerouteHop] = []
    target_ip = target

    lines = stdout.splitlines()
    for idx, line in enumerate(lines):
        if idx == 0:
            ip_match = _TRACEROUTE_IP_PAREN_RE.search(line)
            if ip_match:
                target_ip = ip_match.group(1)
            continue

        hop_match = _TRACEROUTE_HOP_RE.match(line)
        if not hop_match:
            continue
        hop_num = int(hop_match.group(1))
        body = hop_match.group(2).strip()
        rtts = [round(float(m), 3) for m in _TRACEROUTE_RTT_RE.findall(body)]

        ip_addr: str | None = None
        hostname: str | None = None
        paren_ip = _TRACEROUTE_IP_PAREN_RE.search(body)
        if paren_ip:
            ip_addr = paren_ip.group(1)
            prefix_tokens = body[: paren_ip.start()].strip().split()
            if prefix_tokens:
                hostname = prefix_tokens[-1]
        else:
            bare_ip = _TRACEROUTE_BARE_IP_RE.search(body)
            if bare_ip:
                ip_addr = bare_ip.group(1)
                hostname = ip_addr

        stars = body.count("*")
        probes_per_hop = max(3, len(rtts) + stars)
        timed_out = len(rtts) == 0
        loss_pct = round((stars / probes_per_hop) * 100.0, 2) if timed_out or stars > 0 else 0.0
        avg_rtt = round(sum(rtts) / len(rtts), 3) if rtts else None

        hops.append(
            TracerouteHop(
                hop_number=hop_num,
                ip_address=ip_addr,
                hostname=hostname,
                rtts_ms=rtts,
                avg_rtt_ms=avg_rtt,
                loss_pct=loss_pct,
                timed_out=timed_out,
            )
        )

    reached = bool(hops and any(h.ip_address == target_ip and not h.timed_out for h in hops))
    return TracerouteResult(
        target=target,
        target_ip=target_ip,
        max_hops=max_hops,
        reached_destination=reached,
        total_hops=len(hops),
        hops=hops,
    )


def parse_mtr_report_output(stdout: str, *, target: str, cycles: int = 10) -> MtrReport:
    """Parse ``mtr --report`` tabular output into :class:`MtrReport`."""
    hops: list[MtrHopStats] = []
    for line in stdout.splitlines():
        match = _MTR_REPORT_LINE_RE.match(line)
        if not match:
            continue
        hop_num = int(match.group(1))
        host_token = match.group(2)
        loss_pct = float(match.group(3))
        sent = int(match.group(4))
        last_ms = float(match.group(5))
        avg_ms = float(match.group(6))
        best_ms = float(match.group(7))
        worst_ms = float(match.group(8))
        stdev_ms = float(match.group(9))

        is_unknown = host_token in {"???", "*"}
        received = max(0, int(round(sent * (1.0 - (loss_pct / 100.0)))))
        hops.append(
            MtrHopStats(
                hop_number=hop_num,
                host=None if is_unknown else host_token,
                ip_address=None if is_unknown else host_token,
                packets_sent=sent,
                packets_received=received,
                loss_pct=round(loss_pct, 2),
                last_rtt_ms=None if is_unknown else last_ms,
                best_rtt_ms=None if is_unknown else best_ms,
                avg_rtt_ms=None if is_unknown else avg_ms,
                worst_rtt_ms=None if is_unknown else worst_ms,
                stddev_rtt_ms=None if is_unknown else stdev_ms,
                jitter_ms=None if is_unknown else round(stdev_ms * 0.85, 3),
            )
        )

    last_hop = hops[-1] if hops else None
    reached = bool(last_hop and last_hop.ip_address is not None and last_hop.loss_pct < 100.0)
    return MtrReport(
        target=target,
        target_ip=last_hop.ip_address if last_hop and last_hop.ip_address else target,
        cycles=cycles,
        hops=hops,
        reached_destination=reached,
        end_to_end_loss_pct=last_hop.loss_pct if last_hop else 100.0,
        end_to_end_avg_rtt_ms=last_hop.avg_rtt_ms if last_hop else None,
    )


async def _resolve_host_ip(host: str) -> str:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if infos:
            return str(infos[0][4][0])
    except OSError:
        pass
    return host


# ---------------------------------------------------------------------------
# IcmpCollector Implementation
# ---------------------------------------------------------------------------


class IcmpCollector(BaseCollector):
    """Asynchronous ICMP / TCP-fallback ping, traceroute, and MTR collector."""

    name: str = "icmp"
    protocol: str = "icmp"
    description: str = "Cross-platform async ICMP ping, jitter, MOS, traceroute, and MTR collector"
    default_interval_seconds: int = 30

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
        ping_count: int = 4,
        degraded_loss_pct: float = 5.0,
        degraded_rtt_ms: float = 150.0,
        allow_tcp_fallback: bool = True,
    ) -> None:
        settings = get_settings()
        self.default_interval_seconds = settings.collectors.icmp_interval_seconds
        super().__init__(
            max_concurrency=max_concurrency,
            default_timeout=default_timeout,
            simulation_mode=simulation_mode,
            circuit_breaker=circuit_breaker,
            backoff=backoff,
            event_bus=event_bus,
            emit_events=emit_events,
        )
        self.ping_count = max(1, ping_count)
        self.degraded_loss_pct = degraded_loss_pct
        self.degraded_rtt_ms = degraded_rtt_ms
        self.allow_tcp_fallback = allow_tcp_fallback

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Execute an ICMP reachability/latency probe against ``target``."""
        start_ns = time.perf_counter_ns()
        count = int(target.metadata.get("ping_count") or self.ping_count)

        if self.should_simulate(target):
            probe = self._simulate_ping(target, count=count)
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=probe.to_sample_dict(),
                duration_ms=elapsed_ms,
                metrics=[probe.to_dict()],
                raw={"rtts_ms": probe.rtts_ms, "mos_score": probe.mos_score},
                simulated=True,
                metadata={"probe_method": probe.probe_method, "status": probe.status},
            )

        try:
            probe = await self._probe_live(target, count=count)
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            if not probe.reachable:
                return CollectorResult.failure(
                    collector_name=self.name,
                    target=target,
                    error=probe.error or f"100% packet loss probing {target.host}",
                    duration_ms=elapsed_ms,
                    data=probe.to_sample_dict(),
                    metadata={"probe_method": probe.probe_method, "status": probe.status},
                )
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=probe.to_sample_dict(),
                duration_ms=elapsed_ms,
                metrics=[probe.to_dict()],
                raw={"rtts_ms": probe.rtts_ms, "mos_score": probe.mos_score},
                simulated=False,
                partial=(probe.status == "degraded"),
                metadata={"probe_method": probe.probe_method, "status": probe.status},
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=exc,
                duration_ms=elapsed_ms,
                data={
                    "org_id": target.org_id,
                    "device_id": target.device_id,
                    "target_ip": target.host,
                    "timestamp": utcnow(),
                    "packets_sent": count,
                    "packets_received": 0,
                    "packet_loss_pct": 100.0,
                    "status": "down",
                },
            )

    async def _probe_live(self, target: TargetSpec, *, count: int) -> IcmpProbeResult:
        now = utcnow()
        target_ip = await _resolve_host_ip(target.host)
        probe_method = "icmp"
        error_msg: str | None = None

        try:
            parsed = await run_system_ping(
                target_ip,
                count=count,
                timeout_seconds=target.timeout_seconds,
            )
        except (FileNotFoundError, PermissionError, OSError) as exc:
            if not self.allow_tcp_fallback:
                raise
            logger.debug("ICMP ping unavailable (%s); falling back to TCP echo probe", exc)
            probe_method = "tcp_fallback"
            parsed = await tcp_echo_probe(
                target_ip,
                count=count,
                timeout_seconds=target.timeout_seconds,
            )
            error_msg = f"ICMP fallback ({exc})" if parsed["packets_received"] == 0 else None

        # If ping binary had permission error on Linux (packets_received == 0 + stderr), try TCP fallback
        if (
            probe_method == "icmp"
            and parsed["packets_received"] == 0
            and self.allow_tcp_fallback
            and parsed.get("stderr")
        ):
            tcp_res = await tcp_echo_probe(
                target_ip,
                count=count,
                timeout_seconds=target.timeout_seconds,
            )
            if tcp_res["packets_received"] > 0:
                parsed = tcp_res
                probe_method = "tcp_fallback"

        stats = parsed["stats"]
        sent = int(parsed["packets_sent"])
        received = int(parsed["packets_received"])
        loss_pct = float(parsed["packet_loss_pct"])
        avg_rtt = stats["avg"]
        jitter = stats["jitter"]
        status = classify_icmp_status(
            sent,
            received,
            loss_pct,
            avg_rtt,
            degraded_loss_pct=self.degraded_loss_pct,
            degraded_rtt_ms=self.degraded_rtt_ms,
        )
        return IcmpProbeResult(
            device_id=target.device_id,
            org_id=target.org_id,
            target_ip=target_ip,
            hostname=target.effective_hostname,
            timestamp=now,
            packets_sent=sent,
            packets_received=received,
            packet_loss_pct=loss_pct,
            min_rtt_ms=stats["min"],
            avg_rtt_ms=avg_rtt,
            max_rtt_ms=stats["max"],
            p50_rtt_ms=stats["p50"],
            p95_rtt_ms=stats["p95"],
            p99_rtt_ms=stats["p99"],
            stddev_rtt_ms=stats["stddev"],
            jitter_ms=jitter,
            mos_score=estimate_mos_score(avg_rtt, jitter, loss_pct),
            ttl=parsed.get("ttl"),
            status=status,
            reachable=received > 0 and loss_pct < 100.0,
            probe_method=probe_method,
            rtts_ms=list(parsed["rtts_ms"]),
            simulated=False,
            error=error_msg,
        )

    async def run_traceroute(
        self,
        target: TargetSpec | str,
        *,
        max_hops: int = 30,
        timeout_seconds: float = 2.0,
    ) -> TracerouteResult:
        """Run an async hop-by-hop traceroute against a :class:`TargetSpec` or host."""
        spec = (
            target
            if isinstance(target, TargetSpec)
            else TargetSpec(device_id="adhoc", host=target, simulate=self.simulation_mode)
        )
        start_ns = time.perf_counter_ns()
        if self.should_simulate(spec):
            result = self._simulate_traceroute(spec, max_hops=max_hops)
            result.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return result

        tr_bin = shutil.which("traceroute") or shutil.which("tracert")
        if not tr_bin:
            result = self._simulate_traceroute(spec, max_hops=max_hops)
            result.simulated = False
            result.error = "traceroute binary not found on PATH; synthesized fallback"
            result.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return result

        target_ip = await _resolve_host_ip(spec.host)
        if tr_bin.endswith("tracert"):
            cmd = [tr_bin, "-d", "-h", str(max_hops), "-w", str(int(timeout_seconds * 1000)), target_ip]
        else:
            cmd = [tr_bin, "-n", "-m", str(max_hops), "-w", str(max(1, int(timeout_seconds))), target_ip]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=max(10.0, max_hops * 1.5))
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return TracerouteResult(
                target=spec.host,
                target_ip=target_ip,
                max_hops=max_hops,
                duration_ms=round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3),
                error="Traceroute timed out",
            )

        parsed = parse_traceroute_output(
            stdout_b.decode("utf-8", errors="replace"),
            target=spec.host,
            max_hops=max_hops,
        )
        parsed.target_ip = target_ip
        parsed.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
        return parsed

    async def run_mtr(
        self,
        target: TargetSpec | str,
        *,
        cycles: int = 10,
        max_hops: int = 30,
    ) -> MtrReport:
        """Run a multi-cycle MTR report using native ``mtr`` or traceroute+ping aggregation."""
        spec = (
            target
            if isinstance(target, TargetSpec)
            else TargetSpec(device_id="adhoc", host=target, simulate=self.simulation_mode)
        )
        cycles = max(1, min(100, cycles))
        start_ns = time.perf_counter_ns()

        if self.should_simulate(spec):
            report = self._simulate_mtr(spec, cycles=cycles, max_hops=max_hops)
            report.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return report

        mtr_bin = shutil.which("mtr")
        target_ip = await _resolve_host_ip(spec.host)
        if mtr_bin:
            cmd = [mtr_bin, "--report", "--report-wide", "--no-dns", "-c", str(cycles), "-m", str(max_hops), target_ip]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(), timeout=max(15.0, cycles * 2.5)
                )
                stdout = stdout_b.decode("utf-8", errors="replace")
                report = parse_mtr_report_output(stdout, target=spec.host, cycles=cycles)
                if report.hops:
                    report.target_ip = target_ip
                    report.duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
                    return report
                logger.debug("mtr returned empty report (%s); using traceroute+ping fallback", stderr_b)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()

        # Fallback: combine traceroute topology with per-hop async ping probes
        tr = await self.run_traceroute(spec, max_hops=max_hops)
        mtr_hops: list[MtrHopStats] = []
        for hop in tr.hops:
            if not hop.ip_address or hop.timed_out:
                mtr_hops.append(
                    MtrHopStats(
                        hop_number=hop.hop_number,
                        packets_sent=cycles,
                        packets_received=0,
                        loss_pct=100.0,
                    )
                )
                continue
            try:
                ping_res = await run_system_ping(hop.ip_address, count=min(cycles, 5), timeout_seconds=1.5)
                st = ping_res["stats"]
                rtts = ping_res["rtts_ms"]
                mtr_hops.append(
                    MtrHopStats(
                        hop_number=hop.hop_number,
                        host=hop.hostname or hop.ip_address,
                        ip_address=hop.ip_address,
                        packets_sent=ping_res["packets_sent"],
                        packets_received=ping_res["packets_received"],
                        loss_pct=ping_res["packet_loss_pct"],
                        last_rtt_ms=rtts[-1] if rtts else None,
                        best_rtt_ms=st["min"],
                        avg_rtt_ms=st["avg"],
                        worst_rtt_ms=st["max"],
                        stddev_rtt_ms=st["stddev"],
                        jitter_ms=st["jitter"],
                    )
                )
            except Exception:
                mtr_hops.append(
                    MtrHopStats(
                        hop_number=hop.hop_number,
                        host=hop.hostname,
                        ip_address=hop.ip_address,
                        packets_sent=cycles,
                        packets_received=len(hop.rtts_ms),
                        loss_pct=hop.loss_pct,
                        avg_rtt_ms=hop.avg_rtt_ms,
                    )
                )

        last_hop = mtr_hops[-1] if mtr_hops else None
        return MtrReport(
            target=spec.host,
            target_ip=target_ip,
            cycles=cycles,
            hops=mtr_hops,
            reached_destination=tr.reached_destination,
            end_to_end_loss_pct=last_hop.loss_pct if last_hop else 100.0,
            end_to_end_avg_rtt_ms=last_hop.avg_rtt_ms if last_hop else None,
            duration_ms=round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3),
            simulated=False,
        )

    def _simulate_ping(
        self,
        target: TargetSpec,
        *,
        count: int = 4,
        now: datetime | None = None,
    ) -> IcmpProbeResult:
        """Produce deterministic, realistic ICMP latency & jitter curves."""
        ts = now or utcnow()
        rng = self.deterministic_rng(
            f"icmp:{target.target_key}:{target.effective_hostname}",
            time_bucket_seconds=30,
            timestamp=ts,
        )

        name_lower = target.effective_hostname.lower()
        # Infer realistic regional latency baseline from hostname/site tags
        if any(tok in name_lower for tok in ("sin-", "ap-", "tokyo", "sg")):
            base_rtt = 138.0
            base_jitter = 2.4
            ttl = 54
        elif any(tok in name_lower for tok in ("fra-", "eu-", "lon-", "ams-")):
            base_rtt = 78.0
            base_jitter = 1.6
            ttl = 57
        elif any(tok in name_lower for tok in ("dns", "8.8.8.8", "1.1.1.1", "ext")):
            base_rtt = 11.5
            base_jitter = 0.7
            ttl = 59
        else:
            base_rtt = 2.6 if target.device_type in {"switch", "core_switch", "server"} else 4.8
            base_jitter = 0.45
            ttl = 64

        rtts: list[float] = []
        for _ in range(count):
            sample = max(0.25, base_rtt + rng.gauss(0.0, base_jitter))
            if rng.random() < 0.04:
                sample += rng.uniform(3.0, 12.0)
            rtts.append(round(sample, 3))

        # Occasional mild simulated packet drop only for edge/WAN targets
        loss_events = 1 if (base_rtt > 50.0 and rng.random() < 0.03) else 0
        received = max(1, count - loss_events)
        rtts = rtts[:received]
        loss_pct = calculate_packet_loss_pct(count, received)
        stats = compute_rtt_statistics(rtts)
        status = classify_icmp_status(
            count,
            received,
            loss_pct,
            stats["avg"],
            degraded_loss_pct=self.degraded_loss_pct,
            degraded_rtt_ms=self.degraded_rtt_ms,
        )

        return IcmpProbeResult(
            device_id=target.device_id,
            org_id=target.org_id,
            target_ip=target.host,
            hostname=target.effective_hostname,
            timestamp=ts,
            packets_sent=count,
            packets_received=received,
            packet_loss_pct=loss_pct,
            min_rtt_ms=stats["min"],
            avg_rtt_ms=stats["avg"],
            max_rtt_ms=stats["max"],
            p50_rtt_ms=stats["p50"],
            p95_rtt_ms=stats["p95"],
            p99_rtt_ms=stats["p99"],
            stddev_rtt_ms=stats["stddev"],
            jitter_ms=stats["jitter"],
            mos_score=estimate_mos_score(stats["avg"], stats["jitter"], loss_pct),
            ttl=ttl,
            status=status,
            reachable=True,
            probe_method="icmp_simulated",
            rtts_ms=rtts,
            simulated=True,
        )

    def _simulate_traceroute(self, target: TargetSpec, *, max_hops: int = 30) -> TracerouteResult:
        rng = self.deterministic_rng(f"traceroute:{target.target_key}", time_bucket_seconds=60)
        ping = self._simulate_ping(target, count=3)
        final_rtt = ping.avg_rtt_ms or 12.0
        hop_count = min(max_hops, 4 if final_rtt < 15.0 else (7 if final_rtt < 90.0 else 9))

        seed_byte = int(hashlib.md5(target.host.encode("utf-8")).hexdigest()[:2], 16) % 200 + 10
        hops: list[TracerouteHop] = []
        for h in range(1, hop_count + 1):
            frac = h / hop_count
            hop_rtt_base = max(0.3, final_rtt * frac)
            rtts = [round(max(0.2, hop_rtt_base + rng.uniform(-0.4, 0.8)), 3) for _ in range(3)]
            is_last = h == hop_count
            ip_addr = target.host if is_last else f"172.16.{h}.{seed_byte}"
            hostname = target.effective_hostname if is_last else f"core-hop-{h:02d}.netpulse.internal"
            hops.append(
                TracerouteHop(
                    hop_number=h,
                    ip_address=ip_addr,
                    hostname=hostname,
                    rtts_ms=rtts,
                    avg_rtt_ms=round(sum(rtts) / len(rtts), 3),
                    loss_pct=0.0,
                    asn="AS65001" if h <= 3 else "AS3356",
                    timed_out=False,
                )
            )

        return TracerouteResult(
            target=target.host,
            target_ip=target.host,
            max_hops=max_hops,
            reached_destination=True,
            total_hops=len(hops),
            hops=hops,
            simulated=True,
        )

    def _simulate_mtr(
        self,
        target: TargetSpec,
        *,
        cycles: int = 10,
        max_hops: int = 30,
    ) -> MtrReport:
        rng = self.deterministic_rng(f"mtr:{target.target_key}", time_bucket_seconds=60)
        tr = self._simulate_traceroute(target, max_hops=max_hops)
        mtr_hops: list[MtrHopStats] = []

        for hop in tr.hops:
            base = hop.avg_rtt_ms or 1.0
            samples = [round(max(0.2, base + rng.gauss(0.0, max(0.2, base * 0.06))), 3) for _ in range(cycles)]
            stats = compute_rtt_statistics(samples)
            mtr_hops.append(
                MtrHopStats(
                    hop_number=hop.hop_number,
                    host=hop.hostname,
                    ip_address=hop.ip_address,
                    asn=hop.asn,
                    packets_sent=cycles,
                    packets_received=cycles,
                    loss_pct=0.0,
                    last_rtt_ms=samples[-1],
                    best_rtt_ms=stats["min"],
                    avg_rtt_ms=stats["avg"],
                    worst_rtt_ms=stats["max"],
                    stddev_rtt_ms=stats["stddev"],
                    jitter_ms=stats["jitter"],
                )
            )

        last_hop = mtr_hops[-1] if mtr_hops else None
        return MtrReport(
            target=target.host,
            target_ip=target.host,
            cycles=cycles,
            hops=mtr_hops,
            reached_destination=True,
            end_to_end_loss_pct=last_hop.loss_pct if last_hop else 0.0,
            end_to_end_avg_rtt_ms=last_hop.avg_rtt_ms if last_hop else None,
            simulated=True,
        )


__all__ = [
    "IcmpCollector",
    "IcmpProbeResult",
    "MtrHopStats",
    "MtrReport",
    "TracerouteHop",
    "TracerouteResult",
    "build_ping_command",
    "classify_icmp_status",
    "compute_percentile",
    "compute_rtt_statistics",
    "estimate_mos_score",
    "parse_mtr_report_output",
    "parse_ping_output",
    "parse_traceroute_output",
    "run_system_ping",
    "tcp_echo_probe",
]
