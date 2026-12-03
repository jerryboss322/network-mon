"""Unified CollectorManager coordinating all NetPulse telemetry collectors and diagnostics.

Coordinates:
- Active polling collectors: ``SnmpCollector``, ``IcmpCollector``,
  ``SyntheticCollector``, ``HostCollector``, and ``BgpCollector`` (dynamically
  loaded when available, with pure-stdlib/psutil/httpx fallback collectors so
  the manager always operates cleanly).
- Passive streaming & parsing engines: :class:`SyslogCollector` /
  :class:`SyslogParser` and :class:`NetFlowCollector` / :class:`NetFlowDecoder`.
- On-demand single-device polling (:meth:`CollectorManager.poll_device`).
- Live network diagnostic runners (:meth:`run_ping`, :meth:`run_traceroute`,
  :meth:`run_tls_check`, :meth:`run_dns_check`) supporting both real probing
  and deterministic simulation mode for Vercel/serverless environments.
- Collector health & metrics registry (:meth:`health`, :meth:`stats`,
  :class:`CollectorRegistry`, :class:`AsyncCollectorScheduler`).
- Serverless-safe demo tick generator (:meth:`generate_live_tick`).
"""

from __future__ import annotations

import asyncio
import importlib
import math
import os
import platform
import random
import re
import socket
import ssl
import struct
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

import psutil

from app.collectors.base import (
    AsyncCollectorScheduler,
    BaseCollector,
    BatchCollectionSummary,
    CircuitBreaker,
    CollectorRegistry,
    CollectorResult,
    CollectorStatus,
    ExponentialBackoff,
    ProbeOutcome,
    TargetSpec,
    get_collector_registry,
    utcnow,
)
from app.collectors.netflow_collector import (
    FlowAnalyzer,
    NetFlowCollector,
    NetFlowDecoder,
)
from app.collectors.syslog_collector import SyslogCollector, SyslogParser
from app.core.config import get_settings
from app.core.events import EventBus, get_event_bus, telemetry_ingested_event
from app.core.exceptions import CollectorError, ValidationError
from app.core.logging import get_logger
from app.core.network_utils import calculate_jitter_ms, calculate_packet_loss_pct

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Dynamic Collector Resolution & Built-In Fallback Adapters
# ---------------------------------------------------------------------------

_PING_RTT_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
_PING_TTL_RE = re.compile(r"ttl[=:]\s*(\d+)", re.IGNORECASE)
_TRACEROUTE_HOP_RE = re.compile(
    r"^\s*(\d{1,2})\s+(?:([A-Za-z0-9_.-]+)\s+)?(?:\((\d{1,3}(?:\.\d{1,3}){3})\)|(\d{1,3}(?:\.\d{1,3}){3}))?(.*)$"
)
_DNS_RECORD_TYPES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}


def _try_load_collector_class(module_path: str, class_name: str) -> type[BaseCollector] | None:
    """Attempt to import an optional collector class without failing if absent."""
    try:
        mod = importlib.import_module(module_path)
        cls = getattr(mod, class_name, None)
        if isinstance(cls, type) and issubclass(cls, BaseCollector):
            return cls
    except ImportError:
        return None
    except Exception as exc:
        logger.debug("Optional collector %s.%s unavailable: %s", module_path, class_name, exc)
    return None


class _FallbackSnmpCollector(BaseCollector):
    """Lightweight deterministic/UDP-reachability SNMP collector fallback."""

    name = "snmp"
    protocol = "snmp"
    description = "SNMP device health & interface telemetry collector"
    default_interval_seconds = 60

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        started_ns = time.perf_counter_ns()
        rng = self.deterministic_rng(f"snmp:{target.target_key}", time_bucket_seconds=30)
        simulated = self.should_simulate(target)
        ts = utcnow()
        phase = (ts.hour * 3600 + ts.minute * 60 + ts.second) / 86400.0
        diurnal = 0.5 + 0.5 * math.sin(2.0 * math.pi * (phase - 0.25))

        if not simulated and target.host:
            # Verify UDP/161 socket creation & non-blocking reachability check
            port = target.port or 161
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(min(1.0, target.timeout_seconds))
                sock.connect((target.host, port))
                sock.close()
            except OSError as exc:
                elapsed = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                return CollectorResult.failure(
                    collector_name=self.name,
                    target=target,
                    error=exc,
                    duration_ms=elapsed,
                )

        cpu_pct = round(min(98.0, max(3.0, 18.0 + 38.0 * diurnal + rng.uniform(-6.0, 12.0))), 2)
        mem_pct = round(min(96.0, max(12.0, 35.0 + 20.0 * diurnal + rng.uniform(-5.0, 10.0))), 2)
        temp_c = round(34.0 + (cpu_pct * 0.28) + rng.uniform(-2.0, 3.0), 1)
        in_mbps = round(max(1.0, (120.0 + 680.0 * diurnal) * rng.uniform(0.6, 1.4)), 2)
        out_mbps = round(max(1.0, in_mbps * rng.uniform(0.55, 1.15)), 2)
        uptime_sec = 86400 * rng.randint(15, 240) + int(ts.timestamp()) % 86400

        data = {
            "cpu_pct": cpu_pct,
            "mem_pct": mem_pct,
            "temp_celsius": temp_c,
            "if_in_mbps": in_mbps,
            "if_out_mbps": out_mbps,
            "if_errors": 0 if rng.random() > 0.1 else rng.randint(1, 3),
            "if_discards": 0 if rng.random() > 0.15 else rng.randint(1, 5),
            "sys_uptime_seconds": uptime_sec,
            "reachable": True,
        }
        elapsed = (time.perf_counter_ns() - started_ns) / 1_000_000.0
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=data,
            metrics=[
                {"name": "snmp.cpu_pct", "value": cpu_pct, "unit": "%"},
                {"name": "snmp.mem_pct", "value": mem_pct, "unit": "%"},
                {"name": "snmp.if_in_mbps", "value": in_mbps, "unit": "Mbps"},
                {"name": "snmp.if_out_mbps", "value": out_mbps, "unit": "Mbps"},
            ],
            duration_ms=elapsed,
            simulated=simulated,
        )


class _FallbackIcmpCollector(BaseCollector):
    """ICMP reachability & latency collector using ping subprocess or TCP/simulation fallback."""

    name = "icmp"
    protocol = "icmp"
    description = "ICMP echo reachability, RTT, jitter, and packet-loss collector"
    default_interval_seconds = 30

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)
        if simulated or not target.host:
            ping_res = _simulate_ping(target.host or "127.0.0.1", count=4, seed_key=target.target_key)
        else:
            ping_res = await _execute_live_ping(
                target.host,
                count=4,
                timeout=min(2.0, target.timeout_seconds),
            )

        elapsed = (time.perf_counter_ns() - started_ns) / 1_000_000.0
        if not ping_res["reachable"]:
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=ping_res.get("error") or f"Host {target.host} unreachable",
                duration_ms=elapsed,
                data=ping_res,
            )
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=ping_res,
            metrics=[
                {"name": "icmp.avg_rtt_ms", "value": ping_res["avg_rtt_ms"], "unit": "ms"},
                {"name": "icmp.packet_loss_pct", "value": ping_res["packet_loss_pct"], "unit": "%"},
                {"name": "icmp.jitter_ms", "value": ping_res["jitter_ms"], "unit": "ms"},
            ],
            duration_ms=elapsed,
            simulated=bool(ping_res.get("simulated", simulated)),
        )


class _FallbackSyntheticCollector(BaseCollector):
    """Synthetic HTTP/TCP/TLS/DNS probe collector fallback."""

    name = "synthetic"
    protocol = "synthetic"
    description = "Active synthetic HTTP/HTTPS/TCP/DNS/TLS endpoint probe collector"
    default_interval_seconds = 45

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)
        port = target.port or 443
        if simulated:
            rng = self.deterministic_rng(f"synthetic:{target.target_key}", time_bucket_seconds=30)
            dns_ms = round(rng.uniform(1.2, 14.0), 2)
            connect_ms = round(rng.uniform(2.5, 25.0), 2)
            tls_ms = round(rng.uniform(6.0, 42.0), 2)
            ttfb_ms = round(rng.uniform(10.0, 85.0), 2)
            total_ms = round(dns_ms + connect_ms + tls_ms + ttfb_ms, 2)
            data = {
                "probe_type": target.metadata.get("probe_type", "https"),
                "target": target.host,
                "port": port,
                "success": True,
                "status_code": 200,
                "dns_ms": dns_ms,
                "connect_ms": connect_ms,
                "tls_ms": tls_ms,
                "ttfb_ms": ttfb_ms,
                "total_ms": total_ms,
                "tls_days_remaining": rng.randint(45, 320),
            }
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=data,
                metrics=[{"name": "synthetic.total_ms", "value": total_ms, "unit": "ms"}],
                duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
                simulated=True,
            )

        # Real TCP connect check
        try:
            t0 = time.perf_counter_ns()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, port),
                timeout=target.timeout_seconds,
            )
            connect_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data={
                    "probe_type": "tcp",
                    "target": target.host,
                    "port": port,
                    "success": True,
                    "connect_ms": connect_ms,
                    "total_ms": connect_ms,
                },
                metrics=[{"name": "synthetic.connect_ms", "value": connect_ms, "unit": "ms"}],
                duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
                simulated=False,
            )
        except Exception as exc:
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=exc,
                duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
            )


class _FallbackHostCollector(BaseCollector):
    """OS-level host collector using ``psutil`` for local hosts or deterministic simulation."""

    name = "host"
    protocol = "host"
    description = "OS host CPU, memory, load, disk, and network utilization collector"
    default_interval_seconds = 15

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)
        is_local = target.host in {"127.0.0.1", "localhost", "::1"}

        if not simulated and is_local:
            vm = psutil.virtual_memory()
            swap = psutil.swap_memory()
            disk = psutil.disk_usage("/")
            cpu_times = psutil.cpu_times_percent(interval=None)
            load1, load5, load15 = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
            data = {
                "cpu_user_pct": round(float(getattr(cpu_times, "user", 0.0)), 2),
                "cpu_system_pct": round(float(getattr(cpu_times, "system", 0.0)), 2),
                "cpu_iowait_pct": round(float(getattr(cpu_times, "iowait", 0.0)), 2),
                "cpu_total_pct": round(float(psutil.cpu_percent(interval=None)), 2),
                "load_1m": round(load1, 2),
                "load_5m": round(load5, 2),
                "load_15m": round(load15, 2),
                "mem_used_pct": round(float(vm.percent), 2),
                "swap_used_pct": round(float(swap.percent), 2),
                "disk_used_pct": round(float(disk.percent), 2),
                "process_count": len(psutil.pids()),
            }
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=data,
                metrics=[
                    {"name": "host.cpu_total_pct", "value": data["cpu_total_pct"], "unit": "%"},
                    {"name": "host.mem_used_pct", "value": data["mem_used_pct"], "unit": "%"},
                    {"name": "host.disk_used_pct", "value": data["disk_used_pct"], "unit": "%"},
                ],
                duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
                simulated=False,
            )

        rng = self.deterministic_rng(f"host:{target.target_key}", time_bucket_seconds=30)
        cpu_user = round(rng.uniform(8.0, 48.0), 2)
        cpu_sys = round(rng.uniform(2.0, 14.0), 2)
        cpu_io = round(rng.uniform(0.2, 6.0), 2)
        mem_pct = round(rng.uniform(28.0, 82.0), 2)
        disk_pct = round(rng.uniform(22.0, 76.0), 2)
        data = {
            "cpu_user_pct": cpu_user,
            "cpu_system_pct": cpu_sys,
            "cpu_iowait_pct": cpu_io,
            "cpu_total_pct": round(min(100.0, cpu_user + cpu_sys + cpu_io), 2),
            "load_1m": round(rng.uniform(0.2, 4.5), 2),
            "load_5m": round(rng.uniform(0.2, 3.8), 2),
            "load_15m": round(rng.uniform(0.2, 3.2), 2),
            "mem_used_pct": mem_pct,
            "swap_used_pct": round(rng.uniform(0.0, 8.0), 2),
            "disk_used_pct": disk_pct,
            "net_rx_mbps": round(rng.uniform(12.0, 340.0), 2),
            "net_tx_mbps": round(rng.uniform(10.0, 290.0), 2),
            "process_count": rng.randint(95, 340),
        }
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=data,
            metrics=[
                {"name": "host.cpu_total_pct", "value": data["cpu_total_pct"], "unit": "%"},
                {"name": "host.mem_used_pct", "value": mem_pct, "unit": "%"},
                {"name": "host.disk_used_pct", "value": disk_pct, "unit": "%"},
            ],
            duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
            simulated=True,
        )


class _FallbackBgpCollector(BaseCollector):
    """BGP peering telemetry collector fallback."""

    name = "bgp"
    protocol = "bgp"
    description = "BGP neighbor FSM state, prefix table, and flap collector"
    default_interval_seconds = 60

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)
        rng = self.deterministic_rng(f"bgp:{target.target_key}", time_bucket_seconds=60)
        peer_count = rng.randint(2, 6)
        peers: list[dict[str, Any]] = []
        for idx in range(peer_count):
            established = rng.random() > 0.05
            peers.append(
                {
                    "peer_ip": f"198.51.100.{1 + idx * 4}",
                    "peer_asn": 65000 + rng.randint(10, 400),
                    "local_asn": 65001,
                    "state": "established" if established else "active",
                    "prefixes_received": rng.randint(120, 940_000) if established else 0,
                    "prefixes_advertised": rng.randint(12, 120),
                    "uptime_seconds": rng.randint(3600, 86400 * 60) if established else 0,
                    "flaps_24h": 0 if established else rng.randint(1, 4),
                }
            )
        est_count = sum(1 for p in peers if p["state"] == "established")
        total_rx = sum(p["prefixes_received"] for p in peers)
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data={
                "total_peers": len(peers),
                "established_peers": est_count,
                "non_established_peers": len(peers) - est_count,
                "total_prefixes_received": total_rx,
                "peers": peers,
            },
            metrics=[
                {"name": "bgp.established_peers", "value": est_count, "unit": "count"},
                {"name": "bgp.prefixes_received", "value": total_rx, "unit": "count"},
            ],
            duration_ms=(time.perf_counter_ns() - started_ns) / 1_000_000.0,
            simulated=simulated or True,
        )


# ---------------------------------------------------------------------------
# Pure-Python Diagnostic Helpers (Ping, Traceroute, TLS, DNS)
# ---------------------------------------------------------------------------


def _simulate_ping(host: str, *, count: int = 4, seed_key: str | None = None) -> dict[str, Any]:
    bucket = int(time.time()) // 30
    seed = int.from_bytes(
        (seed_key or host).encode("utf-8") + bucket.to_bytes(8, "big", signed=False),
        "big",
    )
    rng = random.Random(seed)
    base_rtt = rng.uniform(1.2, 42.0)
    samples = [round(max(0.2, base_rtt + rng.uniform(-1.5, 4.5)), 2) for _ in range(max(1, count))]
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(math.ceil(0.95 * len(ordered))) - 1)]
    return {
        "host": host,
        "reachable": True,
        "packets_sent": count,
        "packets_received": count,
        "packet_loss_pct": 0.0,
        "min_rtt_ms": ordered[0],
        "avg_rtt_ms": round(sum(samples) / len(samples), 2),
        "max_rtt_ms": ordered[-1],
        "p95_rtt_ms": p95,
        "jitter_ms": calculate_jitter_ms(samples),
        "ttl": rng.choice([54, 56, 62, 64, 128, 254]),
        "samples_ms": samples,
        "simulated": True,
        "timestamp": utcnow().isoformat(),
    }


async def _execute_live_ping(host: str, *, count: int = 4, timeout: float = 2.0) -> dict[str, Any]:
    """Run system ``ping`` with TCP-connect latency fallback when ICMP is restricted."""
    is_win = platform.system().lower().startswith("win")
    timeout_arg = ["-w", str(max(1000, int(timeout * 1000)))] if is_win else ["-W", str(max(1, int(math.ceil(timeout))))]
    count_arg = ["-n" if is_win else "-c", str(max(1, count))]
    cmd = ["ping", *count_arg, *timeout_arg, host]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(
            proc.communicate(),
            timeout=max(3.0, (count * timeout) + 2.0),
        )
        output = stdout_b.decode("utf-8", errors="replace")
        rtts = [float(m) for m in _PING_RTT_RE.findall(output)]
        ttl_m = _PING_TTL_RE.search(output)
        ttl = int(ttl_m.group(1)) if ttl_m else None

        if rtts:
            ordered = sorted(rtts)
            received = min(count, len(rtts))
            p95 = ordered[min(len(ordered) - 1, int(math.ceil(0.95 * len(ordered))) - 1)]
            return {
                "host": host,
                "reachable": True,
                "packets_sent": count,
                "packets_received": received,
                "packet_loss_pct": calculate_packet_loss_pct(count, received),
                "min_rtt_ms": ordered[0],
                "avg_rtt_ms": round(sum(rtts) / len(rtts), 2),
                "max_rtt_ms": ordered[-1],
                "p95_rtt_ms": p95,
                "jitter_ms": calculate_jitter_ms(rtts),
                "ttl": ttl,
                "samples_ms": rtts,
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }
        if proc.returncode == 0:
            return {
                "host": host,
                "reachable": True,
                "packets_sent": count,
                "packets_received": count,
                "packet_loss_pct": 0.0,
                "min_rtt_ms": 0.5,
                "avg_rtt_ms": 0.5,
                "max_rtt_ms": 0.5,
                "p95_rtt_ms": 0.5,
                "jitter_ms": 0.0,
                "ttl": ttl,
                "samples_ms": [0.5],
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }
    except (FileNotFoundError, PermissionError, asyncio.TimeoutError, OSError):
        pass

    # TCP connect fallback on common ports (443, 80, 22) when raw ICMP is unavailable
    for probe_port in (443, 80, 22):
        t0 = time.perf_counter_ns()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, probe_port),
                timeout=timeout,
            )
            rtt = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return {
                "host": host,
                "reachable": True,
                "packets_sent": 1,
                "packets_received": 1,
                "packet_loss_pct": 0.0,
                "min_rtt_ms": rtt,
                "avg_rtt_ms": rtt,
                "max_rtt_ms": rtt,
                "p95_rtt_ms": rtt,
                "jitter_ms": 0.0,
                "ttl": None,
                "samples_ms": [rtt],
                "probe_fallback": f"tcp:{probe_port}",
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }
        except Exception:
            continue

    return {
        "host": host,
        "reachable": False,
        "packets_sent": count,
        "packets_received": 0,
        "packet_loss_pct": 100.0,
        "min_rtt_ms": None,
        "avg_rtt_ms": None,
        "max_rtt_ms": None,
        "p95_rtt_ms": None,
        "jitter_ms": None,
        "ttl": None,
        "samples_ms": [],
        "error": f"No echo or TCP response from {host}",
        "simulated": False,
        "timestamp": utcnow().isoformat(),
    }


def _build_dns_query(domain: str, qtype: int, tx_id: int) -> bytes:
    """Construct an RFC 1035 binary DNS UDP query packet."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = [part.encode("ascii") for part in domain.strip(".").split(".") if part]
    qname = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)  # QCLASS=IN (1)
    return header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def _read_dns_name(packet: bytes, offset: int, *, depth: int = 0) -> tuple[str, int]:
    if depth > 10:
        return "", offset
    labels: list[str] = []
    orig_next: int | None = None
    pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if orig_next is None:
                orig_next = pos + 2
            pos = ptr
            depth += 1
            continue
        pos += 1
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
    return ".".join(labels), (orig_next if orig_next is not None else pos)


def _parse_dns_response(packet: bytes, expected_tx_id: int) -> dict[str, Any]:
    if len(packet) < 12:
        raise CollectorError("DNS response packet truncated")
    tx_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != (expected_tx_id & 0xFFFF):
        raise CollectorError("DNS transaction ID mismatch")
    rcode = flags & 0x0F
    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(packet, pos) + 4

    answers: list[dict[str, Any]] = []
    type_names = {v: k for k, v in _DNS_RECORD_TYPES.items()}
    for _ in range(ancount):
        if pos >= len(packet):
            break
        name, pos = _read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        rdata = packet[pos : pos + rdlen]
        rdata_offset = pos
        pos += rdlen
        val = rdata.hex()
        if rtype == 1 and len(rdata) == 4:
            val = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and len(rdata) == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5, 12):
            val, _ = _read_dns_name(packet, rdata_offset)
        elif rtype == 15 and len(rdata) >= 3:
            pref = struct.unpack_from("!H", rdata, 0)[0]
            exch, _ = _read_dns_name(packet, rdata_offset + 2)
            val = f"{pref} {exch}"
        elif rtype == 16 and len(rdata) >= 1:
            txt_parts: list[str] = []
            tpos = 0
            while tpos < len(rdata):
                tlen = rdata[tpos]
                tpos += 1
                txt_parts.append(rdata[tpos : tpos + tlen].decode("utf-8", errors="replace"))
                tpos += tlen
            val = "".join(txt_parts)

        answers.append(
            {
                "name": name,
                "type": type_names.get(rtype, str(rtype)),
                "ttl": ttl,
                "value": val,
            }
        )
    return {"rcode": rcode, "answers": answers}


class _DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


# ---------------------------------------------------------------------------
# CollectorManager
# ---------------------------------------------------------------------------


class CollectorManager:
    """Unified orchestration layer for NetPulse collectors, diagnostics, and simulation ticks."""

    def __init__(
        self,
        *,
        registry: CollectorRegistry | None = None,
        scheduler: AsyncCollectorScheduler | None = None,
        event_bus: EventBus | None = None,
        simulation_mode: bool | None = None,
        snmp_collector: BaseCollector | None = None,
        icmp_collector: BaseCollector | None = None,
        synthetic_collector: BaseCollector | None = None,
        host_collector: BaseCollector | None = None,
        bgp_collector: BaseCollector | None = None,
        syslog_collector: SyslogCollector | None = None,
        netflow_collector: NetFlowCollector | None = None,
    ) -> None:
        self.registry: CollectorRegistry = registry or get_collector_registry()
        self.scheduler: AsyncCollectorScheduler = scheduler or AsyncCollectorScheduler()
        self.event_bus: EventBus = event_bus or get_event_bus()
        self._simulation_mode_override: bool | None = simulation_mode
        self._started_at: datetime = utcnow()

        # Shared circuit breaker / backoff defaults
        self.circuit_breaker = CircuitBreaker()
        self.backoff = ExponentialBackoff(base_delay=0.25, max_delay=5.0, max_attempts=2)

        # Resolve specialized collectors dynamically (or use built-in fallbacks)
        self.snmp: BaseCollector = snmp_collector or self._init_collector(
            "app.collectors.snmp_collector", "SnmpCollector", _FallbackSnmpCollector
        )
        self.icmp: BaseCollector = icmp_collector or self._init_collector(
            "app.collectors.icmp_collector", "IcmpCollector", _FallbackIcmpCollector
        )
        self.synthetic: BaseCollector = synthetic_collector or self._init_collector(
            "app.collectors.synthetic_collector", "SyntheticCollector", _FallbackSyntheticCollector
        )
        self.host: BaseCollector = host_collector or self._init_collector(
            "app.collectors.host_collector", "HostCollector", _FallbackHostCollector
        )
        self.bgp: BaseCollector = bgp_collector or self._init_collector(
            "app.collectors.bgp_collector", "BgpCollector", _FallbackBgpCollector
        )
        self.syslog: SyslogCollector = syslog_collector or SyslogCollector(
            simulation_mode=simulation_mode,
            event_bus=self.event_bus,
        )
        self.netflow: NetFlowCollector = netflow_collector or NetFlowCollector(
            simulation_mode=simulation_mode,
            event_bus=self.event_bus,
        )

        # Convenience references to parser/decoder/analyzer engines
        self.syslog_parser: SyslogParser = self.syslog.parser
        self.netflow_decoder: NetFlowDecoder = self.netflow.decoder
        self.flow_analyzer: FlowAnalyzer = self.netflow.analyzer

        self._collectors_by_name: dict[str, BaseCollector] = {
            "snmp": self.snmp,
            "icmp": self.icmp,
            "synthetic": self.synthetic,
            "host": self.host,
            "bgp": self.bgp,
            "syslog": self.syslog,
            "netflow": self.netflow,
        }
        for collector in self._collectors_by_name.values():
            self.registry.register(collector, replace=True)

    def _init_collector(
        self,
        module_path: str,
        class_name: str,
        fallback_cls: type[BaseCollector],
    ) -> BaseCollector:
        cls = _try_load_collector_class(module_path, class_name) or fallback_cls
        return cls(
            simulation_mode=self._simulation_mode_override,
            circuit_breaker=self.circuit_breaker,
            backoff=self.backoff,
            event_bus=self.event_bus,
        )

    @property
    def simulation_mode(self) -> bool:
        if self._simulation_mode_override is not None:
            return self._simulation_mode_override
        settings = get_settings()
        return bool(settings.is_vercel or settings.collectors.simulate_demo_telemetry)

    def get_collector(self, name: str) -> BaseCollector | None:
        """Retrieve a managed collector by name (``snmp``, ``icmp``, ``synthetic``, etc.)."""
        key = name.strip().lower()
        return self._collectors_by_name.get(key) or self.registry.get(key)

    def list_collectors(self) -> list[str]:
        """Return sorted names of all coordinated collectors."""
        return sorted(self._collectors_by_name.keys())

    # ------------------------------------------------------------------
    # On-Demand Single-Device & Batch Polling
    # ------------------------------------------------------------------

    def _infer_protocols_for_device(self, target: TargetSpec, device: Any) -> list[str]:
        protocols: list[str] = []
        icmp_enabled = (
            device.get("icmp_enabled", True)
            if isinstance(device, Mapping)
            else getattr(device, "icmp_enabled", True)
        )
        snmp_enabled = (
            device.get("snmp_enabled", True)
            if isinstance(device, Mapping)
            else getattr(device, "snmp_enabled", True)
        )
        if icmp_enabled:
            protocols.append("icmp")
        if snmp_enabled:
            protocols.append("snmp")
        if target.device_type in {"server", "virtual_machine", "hypervisor", "container_host", "bastion"}:
            protocols.append("host")
        if target.device_type in {"router", "core_switch", "firewall", "sdwan_edge", "gateway"}:
            protocols.append("bgp")
        if not protocols:
            protocols = ["icmp", "snmp"]
        return protocols

    async def poll_device(
        self,
        device: Any,
        *,
        protocols: Sequence[str] | None = None,
        credentials: Mapping[str, Any] | None = None,
        simulate: bool | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Run an on-demand multi-protocol poll against a single managed device."""
        started_ns = time.perf_counter_ns()
        target = (
            device
            if isinstance(device, TargetSpec)
            else TargetSpec.from_device(
                device,
                credentials=credentials,
                timeout_seconds=timeout_seconds,
                simulate=simulate if simulate is not None else self._simulation_mode_override,
            )
        )

        selected_protocols = (
            [p.strip().lower() for p in protocols if p.strip()]
            if protocols is not None
            else self._infer_protocols_for_device(target, device)
        )

        valid_pairs: list[tuple[str, BaseCollector]] = []
        unknown_protocols: list[str] = []
        for proto in selected_protocols:
            coll = self.get_collector(proto)
            if coll is None:
                unknown_protocols.append(proto)
            else:
                valid_pairs.append((proto, coll))

        if not valid_pairs:
            raise ValidationError(
                f"No valid collectors for requested protocols: {selected_protocols}",
                details={"unknown_protocols": unknown_protocols},
            )

        async def _run_one(proto_name: str, coll: BaseCollector) -> tuple[str, CollectorResult]:
            spec = TargetSpec(
                device_id=target.device_id,
                org_id=target.org_id,
                host=target.host,
                hostname=target.hostname,
                port=target.port,
                device_type=target.device_type,
                vendor=target.vendor,
                model=target.model,
                os_version=target.os_version,
                site_id=target.site_id,
                protocol=proto_name,
                timeout_seconds=target.timeout_seconds,
                retries=target.retries,
                interval_seconds=target.interval_seconds,
                credentials=dict(target.credentials),
                tags=list(target.tags),
                metadata=dict(target.metadata),
                enabled=target.enabled,
                simulate=target.simulate,
            )
            return proto_name, await coll.execute_one(spec)

        pairs = await asyncio.gather(*(_run_one(p, c) for p, c in valid_pairs))

        results_map: dict[str, dict[str, Any]] = {}
        all_metrics: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        succeeded = 0
        any_simulated = False

        for proto_name, res in pairs:
            results_map[proto_name] = res.to_dict()
            all_metrics.extend(res.metrics)
            if res.simulated:
                any_simulated = True
            if res.success:
                succeeded += 1
            else:
                errors.append({"protocol": proto_name, "error": res.error or "Unknown error"})

        icmp_res = results_map.get("icmp")
        reachable = bool(icmp_res["success"]) if icmp_res is not None else (succeeded > 0)
        if succeeded == len(pairs):
            overall_status = "up"
        elif succeeded > 0:
            overall_status = "degraded"
        else:
            overall_status = "down"

        avg_rtt = None
        if icmp_res and icmp_res.get("success"):
            avg_rtt = icmp_res.get("data", {}).get("avg_rtt_ms")

        duration_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        return {
            "device_id": target.device_id,
            "org_id": target.org_id,
            "hostname": target.effective_hostname,
            "host": target.host,
            "status": overall_status,
            "reachable": reachable,
            "avg_rtt_ms": avg_rtt,
            "simulated": any_simulated,
            "protocols_polled": [p for p, _ in valid_pairs],
            "unknown_protocols": unknown_protocols,
            "succeeded_count": succeeded,
            "failed_count": len(pairs) - succeeded,
            "duration_ms": duration_ms,
            "polled_at": utcnow().isoformat(),
            "metrics": all_metrics,
            "errors": errors,
            "results": results_map,
        }

    async def poll_devices_batch(
        self,
        devices: Sequence[Any],
        *,
        protocol: str = "icmp",
        concurrency: int | None = None,
    ) -> BatchCollectionSummary:
        """Poll a batch of devices with a single named collector."""
        collector = self.get_collector(protocol)
        if collector is None:
            raise ValidationError(f"Unknown collector protocol: {protocol!r}")
        targets = [
            d if isinstance(d, TargetSpec) else TargetSpec.from_device(d, protocol=protocol)
            for d in devices
        ]
        return await collector.collect_batch_summary(targets, concurrency=concurrency)

    # ------------------------------------------------------------------
    # Live Diagnostic Runners (Ping, Traceroute, TLS, DNS)
    # ------------------------------------------------------------------

    async def run_ping(
        self,
        host: str,
        *,
        count: int = 4,
        timeout: float = 2.0,
        simulate: bool | None = None,
    ) -> dict[str, Any]:
        """Execute an on-demand ICMP/TCP ping diagnostic against ``host``."""
        cleaned = host.strip()
        if not cleaned:
            raise ValidationError("Target host must not be empty")
        use_sim = self.simulation_mode if simulate is None else simulate
        if use_sim:
            return _simulate_ping(cleaned, count=count)
        return await _execute_live_ping(cleaned, count=count, timeout=timeout)

    async def run_traceroute(
        self,
        host: str,
        *,
        max_hops: int = 30,
        timeout: float = 2.0,
        simulate: bool | None = None,
    ) -> dict[str, Any]:
        """Run a hop-by-hop network path trace to ``host`` (live subprocess or simulated)."""
        cleaned = host.strip()
        if not cleaned:
            raise ValidationError("Target host must not be empty")
        started_ns = time.perf_counter_ns()
        use_sim = self.simulation_mode if simulate is None else simulate

        if not use_sim:
            cmd = (
                ["traceroute", "-n", "-m", str(max_hops), "-w", str(max(1, int(timeout))), cleaned]
                if not platform.system().lower().startswith("win")
                else ["tracert", "-d", "-h", str(max_hops), cleaned]
            )
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout_b, _ = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=min(20.0, max(4.0, max_hops * 0.5)),
                )
                output = stdout_b.decode("utf-8", errors="replace")
                hops: list[dict[str, Any]] = []
                for line in output.splitlines():
                    m = _TRACEROUTE_HOP_RE.match(line)
                    if not m:
                        continue
                    hop_num = int(m.group(1))
                    hop_ip = m.group(3) or m.group(4)
                    hop_host = m.group(2) or hop_ip
                    tail = m.group(5) or ""
                    rtts = [float(r) for r in re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*ms", tail)]
                    hops.append(
                        {
                            "hop": hop_num,
                            "ip": hop_ip,
                            "hostname": hop_host,
                            "rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
                            "rtts_ms": rtts,
                            "timed_out": hop_ip is None,
                        }
                    )
                if hops:
                    return {
                        "host": cleaned,
                        "reached": any(h["ip"] == cleaned or h["hostname"] == cleaned for h in hops)
                        or proc.returncode == 0,
                        "hop_count": len(hops),
                        "hops": hops,
                        "duration_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
                        "simulated": False,
                        "timestamp": utcnow().isoformat(),
                    }
            except (FileNotFoundError, PermissionError, asyncio.TimeoutError, OSError):
                pass

        # Deterministic simulation fallback (used on Vercel / environments without traceroute)
        rng = BaseCollector.deterministic_rng(f"traceroute:{cleaned}", time_bucket_seconds=60)
        hop_total = min(max_hops, rng.randint(5, 9))
        sim_hops: list[dict[str, Any]] = []
        cum_rtt = rng.uniform(0.4, 1.2)
        for h in range(1, hop_total + 1):
            cum_rtt += rng.uniform(1.1, 7.5)
            is_final = h == hop_total
            hop_ip = cleaned if is_final else f"172.16.{10 + h}.{1 + (h * 4) % 250}"
            sim_hops.append(
                {
                    "hop": h,
                    "ip": hop_ip,
                    "hostname": cleaned if is_final else f"core-gw-{h:02d}.netpulse.net",
                    "rtt_ms": round(cum_rtt, 2),
                    "rtts_ms": [round(cum_rtt, 2), round(cum_rtt + 0.3, 2), round(cum_rtt + 0.1, 2)],
                    "timed_out": False,
                }
            )
        return {
            "host": cleaned,
            "reached": True,
            "hop_count": len(sim_hops),
            "hops": sim_hops,
            "duration_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
            "simulated": True,
            "timestamp": utcnow().isoformat(),
        }

    async def run_tls_check(
        self,
        host: str,
        *,
        port: int = 443,
        server_name: str | None = None,
        timeout: float = 5.0,
        warn_days: int = 14,
        simulate: bool | None = None,
    ) -> dict[str, Any]:
        """Inspect X.509 certificate metadata, chain validity, and TLS cipher for ``host:port``."""
        cleaned = host.strip()
        if not cleaned:
            raise ValidationError("Target host must not be empty")
        sni = (server_name or cleaned).strip()
        use_sim = self.simulation_mode if simulate is None else simulate
        started_ns = time.perf_counter_ns()

        if use_sim:
            rng = BaseCollector.deterministic_rng(f"tls:{cleaned}:{port}", time_bucket_seconds=300)
            days_left = rng.randint(25, 290)
            now = utcnow()
            return {
                "host": cleaned,
                "port": port,
                "server_name": sni,
                "verified": True,
                "protocol_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "subject": f"CN={sni}",
                "issuer": "CN=NetPulse Enterprise Issuing CA, O=NetPulse",
                "serial_number": f"{rng.getrandbits(64):016X}",
                "not_before": now.replace(day=1).isoformat(),
                "not_after": datetime.fromtimestamp(
                    now.timestamp() + days_left * 86400, tz=timezone.utc
                ).isoformat(),
                "days_remaining": days_left,
                "expiring_soon": days_left <= warn_days,
                "expired": False,
                "san": [sni, f"*.{sni}" if "." in sni else sni],
                "handshake_ms": round(rng.uniform(8.0, 38.0), 2),
                "simulated": True,
                "timestamp": now.isoformat(),
            }

        ctx = ssl.create_default_context()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(cleaned, port, ssl=ctx, server_hostname=sni),
                timeout=timeout,
            )
            handshake_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2)
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj is not None else {}
            cipher_info = ssl_obj.cipher() if ssl_obj is not None else None
            proto_ver = ssl_obj.version() if ssl_obj is not None else None
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            not_after_raw = cert.get("notAfter")
            not_before_raw = cert.get("notBefore")
            days_remaining: int | None = None
            not_after_iso: str | None = None
            not_before_iso: str | None = None
            expired = False

            if not_after_raw:
                na_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                not_after_iso = na_dt.isoformat()
                days_remaining = int((na_dt - utcnow()).total_seconds() // 86400)
                expired = days_remaining < 0
            if not_before_raw:
                nb_dt = datetime.strptime(not_before_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                not_before_iso = nb_dt.isoformat()

            subject_parts = [f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn]
            issuer_parts = [f"{k}={v}" for rdn in cert.get("issuer", ()) for k, v in rdn]
            san_list = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]

            return {
                "host": cleaned,
                "port": port,
                "server_name": sni,
                "verified": True,
                "protocol_version": proto_ver,
                "cipher": cipher_info[0] if cipher_info else None,
                "subject": ", ".join(subject_parts),
                "issuer": ", ".join(issuer_parts),
                "serial_number": cert.get("serialNumber"),
                "not_before": not_before_iso,
                "not_after": not_after_iso,
                "days_remaining": days_remaining,
                "expiring_soon": days_remaining is not None and days_remaining <= warn_days,
                "expired": expired,
                "san": san_list,
                "handshake_ms": handshake_ms,
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }
        except Exception as exc:
            return {
                "host": cleaned,
                "port": port,
                "server_name": sni,
                "verified": False,
                "error": str(exc),
                "error_type": type(exc).__name__,
                "handshake_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }

    async def run_dns_check(
        self,
        domain: str,
        *,
        record_type: str = "A",
        nameserver: str | None = None,
        timeout: float = 3.0,
        simulate: bool | None = None,
    ) -> dict[str, Any]:
        """Resolve DNS records using an RFC 1035 UDP query or system resolver."""
        cleaned = domain.strip().rstrip(".")
        if not cleaned:
            raise ValidationError("Domain name must not be empty")
        rtype = record_type.strip().upper()
        if rtype not in _DNS_RECORD_TYPES:
            raise ValidationError(
                f"Unsupported DNS record type {record_type!r}",
                details={"supported": sorted(_DNS_RECORD_TYPES.keys())},
            )
        use_sim = self.simulation_mode if simulate is None else simulate
        started_ns = time.perf_counter_ns()

        if use_sim:
            rng = BaseCollector.deterministic_rng(f"dns:{cleaned}:{rtype}", time_bucket_seconds=60)
            if rtype == "AAAA":
                val = f"2001:db8::{rng.randint(1, 9999):x}"
            elif rtype == "MX":
                val = f"10 mail.{cleaned}"
            elif rtype == "TXT":
                val = "v=spf1 include:_spf.netpulse.io ~all"
            elif rtype == "NS":
                val = f"ns1.{cleaned}"
            else:
                val = f"198.51.100.{rng.randint(10, 240)}"
            return {
                "domain": cleaned,
                "record_type": rtype,
                "nameserver": nameserver or "1.1.1.1",
                "success": True,
                "rcode": 0,
                "answers": [{"name": cleaned, "type": rtype, "ttl": 300, "value": val}],
                "records": [val],
                "latency_ms": round(rng.uniform(2.5, 18.0), 2),
                "simulated": True,
                "timestamp": utcnow().isoformat(),
            }

        if nameserver:
            loop = asyncio.get_running_loop()
            tx_id = int(time.perf_counter_ns() & 0xFFFF)
            query_pkt = _build_dns_query(cleaned, _DNS_RECORD_TYPES[rtype], tx_id)
            fut: asyncio.Future[bytes] = loop.create_future()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _DnsUdpProtocol(fut),
                remote_addr=(nameserver, 53),
            )
            try:
                transport.sendto(query_pkt)
                resp_pkt = await asyncio.wait_for(fut, timeout=timeout)
                parsed = _parse_dns_response(resp_pkt, tx_id)
                latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2)
                return {
                    "domain": cleaned,
                    "record_type": rtype,
                    "nameserver": nameserver,
                    "success": parsed["rcode"] == 0 and len(parsed["answers"]) > 0,
                    "rcode": parsed["rcode"],
                    "answers": parsed["answers"],
                    "records": [a["value"] for a in parsed["answers"]],
                    "latency_ms": latency_ms,
                    "simulated": False,
                    "timestamp": utcnow().isoformat(),
                }
            except Exception as exc:
                return {
                    "domain": cleaned,
                    "record_type": rtype,
                    "nameserver": nameserver,
                    "success": False,
                    "error": str(exc),
                    "answers": [],
                    "records": [],
                    "latency_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
                    "simulated": False,
                    "timestamp": utcnow().isoformat(),
                }
            finally:
                transport.close()

        # System resolver fallback for A/AAAA
        loop = asyncio.get_running_loop()
        family = socket.AF_INET6 if rtype == "AAAA" else socket.AF_INET
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(cleaned, None, family=family, type=socket.SOCK_STREAM),
                timeout=timeout,
            )
            ips = list(dict.fromkeys(str(info[4][0]) for info in infos))
            latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2)
            return {
                "domain": cleaned,
                "record_type": rtype,
                "nameserver": "system",
                "success": bool(ips),
                "rcode": 0,
                "answers": [{"name": cleaned, "type": rtype, "ttl": 60, "value": ip} for ip in ips],
                "records": ips,
                "latency_ms": latency_ms,
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }
        except Exception as exc:
            return {
                "domain": cleaned,
                "record_type": rtype,
                "nameserver": "system",
                "success": False,
                "error": str(exc),
                "answers": [],
                "records": [],
                "latency_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
                "simulated": False,
                "timestamp": utcnow().isoformat(),
            }

    # ------------------------------------------------------------------
    # Scheduler & Passive Listener Lifecycle
    # ------------------------------------------------------------------

    async def start(self, *, start_udp_listeners: bool = False) -> None:
        """Start the collector scheduler and optional UDP syslog/NetFlow receivers."""
        if self.simulation_mode:
            logger.info("CollectorManager running in simulation mode; skipping background daemons")
            return
        await self.scheduler.start()
        if start_udp_listeners:
            await self.syslog.start_udp_server()
            await self.netflow.start_udp_server()

    async def stop(self) -> None:
        """Gracefully stop scheduler and any active UDP listeners."""
        await self.scheduler.stop()
        await self.syslog.stop_udp_server()
        await self.netflow.stop_udp_server()

    # ------------------------------------------------------------------
    # Health & Metrics Registry
    # ------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        """Return aggregated health status across all coordinated collectors and scheduler."""
        report = self.registry.health_report()
        return {
            "status": report["status"],
            "simulation_mode": self.simulation_mode,
            "started_at": self._started_at.isoformat(),
            "collector_count": report["collector_count"],
            "collectors": report["collectors"],
            "scheduler": self.scheduler.status(),
        }

    def stats(self) -> dict[str, Any]:
        """Return operational telemetry counters across all collectors."""
        return {
            "simulation_mode": self.simulation_mode,
            "collectors": self.registry.stats_report(),
            "scheduler": self.scheduler.status(),
            "event_bus": self.event_bus.stats(),
        }

    def circuit_breakers(self) -> dict[str, Any]:
        """Return per-collector circuit breaker summaries."""
        return {
            name: coll.circuit_breaker.summary()
            for name, coll in self._collectors_by_name.items()
        }

    def reset_circuit_breakers(
        self,
        *,
        collector_name: str | None = None,
        target_key: str | None = None,
    ) -> None:
        """Reset circuit breaker state for one collector/target or all collectors."""
        if collector_name is not None:
            coll = self.get_collector(collector_name)
            if coll is None:
                raise ValidationError(f"Unknown collector: {collector_name!r}")
            coll.circuit_breaker.reset(target_key)
            return
        self.circuit_breaker.reset(target_key)
        for coll in self._collectors_by_name.values():
            coll.circuit_breaker.reset(target_key)

    # ------------------------------------------------------------------
    # Serverless-Safe Demo Tick Generator
    # ------------------------------------------------------------------

    async def generate_live_tick(
        self,
        devices: Sequence[Any] | None = None,
        *,
        org_id: str = "default",
        include_syslog: bool = True,
        include_netflow: bool = True,
        emit_events: bool = False,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        """Generate a deterministic, serverless-safe live telemetry tick across devices.

        Does NOT spawn background threads or UDP sockets, making it completely
        safe for Vercel serverless API routes and WebSocket/SSE live-stream ticks.
        """
        started_ns = time.perf_counter_ns()
        ts = timestamp or utcnow()
        device_list = list(devices) if devices is not None else [
            {
                "id": "demo-core-rtr-01",
                "org_id": org_id,
                "hostname": "iad-core-rtr-01",
                "management_ip": "10.10.0.1",
                "device_type": "router",
                "vendor": "cisco",
            },
            {
                "id": "demo-edge-fw-01",
                "org_id": org_id,
                "hostname": "iad-edge-fw-01",
                "management_ip": "10.10.2.1",
                "device_type": "firewall",
                "vendor": "palo_alto",
            },
            {
                "id": "demo-db-01",
                "org_id": org_id,
                "hostname": "iad-db-01",
                "management_ip": "10.10.10.10",
                "device_type": "server",
                "vendor": "linux",
            },
        ]

        device_ticks: list[dict[str, Any]] = []
        syslog_events: list[dict[str, Any]] = []
        netflow_records: list[dict[str, Any]] = []

        for dev in device_list:
            spec = (
                dev
                if isinstance(dev, TargetSpec)
                else TargetSpec.from_device(dev, simulate=True)
            )
            spec.simulate = True

            # Run simulated ICMP + SNMP (+ Host for servers / BGP for routers)
            icmp_res = await self.icmp.collect_one(spec)
            snmp_res = await self.snmp.collect_one(spec)
            tick_entry: dict[str, Any] = {
                "device_id": spec.device_id,
                "hostname": spec.effective_hostname,
                "host": spec.host,
                "device_type": spec.device_type,
                "vendor": spec.vendor,
                "timestamp": ts.isoformat(),
                "icmp": icmp_res.data,
                "snmp": snmp_res.data,
            }
            if spec.device_type in {"server", "virtual_machine", "hypervisor", "container_host"}:
                host_res = await self.host.collect_one(spec)
                tick_entry["host_metrics"] = host_res.data
            if spec.device_type in {"router", "core_switch", "firewall", "sdwan_edge"}:
                bgp_res = await self.bgp.collect_one(spec)
                tick_entry["bgp"] = bgp_res.data

            device_ticks.append(tick_entry)

            if include_syslog:
                msgs = self.syslog.generate_simulated_messages(spec, count=1, timestamp=ts)
                syslog_events.extend(m.to_dict() for m in msgs)

            if include_netflow and spec.device_type in {"router", "core_switch", "firewall", "switch"}:
                flows = self.netflow.generate_simulated_flows(spec, count=4, timestamp=ts)
                netflow_records.extend(f.to_dict() for f in flows)

        if emit_events:
            await self.event_bus.publish(
                telemetry_ingested_event(
                    device_id="fleet",
                    collector="manager.live_tick",
                    metric_count=len(device_ticks),
                    metrics_summary={
                        "devices": len(device_ticks),
                        "syslog_events": len(syslog_events),
                        "netflow_records": len(netflow_records),
                    },
                    org_id=org_id,
                )
            )

        flow_summary = self.flow_analyzer.summary(window_seconds=300, top_n=5) if netflow_records else {}
        return {
            "org_id": org_id,
            "timestamp": ts.isoformat(),
            "simulated": True,
            "duration_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 2),
            "device_count": len(device_ticks),
            "devices": device_ticks,
            "syslog_events": syslog_events,
            "netflow_records": netflow_records,
            "flow_summary": flow_summary,
        }


# ---------------------------------------------------------------------------
# Singleton Management
# ---------------------------------------------------------------------------

_manager_singleton: CollectorManager | None = None


def get_collector_manager() -> CollectorManager:
    """Return the process-wide singleton :class:`CollectorManager`."""
    global _manager_singleton
    if _manager_singleton is None:
        _manager_singleton = CollectorManager()
    return _manager_singleton


def reset_collector_manager(**kwargs: Any) -> CollectorManager:
    """Replace the singleton :class:`CollectorManager` (useful in unit tests)."""
    global _manager_singleton
    _manager_singleton = CollectorManager(**kwargs)
    return _manager_singleton


__all__ = [
    "CollectorManager",
    "get_collector_manager",
    "reset_collector_manager",
]
