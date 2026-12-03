"""Host and operating-system resource telemetry collector.

Collects OS-level metrics for servers, hypervisors, virtual machines, and edge
collector hosts using ``psutil`` for live local telemetry and deterministic
enterprise server profiles for multi-host fleet / Vercel serverless simulation:

- :class:`DiskPartitionMetric`: Mounted filesystem usage, inode statistics, and
  per-device IOPS / throughput rates.
- :class:`NicMetric`: Per-interface addressing, link speed, throughput rates
  (bps / Mbps / pps), and error/drop counters.
- :class:`ProcessSnapshot`: Top-N process resource consumers (PID, user, state,
  CPU%, RSS/VMS memory, threads, open file descriptors).
- :class:`HostTelemetrySnapshot`: Full point-in-time host snapshot with helpers
  to emit :class:`~app.models.telemetry.HostMetricSample`-compatible payloads and
  :class:`~app.schemas.telemetry.HostSampleIn` contracts.
- :class:`EnterpriseServerProfileGenerator`: Deterministic multi-host workload
  simulator modeling database primaries, API gateways, Kubernetes worker nodes,
  Redis caches, storage NAS nodes, and edge collectors.
- :class:`HostCollector`: :class:`~app.collectors.base.BaseCollector` subclass
  with asynchronous ``psutil`` collection, stateful counter-rate tracking, and
  deterministic simulation fallback.
"""

from __future__ import annotations

import asyncio
import os
import platform
import random
import socket
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import psutil

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    TargetSpec,
    utcnow,
)
from app.core.config import get_settings
from app.core.exceptions import CollectorError
from app.core.logging import get_logger
from app.schemas.telemetry import CollectorSource

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants & Pseudo-Filesystem Filters
# ---------------------------------------------------------------------------

_IGNORED_FSTYPES: frozenset[str] = frozenset(
    {
        "squashfs",
        "tmpfs",
        "devtmpfs",
        "devfs",
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "overlay",
        "autofs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "rpc_pipefs",
        "binfmt_misc",
    }
)

_LOOPBACK_IF_NAMES: frozenset[str] = frozenset({"lo", "lo0"})


# ---------------------------------------------------------------------------
# Structured Telemetry Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DiskPartitionMetric:
    """Mounted filesystem utilization, inode occupancy, and I/O rate telemetry."""

    mount_point: str
    device_name: str = ""
    fs_type: str = "ext4"
    total_bytes: int = 0
    used_bytes: int = 0
    free_bytes: int = 0
    used_pct: float = 0.0
    inodes_total: int | None = None
    inodes_used: int | None = None
    inodes_free: int | None = None
    inodes_pct: float | None = None
    read_iops: float | None = None
    write_iops: float | None = None
    read_mbps: float | None = None
    write_mbps: float | None = None
    read_bytes_sec: float | None = None
    write_bytes_sec: float | None = None

    def to_host_disk_metric_dict(self) -> dict[str, Any]:
        """Serialize to a dictionary compatible with :class:`HostDiskMetric` schema."""
        return {
            "mount_point": self.mount_point,
            "device_name": self.device_name or None,
            "fs_type": self.fs_type or None,
            "total_bytes": self.total_bytes,
            "used_bytes": self.used_bytes,
            "free_bytes": self.free_bytes,
            "used_pct": round(self.used_pct, 2),
            "read_iops": round(self.read_iops, 2) if self.read_iops is not None else None,
            "write_iops": round(self.write_iops, 2) if self.write_iops is not None else None,
            "read_bps": round(self.read_bytes_sec, 2) if self.read_bytes_sec is not None else None,
            "write_bps": round(self.write_bytes_sec, 2) if self.write_bytes_sec is not None else None,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "mount_point": self.mount_point,
            "device_name": self.device_name,
            "fs_type": self.fs_type,
            "total_bytes": self.total_bytes,
            "used_bytes": self.used_bytes,
            "free_bytes": self.free_bytes,
            "used_pct": round(self.used_pct, 2),
            "inodes_total": self.inodes_total,
            "inodes_used": self.inodes_used,
            "inodes_free": self.inodes_free,
            "inodes_pct": round(self.inodes_pct, 2) if self.inodes_pct is not None else None,
            "read_iops": round(self.read_iops, 2) if self.read_iops is not None else None,
            "write_iops": round(self.write_iops, 2) if self.write_iops is not None else None,
            "read_mbps": round(self.read_mbps, 3) if self.read_mbps is not None else None,
            "write_mbps": round(self.write_mbps, 3) if self.write_mbps is not None else None,
            "read_bytes_sec": round(self.read_bytes_sec, 2) if self.read_bytes_sec is not None else None,
            "write_bytes_sec": round(self.write_bytes_sec, 2) if self.write_bytes_sec is not None else None,
        }


@dataclass(slots=True)
class NicMetric:
    """Per-network-interface addressing, throughput, packet rate, and error counters."""

    interface_name: str
    mac_address: str | None = None
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    is_up: bool = True
    speed_mbps: int | None = None
    mtu: int | None = None
    rx_bytes_total: int = 0
    tx_bytes_total: int = 0
    rx_packets_total: int = 0
    tx_packets_total: int = 0
    rx_bps: float = 0.0
    tx_bps: float = 0.0
    rx_mbps: float = 0.0
    tx_mbps: float = 0.0
    rx_packets_per_sec: float = 0.0
    tx_packets_per_sec: float = 0.0
    rx_errors: int = 0
    tx_errors: int = 0
    rx_dropped: int = 0
    tx_dropped: int = 0

    def to_host_network_metric_dict(self) -> dict[str, Any]:
        """Serialize to a dictionary compatible with :class:`HostNetworkMetric` schema."""
        return {
            "interface_name": self.interface_name,
            "rx_bps": round(max(0.0, self.rx_bps), 2),
            "tx_bps": round(max(0.0, self.tx_bps), 2),
            "rx_packets_per_sec": round(max(0.0, self.rx_packets_per_sec), 2),
            "tx_packets_per_sec": round(max(0.0, self.tx_packets_per_sec), 2),
            "rx_errors": max(0, self.rx_errors),
            "tx_errors": max(0, self.tx_errors),
            "rx_dropped": max(0, self.rx_dropped),
            "tx_dropped": max(0, self.tx_dropped),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "interface_name": self.interface_name,
            "mac_address": self.mac_address,
            "ipv4_addresses": list(self.ipv4_addresses),
            "ipv6_addresses": list(self.ipv6_addresses),
            "is_up": self.is_up,
            "speed_mbps": self.speed_mbps,
            "mtu": self.mtu,
            "rx_bytes_total": self.rx_bytes_total,
            "tx_bytes_total": self.tx_bytes_total,
            "rx_packets_total": self.rx_packets_total,
            "tx_packets_total": self.tx_packets_total,
            "rx_bps": round(self.rx_bps, 2),
            "tx_bps": round(self.tx_bps, 2),
            "rx_mbps": round(self.rx_mbps, 4),
            "tx_mbps": round(self.tx_mbps, 4),
            "rx_packets_per_sec": round(self.rx_packets_per_sec, 2),
            "tx_packets_per_sec": round(self.tx_packets_per_sec, 2),
            "rx_errors": self.rx_errors,
            "tx_errors": self.tx_errors,
            "rx_dropped": self.rx_dropped,
            "tx_dropped": self.tx_dropped,
        }


@dataclass(slots=True)
class ProcessSnapshot:
    """Point-in-time resource telemetry for a single OS process."""

    pid: int
    name: str
    username: str | None = None
    status: str = "running"
    cpu_pct: float = 0.0
    memory_pct: float = 0.0
    memory_rss_bytes: int = 0
    memory_vms_bytes: int = 0
    num_threads: int = 1
    open_fds: int | None = None
    create_time_epoch: float | None = None
    cmdline: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "username": self.username,
            "status": self.status,
            "cpu_pct": round(self.cpu_pct, 2),
            "memory_pct": round(self.memory_pct, 2),
            "memory_rss_bytes": self.memory_rss_bytes,
            "memory_vms_bytes": self.memory_vms_bytes,
            "num_threads": self.num_threads,
            "open_fds": self.open_fds,
            "create_time_epoch": self.create_time_epoch,
            "cmdline": self.cmdline,
        }


@dataclass(slots=True)
class HostTelemetrySnapshot:
    """Complete OS-level telemetry snapshot for a local or remote/simulated host."""

    device_id: str
    org_id: str = "default"
    hostname: str = ""
    timestamp: datetime = field(default_factory=utcnow)
    os_name: str = "Linux"
    os_release: str = ""
    os_version: str = ""
    kernel_version: str = ""
    architecture: str = "x86_64"
    uptime_seconds: int = 0
    boot_time: datetime | None = None
    cpu_overall_pct: float = 0.0
    cpu_per_core_pct: list[float] = field(default_factory=list)
    cpu_user_pct: float = 0.0
    cpu_system_pct: float = 0.0
    cpu_iowait_pct: float = 0.0
    cpu_idle_pct: float = 100.0
    cpu_steal_pct: float = 0.0
    cpu_cores_logical: int = 1
    cpu_cores_physical: int = 1
    cpu_freq_mhz: float | None = None
    load_1m: float = 0.0
    load_5m: float = 0.0
    load_15m: float = 0.0
    memory_total_bytes: int = 0
    memory_used_bytes: int = 0
    memory_available_bytes: int = 0
    memory_cached_bytes: int = 0
    memory_buffers_bytes: int = 0
    memory_used_pct: float = 0.0
    swap_total_bytes: int = 0
    swap_used_bytes: int = 0
    swap_free_bytes: int = 0
    swap_used_pct: float = 0.0
    disk_used_pct: float = 0.0
    disk_read_mbps: float = 0.0
    disk_write_mbps: float = 0.0
    disk_read_iops: float = 0.0
    disk_write_iops: float = 0.0
    net_rx_mbps: float = 0.0
    net_tx_mbps: float = 0.0
    net_rx_packets_per_sec: float = 0.0
    net_tx_packets_per_sec: float = 0.0
    open_fds: int = 0
    max_fds: int | None = None
    process_count: int = 0
    thread_count: int = 0
    tcp_connections_established: int = 0
    tcp_connections_time_wait: int = 0
    partitions: list[DiskPartitionMetric] = field(default_factory=list)
    interfaces: list[NicMetric] = field(default_factory=list)
    top_processes: list[ProcessSnapshot] = field(default_factory=list)
    simulated: bool = False
    profile_name: str | None = None

    @property
    def is_under_pressure(self) -> bool:
        """Return True if CPU, memory, or disk utilization exceeds operational thresholds."""
        return (
            self.cpu_overall_pct >= 85.0
            or self.memory_used_pct >= 90.0
            or self.disk_used_pct >= 90.0
        )

    def to_host_metric_sample_payload(self) -> dict[str, Any]:
        """Serialize to a dictionary matching :class:`HostMetricSample` ORM columns."""
        return {
            "org_id": self.org_id,
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "cpu_user_pct": round(self.cpu_user_pct, 2),
            "cpu_system_pct": round(self.cpu_system_pct, 2),
            "cpu_iowait_pct": round(self.cpu_iowait_pct, 2),
            "load_1m": round(self.load_1m, 2),
            "load_5m": round(self.load_5m, 2),
            "load_15m": round(self.load_15m, 2),
            "mem_used_pct": round(self.memory_used_pct, 2),
            "swap_used_pct": round(self.swap_used_pct, 2),
            "disk_used_pct": round(self.disk_used_pct, 2),
            "disk_read_mbps": round(self.disk_read_mbps, 3),
            "disk_write_mbps": round(self.disk_write_mbps, 3),
            "net_rx_mbps": round(self.net_rx_mbps, 3),
            "net_tx_mbps": round(self.net_tx_mbps, 3),
            "open_fds": self.open_fds,
            "process_count": self.process_count,
        }

    def to_host_sample_in_payload(self) -> dict[str, Any]:
        """Serialize to a dictionary compatible with :class:`HostSampleIn` Pydantic schema."""
        return {
            "device_id": self.device_id,
            "timestamp": self.timestamp.isoformat(),
            "source": (
                CollectorSource.SIMULATOR.value if self.simulated else CollectorSource.CENTRAL.value
            ),
            "cpu_pct": round(min(100.0, max(0.0, self.cpu_overall_pct)), 2),
            "cpu_user_pct": round(min(100.0, max(0.0, self.cpu_user_pct)), 2),
            "cpu_system_pct": round(min(100.0, max(0.0, self.cpu_system_pct)), 2),
            "cpu_iowait_pct": round(min(100.0, max(0.0, self.cpu_iowait_pct)), 2),
            "cpu_cores": max(1, self.cpu_cores_logical),
            "load_1m": round(max(0.0, self.load_1m), 2),
            "load_5m": round(max(0.0, self.load_5m), 2),
            "load_15m": round(max(0.0, self.load_15m), 2),
            "memory_total_bytes": max(0, self.memory_total_bytes),
            "memory_used_bytes": max(0, self.memory_used_bytes),
            "memory_available_bytes": max(0, self.memory_available_bytes),
            "memory_pct": round(min(100.0, max(0.0, self.memory_used_pct)), 2),
            "swap_total_bytes": max(0, self.swap_total_bytes),
            "swap_used_bytes": max(0, self.swap_used_bytes),
            "swap_pct": round(min(100.0, max(0.0, self.swap_used_pct)), 2),
            "process_count": max(0, self.process_count),
            "open_file_descriptors": max(0, self.open_fds),
            "uptime_seconds": max(0, self.uptime_seconds),
            "disks": [p.to_host_disk_metric_dict() for p in self.partitions],
            "network_interfaces": [n.to_host_network_metric_dict() for n in self.interfaces],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "org_id": self.org_id,
            "hostname": self.hostname,
            "timestamp": self.timestamp.isoformat(),
            "os": {
                "name": self.os_name,
                "release": self.os_release,
                "version": self.os_version,
                "kernel_version": self.kernel_version,
                "architecture": self.architecture,
                "uptime_seconds": self.uptime_seconds,
                "boot_time": self.boot_time.isoformat() if self.boot_time else None,
            },
            "cpu": {
                "overall_pct": round(self.cpu_overall_pct, 2),
                "per_core_pct": [round(v, 2) for v in self.cpu_per_core_pct],
                "user_pct": round(self.cpu_user_pct, 2),
                "system_pct": round(self.cpu_system_pct, 2),
                "iowait_pct": round(self.cpu_iowait_pct, 2),
                "idle_pct": round(self.cpu_idle_pct, 2),
                "steal_pct": round(self.cpu_steal_pct, 2),
                "cores_logical": self.cpu_cores_logical,
                "cores_physical": self.cpu_cores_physical,
                "freq_mhz": round(self.cpu_freq_mhz, 1) if self.cpu_freq_mhz is not None else None,
            },
            "load_avg": {
                "load_1m": round(self.load_1m, 2),
                "load_5m": round(self.load_5m, 2),
                "load_15m": round(self.load_15m, 2),
            },
            "memory": {
                "total_bytes": self.memory_total_bytes,
                "used_bytes": self.memory_used_bytes,
                "available_bytes": self.memory_available_bytes,
                "cached_bytes": self.memory_cached_bytes,
                "buffers_bytes": self.memory_buffers_bytes,
                "used_pct": round(self.memory_used_pct, 2),
            },
            "swap": {
                "total_bytes": self.swap_total_bytes,
                "used_bytes": self.swap_used_bytes,
                "free_bytes": self.swap_free_bytes,
                "used_pct": round(self.swap_used_pct, 2),
            },
            "disk_summary": {
                "used_pct": round(self.disk_used_pct, 2),
                "read_mbps": round(self.disk_read_mbps, 3),
                "write_mbps": round(self.disk_write_mbps, 3),
                "read_iops": round(self.disk_read_iops, 2),
                "write_iops": round(self.disk_write_iops, 2),
            },
            "network_summary": {
                "rx_mbps": round(self.net_rx_mbps, 3),
                "tx_mbps": round(self.net_tx_mbps, 3),
                "rx_packets_per_sec": round(self.net_rx_packets_per_sec, 2),
                "tx_packets_per_sec": round(self.net_tx_packets_per_sec, 2),
            },
            "system": {
                "open_fds": self.open_fds,
                "max_fds": self.max_fds,
                "process_count": self.process_count,
                "thread_count": self.thread_count,
                "tcp_connections_established": self.tcp_connections_established,
                "tcp_connections_time_wait": self.tcp_connections_time_wait,
                "is_under_pressure": self.is_under_pressure,
            },
            "partitions": [p.to_dict() for p in self.partitions],
            "interfaces": [n.to_dict() for n in self.interfaces],
            "top_processes": [proc.to_dict() for proc in self.top_processes],
            "simulated": self.simulated,
            "profile_name": self.profile_name,
        }


# ---------------------------------------------------------------------------
# Stateful Counter Delta Cache for Live Rate Calculation
# ---------------------------------------------------------------------------


@dataclass
class _PreviousHostCounters:
    monotonic_ts: float
    disk_io: dict[str, Any]
    net_io: dict[str, Any]


# ---------------------------------------------------------------------------
# Enterprise Server Profile Simulator (Multi-Host Fleet)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _ServerProfileTemplate:
    name: str
    cores: int
    ram_gb: int
    swap_gb: int
    cpu_base_pct: float
    iowait_base_pct: float
    mem_base_pct: float
    disk_root_pct: float
    disk_data_mount: str | None
    disk_data_gb: int
    disk_data_pct: float
    disk_read_mbps: tuple[float, float]
    disk_write_mbps: tuple[float, float]
    net_rx_mbps: tuple[float, float]
    net_tx_mbps: tuple[float, float]
    open_fds_range: tuple[int, int]
    process_count_range: tuple[int, int]
    processes: tuple[tuple[str, str, float, float], ...]  # (name, user, cpu_share, mem_share)


_ENTERPRISE_PROFILES: dict[str, _ServerProfileTemplate] = {
    "database_primary": _ServerProfileTemplate(
        name="database_primary",
        cores=32,
        ram_gb=128,
        swap_gb=16,
        cpu_base_pct=48.0,
        iowait_base_pct=11.5,
        mem_base_pct=79.0,
        disk_root_pct=42.5,
        disk_data_mount="/var/lib/postgresql",
        disk_data_gb=4096,
        disk_data_pct=78.4,
        disk_read_mbps=(95.0, 320.0),
        disk_write_mbps=(55.0, 210.0),
        net_rx_mbps=(180.0, 680.0),
        net_tx_mbps=(140.0, 520.0),
        open_fds_range=(6500, 14500),
        process_count_range=(280, 420),
        processes=(
            ("postgres: writer", "postgres", 0.34, 0.42),
            ("postgres: checkpointer", "postgres", 0.16, 0.14),
            ("postgres: walreceiver", "postgres", 0.08, 0.06),
            ("pgbouncer", "postgres", 0.06, 0.03),
            ("node_exporter", "prometheus", 0.02, 0.01),
        ),
    ),
    "api_gateway": _ServerProfileTemplate(
        name="api_gateway",
        cores=16,
        ram_gb=32,
        swap_gb=4,
        cpu_base_pct=34.0,
        iowait_base_pct=1.4,
        mem_base_pct=56.0,
        disk_root_pct=38.0,
        disk_data_mount="/var/log/nginx",
        disk_data_gb=512,
        disk_data_pct=44.2,
        disk_read_mbps=(4.0, 28.0),
        disk_write_mbps=(12.0, 58.0),
        net_rx_mbps=(240.0, 890.0),
        net_tx_mbps=(210.0, 820.0),
        open_fds_range=(4200, 12800),
        process_count_range=(180, 290),
        processes=(
            ("uvicorn", "netpulse", 0.38, 0.24),
            ("nginx: worker", "www-data", 0.22, 0.12),
            ("envoy", "envoy", 0.14, 0.10),
            ("redis-server", "redis", 0.07, 0.14),
            ("vector", "vector", 0.04, 0.05),
        ),
    ),
    "kubernetes_node": _ServerProfileTemplate(
        name="kubernetes_node",
        cores=24,
        ram_gb=64,
        swap_gb=0,
        cpu_base_pct=44.0,
        iowait_base_pct=2.8,
        mem_base_pct=68.0,
        disk_root_pct=51.0,
        disk_data_mount="/var/lib/containerd",
        disk_data_gb=1024,
        disk_data_pct=62.5,
        disk_read_mbps=(25.0, 110.0),
        disk_write_mbps=(18.0, 85.0),
        net_rx_mbps=(150.0, 540.0),
        net_tx_mbps=(140.0, 510.0),
        open_fds_range=(5100, 11200),
        process_count_range=(320, 540),
        processes=(
            ("kubelet", "root", 0.22, 0.16),
            ("containerd", "root", 0.15, 0.14),
            ("cilium-agent", "root", 0.12, 0.09),
            ("coredns", "coredns", 0.05, 0.04),
            ("kube-proxy", "root", 0.04, 0.03),
        ),
    ),
    "cache_redis": _ServerProfileTemplate(
        name="cache_redis",
        cores=8,
        ram_gb=64,
        swap_gb=4,
        cpu_base_pct=26.0,
        iowait_base_pct=0.8,
        mem_base_pct=74.0,
        disk_root_pct=29.0,
        disk_data_mount="/var/lib/redis",
        disk_data_gb=256,
        disk_data_pct=36.0,
        disk_read_mbps=(2.0, 18.0),
        disk_write_mbps=(8.0, 45.0),
        net_rx_mbps=(110.0, 420.0),
        net_tx_mbps=(125.0, 460.0),
        open_fds_range=(2200, 6800),
        process_count_range=(120, 210),
        processes=(
            ("redis-server", "redis", 0.62, 0.72),
            ("redis-sentinel", "redis", 0.04, 0.03),
            ("node_exporter", "prometheus", 0.02, 0.01),
            ("sshd", "root", 0.01, 0.01),
            ("systemd-journald", "root", 0.01, 0.02),
        ),
    ),
    "storage_nas": _ServerProfileTemplate(
        name="storage_nas",
        cores=16,
        ram_gb=64,
        swap_gb=8,
        cpu_base_pct=22.0,
        iowait_base_pct=8.4,
        mem_base_pct=61.0,
        disk_root_pct=34.0,
        disk_data_mount="/srv/storage/pool0",
        disk_data_gb=24576,
        disk_data_pct=71.2,
        disk_read_mbps=(220.0, 940.0),
        disk_write_mbps=(160.0, 680.0),
        net_rx_mbps=(380.0, 1850.0),
        net_tx_mbps=(450.0, 2200.0),
        open_fds_range=(3200, 8800),
        process_count_range=(190, 310),
        processes=(
            ("nfsd", "root", 0.28, 0.14),
            ("smbd", "root", 0.18, 0.11),
            ("zfs_arc_evict", "root", 0.14, 0.38),
            ("smartd", "root", 0.02, 0.02),
            ("node_exporter", "prometheus", 0.02, 0.01),
        ),
    ),
    "edge_collector": _ServerProfileTemplate(
        name="edge_collector",
        cores=4,
        ram_gb=8,
        swap_gb=2,
        cpu_base_pct=24.0,
        iowait_base_pct=1.1,
        mem_base_pct=48.0,
        disk_root_pct=41.0,
        disk_data_mount="/var/lib/netpulse-agent",
        disk_data_gb=128,
        disk_data_pct=33.0,
        disk_read_mbps=(3.0, 14.0),
        disk_write_mbps=(4.0, 22.0),
        net_rx_mbps=(35.0, 160.0),
        net_tx_mbps=(28.0, 125.0),
        open_fds_range=(950, 2800),
        process_count_range=(110, 185),
        processes=(
            ("netpulse-agent", "netpulse", 0.44, 0.34),
            ("snmpd", "Debian-snmp", 0.11, 0.08),
            ("vector", "vector", 0.08, 0.10),
            ("chronyd", "_chrony", 0.01, 0.01),
            ("systemd-journald", "root", 0.02, 0.02),
        ),
    ),
    "generic_linux": _ServerProfileTemplate(
        name="generic_linux",
        cores=8,
        ram_gb=16,
        swap_gb=4,
        cpu_base_pct=28.0,
        iowait_base_pct=1.8,
        mem_base_pct=52.0,
        disk_root_pct=46.2,
        disk_data_mount="/var/log",
        disk_data_gb=256,
        disk_data_pct=39.5,
        disk_read_mbps=(5.0, 40.0),
        disk_write_mbps=(3.0, 25.0),
        net_rx_mbps=(65.0, 320.0),
        net_tx_mbps=(55.0, 280.0),
        open_fds_range=(1200, 4800),
        process_count_range=(160, 280),
        processes=(
            ("python3", "appuser", 0.28, 0.22),
            ("nginx", "www-data", 0.16, 0.09),
            ("dockerd", "root", 0.09, 0.12),
            ("node_exporter", "prometheus", 0.03, 0.02),
            ("sshd", "root", 0.01, 0.01),
        ),
    ),
}


class EnterpriseServerProfileGenerator:
    """Generates deterministic, realistic enterprise host telemetry snapshots."""

    @staticmethod
    def select_profile(target: TargetSpec) -> _ServerProfileTemplate:
        explicit = str((target.metadata or {}).get("server_profile") or "").strip().lower()
        if explicit in _ENTERPRISE_PROFILES:
            return _ENTERPRISE_PROFILES[explicit]

        text = " ".join(
            [
                target.hostname.lower(),
                target.device_type.lower(),
                " ".join(t.lower() for t in target.tags),
            ]
        )
        if any(k in text for k in ("db", "postgres", "mysql", "mariadb", "oracle", "sql")):
            return _ENTERPRISE_PROFILES["database_primary"]
        if any(k in text for k in ("api", "app", "gateway", "lb", "ingress", "web")):
            return _ENTERPRISE_PROFILES["api_gateway"]
        if any(k in text for k in ("k8s", "kube", "container_host", "worker", "eks")):
            return _ENTERPRISE_PROFILES["kubernetes_node"]
        if any(k in text for k in ("redis", "cache", "memcache")):
            return _ENTERPRISE_PROFILES["cache_redis"]
        if any(k in text for k in ("nas", "san", "storage", "ceph", "zfs")):
            return _ENTERPRISE_PROFILES["storage_nas"]
        if any(k in text for k in ("edge", "collector", "bastion", "agent")):
            return _ENTERPRISE_PROFILES["edge_collector"]
        return _ENTERPRISE_PROFILES["generic_linux"]

    def generate(
        self,
        target: TargetSpec,
        rng: random.Random,
        *,
        top_n_processes: int = 10,
        now: datetime | None = None,
    ) -> HostTelemetrySnapshot:
        """Synthesize a deterministic :class:`HostTelemetrySnapshot` for ``target``."""
        ts = now or utcnow()
        profile = self.select_profile(target)

        # Smooth diurnal load multiplier based on UTC hour
        hour_frac = ts.hour + ts.minute / 60.0
        diurnal = 0.85 + 0.30 * max(0.0, 1.0 - abs(hour_frac - 14.0) / 10.0)

        cpu_user = min(92.0, max(2.0, profile.cpu_base_pct * 0.72 * diurnal + rng.uniform(-3.5, 4.0)))
        cpu_sys = min(28.0, max(1.2, profile.cpu_base_pct * 0.22 * diurnal + rng.uniform(-0.8, 1.8)))
        cpu_iowait = min(35.0, max(0.2, profile.iowait_base_pct * diurnal + rng.uniform(-0.4, 2.2)))
        cpu_steal = round(rng.uniform(0.0, 0.45), 2)
        cpu_overall = min(100.0, cpu_user + cpu_sys + cpu_iowait + cpu_steal)
        cpu_idle = max(0.0, 100.0 - cpu_overall)

        per_core = [
            round(min(100.0, max(0.5, cpu_overall + rng.uniform(-12.0, 14.0))), 2)
            for _ in range(profile.cores)
        ]

        load_scale = (cpu_overall / 100.0) * profile.cores * rng.uniform(0.75, 1.15)
        load_1m = round(max(0.05, load_scale), 2)
        load_5m = round(max(0.05, load_scale * rng.uniform(0.92, 1.04)), 2)
        load_15m = round(max(0.05, load_scale * rng.uniform(0.86, 1.01)), 2)

        mem_total = profile.ram_gb * (1024**3)
        mem_pct = min(97.5, max(12.0, profile.mem_base_pct + rng.uniform(-2.8, 3.2)))
        mem_used = int(mem_total * (mem_pct / 100.0))
        mem_avail = max(0, mem_total - mem_used)
        mem_cached = int(mem_avail * rng.uniform(0.35, 0.55))
        mem_buffers = int(mem_avail * rng.uniform(0.06, 0.12))

        swap_total = profile.swap_gb * (1024**3)
        swap_pct = round(rng.uniform(0.4, 7.5), 2) if swap_total > 0 else 0.0
        swap_used = int(swap_total * (swap_pct / 100.0))
        swap_free = max(0, swap_total - swap_used)

        # Disk partitions
        root_total = 200 * (1024**3)
        root_pct = round(min(96.0, profile.disk_root_pct + rng.uniform(-0.4, 0.5)), 2)
        root_used = int(root_total * (root_pct / 100.0))
        d_read = round(rng.uniform(*profile.disk_read_mbps) * diurnal, 3)
        d_write = round(rng.uniform(*profile.disk_write_mbps) * diurnal, 3)
        read_iops = round(d_read * rng.uniform(18.0, 42.0), 2)
        write_iops = round(d_write * rng.uniform(22.0, 55.0), 2)

        partitions: list[DiskPartitionMetric] = [
            DiskPartitionMetric(
                mount_point="/",
                device_name="/dev/nvme0n1p1",
                fs_type="ext4",
                total_bytes=root_total,
                used_bytes=root_used,
                free_bytes=root_total - root_used,
                used_pct=root_pct,
                inodes_total=13_107_200,
                inodes_used=int(13_107_200 * (root_pct / 240.0)),
                inodes_free=13_107_200 - int(13_107_200 * (root_pct / 240.0)),
                inodes_pct=round(root_pct / 2.4, 2),
                read_iops=round(read_iops * 0.25, 2),
                write_iops=round(write_iops * 0.25, 2),
                read_mbps=round(d_read * 0.2, 3),
                write_mbps=round(d_write * 0.2, 3),
                read_bytes_sec=round(d_read * 0.2 * 1_000_000.0, 2),
                write_bytes_sec=round(d_write * 0.2 * 1_000_000.0, 2),
            )
        ]

        primary_disk_pct = root_pct
        if profile.disk_data_mount:
            data_total = profile.disk_data_gb * (1024**3)
            data_pct = round(min(97.0, profile.disk_data_pct + rng.uniform(-0.3, 0.4)), 2)
            data_used = int(data_total * (data_pct / 100.0))
            primary_disk_pct = data_pct
            partitions.append(
                DiskPartitionMetric(
                    mount_point=profile.disk_data_mount,
                    device_name="/dev/nvme1n1",
                    fs_type="xfs",
                    total_bytes=data_total,
                    used_bytes=data_used,
                    free_bytes=data_total - data_used,
                    used_pct=data_pct,
                    inodes_total=64_000_000,
                    inodes_used=int(64_000_000 * (data_pct / 300.0)),
                    inodes_free=64_000_000 - int(64_000_000 * (data_pct / 300.0)),
                    inodes_pct=round(data_pct / 3.0, 2),
                    read_iops=round(read_iops * 0.75, 2),
                    write_iops=round(write_iops * 0.75, 2),
                    read_mbps=round(d_read * 0.8, 3),
                    write_mbps=round(d_write * 0.8, 3),
                    read_bytes_sec=round(d_read * 0.8 * 1_000_000.0, 2),
                    write_bytes_sec=round(d_write * 0.8 * 1_000_000.0, 2),
                )
            )

        # Network interfaces
        rx_mbps = round(rng.uniform(*profile.net_rx_mbps) * diurnal, 3)
        tx_mbps = round(rng.uniform(*profile.net_tx_mbps) * diurnal, 3)
        rx_pps = round((rx_mbps * 125_000.0) / rng.uniform(680.0, 1150.0), 2)
        tx_pps = round((tx_mbps * 125_000.0) / rng.uniform(680.0, 1150.0), 2)
        uptime_secs = int((target.metadata or {}).get("uptime_seconds") or rng.randint(600_000, 9_500_000))
        boot_ts = datetime.fromtimestamp(ts.timestamp() - uptime_secs, tz=timezone.utc)

        mac_suffix = f"{rng.randint(16, 250):02x}:{rng.randint(16, 250):02x}:{rng.randint(16, 250):02x}"
        interfaces = [
            NicMetric(
                interface_name="ens192",
                mac_address=f"00:50:56:{mac_suffix}",
                ipv4_addresses=[target.host or "10.10.10.21"],
                ipv6_addresses=[],
                is_up=True,
                speed_mbps=10_000,
                mtu=1500,
                rx_bytes_total=int(rx_mbps * 125_000 * min(uptime_secs, 86400)),
                tx_bytes_total=int(tx_mbps * 125_000 * min(uptime_secs, 86400)),
                rx_packets_total=int(rx_pps * min(uptime_secs, 86400)),
                tx_packets_total=int(tx_pps * min(uptime_secs, 86400)),
                rx_bps=round(rx_mbps * 1_000_000.0, 2),
                tx_bps=round(tx_mbps * 1_000_000.0, 2),
                rx_mbps=rx_mbps,
                tx_mbps=tx_mbps,
                rx_packets_per_sec=rx_pps,
                tx_packets_per_sec=tx_pps,
                rx_errors=0,
                tx_errors=0,
                rx_dropped=rng.randint(0, 2),
                tx_dropped=0,
            ),
            NicMetric(
                interface_name="lo",
                mac_address="00:00:00:00:00:00",
                ipv4_addresses=["127.0.0.1"],
                ipv6_addresses=["::1"],
                is_up=True,
                speed_mbps=None,
                mtu=65536,
                rx_bytes_total=int(4.5 * 125_000 * 3600),
                tx_bytes_total=int(4.5 * 125_000 * 3600),
                rx_bps=round(rng.uniform(1.2, 6.4) * 1_000_000.0, 2),
                tx_bps=round(rng.uniform(1.2, 6.4) * 1_000_000.0, 2),
                rx_mbps=round(rng.uniform(1.2, 6.4), 3),
                tx_mbps=round(rng.uniform(1.2, 6.4), 3),
                rx_packets_per_sec=round(rng.uniform(150.0, 900.0), 2),
                tx_packets_per_sec=round(rng.uniform(150.0, 900.0), 2),
            ),
        ]

        # Top processes
        processes: list[ProcessSnapshot] = []
        for idx, (pname, puser, cpu_share, mem_share) in enumerate(profile.processes[:top_n_processes]):
            proc_cpu = round(max(0.1, cpu_overall * cpu_share * rng.uniform(0.85, 1.15)), 2)
            proc_mem_pct = round(max(0.1, mem_pct * mem_share * rng.uniform(0.88, 1.12)), 2)
            rss = int(mem_total * (proc_mem_pct / 100.0))
            processes.append(
                ProcessSnapshot(
                    pid=1100 + idx * 137 + rng.randint(1, 50),
                    name=pname,
                    username=puser,
                    status="sleeping" if idx > 0 else "running",
                    cpu_pct=proc_cpu,
                    memory_pct=proc_mem_pct,
                    memory_rss_bytes=rss,
                    memory_vms_bytes=int(rss * 1.45),
                    num_threads=rng.randint(2, 24),
                    open_fds=rng.randint(48, 2048),
                    create_time_epoch=boot_ts.timestamp() + 15.0 + idx * 2.0,
                    cmdline=f"/usr/bin/{pname.split(':')[0]}",
                )
            )
        processes.sort(key=lambda p: (p.cpu_pct, p.memory_pct), reverse=True)

        open_fds = rng.randint(*profile.open_fds_range)
        proc_count = rng.randint(*profile.process_count_range)

        return HostTelemetrySnapshot(
            device_id=target.device_id,
            org_id=target.org_id,
            hostname=target.effective_hostname,
            timestamp=ts,
            os_name="Linux",
            os_release="6.8.0-45-generic",
            os_version=target.os_version or "Ubuntu 24.04.1 LTS",
            kernel_version="6.8.0-45-generic",
            architecture="x86_64",
            uptime_seconds=uptime_secs,
            boot_time=boot_ts,
            cpu_overall_pct=round(cpu_overall, 2),
            cpu_per_core_pct=per_core,
            cpu_user_pct=round(cpu_user, 2),
            cpu_system_pct=round(cpu_sys, 2),
            cpu_iowait_pct=round(cpu_iowait, 2),
            cpu_idle_pct=round(cpu_idle, 2),
            cpu_steal_pct=cpu_steal,
            cpu_cores_logical=profile.cores,
            cpu_cores_physical=max(1, profile.cores // 2),
            cpu_freq_mhz=2800.0,
            load_1m=load_1m,
            load_5m=load_5m,
            load_15m=load_15m,
            memory_total_bytes=mem_total,
            memory_used_bytes=mem_used,
            memory_available_bytes=mem_avail,
            memory_cached_bytes=mem_cached,
            memory_buffers_bytes=mem_buffers,
            memory_used_pct=round(mem_pct, 2),
            swap_total_bytes=swap_total,
            swap_used_bytes=swap_used,
            swap_free_bytes=swap_free,
            swap_used_pct=swap_pct,
            disk_used_pct=primary_disk_pct,
            disk_read_mbps=d_read,
            disk_write_mbps=d_write,
            disk_read_iops=read_iops,
            disk_write_iops=write_iops,
            net_rx_mbps=rx_mbps,
            net_tx_mbps=tx_mbps,
            net_rx_packets_per_sec=rx_pps,
            net_tx_packets_per_sec=tx_pps,
            open_fds=open_fds,
            max_fds=1_048_576,
            process_count=proc_count,
            thread_count=proc_count * 4,
            tcp_connections_established=rng.randint(180, 4200),
            tcp_connections_time_wait=rng.randint(15, 320),
            partitions=partitions,
            interfaces=interfaces,
            top_processes=processes,
            simulated=True,
            profile_name=profile.name,
        )


# ---------------------------------------------------------------------------
# HostCollector (BaseCollector implementation)
# ---------------------------------------------------------------------------


class HostCollector(BaseCollector):
    """OS & host telemetry collector via ``psutil`` (live) and multi-host simulation."""

    name = "host"
    protocol = "host"
    description = "Host CPU, memory, disk, NIC, FD, and process telemetry collector"
    default_interval_seconds: int = 15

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
        top_n_processes: int = 10,
        profile_generator: EnterpriseServerProfileGenerator | None = None,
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
        settings = get_settings()
        self.default_interval_seconds = settings.collectors.host_interval_seconds
        self.top_n_processes = max(1, min(100, top_n_processes))
        self.profile_generator = profile_generator or EnterpriseServerProfileGenerator()
        self._prev_lock = threading.RLock()
        self._prev_counters: dict[str, _PreviousHostCounters] = {}

    @staticmethod
    def is_local_host_target(target: TargetSpec) -> bool:
        """Return True if ``target`` refers to the local host running this process."""
        if (target.metadata or {}).get("local") is True:
            return True
        host = (target.host or "").strip().lower()
        local_names = {
            "localhost",
            "127.0.0.1",
            "::1",
            socket.gethostname().lower(),
            socket.getfqdn().lower(),
        }
        return host in local_names

    async def collect_local_snapshot(
        self,
        *,
        device_id: str = "local-host",
        org_id: str = "default",
        top_n_processes: int | None = None,
    ) -> HostTelemetrySnapshot:
        """Collect a live OS telemetry snapshot of the current host using ``psutil``."""
        limit = top_n_processes if top_n_processes is not None else self.top_n_processes
        return await asyncio.to_thread(
            self._collect_psutil_sync,
            device_id=device_id,
            org_id=org_id,
            cache_key=f"{org_id}:{device_id}",
            top_n_processes=limit,
        )

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Collect OS telemetry for ``target`` (live local ``psutil`` or simulated fleet)."""
        start_ns = time.perf_counter_ns()
        top_n = int((target.metadata or {}).get("top_n_processes") or self.top_n_processes)

        if self.should_simulate(target):
            rng = self.deterministic_rng(
                f"host:{target.target_key}",
                time_bucket_seconds=30,
            )
            snapshot = self.profile_generator.generate(
                target,
                rng,
                top_n_processes=top_n,
            )
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return self._build_collector_result(
                target=target,
                snapshot=snapshot,
                duration_ms=elapsed_ms,
                simulated=True,
            )

        if self.is_local_host_target(target):
            try:
                snapshot = await self.collect_local_snapshot(
                    device_id=target.device_id,
                    org_id=target.org_id,
                    top_n_processes=top_n,
                )
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._build_collector_result(
                    target=target,
                    snapshot=snapshot,
                    duration_ms=elapsed_ms,
                    simulated=False,
                )
            except Exception as exc:
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return CollectorResult.failure(
                    collector_name=self.name,
                    target=target,
                    error=exc,
                    duration_ms=elapsed_ms,
                )

        # Remote hosts without an active push/SSH transport fall back to simulated enterprise
        # fleet telemetry unless strict live-only mode is requested via metadata.
        if (target.metadata or {}).get("require_live") is True:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=CollectorError(
                    f"Direct psutil collection is only supported on local host; remote host {target.host!r} requires edge agent or simulation",
                    error_code="REMOTE_HOST_UNSUPPORTED",
                ),
                duration_ms=elapsed_ms,
            )

        rng = self.deterministic_rng(
            f"host:{target.target_key}",
            time_bucket_seconds=30,
        )
        snapshot = self.profile_generator.generate(
            target,
            rng,
            top_n_processes=top_n,
        )
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return self._build_collector_result(
            target=target,
            snapshot=snapshot,
            duration_ms=elapsed_ms,
            simulated=True,
        )

    def _build_collector_result(
        self,
        *,
        target: TargetSpec,
        snapshot: HostTelemetrySnapshot,
        duration_ms: float,
        simulated: bool,
    ) -> CollectorResult:
        metrics = self._snapshot_to_metrics(snapshot)
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=snapshot.to_dict(),
            metrics=metrics,
            duration_ms=duration_ms,
            simulated=simulated,
            partial=snapshot.is_under_pressure,
            metadata={
                "host_metric_sample": snapshot.to_host_metric_sample_payload(),
                "host_sample_in": snapshot.to_host_sample_in_payload(),
                "is_under_pressure": snapshot.is_under_pressure,
            },
        )

    @staticmethod
    def _snapshot_to_metrics(snapshot: HostTelemetrySnapshot) -> list[dict[str, Any]]:
        ts = snapshot.timestamp.isoformat()
        tags = {"device_id": snapshot.device_id, "hostname": snapshot.hostname}
        scalar_map: list[tuple[str, float, str]] = [
            ("host.cpu_overall_pct", snapshot.cpu_overall_pct, "%"),
            ("host.cpu_user_pct", snapshot.cpu_user_pct, "%"),
            ("host.cpu_system_pct", snapshot.cpu_system_pct, "%"),
            ("host.cpu_iowait_pct", snapshot.cpu_iowait_pct, "%"),
            ("host.load_1m", snapshot.load_1m, "load"),
            ("host.load_5m", snapshot.load_5m, "load"),
            ("host.load_15m", snapshot.load_15m, "load"),
            ("host.mem_used_pct", snapshot.memory_used_pct, "%"),
            ("host.swap_used_pct", snapshot.swap_used_pct, "%"),
            ("host.disk_used_pct", snapshot.disk_used_pct, "%"),
            ("host.disk_read_mbps", snapshot.disk_read_mbps, "MB/s"),
            ("host.disk_write_mbps", snapshot.disk_write_mbps, "MB/s"),
            ("host.net_rx_mbps", snapshot.net_rx_mbps, "Mbps"),
            ("host.net_tx_mbps", snapshot.net_tx_mbps, "Mbps"),
            ("host.open_fds", float(snapshot.open_fds), "count"),
            ("host.process_count", float(snapshot.process_count), "count"),
        ]
        return [
            {
                "name": name,
                "value": round(val, 3),
                "unit": unit,
                "timestamp": ts,
                "tags": tags,
            }
            for name, val, unit in scalar_map
        ]

    # ------------------------------------------------------------------
    # Synchronous psutil collection (executed in worker thread)
    # ------------------------------------------------------------------

    def _collect_psutil_sync(
        self,
        *,
        device_id: str,
        org_id: str,
        cache_key: str,
        top_n_processes: int,
    ) -> HostTelemetrySnapshot:
        now = utcnow()
        mono_now = time.monotonic()

        uname = platform.uname()
        boot_epoch = psutil.boot_time()
        uptime_secs = max(0, int(time.time() - boot_epoch))
        boot_dt = datetime.fromtimestamp(boot_epoch, tz=timezone.utc)

        # CPU breakdown
        cpu_overall = float(psutil.cpu_percent(interval=0.05))
        per_core = [float(v) for v in psutil.cpu_percent(interval=None, percpu=True)]
        cpu_times = psutil.cpu_times_percent(interval=None)
        cpu_user = float(getattr(cpu_times, "user", 0.0) or 0.0)
        cpu_system = float(getattr(cpu_times, "system", 0.0) or 0.0)
        cpu_iowait = float(getattr(cpu_times, "iowait", 0.0) or 0.0)
        cpu_idle = float(getattr(cpu_times, "idle", max(0.0, 100.0 - cpu_overall)) or 0.0)
        cpu_steal = float(getattr(cpu_times, "steal", 0.0) or 0.0)
        cores_logical = psutil.cpu_count(logical=True) or 1
        cores_physical = psutil.cpu_count(logical=False) or cores_logical
        freq_info = psutil.cpu_freq()
        cpu_freq_mhz = float(freq_info.current) if freq_info and freq_info.current else None

        # Load averages
        try:
            l1, l5, l15 = os.getloadavg()
        except (OSError, AttributeError):
            try:
                l1, l5, l15 = psutil.getloadavg()
            except Exception:
                l1 = l5 = l15 = 0.0

        # Memory & swap
        vm = psutil.virtual_memory()
        sm = psutil.swap_memory()

        # Disk I/O & network I/O counters with delta-rate computation
        disk_io_now = psutil.disk_io_counters(perdisk=True) or {}
        net_io_now = psutil.net_io_counters(pernic=True) or {}

        with self._prev_lock:
            prev = self._prev_counters.get(cache_key)
            elapsed_s = (mono_now - prev.monotonic_ts) if prev is not None else 0.0
            self._prev_counters[cache_key] = _PreviousHostCounters(
                monotonic_ts=mono_now,
                disk_io=disk_io_now,
                net_io=net_io_now,
            )

        # Disk partitions & usage
        partitions: list[DiskPartitionMetric] = []
        seen_mounts: set[str] = set()
        total_disk_bytes = 0
        total_disk_used = 0

        for part in psutil.disk_partitions(all=False):
            if part.fstype.lower() in _IGNORED_FSTYPES:
                continue
            if part.mountpoint in seen_mounts:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue
            seen_mounts.add(part.mountpoint)
            total_disk_bytes += int(usage.total)
            total_disk_used += int(usage.used)

            inodes_total: int | None = None
            inodes_used: int | None = None
            inodes_free: int | None = None
            inodes_pct: float | None = None
            if hasattr(os, "statvfs"):
                try:
                    vfs = os.statvfs(part.mountpoint)
                    if vfs.f_files > 0:
                        inodes_total = int(vfs.f_files)
                        inodes_free = int(vfs.f_favail)
                        inodes_used = max(0, inodes_total - int(vfs.f_ffree))
                        inodes_pct = round((inodes_used / inodes_total) * 100.0, 2)
                except OSError:
                    pass

            dev_short = os.path.basename(part.device)
            part_read_iops: float | None = None
            part_write_iops: float | None = None
            part_read_mbps: float | None = None
            part_write_mbps: float | None = None
            part_read_bps: float | None = None
            part_write_bps: float | None = None
            if prev is not None and elapsed_s > 0.05 and dev_short in disk_io_now and dev_short in prev.disk_io:
                cur_d = disk_io_now[dev_short]
                prv_d = prev.disk_io[dev_short]
                r_bytes = max(0, cur_d.read_bytes - prv_d.read_bytes) / elapsed_s
                w_bytes = max(0, cur_d.write_bytes - prv_d.write_bytes) / elapsed_s
                part_read_bps = r_bytes
                part_write_bps = w_bytes
                part_read_mbps = r_bytes / 1_000_000.0
                part_write_mbps = w_bytes / 1_000_000.0
                part_read_iops = max(0, cur_d.read_count - prv_d.read_count) / elapsed_s
                part_write_iops = max(0, cur_d.write_count - prv_d.write_count) / elapsed_s

            partitions.append(
                DiskPartitionMetric(
                    mount_point=part.mountpoint,
                    device_name=part.device,
                    fs_type=part.fstype,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    used_pct=float(usage.percent),
                    inodes_total=inodes_total,
                    inodes_used=inodes_used,
                    inodes_free=inodes_free,
                    inodes_pct=inodes_pct,
                    read_iops=part_read_iops,
                    write_iops=part_write_iops,
                    read_mbps=part_read_mbps,
                    write_mbps=part_write_mbps,
                    read_bytes_sec=part_read_bps,
                    write_bytes_sec=part_write_bps,
                )
            )

        # Aggregate disk I/O across physical devices
        agg_disk_read_mbps = 0.0
        agg_disk_write_mbps = 0.0
        agg_disk_read_iops = 0.0
        agg_disk_write_iops = 0.0
        if prev is not None and elapsed_s > 0.05:
            for dname, cur_d in disk_io_now.items():
                prv_d = prev.disk_io.get(dname)
                if prv_d is None:
                    continue
                agg_disk_read_mbps += max(0, cur_d.read_bytes - prv_d.read_bytes) / (elapsed_s * 1_000_000.0)
                agg_disk_write_mbps += max(0, cur_d.write_bytes - prv_d.write_bytes) / (elapsed_s * 1_000_000.0)
                agg_disk_read_iops += max(0, cur_d.read_count - prv_d.read_count) / elapsed_s
                agg_disk_write_iops += max(0, cur_d.write_count - prv_d.write_count) / elapsed_s

        root_part = next((p for p in partitions if p.mount_point == "/"), None)
        if root_part is not None:
            agg_disk_used_pct = root_part.used_pct
        elif total_disk_bytes > 0:
            agg_disk_used_pct = (total_disk_used / total_disk_bytes) * 100.0
        else:
            agg_disk_used_pct = 0.0

        # Network interfaces
        if_stats = psutil.net_if_stats()
        if_addrs = psutil.net_if_addrs()
        af_packet = getattr(psutil, "AF_LINK", None)
        interfaces: list[NicMetric] = []
        agg_rx_mbps = 0.0
        agg_tx_mbps = 0.0
        agg_rx_pps = 0.0
        agg_tx_pps = 0.0

        for nic_name, cur_n in net_io_now.items():
            st = if_stats.get(nic_name)
            addrs = if_addrs.get(nic_name, [])
            ipv4s: list[str] = []
            ipv6s: list[str] = []
            mac_addr: str | None = None
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    ipv4s.append(addr.address)
                elif addr.family == socket.AF_INET6:
                    ipv6s.append(addr.address.split("%", 1)[0])
                elif af_packet is not None and addr.family == af_packet:
                    mac_addr = addr.address

            rx_bps = tx_bps = rx_pps = tx_pps = 0.0
            if prev is not None and elapsed_s > 0.05 and nic_name in prev.net_io:
                prv_n = prev.net_io[nic_name]
                rx_bps = (max(0, cur_n.bytes_recv - prv_n.bytes_recv) * 8.0) / elapsed_s
                tx_bps = (max(0, cur_n.bytes_sent - prv_n.bytes_sent) * 8.0) / elapsed_s
                rx_pps = max(0, cur_n.packets_recv - prv_n.packets_recv) / elapsed_s
                tx_pps = max(0, cur_n.packets_sent - prv_n.packets_sent) / elapsed_s

            rx_mbps = rx_bps / 1_000_000.0
            tx_mbps = tx_bps / 1_000_000.0

            if nic_name not in _LOOPBACK_IF_NAMES:
                agg_rx_mbps += rx_mbps
                agg_tx_mbps += tx_mbps
                agg_rx_pps += rx_pps
                agg_tx_pps += tx_pps

            interfaces.append(
                NicMetric(
                    interface_name=nic_name,
                    mac_address=mac_addr,
                    ipv4_addresses=ipv4s,
                    ipv6_addresses=ipv6s,
                    is_up=bool(st.isup) if st else True,
                    speed_mbps=int(st.speed) if (st and st.speed > 0) else None,
                    mtu=int(st.mtu) if st else None,
                    rx_bytes_total=int(cur_n.bytes_recv),
                    tx_bytes_total=int(cur_n.bytes_sent),
                    rx_packets_total=int(cur_n.packets_recv),
                    tx_packets_total=int(cur_n.packets_sent),
                    rx_bps=rx_bps,
                    tx_bps=tx_bps,
                    rx_mbps=rx_mbps,
                    tx_mbps=tx_mbps,
                    rx_packets_per_sec=rx_pps,
                    tx_packets_per_sec=tx_pps,
                    rx_errors=int(cur_n.errin),
                    tx_errors=int(cur_n.errout),
                    rx_dropped=int(cur_n.dropin),
                    tx_dropped=int(cur_n.dropout),
                )
            )

        # Open file descriptors (Linux /proc/sys/fs/file-nr or per-process fallback)
        open_fds, max_fds = self._read_system_fd_counts()

        # Process snapshots & top-N
        proc_list: list[ProcessSnapshot] = []
        proc_count = 0
        thread_count = 0
        sum_proc_fds = 0

        for proc in psutil.process_iter(
            ["pid", "name", "username", "status", "cpu_percent", "memory_percent", "memory_info", "num_threads", "create_time", "cmdline"]
        ):
            try:
                info = proc.info
                proc_count += 1
                n_threads = int(info.get("num_threads") or 1)
                thread_count += n_threads

                p_fds: int | None = None
                if open_fds == 0:
                    try:
                        p_fds = proc.num_fds()
                        sum_proc_fds += p_fds
                    except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                        pass

                mem_info = info.get("memory_info")
                cmd_parts = info.get("cmdline") or []
                cmdline = " ".join(cmd_parts[:8])[:240] if cmd_parts else info.get("name")
                proc_list.append(
                    ProcessSnapshot(
                        pid=int(info["pid"]),
                        name=str(info.get("name") or "unknown"),
                        username=info.get("username"),
                        status=str(info.get("status") or "unknown"),
                        cpu_pct=float(info.get("cpu_percent") or 0.0),
                        memory_pct=float(info.get("memory_percent") or 0.0),
                        memory_rss_bytes=int(mem_info.rss) if mem_info else 0,
                        memory_vms_bytes=int(mem_info.vms) if mem_info else 0,
                        num_threads=n_threads,
                        open_fds=p_fds,
                        create_time_epoch=info.get("create_time"),
                        cmdline=cmdline,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        if open_fds == 0:
            open_fds = sum_proc_fds

        proc_list.sort(key=lambda p: (p.cpu_pct, p.memory_pct), reverse=True)
        top_procs = proc_list[:top_n_processes]

        # TCP socket state summary
        tcp_est = 0
        tcp_tw = 0
        try:
            for conn in psutil.net_connections(kind="tcp"):
                if conn.status == psutil.CONN_ESTABLISHED:
                    tcp_est += 1
                elif conn.status == psutil.CONN_TIME_WAIT:
                    tcp_tw += 1
        except (psutil.AccessDenied, OSError):
            pass

        return HostTelemetrySnapshot(
            device_id=device_id,
            org_id=org_id,
            hostname=uname.node or socket.gethostname(),
            timestamp=now,
            os_name=uname.system,
            os_release=uname.release,
            os_version=uname.version,
            kernel_version=uname.release,
            architecture=uname.machine,
            uptime_seconds=uptime_secs,
            boot_time=boot_dt,
            cpu_overall_pct=cpu_overall,
            cpu_per_core_pct=per_core,
            cpu_user_pct=cpu_user,
            cpu_system_pct=cpu_system,
            cpu_iowait_pct=cpu_iowait,
            cpu_idle_pct=cpu_idle,
            cpu_steal_pct=cpu_steal,
            cpu_cores_logical=cores_logical,
            cpu_cores_physical=cores_physical,
            cpu_freq_mhz=cpu_freq_mhz,
            load_1m=float(l1),
            load_5m=float(l5),
            load_15m=float(l15),
            memory_total_bytes=int(vm.total),
            memory_used_bytes=int(vm.used),
            memory_available_bytes=int(vm.available),
            memory_cached_bytes=int(getattr(vm, "cached", 0) or 0),
            memory_buffers_bytes=int(getattr(vm, "buffers", 0) or 0),
            memory_used_pct=float(vm.percent),
            swap_total_bytes=int(sm.total),
            swap_used_bytes=int(sm.used),
            swap_free_bytes=int(sm.free),
            swap_used_pct=float(sm.percent),
            disk_used_pct=agg_disk_used_pct,
            disk_read_mbps=agg_disk_read_mbps,
            disk_write_mbps=agg_disk_write_mbps,
            disk_read_iops=agg_disk_read_iops,
            disk_write_iops=agg_disk_write_iops,
            net_rx_mbps=agg_rx_mbps,
            net_tx_mbps=agg_tx_mbps,
            net_rx_packets_per_sec=agg_rx_pps,
            net_tx_packets_per_sec=agg_tx_pps,
            open_fds=open_fds,
            max_fds=max_fds,
            process_count=proc_count,
            thread_count=thread_count,
            tcp_connections_established=tcp_est,
            tcp_connections_time_wait=tcp_tw,
            partitions=partitions,
            interfaces=interfaces,
            top_processes=top_procs,
            simulated=False,
            profile_name="local_psutil",
        )

    @staticmethod
    def _read_system_fd_counts() -> tuple[int, int | None]:
        """Read system-wide open & max file descriptors from ``/proc/sys/fs/file-nr``."""
        try:
            with open("/proc/sys/fs/file-nr", "r", encoding="utf-8") as fh:
                parts = fh.read().strip().split()
                if len(parts) >= 3:
                    allocated = int(parts[0])
                    unused = int(parts[1])
                    maximum = int(parts[2])
                    return max(0, allocated - unused), maximum
        except (OSError, ValueError):
            pass
        return 0, None


__all__ = [
    "DiskPartitionMetric",
    "EnterpriseServerProfileGenerator",
    "HostCollector",
    "HostTelemetrySnapshot",
    "NicMetric",
    "ProcessSnapshot",
]
