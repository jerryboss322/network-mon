"""Binary NetFlow v5/v9/IPFIX & sFlow v5 decoder, traffic analyzer, and async UDP collector.

Implements real binary flow packet parsing and traffic analytics in pure Python
stdlib (``struct``, ``ipaddress``, ``asyncio``) with zero external native deps:

- :class:`NetFlowHeader`, :class:`DecodedFlowRecord`, :class:`TopTalkerEntry`,
  :class:`ConversationEntry`, :class:`ProtocolBreakdown`, :class:`FlowAnomaly`.
- Real binary **NetFlow v5** decoder (24-byte ``!HHIIIIBBH`` header + 48-byte
  flow records).
- **NetFlow v9** template cache (:class:`NetFlowTemplateCache`) + Template,
  Options Template, and Data FlowSet binary decoder (plus **IPFIX v10** support).
- **sFlow v5** datagram header, Flow Sample / Expanded Flow Sample, and Raw
  Packet Header (Ethernet/802.1Q/IPv4/IPv6/TCP/UDP/ICMP) decoder.
- IANA IP protocol table, TCP flag bitmask decoder, and 50+ port-to-application
  classifier.
- :class:`FlowAnalyzer`: top talkers (by bytes/packets), top conversations,
  top destination ports, protocol distribution, application mix, and real-time
  anomaly detection (SYN flood, horizontal port scan, vertical port scan,
  volumetric DDoS spike, DNS amplification).
- :class:`NetFlowServerProtocol` (``asyncio.DatagramProtocol``) and
  :class:`NetFlowCollector` (``BaseCollector``) with simulation support.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import statistics
import struct
import threading
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from app.collectors.base import (
    BaseCollector,
    CircuitBreaker,
    CollectorResult,
    ExponentialBackoff,
    TargetSpec,
    utcnow,
)
from app.core.config import get_settings
from app.core.events import Event, EventBus, EventSeverity, get_event_bus
from app.core.exceptions import CollectorError, ValidationError
from app.core.logging import get_logger
from app.core.network_utils import is_rfc1918
from app.models.telemetry import IANA_PROTOCOL_NAMES, TCP_FLAG_BITS
from app.schemas.telemetry import FlowProtocol, NetFlowRecordIn

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Protocol, TCP Flag, and Application Classification Tables
# ---------------------------------------------------------------------------

IP_PROTOCOLS: dict[int, str] = {
    0: "HOPOPT",
    1: "ICMP",
    2: "IGMP",
    4: "IPinIP",
    6: "TCP",
    8: "EGP",
    17: "UDP",
    27: "RDP",
    41: "IPv6",
    43: "IPv6-Route",
    44: "IPv6-Frag",
    46: "RSVP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    59: "IPv6-NoNxt",
    60: "IPv6-Opts",
    88: "EIGRP",
    89: "OSPF",
    94: "IPIP",
    97: "ETHERIP",
    98: "ENCAP",
    103: "PIM",
    112: "VRRP",
    115: "L2TP",
    132: "SCTP",
    136: "UDPLite",
    137: "MPLS-in-IP",
    **IANA_PROTOCOL_NAMES,
}

# 60+ port-to-application mappings: port -> (application_name, category)
PORT_APPLICATION_MAP: dict[int, tuple[str, str]] = {
    20: ("FTP-Data", "file_transfer"),
    21: ("FTP", "file_transfer"),
    22: ("SSH", "remote_access"),
    23: ("Telnet", "remote_access"),
    25: ("SMTP", "mail"),
    43: ("WHOIS", "directory"),
    49: ("TACACS+", "aaa"),
    53: ("DNS", "infrastructure"),
    67: ("DHCP", "infrastructure"),
    68: ("DHCP", "infrastructure"),
    69: ("TFTP", "file_transfer"),
    80: ("HTTP", "web"),
    88: ("Kerberos", "aaa"),
    110: ("POP3", "mail"),
    111: ("RPCbind", "infrastructure"),
    123: ("NTP", "infrastructure"),
    135: ("MSRPC", "windows"),
    137: ("NetBIOS-NS", "windows"),
    138: ("NetBIOS-DGM", "windows"),
    139: ("NetBIOS-SSN", "windows"),
    143: ("IMAP", "mail"),
    161: ("SNMP", "monitoring"),
    162: ("SNMP-Trap", "monitoring"),
    179: ("BGP", "routing"),
    389: ("LDAP", "directory"),
    443: ("HTTPS", "web"),
    445: ("SMB", "file_transfer"),
    465: ("SMTPS", "mail"),
    500: ("ISAKMP/IKE", "vpn"),
    514: ("Syslog", "monitoring"),
    520: ("RIP", "routing"),
    554: ("RTSP", "media"),
    587: ("SMTP-Submission", "mail"),
    623: ("IPMI", "management"),
    636: ("LDAPS", "directory"),
    646: ("MPLS-LDP", "routing"),
    830: ("NETCONF", "management"),
    853: ("DNS-over-TLS", "infrastructure"),
    873: ("Rsync", "file_transfer"),
    902: ("VMware-Auth", "virtualization"),
    993: ("IMAPS", "mail"),
    995: ("POP3S", "mail"),
    1080: ("SOCKS", "proxy"),
    1194: ("OpenVPN", "vpn"),
    1433: ("MSSQL", "database"),
    1521: ("Oracle-DB", "database"),
    1701: ("L2TP", "vpn"),
    1723: ("PPTP", "vpn"),
    1812: ("RADIUS", "aaa"),
    1813: ("RADIUS-Acct", "aaa"),
    1883: ("MQTT", "messaging"),
    1985: ("HSRP", "routing"),
    2049: ("NFS", "file_transfer"),
    2055: ("NetFlow", "monitoring"),
    2083: ("RadSec", "aaa"),
    2181: ("ZooKeeper", "coordination"),
    2375: ("Docker-API", "containers"),
    2376: ("Docker-TLS", "containers"),
    2379: ("etcd", "coordination"),
    3000: ("Grafana", "monitoring"),
    3128: ("Squid-Proxy", "proxy"),
    3306: ("MySQL", "database"),
    3389: ("RDP", "remote_access"),
    3784: ("BFD", "routing"),
    4222: ("NATS", "messaging"),
    4500: ("IPsec-NAT-T", "vpn"),
    4739: ("IPFIX", "monitoring"),
    4789: ("VXLAN", "overlay"),
    5060: ("SIP", "voip"),
    5061: ("SIPS", "voip"),
    5353: ("mDNS", "infrastructure"),
    5432: ("PostgreSQL", "database"),
    5671: ("AMQPS", "messaging"),
    5672: ("AMQP", "messaging"),
    5900: ("VNC", "remote_access"),
    5985: ("WinRM-HTTP", "management"),
    5986: ("WinRM-HTTPS", "management"),
    6081: ("Geneve", "overlay"),
    6343: ("sFlow", "monitoring"),
    6379: ("Redis", "database"),
    6443: ("Kubernetes-API", "containers"),
    6514: ("Syslog-TLS", "monitoring"),
    6653: ("OpenFlow", "sdn"),
    8000: ("HTTP-Alt", "web"),
    8080: ("HTTP-Proxy", "web"),
    8086: ("InfluxDB", "monitoring"),
    8291: ("MikroTik-WinBox", "management"),
    8443: ("HTTPS-Alt", "web"),
    8500: ("Consul", "coordination"),
    8883: ("MQTTS", "messaging"),
    9000: ("ClickHouse/MinIO", "database"),
    9042: ("Cassandra-CQL", "database"),
    9090: ("Prometheus", "monitoring"),
    9092: ("Kafka", "messaging"),
    9100: ("Node-Exporter", "monitoring"),
    9200: ("Elasticsearch", "monitoring"),
    9995: ("NetFlow-Alt", "monitoring"),
    10250: ("Kubelet", "containers"),
    11211: ("Memcached", "database"),
    27017: ("MongoDB", "database"),
    51820: ("WireGuard", "vpn"),
    57400: ("gNMI", "monitoring"),
}

# NetFlow v9 / IPFIX RFC 3954 / RFC 5102 field type identifiers
NF9_FIELD_IN_BYTES = 1
NF9_FIELD_IN_PKTS = 2
NF9_FIELD_FLOWS = 3
NF9_FIELD_PROTOCOL = 4
NF9_FIELD_SRC_TOS = 5
NF9_FIELD_TCP_FLAGS = 6
NF9_FIELD_L4_SRC_PORT = 7
NF9_FIELD_IPV4_SRC_ADDR = 8
NF9_FIELD_SRC_MASK = 9
NF9_FIELD_INPUT_SNMP = 10
NF9_FIELD_L4_DST_PORT = 11
NF9_FIELD_IPV4_DST_ADDR = 12
NF9_FIELD_DST_MASK = 13
NF9_FIELD_OUTPUT_SNMP = 14
NF9_FIELD_IPV4_NEXT_HOP = 15
NF9_FIELD_SRC_AS = 16
NF9_FIELD_DST_AS = 17
NF9_FIELD_BGP_IPV4_NEXT_HOP = 18
NF9_FIELD_LAST_SWITCHED = 21
NF9_FIELD_FIRST_SWITCHED = 22
NF9_FIELD_OUT_BYTES = 23
NF9_FIELD_OUT_PKTS = 24
NF9_FIELD_IPV6_SRC_ADDR = 27
NF9_FIELD_IPV6_DST_ADDR = 28
NF9_FIELD_SAMPLING_INTERVAL = 34
NF9_FIELD_SAMPLING_ALGORITHM = 35
NF9_FIELD_DIRECTION = 61
NF9_FIELD_IPV6_NEXT_HOP = 62
NF9_FIELD_FLOW_START_MS = 152
NF9_FIELD_FLOW_END_MS = 153

_NF5_HEADER_STRUCT = struct.Struct("!HHIIIIBBH")
_NF5_RECORD_STRUCT = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
_NF9_HEADER_STRUCT = struct.Struct("!HHIIII")
_IPFIX_HEADER_STRUCT = struct.Struct("!HHIII")
_FLOWSET_HEADER_STRUCT = struct.Struct("!HH")


def decode_ip_protocol(proto_num: int) -> str:
    """Resolve an IANA IP protocol number to its canonical name."""
    return IP_PROTOCOLS.get(proto_num, f"PROTO-{proto_num}")


def decode_tcp_flags(flags: int) -> list[str]:
    """Decode an 8-bit TCP control flag bitmask into flag mnemonics."""
    if not flags:
        return []
    return [label for mask, label in TCP_FLAG_BITS if flags & mask]


def classify_application(src_port: int, dst_port: int, protocol_number: int) -> tuple[str, str]:
    """Classify a flow's L7 application & category from ports and IP protocol."""
    if protocol_number == 1:
        return ("ICMP", "diagnostic")
    if protocol_number == 58:
        return ("ICMPv6", "diagnostic")
    if protocol_number == 47:
        return ("GRE", "vpn")
    if protocol_number in (50, 51):
        return ("IPsec", "vpn")
    if protocol_number == 89:
        return ("OSPF", "routing")
    if protocol_number == 112:
        return ("VRRP", "routing")
    if protocol_number == 132:
        return ("SCTP", "transport")

    # Prefer well-known destination port, then source port
    if dst_port in PORT_APPLICATION_MAP:
        return PORT_APPLICATION_MAP[dst_port]
    if src_port in PORT_APPLICATION_MAP:
        return PORT_APPLICATION_MAP[src_port]
    if 1024 <= dst_port <= 49151:
        return (f"Registered-{dst_port}", "registered")
    if 49152 <= dst_port <= 65535 and 49152 <= src_port <= 65535:
        return ("Ephemeral-P2P", "ephemeral")
    return (f"{decode_ip_protocol(protocol_number)}-{dst_port}", "other")


def _infer_flow_direction(src_ip: str, dst_ip: str) -> str:
    try:
        src_priv = is_rfc1918(src_ip)
        dst_priv = is_rfc1918(dst_ip)
    except Exception:
        return "unknown"
    if src_priv and dst_priv:
        return "internal"
    if src_priv and not dst_priv:
        return "egress"
    if not src_priv and dst_priv:
        return "ingress"
    return "transit"


def _int_to_ipv4(val: int) -> str:
    return str(ipaddress.IPv4Address(val))


def _decode_uint_be(raw: bytes) -> int:
    return int.from_bytes(raw, byteorder="big", signed=False)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class NetFlowHeader:
    """Decoded NetFlow v5, NetFlow v9, IPFIX, or sFlow v5 packet header."""

    version: int
    count: int
    sys_uptime_ms: int
    unix_secs: int
    unix_nsecs: int
    flow_sequence: int
    engine_type: int = 0
    engine_id: int = 0
    sampling_interval: int = 1
    sampling_mode: int = 0
    source_id: int = 0
    exporter_ip: str = "0.0.0.0"
    flow_format: str = "netflow_v5"
    timestamp: datetime = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "flow_format": self.flow_format,
            "count": self.count,
            "sys_uptime_ms": self.sys_uptime_ms,
            "unix_secs": self.unix_secs,
            "unix_nsecs": self.unix_nsecs,
            "flow_sequence": self.flow_sequence,
            "engine_type": self.engine_type,
            "engine_id": self.engine_id,
            "sampling_interval": self.sampling_interval,
            "sampling_mode": self.sampling_mode,
            "source_id": self.source_id,
            "exporter_ip": self.exporter_ip,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass(slots=True)
class DecodedFlowRecord:
    """Normalized 5-tuple network flow record decoded from NetFlow v5/v9/IPFIX or sFlow v5."""

    exporter_ip: str
    src_ip: str
    dst_ip: str
    next_hop_ip: str | None
    input_if_index: int
    output_if_index: int
    packets_count: int
    bytes_count: int
    flow_start_ms: int
    flow_end_ms: int
    flow_duration_ms: int
    src_port: int
    dst_port: int
    tcp_flags: int
    tcp_flag_names: list[str]
    protocol_number: int
    protocol_name: str
    tos: int
    src_asn: int
    dst_asn: int
    src_mask: int = 0
    dst_mask: int = 0
    application: str = "unknown"
    app_category: str = "unknown"
    flow_version: int = 5
    sampling_rate: int = 1
    direction: str = "unknown"
    timestamp: datetime = field(default_factory=utcnow)
    device_id: str | None = None
    org_id: str = "default"

    @property
    def five_tuple(self) -> tuple[str, int, str, int, int]:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol_number)

    @property
    def avg_packet_size(self) -> float:
        if self.packets_count <= 0:
            return 0.0
        return round(self.bytes_count / self.packets_count, 2)

    @property
    def bitrate_bps(self) -> float:
        dur_sec = max(self.flow_duration_ms / 1000.0, 1.0)
        return round((self.bytes_count * 8.0) / dur_sec, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "exporter_ip": self.exporter_ip,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "next_hop_ip": self.next_hop_ip,
            "input_if_index": self.input_if_index,
            "output_if_index": self.output_if_index,
            "packets_count": self.packets_count,
            "bytes_count": self.bytes_count,
            "flow_start_ms": self.flow_start_ms,
            "flow_end_ms": self.flow_end_ms,
            "flow_duration_ms": self.flow_duration_ms,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": self.tcp_flags,
            "tcp_flag_names": list(self.tcp_flag_names),
            "protocol_number": self.protocol_number,
            "protocol_name": self.protocol_name,
            "tos": self.tos,
            "src_asn": self.src_asn,
            "dst_asn": self.dst_asn,
            "src_mask": self.src_mask,
            "dst_mask": self.dst_mask,
            "application": self.application,
            "app_category": self.app_category,
            "flow_version": self.flow_version,
            "sampling_rate": self.sampling_rate,
            "direction": self.direction,
            "bitrate_bps": self.bitrate_bps,
            "avg_packet_size": self.avg_packet_size,
            "timestamp": self.timestamp.isoformat(),
        }

    def to_schema(self) -> NetFlowRecordIn:
        """Convert to Pydantic :class:`NetFlowRecordIn` ingestion contract."""
        proto_key = self.protocol_name.lower()
        try:
            proto_enum = FlowProtocol(proto_key)
        except ValueError:
            proto_enum = FlowProtocol.OTHER

        dur_td = timedelta(milliseconds=max(0, self.flow_duration_ms))
        return NetFlowRecordIn(
            exporter_ip=self.exporter_ip,
            device_id=self.device_id,
            timestamp=self.timestamp,
            flow_start=self.timestamp - dur_td,
            flow_end=self.timestamp,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            protocol=proto_enum,
            protocol_number=self.protocol_number,
            bytes_count=self.bytes_count,
            packets_count=max(1, self.packets_count),
            tcp_flags=self.tcp_flags,
            tos=self.tos,
            input_if_index=self.input_if_index,
            output_if_index=self.output_if_index,
            src_asn=self.src_asn or None,
            dst_asn=self.dst_asn or None,
            next_hop_ip=self.next_hop_ip,
            application=self.application,
        )

    def to_orm_kwargs(self) -> dict[str, Any]:
        """Build keyword arguments matching :class:`app.models.telemetry.NetFlowRecord`."""
        return {
            "org_id": self.org_id,
            "exporter_device_id": self.device_id,
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol_number,
            "bytes_count": self.bytes_count,
            "packets_count": self.packets_count,
            "tcp_flags": self.tcp_flags,
            "tos": self.tos,
            "input_if_index": self.input_if_index,
            "output_if_index": self.output_if_index,
            "src_asn": self.src_asn or None,
            "dst_asn": self.dst_asn or None,
            "flow_duration_ms": self.flow_duration_ms,
            "application_tag": self.application,
        }


@dataclass(slots=True)
class TopTalkerEntry:
    """Aggregated top-talker ranking entry for an IP, port, ASN, or application."""

    key: str
    dimension: str
    label: str | None
    total_bytes: int
    total_packets: int
    flow_count: int
    avg_bps: float
    share_pct: float
    dominant_protocol: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "dimension": self.dimension,
            "label": self.label,
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "flow_count": self.flow_count,
            "avg_bps": self.avg_bps,
            "share_pct": self.share_pct,
            "dominant_protocol": self.dominant_protocol,
        }


@dataclass(slots=True)
class ConversationEntry:
    """Aggregated directional traffic summary for a ``(src_ip, dst_ip)`` pair."""

    src_ip: str
    dst_ip: str
    total_bytes: int
    total_packets: int
    flow_count: int
    avg_bps: float
    share_pct: float
    protocols: list[str]
    applications: list[str]
    dst_ports: list[int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "flow_count": self.flow_count,
            "avg_bps": self.avg_bps,
            "share_pct": self.share_pct,
            "protocols": list(self.protocols),
            "applications": list(self.applications),
            "dst_ports": list(self.dst_ports),
        }


@dataclass(slots=True)
class ProtocolBreakdown:
    """Traffic volume breakdown for a single IP protocol."""

    protocol_number: int
    protocol_name: str
    total_bytes: int
    total_packets: int
    flow_count: int
    share_pct: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_number": self.protocol_number,
            "protocol_name": self.protocol_name,
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "flow_count": self.flow_count,
            "share_pct": self.share_pct,
        }


@dataclass(slots=True)
class FlowAnomaly:
    """Real-time security or volumetric anomaly detected from NetFlow/sFlow telemetry."""

    anomaly_type: str
    severity: str
    source_ip: str | None
    target_ip: str | None
    target_port: int | None
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    detected_at: datetime = field(default_factory=utcnow)
    confidence: float = 0.9

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_type": self.anomaly_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "target_ip": self.target_ip,
            "target_port": self.target_port,
            "description": self.description,
            "evidence": self.evidence,
            "detected_at": self.detected_at.isoformat(),
            "confidence": self.confidence,
        }


# ---------------------------------------------------------------------------
# NetFlow v9 / IPFIX Template Cache & Binary Decoders
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NetFlowTemplateField:
    """Single field specifier ``(field_type, field_length)`` in a v9/IPFIX template."""

    field_type: int
    field_length: int
    enterprise_number: int = 0


@dataclass(slots=True)
class NetFlowTemplate:
    """Cached NetFlow v9 or IPFIX template definition."""

    exporter_ip: str
    source_id: int
    template_id: int
    fields: tuple[NetFlowTemplateField, ...]
    is_options: bool = False
    scope_field_count: int = 0
    record_size: int = 0
    updated_at: datetime = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        self.record_size = sum(f.field_length for f in self.fields)


class NetFlowTemplateCache:
    """Thread-safe template cache keyed by ``(exporter_ip, source_id, template_id)``."""

    def __init__(self, *, max_templates: int = 2048, ttl_seconds: float = 1800.0) -> None:
        self.max_templates = max_templates
        self.ttl_seconds = ttl_seconds
        self._lock = threading.RLock()
        self._templates: dict[tuple[str, int, int], NetFlowTemplate] = {}

    def put(self, template: NetFlowTemplate) -> None:
        key = (template.exporter_ip, template.source_id, template.template_id)
        with self._lock:
            if key not in self._templates and len(self._templates) >= self.max_templates:
                oldest = min(self._templates.items(), key=lambda item: item[1].updated_at)[0]
                self._templates.pop(oldest, None)
            self._templates[key] = template

    def get(self, exporter_ip: str, source_id: int, template_id: int) -> NetFlowTemplate | None:
        key = (exporter_ip, source_id, template_id)
        with self._lock:
            tpl = self._templates.get(key)
            if tpl is None:
                return None
            if (utcnow() - tpl.updated_at).total_seconds() > self.ttl_seconds:
                self._templates.pop(key, None)
                return None
            return tpl

    def clear(self) -> None:
        with self._lock:
            self._templates.clear()

    def size(self) -> int:
        with self._lock:
            return len(self._templates)


class NetFlowDecoder:
    """Unified binary decoder for NetFlow v5, NetFlow v9, IPFIX (v10), and sFlow v5."""

    def __init__(
        self,
        *,
        template_cache: NetFlowTemplateCache | None = None,
        default_org_id: str = "default",
    ) -> None:
        self.template_cache = template_cache or NetFlowTemplateCache()
        self.default_org_id = default_org_id
        self._lock = threading.RLock()
        self._packets_decoded: int = 0
        self._records_decoded: int = 0
        self._decode_errors: int = 0
        self._version_counts: Counter[str] = Counter()

    def decode_packet(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Auto-detect version from packet header and decode all contained flow records."""
        if len(data) < 4:
            raise ValidationError(f"Flow packet too short ({len(data)} bytes)")

        (version,) = struct.unpack("!H", data[:2])
        # sFlow v5 starts with 32-bit version = 5 (0x00000005), so first 2 bytes are 0
        if version == 0 and len(data) >= 28:
            (sflow_ver,) = struct.unpack("!I", data[:4])
            if sflow_ver == 5:
                return self.decode_sflow_v5(
                    data, exporter_ip=exporter_ip, device_id=device_id, org_id=org_id
                )

        if version == 5:
            return self.decode_netflow_v5(
                data, exporter_ip=exporter_ip, device_id=device_id, org_id=org_id
            )
        if version == 9:
            return self.decode_netflow_v9(
                data, exporter_ip=exporter_ip, device_id=device_id, org_id=org_id
            )
        if version == 10:
            return self.decode_ipfix(
                data, exporter_ip=exporter_ip, device_id=device_id, org_id=org_id
            )

        with self._lock:
            self._decode_errors += 1
        raise ValidationError(f"Unsupported flow packet version: {version}", details={"version": version})

    # ------------------------------------------------------------------
    # NetFlow v5
    # ------------------------------------------------------------------

    def decode_netflow_v5(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Decode a binary NetFlow v5 packet (24-byte header + N x 48-byte records)."""
        if len(data) < _NF5_HEADER_STRUCT.size:
            raise ValidationError(
                f"NetFlow v5 header truncated: expected 24 bytes, got {len(data)}"
            )

        (
            version,
            count,
            sys_uptime,
            unix_secs,
            unix_nsecs,
            flow_sequence,
            engine_type,
            engine_id,
            raw_sampling,
        ) = _NF5_HEADER_STRUCT.unpack(data[:24])

        if version != 5:
            raise ValidationError(f"Expected NetFlow v5 (version=5), got version={version}")
        if count > 30:
            raise ValidationError(f"Invalid NetFlow v5 record count {count} (max 30)")

        expected_len = 24 + (count * _NF5_RECORD_STRUCT.size)
        if len(data) < expected_len:
            raise ValidationError(
                f"NetFlow v5 packet truncated: expected {expected_len} bytes for {count} flows, got {len(data)}"
            )

        sampling_mode = (raw_sampling >> 14) & 0x03
        sampling_interval = (raw_sampling & 0x3FFF) or 1
        pkt_ts = datetime.fromtimestamp(
            unix_secs + (unix_nsecs / 1_000_000_000.0), tz=timezone.utc
        ) if unix_secs > 0 else utcnow()

        header = NetFlowHeader(
            version=5,
            count=count,
            sys_uptime_ms=sys_uptime,
            unix_secs=unix_secs,
            unix_nsecs=unix_nsecs,
            flow_sequence=flow_sequence,
            engine_type=engine_type,
            engine_id=engine_id,
            sampling_interval=sampling_interval,
            sampling_mode=sampling_mode,
            source_id=(engine_type << 8) | engine_id,
            exporter_ip=exporter_ip,
            flow_format="netflow_v5",
            timestamp=pkt_ts,
        )

        effective_org = org_id or self.default_org_id
        records: list[DecodedFlowRecord] = []
        offset = 24

        for _ in range(count):
            (
                srcaddr,
                dstaddr,
                nexthop,
                input_if,
                output_if,
                d_pkts,
                d_octets,
                first_ms,
                last_ms,
                srcport,
                dstport,
                _pad1,
                tcp_flags,
                prot,
                tos,
                src_as,
                dst_as,
                src_mask,
                dst_mask,
                _pad2,
            ) = _NF5_RECORD_STRUCT.unpack_from(data, offset)
            offset += _NF5_RECORD_STRUCT.size

            src_ip = _int_to_ipv4(srcaddr)
            dst_ip = _int_to_ipv4(dstaddr)
            next_hop_ip = _int_to_ipv4(nexthop) if nexthop != 0 else None
            dur_ms = max(0, last_ms - first_ms) if last_ms >= first_ms else 0

            # Derive absolute flow end timestamp from header uptime & unix_secs
            if unix_secs > 0 and sys_uptime >= last_ms and last_ms > 0:
                flow_ts = pkt_ts - timedelta(milliseconds=(sys_uptime - last_ms))
            else:
                flow_ts = pkt_ts

            app_name, app_category = classify_application(srcport, dstport, prot)
            records.append(
                DecodedFlowRecord(
                    exporter_ip=exporter_ip,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    next_hop_ip=next_hop_ip,
                    input_if_index=input_if,
                    output_if_index=output_if,
                    packets_count=d_pkts * sampling_interval,
                    bytes_count=d_octets * sampling_interval,
                    flow_start_ms=first_ms,
                    flow_end_ms=last_ms,
                    flow_duration_ms=dur_ms,
                    src_port=srcport,
                    dst_port=dstport,
                    tcp_flags=tcp_flags,
                    tcp_flag_names=decode_tcp_flags(tcp_flags),
                    protocol_number=prot,
                    protocol_name=decode_ip_protocol(prot),
                    tos=tos,
                    src_asn=src_as,
                    dst_asn=dst_as,
                    src_mask=src_mask,
                    dst_mask=dst_mask,
                    application=app_name,
                    app_category=app_category,
                    flow_version=5,
                    sampling_rate=sampling_interval,
                    direction=_infer_flow_direction(src_ip, dst_ip),
                    timestamp=flow_ts,
                    device_id=device_id,
                    org_id=effective_org,
                )
            )

        with self._lock:
            self._packets_decoded += 1
            self._records_decoded += len(records)
            self._version_counts["netflow_v5"] += 1

        return header, records

    # ------------------------------------------------------------------
    # NetFlow v9 (Template + Data FlowSets)
    # ------------------------------------------------------------------

    def decode_netflow_v9(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Decode a binary NetFlow v9 packet with Template/Options caching and Data FlowSets."""
        if len(data) < _NF9_HEADER_STRUCT.size:
            raise ValidationError(
                f"NetFlow v9 header truncated: expected 20 bytes, got {len(data)}"
            )

        version, count, sys_uptime, unix_secs, flow_sequence, source_id = _NF9_HEADER_STRUCT.unpack(
            data[:20]
        )
        if version != 9:
            raise ValidationError(f"Expected NetFlow v9 (version=9), got version={version}")

        pkt_ts = datetime.fromtimestamp(unix_secs, tz=timezone.utc) if unix_secs > 0 else utcnow()
        header = NetFlowHeader(
            version=9,
            count=count,
            sys_uptime_ms=sys_uptime,
            unix_secs=unix_secs,
            unix_nsecs=0,
            flow_sequence=flow_sequence,
            source_id=source_id,
            exporter_ip=exporter_ip,
            flow_format="netflow_v9",
            timestamp=pkt_ts,
        )

        effective_org = org_id or self.default_org_id
        records: list[DecodedFlowRecord] = []
        offset = 20
        total_len = len(data)
        flowsets_parsed = 0

        while offset + 4 <= total_len and flowsets_parsed < count:
            flowset_id, flowset_len = _FLOWSET_HEADER_STRUCT.unpack_from(data, offset)
            if flowset_len < 4 or offset + flowset_len > total_len:
                break
            payload = data[offset + 4 : offset + flowset_len]
            offset += flowset_len
            flowsets_parsed += 1

            if flowset_id == 0:
                self._parse_nf9_template_flowset(payload, exporter_ip, source_id)
            elif flowset_id == 1:
                self._parse_nf9_options_template_flowset(payload, exporter_ip, source_id)
            elif flowset_id >= 256:
                tpl = self.template_cache.get(exporter_ip, source_id, flowset_id)
                if tpl is None or tpl.record_size <= 0:
                    continue
                decoded = self._parse_v9_ipfix_data_flowset(
                    payload,
                    tpl,
                    exporter_ip=exporter_ip,
                    pkt_ts=pkt_ts,
                    sys_uptime=sys_uptime,
                    flow_version=9,
                    device_id=device_id,
                    org_id=effective_org,
                )
                records.extend(decoded)

        with self._lock:
            self._packets_decoded += 1
            self._records_decoded += len(records)
            self._version_counts["netflow_v9"] += 1

        return header, records

    def _parse_nf9_template_flowset(
        self, payload: bytes, exporter_ip: str, source_id: int
    ) -> None:
        pos = 0
        n = len(payload)
        while pos + 4 <= n:
            template_id, field_count = struct.unpack_from("!HH", payload, pos)
            pos += 4
            if field_count == 0 or pos + (field_count * 4) > n:
                break
            fields: list[NetFlowTemplateField] = []
            for _ in range(field_count):
                ftype, flen = struct.unpack_from("!HH", payload, pos)
                pos += 4
                if flen > 0:
                    fields.append(NetFlowTemplateField(field_type=ftype, field_length=flen))
            if fields:
                self.template_cache.put(
                    NetFlowTemplate(
                        exporter_ip=exporter_ip,
                        source_id=source_id,
                        template_id=template_id,
                        fields=tuple(fields),
                    )
                )

    def _parse_nf9_options_template_flowset(
        self, payload: bytes, exporter_ip: str, source_id: int
    ) -> None:
        pos = 0
        n = len(payload)
        while pos + 6 <= n:
            template_id, scope_len, opt_len = struct.unpack_from("!HHH", payload, pos)
            pos += 6
            total_spec_len = scope_len + opt_len
            if total_spec_len == 0 or pos + total_spec_len > n:
                break
            fields: list[NetFlowTemplateField] = []
            spec_end = pos + total_spec_len
            while pos + 4 <= spec_end:
                ftype, flen = struct.unpack_from("!HH", payload, pos)
                pos += 4
                if flen > 0:
                    fields.append(NetFlowTemplateField(field_type=ftype, field_length=flen))
            if fields:
                self.template_cache.put(
                    NetFlowTemplate(
                        exporter_ip=exporter_ip,
                        source_id=source_id,
                        template_id=template_id,
                        fields=tuple(fields),
                        is_options=True,
                        scope_field_count=scope_len // 4,
                    )
                )

    # ------------------------------------------------------------------
    # IPFIX (NetFlow v10)
    # ------------------------------------------------------------------

    def decode_ipfix(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Decode an IPFIX (RFC 7011, version=10) packet using template caching."""
        if len(data) < _IPFIX_HEADER_STRUCT.size:
            raise ValidationError(f"IPFIX header truncated: expected 16 bytes, got {len(data)}")

        version, msg_len, export_time, seq_num, obs_domain_id = _IPFIX_HEADER_STRUCT.unpack(
            data[:16]
        )
        if version != 10:
            raise ValidationError(f"Expected IPFIX (version=10), got version={version}")

        pkt_ts = datetime.fromtimestamp(export_time, tz=timezone.utc) if export_time > 0 else utcnow()
        header = NetFlowHeader(
            version=10,
            count=0,
            sys_uptime_ms=0,
            unix_secs=export_time,
            unix_nsecs=0,
            flow_sequence=seq_num,
            source_id=obs_domain_id,
            exporter_ip=exporter_ip,
            flow_format="ipfix",
            timestamp=pkt_ts,
        )

        effective_org = org_id or self.default_org_id
        records: list[DecodedFlowRecord] = []
        offset = 16
        limit = min(len(data), msg_len) if msg_len >= 16 else len(data)
        set_count = 0

        while offset + 4 <= limit:
            set_id, set_len = _FLOWSET_HEADER_STRUCT.unpack_from(data, offset)
            if set_len < 4 or offset + set_len > limit:
                break
            payload = data[offset + 4 : offset + set_len]
            offset += set_len
            set_count += 1

            if set_id == 2:
                self._parse_ipfix_template_set(payload, exporter_ip, obs_domain_id)
            elif set_id >= 256:
                tpl = self.template_cache.get(exporter_ip, obs_domain_id, set_id)
                if tpl is None or tpl.record_size <= 0:
                    continue
                records.extend(
                    self._parse_v9_ipfix_data_flowset(
                        payload,
                        tpl,
                        exporter_ip=exporter_ip,
                        pkt_ts=pkt_ts,
                        sys_uptime=0,
                        flow_version=10,
                        device_id=device_id,
                        org_id=effective_org,
                    )
                )

        header.count = set_count
        with self._lock:
            self._packets_decoded += 1
            self._records_decoded += len(records)
            self._version_counts["ipfix"] += 1

        return header, records

    def _parse_ipfix_template_set(
        self, payload: bytes, exporter_ip: str, domain_id: int
    ) -> None:
        pos = 0
        n = len(payload)
        while pos + 4 <= n:
            template_id, field_count = struct.unpack_from("!HH", payload, pos)
            pos += 4
            if field_count == 0:
                break
            fields: list[NetFlowTemplateField] = []
            for _ in range(field_count):
                if pos + 4 > n:
                    break
                raw_type, flen = struct.unpack_from("!HH", payload, pos)
                pos += 4
                enterprise = 0
                if raw_type & 0x8000:
                    if pos + 4 > n:
                        break
                    (enterprise,) = struct.unpack_from("!I", payload, pos)
                    pos += 4
                ftype = raw_type & 0x7FFF
                if flen > 0 and flen != 0xFFFF:
                    fields.append(
                        NetFlowTemplateField(
                            field_type=ftype, field_length=flen, enterprise_number=enterprise
                        )
                    )
            if fields:
                self.template_cache.put(
                    NetFlowTemplate(
                        exporter_ip=exporter_ip,
                        source_id=domain_id,
                        template_id=template_id,
                        fields=tuple(fields),
                    )
                )

    def _parse_v9_ipfix_data_flowset(
        self,
        payload: bytes,
        template: NetFlowTemplate,
        *,
        exporter_ip: str,
        pkt_ts: datetime,
        sys_uptime: int,
        flow_version: int,
        device_id: str | None,
        org_id: str,
    ) -> list[DecodedFlowRecord]:
        if template.is_options:
            return []
        rec_size = template.record_size
        n = len(payload)
        pos = 0
        records: list[DecodedFlowRecord] = []

        while pos + rec_size <= n:
            raw_vals: dict[int, bytes] = {}
            for tf in template.fields:
                chunk = payload[pos : pos + tf.field_length]
                pos += tf.field_length
                if tf.enterprise_number == 0:
                    raw_vals[tf.field_type] = chunk

            src_ip = "0.0.0.0"
            dst_ip = "0.0.0.0"
            if NF9_FIELD_IPV4_SRC_ADDR in raw_vals and len(raw_vals[NF9_FIELD_IPV4_SRC_ADDR]) == 4:
                src_ip = str(ipaddress.IPv4Address(raw_vals[NF9_FIELD_IPV4_SRC_ADDR]))
            elif NF9_FIELD_IPV6_SRC_ADDR in raw_vals and len(raw_vals[NF9_FIELD_IPV6_SRC_ADDR]) == 16:
                src_ip = str(ipaddress.IPv6Address(raw_vals[NF9_FIELD_IPV6_SRC_ADDR]))

            if NF9_FIELD_IPV4_DST_ADDR in raw_vals and len(raw_vals[NF9_FIELD_IPV4_DST_ADDR]) == 4:
                dst_ip = str(ipaddress.IPv4Address(raw_vals[NF9_FIELD_IPV4_DST_ADDR]))
            elif NF9_FIELD_IPV6_DST_ADDR in raw_vals and len(raw_vals[NF9_FIELD_IPV6_DST_ADDR]) == 16:
                dst_ip = str(ipaddress.IPv6Address(raw_vals[NF9_FIELD_IPV6_DST_ADDR]))

            next_hop_ip: str | None = None
            nh_v4 = raw_vals.get(NF9_FIELD_IPV4_NEXT_HOP) or raw_vals.get(NF9_FIELD_BGP_IPV4_NEXT_HOP)
            if nh_v4 and len(nh_v4) == 4 and nh_v4 != b"\x00\x00\x00\x00":
                next_hop_ip = str(ipaddress.IPv4Address(nh_v4))
            elif NF9_FIELD_IPV6_NEXT_HOP in raw_vals and len(raw_vals[NF9_FIELD_IPV6_NEXT_HOP]) == 16:
                next_hop_ip = str(ipaddress.IPv6Address(raw_vals[NF9_FIELD_IPV6_NEXT_HOP]))

            bytes_count = _decode_uint_be(
                raw_vals.get(NF9_FIELD_IN_BYTES) or raw_vals.get(NF9_FIELD_OUT_BYTES, b"\x00")
            )
            packets_count = _decode_uint_be(
                raw_vals.get(NF9_FIELD_IN_PKTS) or raw_vals.get(NF9_FIELD_OUT_PKTS, b"\x00")
            )
            proto = _decode_uint_be(raw_vals.get(NF9_FIELD_PROTOCOL, b"\x00"))
            tos = _decode_uint_be(raw_vals.get(NF9_FIELD_SRC_TOS, b"\x00"))
            tcp_flags = _decode_uint_be(raw_vals.get(NF9_FIELD_TCP_FLAGS, b"\x00"))
            src_port = _decode_uint_be(raw_vals.get(NF9_FIELD_L4_SRC_PORT, b"\x00"))
            dst_port = _decode_uint_be(raw_vals.get(NF9_FIELD_L4_DST_PORT, b"\x00"))
            input_if = _decode_uint_be(raw_vals.get(NF9_FIELD_INPUT_SNMP, b"\x00"))
            output_if = _decode_uint_be(raw_vals.get(NF9_FIELD_OUTPUT_SNMP, b"\x00"))
            src_as = _decode_uint_be(raw_vals.get(NF9_FIELD_SRC_AS, b"\x00"))
            dst_as = _decode_uint_be(raw_vals.get(NF9_FIELD_DST_AS, b"\x00"))
            src_mask = _decode_uint_be(raw_vals.get(NF9_FIELD_SRC_MASK, b"\x00"))
            dst_mask = _decode_uint_be(raw_vals.get(NF9_FIELD_DST_MASK, b"\x00"))
            sampling = max(1, _decode_uint_be(raw_vals.get(NF9_FIELD_SAMPLING_INTERVAL, b"\x01")))

            if NF9_FIELD_FLOW_START_MS in raw_vals and NF9_FIELD_FLOW_END_MS in raw_vals:
                first_ms = _decode_uint_be(raw_vals[NF9_FIELD_FLOW_START_MS])
                last_ms = _decode_uint_be(raw_vals[NF9_FIELD_FLOW_END_MS])
                dur_ms = max(0, last_ms - first_ms)
                flow_ts = datetime.fromtimestamp(last_ms / 1000.0, tz=timezone.utc)
            else:
                first_ms = _decode_uint_be(raw_vals.get(NF9_FIELD_FIRST_SWITCHED, b"\x00"))
                last_ms = _decode_uint_be(raw_vals.get(NF9_FIELD_LAST_SWITCHED, b"\x00"))
                dur_ms = max(0, last_ms - first_ms) if last_ms >= first_ms else 0
                if sys_uptime >= last_ms > 0:
                    flow_ts = pkt_ts - timedelta(milliseconds=(sys_uptime - last_ms))
                else:
                    flow_ts = pkt_ts

            app_name, app_category = classify_application(src_port, dst_port, proto)
            records.append(
                DecodedFlowRecord(
                    exporter_ip=exporter_ip,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    next_hop_ip=next_hop_ip,
                    input_if_index=input_if,
                    output_if_index=output_if,
                    packets_count=packets_count * sampling,
                    bytes_count=bytes_count * sampling,
                    flow_start_ms=first_ms,
                    flow_end_ms=last_ms,
                    flow_duration_ms=dur_ms,
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=tcp_flags,
                    tcp_flag_names=decode_tcp_flags(tcp_flags),
                    protocol_number=proto,
                    protocol_name=decode_ip_protocol(proto),
                    tos=tos,
                    src_asn=src_as,
                    dst_asn=dst_as,
                    src_mask=src_mask,
                    dst_mask=dst_mask,
                    application=app_name,
                    app_category=app_category,
                    flow_version=flow_version,
                    sampling_rate=sampling,
                    direction=_infer_flow_direction(src_ip, dst_ip),
                    timestamp=flow_ts,
                    device_id=device_id,
                    org_id=org_id,
                )
            )
        return records

    # ------------------------------------------------------------------
    # sFlow v5 Datagram & Sample Parser
    # ------------------------------------------------------------------

    def decode_sflow_v5(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Decode an sFlow v5 datagram header, flow samples, and raw packet L2-L4 headers."""
        if len(data) < 28:
            raise ValidationError(f"sFlow v5 datagram too short ({len(data)} bytes)")

        sflow_version, addr_type = struct.unpack_from("!II", data, 0)
        if sflow_version != 5:
            raise ValidationError(f"Expected sFlow v5 (version=5), got {sflow_version}")

        pos = 8
        if addr_type == 1:  # IPv4
            agent_ip = str(ipaddress.IPv4Address(data[pos : pos + 4]))
            pos += 4
        elif addr_type == 2:  # IPv6
            if len(data) < 40:
                raise ValidationError("sFlow v5 IPv6 datagram header truncated")
            agent_ip = str(ipaddress.IPv6Address(data[pos : pos + 16]))
            pos += 16
        else:
            raise ValidationError(f"Unsupported sFlow agent address type: {addr_type}")

        sub_agent_id, seq_num, uptime_ms, num_samples = struct.unpack_from("!IIII", data, pos)
        pos += 16

        now = utcnow()
        eff_exporter = exporter_ip if exporter_ip != "0.0.0.0" else agent_ip
        header = NetFlowHeader(
            version=5,
            count=num_samples,
            sys_uptime_ms=uptime_ms,
            unix_secs=int(now.timestamp()),
            unix_nsecs=0,
            flow_sequence=seq_num,
            source_id=sub_agent_id,
            exporter_ip=eff_exporter,
            flow_format="sflow_v5",
            timestamp=now,
        )

        effective_org = org_id or self.default_org_id
        records: list[DecodedFlowRecord] = []

        for _ in range(num_samples):
            if pos + 8 > len(data):
                break
            sample_format, sample_len = struct.unpack_from("!II", data, pos)
            pos += 8
            if pos + sample_len > len(data):
                break
            sample_payload = data[pos : pos + sample_len]
            pos += sample_len

            enterprise = sample_format >> 12
            format_num = sample_format & 0x0FFF
            if enterprise == 0 and format_num in (1, 3):
                rec = self._parse_sflow_flow_sample(
                    sample_payload,
                    expanded=(format_num == 3),
                    exporter_ip=eff_exporter,
                    uptime_ms=uptime_ms,
                    timestamp=now,
                    device_id=device_id,
                    org_id=effective_org,
                )
                if rec is not None:
                    records.append(rec)

        with self._lock:
            self._packets_decoded += 1
            self._records_decoded += len(records)
            self._version_counts["sflow_v5"] += 1

        return header, records

    def _parse_sflow_flow_sample(
        self,
        payload: bytes,
        *,
        expanded: bool,
        exporter_ip: str,
        uptime_ms: int,
        timestamp: datetime,
        device_id: str | None,
        org_id: str,
    ) -> DecodedFlowRecord | None:
        if expanded:
            if len(payload) < 44:
                return None
            (
                _seq,
                _src_id_type,
                _src_id_idx,
                sampling_rate,
                _sample_pool,
                _drops,
                _in_fmt,
                input_if,
                _out_fmt,
                output_if,
                num_records,
            ) = struct.unpack_from("!IIIIIIIIIII", payload, 0)
            pos = 44
        else:
            if len(payload) < 32:
                return None
            (
                _seq,
                _src_id,
                sampling_rate,
                _sample_pool,
                _drops,
                input_if,
                output_if,
                num_records,
            ) = struct.unpack_from("!IIIIIIII", payload, 0)
            pos = 32

        sampling_rate = max(1, sampling_rate)
        parsed_l2_l4: dict[str, Any] | None = None
        src_asn = 0
        dst_asn = 0
        next_hop_ip: str | None = None

        for _ in range(num_records):
            if pos + 8 > len(payload):
                break
            rec_format, rec_len = struct.unpack_from("!II", payload, pos)
            pos += 8
            if pos + rec_len > len(payload):
                break
            rec_data = payload[pos : pos + rec_len]
            pos += rec_len

            rec_ent = rec_format >> 12
            rec_type = rec_format & 0x0FFF
            if rec_ent == 0 and rec_type == 1 and len(rec_data) >= 16:
                hdr_proto, frame_len, _stripped, hdr_size = struct.unpack_from("!IIII", rec_data, 0)
                raw_hdr = rec_data[16 : 16 + hdr_size]
                if hdr_proto == 1:  # Ethernet ISO 8802-3
                    parsed_l2_l4 = self._decode_ethernet_packet_header(raw_hdr, frame_len)
            elif rec_ent == 0 and rec_type == 1002 and len(rec_data) >= 8:
                # Extended Router Data
                nh_type = struct.unpack_from("!I", rec_data, 0)[0]
                if nh_type == 1 and len(rec_data) >= 16:
                    next_hop_ip = str(ipaddress.IPv4Address(rec_data[4:8]))
            elif rec_ent == 0 and rec_type == 1003 and len(rec_data) >= 16:
                # Extended Gateway Data (src_as / peer_as / dst_as)
                nh_type = struct.unpack_from("!I", rec_data, 0)[0]
                off = 8 if nh_type == 1 else (20 if nh_type == 2 else 0)
                if off and len(rec_data) >= off + 12:
                    _as, src_asn, dst_asn = struct.unpack_from("!III", rec_data, off)

        if parsed_l2_l4 is None:
            return None

        src_ip = parsed_l2_l4["src_ip"]
        dst_ip = parsed_l2_l4["dst_ip"]
        proto = parsed_l2_l4["protocol"]
        src_port = parsed_l2_l4["src_port"]
        dst_port = parsed_l2_l4["dst_port"]
        tcp_flags = parsed_l2_l4["tcp_flags"]
        tos = parsed_l2_l4["tos"]
        frame_len = parsed_l2_l4["frame_len"]

        app_name, app_category = classify_application(src_port, dst_port, proto)
        return DecodedFlowRecord(
            exporter_ip=exporter_ip,
            src_ip=src_ip,
            dst_ip=dst_ip,
            next_hop_ip=next_hop_ip,
            input_if_index=input_if,
            output_if_index=output_if,
            packets_count=sampling_rate,
            bytes_count=frame_len * sampling_rate,
            flow_start_ms=uptime_ms,
            flow_end_ms=uptime_ms,
            flow_duration_ms=0,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            tcp_flag_names=decode_tcp_flags(tcp_flags),
            protocol_number=proto,
            protocol_name=decode_ip_protocol(proto),
            tos=tos,
            src_asn=src_asn,
            dst_asn=dst_asn,
            application=app_name,
            app_category=app_category,
            flow_version=5,
            sampling_rate=sampling_rate,
            direction=_infer_flow_direction(src_ip, dst_ip),
            timestamp=timestamp,
            device_id=device_id,
            org_id=org_id,
        )

    @staticmethod
    def _decode_ethernet_packet_header(raw: bytes, frame_len: int) -> dict[str, Any] | None:
        """Decode raw Ethernet + optional 802.1Q + IPv4/IPv6 + TCP/UDP/ICMP header."""
        if len(raw) < 14:
            return None
        (ethertype,) = struct.unpack_from("!H", raw, 12)
        pos = 14
        # Handle 802.1Q / QinQ VLAN tags
        while ethertype in (0x8100, 0x88A8) and pos + 4 <= len(raw):
            (ethertype,) = struct.unpack_from("!H", raw, pos + 2)
            pos += 4

        src_port = 0
        dst_port = 0
        tcp_flags = 0

        if ethertype == 0x0800:  # IPv4
            if pos + 20 > len(raw):
                return None
            ver_ihl, tos, _tot_len, _id, _frag, _ttl, proto, _csum = struct.unpack_from(
                "!BBHHHBBH", raw, pos
            )
            ihl = (ver_ihl & 0x0F) * 4
            if ihl < 20 or pos + ihl > len(raw):
                return None
            src_ip = str(ipaddress.IPv4Address(raw[pos + 12 : pos + 16]))
            dst_ip = str(ipaddress.IPv4Address(raw[pos + 16 : pos + 20]))
            l4_pos = pos + ihl
        elif ethertype == 0x86DD:  # IPv6
            if pos + 40 > len(raw):
                return None
            ver_tc_fl, _plen, proto, _hlim = struct.unpack_from("!IHBB", raw, pos)
            tos = (ver_tc_fl >> 20) & 0xFF
            src_ip = str(ipaddress.IPv6Address(raw[pos + 8 : pos + 24]))
            dst_ip = str(ipaddress.IPv6Address(raw[pos + 24 : pos + 40]))
            l4_pos = pos + 40
        else:
            return None

        if proto == 6 and l4_pos + 14 <= len(raw):  # TCP
            src_port, dst_port, _seq, _ack, _off_res, tcp_flags = struct.unpack_from(
                "!HHIIBB", raw, l4_pos
            )
        elif proto == 17 and l4_pos + 4 <= len(raw):  # UDP
            src_port, dst_port = struct.unpack_from("!HH", raw, l4_pos)

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "tos": tos,
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_flags": tcp_flags,
            "frame_len": max(frame_len, len(raw)),
        }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "packets_decoded": self._packets_decoded,
                "records_decoded": self._records_decoded,
                "decode_errors": self._decode_errors,
                "cached_templates": self.template_cache.size(),
                "by_format": dict(self._version_counts),
            }


# ---------------------------------------------------------------------------
# FlowAnalyzer (Top Talkers, Conversations, Mix, Real-Time Anomaly Detector)
# ---------------------------------------------------------------------------


class FlowAnalyzer:
    """In-memory sliding-window traffic analytics and anomaly detection engine."""

    def __init__(
        self,
        *,
        max_records: int = 20_000,
        syn_flood_min_flows: int = 25,
        syn_flood_ratio: float = 0.80,
        horizontal_scan_min_targets: int = 15,
        vertical_scan_min_ports: int = 15,
        ddos_min_bytes: int = 50_000_000,
        ddos_spike_multiplier: float = 5.0,
        dns_amp_min_bytes: int = 1_000_000,
        dns_amp_min_bpp: float = 400.0,
    ) -> None:
        self._records: deque[DecodedFlowRecord] = deque(maxlen=max(100, max_records))
        self._lock = threading.RLock()
        self.syn_flood_min_flows = syn_flood_min_flows
        self.syn_flood_ratio = syn_flood_ratio
        self.horizontal_scan_min_targets = horizontal_scan_min_targets
        self.vertical_scan_min_ports = vertical_scan_min_ports
        self.ddos_min_bytes = ddos_min_bytes
        self.ddos_spike_multiplier = ddos_spike_multiplier
        self.dns_amp_min_bytes = dns_amp_min_bytes
        self.dns_amp_min_bpp = dns_amp_min_bpp

    def add_records(self, records: Iterable[DecodedFlowRecord]) -> int:
        added = 0
        with self._lock:
            for rec in records:
                self._records.append(rec)
                added += 1
        return added

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def _select_flows(
        self,
        flows: Sequence[DecodedFlowRecord] | None,
        window_seconds: int | None,
    ) -> tuple[list[DecodedFlowRecord], float]:
        if flows is not None:
            items = list(flows)
        else:
            with self._lock:
                items = list(self._records)

        if window_seconds is not None and window_seconds > 0 and items:
            cutoff = utcnow() - timedelta(seconds=window_seconds)
            items = [f for f in items if f.timestamp >= cutoff]
            effective_window = float(window_seconds)
        elif len(items) >= 2:
            times = [f.timestamp.timestamp() for f in items]
            effective_window = max(1.0, max(times) - min(times))
        else:
            effective_window = 60.0
        return items, max(1.0, effective_window)

    def top_talkers(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        direction: Literal["src", "dst", "port", "application", "asn"] = "src",
        sort_by: Literal["bytes", "packets"] = "bytes",
        limit: int = 10,
        window_seconds: int | None = None,
    ) -> list[TopTalkerEntry]:
        """Rank top traffic sources, destinations, ports, applications, or ASNs."""
        items, dur_sec = self._select_flows(flows, window_seconds)
        if not items:
            return []

        buckets: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"bytes": 0, "packets": 0, "flows": 0, "protos": Counter(), "label": None}
        )
        total_metric = 0

        for f in items:
            if direction == "src":
                key = f.src_ip
                label = f"AS{f.src_asn}" if f.src_asn else None
            elif direction == "dst":
                key = f.dst_ip
                label = f"AS{f.dst_asn}" if f.dst_asn else None
            elif direction == "port":
                key = str(f.dst_port)
                app, _ = classify_application(f.src_port, f.dst_port, f.protocol_number)
                label = app
            elif direction == "application":
                key = f.application
                label = f.app_category
            else:
                key = str(f.dst_asn or f.src_asn or 0)
                label = f"AS{key}"

            b = buckets[key]
            b["bytes"] += f.bytes_count
            b["packets"] += f.packets_count
            b["flows"] += 1
            b["protos"][f.protocol_name] += f.bytes_count
            if label and not b["label"]:
                b["label"] = label
            total_metric += f.bytes_count if sort_by == "bytes" else f.packets_count

        sort_key = "bytes" if sort_by == "bytes" else "packets"
        ranked = sorted(buckets.items(), key=lambda kv: kv[1][sort_key], reverse=True)[:limit]
        results: list[TopTalkerEntry] = []
        for key, agg in ranked:
            metric_val = agg[sort_key]
            share = round((metric_val / total_metric) * 100.0, 2) if total_metric > 0 else 0.0
            dom_proto = agg["protos"].most_common(1)[0][0] if agg["protos"] else "TCP"
            results.append(
                TopTalkerEntry(
                    key=key,
                    dimension=direction,
                    label=agg["label"],
                    total_bytes=agg["bytes"],
                    total_packets=agg["packets"],
                    flow_count=agg["flows"],
                    avg_bps=round((agg["bytes"] * 8.0) / dur_sec, 2),
                    share_pct=share,
                    dominant_protocol=dom_proto,
                )
            )
        return results

    def top_conversations(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        limit: int = 10,
        window_seconds: int | None = None,
    ) -> list[ConversationEntry]:
        """Rank top ``(src_ip, dst_ip)`` conversations by total byte volume."""
        items, dur_sec = self._select_flows(flows, window_seconds)
        if not items:
            return []

        convos: dict[tuple[str, str], dict[str, Any]] = defaultdict(
            lambda: {
                "bytes": 0,
                "packets": 0,
                "flows": 0,
                "protos": Counter(),
                "apps": Counter(),
                "ports": Counter(),
            }
        )
        grand_bytes = 0
        for f in items:
            c = convos[(f.src_ip, f.dst_ip)]
            c["bytes"] += f.bytes_count
            c["packets"] += f.packets_count
            c["flows"] += 1
            c["protos"][f.protocol_name] += f.bytes_count
            c["apps"][f.application] += f.bytes_count
            if f.dst_port:
                c["ports"][f.dst_port] += f.bytes_count
            grand_bytes += f.bytes_count

        ranked = sorted(convos.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:limit]
        return [
            ConversationEntry(
                src_ip=src_ip,
                dst_ip=dst_ip,
                total_bytes=agg["bytes"],
                total_packets=agg["packets"],
                flow_count=agg["flows"],
                avg_bps=round((agg["bytes"] * 8.0) / dur_sec, 2),
                share_pct=round((agg["bytes"] / grand_bytes) * 100.0, 2) if grand_bytes > 0 else 0.0,
                protocols=[p for p, _ in agg["protos"].most_common(4)],
                applications=[a for a, _ in agg["apps"].most_common(4)],
                dst_ports=[p for p, _ in agg["ports"].most_common(5)],
            )
            for (src_ip, dst_ip), agg in ranked
        ]

    def top_destination_ports(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        limit: int = 10,
        window_seconds: int | None = None,
    ) -> list[dict[str, Any]]:
        """Rank top destination L4 ports with resolved application labels."""
        entries = self.top_talkers(
            flows, direction="port", sort_by="bytes", limit=limit, window_seconds=window_seconds
        )
        return [
            {
                "dst_port": int(e.key),
                "application": e.label,
                "total_bytes": e.total_bytes,
                "total_packets": e.total_packets,
                "flow_count": e.flow_count,
                "share_pct": e.share_pct,
                "dominant_protocol": e.dominant_protocol,
            }
            for e in entries
        ]

    def protocol_distribution(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        window_seconds: int | None = None,
    ) -> list[ProtocolBreakdown]:
        """Compute byte, packet, and flow distribution by IP protocol."""
        items, _ = self._select_flows(flows, window_seconds)
        if not items:
            return []

        buckets: dict[int, dict[str, Any]] = defaultdict(
            lambda: {"name": "", "bytes": 0, "packets": 0, "flows": 0}
        )
        grand_bytes = 0
        for f in items:
            b = buckets[f.protocol_number]
            b["name"] = f.protocol_name
            b["bytes"] += f.bytes_count
            b["packets"] += f.packets_count
            b["flows"] += 1
            grand_bytes += f.bytes_count

        ranked = sorted(buckets.items(), key=lambda kv: kv[1]["bytes"], reverse=True)
        return [
            ProtocolBreakdown(
                protocol_number=proto_num,
                protocol_name=agg["name"],
                total_bytes=agg["bytes"],
                total_packets=agg["packets"],
                flow_count=agg["flows"],
                share_pct=round((agg["bytes"] / grand_bytes) * 100.0, 2) if grand_bytes > 0 else 0.0,
            )
            for proto_num, agg in ranked
        ]

    def application_mix(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        limit: int = 15,
        window_seconds: int | None = None,
    ) -> list[dict[str, Any]]:
        """Compute application mix ranked by traffic share."""
        entries = self.top_talkers(
            flows,
            direction="application",
            sort_by="bytes",
            limit=limit,
            window_seconds=window_seconds,
        )
        return [
            {
                "application": e.key,
                "category": e.label or "other",
                "total_bytes": e.total_bytes,
                "total_packets": e.total_packets,
                "flow_count": e.flow_count,
                "avg_bps": e.avg_bps,
                "share_pct": e.share_pct,
            }
            for e in entries
        ]

    def detect_anomalies(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        window_seconds: int | None = 300,
    ) -> list[FlowAnomaly]:
        """Run real-time traffic anomaly detectors over flow records.

        Detectors:
        1. **SYN Flood**: High SYN-without-ACK flow ratio toward a target ``(dst_ip, dst_port)``.
        2. **Horizontal Port Scan**: One ``src_ip`` probing many distinct ``dst_ip``s on one port.
        3. **Vertical Port Scan**: One ``src_ip`` probing many distinct ``dst_port``s on one host.
        4. **Volumetric DDoS Spike**: Single ``dst_ip`` receiving disproportionately high traffic.
        5. **DNS Amplification**: High-volume, large-payload UDP/53 responses to a target IP.
        """
        items, _ = self._select_flows(flows, window_seconds)
        if not items:
            return []

        anomalies: list[FlowAnomaly] = []
        now = utcnow()

        # 1. SYN Flood detection
        syn_targets: dict[tuple[str, int], dict[str, Any]] = defaultdict(
            lambda: {"total": 0, "syn_only": 0, "syn_pkts": 0, "sources": set()}
        )
        # 2. Horizontal scan: (src_ip, dst_port) -> set(dst_ip)
        horiz_scans: dict[tuple[str, int], dict[str, Any]] = defaultdict(
            lambda: {"targets": set(), "flows": 0, "bytes": 0}
        )
        # 3. Vertical scan: (src_ip, dst_ip) -> set(dst_port)
        vert_scans: dict[tuple[str, str], dict[str, Any]] = defaultdict(
            lambda: {"ports": set(), "flows": 0, "bytes": 0}
        )
        # 4. Volumetric DDoS per dst_ip
        dst_volumes: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"bytes": 0, "packets": 0, "flows": 0, "sources": set()}
        )
        # 5. DNS amplification: UDP src_port == 53 -> dst_ip
        dns_amp: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"bytes": 0, "packets": 0, "flows": 0, "resolvers": set()}
        )

        for f in items:
            # Volumetric tally
            dv = dst_volumes[f.dst_ip]
            dv["bytes"] += f.bytes_count
            dv["packets"] += f.packets_count
            dv["flows"] += 1
            dv["sources"].add(f.src_ip)

            # TCP flags analysis
            if f.protocol_number == 6:
                is_syn_only = bool(f.tcp_flags & 0x02) and not bool(f.tcp_flags & 0x10)
                st = syn_targets[(f.dst_ip, f.dst_port)]
                st["total"] += 1
                if is_syn_only:
                    st["syn_only"] += 1
                    st["syn_pkts"] += f.packets_count
                    st["sources"].add(f.src_ip)

                # Small/probe TCP packets count toward scan heuristics
                if is_syn_only or f.packets_count <= 3:
                    hs = horiz_scans[(f.src_ip, f.dst_port)]
                    hs["targets"].add(f.dst_ip)
                    hs["flows"] += 1
                    hs["bytes"] += f.bytes_count

                    vs = vert_scans[(f.src_ip, f.dst_ip)]
                    vs["ports"].add(f.dst_port)
                    vs["flows"] += 1
                    vs["bytes"] += f.bytes_count

            # DNS amplification: UDP response from port 53
            if f.protocol_number == 17 and f.src_port == 53:
                da = dns_amp[f.dst_ip]
                da["bytes"] += f.bytes_count
                da["packets"] += f.packets_count
                da["flows"] += 1
                da["resolvers"].add(f.src_ip)

        # Evaluate SYN floods
        for (dst_ip, dst_port), agg in syn_targets.items():
            if agg["syn_only"] >= self.syn_flood_min_flows:
                ratio = agg["syn_only"] / max(1, agg["total"])
                if ratio >= self.syn_flood_ratio:
                    anomalies.append(
                        FlowAnomaly(
                            anomaly_type="syn_flood",
                            severity="critical" if agg["syn_only"] >= self.syn_flood_min_flows * 3 else "high",
                            source_ip=next(iter(agg["sources"])) if len(agg["sources"]) == 1 else None,
                            target_ip=dst_ip,
                            target_port=dst_port,
                            description=(
                                f"SYN flood detected against {dst_ip}:{dst_port} "
                                f"({agg['syn_only']}/{agg['total']} SYN-only flows, "
                                f"{len(agg['sources'])} unique sources)"
                            ),
                            evidence={
                                "syn_only_flows": agg["syn_only"],
                                "total_flows": agg["total"],
                                "syn_ratio": round(ratio, 3),
                                "syn_packets": agg["syn_pkts"],
                                "unique_sources": len(agg["sources"]),
                            },
                            detected_at=now,
                            confidence=min(0.99, round(0.75 + (ratio * 0.24), 2)),
                        )
                    )

        # Evaluate Horizontal Port Scans
        for (src_ip, dst_port), agg in horiz_scans.items():
            target_cnt = len(agg["targets"])
            if target_cnt >= self.horizontal_scan_min_targets:
                anomalies.append(
                    FlowAnomaly(
                        anomaly_type="horizontal_port_scan",
                        severity="high" if target_cnt >= self.horizontal_scan_min_targets * 2 else "medium",
                        source_ip=src_ip,
                        target_ip=None,
                        target_port=dst_port,
                        description=(
                            f"Horizontal port scan from {src_ip} targeting port {dst_port} "
                            f"across {target_cnt} distinct destination hosts"
                        ),
                        evidence={
                            "unique_targets": target_cnt,
                            "dst_port": dst_port,
                            "probe_flows": agg["flows"],
                            "total_bytes": agg["bytes"],
                        },
                        detected_at=now,
                        confidence=min(0.98, round(0.70 + min(0.28, target_cnt / 100.0), 2)),
                    )
                )

        # Evaluate Vertical Port Scans
        for (src_ip, dst_ip), agg in vert_scans.items():
            port_cnt = len(agg["ports"])
            if port_cnt >= self.vertical_scan_min_ports:
                anomalies.append(
                    FlowAnomaly(
                        anomaly_type="vertical_port_scan",
                        severity="high" if port_cnt >= self.vertical_scan_min_ports * 3 else "medium",
                        source_ip=src_ip,
                        target_ip=dst_ip,
                        target_port=None,
                        description=(
                            f"Vertical port scan from {src_ip} against {dst_ip} "
                            f"probing {port_cnt} distinct TCP ports"
                        ),
                        evidence={
                            "unique_ports": port_cnt,
                            "sample_ports": sorted(agg["ports"])[:15],
                            "probe_flows": agg["flows"],
                            "total_bytes": agg["bytes"],
                        },
                        detected_at=now,
                        confidence=min(0.98, round(0.70 + min(0.28, port_cnt / 100.0), 2)),
                    )
                )

        # Evaluate Volumetric DDoS Spikes
        if len(dst_volumes) >= 2:
            byte_vals = [v["bytes"] for v in dst_volumes.values()]
            median_bytes = max(1.0, statistics.median(byte_vals))
            for dst_ip, agg in dst_volumes.items():
                if (
                    agg["bytes"] >= self.ddos_min_bytes
                    and agg["bytes"] >= median_bytes * self.ddos_spike_multiplier
                ):
                    spike_factor = round(agg["bytes"] / median_bytes, 2)
                    anomalies.append(
                        FlowAnomaly(
                            anomaly_type="volumetric_ddos",
                            severity="critical",
                            source_ip=None,
                            target_ip=dst_ip,
                            target_port=None,
                            description=(
                                f"Volumetric traffic spike toward {dst_ip}: "
                                f"{agg['bytes']:,} bytes ({spike_factor}x peer median) "
                                f"from {len(agg['sources'])} sources"
                            ),
                            evidence={
                                "bytes_count": agg["bytes"],
                                "packets_count": agg["packets"],
                                "flow_count": agg["flows"],
                                "unique_sources": len(agg["sources"]),
                                "median_peer_bytes": median_bytes,
                                "spike_multiplier": spike_factor,
                            },
                            detected_at=now,
                            confidence=0.92,
                        )
                    )

        # Evaluate DNS Amplification
        for dst_ip, agg in dns_amp.items():
            bpp = agg["bytes"] / max(1, agg["packets"])
            if agg["bytes"] >= self.dns_amp_min_bytes and bpp >= self.dns_amp_min_bpp:
                anomalies.append(
                    FlowAnomaly(
                        anomaly_type="dns_amplification",
                        severity="critical" if agg["bytes"] >= self.dns_amp_min_bytes * 10 else "high",
                        source_ip=None,
                        target_ip=dst_ip,
                        target_port=53,
                        description=(
                            f"Suspected DNS amplification attack toward {dst_ip}: "
                            f"{agg['bytes']:,} bytes across {agg['packets']} packets "
                            f"(avg {bpp:.1f} bytes/pkt from {len(agg['resolvers'])} resolvers)"
                        ),
                        evidence={
                            "bytes_count": agg["bytes"],
                            "packets_count": agg["packets"],
                            "avg_bytes_per_packet": round(bpp, 2),
                            "unique_resolvers": len(agg["resolvers"]),
                            "flow_count": agg["flows"],
                        },
                        detected_at=now,
                        confidence=0.91,
                    )
                )

        return anomalies

    def summary(
        self,
        flows: Sequence[DecodedFlowRecord] | None = None,
        *,
        window_seconds: int | None = None,
        top_n: int = 10,
    ) -> dict[str, Any]:
        """Return comprehensive flow analytics snapshot."""
        items, dur_sec = self._select_flows(flows, window_seconds)
        total_bytes = sum(f.bytes_count for f in items)
        total_packets = sum(f.packets_count for f in items)
        return {
            "total_flows": len(items),
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "avg_bps": round((total_bytes * 8.0) / dur_sec, 2) if items else 0.0,
            "top_src_talkers": [t.to_dict() for t in self.top_talkers(items, direction="src", limit=top_n)],
            "top_dst_talkers": [t.to_dict() for t in self.top_talkers(items, direction="dst", limit=top_n)],
            "top_conversations": [c.to_dict() for c in self.top_conversations(items, limit=top_n)],
            "top_ports": self.top_destination_ports(items, limit=top_n),
            "protocol_distribution": [p.to_dict() for p in self.protocol_distribution(items)],
            "application_mix": self.application_mix(items, limit=top_n),
            "anomalies": [a.to_dict() for a in self.detect_anomalies(items, window_seconds=None)],
        }


# ---------------------------------------------------------------------------
# Async UDP NetFlow / sFlow Server Protocol
# ---------------------------------------------------------------------------

FlowBatchCallback = Callable[[NetFlowHeader, list[DecodedFlowRecord]], Any]


class NetFlowServerProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP ``DatagramProtocol`` receiver for NetFlow v5/v9, IPFIX, and sFlow v5."""

    def __init__(
        self,
        *,
        decoder: NetFlowDecoder | None = None,
        analyzer: FlowAnalyzer | None = None,
        on_flows: FlowBatchCallback | None = None,
        org_id: str = "default",
    ) -> None:
        self.decoder = decoder or NetFlowDecoder(default_org_id=org_id)
        self.analyzer = analyzer
        self.on_flows = on_flows
        self.org_id = org_id
        self.transport: asyncio.DatagramTransport | None = None
        self.datagrams_received: int = 0
        self.packets_decoded: int = 0
        self.records_decoded: int = 0
        self.decode_errors: int = 0
        self.bytes_received: int = 0
        self.last_received_at: datetime | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("sockname")
        logger.info("UDP NetFlow/sFlow collector listening on %s", sock)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.datagrams_received += 1
        self.bytes_received += len(data)
        self.last_received_at = utcnow()
        exporter_ip = addr[0] if addr else "0.0.0.0"

        try:
            header, records = self.decoder.decode_packet(
                data,
                exporter_ip=exporter_ip,
                org_id=self.org_id,
            )
            self.packets_decoded += 1
            self.records_decoded += len(records)
            if self.analyzer is not None and records:
                self.analyzer.add_records(records)
            if self.on_flows is not None and records:
                res = self.on_flows(header, records)
                if asyncio.iscoroutine(res):
                    try:
                        asyncio.get_running_loop().create_task(res)
                    except RuntimeError:
                        res.close()
        except Exception as exc:
            self.decode_errors += 1
            logger.warning("Failed to decode flow datagram from %s: %s", exporter_ip, exc)

    def error_received(self, exc: Exception) -> None:
        logger.warning("UDP NetFlow/sFlow socket error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None:
            logger.warning("UDP NetFlow/sFlow transport closed with error: %s", exc)
        else:
            logger.info("UDP NetFlow/sFlow transport closed cleanly")

    def stats(self) -> dict[str, Any]:
        return {
            "listening": self.transport is not None and not self.transport.is_closing(),
            "datagrams_received": self.datagrams_received,
            "packets_decoded": self.packets_decoded,
            "records_decoded": self.records_decoded,
            "decode_errors": self.decode_errors,
            "bytes_received": self.bytes_received,
            "last_received_at": self.last_received_at.isoformat() if self.last_received_at else None,
        }


# ---------------------------------------------------------------------------
# NetFlowCollector (BaseCollector + Simulation + UDP Server)
# ---------------------------------------------------------------------------

_SIM_FLOW_PROFILES: tuple[tuple[str, str, int, int, int, int], ...] = (
    ("10.10.10.20", "172.217.14.206", 51234, 443, 6, 0x18),  # HTTPS
    ("10.10.10.21", "10.10.20.15", 48912, 5432, 6, 0x18),  # PostgreSQL
    ("10.10.10.22", "10.10.0.53", 55410, 53, 17, 0x00),  # DNS
    ("10.10.0.1", "198.51.100.1", 179, 52100, 6, 0x18),  # BGP
    ("10.20.10.10", "10.10.10.25", 41200, 6379, 6, 0x18),  # Redis
    ("10.10.10.30", "10.10.0.200", 59120, 514, 17, 0x00),  # Syslog
    ("10.30.10.5", "10.10.20.30", 50222, 22, 6, 0x18),  # SSH
    ("10.10.10.40", "10.20.10.40", 47890, 9092, 6, 0x18),  # Kafka
)


class NetFlowCollector(BaseCollector):
    """NetFlow v5/v9/IPFIX & sFlow v5 telemetry collector and traffic analyzer."""

    name: str = "netflow"
    protocol: str = "netflow"
    description: str = "Binary NetFlow v5/v9/IPFIX & sFlow v5 decoder and FlowAnalyzer"
    default_interval_seconds: int = 30

    def __init__(
        self,
        *,
        decoder: NetFlowDecoder | None = None,
        analyzer: FlowAnalyzer | None = None,
        max_concurrency: int | None = None,
        default_timeout: float | None = None,
        simulation_mode: bool | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        backoff: ExponentialBackoff | None = None,
        event_bus: EventBus | None = None,
        emit_events: bool = True,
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
        self.decoder = decoder or NetFlowDecoder()
        self.analyzer = analyzer or FlowAnalyzer()
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._udp_protocol: NetFlowServerProtocol | None = None

    def ingest_packet(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str = "default",
    ) -> tuple[NetFlowHeader, list[DecodedFlowRecord]]:
        """Decode a binary NetFlow/IPFIX/sFlow datagram and add flows to the analyzer."""
        header, records = self.decoder.decode_packet(
            data,
            exporter_ip=exporter_ip,
            device_id=device_id,
            org_id=org_id,
        )
        if records:
            self.analyzer.add_records(records)
        return header, records

    async def ingest_and_publish(
        self,
        data: bytes,
        *,
        exporter_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str = "default",
        db_session: Any | None = None,
    ) -> dict[str, Any]:
        """Decode binary packet, persist if session provided, detect anomalies, and publish events."""
        header, records = self.ingest_packet(
            data, exporter_ip=exporter_ip, device_id=device_id, org_id=org_id
        )
        persisted = 0
        if db_session is not None and records:
            from app.db.repositories.telemetry import NetFlowRepository

            repo = NetFlowRepository(db_session, org_id=org_id)
            created = repo.bulk_create([rec.to_orm_kwargs() for rec in records], flush=True)
            persisted = len(created)

        anomalies = self.analyzer.detect_anomalies(records, window_seconds=None)
        if self.emit_events and records:
            bus = self._event_bus or get_event_bus()
            await bus.publish(
                Event(
                    topic="telemetry.ingested.netflow",
                    source="netpulse.collector.netflow",
                    org_id=org_id,
                    severity=EventSeverity.DEBUG,
                    payload={
                        "exporter_ip": exporter_ip,
                        "flow_format": header.flow_format,
                        "record_count": len(records),
                        "total_bytes": sum(r.bytes_count for r in records),
                    },
                )
            )
            for anomaly in anomalies:
                await bus.publish(
                    Event(
                        topic=f"netflow.anomaly.{anomaly.anomaly_type}",
                        source="netpulse.collector.netflow",
                        org_id=org_id,
                        severity=EventSeverity.CRITICAL
                        if anomaly.severity == "critical"
                        else EventSeverity.WARNING,
                        payload=anomaly.to_dict(),
                    )
                )

        return {
            "header": header.to_dict(),
            "record_count": len(records),
            "persisted_count": persisted,
            "anomalies": [a.to_dict() for a in anomalies],
            "records": records,
        }

    async def start_udp_server(
        self,
        *,
        host: str = "0.0.0.0",
        port: int | None = None,
        org_id: str = "default",
    ) -> tuple[asyncio.DatagramTransport, NetFlowServerProtocol]:
        """Start the async UDP NetFlow/IPFIX/sFlow listener."""
        if self._udp_transport is not None and not self._udp_transport.is_closing():
            assert self._udp_protocol is not None
            return self._udp_transport, self._udp_protocol

        listen_port = port if port is not None else get_settings().collectors.netflow_udp_port
        loop = asyncio.get_running_loop()
        protocol = NetFlowServerProtocol(
            decoder=self.decoder,
            analyzer=self.analyzer,
            org_id=org_id,
        )
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(host, listen_port),
        )
        self._udp_transport = transport  # type: ignore[assignment]
        self._udp_protocol = protocol
        return self._udp_transport, protocol

    async def stop_udp_server(self) -> None:
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
            self._udp_protocol = None

    def generate_simulated_flows(
        self,
        target: TargetSpec,
        *,
        count: int = 8,
        timestamp: datetime | None = None,
    ) -> list[DecodedFlowRecord]:
        """Generate deterministic diurnal flow records exported by ``target``."""
        ts = timestamp or utcnow()
        rng = self.deterministic_rng(f"netflow:{target.target_key}", time_bucket_seconds=30, timestamp=ts)
        # Smooth diurnal multiplier (0.5x .. 1.6x)
        hour_phase = (ts.hour * 3600 + ts.minute * 60 + ts.second) / 86400.0
        diurnal = 1.0 + 0.5 * math.sin(2.0 * math.pi * (hour_phase - 0.25))

        flows: list[DecodedFlowRecord] = []
        for idx in range(max(1, count)):
            src_ip, dst_ip, sport, dport, proto, flags = _SIM_FLOW_PROFILES[
                (idx + rng.randrange(len(_SIM_FLOW_PROFILES))) % len(_SIM_FLOW_PROFILES)
            ]
            pkts = int(max(4, rng.randint(25, 1800) * diurnal))
            avg_pkt = rng.randint(180, 1420)
            octets = pkts * avg_pkt
            dur_ms = rng.randint(500, 45_000)
            app_name, app_cat = classify_application(sport, dport, proto)
            rec = DecodedFlowRecord(
                exporter_ip=target.host or "10.10.0.1",
                src_ip=src_ip,
                dst_ip=dst_ip,
                next_hop_ip="172.16.10.2",
                input_if_index=1,
                output_if_index=2,
                packets_count=pkts,
                bytes_count=octets,
                flow_start_ms=10_000,
                flow_end_ms=10_000 + dur_ms,
                flow_duration_ms=dur_ms,
                src_port=sport,
                dst_port=dport,
                tcp_flags=flags,
                tcp_flag_names=decode_tcp_flags(flags),
                protocol_number=proto,
                protocol_name=decode_ip_protocol(proto),
                tos=0,
                src_asn=65001,
                dst_asn=15169 if dport == 443 else 65002,
                application=app_name,
                app_category=app_cat,
                flow_version=9,
                sampling_rate=1,
                direction=_infer_flow_direction(src_ip, dst_ip),
                timestamp=ts - timedelta(seconds=idx * 3),
                device_id=target.device_id,
                org_id=target.org_id,
            )
            flows.append(rec)

        self.analyzer.add_records(flows)
        return flows

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Collect flow telemetry summary for ``target``, simulating in serverless/demo mode."""
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)

        if simulated:
            flows = self.generate_simulated_flows(target, count=8)
            summary = self.analyzer.summary(flows, window_seconds=None, top_n=5)
            elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data={
                    **summary,
                    "records": [f.to_dict() for f in flows],
                },
                metrics=[
                    {"name": "netflow.flows_count", "value": len(flows), "unit": "count"},
                    {"name": "netflow.total_bytes", "value": summary["total_bytes"], "unit": "bytes"},
                    {"name": "netflow.avg_bps", "value": summary["avg_bps"], "unit": "bps"},
                ],
                duration_ms=elapsed_ms,
                simulated=True,
            )

        with self.analyzer._lock:
            matched = [
                f
                for f in self.analyzer._records
                if f.device_id == target.device_id or f.exporter_ip == target.host
            ]
        summary = self.analyzer.summary(matched, window_seconds=300, top_n=5)
        elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data=summary,
            metrics=[
                {"name": "netflow.flows_count", "value": summary["total_flows"], "unit": "count"},
                {"name": "netflow.total_bytes", "value": summary["total_bytes"], "unit": "bytes"},
            ],
            duration_ms=elapsed_ms,
            simulated=False,
        )

    def stats(self) -> dict[str, Any]:
        base_stats = super().stats()
        base_stats["decoder"] = self.decoder.stats()
        with self.analyzer._lock:
            base_stats["buffered_flows"] = len(self.analyzer._records)
        if self._udp_protocol is not None:
            base_stats["udp_server"] = self._udp_protocol.stats()
        return base_stats


def build_netflow_v5_packet(
    records: Sequence[Mapping[str, Any]],
    *,
    sys_uptime_ms: int = 123_456,
    unix_secs: int | None = None,
    unix_nsecs: int = 0,
    flow_sequence: int = 1,
    engine_type: int = 0,
    engine_id: int = 1,
    sampling_interval: int = 1,
) -> bytes:
    """Serialize a valid binary NetFlow v5 packet (useful for testing and simulation)."""
    if len(records) > 30:
        raise ValidationError("NetFlow v5 supports at most 30 records per packet")
    ts = unix_secs if unix_secs is not None else int(time.time())
    header = _NF5_HEADER_STRUCT.pack(
        5,
        len(records),
        sys_uptime_ms,
        ts,
        unix_nsecs,
        flow_sequence,
        engine_type,
        engine_id,
        sampling_interval & 0x3FFF,
    )
    chunks = [header]
    for rec in records:
        src_int = int(ipaddress.IPv4Address(rec["src_ip"]))
        dst_int = int(ipaddress.IPv4Address(rec["dst_ip"]))
        nh_str = rec.get("next_hop_ip") or "0.0.0.0"
        nh_int = int(ipaddress.IPv4Address(nh_str))
        chunks.append(
            _NF5_RECORD_STRUCT.pack(
                src_int,
                dst_int,
                nh_int,
                int(rec.get("input_if_index", 1)),
                int(rec.get("output_if_index", 2)),
                int(rec.get("packets_count", 10)),
                int(rec.get("bytes_count", 1500)),
                int(rec.get("flow_start_ms", max(0, sys_uptime_ms - 5000))),
                int(rec.get("flow_end_ms", sys_uptime_ms)),
                int(rec.get("src_port", 12345)),
                int(rec.get("dst_port", 443)),
                0,
                int(rec.get("tcp_flags", 0x18)),
                int(rec.get("protocol", 6)),
                int(rec.get("tos", 0)),
                int(rec.get("src_asn", 0)),
                int(rec.get("dst_asn", 0)),
                int(rec.get("src_mask", 24)),
                int(rec.get("dst_mask", 24)),
                0,
            )
        )
    return b"".join(chunks)


__all__ = [
    "ConversationEntry",
    "DecodedFlowRecord",
    "FlowAnalyzer",
    "FlowAnomaly",
    "IP_PROTOCOLS",
    "NetFlowCollector",
    "NetFlowDecoder",
    "NetFlowHeader",
    "NetFlowServerProtocol",
    "NetFlowTemplate",
    "NetFlowTemplateCache",
    "NetFlowTemplateField",
    "PORT_APPLICATION_MAP",
    "ProtocolBreakdown",
    "TopTalkerEntry",
    "build_netflow_v5_packet",
    "classify_application",
    "decode_ip_protocol",
    "decode_tcp_flags",
]
