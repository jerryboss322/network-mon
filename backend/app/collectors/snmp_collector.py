"""Async SNMP v1/v2c collector with pure-Python ASN.1 BER codec and deterministic simulator.

Provides full SNMP telemetry collection with zero external native dependencies:
- Pure-Python ASN.1 BER encoder and decoder supporting SNMP v1 and v2c
  ``GetRequest``, ``GetNextRequest``, ``GetBulkRequest``, and ``GetResponse``
  PDUs over async UDP sockets (``asyncio.DatagramProtocol``).
- Structured data contracts: :class:`SnmpCredentials`, :class:`SnmpWalkEntry`,
  :class:`InterfaceCounterSnapshot`, and :class:`SnmpPollResult`.
- 32-bit and 64-bit interface octet counter wraparound rate & utilization
  calculator (:func:`compute_interface_rates`).
- Vendor-aware metric extractors (CPU, memory, temperature, uptime, active
  connections) across Cisco, Juniper, Arista, Fortinet, Palo Alto, Linux/Net-SNMP,
  and standard RFC MIBs.
- Deterministic profile-driven simulation mode for Vercel/serverless and demo
  deployments.
- :class:`SnmpCollector` inheriting :class:`app.collectors.base.BaseCollector`
  and emitting :class:`app.models.telemetry.SnmpMetricSample`-compatible dicts.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import random
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from app.collectors.base import BaseCollector, CollectorResult, TargetSpec, utcnow
from app.collectors.mib_registry import MibRegistry, get_mib_registry
from app.core.config import get_settings
from app.core.exceptions import ProtocolTimeoutError, SNMPProtocolError, ValidationError
from app.core.logging import get_logger
from app.core.network_utils import (
    calculate_utilization_pct,
    counter_delta,
    is_valid_oid,
    normalize_oid,
)

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# ASN.1 BER Constants & SNMP Protocol Tags
# ---------------------------------------------------------------------------

BER_INTEGER = 0x02
BER_OCTET_STRING = 0x04
BER_NULL = 0x05
BER_OBJECT_IDENTIFIER = 0x06
BER_SEQUENCE = 0x30

# SNMP Application-Specific Tags (RFC 1157 / RFC 3416)
SNMP_IP_ADDRESS = 0x40
SNMP_COUNTER32 = 0x41
SNMP_GAUGE32 = 0x42
SNMP_TIMETICKS = 0x43
SNMP_OPAQUE = 0x44
SNMP_COUNTER64 = 0x46

# SNMPv2 Exception VarBind Tags
SNMP_NO_SUCH_OBJECT = 0x80
SNMP_NO_SUCH_INSTANCE = 0x81
SNMP_END_OF_MIB_VIEW = 0x82

# SNMP Context-Specific PDU Tags
PDU_GET_REQUEST = 0xA0
PDU_GET_NEXT_REQUEST = 0xA1
PDU_GET_RESPONSE = 0xA2
PDU_SET_REQUEST = 0xA3
PDU_GET_BULK_REQUEST = 0xA5

SNMP_VERSION_CODES: dict[str, int] = {
    "v1": 0,
    "1": 0,
    "snmp_v1": 0,
    "v2c": 1,
    "2c": 1,
    "snmp_v2c": 1,
}

SNMP_ERROR_NAMES: dict[int, str] = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}

_MAX_32BIT = 1 << 32
_MAX_64BIT = 1 << 64

# Canonical base OIDs used by the collector and walk routines
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_TCP_CURR_ESTAB = "1.3.6.1.2.1.6.9.0"

OID_IF_DESCR_BASE = "1.3.6.1.2.1.2.2.1.2"
OID_IF_SPEED_BASE = "1.3.6.1.2.1.2.2.1.5"
OID_IF_ADMIN_STATUS_BASE = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS_BASE = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS_BASE = "1.3.6.1.2.1.2.2.1.10"
OID_IF_IN_UCAST_BASE = "1.3.6.1.2.1.2.2.1.11"
OID_IF_IN_DISCARDS_BASE = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS_BASE = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_OCTETS_BASE = "1.3.6.1.2.1.2.2.1.16"
OID_IF_OUT_UCAST_BASE = "1.3.6.1.2.1.2.2.1.17"
OID_IF_OUT_DISCARDS_BASE = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS_BASE = "1.3.6.1.2.1.2.2.1.20"

OID_IF_NAME_BASE = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HC_IN_OCTETS_BASE = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS_BASE = "1.3.6.1.2.1.31.1.1.1.10"
OID_IF_HIGH_SPEED_BASE = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS_BASE = "1.3.6.1.2.1.31.1.1.1.18"


# ---------------------------------------------------------------------------
# Data Contracts
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SnmpCredentials:
    """SNMP polling credential and transport configuration."""

    version: Literal["v1", "v2c", "v3"] = "v2c"
    community: str = "public"
    port: int = 161
    timeout_seconds: float = 3.0
    retries: int = 2
    max_repetitions: int = 20
    username: str | None = None
    security_level: Literal["noAuthNoPriv", "authNoPriv", "authPriv"] = "noAuthNoPriv"
    auth_protocol: str | None = None
    auth_password: str | None = None
    priv_protocol: str | None = None
    priv_password: str | None = None
    context_name: str = ""

    def __post_init__(self) -> None:
        ver = str(self.version or "v2c").strip().lower()
        if ver in {"1", "snmp_v1", "v1"}:
            self.version = "v1"
        elif ver in {"3", "snmp_v3", "v3"}:
            self.version = "v3"
        else:
            self.version = "v2c"
        if not (1 <= self.port <= 65535):
            raise ValidationError(f"Invalid SNMP port: {self.port}")
        if self.timeout_seconds <= 0:
            self.timeout_seconds = 3.0
        if self.retries < 0:
            self.retries = 0
        if self.max_repetitions < 1:
            self.max_repetitions = 10

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None, *, default_port: int | None = None) -> SnmpCredentials:
        """Build :class:`SnmpCredentials` from a target credential dictionary."""
        data = raw or {}
        version_raw = str(data.get("snmp_version") or data.get("version") or "v2c")
        port_raw = default_port or data.get("port") or 161
        return cls(
            version=version_raw,  # type: ignore[arg-type]
            community=str(data.get("community") or data.get("snmp_community") or "public"),
            port=int(port_raw),
            timeout_seconds=float(data.get("timeout_seconds") or 3.0),
            retries=int(data.get("retries") if data.get("retries") is not None else 2),
            max_repetitions=int(data.get("max_repetitions") or 20),
            username=data.get("username") or data.get("snmp_v3_user"),
            security_level=data.get("security_level") or "noAuthNoPriv",
            auth_protocol=data.get("auth_protocol"),
            auth_password=data.get("auth_password"),
            priv_protocol=data.get("priv_protocol"),
            priv_password=data.get("priv_password"),
            context_name=str(data.get("context_name") or ""),
        )

    def redacted_summary(self) -> dict[str, Any]:
        """Return a log-safe credential summary with secrets masked."""
        return {
            "version": self.version,
            "port": self.port,
            "community": "***" if self.community else "",
            "username": self.username,
            "timeout_seconds": self.timeout_seconds,
            "retries": self.retries,
        }


@dataclass(slots=True)
class SnmpWalkEntry:
    """Single OID/value pair returned by an SNMP GET, GETNEXT, or WALK operation."""

    oid: str
    value: Any
    ber_type: str = "unknown"
    name: str | None = None
    module: str | None = None
    formatted: str | None = None
    unit: str = ""
    is_counter: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "oid": self.oid,
            "value": self.value,
            "ber_type": self.ber_type,
            "name": self.name,
            "module": self.module,
            "formatted": self.formatted if self.formatted is not None else str(self.value),
            "unit": self.unit,
            "is_counter": self.is_counter,
        }


@dataclass(slots=True)
class InterfaceCounterSnapshot:
    """Point-in-time SNMP interface counters and derived throughput rates."""

    if_index: int
    if_name: str
    if_descr: str = ""
    if_alias: str = ""
    admin_status: str = "up"
    oper_status: str = "up"
    speed_mbps: int = 1000
    in_octets: int = 0
    out_octets: int = 0
    in_packets: int = 0
    out_packets: int = 0
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0
    counter_bits: Literal[32, 64] = 64
    in_bps: float | None = None
    out_bps: float | None = None
    utilization_in_pct: float | None = None
    utilization_out_pct: float | None = None
    timestamp: datetime = field(default_factory=utcnow)

    @property
    def in_mbps(self) -> float:
        return round((self.in_bps or 0.0) / 1_000_000.0, 4)

    @property
    def out_mbps(self) -> float:
        return round((self.out_bps or 0.0) / 1_000_000.0, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "if_index": self.if_index,
            "if_name": self.if_name,
            "if_descr": self.if_descr,
            "if_alias": self.if_alias,
            "admin_status": self.admin_status,
            "oper_status": self.oper_status,
            "speed_mbps": self.speed_mbps,
            "in_octets": self.in_octets,
            "out_octets": self.out_octets,
            "in_bps": round(self.in_bps, 2) if self.in_bps is not None else None,
            "out_bps": round(self.out_bps, 2) if self.out_bps is not None else None,
            "in_packets": self.in_packets,
            "out_packets": self.out_packets,
            "in_errors": self.in_errors,
            "out_errors": self.out_errors,
            "in_discards": self.in_discards,
            "out_discards": self.out_discards,
            "counter_bits": self.counter_bits,
            "utilization_in_pct": self.utilization_in_pct,
            "utilization_out_pct": self.utilization_out_pct,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass(slots=True)
class SnmpPollResult:
    """Normalized SNMP polling result ready for persistence and event publishing."""

    device_id: str
    org_id: str
    host: str
    timestamp: datetime = field(default_factory=utcnow)
    reachable: bool = True
    poll_duration_ms: float = 0.0
    sys_descr: str | None = None
    sys_object_id: str | None = None
    sys_name: str | None = None
    sys_location: str | None = None
    sys_contact: str | None = None
    sys_uptime_seconds: int | None = None
    cpu_pct: float | None = None
    mem_pct: float | None = None
    mem_used_mb: float | None = None
    mem_total_mb: float | None = None
    temp_celsius: float | None = None
    if_in_mbps: float = 0.0
    if_out_mbps: float = 0.0
    if_errors: int = 0
    if_discards: int = 0
    active_connections: int | None = None
    interfaces: list[InterfaceCounterSnapshot] = field(default_factory=list)
    raw_oids: dict[str, Any] = field(default_factory=dict)
    walk_entries: list[SnmpWalkEntry] = field(default_factory=list)
    simulated: bool = False
    error: str | None = None

    def to_sample_dict(self) -> dict[str, Any]:
        """Return a dictionary matching :class:`app.models.telemetry.SnmpMetricSample` columns."""
        return {
            "org_id": self.org_id,
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "cpu_pct": self.cpu_pct,
            "mem_pct": self.mem_pct,
            "mem_used_mb": self.mem_used_mb,
            "mem_total_mb": self.mem_total_mb,
            "temp_celsius": self.temp_celsius,
            "if_in_mbps": round(self.if_in_mbps, 4),
            "if_out_mbps": round(self.if_out_mbps, 4),
            "if_errors": int(self.if_errors),
            "if_discards": int(self.if_discards),
            "active_connections": self.active_connections,
            "sys_uptime_seconds": self.sys_uptime_seconds,
            "reachable": self.reachable,
            "raw_oids_json": dict(self.raw_oids),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full poll result into JSON-safe primitives."""
        payload = self.to_sample_dict()
        payload["timestamp"] = self.timestamp.isoformat()
        payload.update(
            {
                "host": self.host,
                "poll_duration_ms": round(self.poll_duration_ms, 3),
                "sys_descr": self.sys_descr,
                "sys_object_id": self.sys_object_id,
                "sys_name": self.sys_name,
                "sys_location": self.sys_location,
                "sys_contact": self.sys_contact,
                "interfaces": [iface.to_dict() for iface in self.interfaces],
                "simulated": self.simulated,
                "error": self.error,
            }
        )
        return payload


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 BER Minimal SNMP v1 / v2c Encoder & Decoder
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SnmpVarBind:
    """Decoded SNMP variable binding (OID + typed value)."""

    oid: str
    value: Any
    tag: int
    ber_type: str
    is_exception: bool = False


@dataclass(slots=True)
class SnmpPduResponse:
    """Decoded SNMP v1/v2c GetResponse PDU."""

    version: int
    community: str
    pdu_type: int
    request_id: int
    error_status: int
    error_index: int
    varbinds: list[SnmpVarBind]


_TAG_TYPE_NAMES: dict[int, str] = {
    BER_INTEGER: "INTEGER",
    BER_OCTET_STRING: "OCTET STRING",
    BER_NULL: "NULL",
    BER_OBJECT_IDENTIFIER: "OBJECT IDENTIFIER",
    SNMP_IP_ADDRESS: "IpAddress",
    SNMP_COUNTER32: "Counter32",
    SNMP_GAUGE32: "Gauge32",
    SNMP_TIMETICKS: "TimeTicks",
    SNMP_OPAQUE: "Opaque",
    SNMP_COUNTER64: "Counter64",
    SNMP_NO_SUCH_OBJECT: "noSuchObject",
    SNMP_NO_SUCH_INSTANCE: "noSuchInstance",
    SNMP_END_OF_MIB_VIEW: "endOfMibView",
}


def _encode_ber_length(length: int) -> bytes:
    if length < 0:
        raise SNMPProtocolError(f"Negative BER length: {length}")
    if length < 0x80:
        return bytes([length])
    encoded: list[int] = []
    remaining = length
    while remaining > 0:
        encoded.append(remaining & 0xFF)
        remaining >>= 8
    encoded.reverse()
    return bytes([0x80 | len(encoded), *encoded])


def _encode_ber_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _encode_ber_length(len(payload)) + payload


def encode_ber_integer(value: int, *, tag: int = BER_INTEGER) -> bytes:
    """Encode a signed or unsigned integer into ASN.1 BER TLV bytes."""
    if value == 0:
        return _encode_ber_tlv(tag, b"\x00")
    if value > 0:
        byte_len = (value.bit_length() + 8) // 8  # +8 ensures leading 0x00 if MSB set
        raw = value.to_bytes(byte_len, "big", signed=False)
        return _encode_ber_tlv(tag, raw)
    # Negative two's complement minimal bytes
    byte_len = ((abs(value) - 1).bit_length() + 8) // 8
    raw = value.to_bytes(byte_len, "big", signed=True)
    return _encode_ber_tlv(tag, raw)


def encode_ber_octet_string(value: bytes | str) -> bytes:
    """Encode bytes or UTF-8 string into BER OCTET STRING TLV."""
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return _encode_ber_tlv(BER_OCTET_STRING, raw)


def encode_ber_null() -> bytes:
    """Encode BER NULL TLV."""
    return b"\x05\x00"


def _encode_oid_subid(arc: int) -> bytes:
    if arc < 0:
        raise SNMPProtocolError(f"OID sub-identifier must be non-negative: {arc}")
    if arc < 0x80:
        return bytes([arc])
    chunks: list[int] = [arc & 0x7F]
    arc >>= 7
    while arc > 0:
        chunks.append(0x80 | (arc & 0x7F))
        arc >>= 7
    chunks.reverse()
    return bytes(chunks)


def encode_ber_oid(oid: str) -> bytes:
    """Encode a dotted numeric OID string into ASN.1 BER OBJECT IDENTIFIER TLV."""
    canonical = normalize_oid(oid)
    arcs = [int(part) for part in canonical.split(".")]
    if len(arcs) < 2:
        raise SNMPProtocolError(f"OID must contain at least 2 arcs: {oid!r}")
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        body.extend(_encode_oid_subid(arc))
    return _encode_ber_tlv(BER_OBJECT_IDENTIFIER, bytes(body))


def _decode_ber_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise SNMPProtocolError("Truncated BER length field")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0:
        raise SNMPProtocolError("Indefinite BER length is unsupported in SNMP")
    if offset + num_bytes > len(data):
        raise SNMPProtocolError("Truncated multi-byte BER length")
    length = int.from_bytes(data[offset : offset + num_bytes], "big")
    return length, offset + num_bytes


def _read_ber_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise SNMPProtocolError("Truncated BER TLV header")
    tag = data[offset]
    length, val_start = _decode_ber_length(data, offset + 1)
    val_end = val_start + length
    if val_end > len(data):
        raise SNMPProtocolError(
            f"BER value length {length} exceeds packet bounds at offset {val_start}"
        )
    return tag, data[val_start:val_end], val_end


def decode_ber_oid(payload: bytes) -> str:
    """Decode ASN.1 BER OBJECT IDENTIFIER content bytes to dotted numeric OID."""
    if not payload:
        raise SNMPProtocolError("Empty BER OID payload")
    first = payload[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    idx = 1
    while idx < len(payload):
        val = 0
        while True:
            if idx >= len(payload):
                raise SNMPProtocolError("Truncated VLQ OID sub-identifier")
            byte = payload[idx]
            idx += 1
            val = (val << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                break
        arcs.append(val)
    return ".".join(str(a) for a in arcs)


def _decode_ber_value(tag: int, payload: bytes) -> tuple[Any, bool]:
    if tag == BER_INTEGER:
        return int.from_bytes(payload, "big", signed=True) if payload else 0, False
    if tag in {SNMP_COUNTER32, SNMP_GAUGE32, SNMP_TIMETICKS, SNMP_COUNTER64}:
        return int.from_bytes(payload, "big", signed=False) if payload else 0, False
    if tag == SNMP_IP_ADDRESS:
        if len(payload) == 4:
            return ".".join(str(b) for b in payload), False
        return payload.hex(), False
    if tag == BER_OBJECT_IDENTIFIER:
        return decode_ber_oid(payload), False
    if tag == BER_NULL:
        return None, False
    if tag in {SNMP_NO_SUCH_OBJECT, SNMP_NO_SUCH_INSTANCE, SNMP_END_OF_MIB_VIEW}:
        return None, True
    if tag in {BER_OCTET_STRING, SNMP_OPAQUE}:
        try:
            text = payload.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                return text, False
        except UnicodeDecodeError:
            pass
        return payload, False
    return payload, False


def _build_snmp_pdu_packet(
    *,
    pdu_tag: int,
    oids: Sequence[str],
    community: str = "public",
    version: str = "v2c",
    request_id: int | None = None,
    error_status: int = 0,
    error_index: int = 0,
) -> tuple[bytes, int]:
    if not oids:
        raise ValidationError("At least one OID is required to build an SNMP request")
    ver_code = SNMP_VERSION_CODES.get(version.lower())
    if ver_code is None:
        raise ValidationError(f"Pure-Python BER transport supports v1/v2c, got {version!r}")
    if pdu_tag == PDU_GET_BULK_REQUEST and ver_code == 0:
        raise ValidationError("SNMPv1 does not support GetBulkRequest; use v2c")

    rid = request_id if request_id is not None else random.randint(1, 0x7FFFFFFF)
    varbinds_raw = b"".join(
        _encode_ber_tlv(BER_SEQUENCE, encode_ber_oid(oid) + encode_ber_null()) for oid in oids
    )
    varbind_list = _encode_ber_tlv(BER_SEQUENCE, varbinds_raw)
    pdu_body = (
        encode_ber_integer(rid)
        + encode_ber_integer(error_status)
        + encode_ber_integer(error_index)
        + varbind_list
    )
    pdu = _encode_ber_tlv(pdu_tag, pdu_body)
    message_body = encode_ber_integer(ver_code) + encode_ber_octet_string(community) + pdu
    return _encode_ber_tlv(BER_SEQUENCE, message_body), rid


def encode_snmp_get_request(
    oids: Sequence[str],
    *,
    community: str = "public",
    version: str = "v2c",
    request_id: int | None = None,
) -> tuple[bytes, int]:
    """Encode an SNMP v1/v2c GetRequest packet. Returns ``(packet_bytes, request_id)``."""
    return _build_snmp_pdu_packet(
        pdu_tag=PDU_GET_REQUEST,
        oids=oids,
        community=community,
        version=version,
        request_id=request_id,
    )


def encode_snmp_getnext_request(
    oids: Sequence[str],
    *,
    community: str = "public",
    version: str = "v2c",
    request_id: int | None = None,
) -> tuple[bytes, int]:
    """Encode an SNMP v1/v2c GetNextRequest packet. Returns ``(packet_bytes, request_id)``."""
    return _build_snmp_pdu_packet(
        pdu_tag=PDU_GET_NEXT_REQUEST,
        oids=oids,
        community=community,
        version=version,
        request_id=request_id,
    )


def encode_snmp_getbulk_request(
    oids: Sequence[str],
    *,
    community: str = "public",
    request_id: int | None = None,
    non_repeaters: int = 0,
    max_repetitions: int = 20,
) -> tuple[bytes, int]:
    """Encode an SNMPv2c GetBulkRequest packet. Returns ``(packet_bytes, request_id)``."""
    return _build_snmp_pdu_packet(
        pdu_tag=PDU_GET_BULK_REQUEST,
        oids=oids,
        community=community,
        version="v2c",
        request_id=request_id,
        error_status=max(0, non_repeaters),
        error_index=max(1, max_repetitions),
    )


def decode_snmp_response(packet: bytes) -> SnmpPduResponse:
    """Decode an SNMP v1/v2c GetResponse packet into :class:`SnmpPduResponse`."""
    msg_tag, msg_body, _ = _read_ber_tlv(packet, 0)
    if msg_tag != BER_SEQUENCE:
        raise SNMPProtocolError(f"Expected outer BER SEQUENCE (0x30), got 0x{msg_tag:02x}")

    pos = 0
    ver_tag, ver_bytes, pos = _read_ber_tlv(msg_body, pos)
    if ver_tag != BER_INTEGER:
        raise SNMPProtocolError("Invalid SNMP version field")
    version = int.from_bytes(ver_bytes, "big", signed=True)

    comm_tag, comm_bytes, pos = _read_ber_tlv(msg_body, pos)
    if comm_tag != BER_OCTET_STRING:
        raise SNMPProtocolError("Invalid SNMP community field")
    community = comm_bytes.decode("utf-8", errors="replace")

    pdu_tag, pdu_body, _ = _read_ber_tlv(msg_body, pos)
    pdu_pos = 0
    _, rid_bytes, pdu_pos = _read_ber_tlv(pdu_body, pdu_pos)
    _, err_stat_bytes, pdu_pos = _read_ber_tlv(pdu_body, pdu_pos)
    _, err_idx_bytes, pdu_pos = _read_ber_tlv(pdu_body, pdu_pos)
    vb_list_tag, vb_list_body, _ = _read_ber_tlv(pdu_body, pdu_pos)
    if vb_list_tag != BER_SEQUENCE:
        raise SNMPProtocolError("Invalid SNMP VarBindList sequence")

    request_id = int.from_bytes(rid_bytes, "big", signed=True)
    error_status = int.from_bytes(err_stat_bytes, "big", signed=True)
    error_index = int.from_bytes(err_idx_bytes, "big", signed=True)

    varbinds: list[SnmpVarBind] = []
    vb_pos = 0
    while vb_pos < len(vb_list_body):
        vb_tag, vb_body, vb_pos = _read_ber_tlv(vb_list_body, vb_pos)
        if vb_tag != BER_SEQUENCE:
            raise SNMPProtocolError("Invalid VarBind entry in SNMP response")
        oid_tag, oid_bytes, inner_pos = _read_ber_tlv(vb_body, 0)
        if oid_tag != BER_OBJECT_IDENTIFIER:
            raise SNMPProtocolError("Expected OID in VarBind")
        oid_str = decode_ber_oid(oid_bytes)
        val_tag, val_bytes, _ = _read_ber_tlv(vb_body, inner_pos)
        val, is_exc = _decode_ber_value(val_tag, val_bytes)
        varbinds.append(
            SnmpVarBind(
                oid=oid_str,
                value=val,
                tag=val_tag,
                ber_type=_TAG_TYPE_NAMES.get(val_tag, f"0x{val_tag:02x}"),
                is_exception=is_exc,
            )
        )

    return SnmpPduResponse(
        version=version,
        community=community,
        pdu_type=pdu_tag,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )


# ---------------------------------------------------------------------------
# Async UDP Socket Transport for Pure-Python SNMP
# ---------------------------------------------------------------------------


class _SnmpDatagramProtocol(asyncio.DatagramProtocol):
    """Single-exchange asyncio UDP protocol correlating responses by request ID."""

    def __init__(self, expected_request_id: int, future: asyncio.Future[SnmpPduResponse]) -> None:
        self.expected_request_id = expected_request_id
        self.future = future
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.future.done():
            return
        try:
            response = decode_snmp_response(data)
            if response.request_id == self.expected_request_id:
                self.future.set_result(response)
        except Exception as exc:
            if not self.future.done():
                self.future.set_exception(SNMPProtocolError(f"Malformed SNMP response: {exc}"))

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(SNMPProtocolError(f"UDP socket error: {exc}"))

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self.future.done():
            self.future.set_exception(SNMPProtocolError(f"UDP connection closed: {exc}"))


async def send_snmp_pdu(
    host: str,
    packet: bytes,
    request_id: int,
    *,
    port: int = 161,
    timeout_seconds: float = 3.0,
) -> SnmpPduResponse:
    """Send an encoded SNMP request over UDP and await the correlated response."""
    loop = asyncio.get_running_loop()
    future: asyncio.Future[SnmpPduResponse] = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _SnmpDatagramProtocol(request_id, future),
        remote_addr=(host, port),
    )
    try:
        transport.sendto(packet)
        return await asyncio.wait_for(future, timeout=max(0.2, timeout_seconds))
    except asyncio.TimeoutError as exc:
        raise ProtocolTimeoutError(
            f"SNMP request to {host}:{port} timed out after {timeout_seconds:.2f}s",
            details={"host": host, "port": port, "request_id": request_id},
        ) from exc
    finally:
        transport.close()


async def snmp_get(
    host: str,
    oids: Sequence[str],
    *,
    credentials: SnmpCredentials | None = None,
    registry: MibRegistry | None = None,
) -> list[SnmpWalkEntry]:
    """Perform an SNMP v1/v2c GET for ``oids`` and return decoded :class:`SnmpWalkEntry` list."""
    creds = credentials or SnmpCredentials()
    mib = registry or get_mib_registry()
    version = "v1" if creds.version == "v1" else "v2c"
    packet, req_id = encode_snmp_get_request(oids, community=creds.community, version=version)
    resp = await send_snmp_pdu(
        host,
        packet,
        req_id,
        port=creds.port,
        timeout_seconds=creds.timeout_seconds,
    )
    if resp.error_status != 0:
        err_name = SNMP_ERROR_NAMES.get(resp.error_status, f"error({resp.error_status})")
        raise SNMPProtocolError(
            f"SNMP agent {host} returned {err_name} at index {resp.error_index}",
            details={"host": host, "error_status": resp.error_status, "error_index": resp.error_index},
        )
    return [_varbind_to_walk_entry(vb, mib) for vb in resp.varbinds if not vb.is_exception]


async def snmp_walk(
    host: str,
    base_oid: str,
    *,
    credentials: SnmpCredentials | None = None,
    registry: MibRegistry | None = None,
    max_entries: int = 512,
) -> list[SnmpWalkEntry]:
    """Walk an SNMP subtree rooted at ``base_oid`` using GetBulk (v2c) or GetNext (v1)."""
    creds = credentials or SnmpCredentials()
    mib = registry or get_mib_registry()
    canonical_root = normalize_oid(base_oid)
    root_prefix = canonical_root + "."

    entries: list[SnmpWalkEntry] = []
    seen_oids: set[str] = set()
    current_oid = canonical_root

    while len(entries) < max_entries:
        if creds.version == "v1":
            packet, req_id = encode_snmp_getnext_request(
                [current_oid], community=creds.community, version="v1"
            )
        else:
            packet, req_id = encode_snmp_getbulk_request(
                [current_oid],
                community=creds.community,
                max_repetitions=min(creds.max_repetitions, max_entries - len(entries)),
            )

        resp = await send_snmp_pdu(
            host,
            packet,
            req_id,
            port=creds.port,
            timeout_seconds=creds.timeout_seconds,
        )
        if resp.error_status != 0 or not resp.varbinds:
            break

        advanced = False
        reached_end = False
        for vb in resp.varbinds:
            if vb.is_exception or vb.tag == SNMP_END_OF_MIB_VIEW:
                reached_end = True
                break
            if vb.oid != canonical_root and not vb.oid.startswith(root_prefix):
                reached_end = True
                break
            if vb.oid in seen_oids:
                reached_end = True
                break
            seen_oids.add(vb.oid)
            entries.append(_varbind_to_walk_entry(vb, mib))
            current_oid = vb.oid
            advanced = True
            if len(entries) >= max_entries:
                break

        if reached_end or not advanced:
            break

    return entries


def _varbind_to_walk_entry(vb: SnmpVarBind, mib: MibRegistry) -> SnmpWalkEntry:
    decoded = mib.decode_value(vb.oid, vb.value)
    return SnmpWalkEntry(
        oid=vb.oid,
        value=decoded["value"],
        ber_type=vb.ber_type,
        name=decoded.get("name"),
        module=decoded.get("module"),
        formatted=decoded.get("formatted"),
        unit=decoded.get("unit", ""),
        is_counter=bool(decoded.get("is_counter")),
    )


# ---------------------------------------------------------------------------
# Counter Wraparound & Telemetry Extraction Helpers
# ---------------------------------------------------------------------------


def compute_interface_rates(
    previous: Mapping[int, InterfaceCounterSnapshot] | Sequence[InterfaceCounterSnapshot],
    current: Sequence[InterfaceCounterSnapshot],
    elapsed_seconds: float,
) -> tuple[list[InterfaceCounterSnapshot], float, float, int, int]:
    """Compute per-interface bps & utilization handling 32-bit/64-bit counter wraparound.

    Returns ``(updated_interfaces, total_in_mbps, total_out_mbps, total_errors, total_discards)``.
    """
    prev_map: dict[int, InterfaceCounterSnapshot] = (
        dict(previous)
        if isinstance(previous, Mapping)
        else {snap.if_index: snap for snap in previous}
    )

    updated: list[InterfaceCounterSnapshot] = []
    total_in_bps = 0.0
    total_out_bps = 0.0
    total_errors = 0
    total_discards = 0

    for cur in current:
        prev = prev_map.get(cur.if_index)
        in_bps = cur.in_bps
        out_bps = cur.out_bps
        util_in = cur.utilization_in_pct
        util_out = cur.utilization_out_pct

        if prev is not None and elapsed_seconds > 0:
            bits: Literal[32, 64] = 32 if cur.counter_bits == 32 else 64
            in_delta = counter_delta(prev.in_octets, cur.in_octets, bits=bits)
            out_delta = counter_delta(prev.out_octets, cur.out_octets, bits=bits)
            in_bps = (in_delta * 8.0) / elapsed_seconds
            out_bps = (out_delta * 8.0) / elapsed_seconds

            speed_bps = max(0.0, float(cur.speed_mbps) * 1_000_000.0)
            if speed_bps > 0:
                util_in = calculate_utilization_pct(in_delta, elapsed_seconds, speed_bps)
                util_out = calculate_utilization_pct(out_delta, elapsed_seconds, speed_bps)

            err_delta = max(0, cur.in_errors - prev.in_errors) + max(0, cur.out_errors - prev.out_errors)
            disc_delta = max(0, cur.in_discards - prev.in_discards) + max(
                0, cur.out_discards - prev.out_discards
            )
            total_errors += err_delta
            total_discards += disc_delta
        else:
            total_errors += cur.in_errors + cur.out_errors
            total_discards += cur.in_discards + cur.out_discards

        if in_bps is not None:
            total_in_bps += max(0.0, in_bps)
        if out_bps is not None:
            total_out_bps += max(0.0, out_bps)

        updated.append(
            InterfaceCounterSnapshot(
                if_index=cur.if_index,
                if_name=cur.if_name,
                if_descr=cur.if_descr,
                if_alias=cur.if_alias,
                admin_status=cur.admin_status,
                oper_status=cur.oper_status,
                speed_mbps=cur.speed_mbps,
                in_octets=cur.in_octets,
                out_octets=cur.out_octets,
                in_packets=cur.in_packets,
                out_packets=cur.out_packets,
                in_errors=cur.in_errors,
                out_errors=cur.out_errors,
                in_discards=cur.in_discards,
                out_discards=cur.out_discards,
                counter_bits=cur.counter_bits,
                in_bps=in_bps,
                out_bps=out_bps,
                utilization_in_pct=util_in,
                utilization_out_pct=util_out,
                timestamp=cur.timestamp,
            )
        )

    return (
        updated,
        round(total_in_bps / 1_000_000.0, 4),
        round(total_out_bps / 1_000_000.0, 4),
        total_errors,
        total_discards,
    )


def extract_cpu_pct(raw_oids: Mapping[str, Any]) -> float | None:
    """Extract normalized CPU utilization (0..100%) from standard & enterprise OIDs."""
    # Priority order: Cisco 5minRev/1minRev -> Juniper RE -> Fortinet -> UCD idle -> hrProcessorLoad
    direct_prefixes = (
        "1.3.6.1.4.1.9.9.109.1.1.1.1.8",   # cpmCPUTotal5minRev
        "1.3.6.1.4.1.9.9.109.1.1.1.1.7",   # cpmCPUTotal1minRev
        "1.3.6.1.4.1.9.9.109.1.1.1.1.5",   # cpmCPUTotal5min
        "1.3.6.1.4.1.2636.3.1.13.1.8",     # jnxOperatingCPU
        "1.3.6.1.4.1.12356.101.4.1.3",     # fgSysCpuUsage
    )
    for prefix in direct_prefixes:
        vals = _collect_prefix_numeric(raw_oids, prefix)
        if vals:
            # Skip zero-valued passive chassis modules when non-zero active REs exist
            non_zero = [v for v in vals if v > 0]
            chosen = non_zero if non_zero else vals
            return round(min(100.0, max(0.0, sum(chosen) / len(chosen))), 2)

    # UCD-SNMP-MIB ssCpuUser + ssCpuSystem or 100 - ssCpuIdle
    idle_vals = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.2021.11.11")
    if idle_vals:
        return round(min(100.0, max(0.0, 100.0 - idle_vals[0])), 2)

    hr_loads = _collect_prefix_numeric(raw_oids, "1.3.6.1.2.1.25.3.3.1.2")
    if hr_loads:
        return round(min(100.0, max(0.0, sum(hr_loads) / len(hr_loads))), 2)

    return None


def extract_memory_metrics(
    raw_oids: Mapping[str, Any],
) -> tuple[float | None, float | None, float | None]:
    """Extract ``(mem_pct, mem_used_mb, mem_total_mb)`` from vendor or HOST-RESOURCES OIDs."""
    # Cisco Memory Pool (bytes)
    used_bytes_list = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.9.9.48.1.1.1.5")
    free_bytes_list = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.9.9.48.1.1.1.6")
    if used_bytes_list and free_bytes_list:
        used_b = sum(used_bytes_list)
        free_b = sum(free_bytes_list)
        total_b = used_b + free_b
        if total_b > 0:
            used_mb = round(used_b / (1024 * 1024), 2)
            total_mb = round(total_b / (1024 * 1024), 2)
            return round((used_b / total_b) * 100.0, 2), used_mb, total_mb

    # Fortinet fgSysMemUsage (%) & fgSysMemCapacity (KiB)
    fg_mem_pct = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.12356.101.4.1.4")
    fg_mem_cap = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.12356.101.4.1.5")
    if fg_mem_pct:
        pct = round(min(100.0, max(0.0, fg_mem_pct[0])), 2)
        total_mb = round(fg_mem_cap[0] / 1024.0, 2) if fg_mem_cap else None
        used_mb = round((total_mb * pct) / 100.0, 2) if total_mb is not None else None
        return pct, used_mb, total_mb

    # Juniper jnxOperatingBuffer (%) & jnxOperatingMemory (MiB)
    jnx_buf = [v for v in _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.2636.3.1.13.1.11") if v > 0]
    jnx_mem = [v for v in _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.2636.3.1.13.1.15") if v > 0]
    if jnx_buf:
        pct = round(min(100.0, max(0.0, max(jnx_buf))), 2)
        total_mb = round(max(jnx_mem), 2) if jnx_mem else None
        used_mb = round((total_mb * pct) / 100.0, 2) if total_mb is not None else None
        return pct, used_mb, total_mb

    # UCD-SNMP-MIB memTotalReal & memAvailReal (KiB)
    ucd_total = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.2021.4.5")
    ucd_avail = _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.2021.4.6")
    if ucd_total and ucd_avail and ucd_total[0] > 0:
        total_mb = round(ucd_total[0] / 1024.0, 2)
        avail_mb = round(ucd_avail[0] / 1024.0, 2)
        used_mb = round(max(0.0, total_mb - avail_mb), 2)
        pct = round(min(100.0, (used_mb / total_mb) * 100.0), 2)
        return pct, used_mb, total_mb

    # HOST-RESOURCES-MIB hrMemorySize (KiB)
    hr_mem = _collect_prefix_numeric(raw_oids, "1.3.6.1.2.1.25.2.2")
    if hr_mem and hr_mem[0] > 0:
        total_mb = round(hr_mem[0] / 1024.0, 2)
        return None, None, total_mb

    return None, None, None


def extract_temperature_c(raw_oids: Mapping[str, Any]) -> float | None:
    """Extract chassis temperature in Celsius from Cisco, Juniper, Arista, or Entity-Sensor OIDs."""
    for prefix in (
        "1.3.6.1.4.1.9.9.13.1.3.1.3",    # ciscoEnvMonTemperatureStatusValue
        "1.3.6.1.4.1.2636.3.1.13.1.7",   # jnxOperatingTemp
        "1.3.6.1.2.1.99.1.1.1.4",        # entPhySensorValue
    ):
        vals = [v for v in _collect_prefix_numeric(raw_oids, prefix) if 0 < v < 150]
        if vals:
            return round(max(vals), 2)

    arista_temps = [
        v / 10.0
        for v in _collect_prefix_numeric(raw_oids, "1.3.6.1.4.1.30065.3.21.1.1.1.4")
        if 0 < v < 1500
    ]
    if arista_temps:
        return round(max(arista_temps), 2)
    return None


def _collect_prefix_numeric(raw_oids: Mapping[str, Any], base_oid: str) -> list[float]:
    prefix = base_oid.lstrip(".")
    matches: list[float] = []
    for key, val in raw_oids.items():
        clean_key = str(key).lstrip(".")
        if clean_key == prefix or clean_key.startswith(prefix + "."):
            try:
                if val is not None and not isinstance(val, bool):
                    matches.append(float(val))
            except (TypeError, ValueError):
                continue
    return matches


# ---------------------------------------------------------------------------
# Deterministic Profile-Driven Simulation Engine
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SimDeviceProfile:
    sys_object_id: str
    sys_descr_template: str
    cpu_base: float
    mem_base: float
    mem_total_mb: float
    temp_base: float
    if_names: tuple[str, ...]
    if_speed_mbps: int
    base_throughput_mbps: float
    base_connections: int


_SIM_PROFILES: dict[str, _SimDeviceProfile] = {
    "cisco:router": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.9.1.2248",
        sys_descr_template="Cisco IOS XR Software (ASR-9904), Version 7.9.2, Copyright (c) Cisco Systems",
        cpu_base=34.0,
        mem_base=48.0,
        mem_total_mb=32768.0,
        temp_base=41.5,
        if_names=("HundredGigE0/0/0/0", "HundredGigE0/0/0/1", "TenGigE0/0/1/0", "Loopback0"),
        if_speed_mbps=100_000,
        base_throughput_mbps=4200.0,
        base_connections=1850,
    ),
    "cisco:switch": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.9.12.3.1.3.2043",
        sys_descr_template="Cisco NX-OS(tm) nxos.9.3.11.bin (N9K-C93180YC-FX)",
        cpu_base=24.0,
        mem_base=41.0,
        mem_total_mb=16384.0,
        temp_base=37.0,
        if_names=("Ethernet1/1", "Ethernet1/2", "Ethernet1/49", "Ethernet1/50"),
        if_speed_mbps=25_000,
        base_throughput_mbps=1650.0,
        base_connections=420,
    ),
    "juniper:router": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.2636.1.1.1.2.129",
        sys_descr_template="Juniper Networks, Inc. mx480 internet router, kernel JUNOS 23.4R2-S1",
        cpu_base=31.0,
        mem_base=44.0,
        mem_total_mb=65536.0,
        temp_base=39.0,
        if_names=("et-0/0/0", "et-0/0/1", "xe-0/1/0", "lo0.0"),
        if_speed_mbps=100_000,
        base_throughput_mbps=3800.0,
        base_connections=1620,
    ),
    "arista:switch": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.30065.1.3011.7280",
        sys_descr_template="Arista Networks EOS version 4.31.2F running on DCS-7280SR3-48YC8",
        cpu_base=21.0,
        mem_base=36.0,
        mem_total_mb=32768.0,
        temp_base=35.5,
        if_names=("Ethernet1", "Ethernet2", "Ethernet49/1", "Ethernet50/1"),
        if_speed_mbps=100_000,
        base_throughput_mbps=2900.0,
        base_connections=310,
    ),
    "palo_alto:firewall": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.25461.2.3.39",
        sys_descr_template="Palo Alto Networks PA-5250 series firewall, PAN-OS 11.1.2",
        cpu_base=42.0,
        mem_base=57.0,
        mem_total_mb=65536.0,
        temp_base=43.0,
        if_names=("ethernet1/1", "ethernet1/2", "ethernet1/3", "ae1.100"),
        if_speed_mbps=10_000,
        base_throughput_mbps=1450.0,
        base_connections=92000,
    ),
    "fortinet:firewall": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.12356.101.1.6000",
        sys_descr_template="Fortinet FortiGate-600F v7.4.3,build2573 (GA)",
        cpu_base=36.0,
        mem_base=52.0,
        mem_total_mb=16384.0,
        temp_base=40.5,
        if_names=("port1", "port2", "x1", "x2"),
        if_speed_mbps=10_000,
        base_throughput_mbps=980.0,
        base_connections=64000,
    ),
    "linux:server": _SimDeviceProfile(
        sys_object_id="1.3.6.1.4.1.8072.3.2.10",
        sys_descr_template="Linux Ubuntu 24.04.1 LTS x86_64 Net-SNMP 5.9.4",
        cpu_base=28.0,
        mem_base=63.0,
        mem_total_mb=65536.0,
        temp_base=44.0,
        if_names=("ens192", "ens224", "bond0", "lo"),
        if_speed_mbps=10_000,
        base_throughput_mbps=640.0,
        base_connections=2450,
    ),
}


def _select_sim_profile(vendor: str, device_type: str) -> _SimDeviceProfile:
    v = (vendor or "generic").strip().lower()
    dt = (device_type or "router").strip().lower()
    if "switch" in dt:
        dt_norm = "switch"
    elif "firewall" in dt:
        dt_norm = "firewall"
    elif dt in {"server", "virtual_machine", "hypervisor", "storage", "container_host"}:
        dt_norm = "server"
    else:
        dt_norm = "router"

    key = f"{v}:{dt_norm}"
    if key in _SIM_PROFILES:
        return _SIM_PROFILES[key]
    for candidate_key, profile in _SIM_PROFILES.items():
        if candidate_key.startswith(f"{v}:"):
            return profile
    if dt_norm == "firewall":
        return _SIM_PROFILES["palo_alto:firewall"]
    if dt_norm == "switch":
        return _SIM_PROFILES["arista:switch"]
    if dt_norm == "server":
        return _SIM_PROFILES["linux:server"]
    return _SIM_PROFILES["cisco:router"]


# ---------------------------------------------------------------------------
# SnmpCollector Implementation
# ---------------------------------------------------------------------------


class SnmpCollector(BaseCollector):
    """Asynchronous SNMP v1/v2c collector with BER UDP transport and deterministic simulation."""

    name: str = "snmp"
    protocol: str = "snmp"
    description: str = "SNMP v1/v2c MIB poller with 32/64-bit interface counter delta tracking"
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
        mib_registry: MibRegistry | None = None,
        default_credentials: SnmpCredentials | None = None,
    ) -> None:
        settings = get_settings()
        self.default_interval_seconds = settings.collectors.snmp_interval_seconds
        super().__init__(
            max_concurrency=max_concurrency,
            default_timeout=default_timeout,
            simulation_mode=simulation_mode,
            circuit_breaker=circuit_breaker,
            backoff=backoff,
            event_bus=event_bus,
            emit_events=emit_events,
        )
        self.mib_registry: MibRegistry = mib_registry or get_mib_registry()
        self.default_credentials: SnmpCredentials = default_credentials or SnmpCredentials(
            timeout_seconds=self.default_timeout
        )
        # Per-target interface counter snapshot cache: target_key -> (timestamp, {if_index: snapshot})
        self._counter_cache: dict[str, tuple[datetime, dict[int, InterfaceCounterSnapshot]]] = {}
        self._cache_lock = threading.RLock()

    def clear_counter_cache(self, target_key: str | None = None) -> None:
        """Clear cached previous counter snapshots for a target or all targets."""
        with self._cache_lock:
            if target_key is None:
                self._counter_cache.clear()
            else:
                self._counter_cache.pop(target_key, None)

    def _resolve_credentials(self, target: TargetSpec) -> SnmpCredentials:
        if target.credentials:
            creds = SnmpCredentials.from_mapping(target.credentials, default_port=target.port)
        else:
            creds = SnmpCredentials(
                version=self.default_credentials.version,
                community=self.default_credentials.community,
                port=target.port or self.default_credentials.port,
                timeout_seconds=target.timeout_seconds or self.default_credentials.timeout_seconds,
                retries=target.retries,
                max_repetitions=self.default_credentials.max_repetitions,
            )
        if target.timeout_seconds > 0 and not target.credentials.get("timeout_seconds"):
            creds.timeout_seconds = target.timeout_seconds
        return creds

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Poll a single device via SNMP (live UDP BER or deterministic simulation)."""
        start_ns = time.perf_counter_ns()
        if self.should_simulate(target):
            poll = self._simulate_poll(target)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            poll.poll_duration_ms = round(max(elapsed_ms, poll.poll_duration_ms), 3)
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=poll.to_sample_dict(),
                duration_ms=poll.poll_duration_ms,
                metrics=[iface.to_dict() for iface in poll.interfaces],
                raw={"raw_oids": poll.raw_oids, "sys_descr": poll.sys_descr},
                simulated=True,
                metadata={"vendor": target.vendor, "device_type": target.device_type},
            )

        creds = self._resolve_credentials(target)
        try:
            poll = await self._poll_live(target, creds)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            poll.poll_duration_ms = round(elapsed_ms, 3)
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=poll.to_sample_dict(),
                duration_ms=poll.poll_duration_ms,
                metrics=[iface.to_dict() for iface in poll.interfaces],
                raw={"raw_oids": poll.raw_oids, "sys_descr": poll.sys_descr},
                simulated=False,
                metadata={
                    "snmp_version": creds.version,
                    "port": creds.port,
                    "interface_count": len(poll.interfaces),
                },
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=exc,
                duration_ms=elapsed_ms,
                data={
                    "org_id": target.org_id,
                    "device_id": target.device_id,
                    "timestamp": utcnow(),
                    "reachable": False,
                },
            )

    async def poll_oids(
        self,
        target: TargetSpec,
        oids: Sequence[str],
    ) -> list[SnmpWalkEntry]:
        """Poll an explicit list of OIDs or MIB names on ``target``."""
        resolved_oids = [
            (normalize_oid(o) if is_valid_oid(o) else self._resolve_oid_or_raise(o))
            for o in oids
        ]
        if self.should_simulate(target):
            sim = self._simulate_poll(target)
            entries: list[SnmpWalkEntry] = []
            for oid in resolved_oids:
                val = sim.raw_oids.get(oid)
                if val is not None:
                    dec = self.mib_registry.decode_value(oid, val)
                    entries.append(
                        SnmpWalkEntry(
                            oid=oid,
                            value=dec["value"],
                            ber_type=dec["syntax"],
                            name=dec.get("name"),
                            module=dec.get("module"),
                            formatted=dec.get("formatted"),
                            unit=dec.get("unit", ""),
                            is_counter=bool(dec.get("is_counter")),
                        )
                    )
            return entries

        creds = self._resolve_credentials(target)
        return await snmp_get(
            target.host,
            resolved_oids,
            credentials=creds,
            registry=self.mib_registry,
        )

    async def walk(
        self,
        target: TargetSpec,
        base_oid: str,
        *,
        max_entries: int = 256,
    ) -> list[SnmpWalkEntry]:
        """Walk an SNMP MIB subtree on ``target`` (supporting live and simulated targets)."""
        resolved = (
            normalize_oid(base_oid)
            if is_valid_oid(base_oid)
            else self._resolve_oid_or_raise(base_oid)
        )
        if self.should_simulate(target):
            sim = self._simulate_poll(target)
            prefix = resolved + "."
            matched: list[SnmpWalkEntry] = []
            for oid, val in sorted(sim.raw_oids.items()):
                if oid == resolved or oid.startswith(prefix):
                    dec = self.mib_registry.decode_value(oid, val)
                    matched.append(
                        SnmpWalkEntry(
                            oid=oid,
                            value=dec["value"],
                            ber_type=dec["syntax"],
                            name=dec.get("name"),
                            module=dec.get("module"),
                            formatted=dec.get("formatted"),
                            unit=dec.get("unit", ""),
                            is_counter=bool(dec.get("is_counter")),
                        )
                    )
                    if len(matched) >= max_entries:
                        break
            return matched

        creds = self._resolve_credentials(target)
        return await snmp_walk(
            target.host,
            resolved,
            credentials=creds,
            registry=self.mib_registry,
            max_entries=max_entries,
        )

    def _resolve_oid_or_raise(self, oid_or_name: str) -> str:
        entry = self.mib_registry.lookup_name(oid_or_name)
        if entry is None:
            raise ValidationError(f"Unknown SNMP OID or MIB symbol: {oid_or_name!r}")
        if "." in oid_or_name:
            _, suffix = oid_or_name.split(".", 1)
            return f"{entry.oid}.{suffix}"
        return entry.oid

    async def _poll_live(self, target: TargetSpec, creds: SnmpCredentials) -> SnmpPollResult:
        now = utcnow()
        raw_oids: dict[str, Any] = {}
        walk_entries: list[SnmpWalkEntry] = []

        # 1. System scalars & TCP connections
        scalar_oids = [
            OID_SYS_DESCR,
            OID_SYS_OBJECT_ID,
            OID_SYS_UPTIME,
            OID_SYS_CONTACT,
            OID_SYS_NAME,
            OID_SYS_LOCATION,
            OID_IF_NUMBER,
            OID_TCP_CURR_ESTAB,
        ]
        scalar_entries = await snmp_get(
            target.host, scalar_oids, credentials=creds, registry=self.mib_registry
        )
        for entry in scalar_entries:
            raw_oids[entry.oid] = entry.value
            walk_entries.append(entry)

        # 2. Vendor-specific CPU / Memory / Environment scalars/tables
        vendor_subtrees = self._vendor_walk_oids(target.vendor)
        for subtree in vendor_subtrees:
            try:
                sub_entries = await snmp_walk(
                    target.host, subtree, credentials=creds, registry=self.mib_registry, max_entries=64
                )
                for entry in sub_entries:
                    raw_oids[entry.oid] = entry.value
                    walk_entries.append(entry)
            except Exception:
                # Enterprise subtrees are optional across OS versions
                continue

        # 3. Interface table & high-capacity counters
        interfaces = await self._walk_interfaces_live(target.host, creds, now, raw_oids)
        interfaces, in_mbps, out_mbps, if_errors, if_discards = self._apply_counter_deltas(
            target.target_key, interfaces, now
        )

        uptime_raw = raw_oids.get(OID_SYS_UPTIME)
        sys_uptime_seconds = int(float(uptime_raw)) if uptime_raw is not None else None
        tcp_estab_raw = raw_oids.get(OID_TCP_CURR_ESTAB)
        active_conns = int(tcp_estab_raw) if tcp_estab_raw is not None else None

        mem_pct, mem_used_mb, mem_total_mb = extract_memory_metrics(raw_oids)
        return SnmpPollResult(
            device_id=target.device_id,
            org_id=target.org_id,
            host=target.host,
            timestamp=now,
            reachable=True,
            sys_descr=str(raw_oids.get(OID_SYS_DESCR)) if raw_oids.get(OID_SYS_DESCR) else None,
            sys_object_id=(
                str(raw_oids.get(OID_SYS_OBJECT_ID)) if raw_oids.get(OID_SYS_OBJECT_ID) else None
            ),
            sys_name=str(raw_oids.get(OID_SYS_NAME)) if raw_oids.get(OID_SYS_NAME) else None,
            sys_location=(
                str(raw_oids.get(OID_SYS_LOCATION)) if raw_oids.get(OID_SYS_LOCATION) else None
            ),
            sys_contact=str(raw_oids.get(OID_SYS_CONTACT)) if raw_oids.get(OID_SYS_CONTACT) else None,
            sys_uptime_seconds=sys_uptime_seconds,
            cpu_pct=extract_cpu_pct(raw_oids),
            mem_pct=mem_pct,
            mem_used_mb=mem_used_mb,
            mem_total_mb=mem_total_mb,
            temp_celsius=extract_temperature_c(raw_oids),
            if_in_mbps=in_mbps,
            if_out_mbps=out_mbps,
            if_errors=if_errors,
            if_discards=if_discards,
            active_connections=active_conns,
            interfaces=interfaces,
            raw_oids=raw_oids,
            walk_entries=walk_entries,
            simulated=False,
        )

    @staticmethod
    def _vendor_walk_oids(vendor: str) -> tuple[str, ...]:
        v = (vendor or "").lower()
        if v == "cisco":
            return (
                "1.3.6.1.4.1.9.9.109.1.1.1.1.8",
                "1.3.6.1.4.1.9.9.48.1.1.1.5",
                "1.3.6.1.4.1.9.9.48.1.1.1.6",
                "1.3.6.1.4.1.9.9.13.1.3.1.3",
            )
        if v == "juniper":
            return (
                "1.3.6.1.4.1.2636.3.1.13.1.8",
                "1.3.6.1.4.1.2636.3.1.13.1.11",
                "1.3.6.1.4.1.2636.3.1.13.1.15",
                "1.3.6.1.4.1.2636.3.1.13.1.7",
            )
        if v == "fortinet":
            return (
                "1.3.6.1.4.1.12356.101.4.1.3",
                "1.3.6.1.4.1.12356.101.4.1.4",
                "1.3.6.1.4.1.12356.101.4.1.5",
                "1.3.6.1.4.1.12356.101.4.1.8",
            )
        if v == "palo_alto":
            return ("1.3.6.1.4.1.25461.2.1.2.3",)
        if v == "arista":
            return ("1.3.6.1.4.1.30065.3.21.1.1.1.4", "1.3.6.1.2.1.99.1.1.1.4")
        return (
            "1.3.6.1.2.1.25.3.3.1.2",
            "1.3.6.1.4.1.2021.11.11",
            "1.3.6.1.4.1.2021.4.5",
            "1.3.6.1.4.1.2021.4.6",
        )

    async def _walk_interfaces_live(
        self,
        host: str,
        creds: SnmpCredentials,
        now: datetime,
        raw_oids: dict[str, Any],
    ) -> list[InterfaceCounterSnapshot]:
        columns = (
            OID_IF_DESCR_BASE,
            OID_IF_NAME_BASE,
            OID_IF_ALIAS_BASE,
            OID_IF_ADMIN_STATUS_BASE,
            OID_IF_OPER_STATUS_BASE,
            OID_IF_HIGH_SPEED_BASE,
            OID_IF_SPEED_BASE,
            OID_IF_HC_IN_OCTETS_BASE,
            OID_IF_HC_OUT_OCTETS_BASE,
            OID_IF_IN_OCTETS_BASE,
            OID_IF_OUT_OCTETS_BASE,
            OID_IF_IN_UCAST_BASE,
            OID_IF_OUT_UCAST_BASE,
            OID_IF_IN_ERRORS_BASE,
            OID_IF_OUT_ERRORS_BASE,
            OID_IF_IN_DISCARDS_BASE,
            OID_IF_OUT_DISCARDS_BASE,
        )

        # Fetch columns concurrently under bounded gather
        async def _safe_walk(col_oid: str) -> tuple[str, dict[int, Any]]:
            try:
                rows = await snmp_walk(
                    host, col_oid, credentials=creds, registry=self.mib_registry, max_entries=128
                )
            except Exception:
                return col_oid, {}
            indexed: dict[int, Any] = {}
            prefix = col_oid + "."
            for row in rows:
                raw_oids[row.oid] = row.value
                if row.oid.startswith(prefix):
                    try:
                        idx = int(row.oid[len(prefix) :].split(".", 1)[0])
                        indexed[idx] = row.value
                    except ValueError:
                        continue
            return col_oid, indexed

        col_results = dict(await asyncio.gather(*(_safe_walk(c) for c in columns)))
        all_indices: set[int] = set()
        for col_map in col_results.values():
            all_indices.update(col_map.keys())

        snapshots: list[InterfaceCounterSnapshot] = []
        for idx in sorted(all_indices):
            if_name = str(
                col_results[OID_IF_NAME_BASE].get(idx)
                or col_results[OID_IF_DESCR_BASE].get(idx)
                or f"if{idx}"
            )
            if_descr = str(col_results[OID_IF_DESCR_BASE].get(idx) or if_name)
            if_alias = str(col_results[OID_IF_ALIAS_BASE].get(idx) or "")

            admin_raw = col_results[OID_IF_ADMIN_STATUS_BASE].get(idx, 1)
            oper_raw = col_results[OID_IF_OPER_STATUS_BASE].get(idx, 1)
            admin_status = self.mib_registry.format_enum_value(
                OID_IF_ADMIN_STATUS_BASE, int(admin_raw)
            ).split("(")[0]
            oper_status = self.mib_registry.format_enum_value(
                OID_IF_OPER_STATUS_BASE, int(oper_raw)
            ).split("(")[0]

            high_speed = col_results[OID_IF_HIGH_SPEED_BASE].get(idx)
            speed_bps = col_results[OID_IF_SPEED_BASE].get(idx)
            if high_speed is not None and int(high_speed) > 0:
                speed_mbps = int(high_speed)
            elif speed_bps is not None:
                speed_mbps = max(0, int(int(speed_bps) // 1_000_000))
            else:
                speed_mbps = 1000

            hc_in = col_results[OID_IF_HC_IN_OCTETS_BASE].get(idx)
            hc_out = col_results[OID_IF_HC_OUT_OCTETS_BASE].get(idx)
            use_64 = hc_in is not None and hc_out is not None
            in_oct = int(hc_in) if use_64 else int(col_results[OID_IF_IN_OCTETS_BASE].get(idx) or 0)
            out_oct = int(hc_out) if use_64 else int(col_results[OID_IF_OUT_OCTETS_BASE].get(idx) or 0)

            snapshots.append(
                InterfaceCounterSnapshot(
                    if_index=idx,
                    if_name=if_name,
                    if_descr=if_descr,
                    if_alias=if_alias,
                    admin_status=admin_status,
                    oper_status=oper_status,
                    speed_mbps=speed_mbps,
                    in_octets=in_oct,
                    out_octets=out_oct,
                    in_packets=int(col_results[OID_IF_IN_UCAST_BASE].get(idx) or 0),
                    out_packets=int(col_results[OID_IF_OUT_UCAST_BASE].get(idx) or 0),
                    in_errors=int(col_results[OID_IF_IN_ERRORS_BASE].get(idx) or 0),
                    out_errors=int(col_results[OID_IF_OUT_ERRORS_BASE].get(idx) or 0),
                    in_discards=int(col_results[OID_IF_IN_DISCARDS_BASE].get(idx) or 0),
                    out_discards=int(col_results[OID_IF_OUT_DISCARDS_BASE].get(idx) or 0),
                    counter_bits=64 if use_64 else 32,
                    timestamp=now,
                )
            )
        return snapshots

    def _apply_counter_deltas(
        self,
        target_key: str,
        current: list[InterfaceCounterSnapshot],
        now: datetime,
    ) -> tuple[list[InterfaceCounterSnapshot], float, float, int, int]:
        with self._cache_lock:
            cached = self._counter_cache.get(target_key)
            if cached is None:
                self._counter_cache[target_key] = (now, {s.if_index: s for s in current})
                err_sum = sum(s.in_errors + s.out_errors for s in current)
                disc_sum = sum(s.in_discards + s.out_discards for s in current)
                return current, 0.0, 0.0, err_sum, disc_sum

            prev_ts, prev_map = cached
            elapsed = max(0.1, (now - prev_ts).total_seconds())
            updated, in_mbps, out_mbps, errs, discs = compute_interface_rates(
                prev_map, current, elapsed
            )
            self._counter_cache[target_key] = (now, {s.if_index: s for s in updated})
            return updated, in_mbps, out_mbps, errs, discs

    def _simulate_poll(self, target: TargetSpec, *, now: datetime | None = None) -> SnmpPollResult:
        """Generate realistic, deterministic, diurnal SNMP telemetry profiled by device."""
        ts = now or utcnow()
        rng = self.deterministic_rng(
            f"snmp:{target.target_key}:{target.effective_hostname}",
            time_bucket_seconds=30,
            timestamp=ts,
        )
        profile = _select_sim_profile(target.vendor, target.device_type)

        # Diurnal curve smoothly modulates traffic & CPU across UTC hours
        hour_utc = ts.hour + ts.minute / 60.0
        phase = (int(hashlib.md5(target.device_id.encode("utf-8")).hexdigest()[:4], 16) % 24) * 0.25
        diurnal = 1.0 + 0.30 * math.sin(((hour_utc + phase - 8.0) / 24.0) * 2.0 * math.pi)

        cpu_pct = round(min(98.5, max(3.0, profile.cpu_base * diurnal + rng.uniform(-5.5, 7.5))), 2)
        mem_pct = round(min(97.0, max(12.0, profile.mem_base + rng.uniform(-3.0, 4.5))), 2)
        mem_total_mb = profile.mem_total_mb
        mem_used_mb = round((mem_total_mb * mem_pct) / 100.0, 2)
        temp_c = round(profile.temp_base + (cpu_pct - 25.0) * 0.14 + rng.uniform(-1.2, 1.5), 2)

        # Monotonic uptime relative to a stable per-device boot offset
        device_hash = int(hashlib.sha256(target.device_id.encode("utf-8")).hexdigest()[:8], 16)
        base_uptime = 86400 * (15 + (device_hash % 180))
        uptime_seconds = base_uptime + (int(ts.timestamp()) % 86400)
        timeticks = uptime_seconds * 100

        interfaces: list[InterfaceCounterSnapshot] = []
        total_in_mbps = 0.0
        total_out_mbps = 0.0
        total_errors = 0
        total_discards = 0
        raw_oids: dict[str, Any] = {
            OID_SYS_DESCR: profile.sys_descr_template,
            OID_SYS_OBJECT_ID: profile.sys_object_id,
            OID_SYS_UPTIME: timeticks,
            OID_SYS_CONTACT: "netops@netpulse.io",
            OID_SYS_NAME: target.effective_hostname,
            OID_SYS_LOCATION: target.site_id or "dc-primary",
            OID_IF_NUMBER: len(profile.if_names),
            OID_TCP_CURR_ESTAB: max(1, int(profile.base_connections * diurnal * rng.uniform(0.9, 1.12))),
        }

        # Populate vendor-specific raw OIDs so extractors and MIB decode_value work seamlessly
        v = target.vendor.lower()
        if v == "cisco":
            raw_oids["1.3.6.1.4.1.9.9.109.1.1.1.1.8.1"] = int(round(cpu_pct))
            raw_oids["1.3.6.1.4.1.9.9.48.1.1.1.5.1"] = int(mem_used_mb * 1024 * 1024)
            raw_oids["1.3.6.1.4.1.9.9.48.1.1.1.6.1"] = int((mem_total_mb - mem_used_mb) * 1024 * 1024)
            raw_oids["1.3.6.1.4.1.9.9.13.1.3.1.3.1"] = int(round(temp_c))
        elif v == "juniper":
            raw_oids["1.3.6.1.4.1.2636.3.1.13.1.8.9.1.0.0"] = int(round(cpu_pct))
            raw_oids["1.3.6.1.4.1.2636.3.1.13.1.11.9.1.0.0"] = int(round(mem_pct))
            raw_oids["1.3.6.1.4.1.2636.3.1.13.1.15.9.1.0.0"] = int(round(mem_total_mb))
            raw_oids["1.3.6.1.4.1.2636.3.1.13.1.7.9.1.0.0"] = int(round(temp_c))
        elif v == "fortinet":
            raw_oids["1.3.6.1.4.1.12356.101.4.1.3.0"] = int(round(cpu_pct))
            raw_oids["1.3.6.1.4.1.12356.101.4.1.4.0"] = int(round(mem_pct))
            raw_oids["1.3.6.1.4.1.12356.101.4.1.5.0"] = int(round(mem_total_mb * 1024))
            raw_oids["1.3.6.1.4.1.12356.101.4.1.8.0"] = raw_oids[OID_TCP_CURR_ESTAB]
        elif v == "arista":
            raw_oids["1.3.6.1.4.1.30065.3.21.1.1.1.4.1"] = int(round(temp_c * 10))
            raw_oids["1.3.6.1.2.1.25.3.3.1.2.1"] = int(round(cpu_pct))
            raw_oids["1.3.6.1.4.1.2021.4.5.0"] = int(round(mem_total_mb * 1024))
            raw_oids["1.3.6.1.4.1.2021.4.6.0"] = int(round((mem_total_mb - mem_used_mb) * 1024))
        else:
            raw_oids["1.3.6.1.2.1.25.3.3.1.2.1"] = int(round(cpu_pct))
            raw_oids["1.3.6.1.4.1.2021.4.5.0"] = int(round(mem_total_mb * 1024))
            raw_oids["1.3.6.1.4.1.2021.4.6.0"] = int(round((mem_total_mb - mem_used_mb) * 1024))
            raw_oids["1.3.6.1.2.1.99.1.1.1.4.1"] = int(round(temp_c))

        # Monotonically advancing simulated 64-bit counters over epoch time
        epoch_sec = ts.timestamp()
        for idx, if_name in enumerate(profile.if_names, start=1):
            is_loopback = if_name.lower().startswith("lo")
            speed_mbps = 1000 if is_loopback else profile.if_speed_mbps
            share = 0.02 if is_loopback else (0.45 / max(1, len(profile.if_names) - 1)) * (1.2 - idx * 0.1)
            in_mbps = round(max(0.1, profile.base_throughput_mbps * share * diurnal * rng.uniform(0.85, 1.15)), 3)
            out_mbps = round(in_mbps * rng.uniform(0.75, 1.18), 3)
            in_bps = in_mbps * 1_000_000.0
            out_bps = out_mbps * 1_000_000.0

            # Counter accumulates linearly at average speed so deltas stay consistent across ticks
            in_octets = int((in_bps / 8.0) * (epoch_sec % 86400 + 3600) + idx * 1_000_000) % _MAX_64BIT
            out_octets = int((out_bps / 8.0) * (epoch_sec % 86400 + 3600) + idx * 800_000) % _MAX_64BIT
            in_pkts = max(1, in_octets // 750)
            out_pkts = max(1, out_octets // 780)
            in_err = 1 if rng.random() < 0.05 else 0
            out_err = 0
            in_disc = 1 if rng.random() < 0.08 else 0
            out_disc = 0

            speed_bps = max(1.0, float(speed_mbps) * 1_000_000.0)
            util_in = round(min(100.0, (in_bps / speed_bps) * 100.0), 3)
            util_out = round(min(100.0, (out_bps / speed_bps) * 100.0), 3)

            interfaces.append(
                InterfaceCounterSnapshot(
                    if_index=idx,
                    if_name=if_name,
                    if_descr=if_name,
                    if_alias=f"uplink-{idx}" if idx == 1 else f"port-{idx}",
                    admin_status="up",
                    oper_status="up",
                    speed_mbps=speed_mbps,
                    in_octets=in_octets,
                    out_octets=out_octets,
                    in_packets=in_pkts,
                    out_packets=out_pkts,
                    in_errors=in_err,
                    out_errors=out_err,
                    in_discards=in_disc,
                    out_discards=out_disc,
                    counter_bits=64,
                    in_bps=in_bps,
                    out_bps=out_bps,
                    utilization_in_pct=util_in,
                    utilization_out_pct=util_out,
                    timestamp=ts,
                )
            )
            total_in_mbps += in_mbps
            total_out_mbps += out_mbps
            total_errors += in_err + out_err
            total_discards += in_disc + out_disc

            raw_oids[f"{OID_IF_NAME_BASE}.{idx}"] = if_name
            raw_oids[f"{OID_IF_OPER_STATUS_BASE}.{idx}"] = 1
            raw_oids[f"{OID_IF_HIGH_SPEED_BASE}.{idx}"] = speed_mbps
            raw_oids[f"{OID_IF_HC_IN_OCTETS_BASE}.{idx}"] = in_octets
            raw_oids[f"{OID_IF_HC_OUT_OCTETS_BASE}.{idx}"] = out_octets

        return SnmpPollResult(
            device_id=target.device_id,
            org_id=target.org_id,
            host=target.host,
            timestamp=ts,
            reachable=True,
            poll_duration_ms=round(rng.uniform(4.2, 18.5), 3),
            sys_descr=profile.sys_descr_template,
            sys_object_id=profile.sys_object_id,
            sys_name=target.effective_hostname,
            sys_location=target.site_id or "dc-primary",
            sys_contact="netops@netpulse.io",
            sys_uptime_seconds=uptime_seconds,
            cpu_pct=cpu_pct,
            mem_pct=mem_pct,
            mem_used_mb=mem_used_mb,
            mem_total_mb=mem_total_mb,
            temp_celsius=temp_c,
            if_in_mbps=round(total_in_mbps, 4),
            if_out_mbps=round(total_out_mbps, 4),
            if_errors=total_errors,
            if_discards=total_discards,
            active_connections=int(raw_oids[OID_TCP_CURR_ESTAB]),
            interfaces=interfaces,
            raw_oids=raw_oids,
            simulated=True,
        )


__all__ = [
    "InterfaceCounterSnapshot",
    "SnmpCollector",
    "SnmpCredentials",
    "SnmpPduResponse",
    "SnmpPollResult",
    "SnmpVarBind",
    "SnmpWalkEntry",
    "compute_interface_rates",
    "decode_ber_oid",
    "decode_snmp_response",
    "encode_ber_integer",
    "encode_ber_octet_string",
    "encode_ber_oid",
    "encode_snmp_get_request",
    "encode_snmp_getbulk_request",
    "encode_snmp_getnext_request",
    "extract_cpu_pct",
    "extract_memory_metrics",
    "extract_temperature_c",
    "send_snmp_pdu",
    "snmp_get",
    "snmp_walk",
]
