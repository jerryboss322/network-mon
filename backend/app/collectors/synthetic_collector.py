"""Synthetic monitoring collector for HTTP/HTTPS, TLS, DNS, TCP, and UDP probes.

Provides active end-to-end availability, phased latency breakdown, certificate
inspection, and assertion validation for the NetPulse Observability Platform:

- :class:`SyntheticCheckSpec`: Normalized check specification built from
  :class:`~app.collectors.base.TargetSpec`, ``SyntheticProbeConfig`` ORM rows,
  or ``SyntheticProbeCreate`` schemas.
- :class:`HttpTimingBreakdown`, :class:`TlsCertificateInfo`, :class:`DnsProbeResult`,
  :class:`TcpProbeResult`, and :class:`SyntheticOutcome`: Structured result models
  aligned with ``SyntheticProbeResult`` ORM and ``SyntheticResultRead`` schemas.
- :class:`TlsInspector`: Async TLS handshake + pure-Python ASN.1 DER X.509
  certificate parser extracting Subject CN, Issuer, SANs, validity window,
  expiration status, protocol version, cipher suite, and SHA-256 fingerprint.
- :class:`DnsProber`: Async RFC 1035 UDP/TCP DNS wire-protocol prober (with
  stdlib ``getaddrinfo`` fallback) supporting A, AAAA, CNAME, MX, TXT, NS, PTR,
  SOA, and SRV record inspection.
- :class:`TcpUdpProber`: Async TCP connect timing + optional send/banner-grab
  prober and async UDP datagram probe helper.
- :class:`HttpProber`: Async ``httpx`` HTTP/HTTPS probe with phase timing
  (``dns_ms``, ``connect_ms``, ``tls_ms``, ``ttfb_ms``, ``total_ms``), status
  validation, header assertions, body substring/regex/JSON-path assertions, and
  redirect chain capture.
- :class:`SyntheticCollector`: :class:`~app.collectors.base.BaseCollector`
  implementation supporting both live active probing and deterministic
  simulation for Vercel serverless / offline execution.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import re
import socket
import ssl
import struct
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    ProbeOutcome,
    TargetSpec,
    utcnow,
)
from app.core.config import get_settings
from app.core.exceptions import CollectorError, ProtocolTimeoutError, ValidationError
from app.core.logging import get_logger
from app.schemas.telemetry import ProbeStatus

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Protocol Constants & Well-Known Mappings
# ---------------------------------------------------------------------------

VALID_SYNTHETIC_TYPES: frozenset[str] = frozenset(
    {"http", "https", "tls", "dns", "tcp", "udp", "grpc"}
)

DEFAULT_SYNTHETIC_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "tls": 443,
    "dns": 53,
    "grpc": 443,
}

DNS_RECORD_TYPES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "ANY": 255,
}
DNS_TYPE_NAMES: dict[int, str] = {code: name for name, code in DNS_RECORD_TYPES.items()}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}

# Common X.509 Object Identifiers (OIDs) for pure-Python DER parsing
_X509_OID_NAMES: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.15": "keyUsage",
    "2.5.29.37": "extKeyUsage",
}

_JSON_SEGMENT_RE = re.compile(r"([^\[\]]+)|\[(\d+)\]")


# ---------------------------------------------------------------------------
# Structured Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class HttpTimingBreakdown:
    """Phased latency breakdown in milliseconds for a synthetic transaction."""

    dns_ms: float | None = None
    connect_ms: float | None = None
    tls_ms: float | None = None
    ttfb_ms: float | None = None
    download_ms: float | None = None
    total_ms: float = 0.0

    @property
    def sum_phases_ms(self) -> float:
        """Return sum of available non-total phases in milliseconds."""
        parts = [
            v
            for v in (
                self.dns_ms,
                self.connect_ms,
                self.tls_ms,
                self.ttfb_ms,
                self.download_ms,
            )
            if v is not None
        ]
        return round(sum(parts), 3)

    def to_dict(self) -> dict[str, float | None]:
        return {
            "dns_ms": round(self.dns_ms, 3) if self.dns_ms is not None else None,
            "connect_ms": round(self.connect_ms, 3) if self.connect_ms is not None else None,
            "tls_ms": round(self.tls_ms, 3) if self.tls_ms is not None else None,
            "ttfb_ms": round(self.ttfb_ms, 3) if self.ttfb_ms is not None else None,
            "download_ms": round(self.download_ms, 3) if self.download_ms is not None else None,
            "total_ms": round(max(0.0, self.total_ms), 3),
        }


@dataclass(slots=True)
class TlsCertificateInfo:
    """Parsed X.509 TLS certificate and handshake security metadata."""

    subject_cn: str | None = None
    subject_o: str | None = None
    subject_dn: str | None = None
    issuer_cn: str | None = None
    issuer_o: str | None = None
    issuer_dn: str | None = None
    sans: list[str] = field(default_factory=list)
    serial_number: str | None = None
    version: int = 3
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    status: str = "ok"  # "ok" | "expiring_soon" | "expired" | "not_yet_valid" | "invalid"
    protocol_version: str | None = None
    cipher_suite: str | None = None
    cipher_bits: int | None = None
    sha256_fingerprint: str | None = None
    signature_algorithm: str | None = None
    verified: bool = True
    verification_error: str | None = None
    is_self_signed: bool = False
    handshake_ms: float | None = None

    @property
    def is_expired(self) -> bool:
        return self.status == "expired" or (
            self.days_remaining is not None and self.days_remaining < 0
        )

    @property
    def is_expiring_soon(self) -> bool:
        return self.status == "expiring_soon"

    def evaluate_status(self, *, warn_days: int = 14, now: datetime | None = None) -> str:
        """Re-compute days_remaining and certificate status against ``warn_days``."""
        ref = now or utcnow()
        if self.not_before is not None and ref < self.not_before:
            self.status = "not_yet_valid"
            if self.not_after is not None:
                self.days_remaining = int((self.not_after - ref).total_seconds() // 86400)
            return self.status
        if self.not_after is not None:
            delta_seconds = (self.not_after - ref).total_seconds()
            self.days_remaining = int(delta_seconds // 86400)
            if delta_seconds < 0:
                self.status = "expired"
            elif self.days_remaining <= max(0, warn_days):
                self.status = "expiring_soon"
            else:
                self.status = "ok"
        elif not self.verified:
            self.status = "invalid"
        return self.status

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_cn": self.subject_cn,
            "subject_o": self.subject_o,
            "subject_dn": self.subject_dn,
            "issuer_cn": self.issuer_cn,
            "issuer_o": self.issuer_o,
            "issuer_dn": self.issuer_dn,
            "sans": list(self.sans),
            "serial_number": self.serial_number,
            "version": self.version,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "days_remaining": self.days_remaining,
            "status": self.status,
            "protocol_version": self.protocol_version,
            "cipher_suite": self.cipher_suite,
            "cipher_bits": self.cipher_bits,
            "sha256_fingerprint": self.sha256_fingerprint,
            "signature_algorithm": self.signature_algorithm,
            "verified": self.verified,
            "verification_error": self.verification_error,
            "is_self_signed": self.is_self_signed,
            "handshake_ms": round(self.handshake_ms, 3) if self.handshake_ms is not None else None,
        }


@dataclass(slots=True)
class DnsProbeResult:
    """Result of an asynchronous DNS resolution check."""

    query_name: str
    record_type: str = "A"
    resolver: str = "system"
    rcode: int = 0
    rcode_name: str = "NOERROR"
    authoritative: bool = False
    truncated: bool = False
    answers: list[dict[str, Any]] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    resolution_ms: float = 0.0
    matched_expected: bool = True
    error: str | None = None

    @property
    def success(self) -> bool:
        return self.error is None and self.rcode == 0 and self.matched_expected and bool(self.answers)

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_name": self.query_name,
            "record_type": self.record_type,
            "resolver": self.resolver,
            "rcode": self.rcode,
            "rcode_name": self.rcode_name,
            "authoritative": self.authoritative,
            "truncated": self.truncated,
            "answers": list(self.answers),
            "resolved_ips": list(self.resolved_ips),
            "resolution_ms": round(self.resolution_ms, 3),
            "matched_expected": self.matched_expected,
            "error": self.error,
        }


@dataclass(slots=True)
class TcpProbeResult:
    """Result of an asynchronous TCP connect/banner or UDP probe."""

    host: str
    port: int
    protocol: str = "tcp"
    connected: bool = False
    connect_ms: float = 0.0
    rtt_ms: float = 0.0
    banner: str | None = None
    banner_matched: bool = True
    bytes_sent: int = 0
    bytes_received: int = 0
    resolved_ip: str | None = None
    error: str | None = None

    @property
    def success(self) -> bool:
        return self.connected and self.banner_matched and self.error is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "connected": self.connected,
            "connect_ms": round(self.connect_ms, 3),
            "rtt_ms": round(self.rtt_ms, 3),
            "banner": self.banner,
            "banner_matched": self.banner_matched,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "resolved_ip": self.resolved_ip,
            "error": self.error,
        }


@dataclass(slots=True)
class SyntheticCheckSpec:
    """Normalized specification for executing a synthetic monitoring probe."""

    probe_id: str
    name: str
    probe_type: str = "https"
    target: str = ""
    host: str = ""
    port: int | None = None
    url: str | None = None
    org_id: str = "default"
    device_id: str | None = None
    location: str = "default"
    http_method: str = "GET"
    http_headers: dict[str, str] = field(default_factory=dict)
    http_body: str | None = None
    timeout_seconds: float = 10.0
    follow_redirects: bool = True
    max_redirects: int = 10
    expected_status_codes: list[int] = field(default_factory=lambda: [200])
    expected_headers: dict[str, str] = field(default_factory=dict)
    expected_body_substring: str | None = None
    expected_body_regex: str | None = None
    expected_json_path: dict[str, Any] = field(default_factory=dict)
    tls_verify: bool = True
    tls_warn_days: int = 14
    dns_record_type: str = "A"
    dns_server: str | None = None
    expected_dns_answer: str | None = None
    tcp_send_payload: str | None = None
    tcp_expect_banner_regex: str | None = None
    tcp_read_bytes: int = 1024
    udp_payload: str | None = None
    udp_expect_response: bool = False
    latency_warn_ms: float | None = 500.0
    latency_crit_ms: float | None = 2000.0
    simulate: bool | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.probe_type = (self.probe_type or "https").strip().lower()
        if self.probe_type not in VALID_SYNTHETIC_TYPES:
            raise ValidationError(
                f"Unsupported synthetic probe_type {self.probe_type!r}; "
                f"expected one of {sorted(VALID_SYNTHETIC_TYPES)}"
            )
        self.http_method = (self.http_method or "GET").strip().upper()
        self.dns_record_type = (self.dns_record_type or "A").strip().upper()
        if self.timeout_seconds <= 0:
            self.timeout_seconds = 10.0

        # Infer URL / host / port coherently
        raw_target = (self.target or self.url or self.host or "").strip()
        if self.probe_type in {"http", "https"}:
            if raw_target and "://" not in raw_target:
                raw_target = f"{self.probe_type}://{raw_target}"
            if not self.url and raw_target:
                self.url = raw_target
            if self.url:
                parsed = urlparse(self.url)
                if not self.host and parsed.hostname:
                    self.host = parsed.hostname
                if self.port is None:
                    self.port = parsed.port or DEFAULT_SYNTHETIC_PORTS.get(
                        parsed.scheme.lower(), 443
                    )
                if not self.target:
                    self.target = self.url
        else:
            if "://" in raw_target:
                parsed = urlparse(raw_target)
                if not self.host and parsed.hostname:
                    self.host = parsed.hostname
                if self.port is None and parsed.port:
                    self.port = parsed.port
            elif ":" in raw_target and not _is_ipv6_literal(raw_target):
                # host:port shorthand
                host_part, _, port_part = raw_target.rpartition(":")
                if not self.host:
                    self.host = host_part
                if self.port is None and port_part.isdigit():
                    self.port = int(port_part)
            elif raw_target and not self.host:
                self.host = raw_target

            if self.port is None:
                self.port = DEFAULT_SYNTHETIC_PORTS.get(self.probe_type)
            if not self.target:
                self.target = self.host

    @property
    def effective_port(self) -> int:
        if self.port is not None:
            return self.port
        return DEFAULT_SYNTHETIC_PORTS.get(self.probe_type, 443)

    @classmethod
    def from_target_spec(cls, target: TargetSpec) -> SyntheticCheckSpec:
        """Build a :class:`SyntheticCheckSpec` from a generic :class:`TargetSpec`."""
        meta = target.metadata or {}
        probe_type = str(
            meta.get("probe_type") or target.protocol or "https"
        ).strip().lower()
        if probe_type not in VALID_SYNTHETIC_TYPES:
            probe_type = "https" if target.port in (None, 443) else "tcp"

        raw_target = str(
            meta.get("target_url_or_host")
            or meta.get("url")
            or meta.get("target")
            or target.host
        ).strip()

        expected_codes_raw = meta.get("expected_status_codes")
        if expected_codes_raw is None and meta.get("expected_status_code") is not None:
            expected_codes = [int(meta["expected_status_code"])]
        elif isinstance(expected_codes_raw, (list, tuple, set)):
            expected_codes = [int(c) for c in expected_codes_raw]
        else:
            expected_codes = [200]

        headers_raw = meta.get("http_headers") or meta.get("headers") or {}
        expected_headers_raw = meta.get("expected_headers") or {}
        json_path_raw = meta.get("expected_json_path") or {}

        return cls(
            probe_id=str(meta.get("probe_id") or target.device_id),
            name=str(meta.get("name") or target.hostname or target.host),
            probe_type=probe_type,
            target=raw_target,
            host=target.host,
            port=target.port,
            url=str(meta["url"]) if meta.get("url") else None,
            org_id=target.org_id,
            device_id=target.device_id,
            location=str(meta.get("location") or "default"),
            http_method=str(meta.get("http_method") or meta.get("method") or "GET"),
            http_headers={str(k): str(v) for k, v in dict(headers_raw).items()},
            http_body=meta.get("http_body"),
            timeout_seconds=float(meta.get("timeout_seconds") or target.timeout_seconds),
            follow_redirects=bool(meta.get("follow_redirects", True)),
            max_redirects=int(meta.get("max_redirects", 10)),
            expected_status_codes=expected_codes,
            expected_headers={str(k): str(v) for k, v in dict(expected_headers_raw).items()},
            expected_body_substring=meta.get("expected_body_substring"),
            expected_body_regex=meta.get("expected_body_regex"),
            expected_json_path=dict(json_path_raw) if isinstance(json_path_raw, Mapping) else {},
            tls_verify=bool(meta.get("tls_verify", True)),
            tls_warn_days=int(meta.get("tls_warn_days") or meta.get("tls_min_days_valid") or 14),
            dns_record_type=str(meta.get("dns_record_type") or "A"),
            dns_server=meta.get("dns_server"),
            expected_dns_answer=meta.get("expected_dns_answer"),
            tcp_send_payload=meta.get("tcp_send_payload"),
            tcp_expect_banner_regex=meta.get("tcp_expect_banner_regex"),
            tcp_read_bytes=int(meta.get("tcp_read_bytes", 1024)),
            udp_payload=meta.get("udp_payload"),
            udp_expect_response=bool(meta.get("udp_expect_response", False)),
            latency_warn_ms=(
                float(meta["latency_warn_ms"]) if meta.get("latency_warn_ms") is not None else 500.0
            ),
            latency_crit_ms=(
                float(meta["latency_crit_ms"]) if meta.get("latency_crit_ms") is not None else 2000.0
            ),
            simulate=target.simulate,
            metadata=dict(meta),
        )

    @classmethod
    def from_probe_config(
        cls,
        config: Any,
        *,
        location: str = "default",
        simulate: bool | None = None,
    ) -> SyntheticCheckSpec:
        """Construct from a ``SyntheticProbeConfig`` ORM row, schema, or dict."""
        getter = config.get if isinstance(config, Mapping) else lambda k, d=None: getattr(config, k, d)
        probe_type = str(getter("probe_type", "https")).lower()
        target_str = str(
            getter("target_url_or_host") or getter("target") or ""
        ).strip()
        exp_code = getter("expected_status_code")
        exp_codes = getter("expected_status_codes")
        if exp_codes is not None:
            codes = [int(c) for c in exp_codes]
        elif exp_code is not None:
            codes = [int(exp_code)]
        else:
            codes = [200]

        headers = getter("headers_json") or getter("http_headers") or {}
        tls_warn = getter("tls_warn_days")
        if tls_warn is None:
            tls_warn = getter("tls_min_days_valid")

        return cls(
            probe_id=str(getter("id") or uuid.uuid4()),
            name=str(getter("name") or target_str),
            probe_type=probe_type,
            target=target_str,
            port=getter("port"),
            org_id=str(getter("org_id") or "default"),
            device_id=getter("device_id"),
            location=location,
            http_method=str(getter("http_method") or "GET"),
            http_headers={str(k): str(v) for k, v in dict(headers).items()},
            http_body=getter("http_body"),
            timeout_seconds=float(getter("timeout_seconds") or 10.0),
            follow_redirects=bool(getter("follow_redirects", True)),
            expected_status_codes=codes,
            expected_body_substring=getter("expected_body_substring"),
            expected_body_regex=getter("expected_body_regex"),
            tls_verify=bool(getter("tls_verify", True)),
            tls_warn_days=int(tls_warn if tls_warn is not None else 14),
            dns_record_type=str(getter("dns_record_type") or "A"),
            dns_server=getter("dns_server"),
            expected_dns_answer=getter("expected_dns_answer"),
            latency_warn_ms=getter("latency_warn_ms") if getter("latency_warn_ms") is not None else 500.0,
            latency_crit_ms=getter("latency_crit_ms") if getter("latency_crit_ms") is not None else 2000.0,
            simulate=simulate,
        )

    def to_target_spec(self) -> TargetSpec:
        """Convert this synthetic check spec into a collector :class:`TargetSpec`."""
        return TargetSpec(
            device_id=self.device_id or self.probe_id,
            host=self.host or self.target,
            org_id=self.org_id,
            hostname=self.name,
            port=self.effective_port,
            device_type="synthetic_endpoint",
            protocol=self.probe_type,
            timeout_seconds=self.timeout_seconds,
            retries=1,
            simulate=self.simulate,
            metadata={
                "probe_id": self.probe_id,
                "name": self.name,
                "probe_type": self.probe_type,
                "target_url_or_host": self.target,
                "url": self.url,
                "location": self.location,
                "http_method": self.http_method,
                "http_headers": dict(self.http_headers),
                "http_body": self.http_body,
                "follow_redirects": self.follow_redirects,
                "max_redirects": self.max_redirects,
                "expected_status_codes": list(self.expected_status_codes),
                "expected_headers": dict(self.expected_headers),
                "expected_body_substring": self.expected_body_substring,
                "expected_body_regex": self.expected_body_regex,
                "expected_json_path": dict(self.expected_json_path),
                "tls_verify": self.tls_verify,
                "tls_warn_days": self.tls_warn_days,
                "dns_record_type": self.dns_record_type,
                "dns_server": self.dns_server,
                "expected_dns_answer": self.expected_dns_answer,
                "tcp_send_payload": self.tcp_send_payload,
                "tcp_expect_banner_regex": self.tcp_expect_banner_regex,
                "tcp_read_bytes": self.tcp_read_bytes,
                "udp_payload": self.udp_payload,
                "udp_expect_response": self.udp_expect_response,
                "latency_warn_ms": self.latency_warn_ms,
                "latency_crit_ms": self.latency_crit_ms,
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "name": self.name,
            "probe_type": self.probe_type,
            "target": self.target,
            "host": self.host,
            "port": self.effective_port,
            "url": self.url,
            "org_id": self.org_id,
            "device_id": self.device_id,
            "location": self.location,
            "http_method": self.http_method,
            "timeout_seconds": self.timeout_seconds,
            "expected_status_codes": list(self.expected_status_codes),
            "tls_verify": self.tls_verify,
            "tls_warn_days": self.tls_warn_days,
            "dns_record_type": self.dns_record_type,
            "latency_warn_ms": self.latency_warn_ms,
            "latency_crit_ms": self.latency_crit_ms,
        }


@dataclass(slots=True)
class SyntheticOutcome:
    """Comprehensive execution outcome for a single synthetic probe check."""

    probe_id: str
    name: str
    probe_type: str
    target: str
    location: str = "default"
    timestamp: datetime = field(default_factory=utcnow)
    success: bool = True
    status: ProbeStatus = ProbeStatus.PASSING
    http_status_code: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_size_bytes: int | None = None
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    timing: HttpTimingBreakdown = field(default_factory=HttpTimingBreakdown)
    tls: TlsCertificateInfo | None = None
    dns: DnsProbeResult | None = None
    tcp: TcpProbeResult | None = None
    resolved_ips: list[str] = field(default_factory=list)
    assertions_passed: bool = True
    assertion_failures: list[str] = field(default_factory=list)
    error_message: str | None = None
    simulated: bool = False

    def to_probe_result_payload(self, *, org_id: str) -> dict[str, Any]:
        """Serialize to a dictionary matching :class:`SyntheticProbeResult` ORM columns."""
        return {
            "org_id": org_id,
            "probe_id": self.probe_id,
            "timestamp": self.timestamp,
            "location": self.location,
            "success": self.success,
            "status_code": self.http_status_code,
            "dns_ms": self.timing.dns_ms,
            "connect_ms": self.timing.connect_ms,
            "tls_ms": self.timing.tls_ms,
            "ttfb_ms": self.timing.ttfb_ms,
            "total_ms": round(self.timing.total_ms, 3),
            "tls_days_remaining": self.tls.days_remaining if self.tls else None,
            "tls_issuer": (self.tls.issuer_cn or self.tls.issuer_o or self.tls.issuer_dn)
            if self.tls
            else None,
            "response_size_bytes": self.response_size_bytes,
            "error_message": self.error_message,
        }

    def to_synthetic_result_dict(self) -> dict[str, Any]:
        """Serialize to a dictionary aligned with :class:`SyntheticResultRead` schema."""
        return {
            "probe_id": self.probe_id,
            "timestamp": self.timestamp.isoformat(),
            "status": self.status.value,
            "success": self.success,
            "http_status_code": self.http_status_code,
            "dns_ms": self.timing.dns_ms,
            "tcp_connect_ms": self.timing.connect_ms,
            "tls_handshake_ms": self.timing.tls_ms,
            "ttfb_ms": self.timing.ttfb_ms,
            "total_ms": round(self.timing.total_ms, 3),
            "response_bytes": self.response_size_bytes,
            "resolved_ips": list(self.resolved_ips),
            "tls_cert_subject": self.tls.subject_cn if self.tls else None,
            "tls_days_remaining": self.tls.days_remaining if self.tls else None,
            "assertions_passed": self.assertions_passed,
            "assertion_failures": list(self.assertion_failures),
            "error_message": self.error_message,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "name": self.name,
            "probe_type": self.probe_type,
            "target": self.target,
            "location": self.location,
            "timestamp": self.timestamp.isoformat(),
            "success": self.success,
            "status": self.status.value,
            "http_status_code": self.http_status_code,
            "response_headers": dict(self.response_headers),
            "response_size_bytes": self.response_size_bytes,
            "redirect_chain": list(self.redirect_chain),
            "timing": self.timing.to_dict(),
            "tls": self.tls.to_dict() if self.tls else None,
            "dns": self.dns.to_dict() if self.dns else None,
            "tcp": self.tcp.to_dict() if self.tcp else None,
            "resolved_ips": list(self.resolved_ips),
            "assertions_passed": self.assertions_passed,
            "assertion_failures": list(self.assertion_failures),
            "error_message": self.error_message,
            "simulated": self.simulated,
        }


# ---------------------------------------------------------------------------
# Helpers: IP check, JSON-Path evaluator, ASN.1 DER X.509 parser
# ---------------------------------------------------------------------------


def _is_ipv6_literal(value: str) -> bool:
    cleaned = value.strip().strip("[]")
    try:
        ipaddress.IPv6Address(cleaned)
        return True
    except ValueError:
        return False


def evaluate_json_path(payload: Any, path: str) -> tuple[bool, Any]:
    """Evaluate a lightweight JSON-path expression (e.g. ``$.data.items[0].ok``).

    Returns ``(found, value)``. Supports leading ``$.`` or ``$`` and dotted
    keys with zero-indexed array subscripts ``[N]``.
    """
    if not path:
        return True, payload
    expr = path.strip()
    if expr.startswith("$."):
        expr = expr[2:]
    elif expr.startswith("$"):
        expr = expr[1:]
    if not expr:
        return True, payload

    current: Any = payload
    for raw_part in expr.split("."):
        if not raw_part:
            continue
        tokens = _JSON_SEGMENT_RE.findall(raw_part)
        if not tokens:
            return False, None
        for key_name, idx_str in tokens:
            if key_name:
                if isinstance(current, Mapping) and key_name in current:
                    current = current[key_name]
                else:
                    return False, None
            elif idx_str:
                idx = int(idx_str)
                if isinstance(current, Sequence) and not isinstance(current, (str, bytes)) and 0 <= idx < len(current):
                    current = current[idx]
                else:
                    return False, None
    return True, current


def _read_der_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read a single ASN.1 DER Tag-Length-Value element starting at ``offset``."""
    if offset >= len(buf):
        raise ValueError("Unexpected end of ASN.1 DER stream")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise ValueError("Truncated ASN.1 DER length")
    first_len = buf[offset]
    offset += 1
    if first_len & 0x80 == 0:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(buf):
            raise ValueError("Invalid ASN.1 DER indefinite or truncated length")
        length = int.from_bytes(buf[offset : offset + num_octets], "big")
        offset += num_octets
    end = offset + length
    if end > len(buf):
        raise ValueError("ASN.1 DER value exceeds buffer length")
    return tag, buf[offset:end], end


def _iter_der_elements(buf: bytes) -> list[tuple[int, bytes]]:
    """Decode all contiguous TLV elements in a DER container."""
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(buf):
        tag, val, pos = _read_der_tlv(buf, pos)
        items.append((tag, val))
    return items


def _decode_der_oid(raw: bytes) -> str:
    """Decode a DER-encoded OBJECT IDENTIFIER (tag 0x06) to dotted notation."""
    if not raw:
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40]
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _decode_der_time(tag: int, raw: bytes) -> datetime | None:
    """Decode ASN.1 UTCTime (0x17) or GeneralizedTime (0x18) into UTC datetime."""
    text = raw.decode("ascii", errors="ignore").strip()
    if not text:
        return None
    if tag == 0x17:
        # YYMMDDHHMMSSZ (RFC 5280: YY >= 50 -> 19YY else 20YY)
        fmt = "%y%m%d%H%M%SZ" if text.endswith("Z") else "%y%m%d%H%M%S"
        dt = datetime.strptime(text[:13] if text.endswith("Z") else text[:12], fmt)
        return dt.replace(tzinfo=timezone.utc)
    if tag == 0x18:
        # YYYYMMDDHHMMSSZ
        core = text.rstrip("Z").split(".")[0]
        dt = datetime.strptime(core[:14], "%Y%m%d%H%M%S")
        return dt.replace(tzinfo=timezone.utc)
    return None


def _decode_der_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:  # BMPString
        return raw.decode("utf-16-be", errors="replace")
    if tag == 0x1C:  # UniversalString
        return raw.decode("utf-32-be", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _parse_der_rdn_name(name_bytes: bytes) -> dict[str, str]:
    """Parse an X.509 Name (SEQUENCE of SET of AttributeTypeAndValue) into a dict."""
    attrs: dict[str, str] = {}
    for set_tag, set_val in _iter_der_elements(name_bytes):
        if set_tag != 0x31:
            continue
        for seq_tag, seq_val in _iter_der_elements(set_val):
            if seq_tag != 0x30:
                continue
            parts = _iter_der_elements(seq_val)
            if len(parts) >= 2 and parts[0][0] == 0x06:
                oid = _decode_der_oid(parts[0][1])
                key = _X509_OID_NAMES.get(oid, oid)
                val = _decode_der_string(parts[1][0], parts[1][1])
                attrs[key] = val
    return attrs


def _format_dn(attrs: Mapping[str, str]) -> str | None:
    if not attrs:
        return None
    return ", ".join(f"{k}={v}" for k, v in attrs.items())


def _parse_der_san_extension(ext_value: bytes) -> list[str]:
    """Parse X.509 SubjectAltName (OID 2.5.29.17) GeneralNames sequence."""
    sans: list[str] = []
    try:
        top_tag, top_val, _ = _read_der_tlv(ext_value, 0)
        if top_tag != 0x30:
            return sans
        for tag, val in _iter_der_elements(top_val):
            # [2] dNSName (0x82), [7] iPAddress (0x87), [6] URI (0x86), [1] rfc822Name (0x81)
            if tag == 0x82:
                sans.append(val.decode("ascii", errors="replace"))
            elif tag == 0x87:
                if len(val) in (4, 16):
                    sans.append(str(ipaddress.ip_address(val)))
            elif tag in (0x86, 0x81):
                sans.append(val.decode("utf-8", errors="replace"))
    except Exception:
        pass
    return sans


def parse_x509_der(der_bytes: bytes) -> TlsCertificateInfo:
    """Parse a DER-encoded X.509 certificate using pure-Python ASN.1 DER decoding."""
    fingerprint = hashlib.sha256(der_bytes).hexdigest()
    info = TlsCertificateInfo(sha256_fingerprint=fingerprint)

    try:
        cert_tag, cert_body, _ = _read_der_tlv(der_bytes, 0)
        if cert_tag != 0x30:
            return info
        cert_parts = _iter_der_elements(cert_body)
        if not cert_parts or cert_parts[0][0] != 0x30:
            return info
        tbs_bytes = cert_parts[0][1]
        tbs_items = _iter_der_elements(tbs_bytes)
        idx = 0

        # Optional [0] EXPLICIT version (default v1 => 0)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0xA0:
            ver_tag, ver_val, _ = _read_der_tlv(tbs_items[idx][1], 0)
            if ver_tag == 0x02 and ver_val:
                info.version = int.from_bytes(ver_val, "big") + 1
            idx += 1
        else:
            info.version = 1

        # serialNumber (INTEGER 0x02)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0x02:
            info.serial_number = tbs_items[idx][1].hex().upper()
            idx += 1

        # signature AlgorithmIdentifier (SEQUENCE 0x30)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0x30:
            alg_parts = _iter_der_elements(tbs_items[idx][1])
            if alg_parts and alg_parts[0][0] == 0x06:
                oid = _decode_der_oid(alg_parts[0][1])
                info.signature_algorithm = _X509_OID_NAMES.get(oid, oid)
            idx += 1

        # issuer Name (SEQUENCE 0x30)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0x30:
            issuer_attrs = _parse_der_rdn_name(tbs_items[idx][1])
            info.issuer_cn = issuer_attrs.get("CN")
            info.issuer_o = issuer_attrs.get("O")
            info.issuer_dn = _format_dn(issuer_attrs)
            idx += 1

        # validity (SEQUENCE of notBefore, notAfter)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0x30:
            val_parts = _iter_der_elements(tbs_items[idx][1])
            if len(val_parts) >= 2:
                info.not_before = _decode_der_time(val_parts[0][0], val_parts[0][1])
                info.not_after = _decode_der_time(val_parts[1][0], val_parts[1][1])
            idx += 1

        # subject Name (SEQUENCE 0x30)
        if idx < len(tbs_items) and tbs_items[idx][0] == 0x30:
            subject_attrs = _parse_der_rdn_name(tbs_items[idx][1])
            info.subject_cn = subject_attrs.get("CN")
            info.subject_o = subject_attrs.get("O")
            info.subject_dn = _format_dn(subject_attrs)
            idx += 1

        # Skip subjectPublicKeyInfo and optional issuerUniqueID / subjectUniqueID; look for [3] extensions
        for tag, val in tbs_items[idx:]:
            if tag == 0xA3:
                ext_seq_tag, ext_seq_val, _ = _read_der_tlv(val, 0)
                if ext_seq_tag == 0x30:
                    for ext_tag, ext_val in _iter_der_elements(ext_seq_val):
                        if ext_tag != 0x30:
                            continue
                        ext_fields = _iter_der_elements(ext_val)
                        if not ext_fields or ext_fields[0][0] != 0x06:
                            continue
                        ext_oid = _decode_der_oid(ext_fields[0][1])
                        if ext_oid == "2.5.29.17":
                            # extnValue is the last OCTET STRING (0x04)
                            for f_tag, f_val in ext_fields[1:]:
                                if f_tag == 0x04:
                                    info.sans = _parse_der_san_extension(f_val)

        if info.subject_dn and info.issuer_dn and info.subject_dn == info.issuer_dn:
            info.is_self_signed = True
    except Exception as exc:
        logger.debug("DER X.509 partial parse notice: %s", exc)

    return info


# ---------------------------------------------------------------------------
# TLS Inspector
# ---------------------------------------------------------------------------


class TlsInspector:
    """Async TLS handshake and X.509 certificate inspector."""

    async def inspect(
        self,
        host: str,
        port: int = 443,
        *,
        server_name: str | None = None,
        timeout_seconds: float = 5.0,
        verify: bool = True,
        warn_days: int = 14,
    ) -> TlsCertificateInfo:
        """Perform an async TLS handshake and extract certificate and cipher telemetry."""
        sni = server_name or host
        # Avoid passing an IP literal as server_hostname if invalid, though Python ssl accepts IPs on modern OpenSSL
        verified = True
        verification_error: str | None = None

        async def _handshake(do_verify: bool) -> tuple[TlsCertificateInfo, float]:
            ctx = ssl.create_default_context()
            if not do_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            start_ns = time.perf_counter_ns()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni),
                timeout=timeout_seconds,
            )
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            try:
                ssl_obj = writer.get_extra_info("ssl_object")
                der_bytes = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
                cert_dict = ssl_obj.getpeercert(binary_form=False) if (ssl_obj and do_verify) else {}
                proto_ver = ssl_obj.version() if ssl_obj else None
                cipher = ssl_obj.cipher() if ssl_obj else None
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

            if der_bytes:
                cert_info = parse_x509_der(der_bytes)
            else:
                cert_info = TlsCertificateInfo()

            # Enrich from verified stdlib dict if available
            if cert_dict:
                if not cert_info.subject_cn:
                    for rdn in cert_dict.get("subject", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                cert_info.subject_cn = v
                if not cert_info.issuer_cn:
                    for rdn in cert_dict.get("issuer", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                cert_info.issuer_cn = v
                if not cert_info.sans and "subjectAltName" in cert_dict:
                    cert_info.sans = [v for _, v in cert_dict["subjectAltName"]]

            cert_info.protocol_version = proto_ver
            if cipher:
                cert_info.cipher_suite = cipher[0]
                cert_info.cipher_bits = cipher[2] if len(cipher) >= 3 else None
            cert_info.handshake_ms = round(elapsed_ms, 3)
            return cert_info, elapsed_ms

        if verify:
            try:
                cert_info, _ = await _handshake(True)
                cert_info.verified = True
                cert_info.evaluate_status(warn_days=warn_days)
                return cert_info
            except ssl.SSLCertVerificationError as exc:
                verified = False
                verification_error = str(exc)
            except ssl.SSLError as exc:
                verified = False
                verification_error = str(exc)

        # Fallback to unverified handshake to still retrieve cert details (or when verify=False)
        cert_info, _ = await _handshake(False)
        cert_info.verified = verified if verify else True
        cert_info.verification_error = verification_error
        cert_info.evaluate_status(warn_days=warn_days)
        if not cert_info.verified and cert_info.status == "ok":
            cert_info.status = "invalid"
        return cert_info


# ---------------------------------------------------------------------------
# DNS Prober (RFC 1035 async UDP/TCP + stdlib fallback)
# ---------------------------------------------------------------------------


def _encode_dns_name(qname: str) -> bytes:
    cleaned = qname.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    parts = [p.encode("ascii") for p in cleaned.split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with RFC 1035 message compression support."""
    labels: list[str] = []
    jumped = False
    original_next = offset
    visited: set[int] = set()

    while offset < len(packet):
        if offset in visited:
            raise ValueError("DNS compression pointer loop detected")
        visited.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                original_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                original_next = offset + 2
            offset = ptr
            jumped = True
        else:
            offset += 1
            end = offset + length
            if end > len(packet):
                raise ValueError("Truncated DNS label")
            labels.append(packet[offset:end].decode("utf-8", errors="replace"))
            offset = end

    return ".".join(labels), original_next


def build_dns_query(
    qname: str,
    record_type: str = "A",
    *,
    tx_id: int | None = None,
) -> tuple[int, bytes]:
    """Build an RFC 1035 DNS query packet with RD=1."""
    tid = tx_id if tx_id is not None else random.randint(1, 65535)
    qtype = DNS_RECORD_TYPES.get(record_type.upper(), 1)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    return tid, header + question


def parse_dns_response(packet: bytes, *, expected_tx_id: int | None = None) -> dict[str, Any]:
    """Parse an RFC 1035 DNS wire response into structured RRs."""
    if len(packet) < 12:
        raise ValueError("DNS response packet shorter than 12-byte header")
    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_tx_id is not None and tid != expected_tx_id:
        raise ValueError(f"DNS transaction ID mismatch: expected {expected_tx_id}, got {tid}")

    aa = bool(flags & 0x0400)
    tc = bool(flags & 0x0200)
    rcode = flags & 0x000F

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        offset += 4  # QTYPE + QCLASS

    answers: list[dict[str, Any]] = []
    resolved_ips: list[str] = []

    for _ in range(ancount):
        if offset >= len(packet):
            break
        name, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_start = offset
        rdata_end = min(len(packet), offset + rdlength)
        rdata = packet[rdata_start:rdata_end]
        offset = rdata_end

        type_name = DNS_TYPE_NAMES.get(rtype, f"TYPE{rtype}")
        value: Any
        if rtype == 1 and len(rdata) == 4:  # A
            value = str(ipaddress.IPv4Address(rdata))
            resolved_ips.append(value)
        elif rtype == 28 and len(rdata) == 16:  # AAAA
            value = str(ipaddress.IPv6Address(rdata))
            resolved_ips.append(value)
        elif rtype in (2, 5, 12):  # NS, CNAME, PTR
            value, _ = _decode_dns_name(packet, rdata_start)
        elif rtype == 15 and len(rdata) >= 3:  # MX
            pref = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = _decode_dns_name(packet, rdata_start + 2)
            value = f"{pref} {exchange}"
        elif rtype == 16:  # TXT
            texts: list[str] = []
            pos = 0
            while pos < len(rdata):
                tlen = rdata[pos]
                pos += 1
                texts.append(rdata[pos : pos + tlen].decode("utf-8", errors="replace"))
                pos += tlen
            value = "".join(texts)
        elif rtype == 33 and len(rdata) >= 7:  # SRV
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            target_host, _ = _decode_dns_name(packet, rdata_start + 6)
            value = f"{prio} {weight} {port} {target_host}"
        elif rtype == 6:  # SOA
            mname, p2 = _decode_dns_name(packet, rdata_start)
            rname, _ = _decode_dns_name(packet, p2)
            value = f"{mname} {rname}"
        else:
            value = rdata.hex()

        answers.append(
            {
                "name": name,
                "type": type_name,
                "ttl": ttl,
                "value": value,
            }
        )

    return {
        "rcode": rcode,
        "rcode_name": DNS_RCODE_NAMES.get(rcode, f"RCODE_{rcode}"),
        "authoritative": aa,
        "truncated": tc,
        "answers": answers,
        "resolved_ips": resolved_ips,
    }


class _DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)


class DnsProber:
    """Async DNS resolution prober using RFC 1035 UDP/TCP or system resolver."""

    async def probe(
        self,
        query_name: str,
        *,
        record_type: str = "A",
        dns_server: str | None = None,
        port: int = 53,
        timeout_seconds: float = 5.0,
        expected_answer: str | None = None,
    ) -> DnsProbeResult:
        """Resolve ``query_name`` and inspect response timing, RCODE, and answers."""
        rtype = (record_type or "A").strip().upper()
        resolver_label = dns_server or "system"
        start_ns = time.perf_counter_ns()

        try:
            if dns_server:
                parsed = await self._query_wire(
                    query_name,
                    rtype,
                    dns_server=dns_server,
                    port=port,
                    timeout_seconds=timeout_seconds,
                )
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                answers = parsed["answers"]
                resolved_ips = parsed["resolved_ips"]
                matched = self._match_expected(answers, expected_answer)
                err_msg: str | None = None
                if parsed["rcode"] != 0:
                    err_msg = f"DNS query returned {parsed['rcode_name']} (rcode={parsed['rcode']})"
                elif not answers:
                    err_msg = f"No {rtype} records returned for {query_name}"
                elif not matched:
                    err_msg = f"Expected DNS answer {expected_answer!r} not in {[a['value'] for a in answers]}"

                return DnsProbeResult(
                    query_name=query_name,
                    record_type=rtype,
                    resolver=f"{dns_server}:{port}",
                    rcode=parsed["rcode"],
                    rcode_name=parsed["rcode_name"],
                    authoritative=parsed["authoritative"],
                    truncated=parsed["truncated"],
                    answers=answers,
                    resolved_ips=resolved_ips,
                    resolution_ms=round(elapsed_ms, 3),
                    matched_expected=matched,
                    error=err_msg,
                )

            # System resolver via asyncio loop.getaddrinfo (A / AAAA)
            family = socket.AF_INET if rtype == "A" else (socket.AF_INET6 if rtype == "AAAA" else 0)
            loop = asyncio.get_running_loop()
            addr_infos = await asyncio.wait_for(
                loop.getaddrinfo(query_name, None, family=family, type=socket.SOCK_STREAM),
                timeout=timeout_seconds,
            )
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            seen_ips: list[str] = []
            answers = []
            for fam, _socktype, _proto, _canon, sockaddr in addr_infos:
                ip_val = str(sockaddr[0])
                if ip_val not in seen_ips:
                    seen_ips.append(ip_val)
                    answers.append(
                        {
                            "name": query_name,
                            "type": "AAAA" if fam == socket.AF_INET6 else "A",
                            "ttl": None,
                            "value": ip_val,
                        }
                    )
            matched = self._match_expected(answers, expected_answer)
            err_msg = None
            if not answers:
                err_msg = f"No DNS addresses resolved for {query_name}"
            elif not matched:
                err_msg = f"Expected DNS answer {expected_answer!r} not in {seen_ips}"

            return DnsProbeResult(
                query_name=query_name,
                record_type=rtype,
                resolver=resolver_label,
                rcode=0 if answers else 3,
                rcode_name="NOERROR" if answers else "NXDOMAIN",
                answers=answers,
                resolved_ips=seen_ips,
                resolution_ms=round(elapsed_ms, 3),
                matched_expected=matched,
                error=err_msg,
            )
        except asyncio.TimeoutError:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return DnsProbeResult(
                query_name=query_name,
                record_type=rtype,
                resolver=resolver_label,
                rcode=2,
                rcode_name="TIMEOUT",
                resolution_ms=round(elapsed_ms, 3),
                matched_expected=False,
                error=f"DNS resolution timed out after {timeout_seconds:.1f}s",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return DnsProbeResult(
                query_name=query_name,
                record_type=rtype,
                resolver=resolver_label,
                rcode=2,
                rcode_name="SERVFAIL",
                resolution_ms=round(elapsed_ms, 3),
                matched_expected=False,
                error=str(exc) or type(exc).__name__,
            )

    async def _query_wire(
        self,
        query_name: str,
        rtype: str,
        *,
        dns_server: str,
        port: int,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        tid, packet = build_dns_query(query_name, rtype)
        loop = asyncio.get_running_loop()
        resp_fut: asyncio.Future[bytes] = loop.create_future()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DnsUdpProtocol(resp_fut),
            remote_addr=(dns_server, port),
        )
        try:
            transport.sendto(packet)
            raw_resp = await asyncio.wait_for(resp_fut, timeout=timeout_seconds)
        finally:
            transport.close()

        parsed = parse_dns_response(raw_resp, expected_tx_id=tid)
        if parsed["truncated"]:
            # Fallback to TCP when TC=1
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(dns_server, port),
                timeout=timeout_seconds,
            )
            try:
                writer.write(struct.pack("!H", len(packet)) + packet)
                await writer.drain()
                len_hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_seconds)
                msg_len = struct.unpack("!H", len_hdr)[0]
                tcp_resp = await asyncio.wait_for(reader.readexactly(msg_len), timeout=timeout_seconds)
                parsed = parse_dns_response(tcp_resp, expected_tx_id=tid)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        return parsed

    @staticmethod
    def _match_expected(answers: Sequence[Mapping[str, Any]], expected: str | None) -> bool:
        if not expected:
            return True
        target = expected.strip().lower()
        return any(target in str(ans.get("value", "")).lower() for ans in answers)


# ---------------------------------------------------------------------------
# TCP / UDP Prober
# ---------------------------------------------------------------------------


class _UdpProbeProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)


class TcpUdpProber:
    """Async TCP connect/banner prober and UDP datagram probe helper."""

    async def probe_tcp(
        self,
        host: str,
        port: int,
        *,
        timeout_seconds: float = 5.0,
        send_payload: str | None = None,
        expect_banner_regex: str | None = None,
        read_bytes: int = 1024,
    ) -> TcpProbeResult:
        """Measure TCP connect time and optionally send payload / grab banner."""
        start_ns = time.perf_counter_ns()
        bytes_sent = 0
        bytes_received = 0
        banner: str | None = None
        banner_matched = True
        resolved_ip: str | None = None

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout_seconds,
            )
            connect_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            try:
                peer = writer.get_extra_info("peername")
                if peer and isinstance(peer, tuple):
                    resolved_ip = str(peer[0])

                if send_payload is not None:
                    raw_out = send_payload.encode("utf-8")
                    writer.write(raw_out)
                    await writer.drain()
                    bytes_sent = len(raw_out)

                if send_payload is not None or expect_banner_regex is not None:
                    read_timeout = min(timeout_seconds, 2.0)
                    try:
                        chunk = await asyncio.wait_for(reader.read(max(1, read_bytes)), timeout=read_timeout)
                        if chunk:
                            bytes_received = len(chunk)
                            banner = chunk.decode("utf-8", errors="replace").strip()
                    except asyncio.TimeoutError:
                        banner = None

                if expect_banner_regex:
                    if not banner or re.search(expect_banner_regex, banner) is None:
                        banner_matched = False
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

            rtt_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            err = (
                f"Banner did not match pattern {expect_banner_regex!r}"
                if not banner_matched
                else None
            )
            return TcpProbeResult(
                host=host,
                port=port,
                protocol="tcp",
                connected=True,
                connect_ms=round(connect_ms, 3),
                rtt_ms=round(rtt_ms, 3),
                banner=banner,
                banner_matched=banner_matched,
                bytes_sent=bytes_sent,
                bytes_received=bytes_received,
                resolved_ip=resolved_ip,
                error=err,
            )
        except asyncio.TimeoutError:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return TcpProbeResult(
                host=host,
                port=port,
                protocol="tcp",
                connected=False,
                connect_ms=round(elapsed_ms, 3),
                rtt_ms=round(elapsed_ms, 3),
                banner_matched=False if expect_banner_regex else True,
                error=f"TCP connect timed out after {timeout_seconds:.1f}s",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return TcpProbeResult(
                host=host,
                port=port,
                protocol="tcp",
                connected=False,
                connect_ms=round(elapsed_ms, 3),
                rtt_ms=round(elapsed_ms, 3),
                banner_matched=False if expect_banner_regex else True,
                error=str(exc) or type(exc).__name__,
            )

    async def probe_udp(
        self,
        host: str,
        port: int,
        *,
        payload: bytes | str | None = None,
        timeout_seconds: float = 3.0,
        expect_response: bool = False,
    ) -> TcpProbeResult:
        """Send a UDP datagram and optionally wait for a response or ICMP unreachable."""
        out_bytes = (
            payload.encode("utf-8")
            if isinstance(payload, str)
            else (payload if payload is not None else b"\x00")
        )
        loop = asyncio.get_running_loop()
        start_ns = time.perf_counter_ns()
        resp_fut: asyncio.Future[bytes] = loop.create_future()

        try:
            transport, _ = await asyncio.wait_for(
                loop.create_datagram_endpoint(
                    lambda: _UdpProbeProtocol(resp_fut),
                    remote_addr=(host, port),
                ),
                timeout=timeout_seconds,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return TcpProbeResult(
                host=host,
                port=port,
                protocol="udp",
                connected=False,
                connect_ms=round(elapsed_ms, 3),
                rtt_ms=round(elapsed_ms, 3),
                error=str(exc) or type(exc).__name__,
            )

        connect_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        try:
            transport.sendto(out_bytes)
            wait_window = timeout_seconds if expect_response else min(0.25, timeout_seconds)
            try:
                data = await asyncio.wait_for(resp_fut, timeout=wait_window)
                rtt_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return TcpProbeResult(
                    host=host,
                    port=port,
                    protocol="udp",
                    connected=True,
                    connect_ms=round(connect_ms, 3),
                    rtt_ms=round(rtt_ms, 3),
                    banner=data.decode("utf-8", errors="replace").strip(),
                    banner_matched=True,
                    bytes_sent=len(out_bytes),
                    bytes_received=len(data),
                )
            except asyncio.TimeoutError:
                rtt_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                if expect_response:
                    return TcpProbeResult(
                        host=host,
                        port=port,
                        protocol="udp",
                        connected=False,
                        connect_ms=round(connect_ms, 3),
                        rtt_ms=round(rtt_ms, 3),
                        bytes_sent=len(out_bytes),
                        error=f"No UDP response received within {timeout_seconds:.1f}s",
                    )
                # UDP is connectionless: no ICMP Port Unreachable within wait_window implies open|filtered
                return TcpProbeResult(
                    host=host,
                    port=port,
                    protocol="udp",
                    connected=True,
                    connect_ms=round(connect_ms, 3),
                    rtt_ms=round(rtt_ms, 3),
                    bytes_sent=len(out_bytes),
                    bytes_received=0,
                )
            except Exception as exc:
                rtt_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return TcpProbeResult(
                    host=host,
                    port=port,
                    protocol="udp",
                    connected=False,
                    connect_ms=round(connect_ms, 3),
                    rtt_ms=round(rtt_ms, 3),
                    bytes_sent=len(out_bytes),
                    error=str(exc) or type(exc).__name__,
                )
        finally:
            transport.close()


# ---------------------------------------------------------------------------
# HTTP / HTTPS Prober
# ---------------------------------------------------------------------------


class HttpProber:
    """Async HTTP/HTTPS synthetic prober with phased timing, assertions, and redirect capture."""

    def __init__(
        self,
        *,
        dns_prober: DnsProber | None = None,
        tls_inspector: TlsInspector | None = None,
        tcp_prober: TcpUdpProber | None = None,
    ) -> None:
        self.dns_prober = dns_prober or DnsProber()
        self.tls_inspector = tls_inspector or TlsInspector()
        self.tcp_prober = tcp_prober or TcpUdpProber()

    async def probe(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        """Execute an HTTP/HTTPS synthetic check with phase timings and assertions."""
        target_url = spec.url or spec.target
        parsed = urlparse(target_url)
        host = parsed.hostname or spec.host
        scheme = (parsed.scheme or spec.probe_type or "https").lower()
        port = parsed.port or (443 if scheme == "https" else 80)

        assertion_failures: list[str] = []
        redirect_chain: list[dict[str, Any]] = []
        resolved_ips: list[str] = []
        tls_info: TlsCertificateInfo | None = None

        # Phase 1: DNS resolution timing (if host is not already an IP literal)
        dns_ms: float | None = None
        if host:
            try:
                ipaddress.ip_address(host)
                resolved_ips = [host]
                dns_ms = 0.0
            except ValueError:
                dns_res = await self.dns_prober.probe(
                    host,
                    record_type="A",
                    timeout_seconds=min(spec.timeout_seconds, 3.0),
                )
                dns_ms = dns_res.resolution_ms
                resolved_ips = list(dns_res.resolved_ips)

        # Phase 2: Optional TCP + TLS phase breakdown for HTTPS
        connect_ms: float | None = None
        tls_ms: float | None = None
        if host and scheme == "https":
            try:
                tcp_res = await self.tcp_prober.probe_tcp(
                    resolved_ips[0] if resolved_ips else host,
                    port,
                    timeout_seconds=min(spec.timeout_seconds, 4.0),
                )
                if tcp_res.connected:
                    connect_ms = tcp_res.connect_ms
                tls_info = await self.tls_inspector.inspect(
                    host,
                    port,
                    server_name=host,
                    timeout_seconds=min(spec.timeout_seconds, 4.0),
                    verify=spec.tls_verify,
                    warn_days=spec.tls_warn_days,
                )
                if tls_info.handshake_ms is not None and connect_ms is not None:
                    tls_ms = round(max(0.1, tls_info.handshake_ms - connect_ms), 3)
                else:
                    tls_ms = tls_info.handshake_ms
            except Exception as exc:
                logger.debug("TLS pre-inspection warning for %s: %s", target_url, exc)

        # Phase 3: Full httpx HTTP transaction with request/response timing hooks
        headers = {"User-Agent": "NetPulse-Synthetic/2.0", **spec.http_headers}
        req_start_ns = 0
        ttfb_ns = 0

        async def _on_request(_request: httpx.Request) -> None:
            nonlocal req_start_ns
            req_start_ns = time.perf_counter_ns()

        async def _on_response(response: httpx.Response) -> None:
            nonlocal ttfb_ns
            ttfb_ns = time.perf_counter_ns()

        total_start_ns = time.perf_counter_ns()
        try:
            async with httpx.AsyncClient(
                verify=spec.tls_verify,
                follow_redirects=spec.follow_redirects,
                max_redirects=spec.max_redirects,
                timeout=httpx.Timeout(spec.timeout_seconds),
                event_hooks={"request": [_on_request], "response": [_on_response]},
            ) as client:
                req_kwargs: dict[str, Any] = {"headers": headers}
                if spec.http_body is not None and spec.http_method in {"POST", "PUT", "PATCH"}:
                    req_kwargs["content"] = spec.http_body.encode("utf-8")
                response = await client.request(spec.http_method, target_url, **req_kwargs)

            total_end_ns = time.perf_counter_ns()
            http_elapsed_ms = (total_end_ns - (req_start_ns or total_start_ns)) / 1_000_000.0
            if ttfb_ns and req_start_ns and ttfb_ns >= req_start_ns:
                ttfb_ms = (ttfb_ns - req_start_ns) / 1_000_000.0
            else:
                ttfb_ms = http_elapsed_ms * 0.75
            download_ms = max(0.0, http_elapsed_ms - ttfb_ms)
            total_ms = (
                (dns_ms or 0.0) + (connect_ms or 0.0) + (tls_ms or 0.0) + http_elapsed_ms
                if scheme == "https" and connect_ms is not None
                else http_elapsed_ms + (dns_ms or 0.0)
            )
            if connect_ms is None:
                connect_ms = round(ttfb_ms * 0.25, 3)

            for hop in response.history:
                redirect_chain.append(
                    {
                        "url": str(hop.url),
                        "status_code": hop.status_code,
                        "location": hop.headers.get("location"),
                    }
                )
            if redirect_chain:
                redirect_chain.append(
                    {
                        "url": str(response.url),
                        "status_code": response.status_code,
                        "location": None,
                    }
                )

            body_text = response.text
            body_bytes = len(response.content)
            resp_headers = {k.lower(): v for k, v in response.headers.items()}

            # Evaluate all configured assertions
            assertion_failures.extend(
                self._evaluate_assertions(
                    spec,
                    status_code=response.status_code,
                    headers=resp_headers,
                    body=body_text,
                    tls_info=tls_info,
                )
            )

            assertions_passed = len(assertion_failures) == 0
            timing = HttpTimingBreakdown(
                dns_ms=round(dns_ms, 3) if dns_ms is not None else None,
                connect_ms=round(connect_ms, 3) if connect_ms is not None else None,
                tls_ms=round(tls_ms, 3) if tls_ms is not None else None,
                ttfb_ms=round(ttfb_ms, 3),
                download_ms=round(download_ms, 3),
                total_ms=round(total_ms, 3),
            )

            status = _classify_probe_status(
                success=assertions_passed,
                timed_out=False,
                total_ms=timing.total_ms,
                warn_ms=spec.latency_warn_ms,
                crit_ms=spec.latency_crit_ms,
                tls_info=tls_info,
            )

            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=target_url,
                location=spec.location,
                success=assertions_passed,
                status=status,
                http_status_code=response.status_code,
                response_headers=resp_headers,
                response_size_bytes=body_bytes,
                redirect_chain=redirect_chain,
                timing=timing,
                tls=tls_info,
                resolved_ips=resolved_ips,
                assertions_passed=assertions_passed,
                assertion_failures=assertion_failures,
                error_message="; ".join(assertion_failures) if assertion_failures else None,
                simulated=False,
            )
        except httpx.TimeoutException as exc:
            elapsed_ms = (time.perf_counter_ns() - total_start_ns) / 1_000_000.0
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=target_url,
                location=spec.location,
                success=False,
                status=ProbeStatus.TIMEOUT,
                timing=HttpTimingBreakdown(
                    dns_ms=dns_ms,
                    connect_ms=connect_ms,
                    tls_ms=tls_ms,
                    total_ms=round(elapsed_ms, 3),
                ),
                tls=tls_info,
                resolved_ips=resolved_ips,
                assertions_passed=False,
                assertion_failures=[f"HTTP timeout after {spec.timeout_seconds:.1f}s"],
                error_message=str(exc) or f"HTTP timeout after {spec.timeout_seconds:.1f}s",
                simulated=False,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter_ns() - total_start_ns) / 1_000_000.0
            err = str(exc) or type(exc).__name__
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=target_url,
                location=spec.location,
                success=False,
                status=ProbeStatus.FAILING,
                timing=HttpTimingBreakdown(
                    dns_ms=dns_ms,
                    connect_ms=connect_ms,
                    tls_ms=tls_ms,
                    total_ms=round(elapsed_ms, 3),
                ),
                tls=tls_info,
                resolved_ips=resolved_ips,
                assertions_passed=False,
                assertion_failures=[err],
                error_message=err,
                simulated=False,
            )

    @staticmethod
    def _evaluate_assertions(
        spec: SyntheticCheckSpec,
        *,
        status_code: int,
        headers: Mapping[str, str],
        body: str,
        tls_info: TlsCertificateInfo | None,
    ) -> list[str]:
        failures: list[str] = []

        if spec.expected_status_codes and status_code not in spec.expected_status_codes:
            failures.append(
                f"Status code {status_code} not in expected {spec.expected_status_codes}"
            )

        for hdr_name, expected_val in spec.expected_headers.items():
            actual = headers.get(hdr_name.lower())
            if actual is None:
                failures.append(f"Missing expected response header {hdr_name!r}")
            elif expected_val.startswith("re:"):
                pattern = expected_val[3:]
                if re.search(pattern, actual) is None:
                    failures.append(
                        f"Header {hdr_name!r} value {actual!r} did not match regex {pattern!r}"
                    )
            elif expected_val.lower() not in actual.lower():
                failures.append(
                    f"Header {hdr_name!r} value {actual!r} missing expected {expected_val!r}"
                )

        if spec.expected_body_substring and spec.expected_body_substring not in body:
            failures.append(
                f"Response body missing expected substring {spec.expected_body_substring!r}"
            )

        if spec.expected_body_regex and re.search(spec.expected_body_regex, body) is None:
            failures.append(
                f"Response body did not match regex {spec.expected_body_regex!r}"
            )

        if spec.expected_json_path:
            try:
                parsed_json = json.loads(body)
            except ValueError as exc:
                failures.append(f"Response body is not valid JSON for JSON-path assertions: {exc}")
            else:
                for path_expr, expected_val in spec.expected_json_path.items():
                    found, actual_val = evaluate_json_path(parsed_json, path_expr)
                    if not found:
                        failures.append(f"JSON path {path_expr!r} not found in response")
                    elif expected_val != "__exists__" and actual_val != expected_val:
                        failures.append(
                            f"JSON path {path_expr!r} expected {expected_val!r}, got {actual_val!r}"
                        )

        if tls_info is not None and spec.tls_verify:
            if not tls_info.verified:
                failures.append(
                    f"TLS verification failed: {tls_info.verification_error or 'untrusted certificate'}"
                )
            elif tls_info.is_expired:
                failures.append("TLS certificate is expired")

        return failures


def _classify_probe_status(
    *,
    success: bool,
    timed_out: bool,
    total_ms: float,
    warn_ms: float | None,
    crit_ms: float | None,
    tls_info: TlsCertificateInfo | None = None,
) -> ProbeStatus:
    if timed_out:
        return ProbeStatus.TIMEOUT
    if not success:
        return ProbeStatus.FAILING
    if crit_ms is not None and total_ms >= crit_ms:
        return ProbeStatus.DEGRADED
    if warn_ms is not None and total_ms >= warn_ms:
        return ProbeStatus.DEGRADED
    if tls_info is not None and tls_info.is_expiring_soon:
        return ProbeStatus.DEGRADED
    return ProbeStatus.PASSING


# ---------------------------------------------------------------------------
# SyntheticCollector (BaseCollector implementation)
# ---------------------------------------------------------------------------


class SyntheticCollector(BaseCollector):
    """Active synthetic probe collector for HTTP/HTTPS, TLS, DNS, TCP, and UDP checks.

    Supports both real asynchronous network probing and deterministic simulation
    for Vercel serverless / offline demo execution.
    """

    name = "synthetic"
    protocol = "synthetic"
    description = "Active HTTP/HTTPS, TLS certificate, DNS, TCP, and UDP synthetic collector"
    default_interval_seconds: int = 45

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
        http_prober: HttpProber | None = None,
        tls_inspector: TlsInspector | None = None,
        dns_prober: DnsProber | None = None,
        tcp_udp_prober: TcpUdpProber | None = None,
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
        self.default_interval_seconds = settings.collectors.synthetic_interval_seconds
        self.dns_prober = dns_prober or DnsProber()
        self.tls_inspector = tls_inspector or TlsInspector()
        self.tcp_udp_prober = tcp_udp_prober or TcpUdpProber()
        self.http_prober = http_prober or HttpProber(
            dns_prober=self.dns_prober,
            tls_inspector=self.tls_inspector,
            tcp_prober=self.tcp_udp_prober,
        )

    async def probe_check(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        """Execute a :class:`SyntheticCheckSpec` using live or simulated mode."""
        target_spec = spec.to_target_spec()
        if self.should_simulate(target_spec):
            return self._simulate_outcome(spec)
        return await self._probe_live(spec)

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Execute a single synthetic probe collection against ``target``."""
        start_ns = time.perf_counter_ns()
        try:
            spec = SyntheticCheckSpec.from_target_spec(target)
        except Exception as exc:
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=exc,
                duration_ms=(time.perf_counter_ns() - start_ns) / 1_000_000.0,
            )

        if self.should_simulate(target):
            outcome = self._simulate_outcome(spec)
            metrics = self._extract_metrics(outcome)
            if outcome.success:
                return CollectorResult.ok(
                    collector_name=self.name,
                    target=target,
                    data=outcome.to_dict(),
                    metrics=metrics,
                    duration_ms=outcome.timing.total_ms,
                    simulated=True,
                    partial=outcome.status == ProbeStatus.DEGRADED,
                    metadata={
                        "probe_result_payload": outcome.to_probe_result_payload(org_id=target.org_id),
                        "synthetic_result": outcome.to_synthetic_result_dict(),
                    },
                )
            return CollectorResult.failure(
                collector_name=self.name,
                target=target,
                error=outcome.error_message or "Simulated synthetic probe failure",
                duration_ms=outcome.timing.total_ms,
                outcome=(
                    ProbeOutcome.TIMEOUT
                    if outcome.status == ProbeStatus.TIMEOUT
                    else ProbeOutcome.FAILURE
                ),
                data=outcome.to_dict(),
                metadata={
                    "probe_result_payload": outcome.to_probe_result_payload(org_id=target.org_id),
                    "synthetic_result": outcome.to_synthetic_result_dict(),
                },
            )

        outcome = await self._probe_live(spec)
        elapsed_ms = outcome.timing.total_ms or ((time.perf_counter_ns() - start_ns) / 1_000_000.0)
        metrics = self._extract_metrics(outcome)
        meta = {
            "probe_result_payload": outcome.to_probe_result_payload(org_id=target.org_id),
            "synthetic_result": outcome.to_synthetic_result_dict(),
        }

        if outcome.success:
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data=outcome.to_dict(),
                metrics=metrics,
                duration_ms=elapsed_ms,
                simulated=False,
                partial=outcome.status == ProbeStatus.DEGRADED,
                metadata=meta,
            )

        return CollectorResult.failure(
            collector_name=self.name,
            target=target,
            error=outcome.error_message or "Synthetic probe failed",
            duration_ms=elapsed_ms,
            outcome=(
                ProbeOutcome.TIMEOUT
                if outcome.status == ProbeStatus.TIMEOUT
                else ProbeOutcome.FAILURE
            ),
            data=outcome.to_dict(),
            metadata=meta,
        )

    async def collect_probe_configs(
        self,
        configs: Iterable[Any],
        *,
        location: str = "default",
        simulate: bool | None = None,
    ) -> list[CollectorResult]:
        """Collect telemetry for a batch of ``SyntheticProbeConfig`` ORM or schema objects."""
        targets = [
            SyntheticCheckSpec.from_probe_config(
                cfg, location=location, simulate=simulate
            ).to_target_spec()
            for cfg in configs
        ]
        return await self.collect_batch(targets)

    async def _probe_live(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        ptype = spec.probe_type
        if ptype in {"http", "https"}:
            return await self.http_prober.probe(spec)

        if ptype == "tls":
            return await self._probe_live_tls(spec)

        if ptype == "dns":
            return await self._probe_live_dns(spec)

        if ptype in {"tcp", "grpc"}:
            return await self._probe_live_tcp(spec)

        if ptype == "udp":
            return await self._probe_live_udp(spec)

        raise CollectorError(f"Unsupported synthetic probe type: {ptype!r}")

    async def _probe_live_tls(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        start_ns = time.perf_counter_ns()
        try:
            tls_info = await self.tls_inspector.inspect(
                spec.host,
                spec.effective_port,
                server_name=spec.host,
                timeout_seconds=spec.timeout_seconds,
                verify=spec.tls_verify,
                warn_days=spec.tls_warn_days,
            )
            total_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            failures: list[str] = []
            if spec.tls_verify and not tls_info.verified:
                failures.append(tls_info.verification_error or "Certificate verification failed")
            if tls_info.is_expired:
                failures.append("TLS certificate is expired")
            ok = len(failures) == 0
            status = _classify_probe_status(
                success=ok,
                timed_out=False,
                total_ms=total_ms,
                warn_ms=spec.latency_warn_ms,
                crit_ms=spec.latency_crit_ms,
                tls_info=tls_info,
            )
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=f"{spec.host}:{spec.effective_port}",
                location=spec.location,
                success=ok,
                status=status,
                timing=HttpTimingBreakdown(
                    connect_ms=round(total_ms * 0.35, 3),
                    tls_ms=round(total_ms * 0.65, 3),
                    total_ms=total_ms,
                ),
                tls=tls_info,
                assertions_passed=ok,
                assertion_failures=failures,
                error_message="; ".join(failures) if failures else None,
                simulated=False,
            )
        except asyncio.TimeoutError:
            total_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=f"{spec.host}:{spec.effective_port}",
                location=spec.location,
                success=False,
                status=ProbeStatus.TIMEOUT,
                timing=HttpTimingBreakdown(total_ms=total_ms),
                assertions_passed=False,
                assertion_failures=[f"TLS handshake timed out after {spec.timeout_seconds:.1f}s"],
                error_message=f"TLS handshake timed out after {spec.timeout_seconds:.1f}s",
                simulated=False,
            )
        except Exception as exc:
            total_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            err = str(exc) or type(exc).__name__
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=f"{spec.host}:{spec.effective_port}",
                location=spec.location,
                success=False,
                status=ProbeStatus.FAILING,
                timing=HttpTimingBreakdown(total_ms=total_ms),
                assertions_passed=False,
                assertion_failures=[err],
                error_message=err,
                simulated=False,
            )

    async def _probe_live_dns(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        dns_res = await self.dns_prober.probe(
            spec.host or spec.target,
            record_type=spec.dns_record_type,
            dns_server=spec.dns_server,
            port=spec.port or 53,
            timeout_seconds=spec.timeout_seconds,
            expected_answer=spec.expected_dns_answer,
        )
        ok = dns_res.success
        timed_out = dns_res.rcode_name == "TIMEOUT"
        failures = [dns_res.error] if dns_res.error else []
        status = _classify_probe_status(
            success=ok,
            timed_out=timed_out,
            total_ms=dns_res.resolution_ms,
            warn_ms=spec.latency_warn_ms,
            crit_ms=spec.latency_crit_ms,
        )
        return SyntheticOutcome(
            probe_id=spec.probe_id,
            name=spec.name,
            probe_type=spec.probe_type,
            target=spec.host or spec.target,
            location=spec.location,
            success=ok,
            status=status,
            timing=HttpTimingBreakdown(
                dns_ms=dns_res.resolution_ms,
                total_ms=dns_res.resolution_ms,
            ),
            dns=dns_res,
            resolved_ips=list(dns_res.resolved_ips),
            assertions_passed=ok,
            assertion_failures=failures,
            error_message=dns_res.error,
            simulated=False,
        )

    async def _probe_live_tcp(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        tcp_res = await self.tcp_udp_prober.probe_tcp(
            spec.host,
            spec.effective_port,
            timeout_seconds=spec.timeout_seconds,
            send_payload=spec.tcp_send_payload,
            expect_banner_regex=spec.tcp_expect_banner_regex,
            read_bytes=spec.tcp_read_bytes,
        )
        ok = tcp_res.success
        timed_out = bool(tcp_res.error and "timed out" in tcp_res.error.lower())
        failures = [tcp_res.error] if tcp_res.error else []
        status = _classify_probe_status(
            success=ok,
            timed_out=timed_out,
            total_ms=tcp_res.rtt_ms,
            warn_ms=spec.latency_warn_ms,
            crit_ms=spec.latency_crit_ms,
        )
        return SyntheticOutcome(
            probe_id=spec.probe_id,
            name=spec.name,
            probe_type=spec.probe_type,
            target=f"{spec.host}:{spec.effective_port}",
            location=spec.location,
            success=ok,
            status=status,
            response_size_bytes=tcp_res.bytes_received,
            timing=HttpTimingBreakdown(
                connect_ms=tcp_res.connect_ms,
                total_ms=tcp_res.rtt_ms,
            ),
            tcp=tcp_res,
            resolved_ips=[tcp_res.resolved_ip] if tcp_res.resolved_ip else [],
            assertions_passed=ok,
            assertion_failures=failures,
            error_message=tcp_res.error,
            simulated=False,
        )

    async def _probe_live_udp(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        udp_res = await self.tcp_udp_prober.probe_udp(
            spec.host,
            spec.effective_port,
            payload=spec.udp_payload,
            timeout_seconds=spec.timeout_seconds,
            expect_response=spec.udp_expect_response,
        )
        ok = udp_res.success
        timed_out = bool(udp_res.error and "no udp response" in udp_res.error.lower())
        failures = [udp_res.error] if udp_res.error else []
        status = _classify_probe_status(
            success=ok,
            timed_out=timed_out,
            total_ms=udp_res.rtt_ms,
            warn_ms=spec.latency_warn_ms,
            crit_ms=spec.latency_crit_ms,
        )
        return SyntheticOutcome(
            probe_id=spec.probe_id,
            name=spec.name,
            probe_type=spec.probe_type,
            target=f"{spec.host}:{spec.effective_port}",
            location=spec.location,
            success=ok,
            status=status,
            response_size_bytes=udp_res.bytes_received,
            timing=HttpTimingBreakdown(
                connect_ms=udp_res.connect_ms,
                total_ms=udp_res.rtt_ms,
            ),
            tcp=udp_res,
            assertions_passed=ok,
            assertion_failures=failures,
            error_message=udp_res.error,
            simulated=False,
        )

    def _simulate_outcome(self, spec: SyntheticCheckSpec) -> SyntheticOutcome:
        """Generate a realistic deterministic synthetic probe outcome for serverless/demo runs."""
        now = utcnow()
        seed_key = f"synthetic:{spec.org_id}:{spec.probe_id}:{spec.target}:{spec.location}"
        rng = self.deterministic_rng(seed_key, time_bucket_seconds=30, timestamp=now)

        # Deterministic baseline latency shaped by region/location & probe type
        location_overhead = {
            "us-east": 1.0,
            "eu-central": 1.28,
            "ap-south": 1.65,
            "default": 1.05,
        }.get(spec.location.lower(), 1.15)

        force_fail = bool(spec.metadata.get("simulate_failure")) or (
            "down" in spec.name.lower() or "unreachable" in spec.target.lower()
        )
        # Allow Singapore Edge API TCP simulation profile to reflect occasional latency spikes
        is_edge_slow = "singapore" in spec.name.lower() or "ap-" in spec.location.lower()

        if force_fail:
            timeout_ms = round(spec.timeout_seconds * 1000.0, 2)
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=spec.target,
                location=spec.location,
                timestamp=now,
                success=False,
                status=ProbeStatus.TIMEOUT,
                timing=HttpTimingBreakdown(dns_ms=8.4, total_ms=timeout_ms),
                assertions_passed=False,
                assertion_failures=[f"Connection timed out after {int(timeout_ms)}ms"],
                error_message=f"Connection timed out after {int(timeout_ms)}ms",
                simulated=True,
            )

        base_ms = {
            "dns": 11.0,
            "tcp": 18.0,
            "udp": 15.0,
            "tls": 42.0,
            "http": 36.0,
            "https": 54.0,
            "grpc": 48.0,
        }.get(spec.probe_type, 45.0)
        if is_edge_slow:
            base_ms *= 2.4

        total_ms = round(base_ms * location_overhead * rng.uniform(0.84, 1.26), 3)
        dns_ms = round(total_ms * rng.uniform(0.08, 0.16), 3)
        connect_ms = round(total_ms * rng.uniform(0.18, 0.28), 3)

        if spec.probe_type == "dns":
            qname = spec.host or spec.target or "api.netpulse.corp"
            sim_ip = f"198.51.100.{rng.randint(10, 220)}"
            answers = [{"name": qname, "type": spec.dns_record_type, "ttl": 60, "value": sim_ip}]
            dns_res = DnsProbeResult(
                query_name=qname,
                record_type=spec.dns_record_type,
                resolver=spec.dns_server or "1.1.1.1:53",
                rcode=0,
                rcode_name="NOERROR",
                answers=answers,
                resolved_ips=[sim_ip],
                resolution_ms=total_ms,
                matched_expected=True,
            )
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=qname,
                location=spec.location,
                timestamp=now,
                success=True,
                status=_classify_probe_status(
                    success=True,
                    timed_out=False,
                    total_ms=total_ms,
                    warn_ms=spec.latency_warn_ms,
                    crit_ms=spec.latency_crit_ms,
                ),
                timing=HttpTimingBreakdown(dns_ms=total_ms, total_ms=total_ms),
                dns=dns_res,
                resolved_ips=[sim_ip],
                assertions_passed=True,
                simulated=True,
            )

        if spec.probe_type in {"tcp", "udp"}:
            sim_ip = spec.host if _is_valid_ip_quick(spec.host) else f"10.30.10.{rng.randint(10, 90)}"
            tcp_res = TcpProbeResult(
                host=spec.host,
                port=spec.effective_port,
                protocol=spec.probe_type,
                connected=True,
                connect_ms=connect_ms,
                rtt_ms=total_ms,
                banner="SSH-2.0-OpenSSH_9.6" if spec.effective_port == 22 else None,
                banner_matched=True,
                bytes_sent=len(spec.tcp_send_payload or ""),
                bytes_received=64 if spec.effective_port == 22 else 0,
                resolved_ip=sim_ip,
            )
            return SyntheticOutcome(
                probe_id=spec.probe_id,
                name=spec.name,
                probe_type=spec.probe_type,
                target=f"{spec.host}:{spec.effective_port}",
                location=spec.location,
                timestamp=now,
                success=True,
                status=_classify_probe_status(
                    success=True,
                    timed_out=False,
                    total_ms=total_ms,
                    warn_ms=spec.latency_warn_ms,
                    crit_ms=spec.latency_crit_ms,
                ),
                timing=HttpTimingBreakdown(connect_ms=connect_ms, total_ms=total_ms),
                tcp=tcp_res,
                resolved_ips=[sim_ip],
                assertions_passed=True,
                simulated=True,
            )

        # HTTP / HTTPS / TLS / gRPC simulated outcome
        tls_ms = round(total_ms * rng.uniform(0.22, 0.32), 3) if spec.probe_type in {"https", "tls", "grpc"} else None
        ttfb_ms = round(max(1.0, total_ms - dns_ms - connect_ms - (tls_ms or 0.0)) * 0.82, 3)
        download_ms = round(max(0.2, total_ms - dns_ms - connect_ms - (tls_ms or 0.0) - ttfb_ms), 3)

        tls_info: TlsCertificateInfo | None = None
        if spec.probe_type in {"https", "tls", "grpc"}:
            days_left = int(spec.metadata.get("sim_tls_days", rng.randint(45, 88)))
            not_before = now.replace(hour=0, minute=0, second=0, microsecond=0)
            not_after = now.fromtimestamp(now.timestamp() + days_left * 86400, tz=timezone.utc)
            host_cn = spec.host or "api.netpulse.corp"
            tls_info = TlsCertificateInfo(
                subject_cn=host_cn,
                subject_o="NetPulse Enterprise",
                subject_dn=f"CN={host_cn}, O=NetPulse Enterprise",
                issuer_cn="DigiCert Global G2 TLS RSA SHA256",
                issuer_o="DigiCert Inc",
                issuer_dn="CN=DigiCert Global G2 TLS RSA SHA256, O=DigiCert Inc",
                sans=[host_cn, f"*.{host_cn.split('.', 1)[-1]}"] if "." in host_cn else [host_cn],
                serial_number=hashlib.sha1(host_cn.encode("utf-8")).hexdigest()[:16].upper(),
                version=3,
                not_before=not_before,
                not_after=not_after,
                days_remaining=days_left,
                protocol_version="TLSv1.3",
                cipher_suite="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                sha256_fingerprint=hashlib.sha256(f"cert:{host_cn}".encode("utf-8")).hexdigest(),
                signature_algorithm="sha256WithRSAEncryption",
                verified=True,
                handshake_ms=tls_ms,
            )
            tls_info.evaluate_status(warn_days=spec.tls_warn_days, now=now)

        status_code = spec.expected_status_codes[0] if (spec.expected_status_codes and spec.probe_type in {"http", "https"}) else None
        sim_ip = f"198.51.100.{rng.randint(10, 200)}"
        timing = HttpTimingBreakdown(
            dns_ms=dns_ms,
            connect_ms=connect_ms,
            tls_ms=tls_ms,
            ttfb_ms=ttfb_ms if spec.probe_type != "tls" else None,
            download_ms=download_ms if spec.probe_type != "tls" else None,
            total_ms=total_ms,
        )
        status = _classify_probe_status(
            success=True,
            timed_out=False,
            total_ms=total_ms,
            warn_ms=spec.latency_warn_ms,
            crit_ms=spec.latency_crit_ms,
            tls_info=tls_info,
        )
        return SyntheticOutcome(
            probe_id=spec.probe_id,
            name=spec.name,
            probe_type=spec.probe_type,
            target=spec.target,
            location=spec.location,
            timestamp=now,
            success=True,
            status=status,
            http_status_code=status_code,
            response_headers={"content-type": "application/json", "x-netpulse-edge": spec.location}
            if spec.probe_type in {"http", "https"}
            else {},
            response_size_bytes=rng.randint(512, 8192) if spec.probe_type in {"http", "https"} else None,
            timing=timing,
            tls=tls_info,
            resolved_ips=[sim_ip],
            assertions_passed=True,
            simulated=True,
        )

    @staticmethod
    def _extract_metrics(outcome: SyntheticOutcome) -> list[dict[str, Any]]:
        ts = outcome.timestamp.isoformat()
        tags = {
            "probe_id": outcome.probe_id,
            "probe_type": outcome.probe_type,
            "location": outcome.location,
        }
        metrics: list[dict[str, Any]] = [
            {
                "name": "synthetic.success",
                "value": 1.0 if outcome.success else 0.0,
                "unit": "bool",
                "timestamp": ts,
                "tags": tags,
            },
            {
                "name": "synthetic.total_ms",
                "value": round(outcome.timing.total_ms, 3),
                "unit": "ms",
                "timestamp": ts,
                "tags": tags,
            },
        ]
        for field_name in ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "download_ms"):
            val = getattr(outcome.timing, field_name)
            if val is not None:
                metrics.append(
                    {
                        "name": f"synthetic.{field_name}",
                        "value": round(val, 3),
                        "unit": "ms",
                        "timestamp": ts,
                        "tags": tags,
                    }
                )
        if outcome.tls and outcome.tls.days_remaining is not None:
            metrics.append(
                {
                    "name": "synthetic.tls_days_remaining",
                    "value": float(outcome.tls.days_remaining),
                    "unit": "days",
                    "timestamp": ts,
                    "tags": tags,
                }
            )
        return metrics


def _is_valid_ip_quick(value: str) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


__all__ = [
    "DEFAULT_SYNTHETIC_PORTS",
    "DNS_RCODE_NAMES",
    "DNS_RECORD_TYPES",
    "DnsProbeResult",
    "DnsProber",
    "HttpProber",
    "HttpTimingBreakdown",
    "SyntheticCheckSpec",
    "SyntheticCollector",
    "SyntheticOutcome",
    "TcpProbeResult",
    "TcpUdpProber",
    "TlsCertificateInfo",
    "TlsInspector",
    "VALID_SYNTHETIC_TYPES",
    "build_dns_query",
    "evaluate_json_path",
    "parse_dns_response",
    "parse_x509_der",
]
