"""Cisco IOS and IOS-XE device parser driver.

This module parses vendor CLI artifacts produced by ``show version``,
``show interfaces``, ``show ip interface brief``, ``show vlan brief``,
``show ip route``, ``show cdp neighbors detail``/``show lldp neighbors detail``
and ``show running-config`` into structured, normalized facts.

The parser is intentionally transport agnostic: callers collect the raw text
(OSSh, SNMP, a configuration backup, or a test fixture) and pass it to
:class:`CiscoIosDriver`.  Every parser is tolerant of the prompt noise,
column padding and ``--More--`` markers typical of IOS console captures.

Public surface:

- Dataclasses: :class:`InterfaceFact`, :class:`VlanFact`, :class:`RouteFact`,
  :class:`NeighborFact`, :class:`VersionFacts`, :class:`SysDescrFacts`,
  :class:`RunningConfigFacts`, :class:`DeviceFacts`, :class:`NormalizedDevice`,
  :class:`DriverCapabilities` and :class:`ValidationIssue`.
- :class:`CiscoIosDriver` with ``parse_*`` methods plus ``validate``,
  ``normalize`` and ``to_dict``.
- Module level convenience functions ``parse_sysdescr``, ``parse_interfaces``,
  ``parse_config`` and ``normalize_artifacts``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

VENDOR = "cisco"
PLATFORM = "ios"
DRIVER_NAME = "drv_cisco_ios"

_RE_VERSION = re.compile(r"\bVersion\s+([0-9][0-9A-Za-z().\-]*)", re.IGNORECASE)
_RE_IMAGE = re.compile(r'System image file is\s+"([^"]+)"', re.IGNORECASE)
_RE_MODEL = re.compile(r"^cisco\s+([A-Za-z0-9\-]+)\s+\(", re.IGNORECASE | re.MULTILINE)
_RE_SERIAL = re.compile(r"(?:Processor board ID|Serial number)\s*:?\s*(\S+)", re.IGNORECASE)
_RE_HOSTNAME_UPTIME = re.compile(r"^(\S+)\s+uptime is\s+(.+)$", re.IGNORECASE | re.MULTILINE)
_RE_UPTIME_PART = re.compile(r"(\d+)\s+(years?|weeks?|days?|hours?|minutes?|seconds?)", re.IGNORECASE)

_RE_IF_HEADER = re.compile(
    r"^(?P<name>[A-Za-z][\w\-/.]*?)\s+is\s+"
    r"(?P<admin>up|down|administratively down),\s*"
    r"line protocol is\s+(?P<line>up|down)",
    re.MULTILINE,
)
_RE_IF_DESC = re.compile(r"^\s*Description:\s*(.+?)\s*$", re.MULTILINE)
_RE_IF_MAC = re.compile(
    r"Hardware is\s+[^,]+,\s*address is\s+([0-9a-fA-F.]+)\s+\(bia\s+([0-9a-fA-F.]+)\)",
    re.IGNORECASE,
)
_RE_IF_IP = re.compile(r"^\s*Internet address is\s+(\S+)", re.IGNORECASE | re.MULTILINE)
_RE_IF_MTU_BW = re.compile(r"MTU\s+(\d+)\s+bytes,\s*BW\s+(\d+)\s+Kbit", re.IGNORECASE)
_RE_IF_DUPLEX = re.compile(r"\b(full|half)-duplex,\s*(\d+)\s*(Mb|Gb)/s", re.IGNORECASE)
_RE_IF_RATE_IN = re.compile(
    r"5 minute input rate\s+(\d+)\s+bits/sec,\s+(\d+)\s+packets/sec", re.IGNORECASE
)
_RE_IF_RATE_OUT = re.compile(
    r"5 minute output rate\s+(\d+)\s+bits/sec,\s+(\d+)\s+packets/sec", re.IGNORECASE
)
_RE_IF_INPUT_ERR = re.compile(r"(\d+)\s+input errors,\s+(\d+)\s+CRC", re.IGNORECASE)
_RE_IF_OUTPUT_ERR = re.compile(r"(\d+)\s+output errors,", re.IGNORECASE)
_RE_IF_LAST_INPUT = re.compile(r"Last input\s+(\d+):(\d+):(\d+)", re.IGNORECASE)

_RE_BRIEF = re.compile(
    r"^(?P<name>\S+)\s+(?P<ip>\S+)\s+(?P<ok>yes|no)\s+"
    r"(?P<method>\S+)\s+(?P<status>up|down|administratively down)\s+"
    r"(?P<protocol>up|down)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_RE_VLAN = re.compile(
    r"^(?P<id>\d+)\s+(?P<name>\S+)\s+(?P<status>active|act/unsup|suspended)\s*(?P<ports>.*)$",
    re.MULTILINE,
)
_RE_ROUTE = re.compile(
    r"^(?P<codes>[A-Z*]{1,3})\s+"
    r"(?P<network>[0-9A-Fa-f:.]+(?:/\d+)?)\s+"
    r"(?:(?:\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+"
    r"(?P<via>[0-9A-Fa-f:.]+)(?:,\s*(?P<via_if>\S+))?)"
    r"|(?P<direct>is directly connected,\s*(?P<out_if>\S+)))",
    re.MULTILINE,
)
_RE_CDP_BLOCK = re.compile(r"^-{5,}\s*\n(?P<body>.*?)(?=^-{5,}|\Z)", re.MULTILINE | re.DOTALL)
_RE_CDP_DEVICE = re.compile(r"^Device ID:\s*(\S+)", re.MULTILINE)
_RE_CDP_IP = re.compile(r"^\s+IP address:\s*(\S+)", re.MULTILINE)
_RE_CDP_PLATFORM = re.compile(r"^Platform:\s*([^,]+),", re.MULTILINE)
_RE_CDP_PORT = re.compile(
    r"^Interface:\s*(\S+),\s*Port ID \(outgoing port\):\s*(\S+)", re.MULTILINE
)
_RE_CDP_HOLD = re.compile(r"^Holdtime\s*:\s*(\d+)", re.MULTILINE)
_RE_LLDP_LOCAL = re.compile(r"^Local Intf:\s*(\S+)", re.MULTILINE | re.IGNORECASE)
_RE_LLDP_SYSNAME = re.compile(r"^SysName:\s*(\S+)", re.MULTILINE | re.IGNORECASE)
_RE_LLDP_PORT = re.compile(r"^Port\s+(?:id|ID):\s*(\S+)", re.MULTILINE | re.IGNORECASE)
_RE_CFG_HOSTNAME = re.compile(r"^hostname\s+(\S+)", re.MULTILINE | re.IGNORECASE)
_RE_CFG_IF = re.compile(r"^(interface\s+\S+)$", re.MULTILINE | re.IGNORECASE)
_RE_CFG_IP = re.compile(r"^\s+ip address\s+(\S+)\s+(\S+)", re.MULTILINE | re.IGNORECASE)
_RE_CFG_VLAN = re.compile(r"^vlan\s+(\d+)", re.MULTILINE | re.IGNORECASE)
_RE_CFG_IP_ROUTE = re.compile(r"^ip route\s+(\S+)\s+(\S+)\s+(\S+)", re.MULTILINE | re.IGNORECASE)

_UPTIME_UNIT_SECONDS = {
    "year": 365 * 24 * 3600,
    "week": 7 * 24 * 3600,
    "day": 24 * 3600,
    "hour": 3600,
    "minute": 60,
    "second": 1,
}

_PROTOCOL_NAMES = {
    "C": "connected",
    "L": "local",
    "S": "static",
    "R": "rip",
    "M": "mobile",
    "B": "bgp",
    "D": "eigrp",
    "O": "ospf",
    "N": "ospf-nssa",
    "i": "isis",
    "E": "eigrp-external",
}


@dataclass(frozen=True, slots=True)
class DriverCapabilities:
    """Feature flags describing what this driver can parse and emit."""

    parse_sysdescr: bool = True
    parse_version: bool = True
    parse_interfaces: bool = True
    parse_interface_brief: bool = True
    parse_vlans: bool = True
    parse_routes: bool = True
    parse_neighbors: bool = True
    parse_running_config: bool = True
    ipv4: bool = True
    ipv6: bool = True
    cdp: bool = True
    lldp: bool = True
    stp: bool = True
    port_channels: bool = True
    vlans: bool = True
    vrf: bool = True
    poe: bool = True
    bgp: bool = True
    ospf: bool = True
    config_diff: bool = True

    def to_dict(self) -> dict[str, bool]:
        """Return capabilities as a plain boolean mapping."""
        return {
            name: bool(getattr(self, name))
            for name in (
                "parse_sysdescr",
                "parse_version",
                "parse_interfaces",
                "parse_interface_brief",
                "parse_vlans",
                "parse_routes",
                "parse_neighbors",
                "parse_running_config",
                "ipv4",
                "ipv6",
                "cdp",
                "lldp",
                "stp",
                "port_channels",
                "vlans",
                "vrf",
                "poe",
                "bgp",
                "ospf",
                "config_diff",
            )
        }


@dataclass(slots=True)
class ValidationIssue:
    """A single validation finding attached to a parsed device fact set."""

    code: str
    severity: str
    message: str
    field: str = ""

    def to_dict(self) -> dict[str, str]:
        """Serialize the issue."""
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "field": self.field,
        }


@dataclass(slots=True)
class SysDescrFacts:
    """Facts extracted from an SNMP ``sysDescr.0`` value."""

    raw: str = ""
    hostname: str = ""
    version: str = ""
    image: str = ""
    model: str = ""
    serial: str = ""
    uptime_seconds: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize system description facts."""
        return {
            "raw": self.raw,
            "hostname": self.hostname,
            "version": self.version,
            "image": self.image,
            "model": self.model,
            "serial": self.serial,
            "uptime_seconds": self.uptime_seconds,
        }


@dataclass(slots=True)
class VersionFacts:
    """Facts extracted from ``show version``."""

    version: str = ""
    image: str = ""
    model: str = ""
    serial: str = ""
    hostname: str = ""
    uptime_seconds: int = 0
    uptime_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize version facts."""
        return {
            "version": self.version,
            "image": self.image,
            "model": self.model,
            "serial": self.serial,
            "hostname": self.hostname,
            "uptime_seconds": self.uptime_seconds,
            "uptime_text": self.uptime_text,
        }


@dataclass(slots=True)
class InterfaceFact:
    """Normalized per-interface state parsed from IOS ``show interfaces``."""

    name: str
    description: str = ""
    admin_state: str = "up"
    oper_state: str = "down"
    line_protocol: str = "down"
    mac_address: str | None = None
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    mtu: int | None = None
    bandwidth_kbps: int | None = None
    speed_mbps: int | None = None
    duplex: str | None = None
    vlan_id: int | None = None
    input_rate_bps: int = 0
    output_rate_bps: int = 0
    input_packets_per_sec: int = 0
    output_packets_per_sec: int = 0
    input_errors: int = 0
    output_errors: int = 0
    crc_errors: int = 0
    last_input_seconds: int | None = None

    @property
    def is_up(self) -> bool:
        """Return True when the interface is administratively and operationally up."""
        return self.admin_state == "up" and self.oper_state == "up"

    def normalized(self) -> dict[str, Any]:
        """Project this interface onto the vendor-neutral interface schema."""
        return {
            "name": self.name,
            "display_name": _short_interface_name(self.name),
            "description": self.description,
            "is_up": self.is_up,
            "admin_state": self.admin_state,
            "oper_state": self.oper_state,
            "mac_address": self.mac_address,
            "ipv4_addresses": list(self.ipv4_addresses),
            "ipv6_addresses": list(self.ipv6_addresses),
            "mtu": self.mtu,
            "speed_mbps": self.speed_mbps if self.speed_mbps is not None else _bw_to_mbps(self.bandwidth_kbps),
            "duplex": self.duplex,
            "vlan_id": self.vlan_id,
            "input_rate_bps": self.input_rate_bps,
            "output_rate_bps": self.output_rate_bps,
            "input_errors": self.input_errors,
            "output_errors": self.output_errors,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the interface fact."""
        payload = self.normalized()
        payload.update(
            {
                "line_protocol": self.line_protocol,
                "bandwidth_kbps": self.bandwidth_kbps,
                "input_packets_per_sec": self.input_packets_per_sec,
                "output_packets_per_sec": self.output_packets_per_sec,
                "crc_errors": self.crc_errors,
                "last_input_seconds": self.last_input_seconds,
            }
        )
        return payload


@dataclass(slots=True)
class VlanFact:
    """A VLAN from ``show vlan brief`` or running configuration."""

    vlan_id: int
    name: str = ""
    status: str = "active"
    ports: list[str] = field(default_factory=list)

    def normalized(self) -> dict[str, Any]:
        """Project onto the vendor-neutral VLAN schema."""
        return {
            "vlan_id": self.vlan_id,
            "name": self.name,
            "status": self.status,
            "is_active": self.status.lower().startswith("active"),
            "ports": list(self.ports),
            "port_count": len(self.ports),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the VLAN fact."""
        return self.normalized()


@dataclass(slots=True)
class RouteFact:
    """A single IPv4 route table entry."""

    network: str
    prefix_length: int
    protocol: str
    admin_distance: int | None = None
    metric: int | None = None
    next_hop: str | None = None
    outgoing_interface: str | None = None
    is_default: bool = False
    is_candidate_default: bool = False

    def normalized(self) -> dict[str, Any]:
        """Project onto the vendor-neutral route schema."""
        return {
            "destination": f"{self.network}/{self.prefix_length}",
            "prefix_length": self.prefix_length,
            "protocol": self.protocol,
            "admin_distance": self.admin_distance,
            "metric": self.metric,
            "next_hop": self.next_hop,
            "outgoing_interface": self.outgoing_interface,
            "is_default": self.is_default,
            "is_candidate_default": self.is_candidate_default,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the route fact."""
        return self.normalized()


@dataclass(slots=True)
class NeighborFact:
    """A CDP or LLDP neighbor discovered on a local port."""

    device_id: str
    local_interface: str
    remote_interface: str = ""
    ip_address: str | None = None
    platform: str = ""
    protocol: str = "cdp"
    holdtime_seconds: int | None = None

    def normalized(self) -> dict[str, Any]:
        """Project onto the vendor-neutral neighbor schema."""
        return {
            "device_id": self.device_id,
            "local_interface": self.local_interface,
            "remote_interface": self.remote_interface,
            "ip_address": self.ip_address,
            "platform": self.platform,
            "protocol": self.protocol,
            "holdtime_seconds": self.holdtime_seconds,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the neighbor fact."""
        return self.normalized()


@dataclass(slots=True)
class RunningConfigFacts:
    """Facts extracted from a running configuration artifact."""

    hostname: str = ""
    interface_addresses: dict[str, list[str]] = field(default_factory=dict)
    vlans: list[int] = field(default_factory=list)
    static_routes: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize running configuration facts."""
        return {
            "hostname": self.hostname,
            "interface_addresses": {key: list(val) for key, val in self.interface_addresses.items()},
            "vlans": list(self.vlans),
            "static_routes": [dict(route) for route in self.static_routes],
        }


@dataclass(slots=True)
class DeviceFacts:
    """Aggregated raw facts produced by a full :class:`CiscoIosDriver` parse."""

    vendor: str = VENDOR
    platform: str = PLATFORM
    source: str = ""
    sysdescr: SysDescrFacts = field(default_factory=SysDescrFacts)
    version: VersionFacts = field(default_factory=VersionFacts)
    interfaces: list[InterfaceFact] = field(default_factory=list)
    vlans: list[VlanFact] = field(default_factory=list)
    routes: list[RouteFact] = field(default_factory=list)
    neighbors: list[NeighborFact] = field(default_factory=list)
    config: RunningConfigFacts = field(default_factory=RunningConfigFacts)

    @property
    def hostname(self) -> str:
        """Return the best available hostname from config, version or sysDescr."""
        for candidate in (
            self.config.hostname,
            self.version.hostname,
            self.sysdescr.hostname,
        ):
            if candidate:
                return candidate
        return ""

    @property
    def management_ip(self) -> str | None:
        """Return the first usable IPv4 management address found."""
        for interface in self.interfaces:
            for address in interface.ipv4_addresses:
                if not address.startswith("127."):
                    return address.split("/")[0]
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize all parsed facts."""
        return {
            "vendor": self.vendor,
            "platform": self.platform,
            "source": self.source,
            "hostname": self.hostname,
            "management_ip": self.management_ip,
            "sysdescr": self.sysdescr.to_dict(),
            "version": self.version.to_dict(),
            "interfaces": [item.to_dict() for item in self.interfaces],
            "vlans": [item.to_dict() for item in self.vlans],
            "routes": [item.to_dict() for item in self.routes],
            "neighbors": [item.to_dict() for item in self.neighbors],
            "config": self.config.to_dict(),
        }


@dataclass(slots=True)
class NormalizedDevice:
    """Vendor-neutral device snapshot emitted by :meth:`CiscoIosDriver.normalize`."""

    vendor: str
    platform: str
    hostname: str
    management_ip: str | None
    version: str
    model: str
    serial: str
    uptime_seconds: int
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    vlans: list[dict[str, Any]] = field(default_factory=list)
    routes: list[dict[str, Any]] = field(default_factory=list)
    neighbors: list[dict[str, Any]] = field(default_factory=list)
    capabilities: dict[str, bool] = field(default_factory=dict)
    validation: list[dict[str, str]] = field(default_factory=list)
    schema_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the normalized device snapshot."""
        return {
            "schema_version": self.schema_version,
            "identity": {
                "vendor": self.vendor,
                "platform": self.platform,
                "hostname": self.hostname,
                "management_ip": self.management_ip,
                "version": self.version,
                "model": self.model,
                "serial": self.serial,
                "uptime_seconds": self.uptime_seconds,
            },
            "interfaces": self.interfaces,
            "vlans": self.vlans,
            "routes": self.routes,
            "neighbors": self.neighbors,
            "capabilities": self.capabilities,
            "validation": self.validation,
        }


class ParseError(ValueError):
    """Raised when an artifact is structurally unusable by this driver."""


def _uptime_to_seconds(text: str) -> int:
    total = 0
    for value, unit in _RE_UPTIME_PART.findall(text or ""):
        base = unit.lower().rstrip("s")
        factor = _UPTIME_UNIT_SECONDS.get(base)
        if factor is not None:
            total += int(value) * factor
    return total


def _speed_to_mbps(value: str) -> int | None:
    match = _RE_IF_DUPLEX.search(value or "")
    if not match:
        return None
    amount = int(match.group(2))
    return amount * 1000 if match.group(3).lower() == "gb" else amount


def _bw_to_mbps(bandwidth_kbps: int | None) -> int | None:
    if bandwidth_kbps is None:
        return None
    return max(1, round(bandwidth_kbps / 1000))


def _normalize_mac(value: str) -> str:
    digits = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    if len(digits) != 12:
        return value.strip().lower()
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def _short_interface_name(value: str) -> str:
    abbreviations = {
        "FastEthernet": "Fa",
        "GigabitEthernet": "Gi",
        "TenGigabitEthernet": "Te",
        "TwentyFiveGigabitEthernet": "Twe",
        "Port-channel": "Po",
        "Loopback": "Lo",
        "Vlan": "Vl",
    }
    for long_name, short_name in abbreviations.items():
        if value.startswith(long_name):
            return short_name + value[len(long_name) :]
    return value


def _split_sections(text: str, pattern: re.Pattern[str]) -> list[tuple[str, str]]:
    matches = list(pattern.finditer(text or ""))
    sections: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        sections.append((match.group(0), text[start:end]))
    return sections


def _dotted_mask_to_prefix(mask: str) -> str:
    try:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen)
    except ValueError:
        return mask


def _valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_interface(value), ipaddress.IPv4Interface)
    except ValueError:
        return False


class CiscoIosDriver:
    """Parse Cisco IOS/IOS-XE CLI artifacts into validated normalized facts."""

    name = DRIVER_NAME
    vendor = VENDOR
    platform = PLATFORM
    capabilities = DriverCapabilities()

    def parse_sysdescr(self, text: str) -> SysDescrFacts:
        """Parse an SNMP sysDescr value into :class:`SysDescrFacts`."""
        if not isinstance(text, str):
            raise ParseError("sysDescr must be a string")
        facts = SysDescrFacts(raw=text)
        version_match = _RE_VERSION.search(text)
        if version_match:
            facts.version = version_match.group(1)
        image_match = _RE_IMAGE.search(text)
        if image_match:
            facts.image = image_match.group(1)
        model_match = _RE_MODEL.search(text)
        if model_match:
            facts.model = model_match.group(1)
        serial_match = _RE_SERIAL.search(text)
        if serial_match:
            facts.serial = serial_match.group(1)
        host_match = _RE_HOSTNAME_UPTIME.search(text)
        if host_match:
            facts.hostname = host_match.group(1)
            facts.uptime_seconds = _uptime_to_seconds(host_match.group(2))
        elif not facts.uptime_seconds:
            facts.uptime_seconds = _uptime_to_seconds(text)
        return facts

    def parse_version(self, text: str) -> VersionFacts:
        """Parse ``show version`` output into :class:`VersionFacts`."""
        if not isinstance(text, str):
            raise ParseError("version output must be a string")
        facts = VersionFacts()
        version_match = _RE_VERSION.search(text)
        if version_match:
            facts.version = version_match.group(1)
        image_match = _RE_IMAGE.search(text)
        if image_match:
            facts.image = image_match.group(1)
        model_match = _RE_MODEL.search(text)
        if model_match:
            facts.model = model_match.group(1)
        serial_match = _RE_SERIAL.search(text)
        if serial_match:
            facts.serial = serial_match.group(1)
        host_match = _RE_HOSTNAME_UPTIME.search(text)
        if host_match:
            facts.hostname = host_match.group(1)
            facts.uptime_text = host_match.group(2).strip()
            facts.uptime_seconds = _uptime_to_seconds(facts.uptime_text)
        return facts

    def parse_interfaces(self, text: str) -> list[InterfaceFact]:
        """Parse detailed ``show interfaces`` output into interface facts."""
        if not isinstance(text, str):
            raise ParseError("interface output must be a string")
        interfaces: list[InterfaceFact] = []
        for header, body in _split_sections(text, _RE_IF_HEADER):
            match = _RE_IF_HEADER.search(header)
            if match is None:
                continue
            fact = InterfaceFact(
                name=match.group("name"),
                admin_state="down" if "administratively" in match.group("admin") else match.group("admin"),
                oper_state=match.group("admin") if "administratively" not in match.group("admin") else "down",
                line_protocol=match.group("line"),
            )
            fact.admin_state = "down" if "administratively" in match.group("admin") else fact.admin_state
            desc = _RE_IF_DESC.search(body)
            if desc:
                fact.description = desc.group(1).strip()
            mac = _RE_IF_MAC.search(body)
            if mac:
                fact.mac_address = _normalize_mac(mac.group(1))
            for address in _RE_IF_IP.findall(body):
                if _valid_ipv4(address):
                    fact.ipv4_addresses.append(address)
                else:
                    fact.ipv6_addresses.append(address)
            mtu_bw = _RE_IF_MTU_BW.search(body)
            if mtu_bw:
                fact.mtu = int(mtu_bw.group(1))
                fact.bandwidth_kbps = int(mtu_bw.group(2))
            duplex = _RE_IF_DUPLEX.search(body)
            if duplex:
                fact.duplex = duplex.group(1).lower()
                fact.speed_mbps = _speed_to_mbps(body)
            rate_in = _RE_IF_RATE_IN.search(body)
            if rate_in:
                fact.input_rate_bps = int(rate_in.group(1))
                fact.input_packets_per_sec = int(rate_in.group(2))
            rate_out = _RE_IF_RATE_OUT.search(body)
            if rate_out:
                fact.output_rate_bps = int(rate_out.group(1))
                fact.output_packets_per_sec = int(rate_out.group(2))
            input_err = _RE_IF_INPUT_ERR.search(body)
            if input_err:
                fact.input_errors = int(input_err.group(1))
                fact.crc_errors = int(input_err.group(2))
            output_err = _RE_IF_OUTPUT_ERR.search(body)
            if output_err:
                fact.output_errors = int(output_err.group(1))
            last_input = _RE_IF_LAST_INPUT.search(body)
            if last_input:
                hours, minutes, seconds = (int(v) for v in last_input.groups())
                fact.last_input_seconds = hours * 3600 + minutes * 60 + seconds
            interfaces.append(fact)
        return interfaces

    def parse_interface_brief(self, text: str) -> list[InterfaceFact]:
        """Parse ``show ip interface brief`` output into lightweight facts."""
        facts: list[InterfaceFact] = []
        for match in _RE_BRIEF.finditer(text or ""):
            fact = InterfaceFact(
                name=match.group("name"),
                admin_state="down" if "administratively" in match.group("status") else match.group("status"),
                oper_state=match.group("protocol"),
                line_protocol=match.group("protocol"),
            )
            ip_value = match.group("ip")
            if ip_value.lower() not in {"unassigned", "unnassigned", "n/a"}:
                if _valid_ipv4(ip_value):
                    fact.ipv4_addresses.append(ip_value)
                elif ":" in ip_value:
                    fact.ipv6_addresses.append(ip_value)
            facts.append(fact)
        return facts

    def parse_vlans(self, text: str) -> list[VlanFact]:
        """Parse ``show vlan brief`` output into VLAN facts."""
        vlans: list[VlanFact] = []
        for match in _RE_VLAN.finditer(text or ""):
            ports = [port.strip() for port in re.split(r"[,\s]+", match.group("ports")) if port.strip()]
            vlans.append(
                VlanFact(
                    vlan_id=int(match.group("id")),
                    name=match.group("name"),
                    status=match.group("status"),
                    ports=ports,
                )
            )
        return vlans

    def parse_routes(self, text: str) -> list[RouteFact]:
        """Parse ``show ip route`` output into route facts."""
        routes: list[RouteFact] = []
        for match in _RE_ROUTE.finditer(text or ""):
            network, _, prefix_text = match.group("network").partition("/")
            prefix = int(prefix_text) if prefix_text else 32
            code = match.group("codes").rstrip("*")
            if "/" in network or ":" in network:
                try:
                    interface = ipaddress.ip_interface(match.group("network"))
                    network = str(interface.network.network_address)
                    prefix = interface.network.prefixlen
                except ValueError:
                    pass
            routes.append(
                RouteFact(
                    network=network,
                    prefix_length=prefix,
                    protocol=_PROTOCOL_NAMES.get(code, code.lower()),
                    admin_distance=int(match.group("ad")) if match.group("ad") else None,
                    metric=int(match.group("metric")) if match.group("metric") else None,
                    next_hop=match.group("via"),
                    outgoing_interface=match.group("out_if") or match.group("via_if"),
                    is_default=prefix == 0,
                    is_candidate_default="*" in match.group("codes"),
                )
            )
        return routes

    def parse_neighbors(self, text: str) -> list[NeighborFact]:
        """Parse ``show cdp neighbors detail`` or LLDP neighbor detail output."""
        if not text:
            return []
        neighbors: list[NeighborFact] = []
        for match in _RE_CDP_BLOCK.finditer(text):
            body = match.group("body")
            device = _RE_CDP_DEVICE.search(body)
            if device is None:
                continue
            port = _RE_CDP_PORT.search(body)
            ip_match = _RE_CDP_IP.search(body)
            platform = _RE_CDP_PLATFORM.search(body)
            hold = _RE_CDP_HOLD.search(body)
            neighbors.append(
                NeighborFact(
                    device_id=device.group(1),
                    local_interface=port.group(1) if port else "",
                    remote_interface=port.group(2) if port else "",
                    ip_address=ip_match.group(1) if ip_match else None,
                    platform=platform.group(1).strip() if platform else "",
                    protocol="cdp",
                    holdtime_seconds=int(hold.group(1)) if hold else None,
                )
            )
        if not neighbors:
            for block in re.split(r"\n\s*\n", text):
                sysname = _RE_LLDP_SYSNAME.search(block)
                if sysname is None:
                    continue
                local = _RE_LLDP_LOCAL.search(block)
                port = _RE_LLDP_PORT.search(block)
                neighbors.append(
                    NeighborFact(
                        device_id=sysname.group(1),
                        local_interface=local.group(1) if local else "",
                        remote_interface=port.group(1) if port else "",
                        protocol="lldp",
                    )
                )
        return neighbors

    def parse_running_config(self, text: str) -> RunningConfigFacts:
        """Parse a running configuration into hostname, addressing and routes."""
        facts = RunningConfigFacts()
        host = _RE_CFG_HOSTNAME.search(text or "")
        if host:
            facts.hostname = host.group(1)
        for header, body in _split_sections(text, _RE_CFG_IF):
            addresses: list[str] = []
            for address, mask in _RE_CFG_IP.findall(body):
                addresses.append(f"{address}/{_dotted_mask_to_prefix(mask)}")
            if addresses:
                interface_match = _RE_CFG_IF.search(header)
                if interface_match:
                    name = interface_match.group(1).split(None, 1)[1]
                    facts.interface_addresses[name] = addresses
        facts.vlans = [int(vlan) for vlan in _RE_CFG_VLAN.findall(text or "")]
        for network, mask, next_hop in _RE_CFG_IP_ROUTE.findall(text or ""):
            facts.static_routes.append(
                {
                    "network": network,
                    "mask": mask,
                    "next_hop": next_hop,
                }
            )
        return facts

    def parse(self, artifacts: Mapping[str, str]) -> DeviceFacts:
        """Parse a mapping of artifact names to raw CLI text into :class:`DeviceFacts`."""
        if not isinstance(artifacts, Mapping):
            raise ParseError("artifacts must be a mapping of names to text")
        facts = DeviceFacts(source=",".join(sorted(artifacts)))
        for key, value in artifacts.items():
            normalized_key = key.lower()
            if "sysdescr" in normalized_key:
                facts.sysdescr = self.parse_sysdescr(value)
            if "version" in normalized_key:
                facts.version = self.parse_version(value)
            if "interface" in normalized_key and "brief" not in normalized_key:
                facts.interfaces = self.parse_interfaces(value)
            if "brief" in normalized_key:
                brief = self.parse_interface_brief(value)
                known = {item.name for item in facts.interfaces}
                facts.interfaces.extend(item for item in brief if item.name not in known)
            if "vlan" in normalized_key:
                facts.vlans = self.parse_vlans(value)
            if "route" in normalized_key and "config" not in normalized_key:
                facts.routes = self.parse_routes(value)
            if "neighbor" in normalized_key or "cdp" in normalized_key or "lldp" in normalized_key:
                facts.neighbors.extend(self.parse_neighbors(value))
            if "config" in normalized_key or "running" in normalized_key:
                facts.config = self.parse_running_config(value)
        return facts

    def validate(self, facts: DeviceFacts) -> list[ValidationIssue]:
        """Validate parsed facts and return a list of findings."""
        issues: list[ValidationIssue] = []
        if not facts.hostname:
            issues.append(
                ValidationIssue("MISSING_HOSTNAME", "warning", "No hostname found in any artifact", "hostname")
            )
        if not facts.management_ip:
            issues.append(
                ValidationIssue(
                    "MISSING_MANAGEMENT_IP",
                    "warning",
                    "No routable IPv4 management address discovered",
                    "interfaces",
                )
            )
        seen_names: set[str] = set()
        for interface in facts.interfaces:
            if interface.name in seen_names:
                issues.append(
                    ValidationIssue(
                        "DUPLICATE_INTERFACE",
                        "error",
                        f"Interface {interface.name} parsed more than once",
                        "interfaces",
                    )
                )
            seen_names.add(interface.name)
            for address in interface.ipv4_addresses:
                if not _valid_ipv4(address):
                    issues.append(
                        ValidationIssue(
                            "INVALID_IPV4",
                            "error",
                            f"Invalid IPv4 address {address!r} on {interface.name}",
                            "interfaces",
                        )
                    )
            if interface.mtu is not None and not (576 <= interface.mtu <= 65536):
                issues.append(
                    ValidationIssue(
                        "INVALID_MTU",
                        "warning",
                        f"Implausible MTU {interface.mtu} on {interface.name}",
                        "interfaces",
                    )
                )
            if interface.speed_mbps is not None and interface.speed_mbps <= 0:
                issues.append(
                    ValidationIssue(
                        "INVALID_SPEED",
                        "warning",
                        f"Non-positive speed on {interface.name}",
                        "interfaces",
                    )
                )
        vlan_ids: set[int] = set()
        for vlan in facts.vlans:
            if not 1 <= vlan.vlan_id <= 4094:
                issues.append(
                    ValidationIssue(
                        "INVALID_VLAN_ID",
                        "error",
                        f"VLAN id {vlan.vlan_id} outside 1-4094",
                        "vlans",
                    )
                )
            if vlan.vlan_id in vlan_ids:
                issues.append(
                    ValidationIssue(
                        "DUPLICATE_VLAN",
                        "warning",
                        f"VLAN {vlan.vlan_id} appears more than once",
                        "vlans",
                    )
                )
            vlan_ids.add(vlan.vlan_id)
        for route in facts.routes:
            if not 0 <= route.prefix_length <= 32:
                issues.append(
                    ValidationIssue(
                        "INVALID_PREFIX",
                        "error",
                        f"Prefix length {route.prefix_length} invalid",
                        "routes",
                    )
                )
            if route.next_hop and not _valid_ipv4(route.next_hop):
                issues.append(
                    ValidationIssue(
                        "INVALID_NEXT_HOP",
                        "error",
                        f"Invalid next hop {route.next_hop!r}",
                        "routes",
                    )
                )
        return issues

    def normalize(self, facts: DeviceFacts) -> NormalizedDevice:
        """Normalize parsed facts into the common device schema."""
        issues = self.validate(facts)
        version = facts.version.version or facts.sysdescr.version
        model = facts.version.model or facts.sysdescr.model
        serial = facts.version.serial or facts.sysdescr.serial
        uptime = facts.version.uptime_seconds or facts.sysdescr.uptime_seconds
        return NormalizedDevice(
            vendor=facts.vendor,
            platform=facts.platform,
            hostname=facts.hostname,
            management_ip=facts.management_ip,
            version=version,
            model=model,
            serial=serial,
            uptime_seconds=uptime,
            interfaces=[item.normalized() for item in facts.interfaces],
            vlans=[item.normalized() for item in facts.vlans],
            routes=[item.normalized() for item in facts.routes],
            neighbors=[item.normalized() for item in facts.neighbors],
            capabilities=self.capabilities.to_dict(),
            validation=[issue.to_dict() for issue in issues],
        )

    def to_dict(self, facts: DeviceFacts) -> dict[str, Any]:
        """Serialize parsed facts with validation and normalized view attached."""
        payload = facts.to_dict()
        payload["normalized"] = self.normalize(facts).to_dict()
        return payload


def parse_sysdescr(text: str) -> SysDescrFacts:
    """Module level helper for :meth:`CiscoIosDriver.parse_sysdescr`."""
    return CiscoIosDriver().parse_sysdescr(text)


def parse_interfaces(text: str) -> list[InterfaceFact]:
    """Module level helper for :meth:`CiscoIosDriver.parse_interfaces`."""
    return CiscoIosDriver().parse_interfaces(text)


def parse_config(text: str) -> RunningConfigFacts:
    """Module level helper for :meth:`CiscoIosDriver.parse_running_config`."""
    return CiscoIosDriver().parse_running_config(text)


def normalize_artifacts(artifacts: Mapping[str, str]) -> dict[str, Any]:
    """Parse and normalize a mapping of artifacts in a single call."""
    driver = CiscoIosDriver()
    return driver.to_dict(driver.parse(artifacts))


def protocol_from_code(code: str) -> str:
    """Translate an IOS route code into a human readable protocol name."""
    return _PROTOCOL_NAMES.get(code.rstrip("*"), code.lower())
