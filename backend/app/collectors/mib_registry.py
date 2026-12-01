"""SNMP MIB Registry: Built-in catalog of 190+ real SNMP OIDs and decoding engine.

Provides a comprehensive, zero-dependency SNMP Management Information Base (MIB)
catalog and lookup/decoding engine for NetPulse:

- :class:`MibEntry`: Immutable descriptor capturing OID, symbolic name, MIB module,
  ASN.1/SMI syntax, MAX-ACCESS, measurement unit, vendor scope, counter semantics,
  description, and integer-to-label enumeration mappings.
- Built-in catalog spanning 18 standard and enterprise MIB modules:
  ``RFC1213-MIB``, ``IF-MIB``, ``IP-MIB``, ``TCP-MIB``, ``UDP-MIB``,
  ``HOST-RESOURCES-MIB``, ``UCD-SNMP-MIB``, ``ENTITY-SENSOR-MIB``,
  ``CISCO-PROCESS-MIB``, ``CISCO-MEMORY-POOL-MIB``, ``CISCO-ENVMON-MIB``,
  ``JUNIPER-MIB``, ``ARISTA-MIB``, ``BGP4-MIB``, ``LLDP-MIB``, ``OSPF-MIB``,
  ``FORTINET-MIB``, and ``PAN-COMMON-MIB``.
- :class:`MibRegistry`: Thread-safe registry offering exact OID/name lookup,
  longest-prefix matching (resolving table row instance suffixes), substring/vendor/
  module search, hierarchical MIB tree builder, typed value decoding (TimeTicks,
  PhysAddress MACs, IpAddress, Gauge32, Counter32/64, TruthValue, DisplayString,
  and enum labels), and custom OID registration.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions import ValidationError
from app.core.network_utils import (
    format_mac,
    format_snmp_timeticks,
    is_valid_oid,
    normalize_oid,
    oid_to_tuple,
)

# ---------------------------------------------------------------------------
# Shared Enumeration Tables (IANA / RFC / Vendor SMI)
# ---------------------------------------------------------------------------

_IF_ADMIN_STATUS_ENUM: dict[int, str] = {
    1: "up",
    2: "down",
    3: "testing",
}

_IF_OPER_STATUS_ENUM: dict[int, str] = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

_IANA_IF_TYPE_ENUM: dict[int, str] = {
    1: "other",
    6: "ethernetCsmacd",
    23: "ppp",
    24: "softwareLoopback",
    37: "atm",
    53: "propVirtual",
    54: "propMultiplexor",
    62: "fastEther",
    69: "fastEtherFX",
    71: "ieee80211",
    117: "gigabitEthernet",
    131: "tunnel",
    135: "l2vlan",
    136: "l3ipvlan",
    161: "ieee8023adLag",
    209: "bridge",
}

_TRUTH_VALUE_ENUM: dict[int, str] = {
    1: "true",
    2: "false",
}

_IP_FORWARDING_ENUM: dict[int, str] = {
    1: "forwarding",
    2: "notForwarding",
}

_IP_NET_TO_MEDIA_TYPE_ENUM: dict[int, str] = {
    1: "other",
    2: "invalid",
    3: "dynamic",
    4: "static",
}

_TCP_RTO_ALGORITHM_ENUM: dict[int, str] = {
    1: "other",
    2: "constant",
    3: "rsre",
    4: "vanj",
    5: "rfc2988",
}

_TCP_CONN_STATE_ENUM: dict[int, str] = {
    1: "closed",
    2: "listen",
    3: "synSent",
    4: "synReceived",
    5: "established",
    6: "finWait1",
    7: "finWait2",
    8: "closeWait",
    9: "lastAck",
    10: "closing",
    11: "timeWait",
    12: "deleteTCB",
}

_HR_DEVICE_STATUS_ENUM: dict[int, str] = {
    1: "unknown",
    2: "running",
    3: "warning",
    4: "testing",
    5: "down",
}

_HR_SW_RUN_TYPE_ENUM: dict[int, str] = {
    1: "unknown",
    2: "operatingSystem",
    3: "deviceDriver",
    4: "application",
}

_HR_SW_RUN_STATUS_ENUM: dict[int, str] = {
    1: "running",
    2: "runnable",
    3: "notRunnable",
    4: "invalid",
}

_ENTITY_SENSOR_TYPE_ENUM: dict[int, str] = {
    1: "other",
    2: "unknown",
    3: "voltsAC",
    4: "voltsDC",
    5: "amperes",
    6: "watts",
    7: "hertz",
    8: "celsius",
    9: "percentRH",
    10: "rpm",
    11: "cmm",
    12: "truthvalue",
}

_ENTITY_SENSOR_SCALE_ENUM: dict[int, str] = {
    1: "yocto",
    2: "zepto",
    3: "atto",
    4: "femto",
    5: "pico",
    6: "nano",
    7: "micro",
    8: "milli",
    9: "units",
    10: "kilo",
    11: "mega",
    12: "giga",
    13: "tera",
    14: "exa",
    15: "peta",
    16: "zetta",
    17: "yotta",
}

_ENTITY_SENSOR_STATUS_ENUM: dict[int, str] = {
    1: "ok",
    2: "unavailable",
    3: "nonoperational",
}

_CISCO_ENVMON_STATE_ENUM: dict[int, str] = {
    1: "normal",
    2: "warning",
    3: "critical",
    4: "shutdown",
    5: "notPresent",
    6: "notFunctioning",
}

_CISCO_POWER_SOURCE_ENUM: dict[int, str] = {
    1: "unknown",
    2: "ac",
    3: "dc",
    4: "externalPowerSupply",
    5: "internalRedundant",
}

_JUNIPER_OPERATING_STATE_ENUM: dict[int, str] = {
    1: "unknown",
    2: "running",
    3: "ready",
    4: "reset",
    5: "runningAtFullSpeed",
    6: "down",
    7: "standby",
}

_JUNIPER_FRU_STATE_ENUM: dict[int, str] = {
    1: "unknown",
    2: "empty",
    3: "present",
    4: "ready",
    5: "announceOnline",
    6: "online",
    7: "anounceOffline",
    8: "offline",
    9: "diagnostic",
    10: "standby",
}

_BGP_PEER_STATE_ENUM: dict[int, str] = {
    1: "idle",
    2: "connect",
    3: "active",
    4: "opensent",
    5: "openconfirm",
    6: "established",
}

_BGP_ADMIN_STATUS_ENUM: dict[int, str] = {
    1: "stop",
    2: "start",
}

_OSPF_ADMIN_STAT_ENUM: dict[int, str] = {
    1: "enabled",
    2: "disabled",
}

_OSPF_IF_STATE_ENUM: dict[int, str] = {
    1: "down",
    2: "loopback",
    3: "waiting",
    4: "pointToPoint",
    5: "designatedRouter",
    6: "backupDesignatedRouter",
    7: "otherDesignatedRouter",
}

_OSPF_NBR_STATE_ENUM: dict[int, str] = {
    1: "down",
    2: "attempt",
    3: "init",
    4: "twoWay",
    5: "exchangeStart",
    6: "exchange",
    7: "loading",
    8: "full",
}

_LLDP_CHASSIS_SUBTYPE_ENUM: dict[int, str] = {
    1: "chassisComponent",
    2: "interfaceAlias",
    3: "portComponent",
    4: "macAddress",
    5: "networkAddress",
    6: "interfaceName",
    7: "local",
}

_LLDP_PORT_SUBTYPE_ENUM: dict[int, str] = {
    1: "interfaceAlias",
    2: "portComponent",
    3: "macAddress",
    4: "networkAddress",
    5: "interfaceName",
    6: "agentCircuitId",
    7: "local",
}

_FORTINET_HA_MODE_ENUM: dict[int, str] = {
    1: "standalone",
    2: "activeActive",
    3: "activePassive",
}

_FORTINET_VPN_STATUS_ENUM: dict[int, str] = {
    1: "down",
    2: "up",
}


# ---------------------------------------------------------------------------
# MibEntry Dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MibEntry:
    """Metadata descriptor for a single SNMP MIB object definition."""

    oid: str
    name: str
    module: str
    syntax: str
    access: str = "read-only"
    unit: str = ""
    vendor: str = "generic"
    is_counter: bool = False
    description: str = ""
    enum_values: dict[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        canonical_oid = normalize_oid(self.oid)
        object.__setattr__(self, "oid", canonical_oid)
        object.__setattr__(self, "name", self.name.strip())
        object.__setattr__(self, "module", self.module.strip())
        object.__setattr__(self, "syntax", self.syntax.strip())
        object.__setattr__(self, "access", self.access.strip().lower())
        object.__setattr__(self, "vendor", self.vendor.strip().lower() or "generic")

    @property
    def full_name(self) -> str:
        """Return canonical ``MODULE::objectName`` identifier."""
        return f"{self.module}::{self.name}"

    @property
    def oid_tuple(self) -> tuple[int, ...]:
        """Return integer arc tuple for numeric ordering and prefix comparisons."""
        return tuple(int(part) for part in self.oid.split("."))

    @property
    def is_64bit_counter(self) -> bool:
        """Return True if the SMI syntax is Counter64."""
        return self.syntax.lower() == "counter64"

    @property
    def is_32bit_counter(self) -> bool:
        """Return True if the SMI syntax is Counter32."""
        return self.syntax.lower() in {"counter32", "counter"}

    def format_enum(self, int_val: int) -> str | None:
        """Translate an integer enum code to its symbolic label, or None if unknown."""
        if not self.enum_values:
            return None
        return self.enum_values.get(int_val)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this MIB entry into a JSON-compatible dictionary."""
        return {
            "oid": self.oid,
            "name": self.name,
            "full_name": self.full_name,
            "module": self.module,
            "syntax": self.syntax,
            "access": self.access,
            "unit": self.unit,
            "vendor": self.vendor,
            "is_counter": self.is_counter,
            "description": self.description,
            "enum_values": dict(self.enum_values),
        }


# ---------------------------------------------------------------------------
# Built-in Standard & Enterprise SNMP MIB Catalog (195 Real OIDs)
# ---------------------------------------------------------------------------


def _entry(
    oid: str,
    name: str,
    module: str,
    syntax: str,
    *,
    access: str = "read-only",
    unit: str = "",
    vendor: str = "generic",
    is_counter: bool = False,
    description: str = "",
    enum_values: dict[int, str] | None = None,
) -> MibEntry:
    return MibEntry(
        oid=oid,
        name=name,
        module=module,
        syntax=syntax,
        access=access,
        unit=unit,
        vendor=vendor,
        is_counter=is_counter,
        description=description,
        enum_values=dict(enum_values) if enum_values else {},
    )


BUILTIN_MIB_ENTRIES: tuple[MibEntry, ...] = (
    # =========================================================================
    # 1. RFC1213-MIB (MIB-II System, Interfaces Scalar, IP, ICMP, SNMP)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.1.1",
        "sysDescr",
        "RFC1213-MIB",
        "DisplayString",
        description="Full textual identification of hardware, OS, and networking software.",
    ),
    _entry(
        "1.3.6.1.2.1.1.2",
        "sysObjectID",
        "RFC1213-MIB",
        "OBJECT IDENTIFIER",
        description="Vendor authoritative OID identifying the hardware/software platform.",
    ),
    _entry(
        "1.3.6.1.2.1.1.3",
        "sysUpTime",
        "RFC1213-MIB",
        "TimeTicks",
        unit="centiseconds",
        description="Time (in hundredths of a second) since the SNMP management entity re-initialized.",
    ),
    _entry(
        "1.3.6.1.2.1.1.4",
        "sysContact",
        "RFC1213-MIB",
        "DisplayString",
        access="read-write",
        description="Textual identification of the administrative contact person for this managed node.",
    ),
    _entry(
        "1.3.6.1.2.1.1.5",
        "sysName",
        "RFC1213-MIB",
        "DisplayString",
        access="read-write",
        description="Administratively assigned FQDN or hostname for this managed node.",
    ),
    _entry(
        "1.3.6.1.2.1.1.6",
        "sysLocation",
        "RFC1213-MIB",
        "DisplayString",
        access="read-write",
        description="Physical location of this node (e.g. data center, rack, cage).",
    ),
    _entry(
        "1.3.6.1.2.1.1.7",
        "sysServices",
        "RFC1213-MIB",
        "INTEGER",
        description="Bitmask indicating the OSI protocol layers for which this entity offers services.",
    ),
    _entry(
        "1.3.6.1.2.1.2.1",
        "ifNumber",
        "RFC1213-MIB",
        "INTEGER",
        unit="interfaces",
        description="Total number of network interfaces present on this system.",
    ),
    _entry(
        "1.3.6.1.2.1.4.1",
        "ipForwarding",
        "RFC1213-MIB",
        "INTEGER",
        access="read-write",
        enum_values=_IP_FORWARDING_ENUM,
        description="Indicates whether this entity is acting as an IP router or host.",
    ),
    _entry(
        "1.3.6.1.2.1.4.2",
        "ipDefaultTTL",
        "RFC1213-MIB",
        "INTEGER",
        access="read-write",
        unit="hops",
        description="Default Time-To-Live value inserted into IPv4 headers generated by this entity.",
    ),
    _entry(
        "1.3.6.1.2.1.4.3",
        "ipInReceives",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total input IP datagrams received from interfaces, including those in error.",
    ),
    _entry(
        "1.3.6.1.2.1.4.4",
        "ipInHdrErrors",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Input IP datagrams discarded due to header errors (checksum, version, TTL).",
    ),
    _entry(
        "1.3.6.1.2.1.4.5",
        "ipInAddrErrors",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Input IP datagrams discarded due to invalid destination IP address.",
    ),
    _entry(
        "1.3.6.1.2.1.4.6",
        "ipForwDatagrams",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Input datagrams for which this entity was not final destination and attempted forwarding.",
    ),
    _entry(
        "1.3.6.1.2.1.4.9",
        "ipInDelivers",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total input datagrams successfully delivered to IP user-protocols (TCP/UDP/ICMP).",
    ),
    _entry(
        "1.3.6.1.2.1.4.10",
        "ipOutRequests",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total IP datagrams supplied by local upper-layer protocols for transmission.",
    ),
    _entry(
        "1.3.6.1.2.1.4.11",
        "ipOutDiscards",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Output IP datagrams discarded despite no route problem (e.g. buffer exhaustion).",
    ),
    _entry(
        "1.3.6.1.2.1.4.12",
        "ipOutNoRoutes",
        "RFC1213-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="IP datagrams discarded because no route could be found to reach the destination.",
    ),
    _entry(
        "1.3.6.1.2.1.5.1",
        "icmpInMsgs",
        "RFC1213-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="Total number of ICMP messages received by the entity.",
    ),
    _entry(
        "1.3.6.1.2.1.5.2",
        "icmpInErrors",
        "RFC1213-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="ICMP messages received with ICMP-specific errors (bad checksum, bad length).",
    ),
    _entry(
        "1.3.6.1.2.1.5.8",
        "icmpInEchos",
        "RFC1213-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="Number of ICMP Echo (request) messages received.",
    ),
    _entry(
        "1.3.6.1.2.1.5.22",
        "icmpOutEchoReps",
        "RFC1213-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="Number of ICMP Echo Reply messages sent.",
    ),
    _entry(
        "1.3.6.1.2.1.11.1",
        "snmpInPkts",
        "RFC1213-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Total number of messages delivered to the SNMP entity from the transport service.",
    ),
    _entry(
        "1.3.6.1.2.1.11.2",
        "snmpOutPkts",
        "RFC1213-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Total number of SNMP messages passed from the SNMP protocol entity to transport.",
    ),

    # =========================================================================
    # 2. IF-MIB (RFC 2863 Interfaces Group: 32-bit & 64-bit High-Capacity)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.2.2.1.1",
        "ifIndex",
        "IF-MIB",
        "InterfaceIndex",
        description="Unique positive integer value identifying each network interface.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.2",
        "ifDescr",
        "IF-MIB",
        "DisplayString",
        description="Textual description of the interface (manufacturer, product, hardware version).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.3",
        "ifType",
        "IF-MIB",
        "IANAifType",
        enum_values=_IANA_IF_TYPE_ENUM,
        description="Type of interface distinguished according to the physical/link protocol.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.4",
        "ifMtu",
        "IF-MIB",
        "INTEGER",
        unit="bytes",
        description="Maximum transmission unit (largest datagram) supported on this interface.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.5",
        "ifSpeed",
        "IF-MIB",
        "Gauge32",
        unit="bps",
        description="Estimate of the interface's current bandwidth in bits per second (capped at 4.29 Gbps).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.6",
        "ifPhysAddress",
        "IF-MIB",
        "PhysAddress",
        description="Interface MAC / link-layer physical address.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.7",
        "ifAdminStatus",
        "IF-MIB",
        "INTEGER",
        access="read-write",
        enum_values=_IF_ADMIN_STATUS_ENUM,
        description="Desired administrative state of the interface (up, down, testing).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.8",
        "ifOperStatus",
        "IF-MIB",
        "INTEGER",
        enum_values=_IF_OPER_STATUS_ENUM,
        description="Current operational link state of the interface.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.9",
        "ifLastChange",
        "IF-MIB",
        "TimeTicks",
        unit="centiseconds",
        description="Value of sysUpTime at the time the interface entered its current operational state.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.10",
        "ifInOctets",
        "IF-MIB",
        "Counter32",
        unit="octets",
        is_counter=True,
        description="Total octets received on the interface, including framing characters (32-bit).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.11",
        "ifInUcastPkts",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Number of unicast packets delivered by this sub-layer to a higher sub-layer.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.13",
        "ifInDiscards",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Inbound packets discarded even though no errors prevented delivery (e.g. buffer full).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.14",
        "ifInErrors",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Inbound packets containing errors preventing delivery to higher-layer protocols.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.15",
        "ifInUnknownProtos",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Inbound packets discarded because of an unknown or unsupported protocol.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.16",
        "ifOutOctets",
        "IF-MIB",
        "Counter32",
        unit="octets",
        is_counter=True,
        description="Total octets transmitted out of the interface, including framing characters (32-bit).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.17",
        "ifOutUcastPkts",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Total unicast packets requested by higher-level protocols for transmission.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.19",
        "ifOutDiscards",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Outbound packets discarded despite no transmission errors (e.g. QoS tail drop).",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.20",
        "ifOutErrors",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Outbound packets that could not be transmitted because of errors.",
    ),
    _entry(
        "1.3.6.1.2.1.2.2.1.21",
        "ifOutQLen",
        "IF-MIB",
        "Gauge32",
        unit="packets",
        description="Length of the output packet queue in packets.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.1",
        "ifName",
        "IF-MIB",
        "DisplayString",
        description="Textual name of the interface assigned by the local device (e.g. Gi0/0/1, eth0).",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.2",
        "ifInMulticastPkts",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Packets delivered to higher sub-layer addressed to a multicast address.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.3",
        "ifInBroadcastPkts",
        "IF-MIB",
        "Counter32",
        unit="packets",
        is_counter=True,
        description="Packets delivered to higher sub-layer addressed to a broadcast address.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.6",
        "ifHCInOctets",
        "IF-MIB",
        "Counter64",
        unit="octets",
        is_counter=True,
        description="High-capacity 64-bit counter of total octets received on the interface.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.7",
        "ifHCInUcastPkts",
        "IF-MIB",
        "Counter64",
        unit="packets",
        is_counter=True,
        description="High-capacity 64-bit counter of unicast packets received on the interface.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.10",
        "ifHCOutOctets",
        "IF-MIB",
        "Counter64",
        unit="octets",
        is_counter=True,
        description="High-capacity 64-bit counter of total octets transmitted out of the interface.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.11",
        "ifHCOutUcastPkts",
        "IF-MIB",
        "Counter64",
        unit="packets",
        is_counter=True,
        description="High-capacity 64-bit counter of unicast packets transmitted on the interface.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.15",
        "ifHighSpeed",
        "IF-MIB",
        "Gauge32",
        unit="Mbps",
        description="Estimate of interface bandwidth in units of 1,000,000 bits per second (Mbps).",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.17",
        "ifConnectorPresent",
        "IF-MIB",
        "TruthValue",
        enum_values=_TRUTH_VALUE_ENUM,
        description="True if the interface sublayer has a physical connector.",
    ),
    _entry(
        "1.3.6.1.2.1.31.1.1.1.18",
        "ifAlias",
        "IF-MIB",
        "DisplayString",
        access="read-write",
        description="Administratively configured interface description / circuit ID.",
    ),

    # =========================================================================
    # 3. IP-MIB (RFC 4293 IPv4/IPv6 Address, ARP, & System Stats)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.4.20.1.1",
        "ipAdEntAddr",
        "IP-MIB",
        "IpAddress",
        description="IPv4 address to which this entry's addressing information pertains.",
    ),
    _entry(
        "1.3.6.1.2.1.4.20.1.2",
        "ipAdEntIfIndex",
        "IP-MIB",
        "INTEGER",
        description="Interface index associated with this IPv4 address entry.",
    ),
    _entry(
        "1.3.6.1.2.1.4.20.1.3",
        "ipAdEntNetMask",
        "IP-MIB",
        "IpAddress",
        description="Subnet mask associated with the IPv4 address of this entry.",
    ),
    _entry(
        "1.3.6.1.2.1.4.22.1.1",
        "ipNetToMediaIfIndex",
        "IP-MIB",
        "INTEGER",
        description="Interface index on which this ARP mapping is effective.",
    ),
    _entry(
        "1.3.6.1.2.1.4.22.1.2",
        "ipNetToMediaPhysAddress",
        "IP-MIB",
        "PhysAddress",
        description="Media-dependent physical (MAC) address mapped by ARP.",
    ),
    _entry(
        "1.3.6.1.2.1.4.22.1.3",
        "ipNetToMediaNetAddress",
        "IP-MIB",
        "IpAddress",
        description="IPv4 address corresponding to the media-dependent physical address.",
    ),
    _entry(
        "1.3.6.1.2.1.4.22.1.4",
        "ipNetToMediaType",
        "IP-MIB",
        "INTEGER",
        enum_values=_IP_NET_TO_MEDIA_TYPE_ENUM,
        description="Type of ARP mapping (other, invalid, dynamic, static).",
    ),
    _entry(
        "1.3.6.1.2.1.4.31.1.1.4",
        "ipSystemStatsHCInReceives",
        "IP-MIB",
        "Counter64",
        unit="packets",
        is_counter=True,
        description="64-bit count of total input IP datagrams received per IP version.",
    ),
    _entry(
        "1.3.6.1.2.1.4.31.1.1.6",
        "ipSystemStatsHCInOctets",
        "IP-MIB",
        "Counter64",
        unit="octets",
        is_counter=True,
        description="64-bit count of total octets received in input IP datagrams.",
    ),
    _entry(
        "1.3.6.1.2.1.4.31.1.1.19",
        "ipSystemStatsHCInDelivers",
        "IP-MIB",
        "Counter64",
        unit="packets",
        is_counter=True,
        description="64-bit count of input IP datagrams delivered to upper-layer protocols.",
    ),
    _entry(
        "1.3.6.1.2.1.4.31.1.1.21",
        "ipSystemStatsHCOutRequests",
        "IP-MIB",
        "Counter64",
        unit="packets",
        is_counter=True,
        description="64-bit count of IP datagrams supplied locally for transmission.",
    ),
    _entry(
        "1.3.6.1.2.1.4.31.1.1.31",
        "ipSystemStatsHCOutOctets",
        "IP-MIB",
        "Counter64",
        unit="octets",
        is_counter=True,
        description="64-bit count of total octets in transmitted IP datagrams.",
    ),

    # =========================================================================
    # 4. TCP-MIB (RFC 4022 Transmission Control Protocol Statistics)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.6.1",
        "tcpRtoAlgorithm",
        "TCP-MIB",
        "INTEGER",
        enum_values=_TCP_RTO_ALGORITHM_ENUM,
        description="Algorithm used to determine the timeout value for retransmitting unacknowledged octets.",
    ),
    _entry(
        "1.3.6.1.2.1.6.4",
        "tcpMaxConn",
        "TCP-MIB",
        "INTEGER",
        unit="connections",
        description="Limit on the total number of TCP connections the entity can support (-1 if dynamic).",
    ),
    _entry(
        "1.3.6.1.2.1.6.5",
        "tcpActiveOpens",
        "TCP-MIB",
        "Counter32",
        unit="connections",
        is_counter=True,
        description="Times TCP connections made direct transition from CLOSED to SYN-SENT.",
    ),
    _entry(
        "1.3.6.1.2.1.6.6",
        "tcpPassiveOpens",
        "TCP-MIB",
        "Counter32",
        unit="connections",
        is_counter=True,
        description="Times TCP connections made direct transition from LISTEN to SYN-RCVD.",
    ),
    _entry(
        "1.3.6.1.2.1.6.7",
        "tcpAttemptFails",
        "TCP-MIB",
        "Counter32",
        unit="connections",
        is_counter=True,
        description="Times TCP connections transitioned to CLOSED from SYN-SENT or SYN-RCVD.",
    ),
    _entry(
        "1.3.6.1.2.1.6.8",
        "tcpEstabResets",
        "TCP-MIB",
        "Counter32",
        unit="connections",
        is_counter=True,
        description="Times TCP connections transitioned to CLOSED directly from ESTABLISHED or CLOSE-WAIT.",
    ),
    _entry(
        "1.3.6.1.2.1.6.9",
        "tcpCurrEstab",
        "TCP-MIB",
        "Gauge32",
        unit="connections",
        description="Number of TCP connections currently in ESTABLISHED or CLOSE-WAIT state.",
    ),
    _entry(
        "1.3.6.1.2.1.6.10",
        "tcpInSegs",
        "TCP-MIB",
        "Counter32",
        unit="segments",
        is_counter=True,
        description="Total number of TCP segments received, including those received in error.",
    ),
    _entry(
        "1.3.6.1.2.1.6.11",
        "tcpOutSegs",
        "TCP-MIB",
        "Counter32",
        unit="segments",
        is_counter=True,
        description="Total number of TCP segments sent, excluding retransmissions.",
    ),
    _entry(
        "1.3.6.1.2.1.6.12",
        "tcpRetransSegs",
        "TCP-MIB",
        "Counter32",
        unit="segments",
        is_counter=True,
        description="Total number of TCP segments retransmitted.",
    ),
    _entry(
        "1.3.6.1.2.1.6.13.1.1",
        "tcpConnState",
        "TCP-MIB",
        "INTEGER",
        access="read-write",
        enum_values=_TCP_CONN_STATE_ENUM,
        description="Current state of a specific TCP connection.",
    ),
    _entry(
        "1.3.6.1.2.1.6.14",
        "tcpInErrs",
        "TCP-MIB",
        "Counter32",
        unit="segments",
        is_counter=True,
        description="Total number of TCP segments received in error (e.g. bad TCP checksum).",
    ),
    _entry(
        "1.3.6.1.2.1.6.15",
        "tcpOutRsts",
        "TCP-MIB",
        "Counter32",
        unit="segments",
        is_counter=True,
        description="Number of TCP segments sent containing the RST flag.",
    ),

    # =========================================================================
    # 5. UDP-MIB (RFC 4113 User Datagram Protocol Statistics)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.7.1",
        "udpInDatagrams",
        "UDP-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total number of UDP datagrams delivered to UDP users (32-bit).",
    ),
    _entry(
        "1.3.6.1.2.1.7.2",
        "udpNoPorts",
        "UDP-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total received UDP datagrams for which there was no application at destination port.",
    ),
    _entry(
        "1.3.6.1.2.1.7.3",
        "udpInErrors",
        "UDP-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Received UDP datagrams that could not be delivered for reasons other than no-port.",
    ),
    _entry(
        "1.3.6.1.2.1.7.4",
        "udpOutDatagrams",
        "UDP-MIB",
        "Counter32",
        unit="datagrams",
        is_counter=True,
        description="Total number of UDP datagrams sent from this entity (32-bit).",
    ),
    _entry(
        "1.3.6.1.2.1.7.8",
        "udpHCInDatagrams",
        "UDP-MIB",
        "Counter64",
        unit="datagrams",
        is_counter=True,
        description="Total number of UDP datagrams delivered to UDP users (64-bit).",
    ),
    _entry(
        "1.3.6.1.2.1.7.9",
        "udpHCOutDatagrams",
        "UDP-MIB",
        "Counter64",
        unit="datagrams",
        is_counter=True,
        description="Total number of UDP datagrams sent from this entity (64-bit).",
    ),

    # =========================================================================
    # 6. HOST-RESOURCES-MIB (RFC 2790 Server & Appliance OS/Storage/CPU)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.25.1.1",
        "hrSystemUptime",
        "HOST-RESOURCES-MIB",
        "TimeTicks",
        unit="centiseconds",
        description="Time since the host operating system was last initialized.",
    ),
    _entry(
        "1.3.6.1.2.1.25.1.5",
        "hrSystemNumUsers",
        "HOST-RESOURCES-MIB",
        "Gauge32",
        unit="users",
        description="Number of user sessions for which this host is storing state information.",
    ),
    _entry(
        "1.3.6.1.2.1.25.1.6",
        "hrSystemProcesses",
        "HOST-RESOURCES-MIB",
        "Gauge32",
        unit="processes",
        description="Number of process contexts currently loaded or running on this system.",
    ),
    _entry(
        "1.3.6.1.2.1.25.1.7",
        "hrSystemMaxProcesses",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        unit="processes",
        description="Maximum number of process contexts this system can support.",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.2",
        "hrMemorySize",
        "HOST-RESOURCES-MIB",
        "KBytes",
        unit="KiB",
        description="Amount of physical main memory (RAM) contained by the host in kilobytes.",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.3.1.1",
        "hrStorageIndex",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        description="Unique index for each logical storage area on the host.",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.3.1.3",
        "hrStorageDescr",
        "HOST-RESOURCES-MIB",
        "DisplayString",
        description="Description of the type and instance of the storage (e.g. '/', 'Physical memory').",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.3.1.4",
        "hrStorageAllocationUnits",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        unit="bytes",
        description="Size in bytes of the data blocks allocated from this storage pool.",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.3.1.5",
        "hrStorageSize",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        unit="blocks",
        description="Total size of the storage represented by this entry in hrStorageAllocationUnits.",
    ),
    _entry(
        "1.3.6.1.2.1.25.2.3.1.6",
        "hrStorageUsed",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        unit="blocks",
        description="Amount of storage allocated in hrStorageAllocationUnits.",
    ),
    _entry(
        "1.3.6.1.2.1.25.3.2.1.5",
        "hrDeviceStatus",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        enum_values=_HR_DEVICE_STATUS_ENUM,
        description="Current operational state of the hardware device described by this entry.",
    ),
    _entry(
        "1.3.6.1.2.1.25.3.3.1.2",
        "hrProcessorLoad",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        unit="%",
        description="Average percentage of time that this processor was not idle over the last minute.",
    ),
    _entry(
        "1.3.6.1.2.1.25.4.2.1.2",
        "hrSWRunName",
        "HOST-RESOURCES-MIB",
        "InternationalDisplayString",
        description="Textual description of a running piece of software (process/daemon name).",
    ),
    _entry(
        "1.3.6.1.2.1.25.4.2.1.6",
        "hrSWRunType",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        enum_values=_HR_SW_RUN_TYPE_ENUM,
        description="Type of this running software entry.",
    ),
    _entry(
        "1.3.6.1.2.1.25.4.2.1.7",
        "hrSWRunStatus",
        "HOST-RESOURCES-MIB",
        "INTEGER",
        enum_values=_HR_SW_RUN_STATUS_ENUM,
        description="Status of this running software process.",
    ),

    # =========================================================================
    # 7. UCD-SNMP-MIB (Net-SNMP Linux/Unix Load, Memory, CPU, Disk I/O)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.2021.4.3",
        "memTotalSwap",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of swap space configured for this host.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.4",
        "memAvailSwap",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of swap space currently unused/available.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.5",
        "memTotalReal",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of physical RAM installed on this host.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.6",
        "memAvailReal",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of physical RAM currently unused/free.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.11",
        "memTotalFree",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of memory free or available for use (RAM + swap).",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.13",
        "memShared",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of real/virtual memory currently allocated for shared use.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.14",
        "memBuffer",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of real/virtual memory currently allocated as kernel buffers.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.4.15",
        "memCached",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="KiB",
        vendor="linux",
        description="Total amount of real/virtual memory currently allocated as page cache.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.10.1.2",
        "laNames",
        "UCD-SNMP-MIB",
        "DisplayString",
        vendor="linux",
        description="Text label for load average entry (Load-1, Load-5, Load-15).",
    ),
    _entry(
        "1.3.6.1.4.1.2021.10.1.3",
        "laLoad",
        "UCD-SNMP-MIB",
        "DisplayString",
        vendor="linux",
        description="1-, 5-, and 15-minute OS run-queue load averages as formatted strings.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.10.1.5",
        "laLoadInt",
        "UCD-SNMP-MIB",
        "INTEGER",
        vendor="linux",
        description="Load average multiplied by 100 as an integer.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.9",
        "ssCpuUser",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="%",
        vendor="linux",
        description="Percentage of CPU time spent executing user-space processes.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.10",
        "ssCpuSystem",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="%",
        vendor="linux",
        description="Percentage of CPU time spent executing in kernel/system mode.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.11",
        "ssCpuIdle",
        "UCD-SNMP-MIB",
        "INTEGER",
        unit="%",
        vendor="linux",
        description="Percentage of CPU time spent idle.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.50",
        "ssCpuRawUser",
        "UCD-SNMP-MIB",
        "Counter32",
        unit="ticks",
        vendor="linux",
        is_counter=True,
        description="Cumulative CPU ticks spent in user mode.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.52",
        "ssCpuRawSystem",
        "UCD-SNMP-MIB",
        "Counter32",
        unit="ticks",
        vendor="linux",
        is_counter=True,
        description="Cumulative CPU ticks spent in kernel system mode.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.53",
        "ssCpuRawIdle",
        "UCD-SNMP-MIB",
        "Counter32",
        unit="ticks",
        vendor="linux",
        is_counter=True,
        description="Cumulative CPU ticks spent idle.",
    ),
    _entry(
        "1.3.6.1.4.1.2021.11.54",
        "ssCpuRawWait",
        "UCD-SNMP-MIB",
        "Counter32",
        unit="ticks",
        vendor="linux",
        is_counter=True,
        description="Cumulative CPU ticks spent waiting on I/O.",
    ),

    # =========================================================================
    # 8. ENTITY-SENSOR-MIB (RFC 3433 Physical Chassis Sensors)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.99.1.1.1.1",
        "entPhySensorType",
        "ENTITY-SENSOR-MIB",
        "EntitySensorDataType",
        enum_values=_ENTITY_SENSOR_TYPE_ENUM,
        description="Type of physical measurement reported by this sensor (celsius, rpm, watts, volts).",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.2",
        "entPhySensorScale",
        "ENTITY-SENSOR-MIB",
        "EntitySensorDataScale",
        enum_values=_ENTITY_SENSOR_SCALE_ENUM,
        description="SI exponent scale factor applied to entPhySensorValue.",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.3",
        "entPhySensorPrecision",
        "ENTITY-SENSOR-MIB",
        "EntitySensorPrecision",
        description="Number of decimal places of precision in fixed-point entPhySensorValue.",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.4",
        "entPhySensorValue",
        "ENTITY-SENSOR-MIB",
        "EntitySensorValue",
        description="Most recent measurement obtained by the agent for this physical sensor.",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.5",
        "entPhySensorOperStatus",
        "ENTITY-SENSOR-MIB",
        "EntitySensorStatus",
        enum_values=_ENTITY_SENSOR_STATUS_ENUM,
        description="Operational status of the physical sensor (ok, unavailable, nonoperational).",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.6",
        "entPhySensorUnitsDisplay",
        "ENTITY-SENSOR-MIB",
        "SnmpAdminString",
        description="Human-readable measurement unit string for this sensor.",
    ),
    _entry(
        "1.3.6.1.2.1.99.1.1.1.7",
        "entPhySensorValueTimeStamp",
        "ENTITY-SENSOR-MIB",
        "TimeStamp",
        unit="centiseconds",
        description="Value of sysUpTime when entPhySensorValue was last updated.",
    ),

    # =========================================================================
    # 9. CISCO-PROCESS-MIB (Cisco IOS / IOS-XE / IOS-XR / NX-OS CPU)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.2",
        "cpmCPUTotalPhysicalIndex",
        "CISCO-PROCESS-MIB",
        "EntPhysicalIndexOrZero",
        vendor="cisco",
        description="Entity physical index corresponding to this CPU entity.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.3",
        "cpmCPUTotal5sec",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 5-second period (deprecated).",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.4",
        "cpmCPUTotal1min",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 1-minute period (deprecated).",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.5",
        "cpmCPUTotal5min",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 5-minute period (deprecated).",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.6",
        "cpmCPUTotal5secRev",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 5-second period.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.7",
        "cpmCPUTotal1minRev",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 1-minute period.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.8",
        "cpmCPUTotal5minRev",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="%",
        vendor="cisco",
        description="Overall CPU busy percentage in the last 5-minute period.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.12",
        "cpmCPUMemoryUsed",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="KiB",
        vendor="cisco",
        description="Total amount of memory currently in use by this CPU.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.109.1.1.1.1.13",
        "cpmCPUMemoryFree",
        "CISCO-PROCESS-MIB",
        "Gauge32",
        unit="KiB",
        vendor="cisco",
        description="Total amount of free memory available to this CPU.",
    ),

    # =========================================================================
    # 10. CISCO-MEMORY-POOL-MIB (Cisco Memory Pools)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.2",
        "ciscoMemoryPoolName",
        "CISCO-MEMORY-POOL-MIB",
        "DisplayString",
        vendor="cisco",
        description="Textual name of the Cisco memory pool (e.g. Processor, I/O).",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.3",
        "ciscoMemoryPoolAlternate",
        "CISCO-MEMORY-POOL-MIB",
        "INTEGER",
        vendor="cisco",
        description="Alternate memory pool index used when this pool is exhausted (0 if none).",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.4",
        "ciscoMemoryPoolValid",
        "CISCO-MEMORY-POOL-MIB",
        "TruthValue",
        vendor="cisco",
        enum_values=_TRUTH_VALUE_ENUM,
        description="Indicates whether the remaining fields in this memory pool entry are valid.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.5",
        "ciscoMemoryPoolUsed",
        "CISCO-MEMORY-POOL-MIB",
        "Gauge32",
        unit="bytes",
        vendor="cisco",
        description="Number of bytes from the memory pool currently in use.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.6",
        "ciscoMemoryPoolFree",
        "CISCO-MEMORY-POOL-MIB",
        "Gauge32",
        unit="bytes",
        vendor="cisco",
        description="Number of bytes from the memory pool currently unused.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.48.1.1.1.7",
        "ciscoMemoryPoolLargestFree",
        "CISCO-MEMORY-POOL-MIB",
        "Gauge32",
        unit="bytes",
        vendor="cisco",
        description="Largest contiguous block of free bytes in the memory pool.",
    ),

    # =========================================================================
    # 11. CISCO-ENVMON-MIB (Cisco Voltage, Temperature, Fan & PSU Sensors)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.9.9.13.1.2.1.2",
        "ciscoEnvMonVoltageStatusDescr",
        "CISCO-ENVMON-MIB",
        "DisplayString",
        vendor="cisco",
        description="Textual description of the voltage testpoint being monitored.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.2.1.3",
        "ciscoEnvMonVoltageStatusValue",
        "CISCO-ENVMON-MIB",
        "INTEGER",
        unit="mV",
        vendor="cisco",
        description="Current voltage measurement at the testpoint in millivolts.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.2.1.7",
        "ciscoEnvMonVoltageState",
        "CISCO-ENVMON-MIB",
        "CiscoEnvMonState",
        vendor="cisco",
        enum_values=_CISCO_ENVMON_STATE_ENUM,
        description="Current operational state of the monitored voltage rail.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.3.1.2",
        "ciscoEnvMonTemperatureStatusDescr",
        "CISCO-ENVMON-MIB",
        "DisplayString",
        vendor="cisco",
        description="Textual description of the chassis temperature sensor.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.3.1.3",
        "ciscoEnvMonTemperatureStatusValue",
        "CISCO-ENVMON-MIB",
        "Gauge32",
        unit="celsius",
        vendor="cisco",
        description="Current temperature measurement at the testpoint in degrees Celsius.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.3.1.4",
        "ciscoEnvMonTemperatureThreshold",
        "CISCO-ENVMON-MIB",
        "INTEGER",
        unit="celsius",
        vendor="cisco",
        description="Temperature threshold above which a shutdown notification is generated.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.3.1.6",
        "ciscoEnvMonTemperatureState",
        "CISCO-ENVMON-MIB",
        "CiscoEnvMonState",
        vendor="cisco",
        enum_values=_CISCO_ENVMON_STATE_ENUM,
        description="Current operational state of the temperature testpoint.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.4.1.2",
        "ciscoEnvMonFanStatusDescr",
        "CISCO-ENVMON-MIB",
        "DisplayString",
        vendor="cisco",
        description="Textual description of the chassis cooling fan.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.4.1.3",
        "ciscoEnvMonFanState",
        "CISCO-ENVMON-MIB",
        "CiscoEnvMonState",
        vendor="cisco",
        enum_values=_CISCO_ENVMON_STATE_ENUM,
        description="Current operational state of the chassis cooling fan.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.5.1.2",
        "ciscoEnvMonSupplyStatusDescr",
        "CISCO-ENVMON-MIB",
        "DisplayString",
        vendor="cisco",
        description="Textual description of the power supply unit being instrumented.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.5.1.3",
        "ciscoEnvMonSupplyState",
        "CISCO-ENVMON-MIB",
        "CiscoEnvMonState",
        vendor="cisco",
        enum_values=_CISCO_ENVMON_STATE_ENUM,
        description="Current operational state of the power supply.",
    ),
    _entry(
        "1.3.6.1.4.1.9.9.13.1.5.1.4",
        "ciscoEnvMonSupplySource",
        "CISCO-ENVMON-MIB",
        "INTEGER",
        vendor="cisco",
        enum_values=_CISCO_POWER_SOURCE_ENUM,
        description="Power supply input source type (AC, DC, external, redundant).",
    ),

    # =========================================================================
    # 12. JUNIPER-MIB (Juniper Junos Chassis, Routing Engine CPU/Mem/Temp/FRU)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.2636.3.1.2",
        "jnxBoxDescr",
        "JUNIPER-MIB",
        "DisplayString",
        vendor="juniper",
        description="Hardware model description of the Juniper chassis.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.3",
        "jnxBoxSerialNo",
        "JUNIPER-MIB",
        "DisplayString",
        vendor="juniper",
        description="Chassis serial number of the Juniper network device.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.5",
        "jnxOperatingDescr",
        "JUNIPER-MIB",
        "DisplayString",
        vendor="juniper",
        description="Name/description of the Juniper chassis component (RE, FPC, PEM, Fan).",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.6",
        "jnxOperatingState",
        "JUNIPER-MIB",
        "INTEGER",
        vendor="juniper",
        enum_values=_JUNIPER_OPERATING_STATE_ENUM,
        description="Operational state of the Juniper chassis component.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.7",
        "jnxOperatingTemp",
        "JUNIPER-MIB",
        "Gauge32",
        unit="celsius",
        vendor="juniper",
        description="Temperature of the Juniper component in degrees Celsius (0 if unsupported).",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.8",
        "jnxOperatingCPU",
        "JUNIPER-MIB",
        "Gauge32",
        unit="%",
        vendor="juniper",
        description="CPU utilization percentage of this Juniper Routing Engine or FPC.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.9",
        "jnxOperatingISR",
        "JUNIPER-MIB",
        "Gauge32",
        unit="%",
        vendor="juniper",
        description="CPU time spent in interrupt service routines (ISR) percentage.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.10",
        "jnxOperatingDRAMSize",
        "JUNIPER-MIB",
        "INTEGER",
        unit="bytes",
        vendor="juniper",
        description="Total DRAM size installed on this Juniper Routing Engine or linecard.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.11",
        "jnxOperatingBuffer",
        "JUNIPER-MIB",
        "Gauge32",
        unit="%",
        vendor="juniper",
        description="Memory buffer utilization percentage on the Routing Engine or FPC.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.13.1.15",
        "jnxOperatingMemory",
        "JUNIPER-MIB",
        "INTEGER",
        unit="MiB",
        vendor="juniper",
        description="Total installed memory in megabytes for this Juniper component.",
    ),
    _entry(
        "1.3.6.1.4.1.2636.3.1.15.1.8",
        "jnxFruState",
        "JUNIPER-MIB",
        "INTEGER",
        vendor="juniper",
        enum_values=_JUNIPER_FRU_STATE_ENUM,
        description="Operational status of a Field Replaceable Unit (FRU) in the Juniper chassis.",
    ),

    # =========================================================================
    # 13. ARISTA-MIB (Arista EOS Switching, Queuing, Transceiver & BGPv2)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.30065.3.1.1.1.2",
        "aristaSwFwdIpInReceives",
        "ARISTA-MIB",
        "Counter64",
        unit="packets",
        vendor="arista",
        is_counter=True,
        description="Hardware-forwarded IP packets received by the Arista EOS switching ASIC.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.3.1.1.1.3",
        "aristaSwFwdIpOutRequests",
        "ARISTA-MIB",
        "Counter64",
        unit="packets",
        vendor="arista",
        is_counter=True,
        description="Hardware-forwarded IP packets transmitted by the Arista EOS switching ASIC.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.3.6.1.1.1.4",
        "aristaEgressQueuePkts",
        "ARISTA-MIB",
        "Counter64",
        unit="packets",
        vendor="arista",
        is_counter=True,
        description="Packets transmitted out of a per-port hardware egress QoS queue.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.3.6.1.1.1.6",
        "aristaEgressQueueDrops",
        "ARISTA-MIB",
        "Counter64",
        unit="packets",
        vendor="arista",
        is_counter=True,
        description="Packets dropped in a per-port hardware egress QoS queue due to congestion.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.3.13.1.1.1.2",
        "aristaQosPolicerInPackets",
        "ARISTA-MIB",
        "Counter64",
        unit="packets",
        vendor="arista",
        is_counter=True,
        description="Packets conforming to an Arista QoS ingress policer.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.3.21.1.1.1.4",
        "aristaXcvrTemperature",
        "ARISTA-MIB",
        "INTEGER",
        unit="deciCelsius",
        vendor="arista",
        description="DOM optical transceiver temperature in tenths of a degree Celsius.",
    ),
    _entry(
        "1.3.6.1.4.1.30065.4.1.1.2.1.13",
        "aristaBgp4V2PeerState",
        "ARISTA-MIB",
        "INTEGER",
        vendor="arista",
        enum_values=_BGP_PEER_STATE_ENUM,
        description="Arista BGP4v2 peer FSM state (supporting IPv4/IPv6/EVPN VRFs).",
    ),
    _entry(
        "1.3.6.1.4.1.30065.4.1.1.8.1.1",
        "aristaBgp4V2PrefixInPrefixes",
        "ARISTA-MIB",
        "Gauge32",
        unit="prefixes",
        vendor="arista",
        description="Number of prefixes received from the Arista BGP4v2 peer.",
    ),

    # =========================================================================
    # 14. BGP4-MIB (RFC 4273 Border Gateway Protocol v4)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.15.1",
        "bgpVersion",
        "BGP4-MIB",
        "OCTET STRING",
        description="Vector of supported BGP protocol version numbers.",
    ),
    _entry(
        "1.3.6.1.2.1.15.2",
        "bgpLocalAs",
        "BGP4-MIB",
        "INTEGER",
        description="Local Autonomous System (AS) number of this BGP speaker.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.1",
        "bgpPeerIdentifier",
        "BGP4-MIB",
        "IpAddress",
        description="BGP Router Identifier of the remote peer.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.2",
        "bgpPeerState",
        "BGP4-MIB",
        "INTEGER",
        enum_values=_BGP_PEER_STATE_ENUM,
        description="BGP finite-state machine connection state (idle through established).",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.3",
        "bgpPeerAdminStatus",
        "BGP4-MIB",
        "INTEGER",
        access="read-write",
        enum_values=_BGP_ADMIN_STATUS_ENUM,
        description="Desired administrative state of the BGP connection (stop or start).",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.7",
        "bgpPeerRemoteAddr",
        "BGP4-MIB",
        "IpAddress",
        description="Remote IPv4 address of this entry's BGP peer.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.9",
        "bgpPeerRemoteAs",
        "BGP4-MIB",
        "INTEGER",
        description="Remote Autonomous System (AS) number of this BGP peer.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.10",
        "bgpPeerInUpdates",
        "BGP4-MIB",
        "Counter32",
        unit="updates",
        is_counter=True,
        description="Number of BGP UPDATE messages received on this connection.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.11",
        "bgpPeerOutUpdates",
        "BGP4-MIB",
        "Counter32",
        unit="updates",
        is_counter=True,
        description="Number of BGP UPDATE messages transmitted on this connection.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.12",
        "bgpPeerInTotalMessages",
        "BGP4-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="Total number of BGP messages received from the remote peer.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.13",
        "bgpPeerOutTotalMessages",
        "BGP4-MIB",
        "Counter32",
        unit="messages",
        is_counter=True,
        description="Total number of BGP messages transmitted to the remote peer.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.15",
        "bgpPeerFsmEstablishedTransitions",
        "BGP4-MIB",
        "Counter32",
        unit="transitions",
        is_counter=True,
        description="Total number of times the BGP FSM transitioned into the Established state.",
    ),
    _entry(
        "1.3.6.1.2.1.15.3.1.16",
        "bgpPeerFsmEstablishedTime",
        "BGP4-MIB",
        "Gauge32",
        unit="seconds",
        description="Elapsed time in seconds that this session has been in Established state.",
    ),
    _entry(
        "1.3.6.1.2.1.15.4",
        "bgpIdentifier",
        "BGP4-MIB",
        "IpAddress",
        description="BGP Identifier (Router ID) of the local system.",
    ),

    # =========================================================================
    # 15. LLDP-MIB (IEEE 802.1AB Link Layer Discovery Protocol)
    # =========================================================================
    _entry(
        "1.0.8802.1.1.2.1.2.2",
        "lldpStatsRemTablesInserts",
        "LLDP-MIB",
        "Counter32",
        unit="inserts",
        is_counter=True,
        description="Number of times complete LLDP remote neighbor entries were inserted.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.3.1",
        "lldpLocChassisIdSubtype",
        "LLDP-MIB",
        "LldpChassisIdSubtype",
        enum_values=_LLDP_CHASSIS_SUBTYPE_ENUM,
        description="Encoding subtype of the local system's LLDP Chassis ID.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.3.2",
        "lldpLocChassisId",
        "LLDP-MIB",
        "LldpChassisId",
        description="Chassis ID advertised by the local device in LLDP frames.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.3.3",
        "lldpLocSysName",
        "LLDP-MIB",
        "SnmpAdminString",
        description="System name advertised by the local LLDP agent.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.3.7.1.3",
        "lldpLocPortId",
        "LLDP-MIB",
        "LldpPortId",
        description="Port identifier advertised by the local LLDP agent on a local port.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.3.7.1.4",
        "lldpLocPortDesc",
        "LLDP-MIB",
        "SnmpAdminString",
        description="Local port description advertised via LLDP.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.4",
        "lldpRemChassisIdSubtype",
        "LLDP-MIB",
        "LldpChassisIdSubtype",
        enum_values=_LLDP_CHASSIS_SUBTYPE_ENUM,
        description="Type of encoding used for the remote neighbor Chassis ID.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.5",
        "lldpRemChassisId",
        "LLDP-MIB",
        "LldpChassisId",
        description="Chassis ID (typically MAC address) of the remote LLDP neighbor.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.6",
        "lldpRemPortIdSubtype",
        "LLDP-MIB",
        "LldpPortIdSubtype",
        enum_values=_LLDP_PORT_SUBTYPE_ENUM,
        description="Type of encoding used for the remote neighbor Port ID.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.7",
        "lldpRemPortId",
        "LLDP-MIB",
        "LldpPortId",
        description="Port identifier advertised by the remote LLDP neighbor.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.8",
        "lldpRemPortDesc",
        "LLDP-MIB",
        "SnmpAdminString",
        description="Interface description advertised by the remote LLDP neighbor.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.9",
        "lldpRemSysName",
        "LLDP-MIB",
        "SnmpAdminString",
        description="Administratively assigned hostname of the remote LLDP neighbor.",
    ),
    _entry(
        "1.0.8802.1.1.2.1.4.1.1.10",
        "lldpRemSysDesc",
        "LLDP-MIB",
        "SnmpAdminString",
        description="System description (platform/OS) advertised by the remote LLDP neighbor.",
    ),

    # =========================================================================
    # 16. OSPF-MIB (RFC 4750 Open Shortest Path First v2)
    # =========================================================================
    _entry(
        "1.3.6.1.2.1.14.1.1",
        "ospfRouterId",
        "OSPF-MIB",
        "RouterID",
        access="read-write",
        description="32-bit IPv4-formatted OSPF Router ID uniquely identifying this router.",
    ),
    _entry(
        "1.3.6.1.2.1.14.1.2",
        "ospfAdminStat",
        "OSPF-MIB",
        "Status",
        access="read-write",
        enum_values=_OSPF_ADMIN_STAT_ENUM,
        description="Administrative status of OSPF in the router (enabled or disabled).",
    ),
    _entry(
        "1.3.6.1.2.1.14.1.4",
        "ospfAreaBdrRtrStatus",
        "OSPF-MIB",
        "TruthValue",
        enum_values=_TRUTH_VALUE_ENUM,
        description="Indicates whether this router is an OSPF Area Border Router (ABR).",
    ),
    _entry(
        "1.3.6.1.2.1.14.1.5",
        "ospfASBdrRtrStatus",
        "OSPF-MIB",
        "TruthValue",
        access="read-write",
        enum_values=_TRUTH_VALUE_ENUM,
        description="Indicates whether this router is an Autonomous System Boundary Router (ASBR).",
    ),
    _entry(
        "1.3.6.1.2.1.14.7.1.1",
        "ospfIfIpAddress",
        "OSPF-MIB",
        "IpAddress",
        description="IPv4 address of this OSPF-enabled interface.",
    ),
    _entry(
        "1.3.6.1.2.1.14.7.1.12",
        "ospfIfState",
        "OSPF-MIB",
        "INTEGER",
        enum_values=_OSPF_IF_STATE_ENUM,
        description="OSPF interface state (down, loopback, waiting, pointToPoint, DR, BDR).",
    ),
    _entry(
        "1.3.6.1.2.1.14.10.1.1",
        "ospfNbrIpAddr",
        "OSPF-MIB",
        "IpAddress",
        description="IPv4 address of the OSPF neighbor interface.",
    ),
    _entry(
        "1.3.6.1.2.1.14.10.1.3",
        "ospfNbrRtrId",
        "OSPF-MIB",
        "RouterID",
        description="32-bit OSPF Router ID of the neighboring router.",
    ),
    _entry(
        "1.3.6.1.2.1.14.10.1.6",
        "ospfNbrState",
        "OSPF-MIB",
        "INTEGER",
        enum_values=_OSPF_NBR_STATE_ENUM,
        description="State of the relationship with this OSPF neighbor (down through full).",
    ),
    _entry(
        "1.3.6.1.2.1.14.10.1.7",
        "ospfNbrEvents",
        "OSPF-MIB",
        "Counter32",
        unit="events",
        is_counter=True,
        description="Number of times this OSPF neighbor relationship has changed state or errored.",
    ),

    # =========================================================================
    # 17. FORTINET-MIB (Fortinet FortiGate System, Sessions, HA & VPN)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.12356.100.1.1.1",
        "fnSysSerial",
        "FORTINET-MIB",
        "DisplayString",
        vendor="fortinet",
        description="Hardware serial number of the Fortinet appliance.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.1",
        "fgSysVersion",
        "FORTINET-MIB",
        "DisplayString",
        vendor="fortinet",
        description="FortiOS firmware version string installed on the FortiGate firewall.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.3",
        "fgSysCpuUsage",
        "FORTINET-MIB",
        "Gauge32",
        unit="%",
        vendor="fortinet",
        description="Current FortiGate system CPU utilization percentage.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.4",
        "fgSysMemUsage",
        "FORTINET-MIB",
        "Gauge32",
        unit="%",
        vendor="fortinet",
        description="Current FortiGate system memory utilization percentage.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.5",
        "fgSysMemCapacity",
        "FORTINET-MIB",
        "Gauge32",
        unit="KiB",
        vendor="fortinet",
        description="Total physical memory capacity on the FortiGate firewall in KiB.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.6",
        "fgSysDiskUsage",
        "FORTINET-MIB",
        "Gauge32",
        unit="MiB",
        vendor="fortinet",
        description="Used local log/flash disk space on the FortiGate in MiB.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.7",
        "fgSysDiskCapacity",
        "FORTINET-MIB",
        "Gauge32",
        unit="MiB",
        vendor="fortinet",
        description="Total local disk capacity on the FortiGate in MiB.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.8",
        "fgSysSesCount",
        "FORTINET-MIB",
        "Gauge32",
        unit="sessions",
        vendor="fortinet",
        description="Number of active firewall sessions tracked by the FortiGate.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.4.1.9",
        "fgSysLowMemUsage",
        "FORTINET-MIB",
        "Gauge32",
        unit="%",
        vendor="fortinet",
        description="Current kernel low-memory utilization percentage on the FortiGate.",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.13.1.1",
        "fgHaSystemMode",
        "FORTINET-MIB",
        "INTEGER",
        vendor="fortinet",
        enum_values=_FORTINET_HA_MODE_ENUM,
        description="FortiGate High Availability cluster mode (standalone, active-active, active-passive).",
    ),
    _entry(
        "1.3.6.1.4.1.12356.101.12.2.2.1.20",
        "fgVpnTunEntStatus",
        "FORTINET-MIB",
        "INTEGER",
        vendor="fortinet",
        enum_values=_FORTINET_VPN_STATUS_ENUM,
        description="Operational status of a FortiGate IPsec phase-2 VPN tunnel.",
    ),

    # =========================================================================
    # 18. PAN-COMMON-MIB (Palo Alto Networks PAN-OS System, HA & Sessions)
    # =========================================================================
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.1",
        "panSysSwVersion",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="PAN-OS software version running on the Palo Alto Networks firewall.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.2",
        "panSysHwVersion",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="Hardware revision of the Palo Alto Networks firewall.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.3",
        "panSysSerialNumber",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="Serial number of the Palo Alto Networks firewall.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.11",
        "panSysChassisType",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="Hardware chassis model string (e.g. PA-5250, PA-3260, VM-Series).",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.14",
        "panSysHAState",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="High Availability operational state (active, passive, non-functional).",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.1.16",
        "panSysHAMode",
        "PAN-COMMON-MIB",
        "DisplayString",
        vendor="palo_alto",
        description="High Availability mode configured on the firewall (active-passive, active-active).",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.3.1",
        "panSessionUtilization",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="%",
        vendor="palo_alto",
        description="Percentage of the firewall session table currently utilized.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.3.2",
        "panSessionMax",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="sessions",
        vendor="palo_alto",
        description="Maximum number of concurrent sessions supported by the PAN-OS platform.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.3.3",
        "panSessionActive",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="sessions",
        vendor="palo_alto",
        description="Total number of currently active firewall sessions.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.3.7",
        "panSessionThroughputKbps",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="Kbps",
        vendor="palo_alto",
        description="Aggregate data-plane firewall throughput in kilobits per second.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.3.8",
        "panSessionPacketRate",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="pps",
        vendor="palo_alto",
        description="Aggregate firewall packet forwarding rate in packets per second.",
    ),
    _entry(
        "1.3.6.1.4.1.25461.2.1.2.5.1.1",
        "panGPGWUtilizationPct",
        "PAN-COMMON-MIB",
        "INTEGER",
        unit="%",
        vendor="palo_alto",
        description="GlobalProtect Gateway concurrent user tunnel utilization percentage.",
    ),
)

# Well-known enterprise root/branch labels for MIB tree presentation
_MIB_BRANCH_LABELS: dict[str, str] = {
    "1": "iso",
    "1.0": "std",
    "1.0.8802": "iso8802",
    "1.0.8802.1": "ieee802dot1",
    "1.0.8802.1.1": "ieee802dot1mibs",
    "1.0.8802.1.1.2": "lldpMIB",
    "1.3": "org",
    "1.3.6": "dod",
    "1.3.6.1": "internet",
    "1.3.6.1.2": "mgmt",
    "1.3.6.1.2.1": "mib-2",
    "1.3.6.1.2.1.1": "system",
    "1.3.6.1.2.1.2": "interfaces",
    "1.3.6.1.2.1.2.2": "ifTable",
    "1.3.6.1.2.1.2.2.1": "ifEntry",
    "1.3.6.1.2.1.4": "ip",
    "1.3.6.1.2.1.5": "icmp",
    "1.3.6.1.2.1.6": "tcp",
    "1.3.6.1.2.1.7": "udp",
    "1.3.6.1.2.1.11": "snmp",
    "1.3.6.1.2.1.14": "ospf",
    "1.3.6.1.2.1.15": "bgp",
    "1.3.6.1.2.1.25": "host",
    "1.3.6.1.2.1.31": "ifMIB",
    "1.3.6.1.2.1.99": "entitySensorMIB",
    "1.3.6.1.4": "private",
    "1.3.6.1.4.1": "enterprises",
    "1.3.6.1.4.1.9": "cisco",
    "1.3.6.1.4.1.9.9": "ciscoMgmt",
    "1.3.6.1.4.1.9.9.13": "ciscoEnvMonMIB",
    "1.3.6.1.4.1.9.9.48": "ciscoMemoryPoolMIB",
    "1.3.6.1.4.1.9.9.109": "ciscoProcessMIB",
    "1.3.6.1.4.1.2021": "ucdavis",
    "1.3.6.1.4.1.2636": "juniperMIB",
    "1.3.6.1.4.1.12356": "fortinet",
    "1.3.6.1.4.1.25461": "paloAltoNetworks",
    "1.3.6.1.4.1.30065": "arista",
}


# ---------------------------------------------------------------------------
# MibRegistry Implementation
# ---------------------------------------------------------------------------


class MibRegistry:
    """Thread-safe SNMP MIB catalog supporting prefix matching, search, tree building, and decoding."""

    def __init__(self, entries: Iterable[MibEntry] | None = None) -> None:
        self._lock = threading.RLock()
        self._by_oid: dict[str, MibEntry] = {}
        self._by_name: dict[str, MibEntry] = {}
        self._by_full_name: dict[str, MibEntry] = {}
        # Sorted tuple tuples for fast longest-prefix matching: (oid_tuple_desc, MibEntry)
        self._prefix_index: list[tuple[tuple[int, ...], MibEntry]] = []

        initial = BUILTIN_MIB_ENTRIES if entries is None else entries
        self.register_many(initial)

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_oid)

    def __contains__(self, oid_or_name: str) -> bool:
        return self.lookup_oid(oid_or_name) is not None or self.lookup_name(oid_or_name) is not None

    def register(self, entry: MibEntry, *, replace: bool = True) -> MibEntry:
        """Register a :class:`MibEntry` in the registry."""
        with self._lock:
            if not replace and entry.oid in self._by_oid:
                raise ValidationError(
                    f"OID {entry.oid} is already registered in MibRegistry",
                    details={"oid": entry.oid},
                )
            self._by_oid[entry.oid] = entry
            self._by_name[entry.name.lower()] = entry
            self._by_full_name[entry.full_name.lower()] = entry
            self._rebuild_prefix_index()
        return entry

    def register_many(self, entries: Iterable[MibEntry]) -> int:
        """Bulk-register multiple :class:`MibEntry` instances and rebuild the prefix index."""
        count = 0
        with self._lock:
            for entry in entries:
                self._by_oid[entry.oid] = entry
                self._by_name[entry.name.lower()] = entry
                self._by_full_name[entry.full_name.lower()] = entry
                count += 1
            self._rebuild_prefix_index()
        return count

    def _rebuild_prefix_index(self) -> None:
        self._prefix_index = sorted(
            ((entry.oid_tuple, entry) for entry in self._by_oid.values()),
            key=lambda item: (-len(item[0]), item[0]),
        )

    def all_entries(self) -> list[MibEntry]:
        """Return all registered MIB entries ordered numerically by OID."""
        with self._lock:
            return sorted(self._by_oid.values(), key=lambda e: e.oid_tuple)

    def lookup_oid(self, oid: str) -> MibEntry | None:
        """Look up an exact numeric OID (or MIB::name alias) in the registry."""
        if not isinstance(oid, str) or not oid.strip():
            return None
        cleaned = oid.strip().lstrip(".")
        with self._lock:
            direct = self._by_oid.get(cleaned)
            if direct is not None:
                return direct
            if not is_valid_oid(cleaned):
                return self.lookup_name(oid)
            canonical = normalize_oid(cleaned)
            return self._by_oid.get(canonical)

    def lookup_name(self, name: str) -> MibEntry | None:
        """Look up an entry by symbolic object name or ``MODULE::name`` (case-insensitive)."""
        if not isinstance(name, str) or not name.strip():
            return None
        key = name.strip()
        # Strip optional trailing instance suffix (e.g. "ifInOctets.1")
        base_key = key.split(".", 1)[0].lower()
        with self._lock:
            return self._by_full_name.get(base_key) or self._by_name.get(base_key)

    def longest_prefix_match(self, oid: str) -> tuple[MibEntry, tuple[int, ...]] | None:
        """Find the most specific MIB entry matching ``oid`` and return ``(entry, instance_suffix)``.

        For example, ``1.3.6.1.2.1.2.2.1.10.42`` matches ``IF-MIB::ifInOctets``
        with instance suffix ``(42,)``.
        """
        if not isinstance(oid, str) or not oid.strip():
            return None
        cleaned = oid.strip()
        if not is_valid_oid(cleaned):
            # Support MODULE::name.idx lookup as fallback
            parts = cleaned.split(".", 1)
            entry = self.lookup_name(parts[0])
            if entry is None:
                return None
            if len(parts) == 2 and parts[1]:
                try:
                    suffix = tuple(int(p) for p in parts[1].split("."))
                except ValueError:
                    suffix = ()
            else:
                suffix = ()
            return entry, suffix

        target = oid_to_tuple(cleaned)
        with self._lock:
            for base_tuple, entry in self._prefix_index:
                if len(target) >= len(base_tuple) and target[: len(base_tuple)] == base_tuple:
                    return entry, target[len(base_tuple) :]
        return None

    def resolve_oid_label(self, oid: str) -> str:
        """Return ``MODULE::name[.suffix]`` if known, otherwise the normalized numeric OID."""
        matched = self.longest_prefix_match(oid)
        if matched is None:
            return normalize_oid(oid) if is_valid_oid(oid) else oid
        entry, suffix = matched
        if suffix:
            return f"{entry.full_name}." + ".".join(str(a) for a in suffix)
        return entry.full_name

    def search(
        self,
        query: str = "",
        *,
        vendor: str | None = None,
        module: str | None = None,
        counters_only: bool = False,
    ) -> list[MibEntry]:
        """Search MIB entries by keyword, vendor, module, and counter flag."""
        needle = query.strip().lower()
        vendor_filter = vendor.strip().lower() if vendor else None
        module_filter = module.strip().lower() if module else None

        results: list[MibEntry] = []
        with self._lock:
            candidates = list(self._by_oid.values())

        for entry in candidates:
            if vendor_filter and entry.vendor.lower() != vendor_filter:
                continue
            if module_filter and entry.module.lower() != module_filter:
                continue
            if counters_only and not entry.is_counter:
                continue
            if needle:
                haystack = (
                    f"{entry.oid} {entry.name} {entry.module} {entry.vendor} "
                    f"{entry.syntax} {entry.description}"
                ).lower()
                if needle not in haystack:
                    continue
            results.append(entry)

        results.sort(key=lambda e: e.oid_tuple)
        return results

    def list_modules(self) -> list[str]:
        """Return sorted distinct MIB module names present in the registry."""
        with self._lock:
            return sorted({entry.module for entry in self._by_oid.values()})

    def list_vendors(self) -> list[str]:
        """Return sorted distinct vendor identifiers present in the registry."""
        with self._lock:
            return sorted({entry.vendor for entry in self._by_oid.values()})

    def get_by_module(self, module: str) -> list[MibEntry]:
        """Return all MIB entries belonging to ``module`` ordered by OID."""
        return self.search("", module=module)

    def get_by_vendor(self, vendor: str) -> list[MibEntry]:
        """Return all MIB entries scoped to ``vendor`` ordered by OID."""
        return self.search("", vendor=vendor)

    def build_mib_tree(self, *, root_oid: str | None = None) -> dict[str, Any]:
        """Construct a hierarchical nested dictionary representing the OID tree.

        Each node contains ``oid``, ``arc``, ``label``, optional ``entry``
        (when an exact MIB object resides at that OID), ``entry_count``
        (total entries under the subtree), and ``children``.
        """
        root_tuple = oid_to_tuple(root_oid) if root_oid else ()
        with self._lock:
            entries = sorted(self._by_oid.values(), key=lambda e: e.oid_tuple)

        tree: dict[str, Any] = {
            "oid": root_oid.lstrip(".") if root_oid else "root",
            "arc": root_tuple[-1] if root_tuple else None,
            "label": _MIB_BRANCH_LABELS.get(root_oid.lstrip("."), "root") if root_oid else "root",
            "entry": None,
            "entry_count": 0,
            "children": {},
        }

        for entry in entries:
            arcs = entry.oid_tuple
            if root_tuple:
                if len(arcs) < len(root_tuple) or arcs[: len(root_tuple)] != root_tuple:
                    continue
                rel_arcs = arcs[len(root_tuple) :]
            else:
                rel_arcs = arcs

            node = tree
            node["entry_count"] += 1
            prefix_arcs = list(root_tuple)

            for arc in rel_arcs:
                prefix_arcs.append(arc)
                oid_str = ".".join(str(a) for a in prefix_arcs)
                children = node["children"]
                if arc not in children:
                    children[arc] = {
                        "oid": oid_str,
                        "arc": arc,
                        "label": _MIB_BRANCH_LABELS.get(oid_str, str(arc)),
                        "entry": None,
                        "entry_count": 0,
                        "children": {},
                    }
                node = children[arc]
                node["entry_count"] += 1

            node["label"] = entry.name
            node["entry"] = entry.to_dict()

        def _finalize(node: dict[str, Any]) -> dict[str, Any]:
            ordered_children = [
                _finalize(child)
                for _, child in sorted(node["children"].items(), key=lambda kv: kv[0])
            ]
            node["children"] = ordered_children
            return node

        return _finalize(tree)

    def format_enum_value(self, oid: str, int_val: int) -> str:
        """Format an integer SNMP value using the MIB entry's enumeration table."""
        matched = self.longest_prefix_match(oid)
        if matched is None:
            return str(int_val)
        entry, _ = matched
        label = entry.format_enum(int_val)
        if label is not None:
            return f"{label}({int_val})"
        return str(int_val)

    def decode_value(self, oid: str, raw_value: Any) -> dict[str, Any]:
        """Decode and enrich a raw SNMP value using MIB syntax, units, and enums.

        Returns a structured dictionary containing ``oid``, ``name``, ``module``,
        ``syntax``, ``raw_value``, ``value``, ``formatted``, ``unit``, and
        ``is_counter``.
        """
        matched = self.longest_prefix_match(oid)
        if matched is None:
            return {
                "oid": normalize_oid(oid) if is_valid_oid(oid) else oid,
                "base_oid": None,
                "instance": (),
                "name": None,
                "module": None,
                "syntax": "UNKNOWN",
                "raw_value": raw_value,
                "value": raw_value,
                "formatted": str(raw_value),
                "unit": "",
                "is_counter": False,
                "enum_label": None,
            }

        entry, suffix = matched
        syntax_lower = entry.syntax.lower()
        decoded_val: Any = raw_value
        formatted: str = str(raw_value)
        enum_label: str | None = None

        if raw_value is None:
            formatted = "null"
        elif syntax_lower == "timeticks":
            ticks = int(raw_value)
            decoded_val = ticks / 100.0
            formatted = format_snmp_timeticks(ticks)
        elif syntax_lower == "physaddress":
            decoded_val = _decode_phys_address(raw_value)
            formatted = str(decoded_val)
        elif syntax_lower in {"ipaddress", "routerid"}:
            decoded_val = _decode_ip_address(raw_value)
            formatted = str(decoded_val)
        elif entry.enum_values:
            try:
                int_val = int(raw_value)
                decoded_val = int_val
                enum_label = entry.format_enum(int_val)
                formatted = f"{enum_label}({int_val})" if enum_label else str(int_val)
            except (TypeError, ValueError):
                decoded_val = raw_value
                formatted = str(raw_value)
        elif isinstance(raw_value, bytes):
            decoded_val = _decode_octet_string(raw_value)
            formatted = str(decoded_val)
        elif entry.unit:
            formatted = f"{raw_value} {entry.unit}"

        return {
            "oid": normalize_oid(oid) if is_valid_oid(oid) else oid,
            "base_oid": entry.oid,
            "instance": suffix,
            "name": entry.name,
            "full_name": entry.full_name,
            "module": entry.module,
            "syntax": entry.syntax,
            "raw_value": raw_value,
            "value": decoded_val,
            "formatted": formatted,
            "unit": entry.unit,
            "is_counter": entry.is_counter,
            "enum_label": enum_label,
        }

    def stats(self) -> dict[str, Any]:
        """Return summary statistics about the MIB catalog."""
        with self._lock:
            entries = list(self._by_oid.values())
        modules: dict[str, int] = {}
        vendors: dict[str, int] = {}
        counters = 0
        enums = 0
        for e in entries:
            modules[e.module] = modules.get(e.module, 0) + 1
            vendors[e.vendor] = vendors.get(e.vendor, 0) + 1
            if e.is_counter:
                counters += 1
            if e.enum_values:
                enums += 1
        return {
            "total_entries": len(entries),
            "module_count": len(modules),
            "vendor_count": len(vendors),
            "counter_entries": counters,
            "enum_entries": enums,
            "modules": dict(sorted(modules.items())),
            "vendors": dict(sorted(vendors.items())),
        }


# ---------------------------------------------------------------------------
# Decoding Helpers
# ---------------------------------------------------------------------------


def _decode_phys_address(raw_value: Any) -> str:
    """Decode raw MAC bytes or hex string into canonical colon-delimited MAC."""
    if isinstance(raw_value, (bytes, bytearray)):
        if len(raw_value) == 6:
            return ":".join(f"{b:02x}" for b in raw_value)
        return raw_value.hex(":")
    text = str(raw_value).strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        return format_mac(text, style="colon", uppercase=False)
    except ValidationError:
        return str(raw_value)


def _decode_ip_address(raw_value: Any) -> str:
    """Decode 4-byte IPv4 OCTET STRING or dotted string into canonical IPv4 string."""
    if isinstance(raw_value, (bytes, bytearray)):
        if len(raw_value) == 4:
            return ".".join(str(b) for b in raw_value)
        return raw_value.hex()
    return str(raw_value).strip()


def _decode_octet_string(raw_value: bytes) -> str:
    """Decode raw ASN.1 OCTET STRING bytes cleanly to UTF-8 or hex."""
    try:
        text = raw_value.decode("utf-8")
        if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return "0x" + raw_value.hex()


# ---------------------------------------------------------------------------
# Process-Wide Singleton Accessor
# ---------------------------------------------------------------------------

_default_registry: MibRegistry | None = None
_registry_lock = threading.Lock()


def get_mib_registry() -> MibRegistry:
    """Return the process-wide singleton :class:`MibRegistry`."""
    global _default_registry
    if _default_registry is None:
        with _registry_lock:
            if _default_registry is None:
                _default_registry = MibRegistry()
    return _default_registry


def reset_mib_registry() -> MibRegistry:
    """Reset and return a fresh singleton :class:`MibRegistry` (useful in tests)."""
    global _default_registry
    with _registry_lock:
        _default_registry = MibRegistry()
        return _default_registry


__all__ = [
    "BUILTIN_MIB_ENTRIES",
    "MibEntry",
    "MibRegistry",
    "get_mib_registry",
    "reset_mib_registry",
]
