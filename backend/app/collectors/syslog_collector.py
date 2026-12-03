"""RFC 5424 / RFC 3164 Syslog parser, vendor log extractors, auto-tagger, and async UDP receiver.

Provides production-grade syslog ingestion and normalization for NetPulse:

- :class:`SyslogParsedMessage`: Structured parsed log record with PRI, facility,
  severity, RFC 5424 SD-ELEMENTs, vendor-extracted fields, operational/security
  auto-tags, and deduplication SHA-256 fingerprint.
- :class:`SyslogParser`: Full RFC 5424 parser (version, ISO-8601 timestamp,
  escaped SD-ELEMENT key=value parsing), RFC 3164 BSD parser, PRI bit-mask
  decoder, and vendor extractors for Cisco IOS/IOS-XE/IOS-XR/ASA, Juniper
  JunOS, Palo Alto PAN-OS (TRAFFIC/THREAT/SYSTEM/CONFIG CSV), Fortinet
  FortiGate key=value logs, and Linux (sshd, sudo, kernel, systemd).
- :func:`normalize_syslog_fingerprint`: SHA-256 fingerprint normalizer stripping
  volatile IPs, timestamps, PIDs, ports, MACs, UUIDs, and hex literals.
- :class:`SyslogServerProtocol`: Async ``asyncio.DatagramProtocol`` UDP syslog
  receiver supporting octet-counted and newline-framed datagrams.
- :class:`SyslogCollector`: ``BaseCollector``-compliant syslog telemetry
  collector with bounded ring buffer, deduplication tracking, batch ingestion,
  EventBus integration, and deterministic simulation mode for serverless/Vercel.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import re
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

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
from app.core.exceptions import ValidationError
from app.core.logging import get_logger
from app.models.telemetry import SYSLOG_FACILITY_NAMES, SYSLOG_SEVERITY_NAMES
from app.schemas.telemetry import SyslogEventIn, SyslogSeverity

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants & Regex Patterns
# ---------------------------------------------------------------------------

DEFAULT_SYSLOG_FACILITY = 1  # user
DEFAULT_SYSLOG_SEVERITY = 6  # informational

_MONTH_ABBR_TO_NUM: dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

# Leading <PRI> prefix (RFC 5424 & RFC 3164: 0..191)
_PRI_PREFIX_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)

# Optional RFC 6587 octet counting prefix: "<length> <message>"
_OCTET_COUNT_RE = re.compile(r"^(\d{1,6})\s+(<.*)$", re.DOTALL)

# RFC 5424 header: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP REST
_RFC5424_HEADER_RE = re.compile(
    r"^(\d{1,2})\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(.*)$",
    re.DOTALL,
)

# RFC 5424 / ISO-8601 timestamp validator
_ISO_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,6})\d*)?(Z|[+-]\d{2}:?\d{2})?$"
)

# RFC 3164 BSD timestamp: "Mmm dd HH:MM:SS" (with optional year / subseconds / tz)
_RFC3164_TS_RE = re.compile(
    r"^\*?([A-Z][a-z]{2})\s+(\d{1,2})\s+"
    r"(?:(\d{4})\s+)?"
    r"(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?"
    r"(?:\s+(UTC|GMT|[+-]\d{2}:?\d{2}))?"
    r"(?::|\s+)(.*)$",
    re.DOTALL,
)

# RFC 3164 TAG[PID]: MESSAGE (or TAG: MESSAGE)
_RFC3164_TAG_RE = re.compile(
    r"^([A-Za-z0-9_./@-]{1,64})(?:\[([A-Za-z0-9_.-]{1,32})\])?:\s*(.*)$",
    re.DOTALL,
)

# Cisco IOS/IOS-XE/NX-OS/ASA mnemonic: %FACILITY-SEV-MNEMONIC: message
_CISCO_MNEMONIC_RE = re.compile(
    r"(?:^|\s)%([A-Z0-9_]+)-([0-7])-([A-Z0-9_]+)\s*:\s*(.*)$",
    re.DOTALL,
)

# Cisco IOS optional leading sequence/timestamp before %MNEMONIC
_CISCO_IOS_PREFIX_RE = re.compile(
    r"^(?:(\d+):\s*)?(?:(RP/\d+/\S+|LC/\d+/\S+)\s*:\s*)?(.*)$",
    re.DOTALL,
)

# Cisco IOS-XR line: "RP/0/RP0/CPU0:Nov 25 12:34:56.789 UTC: bgp[1052]: %ROUTING-BGP-5-ADJCHANGE : ..."
_CISCO_IOSXR_RE = re.compile(
    r"^(RP/\S+|LC/\S+)\s*:\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+\S+)?)\s*:\s*"
    r"([A-Za-z0-9_.-]+)(?:\[(\d+)\])?\s*:\s*(.*)$",
    re.DOTALL,
)

# FortiGate key=value token parser
_FORTIGATE_KV_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_.-]*)=("([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\'\\]*(?:\\.[^\'\\]*)*)\'|[^\s,]+)'
)

# Juniper JunOS event mnemonic prefix: e.g., UI_COMMIT:, BGP_NEIGHBOR_STATE_CHANGED:, RT_FLOW_SESSION_DENY:
_JUNOS_EVENT_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,48})(?:\s*:\s*|\s+)(.*)$", re.DOTALL)

# Linux sshd patterns
_SSHD_ACCEPTED_RE = re.compile(
    r"Accepted\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)",
    re.IGNORECASE,
)
_SSHD_FAILED_RE = re.compile(
    r"(?:Failed\s+(\S+)|Invalid user|authentication failure).*?(?:for\s+(?:invalid user\s+)?(\S+)\s+)?from\s+(\S+)(?:\s+port\s+(\d+))?",
    re.IGNORECASE,
)
_SSHD_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?",
    re.IGNORECASE,
)

# Linux sudo pattern
_SUDO_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(.+?)\s*;\s*USER=([^\s;]+)\s*;\s*COMMAND=(.+)$",
    re.DOTALL,
)

# Linux kernel OOM / netfilter / hardware patterns
_KERNEL_OOM_RE = re.compile(
    r"(?:Out of memory:\s*Killed process|oom-killer|Killed process)\s+(\d+)\s*\(([^)]+)\)",
    re.IGNORECASE,
)
_KERNEL_IPTABLES_RE = re.compile(
    r"\b(?:SRC|DST|PROTO|SPT|DPT|IN|OUT)=([^\s]+)"
)
_SYSTEMD_UNIT_RE = re.compile(
    r"^(Started|Stopped|Starting|Stopping|Reloaded|Failed to start|Unit)\s+([^\s:]+)(?:[:\s]+(.*))?$",
    re.IGNORECASE,
)

# Fingerprint normalization patterns
_FP_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_FP_BSD_TS_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"
)
_FP_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_FP_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4})?(?![A-Za-z0-9:])"
)
_FP_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_FP_MAC_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b"
)
_FP_PID_RE = re.compile(r"(?:\[\d+\]|\bpid[=:\s]+\d+\b)", re.IGNORECASE)
_FP_PORT_RE = re.compile(r"(?:\bport\s+\d+\b|(?<=<IP>):(\d{1,5})\b)", re.IGNORECASE)
_FP_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_FP_NUM_RE = re.compile(r"\b\d+\b")

# Common entity extraction helpers inside vendor messages
_IPV4_EXTRACT_RE = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")
_CISCO_INTF_RE = re.compile(
    r"\b((?:HundredGigE|FortyGigE|TwentyFiveGigE|TenGigabitEthernet|GigabitEthernet|FastEthernet|"
    r"Ethernet|Port-channel|Loopback|Vlan|Tunnel|BVI|Bundle-Ether|MgmtEth|ge-|xe-|et-|ae|lo)"
    r"[0-9]+(?:/[0-9]+)*(?:\.[0-9]+)?)\b"
)

# Canonical security & operational tag names
CANONICAL_SYSLOG_TAGS: frozenset[str] = frozenset(
    {
        "auth_failure",
        "auth_success",
        "bgp_flap",
        "ospf_event",
        "link_down",
        "link_up",
        "firewall_deny",
        "config_change",
        "oom_killer",
        "hardware_fault",
        "threat_detected",
        "vpn_event",
        "systemd_failure",
        "high_cpu_memory",
    }
)

# Auto-tagger compiled rule table: (tag_name, compiled_regex)
_AUTO_TAG_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth_failure",
        re.compile(
            r"(?i)(?:\bfailed\s+(?:password|publickey|login|auth)\b|\binvalid\s+user\b|"
            r"\bauthentication\s+fail(?:ed|ure)\b|\blogin[_\s]failed\b|\baccess\s+denied\b|"
            r"\bpermission\s+denied\b|\btoo\s+many\s+authentication\s+failures\b|"
            r"\b(?:tacacs|radius)\s+(?:reject|failed)\b|\bpam_unix.*authentication\s+failure\b|"
            r"%SEC_LOGIN-\d+-LOGIN_FAILED|%AUTH-\d+-FAIL)"
        ),
    ),
    (
        "auth_success",
        re.compile(
            r"(?i)(?:\baccepted\s+(?:password|publickey|keyboard-interactive)\b|"
            r"%SEC_LOGIN-\d+-LOGIN_SUCCESS|\bUI_LOGIN_EVENT\b.*\bsuccess\b|\bsession\s+opened\s+for\s+user\b)"
        ),
    ),
    (
        "bgp_flap",
        re.compile(
            r"(?i)(?:%BGP-\d+-ADJCHANGE|%ROUTING-BGP-\d+-ADJCHANGE|\bBGP_NEIGHBOR_STATE_CHANGED\b|"
            r"\bbgp\b.*\b(?:down|flap|reset|hold\s*time(?:r)?\s+expired|notification\s+(?:sent|received)|"
            r"maximum-prefix|prefix\s+limit|idle|active)\b|\bneighbor\s+\S+\s+down\b)"
        ),
    ),
    (
        "ospf_event",
        re.compile(
            r"(?i)(?:%OSPF-\d+-ADJCHG|\bRPD_OSPF_NBR|\bospf\b.*\b(?:full\s+to\s+down|down|dead\s+timer)\b)"
        ),
    ),
    (
        "link_down",
        re.compile(
            r"(?i)(?:%(?:LINK|LINEPROTO|IFMGR|ETH_PORT_CHANNEL)-\d+-UPDOWN\b.*\bdown\b|"
            r"\bchanged\s+state\s+to\s+(?:administratively\s+)?down\b|"
            r"\blink\s+(?:is\s+)?down\b|\bcarrier\s+(?:lost|down)\b|\bIF_DOWN\b|"
            r"\bport\s+\S+\s+link\s+down\b|\bSNMP_TRAP_LINK_DOWN\b)"
        ),
    ),
    (
        "link_up",
        re.compile(
            r"(?i)(?:%(?:LINK|LINEPROTO|IFMGR)-\d+-UPDOWN\b.*\bup\b|"
            r"\bchanged\s+state\s+to\s+up\b|\blink\s+(?:is\s+)?up\b|\bSNMP_TRAP_LINK_UP\b)"
        ),
    ),
    (
        "firewall_deny",
        re.compile(
            r"(?i)(?:\bRT_FLOW_SESSION_DENY\b|\bUFW\s+BLOCK\b|%ASA-\d+-106023\b|"
            r"\baction=[\"']?(?:deny|drop|block|reject|reset-both|reset-client|reset-server)[\"']?\b|"
            r"\b(?:firewall|acl|policy)\s+(?:deny|drop|blocked|rejected)\b|"
            r"\bdeny\s+(?:tcp|udp|icmp|ip)\b)"
        ),
    ),
    (
        "config_change",
        re.compile(
            r"(?i)(?:%SYS-\d+-CONFIG_I\b|\bUI_COMMIT\b|\bUI_CFG\b|"
            r"\bconfigured\s+from\s+\S+\s+by\b|\bconfiguration\s+(?:changed|committed|saved|modified)\b|"
            r"\btype=[\"']?event[\"']?\s+subtype=[\"']?system[\"']?.*config|"
            r"\bsudo\b.*COMMAND=)"
        ),
    ),
    (
        "oom_killer",
        re.compile(
            r"(?i)(?:\bout\s+of\s+memory\b|\bkilled\s+process\s+\d+\b|"
            r"\boom[-_]killer\b|\boom_reaper\b|\binvoked\s+oom-killer\b)"
        ),
    ),
    (
        "hardware_fault",
        re.compile(
            r"(?i)(?:%(?:ENVMON|PLATFORM|CHASSIS|HARDWARE|OIR)-\d+-|"
            r"\b(?:fan_fail|fan\s+failure|power\s+supply\s+fail|psu\s+fail|temp_high|overheat|"
            r"temperature\s+(?:threshold|exceeded|critical)|ecc\s+error|mce:|machine\s+check|"
            r"chassisd|transceiver\s+(?:fault|removed|unplugged)|sfp\s+(?:rx|tx)\s+power|"
            r"i/o\s+error|crc\s+error|hardware\s+(?:fault|error))\b)"
        ),
    ),
    (
        "threat_detected",
        re.compile(
            r"(?i)(?:\bTHREAT\b.*(?:vulnerability|spyware|virus|exploit|malware|c2)|"
            r"\btype=[\"']?utm[\"']?\b|\bids/ips\b|\bintrusion\s+detected\b)"
        ),
    ),
    (
        "vpn_event",
        re.compile(
            r"(?i)(?:%CRYPTO-\d+-|\bikmp\b|\bipsec\b|\btunnel\s+(?:up|down)\b|\bphase[12]\b.*fail)"
        ),
    ),
    (
        "systemd_failure",
        re.compile(
            r"(?i)(?:\bfailed\s+with\s+result\b|\bentered\s+failed\s+state\b|"
            r"\bfailed\s+to\s+start\b|\bservice\s+hold-off\s+time\s+over\b)"
        ),
    ),
)

# Palo Alto PAN-OS CSV field maps (standard 10.x/11.x CSV syslog layout)
_PANOS_TRAFFIC_COLS: dict[int, str] = {
    1: "receive_time",
    2: "serial",
    3: "log_type",
    4: "subtype",
    7: "src_ip",
    8: "dst_ip",
    9: "nat_src_ip",
    10: "nat_dst_ip",
    11: "rule_name",
    12: "src_user",
    13: "dst_user",
    14: "application",
    15: "vsys",
    16: "src_zone",
    17: "dst_zone",
    18: "inbound_if",
    19: "outbound_if",
    22: "session_id",
    24: "src_port",
    25: "dst_port",
    26: "nat_src_port",
    27: "nat_dst_port",
    29: "ip_protocol",
    30: "action",
    31: "bytes",
    32: "bytes_sent",
    33: "bytes_received",
    34: "packets",
    36: "elapsed_sec",
    37: "category",
}

_PANOS_THREAT_COLS: dict[int, str] = {
    1: "receive_time",
    2: "serial",
    3: "log_type",
    4: "subtype",
    7: "src_ip",
    8: "dst_ip",
    9: "nat_src_ip",
    10: "nat_dst_ip",
    11: "rule_name",
    12: "src_user",
    14: "application",
    15: "vsys",
    16: "src_zone",
    17: "dst_zone",
    18: "inbound_if",
    19: "outbound_if",
    22: "session_id",
    24: "src_port",
    25: "dst_port",
    29: "ip_protocol",
    30: "action",
    31: "url_or_filename",
    32: "threat_id",
    33: "category",
    34: "threat_severity",
    35: "direction",
}


# ---------------------------------------------------------------------------
# PRI & Timestamp Decoding Helpers
# ---------------------------------------------------------------------------


def decode_pri(pri: int) -> tuple[int, str, int, str]:
    """Decode an RFC 5424/3164 PRI integer (0..191) into ``(facility, facility_name, severity, severity_name)``."""
    if not (0 <= pri <= 191):
        raise ValidationError(f"Syslog PRI {pri} out of valid range 0..191", details={"pri": pri})
    facility = pri >> 3
    severity = pri & 0x07
    facility_name = SYSLOG_FACILITY_NAMES.get(facility, f"facility-{facility}")
    severity_name = SYSLOG_SEVERITY_NAMES.get(severity, "unknown")
    return facility, facility_name, severity, severity_name


def encode_pri(facility: int, severity: int) -> int:
    """Compute an RFC 5424 PRI value from facility (0..23) and severity (0..7)."""
    if not (0 <= facility <= 23):
        raise ValidationError(f"Syslog facility {facility} out of range 0..23")
    if not (0 <= severity <= 7):
        raise ValidationError(f"Syslog severity {severity} out of range 0..7")
    return (facility << 3) | severity


def _parse_iso8601_timestamp(token: str, *, fallback: datetime | None = None) -> datetime:
    """Parse an RFC 5424 ISO-8601 / RFC 3339 timestamp string to UTC ``datetime``."""
    if not token or token == "-":
        return fallback or utcnow()
    m = _ISO_TS_RE.match(token.strip())
    if not m:
        # Fallback to Python fromisoformat for minor variants
        try:
            normalized = token.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(normalized)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            return fallback or utcnow()

    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7)
    micro = int(frac.ljust(6, "0")[:6]) if frac else 0
    tz_raw = m.group(8)
    tz: timezone = timezone.utc
    if tz_raw and tz_raw != "Z":
        sign = 1 if tz_raw[0] == "+" else -1
        digits = tz_raw[1:].replace(":", "")
        tz_h = int(digits[:2])
        tz_m = int(digits[2:4]) if len(digits) >= 4 else 0
        tz = timezone(timedelta(minutes=sign * (tz_h * 60 + tz_m)))
    try:
        dt = datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return fallback or utcnow()


def _parse_bsd_timestamp(
    month_str: str,
    day_str: str,
    time_h: str,
    time_m: str,
    time_s: str,
    *,
    year_str: str | None = None,
    frac_str: str | None = None,
    reference: datetime | None = None,
) -> datetime:
    """Parse an RFC 3164 BSD timestamp (``Mmm dd HH:MM:SS``) into UTC ``datetime``."""
    ref = reference or utcnow()
    month = _MONTH_ABBR_TO_NUM.get(month_str.lower(), ref.month)
    day = int(day_str)
    hour = int(time_h)
    minute = int(time_m)
    second = int(time_s)
    micro = int(frac_str.ljust(6, "0")[:6]) if frac_str else 0
    year = int(year_str) if year_str else ref.year
    try:
        dt = datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone.utc)
    except ValueError:
        return ref
    # Guard against Dec->Jan year boundary rollover when year was omitted
    if year_str is None and (dt - ref).days > 180:
        try:
            dt = dt.replace(year=year - 1)
        except ValueError:
            pass
    return dt


def parse_rfc5424_structured_data(raw: str) -> tuple[dict[str, dict[str, str]], str]:
    """Parse RFC 5424 STRUCTURED-DATA elements and return ``(sd_dict, remaining_msg)``.

    Supports NILVALUE ``-``, multiple ``[sd-id key="val" ...]`` elements, and
    RFC 5424 backslash escapes (``\\"``, ``\\\\``, ``\\]``) inside values.
    """
    text = raw.lstrip()
    if not text:
        return {}, ""
    if text == "-":
        return {}, ""
    if text.startswith("- "):
        return {}, text[2:]

    sd: dict[str, dict[str, str]] = {}
    idx = 0
    n = len(text)

    while idx < n and text[idx] == "[":
        idx += 1  # consume '['
        # Read SD-ID up to whitespace or ']'
        id_start = idx
        while idx < n and text[idx] not in (" ", "\t", "]"):
            idx += 1
        sd_id = text[id_start:idx].strip()
        if not sd_id:
            break
        params = sd.setdefault(sd_id, {})

        while idx < n and text[idx] in (" ", "\t"):
            idx += 1

        # Parse SD-PARAMs until unescaped ']'
        while idx < n and text[idx] != "]":
            while idx < n and text[idx] in (" ", "\t"):
                idx += 1
            if idx >= n or text[idx] == "]":
                break
            eq_pos = text.find("=", idx)
            close_pos = text.find("]", idx)
            if eq_pos == -1 or (close_pos != -1 and close_pos < eq_pos):
                # Malformed SD-PARAM; skip to ']'
                idx = close_pos if close_pos != -1 else n
                break
            param_name = text[idx:eq_pos].strip()
            idx = eq_pos + 1
            if idx < n and text[idx] == '"':
                idx += 1  # consume opening '"'
                val_chars: list[str] = []
                while idx < n:
                    ch = text[idx]
                    if ch == "\\" and idx + 1 < n and text[idx + 1] in ('"', "\\", "]"):
                        val_chars.append(text[idx + 1])
                        idx += 2
                        continue
                    if ch == '"':
                        idx += 1
                        break
                    val_chars.append(ch)
                    idx += 1
                params[param_name] = "".join(val_chars)
            else:
                # Unquoted value fallback
                val_start = idx
                while idx < n and text[idx] not in (" ", "\t", "]"):
                    idx += 1
                params[param_name] = text[val_start:idx]

            while idx < n and text[idx] in (" ", "\t"):
                idx += 1

        if idx < n and text[idx] == "]":
            idx += 1  # consume closing ']'
        while idx < n and text[idx] == " ":
            # Multiple SD-ELEMENTs have no mandatory space, space begins MSG
            if idx + 1 < n and text[idx + 1] == "[":
                idx += 1
                continue
            idx += 1
            break

    remaining = text[idx:]
    if remaining.startswith("\ufeff"):
        remaining = remaining[1:]
    return sd, remaining


# ---------------------------------------------------------------------------
# Fingerprint Normalizer & Auto-Tagger
# ---------------------------------------------------------------------------


def normalize_syslog_fingerprint(
    message: str,
    *,
    app_name: str | None = None,
    vendor: str | None = None,
    mnemonic: str | None = None,
) -> str:
    """Compute a stable SHA-256 deduplication fingerprint over normalized syslog content.

    Strips volatile tokens (timestamps, IPv4/IPv6 addresses, MAC addresses, UUIDs,
    PIDs, ephemeral port numbers, hex constants, and standalone numbers) so
    repeated occurrences of the same log pattern collapse to one fingerprint.
    """
    normalized = message.strip()
    normalized = _FP_ISO_TS_RE.sub("<TS>", normalized)
    normalized = _FP_BSD_TS_RE.sub("<TS>", normalized)
    normalized = _FP_UUID_RE.sub("<UUID>", normalized)
    normalized = _FP_MAC_RE.sub("<MAC>", normalized)
    normalized = _FP_IPV4_RE.sub("<IP>", normalized)
    normalized = _FP_IPV6_RE.sub("<IP>", normalized)
    normalized = _FP_PID_RE.sub("[<PID>]", normalized)
    normalized = _FP_PORT_RE.sub("port <PORT>", normalized)
    normalized = _FP_HEX_RE.sub("<HEX>", normalized)
    normalized = _FP_NUM_RE.sub("<NUM>", normalized)
    normalized = " ".join(normalized.lower().split())

    key_parts = [
        (vendor or "").strip().lower(),
        (app_name or "").strip().lower(),
        (mnemonic or "").strip().lower(),
        normalized,
    ]
    digest_input = "|".join(key_parts)
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def auto_tag_syslog(
    message: str,
    *,
    app_name: str | None = None,
    severity: int = 6,
    vendor_fields: Mapping[str, Any] | None = None,
) -> list[str]:
    """Classify a parsed syslog message with canonical operational and security tags."""
    haystack_parts = [message]
    if app_name:
        haystack_parts.append(app_name)
    if vendor_fields:
        for k in ("mnemonic", "junos_event", "action", "subtype", "log_type", "auth_result", "unit_state"):
            val = vendor_fields.get(k)
            if val is not None:
                haystack_parts.append(f"{k}={val}")
    haystack = " ".join(haystack_parts)

    tags: list[str] = []
    seen: set[str] = set()

    def _add(tag: str) -> None:
        if tag not in seen:
            seen.add(tag)
            tags.append(tag)

    for tag_name, pattern in _AUTO_TAG_RULES:
        if pattern.search(haystack):
            _add(tag_name)

    # Structured vendor field refinements
    if vendor_fields:
        action = str(vendor_fields.get("action") or "").lower()
        if action in {"deny", "drop", "block", "reject", "reset-both", "reset-client", "reset-server"}:
            _add("firewall_deny")
        if vendor_fields.get("log_type") == "THREAT":
            _add("threat_detected")
        if vendor_fields.get("log_type") == "CONFIG":
            _add("config_change")
        if vendor_fields.get("auth_result") == "failure":
            _add("auth_failure")
        elif vendor_fields.get("auth_result") == "success":
            _add("auth_success")
        mnemonic = str(vendor_fields.get("mnemonic") or "").upper()
        if "ADJCHANGE" in mnemonic or mnemonic.startswith("BGP_"):
            _add("bgp_flap")
        if "CONFIG" in mnemonic:
            _add("config_change")
        if mnemonic in {"UPDOWN", "LINK_UPDOWN"}:
            state = str(vendor_fields.get("new_state") or "").lower()
            if state == "down":
                _add("link_down")
            elif state == "up":
                _add("link_up")

    if severity <= 2 and "critical_event" not in seen:
        _add("critical_event")

    return tags


# ---------------------------------------------------------------------------
# Vendor-Specific Structured Extractors
# ---------------------------------------------------------------------------


def _extract_cisco_fields(message: str, app_name: str | None = None) -> dict[str, Any] | None:
    """Extract structured metadata from Cisco IOS / IOS-XE / IOS-XR / NX-OS / ASA logs."""
    m = _CISCO_MNEMONIC_RE.search(message)
    if not m:
        return None
    facility_code = m.group(1).strip()
    cisco_sev = int(m.group(2))
    mnemonic = m.group(3).strip()
    body = m.group(4).strip()

    fields: dict[str, Any] = {
        "vendor": "cisco",
        "cisco_facility": facility_code,
        "cisco_severity": cisco_sev,
        "mnemonic": mnemonic,
        "detail": body,
    }
    if app_name:
        fields["component"] = app_name

    intf_match = _CISCO_INTF_RE.search(body)
    if intf_match:
        fields["interface"] = intf_match.group(1)

    ips = _IPV4_EXTRACT_RE.findall(body)
    if ips:
        fields["referenced_ips"] = list(dict.fromkeys(ips))
        if "neighbor" in body.lower() or "bgp" in facility_code.lower():
            fields["neighbor_ip"] = ips[0]
        elif "from" in body.lower() or "by" in body.lower():
            fields["client_ip"] = ips[0]

    state_match = re.search(
        r"changed\s+state\s+to\s+(administratively\s+down|down|up)", body, re.IGNORECASE
    )
    if state_match:
        fields["new_state"] = state_match.group(1).lower()

    bgp_state_match = re.search(
        r"neighbor\s+(\S+)\s+(Up|Down|Reset|Idle|Active|Established)(?:\s*\(([^)]+)\))?",
        body,
        re.IGNORECASE,
    )
    if bgp_state_match:
        fields["neighbor_ip"] = bgp_state_match.group(1)
        fields["bgp_state"] = bgp_state_match.group(2).lower()
        if bgp_state_match.group(3):
            fields["reason"] = bgp_state_match.group(3).strip()

    cfg_match = re.search(r"Configured\s+from\s+(\S+)\s+by\s+(\S+)", body, re.IGNORECASE)
    if cfg_match:
        fields["config_source"] = cfg_match.group(1)
        fields["user"] = cfg_match.group(2)

    return fields


def _extract_juniper_fields(message: str, app_name: str | None, structured_data: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract structured metadata from Juniper JunOS daemon & structured logs."""
    junos_sd: dict[str, str] = {}
    for sd_id, params in structured_data.items():
        if sd_id.lower().startswith("junos"):
            junos_sd.update(params)

    ev_match = _JUNOS_EVENT_RE.match(message.strip())
    is_junos_app = (app_name or "").lower() in {
        "rpd", "mgd", "chassisd", "mib2d", "dcd", "rt_flow", "kernel", "sshd", "kmd", "pfe"
    }
    if not junos_sd and not (ev_match and (is_junos_app or "_" in ev_match.group(1))):
        return None

    fields: dict[str, Any] = {"vendor": "juniper"}
    if ev_match:
        fields["junos_event"] = ev_match.group(1)
        fields["detail"] = ev_match.group(2).strip()
    if junos_sd:
        fields.update(junos_sd)
        if "junos_event" not in fields and "event" in junos_sd:
            fields["junos_event"] = junos_sd["event"]

    # Extract key=value or peer/interface references in body
    for key in ("peer", "neighbor", "source-address", "destination-address", "user", "interface-name"):
        m = re.search(rf"\b{re.escape(key)}[=:\s]+([^\s,;]+)", message, re.IGNORECASE)
        if m:
            fields[key.replace("-", "_")] = m.group(1).strip("\"'")

    intf_match = _CISCO_INTF_RE.search(message)
    if intf_match and "interface_name" not in fields:
        fields["interface"] = intf_match.group(1)

    ips = _IPV4_EXTRACT_RE.findall(message)
    if ips:
        fields["referenced_ips"] = list(dict.fromkeys(ips))
    return fields


def _extract_palo_alto_fields(message: str) -> dict[str, Any] | None:
    """Parse Palo Alto PAN-OS CSV syslog payloads (TRAFFIC, THREAT, SYSTEM, CONFIG)."""
    stripped = message.strip()
    # Quick heuristic: PAN-OS CSV logs start with comma-separated fields and contain TRAFFIC/THREAT/SYSTEM/CONFIG
    if stripped.count(",") < 6:
        return None
    if not any(tok in stripped for tok in (",TRAFFIC,", ",THREAT,", ",SYSTEM,", ",CONFIG,", ",GLOBALPROTECT,")):
        return None

    try:
        row = next(csv.reader(io.StringIO(stripped)))
    except Exception:
        return None
    if len(row) < 7:
        return None

    log_type = row[3].strip().upper() if len(row) > 3 else ""
    if log_type not in {"TRAFFIC", "THREAT", "SYSTEM", "CONFIG", "GLOBALPROTECT"}:
        return None

    fields: dict[str, Any] = {
        "vendor": "palo_alto",
        "log_type": log_type,
        "subtype": row[4].strip() if len(row) > 4 else "",
        "serial": row[2].strip() if len(row) > 2 else "",
        "receive_time": row[1].strip() if len(row) > 1 else "",
    }
    col_map = _PANOS_TRAFFIC_COLS if log_type == "TRAFFIC" else (
        _PANOS_THREAT_COLS if log_type == "THREAT" else {}
    )
    for idx, name in col_map.items():
        if idx < len(row):
            val = row[idx].strip()
            if val != "":
                if name in {"src_port", "dst_port", "nat_src_port", "nat_dst_port", "bytes", "bytes_sent", "bytes_received", "packets", "elapsed_sec"}:
                    try:
                        fields[name] = int(val)
                        continue
                    except ValueError:
                        pass
                fields[name] = val

    if log_type in {"SYSTEM", "CONFIG"}:
        if len(row) > 7 and row[7].strip():
            fields["vsys"] = row[7].strip()
        if log_type == "CONFIG":
            if len(row) > 8 and row[8].strip():
                fields["client_ip"] = row[8].strip()
            if len(row) > 10 and row[10].strip():
                fields["admin"] = row[10].strip()
            if len(row) > 12 and row[12].strip():
                fields["command"] = row[12].strip()
            if len(row) > 13 and row[13].strip():
                fields["result"] = row[13].strip()
        elif len(row) > 14 and row[-1].strip():
            fields["description"] = row[-1].strip()

    return fields


def _extract_fortigate_fields(message: str) -> dict[str, Any] | None:
    """Parse Fortinet FortiGate key=value syslog payloads."""
    matches = _FORTIGATE_KV_RE.findall(message)
    if len(matches) < 3:
        return None
    kv: dict[str, Any] = {}
    for key, raw_val, dq_val, sq_val in matches:
        val = dq_val if dq_val != "" else (sq_val if sq_val != "" else raw_val)
        kv[key] = val

    # Confirm FortiGate signature keys
    if not ({"devid", "devname", "logid"} & set(kv.keys())) and not (
        "type" in kv and "subtype" in kv and ("srcip" in kv or "policyid" in kv or "vd" in kv)
    ):
        return None

    fields: dict[str, Any] = {"vendor": "fortinet"}
    for key, val in kv.items():
        norm_key = {
            "srcip": "src_ip",
            "dstip": "dst_ip",
            "srcport": "src_port",
            "dstport": "dst_port",
            "type": "log_type",
            "policyid": "policy_id",
            "devname": "device_name",
            "devid": "device_serial",
        }.get(key, key)
        if norm_key in {"src_port", "dst_port", "policy_id", "proto", "sentbyte", "rcvdbyte", "duration"}:
            try:
                fields[norm_key] = int(val)
                continue
            except (TypeError, ValueError):
                pass
        fields[norm_key] = val
    return fields


def _extract_linux_fields(message: str, app_name: str | None) -> dict[str, Any] | None:
    """Extract structured metadata from Linux sshd, sudo, kernel, and systemd logs."""
    app = (app_name or "").lower().split("/")[-1]

    if app == "sshd" or ("sshd" in app) or _SSHD_ACCEPTED_RE.search(message) or _SSHD_INVALID_USER_RE.search(message):
        fields: dict[str, Any] = {"vendor": "linux", "subsystem": "sshd"}
        acc = _SSHD_ACCEPTED_RE.search(message)
        if acc:
            fields.update(
                {
                    "auth_result": "success",
                    "auth_method": acc.group(1),
                    "username": acc.group(2),
                    "src_ip": acc.group(3),
                    "src_port": int(acc.group(4)),
                }
            )
            return fields
        inv = _SSHD_INVALID_USER_RE.search(message)
        fail = _SSHD_FAILED_RE.search(message)
        if inv:
            fields.update(
                {
                    "auth_result": "failure",
                    "username": inv.group(1),
                    "src_ip": inv.group(2),
                    **({"src_port": int(inv.group(3))} if inv.group(3) else {}),
                }
            )
            return fields
        if fail:
            fields["auth_result"] = "failure"
            if fail.group(1):
                fields["auth_method"] = fail.group(1)
            if fail.group(2):
                fields["username"] = fail.group(2)
            fields["src_ip"] = fail.group(3)
            if fail.group(4):
                fields["src_port"] = int(fail.group(4))
            return fields
        return fields

    if app == "sudo" or "COMMAND=" in message:
        m = _SUDO_RE.search(message)
        if m:
            return {
                "vendor": "linux",
                "subsystem": "sudo",
                "sudo_user": m.group(1),
                "context": m.group(2).strip(),
                "target_user": m.group(3),
                "command": m.group(4).strip(),
            }
        if app == "sudo":
            return {"vendor": "linux", "subsystem": "sudo", "auth_result": "failure" if "incorrect password" in message.lower() else "info"}

    if app == "kernel" or "oom-killer" in message.lower() or "killed process" in message.lower() or "SRC=" in message:
        k_fields: dict[str, Any] = {"vendor": "linux", "subsystem": "kernel"}
        oom = _KERNEL_OOM_RE.search(message)
        if oom:
            k_fields["oom_pid"] = int(oom.group(1))
            k_fields["oom_process"] = oom.group(2)
        if "SRC=" in message and "DST=" in message:
            for token in message.split():
                if "=" in token:
                    k, v = token.split("=", 1)
                    if k in {"IN", "OUT", "SRC", "DST", "PROTO", "SPT", "DPT"}:
                        mapped = {"SRC": "src_ip", "DST": "dst_ip", "PROTO": "protocol", "SPT": "src_port", "DPT": "dst_port"}.get(k, k.lower())
                        if mapped in {"src_port", "dst_port"}:
                            try:
                                k_fields[mapped] = int(v)
                                continue
                            except ValueError:
                                pass
                        k_fields[mapped] = v
        if len(k_fields) > 2 or app == "kernel":
            return k_fields

    if app in {"systemd", "systemd-journald"} or _SYSTEMD_UNIT_RE.match(message):
        s_fields: dict[str, Any] = {"vendor": "linux", "subsystem": "systemd"}
        um = _SYSTEMD_UNIT_RE.match(message.strip())
        if um:
            s_fields["unit_action"] = um.group(1).lower()
            s_fields["unit_name"] = um.group(2)
            if um.group(3):
                s_fields["detail"] = um.group(3).strip()
        return s_fields

    return None


def extract_vendor_fields(
    message: str,
    *,
    app_name: str | None = None,
    structured_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run ordered vendor extractors (Cisco, Palo Alto, FortiGate, Juniper, Linux)."""
    cisco = _extract_cisco_fields(message, app_name=app_name)
    if cisco is not None:
        return cisco

    panos = _extract_palo_alto_fields(message)
    if panos is not None:
        return panos

    forti = _extract_fortigate_fields(message)
    if forti is not None:
        return forti

    junos = _extract_juniper_fields(message, app_name=app_name, structured_data=structured_data or {})
    if junos is not None:
        return junos

    linux = _extract_linux_fields(message, app_name=app_name)
    if linux is not None:
        return linux

    return {}


# ---------------------------------------------------------------------------
# Parsed Syslog Dataclass
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SyslogParsedMessage:
    """Structured representation of a parsed RFC 5424 / RFC 3164 / vendor syslog message."""

    facility: int
    facility_name: str
    severity: int
    severity_name: str
    version: int | None
    timestamp: datetime
    hostname: str | None
    app_name: str | None
    proc_id: str | None
    msg_id: str | None
    structured_data: dict[str, dict[str, str]]
    message: str
    vendor_fields: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    fingerprint: str = ""
    priority: int = 14
    rfc_format: str = "rfc5424"
    source_ip: str = "0.0.0.0"
    raw_message: str = ""
    received_at: datetime = field(default_factory=utcnow)
    device_id: str | None = None
    org_id: str = "default"

    @property
    def vendor(self) -> str | None:
        val = self.vendor_fields.get("vendor")
        return str(val) if val else None

    @property
    def is_error_or_higher(self) -> bool:
        return self.severity <= 3

    def to_dict(self) -> dict[str, Any]:
        """Serialize parsed syslog message to a JSON-compatible dictionary."""
        return {
            "facility": self.facility,
            "facility_name": self.facility_name,
            "severity": self.severity,
            "severity_name": self.severity_name,
            "priority": self.priority,
            "version": self.version,
            "rfc_format": self.rfc_format,
            "timestamp": self.timestamp.isoformat(),
            "received_at": self.received_at.isoformat(),
            "source_ip": self.source_ip,
            "device_id": self.device_id,
            "org_id": self.org_id,
            "hostname": self.hostname,
            "app_name": self.app_name,
            "proc_id": self.proc_id,
            "msg_id": self.msg_id,
            "structured_data": self.structured_data,
            "message": self.message,
            "vendor_fields": self.vendor_fields,
            "tags": list(self.tags),
            "fingerprint": self.fingerprint,
        }

    def to_schema(self) -> SyslogEventIn:
        """Convert this parsed message into a Pydantic :class:`SyslogEventIn` contract."""
        return SyslogEventIn(
            timestamp=self.timestamp,
            source_ip=self.source_ip,
            device_id=self.device_id,
            hostname=self.hostname,
            facility=self.facility,
            severity=SyslogSeverity(self.severity),
            app_name=self.app_name,
            proc_id=self.proc_id,
            msg_id=self.msg_id,
            message=self.message or "-",
            raw_message=self.raw_message or self.message,
            structured_data=self.structured_data,
            tags={tag: "true" for tag in self.tags},
        )

    def to_orm_kwargs(self) -> dict[str, Any]:
        """Build keyword arguments matching :class:`app.models.telemetry.SyslogEvent`."""
        parsed_fields = {
            "rfc_format": self.rfc_format,
            "version": self.version,
            "hostname": self.hostname,
            "structured_data": self.structured_data,
            "vendor_fields": self.vendor_fields,
            "tags": list(self.tags),
        }
        return {
            "org_id": self.org_id,
            "device_id": self.device_id,
            "source_ip": self.source_ip,
            "timestamp": self.timestamp,
            "received_at": self.received_at,
            "facility": self.facility,
            "severity": self.severity,
            "app_name": self.app_name,
            "proc_id": self.proc_id,
            "msg_id": self.msg_id,
            "message": self.message,
            "parsed_fields_json": parsed_fields,
            "fingerprint": self.fingerprint,
        }


# ---------------------------------------------------------------------------
# SyslogParser (RFC 5424 + RFC 3164 + Vendor Extractors)
# ---------------------------------------------------------------------------


class SyslogParser:
    """Stateless-friendly, thread-safe RFC 5424 & RFC 3164 syslog parser with vendor enrichment."""

    def __init__(self, *, default_org_id: str = "default") -> None:
        self.default_org_id = default_org_id
        self._lock = threading.RLock()
        self._parsed_total: int = 0
        self._rfc5424_count: int = 0
        self._rfc3164_count: int = 0
        self._unstructured_count: int = 0
        self._vendor_counts: Counter[str] = Counter()
        self._tag_counts: Counter[str] = Counter()

    @staticmethod
    def _nil(token: str | None) -> str | None:
        if token is None or token == "-" or token == "":
            return None
        return token

    @staticmethod
    def _decode_raw(raw: str | bytes) -> str:
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)

    def parse(
        self,
        raw: str | bytes,
        *,
        source_ip: str = "0.0.0.0",
        received_at: datetime | None = None,
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> SyslogParsedMessage:
        """Parse an RFC 5424, RFC 3164, or raw vendor syslog message."""
        recv_ts = received_at or utcnow()
        raw_text = self._decode_raw(raw).rstrip("\r\n\x00")
        text = raw_text.strip()

        # Strip RFC 6587 octet counting length prefix if present
        oct_m = _OCTET_COUNT_RE.match(text)
        if oct_m:
            text = oct_m.group(2)

        # Decode <PRI> header
        facility = DEFAULT_SYSLOG_FACILITY
        severity = DEFAULT_SYSLOG_SEVERITY
        facility_name = SYSLOG_FACILITY_NAMES[facility]
        severity_name = SYSLOG_SEVERITY_NAMES[severity]
        priority = encode_pri(facility, severity)
        body = text

        pri_m = _PRI_PREFIX_RE.match(text)
        if pri_m:
            raw_pri = int(pri_m.group(1))
            if 0 <= raw_pri <= 191:
                priority = raw_pri
                facility, facility_name, severity, severity_name = decode_pri(raw_pri)
                body = pri_m.group(2).lstrip()

        version: int | None = None
        rfc_format = "unstructured"
        timestamp = recv_ts
        hostname: str | None = None
        app_name: str | None = None
        proc_id: str | None = None
        msg_id: str | None = None
        structured_data: dict[str, dict[str, str]] = {}
        msg_text = body

        # 1. Try RFC 5424: "<PRI>1 2026-11-25T12:00:00Z host app proc msgid [sd] msg"
        m5424 = _RFC5424_HEADER_RE.match(body)
        if m5424 and m5424.group(1) == "1":
            version = 1
            rfc_format = "rfc5424"
            timestamp = _parse_iso8601_timestamp(m5424.group(2), fallback=recv_ts)
            hostname = self._nil(m5424.group(3))
            app_name = self._nil(m5424.group(4))
            proc_id = self._nil(m5424.group(5))
            msg_id = self._nil(m5424.group(6))
            sd_and_msg = m5424.group(7)
            structured_data, msg_text = parse_rfc5424_structured_data(sd_and_msg)
        else:
            # 2. Check Cisco IOS-XR format ("RP/0/RP0/CPU0:Nov 25 12:00:00.123 UTC: bgp[1052]: %...")
            iosxr_m = _CISCO_IOSXR_RE.match(body)
            if iosxr_m:
                rfc_format = "rfc3164"
                version = None
                hostname = iosxr_m.group(1)
                bsd_m = _RFC3164_TS_RE.match(iosxr_m.group(2) + " ")
                if bsd_m:
                    timestamp = _parse_bsd_timestamp(
                        bsd_m.group(1),
                        bsd_m.group(2),
                        bsd_m.group(4),
                        bsd_m.group(5),
                        bsd_m.group(6),
                        year_str=bsd_m.group(3),
                        frac_str=bsd_m.group(7),
                        reference=recv_ts,
                    )
                app_name = iosxr_m.group(3)
                proc_id = iosxr_m.group(4)
                msg_text = iosxr_m.group(5).strip()
            else:
                # 3. Try RFC 3164 BSD header: "Nov 25 12:34:56 host app[pid]: msg"
                # Strip optional Cisco sequence prefix ("1234: *Nov 25 ...")
                candidate = body
                seq_m = _CISCO_IOS_PREFIX_RE.match(candidate)
                seq_num: str | None = None
                if seq_m and seq_m.group(1):
                    seq_num = seq_m.group(1)
                    candidate = seq_m.group(3).lstrip()

                m3164 = _RFC3164_TS_RE.match(candidate)
                if m3164:
                    rfc_format = "rfc3164"
                    timestamp = _parse_bsd_timestamp(
                        m3164.group(1),
                        m3164.group(2),
                        m3164.group(4),
                        m3164.group(5),
                        m3164.group(6),
                        year_str=m3164.group(3),
                        frac_str=m3164.group(7),
                        reference=recv_ts,
                    )
                    remainder = m3164.group(9).lstrip()
                    # Check if remainder starts directly with Cisco %FACILITY-SEV-MNEMONIC
                    if remainder.startswith("%"):
                        msg_text = remainder
                    else:
                        parts = remainder.split(None, 1)
                        if len(parts) == 2:
                            first_tok, after_first = parts[0], parts[1]
                            if first_tok.endswith(":") or "[" in first_tok or first_tok.startswith("%"):
                                # Hostname omitted; first_tok is TAG[PID]:
                                tag_m = _RFC3164_TAG_RE.match(remainder)
                                if tag_m:
                                    app_name = tag_m.group(1)
                                    proc_id = tag_m.group(2)
                                    msg_text = tag_m.group(3)
                                else:
                                    msg_text = remainder
                            else:
                                hostname = first_tok
                                if after_first.startswith("%"):
                                    msg_text = after_first
                                else:
                                    tag_m = _RFC3164_TAG_RE.match(after_first)
                                    if tag_m:
                                        app_name = tag_m.group(1)
                                        proc_id = tag_m.group(2)
                                        msg_text = tag_m.group(3)
                                    else:
                                        msg_text = after_first
                        elif parts:
                            msg_text = remainder
                    if seq_num and not msg_id:
                        msg_id = seq_num
                else:
                    # 4. Try bare ISO timestamp or TAG[PID]: without BSD timestamp
                    tag_m = _RFC3164_TAG_RE.match(candidate)
                    if tag_m and not candidate.startswith("%"):
                        rfc_format = "rfc3164"
                        app_name = tag_m.group(1)
                        proc_id = tag_m.group(2)
                        msg_text = tag_m.group(3)

        # Vendor-specific structured extraction
        vendor_fields = extract_vendor_fields(
            msg_text,
            app_name=app_name,
            structured_data=structured_data,
        )

        # Enrich missing fields from vendor extraction
        if not app_name and vendor_fields.get("cisco_facility"):
            app_name = str(vendor_fields["cisco_facility"])
        if not msg_id and vendor_fields.get("mnemonic"):
            msg_id = str(vendor_fields["mnemonic"])
        elif not msg_id and vendor_fields.get("junos_event"):
            msg_id = str(vendor_fields["junos_event"])
        elif not msg_id and vendor_fields.get("logid"):
            msg_id = str(vendor_fields["logid"])
        if not hostname and vendor_fields.get("device_name"):
            hostname = str(vendor_fields["device_name"])
        if not pri_m and "cisco_severity" in vendor_fields:
            c_sev = int(vendor_fields["cisco_severity"])
            if 0 <= c_sev <= 7:
                severity = c_sev
                severity_name = SYSLOG_SEVERITY_NAMES.get(severity, severity_name)
                priority = encode_pri(facility, severity)

        # Auto-tag & deduplication fingerprint
        tags = auto_tag_syslog(
            msg_text,
            app_name=app_name,
            severity=severity,
            vendor_fields=vendor_fields,
        )
        mnemonic = vendor_fields.get("mnemonic") or vendor_fields.get("junos_event")
        fingerprint = normalize_syslog_fingerprint(
            msg_text,
            app_name=app_name,
            vendor=vendor_fields.get("vendor"),
            mnemonic=str(mnemonic) if mnemonic else None,
        )

        parsed = SyslogParsedMessage(
            facility=facility,
            facility_name=facility_name,
            severity=severity,
            severity_name=severity_name,
            version=version,
            timestamp=timestamp,
            hostname=hostname,
            app_name=app_name,
            proc_id=proc_id,
            msg_id=msg_id,
            structured_data=structured_data,
            message=msg_text,
            vendor_fields=vendor_fields,
            tags=tags,
            fingerprint=fingerprint,
            priority=priority,
            rfc_format=rfc_format,
            source_ip=source_ip,
            raw_message=raw_text,
            received_at=recv_ts,
            device_id=device_id,
            org_id=org_id or self.default_org_id,
        )

        with self._lock:
            self._parsed_total += 1
            if rfc_format == "rfc5424":
                self._rfc5424_count += 1
            elif rfc_format == "rfc3164":
                self._rfc3164_count += 1
            else:
                self._unstructured_count += 1
            if parsed.vendor:
                self._vendor_counts[parsed.vendor] += 1
            for tag in parsed.tags:
                self._tag_counts[tag] += 1

        return parsed

    def parse_batch(
        self,
        messages: Sequence[str | bytes | tuple[str | bytes, str]],
        *,
        default_source_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str | None = None,
    ) -> list[SyslogParsedMessage]:
        """Parse a sequence of raw syslog payloads (or ``(payload, source_ip)`` tuples)."""
        parsed_items: list[SyslogParsedMessage] = []
        for item in messages:
            if isinstance(item, tuple):
                payload, src_ip = item
            else:
                payload, src_ip = item, default_source_ip
            parsed_items.append(
                self.parse(
                    payload,
                    source_ip=src_ip,
                    device_id=device_id,
                    org_id=org_id,
                )
            )
        return parsed_items

    def stats(self) -> dict[str, Any]:
        """Return cumulative parser metrics."""
        with self._lock:
            return {
                "parsed_total": self._parsed_total,
                "rfc5424_count": self._rfc5424_count,
                "rfc3164_count": self._rfc3164_count,
                "unstructured_count": self._unstructured_count,
                "by_vendor": dict(self._vendor_counts),
                "by_tag": dict(self._tag_counts),
            }


# ---------------------------------------------------------------------------
# Async UDP Syslog Server Protocol
# ---------------------------------------------------------------------------

SyslogMessageCallback = Callable[[SyslogParsedMessage], Any]


class SyslogServerProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP ``DatagramProtocol`` receiver for RFC 5424 & RFC 3164 syslog streams."""

    def __init__(
        self,
        *,
        parser: SyslogParser | None = None,
        on_message: SyslogMessageCallback | None = None,
        queue: asyncio.Queue[SyslogParsedMessage] | None = None,
        org_id: str = "default",
    ) -> None:
        self.parser = parser or SyslogParser(default_org_id=org_id)
        self.on_message = on_message
        self.queue = queue
        self.org_id = org_id
        self.transport: asyncio.DatagramTransport | None = None
        self.datagrams_received: int = 0
        self.messages_parsed: int = 0
        self.parse_errors: int = 0
        self.bytes_received: int = 0
        self.last_received_at: datetime | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("sockname")
        logger.info("UDP Syslog server listening on %s", sock)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.datagrams_received += 1
        self.bytes_received += len(data)
        self.last_received_at = utcnow()
        source_ip = addr[0] if addr else "0.0.0.0"

        text = data.decode("utf-8", errors="replace")
        # Support multi-line UDP batches while keeping single-line fast path
        lines = [line for line in text.splitlines() if line.strip()] or [text]
        for line in lines:
            try:
                parsed = self.parser.parse(
                    line,
                    source_ip=source_ip,
                    received_at=self.last_received_at,
                    org_id=self.org_id,
                )
                self.messages_parsed += 1
                self._dispatch(parsed)
            except Exception as exc:
                self.parse_errors += 1
                logger.warning("Failed to process syslog datagram from %s: %s", source_ip, exc)

    def _dispatch(self, parsed: SyslogParsedMessage) -> None:
        if self.queue is not None:
            try:
                self.queue.put_nowait(parsed)
            except asyncio.QueueFull:
                try:
                    self.queue.get_nowait()
                    self.queue.put_nowait(parsed)
                except asyncio.QueueEmpty:
                    pass
        if self.on_message is not None:
            try:
                res = self.on_message(parsed)
                if asyncio.iscoroutine(res):
                    try:
                        loop = asyncio.get_running_loop()
                        loop.create_task(res)
                    except RuntimeError:
                        res.close()
            except Exception as exc:
                logger.debug("Syslog on_message callback error: %s", exc)

    def error_received(self, exc: Exception) -> None:
        logger.warning("UDP Syslog socket error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None:
            logger.warning("UDP Syslog transport closed with error: %s", exc)
        else:
            logger.info("UDP Syslog transport closed cleanly")

    def stats(self) -> dict[str, Any]:
        return {
            "listening": self.transport is not None and not self.transport.is_closing(),
            "datagrams_received": self.datagrams_received,
            "messages_parsed": self.messages_parsed,
            "parse_errors": self.parse_errors,
            "bytes_received": self.bytes_received,
            "last_received_at": self.last_received_at.isoformat() if self.last_received_at else None,
        }


# ---------------------------------------------------------------------------
# SyslogCollector (BaseCollector + Ring Buffer + Batch Ingestion)
# ---------------------------------------------------------------------------

_SIMULATED_SYSLOG_TEMPLATES: tuple[tuple[str, str, str], ...] = (
    (
        "cisco",
        "10.10.0.1",
        "<189>1 {ts} {host} IOSXR 1052 - [meta seq=\"1\"] %ROUTING-BGP-5-ADJCHANGE: neighbor 198.51.100.1 Up",
    ),
    (
        "cisco",
        "10.10.1.11",
        "<187>{bsd_ts} {host} %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to down",
    ),
    (
        "cisco",
        "10.10.0.2",
        "<189>{bsd_ts} {host} %SYS-5-CONFIG_I: Configured from console by netops on vty0 (10.10.0.50)",
    ),
    (
        "palo_alto",
        "10.10.2.1",
        "<132>1 {ts} {host} PAN-OS - - - 1,{ts},001801001234,TRAFFIC,drop,2304,{ts},185.220.101.4,10.10.10.25,0.0.0.0,0.0.0.0,BLOCK-INGRESS,,,ssl,vsys1,untrust,dmz,ethernet1/1,ethernet1/2,LogProfile,{ts},412345,1,51422,443,0,0,0x0,tcp,deny,1280,1280,0,2,0,0,0,any",
    ),
    (
        "fortinet",
        "10.30.2.1",
        '<132>{bsd_ts} {host} fortigate: devname="{host}" devid="FG200F0001" logid="0000000013" type="traffic" subtype="forward" level="warning" srcip=10.30.10.42 srcport=55210 dstip=198.51.100.99 dstport=22 proto=6 action="deny" policyid=14 msg="Denied by zero-trust policy"',
    ),
    (
        "juniper",
        "10.20.0.1",
        '<133>1 {ts} {host} rpd 2410 - [junos@2636.1.1.1.2.40 peer="80.81.192.15"] BGP_NEIGHBOR_STATE_CHANGED: peer 80.81.192.15 state Established',
    ),
    (
        "linux",
        "10.10.10.10",
        "<36>{bsd_ts} {host} sshd[4821]: Failed password for invalid user admin from 198.51.100.77 port 44122 ssh2",
    ),
    (
        "linux",
        "10.10.10.11",
        "<11>{bsd_ts} {host} kernel: Out of memory: Killed process 9214 (python3) total-vm:4194304kB, anon-rss:3812000kB",
    ),
)


class SyslogCollector(BaseCollector):
    """Unified syslog ingestion, parsing, buffering, and simulation collector."""

    name: str = "syslog"
    protocol: str = "syslog"
    description: str = "RFC 5424/3164 syslog parser, vendor extractor, and async UDP listener"
    default_interval_seconds: int = 30

    def __init__(
        self,
        *,
        max_buffer_size: int = 5000,
        parser: SyslogParser | None = None,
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
        self.parser: SyslogParser = parser or SyslogParser()
        self._buffer: deque[SyslogParsedMessage] = deque(maxlen=max(100, max_buffer_size))
        self._dedup_index: dict[str, dict[str, Any]] = {}
        self._buf_lock = threading.RLock()
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._udp_protocol: SyslogServerProtocol | None = None

    def ingest_raw(
        self,
        raw: str | bytes,
        *,
        source_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str = "default",
        received_at: datetime | None = None,
    ) -> SyslogParsedMessage:
        """Parse a single raw syslog message and store it in the bounded ring buffer."""
        parsed = self.parser.parse(
            raw,
            source_ip=source_ip,
            device_id=device_id,
            org_id=org_id,
            received_at=received_at,
        )
        self._record_message(parsed)
        return parsed

    def _record_message(self, parsed: SyslogParsedMessage) -> None:
        with self._buf_lock:
            self._buffer.append(parsed)
            entry = self._dedup_index.get(parsed.fingerprint)
            if entry is None:
                if len(self._dedup_index) >= 10_000:
                    # Evict oldest entry to keep dedup index bounded
                    oldest_key = next(iter(self._dedup_index))
                    self._dedup_index.pop(oldest_key, None)
                self._dedup_index[parsed.fingerprint] = {
                    "fingerprint": parsed.fingerprint,
                    "count": 1,
                    "first_seen": parsed.timestamp,
                    "last_seen": parsed.timestamp,
                    "sample_message": parsed.message,
                    "severity": parsed.severity,
                    "severity_name": parsed.severity_name,
                    "app_name": parsed.app_name,
                    "tags": list(parsed.tags),
                }
            else:
                entry["count"] += 1
                entry["last_seen"] = parsed.timestamp

    async def ingest_batch(
        self,
        items: Sequence[str | bytes | Mapping[str, Any]],
        *,
        default_source_ip: str = "0.0.0.0",
        device_id: str | None = None,
        org_id: str = "default",
        db_session: Any | None = None,
        publish_events: bool = True,
    ) -> dict[str, Any]:
        """Batch-parse, deduplicate, optionally persist, and emit events for syslog messages."""
        started_ns = time.perf_counter_ns()
        parsed_list: list[SyslogParsedMessage] = []
        severity_hist: Counter[str] = Counter()
        tag_hist: Counter[str] = Counter()
        unique_fps: set[str] = set()

        for item in items:
            if isinstance(item, Mapping):
                raw_msg = item.get("raw_message") or item.get("message") or ""
                src_ip = str(item.get("source_ip") or default_source_ip)
                dev_id = str(item.get("device_id")) if item.get("device_id") else device_id
                item_org = str(item.get("org_id") or org_id)
            else:
                raw_msg = item
                src_ip = default_source_ip
                dev_id = device_id
                item_org = org_id

            parsed = self.ingest_raw(
                raw_msg,
                source_ip=src_ip,
                device_id=dev_id,
                org_id=item_org,
            )
            parsed_list.append(parsed)
            severity_hist[parsed.severity_name] += 1
            unique_fps.add(parsed.fingerprint)
            for tag in parsed.tags:
                tag_hist[tag] += 1

        persisted_count = 0
        if db_session is not None and parsed_list:
            from app.db.repositories.telemetry import SyslogRepository

            repo = SyslogRepository(db_session, org_id=org_id)
            created = repo.bulk_create([msg.to_orm_kwargs() for msg in parsed_list], flush=True)
            persisted_count = len(created)

        if publish_events and self.emit_events and parsed_list:
            await self._publish_batch_events(parsed_list, org_id=org_id)

        duration_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        return {
            "ingested_count": len(parsed_list),
            "persisted_count": persisted_count,
            "unique_fingerprints": len(unique_fps),
            "severity_histogram": dict(severity_hist),
            "tag_histogram": dict(tag_hist),
            "duration_ms": duration_ms,
            "events": parsed_list,
        }

    async def _publish_batch_events(
        self,
        messages: Sequence[SyslogParsedMessage],
        *,
        org_id: str,
    ) -> None:
        bus = self._event_bus or get_event_bus()
        high_sev = [m for m in messages if m.is_error_or_higher or "auth_failure" in m.tags or "bgp_flap" in m.tags]
        summary_event = Event(
            topic="telemetry.ingested.syslog",
            source="netpulse.collector.syslog",
            org_id=org_id,
            severity=EventSeverity.INFO,
            payload={
                "count": len(messages),
                "high_severity_count": len(high_sev),
                "tags": list({t for m in messages for t in m.tags}),
            },
        )
        await bus.publish(summary_event)
        for msg in high_sev[:10]:
            ev = Event(
                topic="syslog.alert_candidate",
                source="netpulse.collector.syslog",
                org_id=msg.org_id,
                severity=EventSeverity.ERROR if msg.severity <= 3 else EventSeverity.WARNING,
                payload={
                    "source_ip": msg.source_ip,
                    "device_id": msg.device_id,
                    "hostname": msg.hostname,
                    "severity": msg.severity_name,
                    "app_name": msg.app_name,
                    "tags": msg.tags,
                    "fingerprint": msg.fingerprint,
                    "message": msg.message[:500],
                },
            )
            await bus.publish(ev)

    async def start_udp_server(
        self,
        *,
        host: str = "0.0.0.0",
        port: int | None = None,
        org_id: str = "default",
    ) -> tuple[asyncio.DatagramTransport, SyslogServerProtocol]:
        """Start the async UDP syslog listener on ``host:port``."""
        if self._udp_transport is not None and not self._udp_transport.is_closing():
            assert self._udp_protocol is not None
            return self._udp_transport, self._udp_protocol

        listen_port = port if port is not None else get_settings().collectors.syslog_udp_port
        loop = asyncio.get_running_loop()
        protocol = SyslogServerProtocol(
            parser=self.parser,
            on_message=self._record_message,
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
        """Close the active UDP syslog listener if running."""
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
            self._udp_protocol = None

    def generate_simulated_messages(
        self,
        target: TargetSpec,
        *,
        count: int = 3,
        timestamp: datetime | None = None,
    ) -> list[SyslogParsedMessage]:
        """Generate deterministic vendor-appropriate syslog events for ``target``."""
        ts = timestamp or utcnow()
        rng = self.deterministic_rng(f"syslog:{target.target_key}", time_bucket_seconds=30, timestamp=ts)
        vendor = (target.vendor or "unknown").lower()

        matching = [t for t in _SIMULATED_SYSLOG_TEMPLATES if t[0] == vendor]
        pool = matching or list(_SIMULATED_SYSLOG_TEMPLATES)

        iso_ts = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        bsd_ts = ts.strftime("%b %d %H:%M:%S")
        results: list[SyslogParsedMessage] = []
        for idx in range(max(1, count)):
            _, _, template = pool[rng.randrange(len(pool))]
            msg_ts = ts - timedelta(seconds=idx * rng.randint(1, 12))
            raw_line = template.format(
                ts=msg_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                bsd_ts=msg_ts.strftime("%b %d %H:%M:%S"),
                host=target.effective_hostname,
            )
            parsed = self.ingest_raw(
                raw_line,
                source_ip=target.host or "10.0.0.1",
                device_id=target.device_id,
                org_id=target.org_id,
                received_at=msg_ts,
            )
            results.append(parsed)
        _ = (iso_ts, bsd_ts)
        return results

    async def collect_one(self, target: TargetSpec) -> CollectorResult:
        """Collect buffered syslog summary for ``target``, simulating on Vercel/demo mode."""
        started_ns = time.perf_counter_ns()
        simulated = self.should_simulate(target)

        if simulated:
            generated = self.generate_simulated_messages(target, count=2)
            elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
            return CollectorResult.ok(
                collector_name=self.name,
                target=target,
                data={
                    "events_count": len(generated),
                    "highest_severity": min(m.severity for m in generated),
                    "tags": sorted({t for m in generated for t in m.tags}),
                    "events": [m.to_dict() for m in generated],
                },
                metrics=[
                    {"name": "syslog.events_ingested", "value": len(generated), "unit": "count"}
                ],
                duration_ms=elapsed_ms,
                simulated=True,
            )

        with self._buf_lock:
            matched = [
                m
                for m in self._buffer
                if m.device_id == target.device_id or m.source_ip == target.host
            ]
        elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
        sev_counts = Counter(m.severity_name for m in matched)
        return CollectorResult.ok(
            collector_name=self.name,
            target=target,
            data={
                "events_count": len(matched),
                "severity_counts": dict(sev_counts),
                "tags": sorted({t for m in matched for t in m.tags}),
                "latest_events": [m.to_dict() for m in matched[-10:]],
            },
            metrics=[{"name": "syslog.events_buffered", "value": len(matched), "unit": "count"}],
            duration_ms=elapsed_ms,
            simulated=False,
        )

    def recent_messages(
        self,
        *,
        limit: int = 100,
        severity_max: int | None = None,
        tag: str | None = None,
        source_ip: str | None = None,
        device_id: str | None = None,
    ) -> list[SyslogParsedMessage]:
        """Query the in-memory ring buffer of parsed syslog messages."""
        with self._buf_lock:
            items = list(self._buffer)

        filtered: list[SyslogParsedMessage] = []
        for msg in reversed(items):
            if severity_max is not None and msg.severity > severity_max:
                continue
            if tag is not None and tag not in msg.tags:
                continue
            if source_ip is not None and msg.source_ip != source_ip:
                continue
            if device_id is not None and msg.device_id != device_id:
                continue
            filtered.append(msg)
            if len(filtered) >= limit:
                break
        return filtered

    def top_fingerprints(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Return the highest-volume normalized syslog fingerprints for dedup inspection."""
        with self._buf_lock:
            entries = sorted(
                self._dedup_index.values(),
                key=lambda item: item["count"],
                reverse=True,
            )[:limit]
            return [
                {
                    "fingerprint": e["fingerprint"],
                    "count": e["count"],
                    "first_seen": e["first_seen"].isoformat(),
                    "last_seen": e["last_seen"].isoformat(),
                    "sample_message": e["sample_message"],
                    "severity": e["severity"],
                    "severity_name": e["severity_name"],
                    "app_name": e["app_name"],
                    "tags": list(e["tags"]),
                }
                for e in entries
            ]

    def stats(self) -> dict[str, Any]:
        base_stats = super().stats()
        with self._buf_lock:
            buffer_len = len(self._buffer)
            dedup_len = len(self._dedup_index)
        base_stats["parser"] = self.parser.stats()
        base_stats["buffer_size"] = buffer_len
        base_stats["unique_fingerprints"] = dedup_len
        if self._udp_protocol is not None:
            base_stats["udp_server"] = self._udp_protocol.stats()
        return base_stats


def parse_syslog_message(
    raw: str | bytes,
    *,
    source_ip: str = "0.0.0.0",
    device_id: str | None = None,
    org_id: str = "default",
) -> SyslogParsedMessage:
    """Convenience function to parse a single syslog message with a default parser."""
    return SyslogParser(default_org_id=org_id).parse(
        raw,
        source_ip=source_ip,
        device_id=device_id,
        org_id=org_id,
    )


__all__ = [
    "CANONICAL_SYSLOG_TAGS",
    "SyslogCollector",
    "SyslogParsedMessage",
    "SyslogParser",
    "SyslogServerProtocol",
    "auto_tag_syslog",
    "decode_pri",
    "encode_pri",
    "extract_vendor_fields",
    "normalize_syslog_fingerprint",
    "parse_rfc5424_structured_data",
    "parse_syslog_message",
]
