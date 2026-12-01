"""NetPulse telemetry collectors package exports.

Exports core collector abstractions, syslog parser/receiver, binary NetFlow/sFlow
decoder/analyzer, the unified :class:`CollectorManager`, and optional protocol
collectors when available.
"""

from __future__ import annotations

from app.collectors.base import (
    AsyncCollectorScheduler,
    BaseCollector,
    BatchCollectionSummary,
    CircuitBreaker,
    CircuitState,
    CircuitTargetState,
    CollectorRegistry,
    CollectorResult,
    CollectorStats,
    CollectorStatus,
    CronExpression,
    ExponentialBackoff,
    ProbeOutcome,
    ScheduledJob,
    TargetSpec,
    get_collector_registry,
    reset_collector_registry,
    utcnow,
)
from app.collectors.manager import (
    CollectorManager,
    get_collector_manager,
    reset_collector_manager,
)
from app.collectors.netflow_collector import (
    IP_PROTOCOLS,
    PORT_APPLICATION_MAP,
    ConversationEntry,
    DecodedFlowRecord,
    FlowAnalyzer,
    FlowAnomaly,
    NetFlowCollector,
    NetFlowDecoder,
    NetFlowHeader,
    NetFlowServerProtocol,
    NetFlowTemplate,
    NetFlowTemplateCache,
    NetFlowTemplateField,
    ProtocolBreakdown,
    TopTalkerEntry,
    build_netflow_v5_packet,
    classify_application,
    decode_ip_protocol,
    decode_tcp_flags,
)
from app.collectors.syslog_collector import (
    CANONICAL_SYSLOG_TAGS,
    SyslogCollector,
    SyslogParsedMessage,
    SyslogParser,
    SyslogServerProtocol,
    auto_tag_syslog,
    decode_pri,
    encode_pri,
    extract_vendor_fields,
    normalize_syslog_fingerprint,
    parse_rfc5424_structured_data,
    parse_syslog_message,
)

__all__ = [
    # Base infrastructure
    "AsyncCollectorScheduler",
    "BaseCollector",
    "BatchCollectionSummary",
    "CircuitBreaker",
    "CircuitState",
    "CircuitTargetState",
    "CollectorRegistry",
    "CollectorResult",
    "CollectorStats",
    "CollectorStatus",
    "CronExpression",
    "ExponentialBackoff",
    "ProbeOutcome",
    "ScheduledJob",
    "TargetSpec",
    "get_collector_registry",
    "reset_collector_registry",
    "utcnow",
    # Syslog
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
    # NetFlow / sFlow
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
    # Manager
    "CollectorManager",
    "get_collector_manager",
    "reset_collector_manager",
]

# Optional sibling collectors when present in app.collectors
for _mod_name, _cls_name in (
    ("app.collectors.snmp_collector", "SnmpCollector"),
    ("app.collectors.icmp_collector", "IcmpCollector"),
    ("app.collectors.synthetic_collector", "SyntheticCollector"),
    ("app.collectors.host_collector", "HostCollector"),
    ("app.collectors.bgp_collector", "BgpCollector"),
):
    try:
        _mod = __import__(_mod_name, fromlist=[_cls_name])
        _cls = getattr(_mod, _cls_name, None)
        if _cls is not None:
            globals()[_cls_name] = _cls
            __all__.append(_cls_name)
    except ImportError:
        pass
