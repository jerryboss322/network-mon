"""Master API v1 router aggregating all NetPulse domain routers with OpenAPI metadata.

Combines all Phase 2 platform domains under a single versioned ``APIRouter``:
- **Health & System** (``app.api.v1.health``): liveness, readiness, system info,
  platform stats overview, and idempotent demo seeding.
- **Authentication & RBAC** (``app.api.v1.auth``): registration, login, token
  refresh/revocation, password management, demo tokens, and RBAC permission matrix.
- **Organization, Users, API Keys, Audit & Webhooks** (``app.api.v1.users``):
  tenant administration, user lifecycle, programmatic API keys, compliance audit
  trails, and outbound webhooks.
- **Sites & Racks** (``app.api.v1.sites``): physical data centers, geographic
  site health summaries, racks, and top-to-bottom U-slot elevation models.
- **Devices & Groups** (``app.api.v1.devices``): CMDB device inventory, search,
  bulk onboarding, JSON/CSV export, network interfaces, and static/dynamic groups.
- **IPAM & Credentials** (``app.api.v1.ipam``): IPv4/IPv6 subnets, CIDR/VLSM
  calculator, IP allocations, IEEE 802.1Q VLANs, Fernet credential vault, and
  MAC/OUI + port network utilities.
- **Telemetry, Probes & Diagnostics** (``app.api.v1.telemetry``): SNMP, ICMP,
  host OS metrics, synthetic probes, RFC 3164/5424 syslog, NetFlow/IPFIX
  analytics & anomalies, BGP peering, MIB browser, NOC diagnostics, and
  collector control plane.
- **Edge Agents & Ingestion** (``app.api.v1.agents``): distributed edge
  collector agent registration, heartbeats, and high-throughput batch ingestion.
- **Real-Time Streaming & Snapshots** (``app.api.v1.ws``): multi-tenant
  WebSocket event streaming and serverless HTTP polling snapshot fallback.
- **Alerting & Incidents** (``app.api.v1.alerting``): alert rule CRUD,
  deterministic rule evaluation, alert lifecycle, maintenance suppression,
  incident workflows, and notification configuration.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter

from app.api.v1 import (
    agents,
    alerting,
    changes,
    auth,
    automation,
    capacity,
    devices,
    governance,
    health,
    ipam,
    ingestion,
    plugins,
    realtime_ops,
    reports,
    search,
    sites,
    sso,
    telemetry,
    timeseries,
    topology,
    users,
    ws,
    workspace,
)

logger = logging.getLogger("netpulse.api.v1.router")


# ---------------------------------------------------------------------------
# OpenAPI Tag Catalog
# ---------------------------------------------------------------------------

OPENAPI_TAGS: list[dict[str, Any]] = [
    {
        "name": "Health & System",
        "description": (
            "Liveness, readiness, runtime diagnostics, platform-wide KPI summaries, "
            "and idempotent demo dataset seeding."
        ),
    },
    {
        "name": "Authentication & RBAC",
        "description": (
            "JWT access/refresh token lifecycle, session revocation, password "
            "management, demo authentication, and RBAC role/permission introspection."
        ),
    },
    {
        "name": "Organization, Users, API Keys, Audit & Webhooks",
        "description": (
            "Multi-tenant organization settings and quotas, operator account "
            "administration, scoped API key management, compliance audit logs, "
            "and outbound event webhook subscriptions."
        ),
    },
    {
        "name": "Sites & Racks",
        "description": (
            "Physical infrastructure hierarchy: data centers, POPs, branch offices, "
            "equipment racks, capacity summaries, and top-to-bottom U-slot elevation diagrams."
        ),
    },
    {
        "name": "Devices & Groups",
        "description": (
            "CMDB asset inventory for routers, switches, firewalls, load balancers, "
            "and servers; bulk import/export; physical/logical network interfaces; "
            "and static or dynamic rule-based device groups."
        ),
    },
    {
        "name": "IPAM & Credentials",
        "description": (
            "IPv4/IPv6 subnet management, CIDR/VLSM calculator and overlap checker, "
            "IP address allocations, IEEE 802.1Q VLANs, Fernet-encrypted polling "
            "credential vault (strictly redacted on reads), and MAC OUI / port utilities."
        ),
    },
    {
        "name": "Telemetry, Probes & Diagnostics",
        "description": (
            "Time-series SNMP, ICMP, and Host OS telemetry; synthetic HTTP/TCP/DNS/TLS "
            "monitoring probes; RFC 3164/5424 syslog ingestion and parsing; NetFlow/IPFIX "
            "top-talkers and anomaly detection; BGP peering summaries; SNMP MIB browser; "
            "NOC diagnostics (ping/traceroute/TLS/DNS); and collector control plane."
        ),
    },
    {
        "name": "Edge Agents & Ingestion",
        "description": (
            "Distributed edge collector agent lifecycle, one-time token provisioning, "
            "heartbeat telemetry, and high-throughput batch metric/log ingestion."
        ),
    },
    {
        "name": "Real-Time Streaming & Snapshots",
        "description": (
            "Per-organization, per-topic WebSocket streaming with EventBus fan-out and "
            "a serverless-friendly HTTP polling snapshot endpoint."
        ),
    },
    {
        "name": "Alerting & Incidents",
        "description": (
            "Threshold, anomaly, composite, availability, syslog, BGP, and SLO-burn "
            "alert rules; deterministic evaluation with consecutive-breach and cooldown "
            "semantics; alert acknowledgement and resolution; maintenance-window "
            "suppression; incident workflows; and notification configuration."
        ),
    },
    {
        "name": "Automation & Governance",
        "description": (
            "Versioned device configuration backups with SHA-256 drift detection and "
            "risk-scored unified diffs; declarative CIS/NIST/PCI/custom compliance "
            "policies with scored per-device evaluations and fleet posture; multi-step "
            "remediation playbooks with a deterministic step executor and run history; "
            "recurring report schedules and generated artifacts; and an extensible "
            "plugin registry with secret redaction."
        ),
    },
    {
        "name": "Time Series & Operations",
        "description": (
            "Metric rollup series queries with deterministic downsampling, metric "
            "catalog and retention governance, least-squares capacity forecasting with "
            "R² goodness-of-fit, z-score anomaly detection, and fleet availability "
            "status pages computed from ICMP telemetry."
        ),
    },
    {
        "name": "Realtime Operations",
        "description": (
            "Presence heartbeats with TTL expiry, replayable topic streams and "
            "bounded queue backpressure simulation."
        ),
    },
    {
        "name": "Ingestion Pipelines",
        "description": (
            "Deterministic deduplication, stage-based validation and transformation, "
            "bounded batch planning and retry/backoff simulation."
        ),
    },
    {
        "name": "Capacity & Configuration",
        "description": (
            "Growth projections with R² confidence and breach estimates, what-if "
            "scenarios, vendor-neutral config templates and drift remediation plans."
        ),
    },
    {
        "name": "Single Sign-On",
        "description": (
            "Provider-agnostic OIDC authorization with PKCE, state/nonce replay "
            "protection, ID-token claim validation and role mapping."
        ),
    },
    {
        "name": "Plugin Runtime",
        "description": (
            "Manifest-validated plugin registry with isolated hook dispatch, "
            "secret redaction and runtime health reporting."
        ),
    },
    {
        "name": "Governance & Access Review",
        "description": (
            "Policy simulation with explicit grants and denials, access-review "
            "findings, and audit-event risk analytics."
        ),
    },
    {
        "name": "Change Management",
        "description": (
            "Risk-scoped change requests with approval gates, scheduling, "
            "asset conflict detection, lifecycle transitions and stakeholder communications."
        ),
    },
    {
        "name": "Reporting & Exports",
        "description": (
            "Deterministic CSV/JSON/HTML/Markdown rendering of operational datasets "
            "through built-in templates, with job history and recurring schedules."
        ),
    },
    {
        "name": "Search",
        "description": (
            "Cross-entity, tenant-scoped search across devices, subnets, alert "
            "events, and incidents returning a unified result list."
        ),
    },
    {
        "name": "Workspace",
        "description": (
            "Operator workspace state: saved views (named, reusable queries over "
            "an entity type) and dashboards with configurable widgets and layout."
        ),
    },
]


# ---------------------------------------------------------------------------
# Router Registration Metadata
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MountedRouterInfo:
    """Descriptor tracking each sub-router mounted into ``api_v1_router``."""

    module: str
    tag: str
    prefix: str
    route_count: int


_SUB_ROUTERS: tuple[tuple[str, str, APIRouter], ...] = (
    ("health", "Health & System", health.router),
    ("auth", "Authentication & RBAC", auth.router),
    ("users", "Organization, Users, API Keys, Audit & Webhooks", users.router),
    ("sites", "Sites & Racks", sites.router),
    ("devices", "Devices & Groups", devices.router),
    ("ipam", "IPAM & Credentials", ipam.router),
    ("telemetry", "Telemetry, Probes & Diagnostics", telemetry.router),
    ("agents", "Edge Agents & Ingestion", agents.router),
    ("ws", "Real-Time Streaming & Snapshots", ws.router),
    ("alerting", "Alerting & Incidents", alerting.router),
    ("topology", "Topology & Discovery", topology.router),
    ("automation", "Automation & Governance", automation.router),
    ("timeseries", "Time Series & Operations", timeseries.router),
    ("realtime-ops", "Realtime Operations", realtime_ops.router),
    ("ingestion", "Ingestion Pipelines", ingestion.router),
    ("capacity", "Capacity & Configuration", capacity.router),
    ("sso", "Single Sign-On", sso.sso_router),
    ("plugins", "Plugin Runtime", plugins.plugin_router),
    ("governance", "Governance & Access Review", governance.router),
    ("changes", "Change Management", changes.router),
    ("reports", "Reporting & Exports", reports.router),
    ("search", "Search", search.router),
    ("workspace", "Workspace", workspace.router),
)


def build_v1_router() -> tuple[APIRouter, list[MountedRouterInfo]]:
    """Construct and return the master ``api_v1_router`` along with mounted diagnostics."""
    master = APIRouter()
    mounted: list[MountedRouterInfo] = []

    for module_name, tag_name, sub_router in _SUB_ROUTERS:
        master.include_router(sub_router)
        mounted.append(
            MountedRouterInfo(
                module=module_name,
                tag=tag_name,
                prefix=sub_router.prefix or "",
                route_count=len(sub_router.routes),
            )
        )
        logger.debug(
            "Mounted API v1 module '%s' (%d routes, prefix=%r)",
            module_name,
            len(sub_router.routes),
            sub_router.prefix,
        )

    @master.get(
        "/meta",
        tags=["Health & System"],
        summary="Describe registered API v1 modules and route counts",
    )
    def api_v1_meta() -> dict[str, Any]:
        """Return a catalog of mounted API v1 modules and total registered endpoints."""
        return {
            "api_version": "v1",
            "total_routes": sum(m.route_count for m in mounted),
            "modules": [
                {
                    "module": m.module,
                    "tag": m.tag,
                    "prefix": m.prefix,
                    "route_count": m.route_count,
                }
                for m in mounted
            ],
        }

    return master, mounted


api_v1_router, _MOUNTED_ROUTERS = build_v1_router()


def get_mounted_routers() -> list[dict[str, Any]]:
    """Return metadata for all sub-routers registered on :data:`api_v1_router`."""
    return [
        {
            "module": info.module,
            "tag": info.tag,
            "prefix": info.prefix,
            "route_count": info.route_count,
        }
        for info in _MOUNTED_ROUTERS
    ]


__all__ = [
    "OPENAPI_TAGS",
    "MountedRouterInfo",
    "api_v1_router",
    "build_v1_router",
    "get_mounted_routers",
]
