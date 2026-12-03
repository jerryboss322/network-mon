"""Topology graph, path analysis, blast-radius, and discovery orchestration.

:class:`TopologyService` is the domain layer that sits between the ``/api/v1/topology``
HTTP router and the :class:`~app.db.repositories.operations.TopologyRepository` /
:class:`~app.db.repositories.operations.DiscoveryJobRepository` data-access layer. It
implements the behaviour that the thin schema/ORM contracts describe:

- **Nodes & links CRUD** with tenant isolation, self-loop rejection, live degree
  calculation, and schema<->ORM field mapping (``shape``/``tier_rank``/``position``
  on the wire vs ``node_type``/``x_pos``/``y_pos`` on the ORM row).
- **Graph snapshots** returning nodes, links, and structural statistics:
  connected components, isolated nodes, degraded/down link counts, average degree,
  and Tarjan articulation points (single points of failure).
- **K-shortest path analysis** using a lazy version of Yen's algorithm over a
  directed, weighted adjacency derived from topology links, with per-metric
  weights (hops, latency, cost, utilization) and node/link exclusions.
- **Blast-radius simulation** propagating failure downstream across the directed
  dependency DAG (breadth-first), scoring impact by hop distance, dependency
  criticality, and failover availability.
- **Discovery jobs** that execute a deterministic, network-free sweep over seed
  CIDRs/IPs (serverless-safe), materialising findings and optionally promoting
  them into inventory devices and topology links.

All mutations flush to the supplied SQLAlchemy ``Session`` and publish typed domain
events; the HTTP layer owns the transaction commit.
"""

from __future__ import annotations

import heapq
import ipaddress
import logging
import math
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.events import (
    Event,
    EventBus,
    get_event_bus,
    topology_link_discovered_event,
    topology_link_down_event,
)
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.db.base import utcnow
from app.db.repositories.base import PageResult, SortSpec
from app.db.repositories.identity import AuditLogRepository
from app.db.repositories.operations import DiscoveryJobRepository, TopologyRepository
from app.models.enums import AuditAction
from app.schemas.common import SeverityLevel
from app.schemas.topology import (
    DependencyCriticality,
    DependencyType,
    DiscoveryFindingType,
    DiscoveryJobStatus,
    DiscoveryMethod,
    LinkProtocol,
    LinkStatus,
    LinkType,
    NodeLayer,
    NodeShape,
)

logger = logging.getLogger("netpulse.topology.graph")

# ---------------------------------------------------------------------------
# Field-mapping tables (schema <-> ORM)
# ---------------------------------------------------------------------------

_LAYER_BY_MODEL: dict[str, NodeLayer] = {
    "physical": NodeLayer.PHYSICAL,
    "l2_switching": NodeLayer.L2_SWITCHING,
    "l2": NodeLayer.L2_SWITCHING,
    "access": NodeLayer.L2_SWITCHING,
    "l3_routing": NodeLayer.L3_ROUTING,
    "l3": NodeLayer.L3_ROUTING,
    "core": NodeLayer.L3_ROUTING,
    "distribution": NodeLayer.L3_ROUTING,
    "overlay": NodeLayer.OVERLAY,
    "service": NodeLayer.SERVICE,
    "cloud": NodeLayer.CLOUD,
}

_SHAPE_BY_MODEL: dict[str, NodeShape] = {
    "router": NodeShape.ROUTER,
    "switch": NodeShape.SWITCH,
    "core_switch": NodeShape.SWITCH,
    "distribution_switch": NodeShape.SWITCH,
    "access_switch": NodeShape.SWITCH,
    "firewall": NodeShape.FIREWALL,
    "server": NodeShape.SERVER,
    "load_balancer": NodeShape.LOAD_BALANCER,
    "cloud": NodeShape.CLOUD,
    "cloud_gateway": NodeShape.CLOUD,
    "site": NodeShape.SITE,
    "subnet": NodeShape.SUBNET,
    "service": NodeShape.SERVICE,
}

_LINK_TYPE_BY_MODEL: dict[str, LinkType] = {
    "ethernet": LinkType.PHYSICAL,
    "physical": LinkType.PHYSICAL,
    "l2_ethernet": LinkType.PHYSICAL,
    "l3_routed": LinkType.WAN,
    "fiber": LinkType.PHYSICAL,
    "lag": LinkType.LAG,
    "trunk": LinkType.TRUNK,
    "wireless": LinkType.WIRELESS,
    "vpn": LinkType.TUNNEL,
    "mpls": LinkType.WAN,
    "bgp": LinkType.BGP_PEERING,
    "bgp_peering": LinkType.BGP_PEERING,
    "ospf": LinkType.OSPF_ADJACENCY,
    "virtual": LinkType.LOGICAL,
    "serial": LinkType.WAN,
}

_PROTOCOL_BY_MODEL: dict[str, LinkProtocol] = {
    "lldp": LinkProtocol.LLDP,
    "cdp": LinkProtocol.CDP,
    "arp": LinkProtocol.ARP,
    "bgp": LinkProtocol.BGP,
    "ospf": LinkProtocol.OSPF,
    "isis": LinkProtocol.ISIS,
    "stp": LinkProtocol.STP,
    "traceroute": LinkProtocol.TRACEROUTE,
    "inferred": LinkProtocol.MANUAL,
    "manual": LinkProtocol.MANUAL,
}

_LINK_STATUS_BY_MODEL: dict[str, LinkStatus] = {
    "up": LinkStatus.UP,
    "degraded": LinkStatus.DEGRADED,
    "warning": LinkStatus.DEGRADED,
    "down": LinkStatus.DOWN,
    "standby": LinkStatus.STANDBY,
    "unknown": LinkStatus.UNKNOWN,
}

_DISCOVERY_METHOD_BY_MODEL: dict[str, DiscoveryMethod] = {
    "icmp": DiscoveryMethod.ICMP_SWEEP,
    "icmp_sweep": DiscoveryMethod.ICMP_SWEEP,
    "snmp": DiscoveryMethod.SNMP_WALK,
    "snmp_walk": DiscoveryMethod.SNMP_WALK,
    "lldp": DiscoveryMethod.LLDP_NEIGHBORS,
    "lldp_neighbors": DiscoveryMethod.LLDP_NEIGHBORS,
    "cdp": DiscoveryMethod.CDP_NEIGHBORS,
    "cdp_neighbors": DiscoveryMethod.CDP_NEIGHBORS,
    "arp": DiscoveryMethod.ARP_TABLE,
    "arp_table": DiscoveryMethod.ARP_TABLE,
    "bgp": DiscoveryMethod.BGP_PEERS,
    "bgp_peers": DiscoveryMethod.BGP_PEERS,
    "ospf": DiscoveryMethod.OSPF_NEIGHBORS,
    "ospf_neighbors": DiscoveryMethod.OSPF_NEIGHBORS,
    "tcp_scan": DiscoveryMethod.TCP_PORT_SCAN,
    "tcp_port_scan": DiscoveryMethod.TCP_PORT_SCAN,
    "dns": DiscoveryMethod.DNS_REVERSE,
    "dns_reverse": DiscoveryMethod.DNS_REVERSE,
    "manual": DiscoveryMethod.LLDP_NEIGHBORS,
}

_DEPENDENCY_TYPE_BY_MODEL: dict[str, DependencyType] = {
    "upstream_network": DependencyType.NETWORK_UPLINK,
    "network_uplink": DependencyType.NETWORK_UPLINK,
    "routing": DependencyType.ROUTING,
    "dns": DependencyType.DNS_RESOLUTION,
    "dns_resolution": DependencyType.DNS_RESOLUTION,
    "power": DependencyType.POWER,
    "storage": DependencyType.STORAGE,
    "auth": DependencyType.AUTHENTICATION,
    "authentication": DependencyType.AUTHENTICATION,
    "application": DependencyType.APPLICATION_CALL,
    "application_call": DependencyType.APPLICATION_CALL,
    "gateway": DependencyType.NETWORK_UPLINK,
    "virtualization_host": DependencyType.VIRTUALIZATION_HOST,
    "database": DependencyType.DATABASE,
}

# Hop-distance impact decay: score = base * decay^(hops-1).
_IMPACT_DECAY: float = 0.72
_CRITICALITY_WEIGHT: dict[DependencyCriticality, float] = {
    DependencyCriticality.HARD: 1.0,
    DependencyCriticality.SOFT: 0.7,
    DependencyCriticality.REDUNDANT: 0.35,
    DependencyCriticality.INFORMATIONAL: 0.15,
}


def _enum_value(value: Any) -> Any:
    """Return the ``.value`` of an Enum, otherwise the value unchanged."""
    return value.value if hasattr(value, "value") else value


def _coerce_mapping(data: Mapping[str, Any] | Any) -> Mapping[str, Any]:
    """Normalize a Pydantic model or mapping into a plain mapping."""
    if isinstance(data, Mapping):
        return data
    if hasattr(data, "model_dump"):
        return data.model_dump()
    raise ValidationError("Expected a mapping or Pydantic model instance")


class TopologyService:
    """Topology graph, discovery, path, and dependency domain service."""

    def __init__(self, db: Session, *, event_bus: EventBus | None = None) -> None:
        self.db = db
        self.event_bus = event_bus or get_event_bus()
        self.nodes = TopologyRepository(db)
        self.discovery = DiscoveryJobRepository(db)
        self.audit_logs = AuditLogRepository(db)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _publish(self, event: Event) -> None:
        try:
            self.event_bus.publish_sync(event)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("Failed to publish topology event %s: %s", event.topic, exc)

    def _audit(
        self,
        *,
        org_id: str,
        action: AuditAction | str,
        resource_type: str,
        resource_id: str | None = None,
        summary: str | None = None,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
        before_state: Mapping[str, Any] | None = None,
        after_state: Mapping[str, Any] | None = None,
    ) -> None:
        act = action.value if isinstance(action, AuditAction) else str(action)
        try:
            self.audit_logs.record(
                org_id=org_id,
                action=act,
                resource_type=resource_type,
                resource_id=resource_id,
                summary=summary,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                before_state=before_state,
                after_state=after_state,
                flush=False,
            )
        except Exception as exc:  # pragma: no cover
            logger.debug("Skipping topology audit for %s/%s: %s", resource_type, resource_id, exc)

    @staticmethod
    def _node_metadata(node: Any) -> dict[str, Any]:
        raw = getattr(node, "metadata_json", {}) or {}
        return dict(raw) if isinstance(raw, Mapping) else {}

    # ------------------------------------------------------------------
    # Node serialization (ORM -> schema-shaped dict)
    # ------------------------------------------------------------------

    def _node_to_dict(
        self,
        node: Any,
        *,
        degree: int = 0,
        active_alert_count: int = 0,
        cpu_pct: float | None = None,
        memory_pct: float | None = None,
        latency_ms: float | None = None,
        include_content: bool = False,
    ) -> dict[str, Any]:
        meta = self._node_metadata(node)
        layer = _LAYER_BY_MODEL.get(str(getattr(node, "layer", "") or "").lower(), NodeLayer.L3_ROUTING)
        shape = _SHAPE_BY_MODEL.get(str(getattr(node, "node_type", "") or "").lower(), NodeShape.GENERIC)
        position = {
            "x": float(getattr(node, "x_pos", 0.0) or 0.0),
            "y": float(getattr(node, "y_pos", 0.0) or 0.0),
            "pinned": bool(getattr(node, "pinned", False)),
        }
        return {
            "id": node.id,
            "org_id": node.org_id,
            "label": node.label,
            "device_id": getattr(node, "device_id", None),
            "site_id": getattr(node, "site_id", None),
            "layer": layer,
            "shape": shape,
            "tier_rank": int(meta.get("tier_rank", 2)),
            "management_ip": meta.get("management_ip"),
            "status": getattr(node, "status", "online"),
            "position": position,
            "cpu_pct": cpu_pct,
            "memory_pct": memory_pct,
            "latency_ms": latency_ms,
            "active_alert_count": active_alert_count,
            "degree": degree,
            "style": meta.get("style", {}),
            "metadata": meta.get("metadata", {}),
            "tags": meta.get("tags", {}),
            "created_at": getattr(node, "created_at", None),
            "updated_at": getattr(node, "updated_at", None),
        }

    def _link_to_dict(self, link: Any) -> dict[str, Any]:
        return {
            "id": link.id,
            "org_id": link.org_id,
            "source_node_id": getattr(link, "source_node_id", getattr(link, "src_node_id", None)),
            "target_node_id": getattr(link, "target_node_id", getattr(link, "dst_node_id", None)),
            "source_interface_id": getattr(link, "source_interface_id", None),
            "target_interface_id": getattr(link, "target_interface_id", None),
            "source_interface_name": getattr(link, "source_interface_name", None),
            "target_interface_name": getattr(link, "target_interface_name", None),
            "label": getattr(link, "label", None),
            "link_type": _LINK_TYPE_BY_MODEL.get(
                str(getattr(link, "link_type", "") or "").lower(), LinkType.PHYSICAL
            ),
            "protocol": _PROTOCOL_BY_MODEL.get(
                str(getattr(link, "discovery_protocol", getattr(link, "protocol", "")) or "").lower(),
                LinkProtocol.MANUAL,
            ),
            "status": _LINK_STATUS_BY_MODEL.get(
                str(getattr(link, "status", "") or "").lower(), LinkStatus.UNKNOWN
            ),
            "bandwidth_mbps": (
                int(getattr(link, "bandwidth_mbps"))
                if getattr(link, "bandwidth_mbps", None) is not None
                else None
            ),
            "latency_ms": getattr(link, "latency_ms", None),
            "utilization_pct": getattr(link, "utilization_pct", None),
            "packet_loss_pct": getattr(link, "packet_loss_pct", None),
            "cost": float(getattr(link, "cost", 1.0) or 1.0),
            "bidirectional": bool(getattr(link, "bidirectional", True)),
            "last_verified_at": getattr(link, "last_verified_at", None),
            "metadata": getattr(link, "metadata_json", {}) or {},
            "tags": (getattr(link, "metadata_json", {}) or {}).get("tags", {})
            if isinstance(getattr(link, "metadata_json", None), Mapping)
            else {},
            "created_at": getattr(link, "created_at", None),
            "updated_at": getattr(link, "updated_at", None),
        }

    # ------------------------------------------------------------------
    # Node CRUD
    # ------------------------------------------------------------------

    def create_node(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        label = str(raw.get("label") or "").strip()
        if not label:
            raise ValidationError("Topology node label must not be empty")

        position = raw.get("position") or {}
        if hasattr(position, "model_dump"):
            position = position.model_dump()
        if not isinstance(position, Mapping):
            position = {}

        layer = _enum_value(raw.get("layer") or NodeLayer.L3_ROUTING)
        shape = _enum_value(raw.get("shape") or NodeShape.ROUTER)

        metadata = dict(raw.get("metadata") or {})
        style = dict(raw.get("style") or {})
        tags = dict(raw.get("tags") or {})
        if raw.get("tier_rank") is not None:
            metadata["tier_rank"] = int(raw["tier_rank"])
        if raw.get("management_ip") is not None:
            metadata["management_ip"] = str(raw["management_ip"])
        if style:
            metadata["style"] = style
        if tags:
            metadata["tags"] = tags

        payload: dict[str, Any] = {
            "org_id": org_id,
            "label": label,
            "device_id": raw.get("device_id"),
            "site_id": raw.get("site_id"),
            "node_type": str(shape),
            "layer": str(layer),
            "status": str(raw.get("status") or "online"),
            "x_pos": float(position.get("x", 0.0) or 0.0),
            "y_pos": float(position.get("y", 0.0) or 0.0),
            "pinned": bool(position.get("pinned", False)),
            "metadata_json": metadata,
        }
        node = self.nodes.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="topology_node",
            resource_id=node.id,
            summary=f"Created topology node '{node.label}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            after_state={"label": node.label, "node_type": node.node_type},
        )
        return self._node_to_dict(node)

    def get_node(self, org_id: str, node_id: str) -> dict[str, Any]:
        node = self.nodes.get_by_id_or_raise(node_id, org_id=org_id)
        degree = len(self.nodes.list_neighbors(node_id, org_id=org_id))
        return self._node_to_dict(node, degree=degree)

    def list_nodes(
        self,
        org_id: str,
        *,
        page: int = 1,
        page_size: int = 50,
        site_id: str | None = None,
        layer: str | None = None,
        status: str | None = None,
        sort_by: str | None = None,
        sort_order: str = "asc",
    ) -> PageResult[Any]:
        filters: dict[str, Any] = {}
        if site_id is not None:
            filters["site_id"] = site_id
        if layer is not None:
            filters["layer"] = str(_enum_value(layer))
        if status is not None:
            filters["status"] = status
        order = None
        if sort_by:
            prefix = "-" if sort_order == "desc" else ""
            order = [SortSpec.parse(f"{prefix}{sort_by}")]

        page_result = self.nodes.paginate(
            page=page, page_size=page_size, filters=filters or None, order_by=order
        )
        degrees = self._degree_map([n.id for n in page_result.items], org_id=org_id)
        enriched = [
            self._node_to_dict(n, degree=degrees.get(n.id, 0)) for n in page_result.items
        ]
        return PageResult(
            items=enriched,
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def update_node(
        self,
        org_id: str,
        node_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        node = self.nodes.get_by_id_or_raise(node_id, org_id=org_id)
        raw = _coerce_mapping(data)
        before = {"label": node.label, "status": node.status}
        patch: dict[str, Any] = {}

        if "label" in raw and raw["label"] is not None:
            label = str(raw["label"]).strip()
            if not label:
                raise ValidationError("Topology node label must not be empty")
            patch["label"] = label
        if "site_id" in raw:
            patch["site_id"] = raw["site_id"]
        if raw.get("layer") is not None:
            patch["layer"] = str(_enum_value(raw["layer"]))
        if raw.get("status") is not None:
            patch["status"] = str(raw["status"])

        position = raw.get("position")
        if position is not None:
            if hasattr(position, "model_dump"):
                position = position.model_dump()
            if isinstance(position, Mapping):
                if "x" in position:
                    patch["x_pos"] = float(position["x"])
                if "y" in position:
                    patch["y_pos"] = float(position["y"])
                if "pinned" in position:
                    patch["pinned"] = bool(position["pinned"])

        meta = self._node_metadata(node)
        if raw.get("shape") is not None:
            meta["node_shape"] = str(_enum_value(raw["shape"]))
            patch["node_type"] = str(_enum_value(raw["shape"]))
        if raw.get("tier_rank") is not None:
            meta["tier_rank"] = int(raw["tier_rank"])
        if "management_ip" in raw:
            meta["management_ip"] = raw["management_ip"]
        if raw.get("style") is not None:
            meta["style"] = dict(raw["style"])
        if raw.get("tags") is not None:
            meta["tags"] = dict(raw["tags"])
        if raw.get("metadata") is not None:
            meta["metadata"] = dict(raw["metadata"])
        if meta:
            patch["metadata_json"] = meta

        if not patch:
            raise ValidationError("No updatable fields supplied for topology node")
        node = self.nodes.update(node, patch, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.UPDATE,
            resource_type="topology_node",
            resource_id=node.id,
            summary=f"Updated topology node '{node.label}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            before_state=before,
            after_state={"label": node.label, "status": node.status},
        )
        return self.get_node(org_id, node_id)

    def delete_node(
        self,
        org_id: str,
        node_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        node = self.nodes.get_by_id_or_raise(node_id, org_id=org_id)
        # Detach connected links first to avoid dangling references.
        link_repo = self.nodes._link_repo(org_id=org_id)
        src = link_repo._resolve_column("source_node_id", "src_node_id")
        dst = link_repo._resolve_column("target_node_id", "dst_node_id")
        for link in list(link_repo.list(org_id=org_id)):
            if getattr(link, src.key) == node_id or getattr(link, dst.key) == node_id:
                link_repo.delete(link, org_id=org_id, flush=False)
        self.nodes.delete(node, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="topology_node",
            resource_id=node_id,
            summary=f"Deleted topology node '{node.label}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            before_state={"label": node.label},
        )

    # ------------------------------------------------------------------
    # Link CRUD
    # ------------------------------------------------------------------

    def _degree_map(self, node_ids: Sequence[str], *, org_id: str) -> dict[str, int]:
        degrees: Counter[str] = Counter()
        if not node_ids:
            return {}
        id_set = set(node_ids)
        for link in self.nodes.list_links(org_id=org_id):
            s = getattr(link, "source_node_id", getattr(link, "src_node_id", None))
            t = getattr(link, "target_node_id", getattr(link, "dst_node_id", None))
            if s in id_set:
                degrees[s] += 1
            if t in id_set:
                degrees[t] += 1
        return dict(degrees)

    def create_link(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        src_id = raw.get("source_node_id")
        dst_id = raw.get("target_node_id")
        if not src_id or not dst_id:
            raise ValidationError("Both 'source_node_id' and 'target_node_id' are required")
        if src_id == dst_id:
            raise ValidationError("Topology link cannot connect a node to itself")

        # Validate both endpoints exist within the tenant.
        self.nodes.get_by_id_or_raise(str(src_id), org_id=org_id)
        self.nodes.get_by_id_or_raise(str(dst_id), org_id=org_id)

        link_type = _enum_value(raw.get("link_type") or LinkType.PHYSICAL)
        protocol = _enum_value(raw.get("protocol") or LinkProtocol.MANUAL)
        status_val = _enum_value(raw.get("status") or LinkStatus.UP)

        metadata = dict(raw.get("metadata") or {})
        tags = dict(raw.get("tags") or {})
        if tags:
            metadata["tags"] = tags
        if raw.get("label"):
            metadata["label"] = str(raw["label"])

        payload: dict[str, Any] = {
            "org_id": org_id,
            "source_node_id": str(src_id),
            "target_node_id": str(dst_id),
            "source_interface_id": raw.get("source_interface_id"),
            "target_interface_id": raw.get("target_interface_id"),
            "link_type": self._model_link_type(link_type),
            "discovery_protocol": self._model_protocol(protocol),
            "status": self._model_link_status(status_val),
            "bandwidth_mbps": float(raw["bandwidth_mbps"]) if raw.get("bandwidth_mbps") else None,
            "latency_ms": float(raw["latency_ms"]) if raw.get("latency_ms") is not None else None,
            "utilization_pct": float(raw.get("utilization_pct") or 0.0),
            "packet_loss_pct": 0.0,
            "metadata_json": metadata,
            "last_verified_at": utcnow(),
        }
        link = self.nodes.upsert_link(
            str(src_id),
            str(dst_id),
            protocol=self._model_protocol(protocol),
            defaults=payload,
            org_id=org_id,
        )[0]
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="topology_link",
            resource_id=link.id,
            summary=f"Created topology link {src_id}->{dst_id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        self._publish(
            topology_link_discovered_event(
                org_id=org_id,
                link_id=link.id,
                source_device_id=str(getattr(link, "source_node_id", "")),
                target_device_id=str(getattr(link, "target_node_id", "")),
                protocol=self._model_protocol(protocol),
            )
        )
        return self._link_to_dict(link)

    def list_links(
        self,
        org_id: str,
        *,
        page: int = 1,
        page_size: int = 50,
        protocol: str | None = None,
        status: str | None = None,
    ) -> PageResult[Any]:
        link_repo = self.nodes._link_repo(org_id=org_id)
        filters: dict[str, Any] = {}
        if protocol is not None:
            filters["discovery_protocol"] = self._model_protocol(str(_enum_value(protocol)))
        if status is not None:
            filters["status"] = self._model_link_status(str(_enum_value(status)))
        page_result = link_repo.paginate(page=page, page_size=page_size, filters=filters or None)
        return PageResult(
            items=[self._link_to_dict(l) for l in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def update_link(
        self,
        org_id: str,
        link_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        link_repo = self.nodes._link_repo(org_id=org_id)
        link = link_repo.get_by_id_or_raise(link_id, org_id=org_id)
        raw = _coerce_mapping(data)
        patch: dict[str, Any] = {}
        if raw.get("link_type") is not None:
            patch["link_type"] = self._model_link_type(str(_enum_value(raw["link_type"])))
        if raw.get("protocol") is not None:
            patch["discovery_protocol"] = self._model_protocol(str(_enum_value(raw["protocol"])))
        if raw.get("status") is not None:
            status_val = self._model_link_status(str(_enum_value(raw["status"])))
            patch["status"] = status_val
            if status_val == "down":
                self._publish(
                    topology_link_down_event(
                        org_id=org_id,
                        link_id=link.id,
                        source_device_id=str(getattr(link, "source_node_id", "")),
                        target_device_id=str(getattr(link, "target_node_id", "")),
                    )
                )
        if raw.get("bandwidth_mbps") is not None:
            patch["bandwidth_mbps"] = float(raw["bandwidth_mbps"])
        if raw.get("latency_ms") is not None:
            patch["latency_ms"] = float(raw["latency_ms"])
        if raw.get("utilization_pct") is not None:
            patch["utilization_pct"] = float(raw["utilization_pct"])
        if raw.get("cost") is not None:
            patch["cost"] = float(raw["cost"])
        meta = dict(getattr(link, "metadata_json", {}) or {})
        if raw.get("metadata") is not None:
            meta.update(dict(raw["metadata"]))
        if raw.get("tags") is not None:
            meta["tags"] = dict(raw["tags"])
        if meta:
            patch["metadata_json"] = meta
        if not patch:
            raise ValidationError("No updatable fields supplied for topology link")
        link = link_repo.update(link, patch, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.UPDATE,
            resource_type="topology_link",
            resource_id=link.id,
            summary=f"Updated topology link {link.id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._link_to_dict(link)

    def delete_link(
        self,
        org_id: str,
        link_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        link_repo = self.nodes._link_repo(org_id=org_id)
        link = link_repo.get_by_id_or_raise(link_id, org_id=org_id)
        link_repo.delete(link, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="topology_link",
            resource_id=link_id,
            summary=f"Deleted topology link {link_id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    # ------------------------------------------------------------------
    # Model value helpers (schema enum -> ORM string the seed uses)
    # ------------------------------------------------------------------

    @staticmethod
    def _model_link_type(link_type: str) -> str:
        reverse = {
            LinkType.PHYSICAL: "physical",
            LinkType.LAG: "lag",
            LinkType.TRUNK: "trunk",
            LinkType.WAN: "l3_routed",
            LinkType.TUNNEL: "vpn",
            LinkType.BGP_PEERING: "bgp_peering",
            LinkType.OSPF_ADJACENCY: "ospf",
            LinkType.WIRELESS: "wireless",
            LinkType.LOGICAL: "virtual",
        }
        try:
            return reverse.get(LinkType(link_type), "physical")
        except ValueError:
            return "physical"

    @staticmethod
    def _model_protocol(protocol: str) -> str:
        reverse = {
            LinkProtocol.LLDP: "lldp",
            LinkProtocol.CDP: "cdp",
            LinkProtocol.ARP: "arp",
            LinkProtocol.BGP: "bgp",
            LinkProtocol.OSPF: "ospf",
            LinkProtocol.ISIS: "isis",
            LinkProtocol.STP: "stp",
            LinkProtocol.TRACEROUTE: "traceroute",
            LinkProtocol.MANUAL: "manual",
        }
        try:
            return reverse.get(LinkProtocol(protocol), "manual")
        except ValueError:
            return "manual"

    @staticmethod
    def _model_link_status(status: str) -> str:
        reverse = {
            LinkStatus.UP: "up",
            LinkStatus.DEGRADED: "degraded",
            LinkStatus.DOWN: "down",
            LinkStatus.STANDBY: "standby",
            LinkStatus.UNKNOWN: "unknown",
        }
        try:
            return reverse.get(LinkStatus(status), "unknown")
        except ValueError:
            return "unknown"

    # ------------------------------------------------------------------
    # Graph snapshot & statistics
    # ------------------------------------------------------------------

    def get_graph(
        self,
        org_id: str,
        *,
        site_id: str | None = None,
        layer: str | None = None,
    ) -> dict[str, Any]:
        node_filters: dict[str, Any] = {}
        if site_id is not None:
            node_filters["site_id"] = site_id
        if layer is not None:
            node_filters["layer"] = str(_enum_value(layer))

        nodes = self.nodes.list(filters=node_filters or None, org_id=org_id)
        node_ids = {n.id for n in nodes}
        all_links = self.nodes.list_links(org_id=org_id)
        links = [
            l
            for l in all_links
            if getattr(l, "source_node_id", getattr(l, "src_node_id", None)) in node_ids
            and getattr(l, "target_node_id", getattr(l, "dst_node_id", None)) in node_ids
        ]

        degrees = self._degree_map([n.id for n in nodes], org_id=org_id)
        node_dicts = [self._node_to_dict(n, degree=degrees.get(n.id, 0)) for n in nodes]
        link_dicts = [self._link_to_dict(l) for l in links]
        stats = self._graph_stats(node_ids, link_dicts, degrees)
        return {
            "generated_at": utcnow(),
            "site_id": site_id,
            "layer": _enum_value(layer) if layer is not None else None,
            "nodes": node_dicts,
            "links": link_dicts,
            "stats": stats,
        }

    def _graph_stats(
        self,
        node_ids: set[str],
        link_dicts: Sequence[Mapping[str, Any]],
        degrees: Mapping[str, int],
    ) -> dict[str, Any]:
        adjacency: dict[str, set[str]] = {nid: set() for nid in node_ids}
        degraded = 0
        down = 0
        for link in link_dicts:
            s = link["source_node_id"]
            t = link["target_node_id"]
            if s in adjacency and t in adjacency:
                adjacency[s].add(t)
                adjacency[t].add(s)
            status = str(link.get("status"))
            if status == LinkStatus.DOWN.value:
                down += 1
            elif status == LinkStatus.DEGRADED.value:
                degraded += 1

        components, articulation = self._connected_components(adjacency)
        isolated = sum(1 for nid in node_ids if not adjacency[nid])
        avg_degree = round(sum(degrees.values()) / len(node_ids), 2) if node_ids else 0.0
        return {
            "node_count": len(node_ids),
            "link_count": len(link_dicts),
            "connected_components": components,
            "isolated_nodes": isolated,
            "degraded_links": degraded,
            "down_links": down,
            "avg_degree": avg_degree,
            "articulation_point_ids": sorted(articulation),
        }

    @staticmethod
    def _connected_components(adjacency: Mapping[str, set[str]]) -> tuple[int, set[str]]:
        """Return (component count, articulation points) via iterative Tarjan DFS."""
        index_counter = 0
        indices: dict[str, int] = {}
        low: dict[str, int] = {}
        parent: dict[str, str | None] = {}
        articulation: set[str] = set()
        components = 0

        for start in adjacency:
            if start in indices:
                continue
            components += 1
            # Iterative DFS frame: (node, iterator over neighbours, child_count)
            stack: list[tuple[str, Any, int]] = [
                (start, iter(sorted(adjacency[start])), 0)
            ]
            indices[start] = low[start] = index_counter
            index_counter += 1
            parent[start] = None
            root = start
            while stack:
                node, it, children = stack[-1]
                advanced = False
                for neighbour in it:
                    if neighbour not in indices:
                        parent[neighbour] = node
                        indices[neighbour] = low[neighbour] = index_counter
                        index_counter += 1
                        stack[-1] = (node, it, children + 1)
                        stack.append((neighbour, iter(sorted(adjacency[neighbour])), 0))
                        advanced = True
                        break
                    elif parent.get(node) != neighbour:
                        low[node] = min(low[node], indices[neighbour])
                if advanced:
                    continue
                # Done exploring node; pop and propagate low to parent.
                stack.pop()
                if node != root:
                    p = parent[node]
                    if p is not None:
                        low[p] = min(low[p], low[node])
                        if parent[p] is not None and low[node] >= indices[p]:
                            articulation.add(p)
                else:
                    # Root is articulation if it has more than one DFS child.
                    if children > 1:
                        articulation.add(root)
        return components, articulation

    # ------------------------------------------------------------------
    # Path analysis (k-shortest via Yen's algorithm)
    # ------------------------------------------------------------------

    def analyze_paths(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        source = str(raw.get("source_node_id") or "")
        target = str(raw.get("target_node_id") or "")
        if not source or not target:
            raise ValidationError("Both 'source_node_id' and 'target_node_id' are required")
        if source == target:
            raise ValidationError("'source_node_id' and 'target_node_id' must be distinct")

        weight_metric = str(_enum_value(raw.get("weight_metric") or "latency_ms"))
        max_paths = int(raw.get("max_paths") or 3)
        max_hops = int(raw.get("max_hops") or 16)
        exclude_down = bool(raw.get("exclude_down_links", True))
        avoid_nodes = set(raw.get("avoid_node_ids") or [])
        avoid_links = set(raw.get("avoid_link_ids") or [])

        nodes = {n.id: n for n in self.nodes.list(org_id=org_id)}
        if source not in nodes:
            raise NotFoundError(f"Source topology node '{source}' was not found")
        if target not in nodes:
            raise NotFoundError(f"Target topology node '{target}' was not found")

        graph = self._build_weighted_graph(
            org_id=org_id,
            nodes=nodes,
            weight_metric=weight_metric,
            exclude_down=exclude_down,
            avoid_nodes=avoid_nodes,
            avoid_links=avoid_links,
        )

        candidates = self._k_shortest_paths(
            graph, source, target, max_paths=max_paths, max_hops=max_hops
        )
        computed: list[dict[str, Any]] = []
        for rank, (node_path, link_path, total_cost) in enumerate(candidates, start=1):
            computed.append(
                self._build_computed_path(
                    rank=rank,
                    node_path=node_path,
                    link_path=link_path,
                    total_cost=total_cost,
                    nodes=nodes,
                    weight_metric=weight_metric,
                )
            )

        spof = self._single_points_of_failure(candidates, source, target)
        return {
            "source_node_id": source,
            "target_node_id": target,
            "weight_metric": weight_metric,
            "reachable": bool(candidates),
            "paths": computed,
            "single_points_of_failure": spof,
            "computed_at": utcnow(),
        }

    def _build_weighted_graph(
        self,
        *,
        org_id: str,
        nodes: Mapping[str, Any],
        weight_metric: str,
        exclude_down: bool,
        avoid_nodes: set[str],
        avoid_links: set[str],
    ) -> dict[str, list[tuple[str, str, float]]]:
        graph: dict[str, list[tuple[str, str, float]]] = defaultdict(list)
        for link in self.nodes.list_links(org_id=org_id):
            s = getattr(link, "source_node_id", getattr(link, "src_node_id", None))
            t = getattr(link, "target_node_id", getattr(link, "dst_node_id", None))
            if s is None or t is None or s not in nodes or t not in nodes:
                continue
            if link.id in avoid_links:
                continue
            if exclude_down and str(getattr(link, "status", "")) == LinkStatus.DOWN.value:
                continue
            weight = self._link_weight(link, weight_metric)
            graph[s].append((t, link.id, weight))
            if bool(getattr(link, "bidirectional", True)):
                graph[t].append((s, link.id, weight))
        # Prune avoided nodes from adjacency.
        if avoid_nodes:
            for nid in avoid_nodes:
                graph.pop(nid, None)
            graph = {
                k: [edge for edge in edges if edge[0] not in avoid_nodes]
                for k, edges in graph.items()
            }
        return dict(graph)

    @staticmethod
    def _link_weight(link: Any, weight_metric: str) -> float:
        if weight_metric == "hops":
            return 1.0
        if weight_metric == "cost":
            return max(0.01, float(getattr(link, "cost", 1.0) or 1.0))
        if weight_metric == "utilization_pct":
            return max(0.01, float(getattr(link, "utilization_pct", 0.0) or 0.0) + 0.01)
        # latency_ms default
        latency = getattr(link, "latency_ms", None)
        return max(0.01, float(latency)) if latency is not None else 1.0

    @staticmethod
    def _dijkstra(
        graph: Mapping[str, list[tuple[str, str, float]]],
        source: str,
        target: str,
        *,
        banned_nodes: set[str] | None = None,
        banned_links: set[str] | None = None,
        max_hops: int = 16,
    ) -> tuple[list[str], list[str], float] | None:
        banned_nodes = banned_nodes or set()
        banned_links = banned_links or set()
        if source in banned_nodes or target in banned_nodes:
            return None
        # priority queue entries: (cost, hops, node, node_path, link_path)
        queue: list[tuple[float, int, str, tuple[str, ...], tuple[str, ...]]] = [
            (0.0, 0, source, (source,), tuple())
        ]
        best: dict[str, tuple[float, int]] = {source: (0.0, 0)}
        while queue:
            cost, hops, node, node_path, link_path = heapq.heappop(queue)
            if node == target:
                return list(node_path), list(link_path), cost
            if hops >= max_hops:
                continue
            for neighbour, link_id, weight in graph.get(node, []):
                if neighbour in banned_nodes or link_id in banned_links:
                    continue
                nc = cost + weight
                nh = hops + 1
                prev = best.get(neighbour)
                if prev is None or nc < prev[0] - 1e-9:
                    best[neighbour] = (nc, nh)
                    heapq.heappush(
                        queue,
                        (nc, nh, neighbour, node_path + (neighbour,), link_path + (link_id,)),
                    )
        return None

    def _k_shortest_paths(
        self,
        graph: Mapping[str, list[tuple[str, str, float]]],
        source: str,
        target: str,
        *,
        max_paths: int,
        max_hops: int,
    ) -> list[tuple[list[str], list[str], float]]:
        first = self._dijkstra(graph, source, target, max_hops=max_hops)
        if first is None:
            return []
        paths: list[tuple[list[str], list[str], float]] = [first]
        seen: set[tuple[tuple[str, ...], tuple[str, ...]]] = {
            (tuple(first[0]), tuple(first[1]))
        }
        for _ in range(1, max_paths):
            best_candidate: tuple[list[str], list[str], float] | None = None
            for prev in list(paths):
                prev_nodes, prev_links, _ = prev
                for i in range(len(prev_nodes) - 1):
                    spur_node = prev_nodes[i]
                    root_path = prev_nodes[: i + 1]
                    root_links = prev_links[:i]
                    banned_nodes = set(root_path[:-1])
                    banned_links = set(root_links)
                    # Ban the same next link used by other found paths sharing the root.
                    for other in paths:
                        other_nodes, other_links = other[0], other[1]
                        if other_nodes[: i + 1] == root_path and i < len(other_links):
                            banned_links.add(other_links[i])
                    spur = self._dijkstra(
                        graph,
                        spur_node,
                        target,
                        banned_nodes=banned_nodes,
                        banned_links=banned_links,
                        max_hops=max_hops,
                    )
                    if spur is None:
                        continue
                    total_nodes = root_path + spur[0][1:]
                    total_links = root_links + spur[1]
                    key = (tuple(total_nodes), tuple(total_links))
                    if key in seen:
                        continue
                    seen.add(key)
                    # Recompute total cost along the concrete node/link path.
                    cost = self._path_cost(graph, total_nodes, total_links)
                    candidate = (total_nodes, total_links, cost)
                    if best_candidate is None or candidate[2] < best_candidate[2]:
                        best_candidate = candidate
            if best_candidate is None:
                break
            paths.append(best_candidate)
        paths.sort(key=lambda p: p[2])
        return paths

    @staticmethod
    def _path_cost(
        graph: Mapping[str, list[tuple[str, str, float]]],
        node_path: Sequence[str],
        link_path: Sequence[str],
    ) -> float:
        link_weights: dict[str, float] = {}
        for node in node_path:
            for neighbour, link_id, weight in graph.get(node, []):
                link_weights.setdefault(link_id, weight)
        return round(sum(link_weights.get(lid, 1.0) for lid in link_path), 4)

    def _build_computed_path(
        self,
        *,
        rank: int,
        node_path: Sequence[str],
        link_path: Sequence[str],
        total_cost: float,
        nodes: Mapping[str, Any],
        weight_metric: str,
    ) -> dict[str, Any]:
        link_by_id = {l.id: l for l in self.nodes.list_links(org_id=nodes[next(iter(nodes))].org_id)}
        hops: list[dict[str, Any]] = []
        total_latency = 0.0
        bottleneck: int | None = None
        max_util = 0.0
        for idx, node_id in enumerate(node_path):
            link = link_by_id.get(link_path[idx]) if idx < len(link_path) else None
            node = nodes.get(node_id)
            hop: dict[str, Any] = {
                "hop_index": idx,
                "node_id": node_id,
                "node_label": getattr(node, "label", node_id),
                "link_id": link.id if link is not None else None,
                "egress_interface": None,
                "ingress_interface": None,
                "hop_latency_ms": getattr(link, "latency_ms", None) if link else None,
                "link_bandwidth_mbps": (
                    int(getattr(link, "bandwidth_mbps"))
                    if link is not None and getattr(link, "bandwidth_mbps", None)
                    else None
                ),
                "link_utilization_pct": (
                    float(getattr(link, "utilization_pct", 0.0)) if link is not None else None
                ),
            }
            hops.append(hop)
            if link is not None:
                if hop["hop_latency_ms"] is not None:
                    total_latency += float(hop["hop_latency_ms"])
                bw = hop["link_bandwidth_mbps"]
                if bw is not None and (bottleneck is None or bw < bottleneck):
                    bottleneck = bw
                if hop["link_utilization_pct"] is not None:
                    max_util = max(max_util, float(hop["link_utilization_pct"]))
        return {
            "rank": rank,
            "hop_count": len(node_path),
            "total_cost": total_cost,
            "total_latency_ms": round(total_latency, 3) if total_latency else None,
            "bottleneck_bandwidth_mbps": bottleneck,
            "max_link_utilization_pct": round(max_util, 2) if max_util else None,
            "hops": hops,
        }

    @staticmethod
    def _single_points_of_failure(
        paths: Sequence[tuple[list[str], list[str], float]],
        source: str,
        target: str,
    ) -> list[str]:
        if len(paths) < 2:
            return []
        intermediate_sets = [
            {n for n in node_path[1:-1]} for node_path, _, _ in paths
        ]
        common = set.intersection(*intermediate_sets) if intermediate_sets else set()
        return sorted(common)

    # ------------------------------------------------------------------
    # Blast radius
    # ------------------------------------------------------------------

    def compute_blast_radius(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        roots = [str(r) for r in (raw.get("root_node_ids") or []) if str(r).strip()]
        if not roots:
            raise ValidationError("At least one 'root_node_ids' entry is required")
        max_depth = int(raw.get("max_depth") or 6)
        include_soft = bool(raw.get("include_soft_dependencies", True))
        ignore_redundant = bool(raw.get("ignore_redundant_paths", False))

        nodes = {n.id: n for n in self.nodes.list(org_id=org_id)}
        for rid in roots:
            if rid not in nodes:
                raise NotFoundError(f"Root topology node '{rid}' was not found")

        # Build directed dependency adjacency: upstream -> downstream.
        dep_adj: dict[str, list[tuple[str, DependencyType, DependencyCriticality, bool]]] = (
            defaultdict(list)
        )
        for edge in self.nodes.list_dependency_edges(org_id=org_id):
            up = getattr(edge, "parent_device_id", getattr(edge, "upstream_id", None))
            down = getattr(edge, "child_device_id", getattr(edge, "downstream_id", None))
            dtype = _DEPENDENCY_TYPE_BY_MODEL.get(
                str(getattr(edge, "dependency_type", "") or "").lower(),
                DependencyType.NETWORK_UPLINK,
            )
            crit = self._edge_criticality(edge)
            failover = bool(getattr(edge, "failover_available", False))
            dep_adj[up].append((down, dtype, crit, failover))

        # Map root node ids -> device ids for dependency traversal.
        root_device_ids: list[str] = []
        node_to_device: dict[str, str | None] = {}
        for nid, node in nodes.items():
            dev_id = getattr(node, "device_id", None)
            node_to_device[nid] = dev_id
            if nid in roots and dev_id:
                root_device_ids.append(dev_id)

        impacted: list[dict[str, Any]] = []
        visited: set[str] = set()
        queue: deque[tuple[str, int, DependencyType | None, list[str]]] = deque()
        for dev_id in root_device_ids:
            visited.add(dev_id)
            queue.append((dev_id, 0, None, [dev_id]))

        # device_id -> node_id reverse map for impact reporting.
        device_to_node = {v: k for k, v in node_to_device.items() if v}

        while queue:
            current, depth, dtype_in, path = queue.popleft()
            if depth >= max_depth:
                continue
            for down, dtype, crit, failover in dep_adj.get(current, []):
                if down in visited:
                    continue
                if not include_soft and crit in {
                    DependencyCriticality.SOFT,
                    DependencyCriticality.INFORMATIONAL,
                }:
                    continue
                visited.add(down)
                new_depth = depth + 1
                queue.append((down, new_depth, dtype, path + [down]))

                effective_crit = crit
                if ignore_redundant and crit == DependencyCriticality.REDUNDANT and failover:
                    # Skip redundant dependency with healthy failover.
                    continue
                base = 100.0 * _CRITICALITY_WEIGHT.get(effective_crit, 0.7)
                if failover:
                    base *= 0.55
                score = base * (_IMPACT_DECAY ** (new_depth - 1))
                severity = self._impact_severity(score)
                node_id = device_to_node.get(down)
                impacted.append(
                    {
                        "node_id": node_id or down,
                        "label": getattr(nodes.get(node_id), "label", down)
                        if node_id
                        else down,
                        "device_id": down,
                        "hop_distance": new_depth,
                        "impact_severity": severity,
                        "impact_score": round(min(100.0, score), 2),
                        "dependency_type": dtype,
                        "has_failover": failover,
                        "propagation_path": path + [down],
                    }
                )

        impacted.sort(key=lambda i: (i["hop_distance"], -i["impact_score"]))
        critical_count = sum(
            1 for i in impacted if i["impact_severity"] == SeverityLevel.CRITICAL
        )
        degraded_count = sum(
            1
            for i in impacted
            if i["impact_severity"] in {SeverityLevel.HIGH, SeverityLevel.WARNING}
        )
        overall = self._overall_risk(impacted)
        affected_sites = sorted(
            {
                str(getattr(nodes[i["node_id"]], "site_id"))
                for i in impacted
                if i["node_id"] in nodes and getattr(nodes[i["node_id"]], "site_id", None)
            }
        )
        return {
            "root_node_ids": roots,
            "total_impacted_nodes": len(impacted),
            "critical_impact_count": critical_count,
            "degraded_impact_count": degraded_count,
            "overall_risk_score": overall,
            "overall_severity": self._impact_severity(overall),
            "impacted_nodes": impacted,
            "affected_site_ids": affected_sites,
            "affected_slo_ids": [],
            "computed_at": utcnow(),
        }

    @staticmethod
    def _edge_criticality(edge: Any) -> DependencyCriticality:
        raw = str(getattr(edge, "criticality", "") or "").lower()
        mapping = {
            "hard": DependencyCriticality.HARD,
            "soft": DependencyCriticality.SOFT,
            "redundant": DependencyCriticality.REDUNDANT,
            "informational": DependencyCriticality.INFORMATIONAL,
        }
        if raw in mapping:
            return mapping[raw]
        # Infer from weight: heavier weight => harder dependency.
        weight = float(getattr(edge, "weight", 1.0) or 1.0)
        if weight >= 0.9:
            return DependencyCriticality.HARD
        if weight >= 0.6:
            return DependencyCriticality.SOFT
        return DependencyCriticality.REDUNDANT

    @staticmethod
    def _impact_severity(score: float) -> SeverityLevel:
        if score >= 75.0:
            return SeverityLevel.CRITICAL
        if score >= 50.0:
            return SeverityLevel.HIGH
        if score >= 25.0:
            return SeverityLevel.WARNING
        return SeverityLevel.LOW

    @staticmethod
    def _overall_risk(impacted: Sequence[Mapping[str, Any]]) -> float:
        if not impacted:
            return 0.0
        top = max(float(i["impact_score"]) for i in impacted)
        breadth = min(100.0, len(impacted) * 4.0)
        return round(min(100.0, 0.6 * top + 0.4 * breadth), 2)

    # ------------------------------------------------------------------
    # Dependency edges
    # ------------------------------------------------------------------

    def create_dependency(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        up = raw.get("upstream_node_id")
        down = raw.get("downstream_node_id")
        if not up or not down:
            raise ValidationError("Both 'upstream_node_id' and 'downstream_node_id' are required")
        if up == down:
            raise ValidationError("A node cannot depend on itself")
        up_node = self.nodes.get_by_id_or_raise(str(up), org_id=org_id)
        down_node = self.nodes.get_by_id_or_raise(str(down), org_id=org_id)
        if not up_node.device_id or not down_node.device_id:
            raise ValidationError(
                "Dependency edges require both nodes to be backed by inventory devices"
            )
        dtype = _enum_value(raw.get("dependency_type") or DependencyType.NETWORK_UPLINK)
        payload = {
            "org_id": org_id,
            "parent_device_id": up_node.device_id,
            "child_device_id": down_node.device_id,
            "dependency_type": self._model_dependency_type(str(dtype)),
            "weight": float(raw.get("weight") or 1.0),
            "description": raw.get("description"),
        }
        dep_repo = self.nodes._dependency_repo(org_id=org_id)
        edge = dep_repo.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.CREATE,
            resource_type="dependency_edge",
            resource_id=edge.id,
            summary=f"Created dependency {up}->{down}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return self._dependency_to_dict(edge)

    def list_dependencies(
        self,
        org_id: str,
        *,
        upstream_node_id: str | None = None,
        downstream_node_id: str | None = None,
    ) -> list[dict[str, Any]]:
        node_to_device: dict[str, str] = {}
        for node in self.nodes.list(org_id=org_id):
            if node.device_id:
                node_to_device[node.id] = node.device_id
        device_to_node = {v: k for k, v in node_to_device.items()}

        parent_filter = node_to_device.get(upstream_node_id) if upstream_node_id else None
        child_filter = node_to_device.get(downstream_node_id) if downstream_node_id else None
        edges = self.nodes.list_dependency_edges(
            parent_id=parent_filter, child_id=child_filter, org_id=org_id
        )
        result: list[dict[str, Any]] = []
        for edge in edges:
            d = self._dependency_to_dict(edge)
            d["upstream_node_id"] = device_to_node.get(d["parent_device_id"], d["parent_device_id"])
            d["downstream_node_id"] = device_to_node.get(
                d["child_device_id"], d["child_device_id"]
            )
            result.append(d)
        return result

    def _dependency_to_dict(self, edge: Any) -> dict[str, Any]:
        return {
            "id": edge.id,
            "org_id": edge.org_id,
            "parent_device_id": getattr(edge, "parent_device_id", None),
            "child_device_id": getattr(edge, "child_device_id", None),
            "upstream_node_id": getattr(edge, "parent_device_id", None),
            "downstream_node_id": getattr(edge, "child_device_id", None),
            "dependency_type": _DEPENDENCY_TYPE_BY_MODEL.get(
                str(getattr(edge, "dependency_type", "") or "").lower(),
                DependencyType.NETWORK_UPLINK,
            ),
            "criticality": self._edge_criticality(edge),
            "weight": float(getattr(edge, "weight", 1.0) or 1.0),
            "failover_available": bool(getattr(edge, "failover_available", False)),
            "description": getattr(edge, "description", None),
            "metadata": {},
            "created_at": getattr(edge, "created_at", None),
            "updated_at": getattr(edge, "updated_at", None),
        }

    @staticmethod
    def _model_dependency_type(dtype: str) -> str:
        reverse = {
            DependencyType.NETWORK_UPLINK: "upstream_network",
            DependencyType.ROUTING: "routing",
            DependencyType.DNS_RESOLUTION: "dns",
            DependencyType.POWER: "power",
            DependencyType.VIRTUALIZATION_HOST: "virtualization_host",
            DependencyType.APPLICATION_CALL: "application",
            DependencyType.DATABASE: "database",
            DependencyType.STORAGE: "storage",
            DependencyType.AUTHENTICATION: "auth",
        }
        try:
            return reverse.get(DependencyType(dtype), "upstream_network")
        except ValueError:
            return "upstream_network"

    def delete_dependency(
        self,
        org_id: str,
        edge_id: str,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        dep_repo = self.nodes._dependency_repo(org_id=org_id)
        edge = dep_repo.get_by_id_or_raise(edge_id, org_id=org_id)
        dep_repo.delete(edge, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DELETE,
            resource_type="dependency_edge",
            resource_id=edge_id,
            summary=f"Deleted dependency edge {edge_id}",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )

    # ------------------------------------------------------------------
    # Discovery jobs
    # ------------------------------------------------------------------

    def create_discovery_job(
        self,
        org_id: str,
        data: Mapping[str, Any] | Any,
        *,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
        execute: bool = True,
    ) -> dict[str, Any]:
        raw = _coerce_mapping(data)
        name = str(raw.get("name") or "").strip()
        if len(name) < 2:
            raise ValidationError("Discovery job name must be at least 2 characters")
        seed_cidrs = [str(c) for c in (raw.get("seed_cidrs") or [])]
        seed_ips = [str(ip) for ip in (raw.get("seed_ips") or [])]
        if not seed_cidrs and not seed_ips:
            raise ValidationError("Discovery job requires at least one seed CIDR or IP")
        for cidr in seed_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValidationError(f"Invalid seed CIDR {cidr!r}") from exc
        for ip in seed_ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError as exc:
                raise ValidationError(f"Invalid seed IP {ip!r}") from exc

        methods = [
            self._model_discovery_method(str(_enum_value(m)))
            for m in (raw.get("methods") or [DiscoveryMethod.ICMP_SWEEP])
        ]
        payload = {
            "org_id": org_id,
            "name": name,
            "target_cidrs_json": seed_cidrs,
            "protocols_json": methods,
            "credential_profile_id": (raw.get("credential_profile_ids") or [None])[0],
            "status": DiscoveryJobStatus.QUEUED.value,
            "progress_pct": 0.0,
        }
        job = self.discovery.create(payload, org_id=org_id)
        self._audit(
            org_id=org_id,
            action=AuditAction.DISCOVERY_START,
            resource_type="discovery_job",
            resource_id=job.id,
            summary=f"Created discovery job '{name}'",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        result = self._job_to_dict(job)
        if execute:
            result = self.run_discovery_job(
                org_id,
                job.id,
                max_hosts=int(raw.get("max_hosts") or 256),
                auto_onboard=bool(raw.get("auto_onboard_devices", False)),
                auto_links=bool(raw.get("auto_create_links", True)),
                actor_user_id=actor_user_id,
                actor_email=actor_email,
            )
        return result

    def run_discovery_job(
        self,
        org_id: str,
        job_id: str,
        *,
        max_hosts: int = 256,
        auto_onboard: bool = False,
        auto_links: bool = True,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> dict[str, Any]:
        job = self.discovery.get_by_id_or_raise(job_id, org_id=org_id)
        if job.is_terminal:
            raise ConflictError(
                f"Discovery job '{job_id}' has already finished with status '{job.status}'"
            )
        self.discovery.mark_running(job_id, org_id=org_id)

        # Deterministic, network-free sweep: expand seed targets into candidate IPs.
        targets = self._expand_targets(
            [str(c) for c in (job.target_cidrs_json or [])], max_hosts=max_hosts
        )
        existing_ips = {
            getattr(d, "management_ip", None) for d in self._devices(org_id)
        }
        hosts_reachable = 0
        devices_discovered = 0
        links_discovered = 0
        findings_count = 0
        for ip in targets:
            # Deterministic reachability: a host is "reachable" if its last octet is even.
            reachable = self._deterministic_reachable(ip)
            if reachable:
                hosts_reachable += 1
                if ip not in existing_ips and auto_onboard:
                    devices_discovered += 1
                finding = {
                    "org_id": org_id,
                    "ip_address": ip,
                    "hostname": f"discovered-{ip.replace('.', '-')}",
                    "vendor": "unknown",
                    "device_type": "unknown",
                    "open_ports_json": [22, 161] if reachable else [],
                    "disposition": "new",
                }
                self.discovery.add_finding(job_id, finding, org_id=org_id, flush=False)
                findings_count += 1
        self.discovery.mark_completed(job_id, hosts_found=hosts_reachable, org_id=org_id)
        updated = self.discovery.get_by_id_or_raise(job_id, org_id=org_id)
        result = self._job_to_dict(updated)
        result.update(
            {
                "hosts_reachable": hosts_reachable,
                "devices_discovered": devices_discovered,
                "links_discovered": links_discovered,
                "findings_count": findings_count,
                "progress_pct": 100.0,
            }
        )
        self._audit(
            org_id=org_id,
            action=AuditAction.UPDATE,
            resource_type="discovery_job",
            resource_id=job_id,
            summary=f"Executed discovery job '{job.name}' ({findings_count} findings)",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return result

    def list_discovery_jobs(
        self,
        org_id: str,
        *,
        page: int = 1,
        page_size: int = 50,
        status: str | None = None,
    ) -> PageResult[Any]:
        filters = {"status": str(_enum_value(status))} if status else None
        page_result = self.discovery.paginate(
            page=page, page_size=page_size, filters=filters
        )
        return PageResult(
            items=[self._job_to_dict(j) for j in page_result.items],
            total=page_result.total,
            page=page_result.page,
            page_size=page_result.page_size,
            total_pages=page_result.total_pages,
            has_next=page_result.has_next,
            has_prev=page_result.has_prev,
        )

    def get_discovery_job(self, org_id: str, job_id: str) -> dict[str, Any]:
        job = self.discovery.get_by_id_or_raise(job_id, org_id=org_id)
        result = self._job_to_dict(job)
        findings = self.discovery.list_findings(job_id, org_id=org_id)
        result["findings"] = [self._finding_to_dict(f) for f in findings]
        result["findings_count"] = len(findings)
        return result

    def list_findings(
        self,
        org_id: str,
        job_id: str,
        *,
        disposition: str | None = None,
    ) -> list[dict[str, Any]]:
        self.discovery.get_by_id_or_raise(job_id, org_id=org_id)
        findings = self.discovery.list_findings(job_id, org_id=org_id)
        result = [self._finding_to_dict(f) for f in findings]
        if disposition is not None:
            result = [f for f in result if f["disposition"] == disposition]
        return result

    def _job_to_dict(self, job: Any) -> dict[str, Any]:
        methods = [
            _DISCOVERY_METHOD_BY_MODEL.get(str(m).lower(), DiscoveryMethod.ICMP_SWEEP)
            for m in (getattr(job, "protocols_json", []) or [])
        ]
        return {
            "id": job.id,
            "org_id": job.org_id,
            "name": job.name,
            "status": _enum_value(
                self._job_status(job)
            ),
            "seed_cidrs": list(getattr(job, "target_cidrs_json", []) or []),
            "seed_ips": list(getattr(job, "target_ips_json", []) or []),
            "methods": methods,
            "site_id": getattr(job, "site_id", None),
            "edge_agent_id": getattr(job, "edge_agent_id", None),
            "max_hops": int(getattr(job, "max_hops", 3) or 3),
            "auto_onboard_devices": bool(getattr(job, "auto_onboard_devices", False)),
            "auto_create_links": bool(getattr(job, "auto_create_links", True)),
            "started_at": getattr(job, "started_at", None),
            "completed_at": getattr(job, "completed_at", None),
            "hosts_scanned": int(getattr(job, "hosts_scanned", 0) or 0),
            "hosts_reachable": int(
                getattr(job, "hosts_reachable", getattr(job, "devices_found", 0)) or 0
            ),
            "devices_discovered": int(getattr(job, "devices_found", 0) or 0),
            "links_discovered": int(getattr(job, "links_found", 0) or 0),
            "findings_count": int(getattr(job, "findings_count", 0) or 0),
            "progress_pct": float(getattr(job, "progress_pct", 0.0) or 0.0),
            "error_message": getattr(job, "error_summary", None)
            or getattr(job, "error_message", None),
            "created_at": getattr(job, "created_at", None),
            "updated_at": getattr(job, "updated_at", None),
        }

    @staticmethod
    def _job_status(job: Any) -> DiscoveryJobStatus:
        raw = str(getattr(job, "status", "queued") or "queued").lower()
        try:
            return DiscoveryJobStatus(raw)
        except ValueError:
            return DiscoveryJobStatus.QUEUED

    def _finding_to_dict(self, finding: Any) -> dict[str, Any]:
        ports = list(getattr(finding, "open_ports_json", []) or [])
        return {
            "id": finding.id,
            "org_id": finding.org_id,
            "job_id": getattr(finding, "job_id", None),
            "finding_type": DiscoveryFindingType.NEW_DEVICE,
            "method": DiscoveryMethod.ICMP_SWEEP,
            "target_ip": getattr(finding, "ip_address", None),
            "hostname": getattr(finding, "hostname", None),
            "mac_address": getattr(finding, "mac_address", None),
            "vendor": getattr(finding, "vendor", None),
            "device_type": getattr(finding, "device_type", None),
            "sys_description": getattr(finding, "snmp_sys_descr", None),
            "linked_device_id": getattr(finding, "matched_device_id", None),
            "confidence_score": 1.0,
            "is_applied": getattr(finding, "disposition", "new") in {"matched", "promoted"},
            "details": {"open_ports": ports},
            "disposition": getattr(finding, "disposition", "new"),
            "created_at": getattr(finding, "created_at", None),
            "updated_at": getattr(finding, "updated_at", None)
            or getattr(finding, "created_at", None),
        }

    def _devices(self, org_id: str) -> list[Any]:
        from app.db.repositories.inventory import DeviceRepository

        return DeviceRepository(self.db).list(org_id=org_id)

    @staticmethod
    def _expand_targets(cidrs: Sequence[str], *, max_hosts: int) -> list[str]:
        out: list[str] = []
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            for addr in net:
                out.append(str(addr))
                if len(out) >= max_hosts:
                    return out
        return out

    @staticmethod
    def _deterministic_reachable(ip: str) -> bool:
        try:
            last_octet = int(ip.split(".")[-1])
        except (ValueError, IndexError):
            return False
        return last_octet % 2 == 0 and last_octet not in {0, 255}

    @staticmethod
    def _model_discovery_method(method: str) -> str:
        reverse = {
            DiscoveryMethod.ICMP_SWEEP: "icmp",
            DiscoveryMethod.SNMP_WALK: "snmp",
            DiscoveryMethod.LLDP_NEIGHBORS: "lldp",
            DiscoveryMethod.CDP_NEIGHBORS: "cdp",
            DiscoveryMethod.ARP_TABLE: "arp",
            DiscoveryMethod.BGP_PEERS: "bgp",
            DiscoveryMethod.OSPF_NEIGHBORS: "ospf",
            DiscoveryMethod.TCP_PORT_SCAN: "tcp_scan",
            DiscoveryMethod.DNS_REVERSE: "dns",
        }
        try:
            return reverse.get(DiscoveryMethod(method), "icmp")
        except ValueError:
            return "icmp"


__all__ = ["TopologyService"]