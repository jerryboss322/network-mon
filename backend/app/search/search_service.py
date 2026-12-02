"""Cross-entity search across the NetPulse inventory and operations data.

The :class:`SearchService` performs a single, tenant-scoped query that fans out
over devices, subnets, alert events, and incidents, returning a unified result
list. Each hit carries a stable ``type``/``id`` plus display fields so the
frontend can render a single grouped result list and link to the right page.

Searches are prefix/substring matches (``icontains``) and are capped per entity
type to keep the response bounded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.db.repositories.inventory import DeviceRepository, SubnetRepository
from app.db.repositories.operations import AlertEventRepository, IncidentRepository

DEFAULT_LIMIT = 20
MAX_LIMIT = 100
_SEARCHABLE_TYPES = ("device", "subnet", "alert", "incident")


@dataclass
class SearchHit:
    """A single search result."""

    type: str
    id: str
    title: str
    subtitle: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "id": self.id,
            "title": self.title,
            "subtitle": self.subtitle,
            "data": self.data,
        }


@dataclass
class SearchResults:
    """Aggregated search response."""

    query: str
    total: int
    results: list[SearchHit] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "total": self.total,
            "counts": self.counts,
            "results": [hit.to_dict() for hit in self.results],
        }


class SearchService:
    """Tenant-scoped cross-entity search."""

    def __init__(self, db: Session, *, org_id: str) -> None:
        self.db = db
        self.org_id = org_id
        self.devices = DeviceRepository(db, org_id=org_id)
        self.subnets = SubnetRepository(db, org_id=org_id)
        self.alerts = AlertEventRepository(db, org_id=org_id)
        self.incidents = IncidentRepository(db, org_id=org_id)

    def search(
        self,
        query: str,
        *,
        types: list[str] | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> SearchResults:
        """Search across entities and return a unified result set."""
        q = (query or "").strip()
        limit = max(1, min(int(limit), MAX_LIMIT))
        selected = [t for t in (types or list(_SEARCHABLE_TYPES)) if t in _SEARCHABLE_TYPES]
        if not q:
            return SearchResults(query=q, total=0, results=[], counts={t: 0 for t in selected})

        hits: list[SearchHit] = []
        counts: dict[str, int] = {}
        if "device" in selected:
            items = self.devices.list(
                filters={"hostname__icontains": q}, limit=limit, org_id=self.org_id
            )
            counts["device"] = len(items)
            hits.extend(self._device_hits(items))
        if "subnet" in selected:
            items = self.subnets.list(
                filters={"cidr__icontains": q}, limit=limit, org_id=self.org_id
            )
            counts["subnet"] = len(items)
            hits.extend(self._subnet_hits(items))
        if "alert" in selected:
            items = self.alerts.list(
                filters={"title__icontains": q}, limit=limit, org_id=self.org_id
            )
            counts["alert"] = len(items)
            hits.extend(self._alert_hits(items))
        if "incident" in selected:
            items = self.incidents.list(
                filters={"title__icontains": q}, limit=limit, org_id=self.org_id
            )
            counts["incident"] = len(items)
            hits.extend(self._incident_hits(items))

        return SearchResults(query=q, total=len(hits), results=hits, counts=counts)

    # -- per-type mappers --------------------------------------------------

    @staticmethod
    def _safe_data(item: Any) -> dict[str, Any]:
        to_dict = getattr(item, "to_dict", None)
        if callable(to_dict):
            try:
                data = to_dict()
                if isinstance(data, dict):
                    return data
            except Exception:  # noqa: BLE001 - never fail search on serialization
                return {}
        return {}

    @classmethod
    def _device_hits(cls, items: list[Any]) -> list[SearchHit]:
        return [
            SearchHit(
                type="device",
                id=item.id,
                title=str(getattr(item, "hostname", "") or item.id),
                subtitle=str(getattr(item, "management_ip", "") or ""),
                data=cls._safe_data(item),
            )
            for item in items
        ]

    @classmethod
    def _subnet_hits(cls, items: list[Any]) -> list[SearchHit]:
        return [
            SearchHit(
                type="subnet",
                id=item.id,
                title=str(getattr(item, "cidr", "") or item.id),
                subtitle=str(getattr(item, "name", "") or getattr(item, "description", "") or ""),
                data=cls._safe_data(item),
            )
            for item in items
        ]

    @classmethod
    def _alert_hits(cls, items: list[Any]) -> list[SearchHit]:
        return [
            SearchHit(
                type="alert",
                id=item.id,
                title=str(getattr(item, "title", "") or item.id),
                subtitle=str(getattr(item, "status", "") or ""),
                data=cls._safe_data(item),
            )
            for item in items
        ]

    @classmethod
    def _incident_hits(cls, items: list[Any]) -> list[SearchHit]:
        return [
            SearchHit(
                type="incident",
                id=item.id,
                title=str(getattr(item, "title", "") or item.id),
                subtitle=str(getattr(item, "status", "") or ""),
                data=cls._safe_data(item),
            )
            for item in items
        ]


__all__ = ["DEFAULT_LIMIT", "MAX_LIMIT", "SearchHit", "SearchResults", "SearchService"]