"""Repositories for operator workspace entities (saved views, dashboards)."""

from __future__ import annotations

from typing import Any

from app.db.repositories.base import BaseRepository
from app.models.workspace import Dashboard, DashboardWidget, SavedView


class SavedViewRepository(BaseRepository["SavedView"]):
    """Repository for :class:`SavedView` records."""

    _model_spec = ("app.models.workspace", "SavedView")
    default_order_by = ("name",)

    def list_visible(
        self,
        *,
        owner_user_id: str | None = None,
        entity_type: str | None = None,
        org_id: str | None = None,
    ) -> list[Any]:
        """Return shared views plus the owner's private views."""
        filters: dict[str, Any] = {"is_shared": True}
        if entity_type:
            filters["entity_type"] = entity_type
        shared = self.list(filters=filters, org_id=org_id)
        if owner_user_id:
            own_filters: dict[str, Any] = {"owner_user_id": owner_user_id, "is_shared": False}
            if entity_type:
                own_filters["entity_type"] = entity_type
            shared.extend(self.list(filters=own_filters, org_id=org_id))
        return shared

    def find_by_name(self, name: str, *, org_id: str | None = None) -> Any | None:
        return self.get_one_by(filters={"name": name}, org_id=org_id)


class DashboardRepository(BaseRepository["Dashboard"]):
    """Repository for :class:`Dashboard` records."""

    _model_spec = ("app.models.workspace", "Dashboard")
    default_order_by = ("name",)

    def list_visible(
        self, *, owner_user_id: str | None = None, org_id: str | None = None
    ) -> list[Any]:
        """Return shared dashboards plus the owner's private dashboards."""
        shared = self.list(filters={"is_shared": True}, org_id=org_id)
        if owner_user_id:
            shared.extend(
                self.list(
                    filters={"owner_user_id": owner_user_id, "is_shared": False}, org_id=org_id
                )
            )
        return shared

    def find_by_name(self, name: str, *, org_id: str | None = None) -> Any | None:
        return self.get_one_by(filters={"name": name}, org_id=org_id)


class DashboardWidgetRepository(BaseRepository["DashboardWidget"]):
    """Repository for :class:`DashboardWidget` records."""

    _model_spec = ("app.models.workspace", "DashboardWidget")
    default_order_by = ("sort_order", "created_at")

    def list_for_dashboard(self, dashboard_id: str, *, org_id: str | None = None) -> list[Any]:
        return self.list(
            filters={"dashboard_id": dashboard_id},
            order_by=("sort_order", "created_at"),
            org_id=org_id,
        )


__all__ = [
    "DashboardRepository",
    "DashboardWidgetRepository",
    "SavedViewRepository",
]