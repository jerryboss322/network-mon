"""Service layer for operator workspace entities (saved views, dashboards).

Translates API contracts into ORM writes, enforces name uniqueness and widget
integrity, and records audit entries. Methods flush (never commit) so HTTP
handlers own the transaction, matching the rest of the codebase.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.repositories.identity import AuditLogRepository
from app.db.repositories.workspace import (
    DashboardRepository,
    DashboardWidgetRepository,
    SavedViewRepository,
)
from app.models.enums import AuditAction
from app.schemas.workspace import (
    DashboardCreate,
    DashboardUpdate,
    DashboardWidgetCreate,
    DashboardWidgetUpdate,
    SavedViewCreate,
    SavedViewUpdate,
)

logger = get_logger("netpulse.workspace")


def _view_create_data(payload: SavedViewCreate, org_id: str) -> dict[str, Any]:
    return {
        "org_id": org_id,
        "name": payload.name,
        "description": payload.description,
        "entity_type": payload.entity_type,
        "view_type": payload.view_type,
        "query_json": dict(payload.query or {}),
        "columns_json": list(payload.columns or []),
        "sort_json": dict(payload.sort or {}),
        "is_shared": bool(payload.is_shared),
    }


def _view_update_data(payload: SavedViewUpdate) -> dict[str, Any]:
    data = payload.model_dump(mode="json", exclude_unset=True)
    if "query" in data:
        data["query_json"] = data.pop("query") or {}
    if "columns" in data:
        data["columns_json"] = data.pop("columns") or []
    if "sort" in data:
        data["sort_json"] = data.pop("sort") or {}
    return data


def _widget_create_data(payload: DashboardWidgetCreate, org_id: str, dashboard_id: str) -> dict[str, Any]:
    return {
        "org_id": org_id,
        "dashboard_id": dashboard_id,
        "title": payload.title,
        "widget_type": payload.widget_type,
        "config_json": dict(payload.config or {}),
        "position_json": dict(payload.position or {}),
        "sort_order": payload.sort_order,
    }


def _widget_update_data(payload: DashboardWidgetUpdate) -> dict[str, Any]:
    data = payload.model_dump(mode="json", exclude_unset=True)
    if "config" in data:
        data["config_json"] = data.pop("config") or {}
    if "position" in data:
        data["position_json"] = data.pop("position") or {}
    return data


class WorkspaceService:
    """Saved view and dashboard CRUD with widget management."""

    def __init__(
        self,
        db: Session,
        *,
        org_id: str,
        actor_user_id: str | None = None,
        actor_email: str | None = None,
    ) -> None:
        self.db = db
        self.org_id = org_id
        self.actor_user_id = actor_user_id
        self.actor_email = actor_email
        self.views = SavedViewRepository(db, org_id=org_id)
        self.dashboards = DashboardRepository(db, org_id=org_id)
        self.widgets = DashboardWidgetRepository(db, org_id=org_id)

    @property
    def actor_label(self) -> str:
        return self.actor_email or self.actor_user_id or "system"

    def _audit(
        self,
        *,
        action: AuditAction,
        resource_type: str,
        resource_id: str,
        summary: str,
    ) -> None:
        try:
            AuditLogRepository(self.db, org_id=self.org_id).record(
                action=action.value,
                resource_type=resource_type,
                resource_id=resource_id,
                org_id=self.org_id,
                actor_user_id=self.actor_user_id,
                actor_email=self.actor_email,
                summary=summary,
                flush=False,
            )
        except Exception:
            logger.debug("Workspace audit entry skipped for %s", resource_id, exc_info=True)

    # ── Saved views ────────────────────────────────────────────────────────

    def create_saved_view(self, payload: SavedViewCreate) -> Any:
        if self.views.find_by_name(payload.name, org_id=self.org_id) is not None:
            raise ConflictError(
                f"A saved view named '{payload.name}' already exists",
                error_code="SAVED_VIEW_EXISTS",
            )
        view = self.views.create(_view_create_data(payload, self.org_id))
        if payload.is_shared:
            view.owner_user_id = self.actor_user_id
        self._audit(
            action=AuditAction.CREATE,
            resource_type="saved_view",
            resource_id=view.id,
            summary=f"Created saved view '{view.name}'",
        )
        self.db.flush()
        return view

    def get_saved_view(self, view_id: str) -> Any:
        return self.views.get_by_id_or_raise(view_id, org_id=self.org_id)

    def list_saved_views(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        entity_type: str | None = None,
        search: str | None = None,
    ) -> Any:
        filters: dict[str, Any] = {}
        if entity_type:
            filters["entity_type"] = entity_type
        if search:
            filters["name__icontains"] = search
        return self.views.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_saved_view(self, view_id: str, payload: SavedViewUpdate) -> Any:
        view = self.views.get_by_id_or_raise(view_id, org_id=self.org_id)
        data = _view_update_data(payload)
        if "name" in data and data["name"] != view.name:
            existing = self.views.find_by_name(data["name"], org_id=self.org_id)
            if existing is not None and existing.id != view.id:
                raise ConflictError(
                    f"A saved view named '{data['name']}' already exists",
                    error_code="SAVED_VIEW_EXISTS",
                )
        if not data:
            return view
        self.views.update(view, data)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="saved_view",
            resource_id=view.id,
            summary=f"Updated saved view '{view.name}'",
        )
        self.db.flush()
        return view

    def delete_saved_view(self, view_id: str) -> None:
        view = self.views.get_by_id_or_raise(view_id, org_id=self.org_id)
        self.views.delete(view)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="saved_view",
            resource_id=view_id,
            summary=f"Deleted saved view '{view.name}'",
        )
        self.db.flush()

    # ── Dashboards ─────────────────────────────────────────────────────────

    def create_dashboard(self, payload: DashboardCreate) -> Any:
        if self.dashboards.find_by_name(payload.name, org_id=self.org_id) is not None:
            raise ConflictError(
                f"A dashboard named '{payload.name}' already exists",
                error_code="DASHBOARD_EXISTS",
            )
        dashboard = self.dashboards.create(
            {
                "org_id": self.org_id,
                "name": payload.name,
                "description": payload.description,
                "layout_json": dict(payload.layout or {}),
                "is_shared": bool(payload.is_shared),
                "owner_user_id": self.actor_user_id,
            }
        )
        for index, widget in enumerate(payload.widgets or []):
            data = _widget_create_data(widget, self.org_id, dashboard.id)
            if not widget.sort_order:
                data["sort_order"] = index
            self.widgets.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="dashboard",
            resource_id=dashboard.id,
            summary=f"Created dashboard '{dashboard.name}'",
        )
        self.db.flush()
        return dashboard

    def get_dashboard(self, dashboard_id: str) -> Any:
        return self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)

    def list_dashboards(
        self, *, page: int = 1, page_size: int = 50, search: str | None = None
    ) -> Any:
        filters: dict[str, Any] = {}
        if search:
            filters["name__icontains"] = search
        return self.dashboards.paginate(
            page=page, page_size=page_size, filters=filters, order_by="name", org_id=self.org_id
        )

    def update_dashboard(self, dashboard_id: str, payload: DashboardUpdate) -> Any:
        dashboard = self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        data = payload.model_dump(mode="json", exclude_unset=True)
        if "layout" in data:
            data["layout_json"] = data.pop("layout") or {}
        if "name" in data and data["name"] != dashboard.name:
            existing = self.dashboards.find_by_name(data["name"], org_id=self.org_id)
            if existing is not None and existing.id != dashboard.id:
                raise ConflictError(
                    f"A dashboard named '{data['name']}' already exists",
                    error_code="DASHBOARD_EXISTS",
                )
        if not data:
            return dashboard
        self.dashboards.update(dashboard, data)
        self._audit(
            action=AuditAction.UPDATE,
            resource_type="dashboard",
            resource_id=dashboard.id,
            summary=f"Updated dashboard '{dashboard.name}'",
        )
        self.db.flush()
        return dashboard

    def delete_dashboard(self, dashboard_id: str) -> None:
        dashboard = self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        self.dashboards.delete(dashboard)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="dashboard",
            resource_id=dashboard_id,
            summary=f"Deleted dashboard '{dashboard.name}'",
        )
        self.db.flush()

    # ── Widgets ────────────────────────────────────────────────────────────

    def add_widget(self, dashboard_id: str, payload: DashboardWidgetCreate) -> Any:
        self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        data = _widget_create_data(payload, self.org_id, dashboard_id)
        if not payload.sort_order:
            existing = self.widgets.list_for_dashboard(dashboard_id, org_id=self.org_id)
            data["sort_order"] = len(existing)
        widget = self.widgets.create(data)
        self._audit(
            action=AuditAction.CREATE,
            resource_type="dashboard_widget",
            resource_id=widget.id,
            summary=f"Added widget '{widget.title}' to dashboard {dashboard_id}",
        )
        self.db.flush()
        return widget

    def update_widget(self, dashboard_id: str, widget_id: str, payload: DashboardWidgetUpdate) -> Any:
        self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        widget = self.widgets.get_by_id_or_raise(widget_id, org_id=self.org_id)
        if widget.dashboard_id != dashboard_id:
            raise NotFoundError(
                f"Widget '{widget_id}' does not belong to dashboard '{dashboard_id}'",
                error_code="WIDGET_NOT_IN_DASHBOARD",
            )
        data = _widget_update_data(payload)
        if not data:
            return widget
        self.widgets.update(widget, data)
        self.db.flush()
        return widget

    def delete_widget(self, dashboard_id: str, widget_id: str) -> None:
        self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        widget = self.widgets.get_by_id_or_raise(widget_id, org_id=self.org_id)
        if widget.dashboard_id != dashboard_id:
            raise NotFoundError(
                f"Widget '{widget_id}' does not belong to dashboard '{dashboard_id}'",
                error_code="WIDGET_NOT_IN_DASHBOARD",
            )
        self.widgets.delete(widget)
        self._audit(
            action=AuditAction.DELETE,
            resource_type="dashboard_widget",
            resource_id=widget_id,
            summary=f"Removed widget '{widget.title}' from dashboard {dashboard_id}",
        )
        self.db.flush()

    def reorder_widgets(self, dashboard_id: str, ordered_widget_ids: list[str]) -> list[Any]:
        self.dashboards.get_by_id_or_raise(dashboard_id, org_id=self.org_id)
        existing = self.widgets.list_for_dashboard(dashboard_id, org_id=self.org_id)
        by_id = {w.id: w for w in existing}
        unknown = [wid for wid in ordered_widget_ids if wid not in by_id]
        if unknown:
            raise ValidationError(
                "ordered_widget_ids contains widgets not on this dashboard",
                details={"unknown": unknown},
            )
        for position, wid in enumerate(ordered_widget_ids):
            by_id[wid].sort_order = position
        self.db.flush()
        return [by_id[wid] for wid in ordered_widget_ids]


__all__ = ["WorkspaceService"]