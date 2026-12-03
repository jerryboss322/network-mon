"""Pydantic contracts for operator workspace entities (saved views, dashboards)."""

from __future__ import annotations

from typing import Any

from pydantic import Field, field_validator

from app.schemas.common import BaseSchema, PaginatedResponse, TenantEntityReadSchema

_ENTITY_TYPES = {"device", "subnet", "alert", "incident", "interface", "site"}
_VIEW_TYPES = {"list", "table", "board", "calendar"}
_WIDGET_TYPES = {"chart", "table", "gauge", "stat", "topology", "metric", "text"}


# ---------------------------------------------------------------------------
# Saved views
# ---------------------------------------------------------------------------


class SavedViewCreate(BaseSchema):
    """Create payload for a saved view."""

    name: str = Field(..., min_length=1, max_length=150)
    description: str | None = Field(default=None)
    entity_type: str = Field(..., description="Entity type the view queries.")
    view_type: str = Field(default="list")
    query: dict[str, Any] = Field(default_factory=dict)
    columns: list[str] = Field(default_factory=list)
    sort: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = Field(default=False)

    @field_validator("entity_type")
    @classmethod
    def _check_entity(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in _ENTITY_TYPES:
            raise ValueError(f"entity_type must be one of {sorted(_ENTITY_TYPES)}")
        return normalized

    @field_validator("view_type")
    @classmethod
    def _check_view(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in _VIEW_TYPES:
            raise ValueError(f"view_type must be one of {sorted(_VIEW_TYPES)}")
        return normalized


class SavedViewUpdate(BaseSchema):
    """Partial update payload for a saved view."""

    name: str | None = Field(default=None, min_length=1, max_length=150)
    description: str | None = Field(default=None)
    entity_type: str | None = Field(default=None)
    view_type: str | None = Field(default=None)
    query: dict[str, Any] | None = Field(default=None)
    columns: list[str] | None = Field(default=None)
    sort: dict[str, Any] | None = Field(default=None)
    is_shared: bool | None = Field(default=None)

    @field_validator("entity_type")
    @classmethod
    def _check_entity(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = value.strip().lower()
        if normalized not in _ENTITY_TYPES:
            raise ValueError(f"entity_type must be one of {sorted(_ENTITY_TYPES)}")
        return normalized

    @field_validator("view_type")
    @classmethod
    def _check_view(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = value.strip().lower()
        if normalized not in _VIEW_TYPES:
            raise ValueError(f"view_type must be one of {sorted(_VIEW_TYPES)}")
        return normalized


class SavedViewRead(TenantEntityReadSchema):
    """Read schema for a saved view."""

    name: str
    description: str | None = None
    entity_type: str
    view_type: str
    query: dict[str, Any] = Field(default_factory=dict)
    columns: list[str] = Field(default_factory=list)
    sort: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = False
    owner_user_id: str | None = None


class SavedViewPage(PaginatedResponse[SavedViewRead]):
    """Paginated saved view response."""


# ---------------------------------------------------------------------------
# Dashboards
# ---------------------------------------------------------------------------


class DashboardWidgetCreate(BaseSchema):
    """Create payload for a dashboard widget."""

    title: str = Field(..., min_length=1, max_length=150)
    widget_type: str = Field(..., description="Widget rendering type.")
    config: dict[str, Any] = Field(default_factory=dict)
    position: dict[str, Any] = Field(default_factory=dict)
    sort_order: int = Field(default=0)

    @field_validator("widget_type")
    @classmethod
    def _check_widget(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in _WIDGET_TYPES:
            raise ValueError(f"widget_type must be one of {sorted(_WIDGET_TYPES)}")
        return normalized


class DashboardWidgetUpdate(BaseSchema):
    """Partial update payload for a dashboard widget."""

    title: str | None = Field(default=None, min_length=1, max_length=150)
    widget_type: str | None = Field(default=None)
    config: dict[str, Any] | None = Field(default=None)
    position: dict[str, Any] | None = Field(default=None)
    sort_order: int | None = Field(default=None)

    @field_validator("widget_type")
    @classmethod
    def _check_widget(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = value.strip().lower()
        if normalized not in _WIDGET_TYPES:
            raise ValueError(f"widget_type must be one of {sorted(_WIDGET_TYPES)}")
        return normalized


class DashboardWidgetRead(TenantEntityReadSchema):
    """Read schema for a dashboard widget."""

    dashboard_id: str
    title: str
    widget_type: str
    config: dict[str, Any] = Field(default_factory=dict)
    position: dict[str, Any] = Field(default_factory=dict)
    sort_order: int = 0


class DashboardCreate(BaseSchema):
    """Create payload for a dashboard, optionally with initial widgets."""

    name: str = Field(..., min_length=1, max_length=150)
    description: str | None = Field(default=None)
    layout: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = Field(default=False)
    widgets: list[DashboardWidgetCreate] = Field(default_factory=list)


class DashboardUpdate(BaseSchema):
    """Partial update payload for a dashboard."""

    name: str | None = Field(default=None, min_length=1, max_length=150)
    description: str | None = Field(default=None)
    layout: dict[str, Any] | None = Field(default=None)
    is_shared: bool | None = Field(default=None)


class DashboardRead(TenantEntityReadSchema):
    """Read schema for a dashboard (without widgets)."""

    name: str
    description: str | None = None
    layout: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = False
    owner_user_id: str | None = None


class DashboardDetailRead(DashboardRead):
    """Read schema for a dashboard including its widgets."""

    widgets: list[DashboardWidgetRead] = Field(default_factory=list)


class DashboardPage(PaginatedResponse[DashboardRead]):
    """Paginated dashboard response."""


__all__ = [
    "DashboardCreate",
    "DashboardDetailRead",
    "DashboardPage",
    "DashboardRead",
    "DashboardUpdate",
    "DashboardWidgetCreate",
    "DashboardWidgetRead",
    "DashboardWidgetUpdate",
    "SavedViewCreate",
    "SavedViewPage",
    "SavedViewRead",
    "SavedViewUpdate",
]