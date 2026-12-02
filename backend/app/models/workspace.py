"""Operator workspace ORM models: saved views and dashboards.

These entities let operators persist personalised, shareable workspace state on
top of the read-only inventory and operations data:

- :class:`SavedView`: a named, reusable query over an entity type (devices,
  alerts, subnets, incidents) with persisted filters, columns, and sort order.
- :class:`Dashboard`: a named collection of widgets with a persisted layout.
- :class:`DashboardWidget`: a single panel on a dashboard (chart, table, gauge,
  topology, or metric) with its own configuration and grid position.

All models are tenant scoped; ``owner_user_id`` records the creating operator so
private views can be filtered while ``is_shared`` views are visible to the org.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.db.base import (
    Base,
    SoftDeleteMixin,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    utcnow,
)
from app.models.enums import WorkspaceViewType
# Ensure Organization table is registered when this module is imported directly.
from app.models.identity import Organization  # noqa: F401


class SavedView(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    """A named, reusable, tenant-scoped query over an entity type."""

    __tablename__ = "saved_views"
    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_saved_views_org_name"),
        Index("ix_saved_views_org_type", "org_id", "entity_type"),
        Index("ix_saved_views_org_shared", "org_id", "is_shared"),
    )

    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    view_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default=WorkspaceViewType.LIST.value
    )
    query_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    columns_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    sort_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_shared: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    owner_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)

    @validates("entity_type")
    def _validate_entity_type(self, _key: str, value: str) -> str:
        normalized = (value or "").strip().lower()
        allowed = {"device", "subnet", "alert", "incident", "interface", "site"}
        if normalized not in allowed:
            raise ValueError(
                f"Invalid entity_type '{value}'. Expected one of {sorted(allowed)}."
            )
        return normalized

    @validates("view_type")
    def _validate_view_type(self, _key: str, value: str) -> str:
        normalized = (value or WorkspaceViewType.LIST.value).strip().lower()
        allowed = {t.value for t in WorkspaceViewType}
        if normalized not in allowed:
            raise ValueError(
                f"Invalid view_type '{value}'. Expected one of {sorted(allowed)}."
            )
        return normalized

    @validates("query_json")
    def _validate_query(self, _key: str, value: Any) -> dict[str, Any]:
        return dict(value or {})

    @validates("columns_json")
    def _validate_columns(self, _key: str, value: Any) -> list[str]:
        return [str(c) for c in (value or [])]

    @validates("sort_json")
    def _validate_sort(self, _key: str, value: Any) -> dict[str, Any]:
        return dict(value or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "org_id": self.org_id,
            "name": self.name,
            "description": self.description,
            "entity_type": self.entity_type,
            "view_type": self.view_type,
            "query": self.query_json or {},
            "columns": self.columns_json or [],
            "sort": self.sort_json or {},
            "is_shared": self.is_shared,
            "owner_user_id": self.owner_user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<SavedView id={self.id!r} name={self.name!r} type={self.entity_type!r}>"


class Dashboard(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    """A named collection of widgets with a persisted layout."""

    __tablename__ = "dashboards"
    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_dashboards_org_name"),
        Index("ix_dashboards_org_shared", "org_id", "is_shared"),
    )

    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    layout_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_shared: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    owner_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)

    widgets: Mapped[list["DashboardWidget"]] = relationship(
        "DashboardWidget",
        back_populates="dashboard",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="DashboardWidget.sort_order",
    )

    @validates("layout_json")
    def _validate_layout(self, _key: str, value: Any) -> dict[str, Any]:
        return dict(value or {})

    def to_dict(self, *, include_widgets: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "org_id": self.org_id,
            "name": self.name,
            "description": self.description,
            "layout": self.layout_json or {},
            "is_shared": self.is_shared,
            "owner_user_id": self.owner_user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        if include_widgets:
            payload["widgets"] = [w.to_dict() for w in self.widgets]
        return payload

    def __repr__(self) -> str:
        return f"<Dashboard id={self.id!r} name={self.name!r}>"


class DashboardWidget(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A single panel on a dashboard with its own configuration and position."""

    __tablename__ = "dashboard_widgets"
    __table_args__ = (
        Index("ix_dashboard_widgets_dashboard", "dashboard_id", "sort_order"),
        Index("ix_dashboard_widgets_org_type", "org_id", "widget_type"),
    )

    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dashboard_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("dashboards.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    widget_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    position_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    dashboard: Mapped["Dashboard"] = relationship(
        "Dashboard", back_populates="widgets"
    )

    @validates("widget_type")
    def _validate_widget_type(self, _key: str, value: str) -> str:
        normalized = (value or "").strip().lower()
        allowed = {"chart", "table", "gauge", "stat", "topology", "metric", "text"}
        if normalized not in allowed:
            raise ValueError(
                f"Invalid widget_type '{value}'. Expected one of {sorted(allowed)}."
            )
        return normalized

    @validates("config_json")
    def _validate_config(self, _key: str, value: Any) -> dict[str, Any]:
        return dict(value or {})

    @validates("position_json")
    def _validate_position(self, _key: str, value: Any) -> dict[str, Any]:
        return dict(value or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "org_id": self.org_id,
            "dashboard_id": self.dashboard_id,
            "title": self.title,
            "widget_type": self.widget_type,
            "config": self.config_json or {},
            "position": self.position_json or {},
            "sort_order": self.sort_order,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<DashboardWidget id={self.id!r} type={self.widget_type!r} title={self.title!r}>"