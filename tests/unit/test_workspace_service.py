"""Unit tests for the workspace service (saved views and dashboards)."""

from __future__ import annotations

import pytest

from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.models.identity import Organization
from app.schemas.workspace import (
    DashboardCreate,
    DashboardUpdate,
    DashboardWidgetCreate,
    DashboardWidgetUpdate,
    SavedViewCreate,
    SavedViewUpdate,
)
from app.workspace.workspace_service import WorkspaceService


def _service(db_session) -> WorkspaceService:
    if db_session.get(Organization, "org-1") is None:
        db_session.add(Organization(id="org-1", name="Org One", slug="org-one"))
        db_session.commit()
    return WorkspaceService(db_session, org_id="org-1")


def test_create_and_get_saved_view(db_session) -> None:
    service = _service(db_session)
    view = service.create_saved_view(
        SavedViewCreate(name="Core routers", entity_type="device", view_type="table")
    )
    db_session.commit()

    fetched = service.get_saved_view(view.id)
    assert fetched.name == "Core routers"
    assert fetched.entity_type == "device"
    assert fetched.view_type == "table"


def test_duplicate_saved_view_name_conflicts(db_session) -> None:
    service = _service(db_session)
    service.create_saved_view(SavedViewCreate(name="Dup", entity_type="device"))
    db_session.commit()

    with pytest.raises(ConflictError):
        service.create_saved_view(SavedViewCreate(name="Dup", entity_type="subnet"))


def test_update_and_delete_saved_view(db_session) -> None:
    service = _service(db_session)
    view = service.create_saved_view(SavedViewCreate(name="V1", entity_type="alert"))
    db_session.commit()

    updated = service.update_saved_view(
        view.id, SavedViewUpdate(name="V1-renamed", columns=["title", "status"])
    )
    db_session.commit()
    assert updated.name == "V1-renamed"
    assert updated.columns_json == ["title", "status"]

    service.delete_saved_view(view.id)
    db_session.commit()
    with pytest.raises(NotFoundError):
        service.get_saved_view(view.id)


def test_list_saved_views_filter_and_search(db_session) -> None:
    service = _service(db_session)
    service.create_saved_view(SavedViewCreate(name="Alpha", entity_type="device"))
    service.create_saved_view(SavedViewCreate(name="Beta", entity_type="subnet"))
    db_session.commit()

    page = service.list_saved_views(page=1, page_size=10, entity_type="device")
    assert page.total == 1
    assert page.items[0].name == "Alpha"

    search = service.list_saved_views(page=1, page_size=10, search="bet")
    assert search.total == 1
    assert search.items[0].name == "Beta"


def test_create_dashboard_with_widgets(db_session) -> None:
    service = _service(db_session)
    dashboard = service.create_dashboard(
        DashboardCreate(
            name="NOC Overview",
            layout={"columns": 12},
            widgets=[
                DashboardWidgetCreate(title="CPU", widget_type="chart", sort_order=0),
                DashboardWidgetCreate(title="Alerts", widget_type="table", sort_order=1),
            ],
        )
    )
    db_session.commit()

    detail = service.get_dashboard(dashboard.id)
    assert detail.name == "NOC Overview"
    assert len(detail.widgets) == 2
    assert [w.sort_order for w in detail.widgets] == [0, 1]


def test_add_update_delete_widget(db_session) -> None:
    service = _service(db_session)
    dashboard = service.create_dashboard(DashboardCreate(name="Dash"))
    db_session.commit()

    widget = service.add_widget(dashboard.id, DashboardWidgetCreate(title="W", widget_type="gauge"))
    db_session.commit()
    assert widget.sort_order == 0

    updated = service.update_widget(
        dashboard.id, widget.id, DashboardWidgetUpdate(title="W2", config={"max": 100})
    )
    db_session.commit()
    assert updated.title == "W2"
    assert updated.config_json == {"max": 100}

    service.delete_widget(dashboard.id, widget.id)
    db_session.commit()
    assert service.get_dashboard(dashboard.id).widgets == []


def test_widget_wrong_dashboard_raises(db_session) -> None:
    service = _service(db_session)
    d1 = service.create_dashboard(DashboardCreate(name="D1"))
    d2 = service.create_dashboard(DashboardCreate(name="D2"))
    db_session.commit()
    widget = service.add_widget(d1.id, DashboardWidgetCreate(title="W", widget_type="text"))
    db_session.commit()

    with pytest.raises(NotFoundError):
        service.update_widget(d2.id, widget.id, DashboardWidgetUpdate(title="X"))


def test_reorder_widgets(db_session) -> None:
    service = _service(db_session)
    dashboard = service.create_dashboard(DashboardCreate(name="Dash"))
    db_session.commit()
    w1 = service.add_widget(dashboard.id, DashboardWidgetCreate(title="A", widget_type="text"))
    w2 = service.add_widget(dashboard.id, DashboardWidgetCreate(title="B", widget_type="text"))
    db_session.commit()

    ordered = service.reorder_widgets(dashboard.id, [w2.id, w1.id])
    db_session.commit()
    assert [w.id for w in ordered] == [w2.id, w1.id]
    assert [w.sort_order for w in ordered] == [0, 1]


def test_reorder_unknown_widget_raises(db_session) -> None:
    service = _service(db_session)
    dashboard = service.create_dashboard(DashboardCreate(name="Dash"))
    db_session.commit()

    with pytest.raises(ValidationError):
        service.reorder_widgets(dashboard.id, ["does-not-exist"])


def test_delete_dashboard_cascades_widgets(db_session) -> None:
    service = _service(db_session)
    dashboard = service.create_dashboard(
        DashboardCreate(name="Dash", widgets=[DashboardWidgetCreate(title="W", widget_type="text")])
    )
    db_session.commit()

    service.delete_dashboard(dashboard.id)
    db_session.commit()
    with pytest.raises(NotFoundError):
        service.get_dashboard(dashboard.id)