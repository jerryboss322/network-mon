"""Operator workspace API (v1): saved views and dashboards.

Any authenticated principal may manage saved views and dashboards. Rows are
always scoped to the caller's organization; ``owner_user_id`` is stamped from the
authenticated principal on creation.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_db_session, require_auth
from app.schemas.common import PaginatedResponse
from app.schemas.workspace import (
    DashboardCreate,
    DashboardDetailRead,
    DashboardPage,
    DashboardRead,
    DashboardUpdate,
    DashboardWidgetCreate,
    DashboardWidgetRead,
    DashboardWidgetUpdate,
    SavedViewCreate,
    SavedViewPage,
    SavedViewRead,
    SavedViewUpdate,
)
from app.workspace.workspace_service import WorkspaceService

router = APIRouter(prefix="/workspace", tags=["Workspace"])

Auth = Annotated[AuthContext, Depends(require_auth)]


def _service(db: Session, auth: AuthContext) -> WorkspaceService:
    return WorkspaceService(
        db,
        org_id=auth.org_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )


def _view_page(page: object) -> SavedViewPage:
    return SavedViewPage.create(
        items=[SavedViewRead.model_validate(item.to_dict()) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
    )


def _dashboard_page(page: object) -> DashboardPage:
    return DashboardPage.create(
        items=[DashboardRead.model_validate(item.to_dict()) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
    )


# ── Saved views ─────────────────────────────────────────────────────────────


@router.get("/views", response_model=SavedViewPage, summary="List saved views")
def list_views(
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    entity_type: str | None = Query(None),
    search: str | None = Query(None),
) -> SavedViewPage:
    service = _service(db, auth)
    result = service.list_saved_views(
        page=page, page_size=page_size, entity_type=entity_type, search=search
    )
    return _view_page(result)


@router.post(
    "/views",
    response_model=SavedViewRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a saved view",
)
def create_view(
    payload: SavedViewCreate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> SavedViewRead:
    service = _service(db, auth)
    view = service.create_saved_view(payload)
    db.commit()
    db.refresh(view)
    return SavedViewRead.model_validate(view.to_dict())


@router.get("/views/{view_id}", response_model=SavedViewRead, summary="Get a saved view")
def get_view(
    view_id: str,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> SavedViewRead:
    service = _service(db, auth)
    view = service.get_saved_view(view_id)
    return SavedViewRead.model_validate(view.to_dict())


@router.patch("/views/{view_id}", response_model=SavedViewRead, summary="Update a saved view")
def update_view(
    view_id: str,
    payload: SavedViewUpdate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> SavedViewRead:
    service = _service(db, auth)
    view = service.update_saved_view(view_id, payload)
    db.commit()
    db.refresh(view)
    return SavedViewRead.model_validate(view.to_dict())


@router.delete(
    "/views/{view_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a saved view",
)
def delete_view(
    view_id: str,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> Response:
    service = _service(db, auth)
    service.delete_saved_view(view_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── Dashboards ──────────────────────────────────────────────────────────────


@router.get("/dashboards", response_model=DashboardPage, summary="List dashboards")
def list_dashboards(
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    search: str | None = Query(None),
) -> DashboardPage:
    service = _service(db, auth)
    result = service.list_dashboards(page=page, page_size=page_size, search=search)
    return _dashboard_page(result)


@router.post(
    "/dashboards",
    response_model=DashboardDetailRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a dashboard",
)
def create_dashboard(
    payload: DashboardCreate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> DashboardDetailRead:
    service = _service(db, auth)
    dashboard = service.create_dashboard(payload)
    db.commit()
    db.refresh(dashboard)
    return DashboardDetailRead.model_validate(dashboard.to_dict(include_widgets=True))


@router.get(
    "/dashboards/{dashboard_id}",
    response_model=DashboardDetailRead,
    summary="Get a dashboard with widgets",
)
def get_dashboard(
    dashboard_id: str,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> DashboardDetailRead:
    service = _service(db, auth)
    dashboard = service.get_dashboard(dashboard_id)
    return DashboardDetailRead.model_validate(dashboard.to_dict(include_widgets=True))


@router.patch(
    "/dashboards/{dashboard_id}",
    response_model=DashboardRead,
    summary="Update a dashboard",
)
def update_dashboard(
    dashboard_id: str,
    payload: DashboardUpdate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> DashboardRead:
    service = _service(db, auth)
    dashboard = service.update_dashboard(dashboard_id, payload)
    db.commit()
    db.refresh(dashboard)
    return DashboardRead.model_validate(dashboard.to_dict())


@router.delete(
    "/dashboards/{dashboard_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a dashboard",
)
def delete_dashboard(
    dashboard_id: str,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> Response:
    service = _service(db, auth)
    service.delete_dashboard(dashboard_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/dashboards/{dashboard_id}/widgets",
    response_model=DashboardWidgetRead,
    status_code=status.HTTP_201_CREATED,
    summary="Add a widget to a dashboard",
)
def add_widget(
    dashboard_id: str,
    payload: DashboardWidgetCreate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> DashboardWidgetRead:
    service = _service(db, auth)
    widget = service.add_widget(dashboard_id, payload)
    db.commit()
    db.refresh(widget)
    return DashboardWidgetRead.model_validate(widget.to_dict())


@router.patch(
    "/dashboards/{dashboard_id}/widgets/{widget_id}",
    response_model=DashboardWidgetRead,
    summary="Update a dashboard widget",
)
def update_widget(
    dashboard_id: str,
    widget_id: str,
    payload: DashboardWidgetUpdate,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> DashboardWidgetRead:
    service = _service(db, auth)
    widget = service.update_widget(dashboard_id, widget_id, payload)
    db.commit()
    db.refresh(widget)
    return DashboardWidgetRead.model_validate(widget.to_dict())


@router.delete(
    "/dashboards/{dashboard_id}/widgets/{widget_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove a dashboard widget",
)
def delete_widget(
    dashboard_id: str,
    widget_id: str,
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> Response:
    service = _service(db, auth)
    service.delete_widget(dashboard_id, widget_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put(
    "/dashboards/{dashboard_id}/widgets/order",
    response_model=list[DashboardWidgetRead],
    summary="Reorder dashboard widgets",
)
def reorder_widgets(
    dashboard_id: str,
    ordered_widget_ids: list[str],
    db: Session = Depends(get_db_session),
    auth: Auth = None,  # type: ignore[assignment]
) -> list[DashboardWidgetRead]:
    service = _service(db, auth)
    widgets = service.reorder_widgets(dashboard_id, ordered_widget_ids)
    db.commit()
    return [DashboardWidgetRead.model_validate(w.to_dict()) for w in widgets]


__all__ = ["router"]