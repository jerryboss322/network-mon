"""Topology graph, path analysis, blast radius, dependencies, and discovery API (v1)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_db_session, require_permission
from app.core.security import Permission
from app.schemas.common import PaginatedResponse
from app.schemas.topology import (
    BlastRadiusResponse,
    ComputedPath,
    DependencyEdgeCreate,
    DependencyEdgeRead,
    DiscoveryFindingRead,
    DiscoveryJobCreate,
    DiscoveryJobRead,
    PathAnalysisResponse,
    TopologyGraphResponse,
    TopologyLinkCreate,
    TopologyLinkRead,
    TopologyNodeCreate,
    TopologyNodeRead,
    TopologyNodeUpdate,
    TopologyLinkUpdate,
)
from app.topology.graph_service import TopologyService

router = APIRouter(prefix="/topology", tags=["Topology & Discovery"])

ReadAuth = Annotated[AuthContext, Depends(require_permission(Permission.TOPOLOGY_READ))]
EditAuth = Annotated[AuthContext, Depends(require_permission(Permission.TOPOLOGY_EDIT))]
DiscoverAuth = Annotated[AuthContext, Depends(require_permission(Permission.TOPOLOGY_DISCOVER))]
ExportAuth = Annotated[AuthContext, Depends(require_permission(Permission.TOPOLOGY_EXPORT))]


def _service(db: Session) -> TopologyService:
    return TopologyService(db)


def _node_page(page: object) -> PaginatedResponse[TopologyNodeRead]:
    return PaginatedResponse.create(
        items=[TopologyNodeRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
    )


def _link_page(page: object) -> PaginatedResponse[TopologyLinkRead]:
    return PaginatedResponse.create(
        items=[TopologyLinkRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
    )


def _job_page(page: object) -> PaginatedResponse[DiscoveryJobRead]:
    return PaginatedResponse.create(
        items=[DiscoveryJobRead.model_validate(item) for item in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
    )


# ---------------------------------------------------------------------------
# Graph snapshot
# ---------------------------------------------------------------------------


@router.get(
    "/graph",
    response_model=TopologyGraphResponse,
    summary="Fetch the full topology graph with structural statistics",
)
def get_topology_graph(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    site_id: str | None = Query(default=None),
    layer: str | None = Query(default=None),
) -> TopologyGraphResponse:
    graph = _service(db).get_graph(auth.org_id, site_id=site_id, layer=layer)
    return TopologyGraphResponse.model_validate(graph)


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------


@router.post(
    "/nodes",
    response_model=TopologyNodeRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a topology node",
)
def create_node(
    payload: TopologyNodeCreate,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> TopologyNodeRead:
    node = _service(db).create_node(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return TopologyNodeRead.model_validate(node)


@router.get(
    "/nodes",
    response_model=PaginatedResponse[TopologyNodeRead],
    summary="List topology nodes",
)
def list_nodes(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    site_id: str | None = Query(default=None),
    layer: str | None = Query(default=None),
    status: str | None = Query(default=None),
    sort_by: str | None = Query(default=None),
    sort_order: str = Query(default="asc"),
) -> PaginatedResponse[TopologyNodeRead]:
    result = _service(db).list_nodes(
        auth.org_id,
        page=page,
        page_size=page_size,
        site_id=site_id,
        layer=layer,
        status=status,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return _node_page(result)


@router.get(
    "/nodes/{node_id}",
    response_model=TopologyNodeRead,
    summary="Get a topology node with live degree",
)
def get_node(
    node_id: str,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> TopologyNodeRead:
    return TopologyNodeRead.model_validate(_service(db).get_node(auth.org_id, node_id))


@router.patch(
    "/nodes/{node_id}",
    response_model=TopologyNodeRead,
    summary="Update a topology node",
)
def update_node(
    node_id: str,
    payload: TopologyNodeUpdate,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> TopologyNodeRead:
    node = _service(db).update_node(
        auth.org_id,
        node_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return TopologyNodeRead.model_validate(node)


@router.delete(
    "/nodes/{node_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a topology node and its attached links",
)
def delete_node(
    node_id: str,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_node(
        auth.org_id,
        node_id,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


@router.post(
    "/links",
    response_model=TopologyLinkRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a topology link",
)
def create_link(
    payload: TopologyLinkCreate,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> TopologyLinkRead:
    link = _service(db).create_link(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return TopologyLinkRead.model_validate(link)


@router.get(
    "/links",
    response_model=PaginatedResponse[TopologyLinkRead],
    summary="List topology links",
)
def list_links(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    protocol: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> PaginatedResponse[TopologyLinkRead]:
    result = _service(db).list_links(
        auth.org_id, page=page, page_size=page_size, protocol=protocol, status=status
    )
    return _link_page(result)


@router.patch(
    "/links/{link_id}",
    response_model=TopologyLinkRead,
    summary="Update a topology link",
)
def update_link(
    link_id: str,
    payload: TopologyLinkUpdate,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> TopologyLinkRead:
    link = _service(db).update_link(
        auth.org_id,
        link_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return TopologyLinkRead.model_validate(link)


@router.delete(
    "/links/{link_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a topology link",
)
def delete_link(
    link_id: str,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_link(
        auth.org_id, link_id, actor_user_id=auth.user_id, actor_email=auth.email
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Path analysis & blast radius
# ---------------------------------------------------------------------------


@router.post(
    "/paths",
    response_model=PathAnalysisResponse,
    summary="Compute k-shortest paths between two nodes",
)
def analyze_paths(
    payload: dict,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> PathAnalysisResponse:
    from app.schemas.topology import PathAnalysisRequest

    request = PathAnalysisRequest.model_validate(payload)
    result = _service(db).analyze_paths(auth.org_id, request)
    return PathAnalysisResponse.model_validate(result)


@router.post(
    "/blast-radius",
    response_model=BlastRadiusResponse,
    summary="Simulate failure propagation across the dependency graph",
)
def compute_blast_radius(
    payload: dict,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> BlastRadiusResponse:
    from app.schemas.topology import BlastRadiusRequest

    request = BlastRadiusRequest.model_validate(payload)
    result = _service(db).compute_blast_radius(auth.org_id, request)
    return BlastRadiusResponse.model_validate(result)


# ---------------------------------------------------------------------------
# Dependency edges
# ---------------------------------------------------------------------------


@router.post(
    "/dependencies",
    response_model=DependencyEdgeRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a directed dependency edge",
)
def create_dependency(
    payload: DependencyEdgeCreate,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> DependencyEdgeRead:
    edge = _service(db).create_dependency(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
    )
    db.commit()
    return DependencyEdgeRead.model_validate(edge)


@router.get(
    "/dependencies",
    response_model=list[DependencyEdgeRead],
    summary="List dependency edges",
)
def list_dependencies(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    upstream_node_id: str | None = Query(default=None),
    downstream_node_id: str | None = Query(default=None),
) -> list[DependencyEdgeRead]:
    edges = _service(db).list_dependencies(
        auth.org_id,
        upstream_node_id=upstream_node_id,
        downstream_node_id=downstream_node_id,
    )
    return [DependencyEdgeRead.model_validate(e) for e in edges]


@router.delete(
    "/dependencies/{edge_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a dependency edge",
)
def delete_dependency(
    edge_id: str,
    auth: EditAuth,
    db: Session = Depends(get_db_session),
) -> Response:
    _service(db).delete_dependency(
        auth.org_id, edge_id, actor_user_id=auth.user_id, actor_email=auth.email
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Discovery jobs
# ---------------------------------------------------------------------------


@router.post(
    "/discovery/jobs",
    response_model=DiscoveryJobRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create (and optionally execute) a discovery job",
)
def create_discovery_job(
    payload: DiscoveryJobCreate,
    auth: DiscoverAuth,
    db: Session = Depends(get_db_session),
    execute: bool = Query(default=True),
) -> DiscoveryJobRead:
    job = _service(db).create_discovery_job(
        auth.org_id,
        payload,
        actor_user_id=auth.user_id,
        actor_email=auth.email,
        execute=execute,
    )
    db.commit()
    return DiscoveryJobRead.model_validate(job)


@router.get(
    "/discovery/jobs",
    response_model=PaginatedResponse[DiscoveryJobRead],
    summary="List discovery jobs",
)
def list_discovery_jobs(
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    status: str | None = Query(default=None),
) -> PaginatedResponse[DiscoveryJobRead]:
    result = _service(db).list_discovery_jobs(
        auth.org_id, page=page, page_size=page_size, status=status
    )
    return _job_page(result)


@router.get(
    "/discovery/jobs/{job_id}",
    response_model=DiscoveryJobRead,
    summary="Get a discovery job with findings",
)
def get_discovery_job(
    job_id: str,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
) -> DiscoveryJobRead:
    return DiscoveryJobRead.model_validate(_service(db).get_discovery_job(auth.org_id, job_id))


@router.get(
    "/discovery/jobs/{job_id}/findings",
    response_model=list[DiscoveryFindingRead],
    summary="List findings for a discovery job",
)
def list_findings(
    job_id: str,
    auth: ReadAuth,
    db: Session = Depends(get_db_session),
    disposition: str | None = Query(default=None),
) -> list[DiscoveryFindingRead]:
    findings = _service(db).list_findings(auth.org_id, job_id, disposition=disposition)
    return [DiscoveryFindingRead.model_validate(f) for f in findings]


__all__ = ["router"]