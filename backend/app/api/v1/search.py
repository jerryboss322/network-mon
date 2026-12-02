"""Cross-entity search API (v1).

The ``GET /search`` endpoint fans out over devices, subnets, alert events, and
incidents and returns a unified, tenant-scoped result list. ``GET /search/suggest``
provides lightweight typeahead, and ``GET /search/export`` streams the same results
as CSV. Any authenticated principal may search; results are always scoped to the
caller's organization.
"""

from __future__ import annotations

import csv
import io
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_db_session, require_auth
from app.search.search_service import DEFAULT_LIMIT, MAX_LIMIT, SearchService

router = APIRouter(prefix="/search", tags=["Search"])


class SearchHitRead(BaseModel):
    """A single search result."""

    type: str
    id: str
    title: str
    subtitle: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


class SearchResponse(BaseModel):
    """Aggregated search response."""

    query: str
    total: int
    counts: dict[str, int] = Field(default_factory=dict)
    results: list[SearchHitRead] = Field(default_factory=list)


class SuggestResponse(BaseModel):
    """Lightweight typeahead response."""

    query: str
    suggestions: list[dict[str, str]] = Field(default_factory=list)


@router.get("", response_model=SearchResponse, summary="Search across inventory and operations")
def search(
    db: Session = Depends(get_db_session),
    auth: AuthContext = Depends(require_auth),
    q: str = Query(..., min_length=1, description="Search term"),
    types: Annotated[list[str] | None, Query(description="Restrict to entity types")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
) -> SearchResponse:
    """Return a unified, tenant-scoped search result set for ``q``."""
    service = SearchService(db, org_id=auth.org_id)
    results = service.search(q, types=types, limit=limit)
    return SearchResponse.model_validate(results.to_dict())


@router.get("/suggest", response_model=SuggestResponse, summary="Typeahead search suggestions")
def suggest(
    db: Session = Depends(get_db_session),
    auth: AuthContext = Depends(require_auth),
    q: str = Query(..., min_length=1, description="Search term"),
    types: Annotated[list[str] | None, Query(description="Restrict to entity types")] = None,
    limit: Annotated[int, Query(ge=1, le=20)] = 8,
) -> SuggestResponse:
    """Return a small set of ``{type, id, title}`` suggestions for ``q``."""
    service = SearchService(db, org_id=auth.org_id)
    results = service.search(q, types=types, limit=limit)
    suggestions = [
        {"type": hit.type, "id": hit.id, "title": hit.title} for hit in results.results
    ]
    return SuggestResponse(query=results.query, suggestions=suggestions)


@router.get("/export", summary="Export search results as CSV")
def export(
    db: Session = Depends(get_db_session),
    auth: AuthContext = Depends(require_auth),
    q: str = Query(..., min_length=1, description="Search term"),
    types: Annotated[list[str] | None, Query(description="Restrict to entity types")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
) -> Response:
    """Stream the search result set for ``q`` as a CSV attachment."""
    service = SearchService(db, org_id=auth.org_id)
    results = service.search(q, types=types, limit=limit)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "id", "title", "subtitle"])
    for hit in results.results:
        writer.writerow([hit.type, hit.id, hit.title, hit.subtitle])

    filename = "netpulse-search.csv"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


__all__ = ["SearchHitRead", "SearchResponse", "SuggestResponse", "router"]