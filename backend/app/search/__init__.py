"""Cross-entity search package."""

from __future__ import annotations

from app.search.search_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    SearchHit,
    SearchResults,
    SearchService,
)

__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "SearchHit",
    "SearchResults",
    "SearchService",
]