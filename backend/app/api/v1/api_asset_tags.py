"""Standalone asset-tag taxonomy and device-tag assignment API (v1)."""

from __future__ import annotations

import json
import math
import re
import statistics
import threading
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from itertools import count
from typing import Annotated, Any, Literal
from uuid import NAMESPACE_URL, uuid5

from fastapi import APIRouter, Depends, Query, status
from pydantic import Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_db_session,
    parse_pagination,
    require_permission,
)
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import Permission
from app.db.seed import DEFAULT_ORG_SLUG
from app.models.identity import Organization
from app.schemas.common import (
    BaseSchema,
    PaginatedResponse,
    PaginationParams,
    SortOrder,
    ensure_utc,
    utcnow,
    validate_cidr,
    validate_email,
    validate_hostname,
    validate_http_url,
    validate_ip_address,
    validate_semver,
    validate_slug,
)

router = APIRouter(prefix="/asset-tags", tags=["Asset Tags"])

ReadAuth = Annotated[AuthContext, Depends(require_permission(Permission.DEVICES_READ))]
WriteAuth = Annotated[AuthContext, Depends(require_permission(Permission.DEVICES_UPDATE))]
AdminAuth = Annotated[AuthContext, Depends(require_permission(Permission.DEVICES_CREATE))]
DbSession = Annotated[Session, Depends(get_db_session)]
Page = Annotated[PaginationParams, Depends(parse_pagination)]


def _new_id(prefix: str, *parts: str) -> str:
    """Return a stable, collision-resistant identifier for a deterministic record."""
    return f"{prefix}-{uuid5(NAMESPACE_URL, '|'.join(parts)).hex[:12]}"


def _tenant_id(auth: AuthContext, db: Session) -> str:
    """Resolve the canonical tenant id, preferring the DB-backed organization when available."""
    try:
        row = db.execute(
            select(Organization.id).where(Organization.slug == DEFAULT_ORG_SLUG).limit(1)
        ).first()
        if row and row[0]:
            return str(row[0])
    except Exception:
        pass
    return auth.org_id


def _sort_key(value: Any) -> tuple[int, float, str]:
    """Build a type-stable sort key so mixed scalar fields never raise during sorting."""
    if value is None:
        return (3, 0.0, "")
    if isinstance(value, bool):
        return (0, float(value), "")
    if isinstance(value, (int, float)):
        return (0, float(value), "")
    if isinstance(value, datetime):
        return (1, value.timestamp(), "")
    return (2, 0.0, str(value))


class InMemoryStore:
    """Thread-safe in-process record store with strict tenant isolation."""

    def __init__(self, prefix: str, domain: str) -> None:
        self._prefix = prefix
        self._domain = domain
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._sequence = count(1)

    def create(self, org_id: str, values: dict[str, Any]) -> dict[str, Any]:
        """Insert a new tenant-scoped record and return its persisted representation."""
        with self._lock:
            record_id = _new_id(self._prefix, org_id, str(next(self._sequence)))
            now = utcnow()
            record: dict[str, Any] = {
                "id": record_id,
                "org_id": org_id,
                **values,
                "created_at": now,
                "updated_at": now,
            }
            self._items[record_id] = record
            return dict(record)

    def get(self, org_id: str, record_id: str) -> dict[str, Any]:
        """Fetch one record, raising a 404 domain error when absent or cross-tenant."""
        with self._lock:
            record = self._items.get(record_id)
            if record is None or record["org_id"] != org_id:
                raise NotFoundError(
                    f"{self._domain} record {record_id!r} was not found",
                    error_code=f"{self._prefix.upper()}_NOT_FOUND",
                    details={"id": record_id},
                )
            return dict(record)

    def update(self, org_id: str, record_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        """Apply a partial update while preserving identity and creation timestamps."""
        with self._lock:
            record = self.get(org_id, record_id)
            record.update(patch)
            record["updated_at"] = utcnow()
            self._items[record_id] = record
            return dict(record)

    def delete(self, org_id: str, record_id: str) -> None:
        """Remove a record permanently from the in-process store."""
        with self._lock:
            self.get(org_id, record_id)
            del self._items[record_id]

    def all(self, org_id: str) -> list[dict[str, Any]]:
        """Return every record owned by the supplied tenant."""
        with self._lock:
            return [dict(item) for item in self._items.values() if item["org_id"] == org_id]

    def query(
        self,
        org_id: str,
        page: PaginationParams,
        allowed_sorts: set[str],
        *predicates: Callable[[dict[str, Any]], bool],
    ) -> PaginatedResponse[dict[str, Any]]:
        """Filter, sort and paginate tenant records into a standard response envelope."""
        items = self.all(org_id)
        for predicate in predicates:
            items = [item for item in items if predicate(item)]
        sort_by = page.sort_by or "created_at"
        if sort_by not in allowed_sorts:
            raise ValidationError(
                f"Unsupported sort field {sort_by!r}",
                details={"allowed": sorted(allowed_sorts)},
            )
        ordered = sorted(
            items,
            key=lambda item: _sort_key(item.get(sort_by)),
            reverse=page.sort_order is SortOrder.DESC,
        )
        total = len(ordered)
        window = ordered[page.offset : page.offset + page.page_size]
        return PaginatedResponse.create(window, total, page.page, page.page_size)

    def replace(self, org_id: str, record_id: str, values: dict[str, Any]) -> dict[str, Any]:
        """Replace all mutable fields of a record while retaining its identity."""
        with self._lock:
            record = self.get(org_id, record_id)
            for key in list(record):
                if key not in {"id", "org_id", "created_at", "updated_at"}:
                    record.pop(key, None)
            record.update(values)
            record["updated_at"] = utcnow()
            self._items[record_id] = record
            return dict(record)


class TagCategory(str, Enum):
    """Business classification applied to a tag definition."""

    OPERATIONAL = "operational"
    COMPLIANCE = "compliance"
    OWNERSHIP = "ownership"
    ENVIRONMENT = "environment"
    LIFECYCLE = "lifecycle"


class ResourceType(str, Enum):
    """Resource families that can carry asset tags."""

    DEVICE = "device"
    SITE = "site"
    INTERFACE = "interface"
    SUBNET = "subnet"
    SERVICE = "service"


class TagDefinitionCreate(BaseSchema):
    """Request body for registering a new asset tag definition."""

    key: str = Field(min_length=1, max_length=64, description="Stable lowercase tag key.")
    namespace: str = Field(
        default="netmon", min_length=1, max_length=48, description="Owning tag namespace."
    )
    category: TagCategory = TagCategory.OPERATIONAL
    label: str = Field(min_length=1, max_length=120, description="Human-readable tag label.")
    description: str = Field(default="", max_length=1000)
    allowed_values: list[str] = Field(
        default_factory=list, max_length=50, description="Closed set of permitted values."
    )
    color: str = Field(default="#4f8cff", pattern=r"^#[0-9a-fA-F]{6}$")
    active: bool = True

    @field_validator("key", "namespace")
    @classmethod
    def _validate_slug_fields(cls, value: str) -> str:
        return validate_slug(value)

    @field_validator("allowed_values")
    @classmethod
    def _normalize_values(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values if value.strip()]
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("allowed_values must not contain duplicates")
        return cleaned


class TagDefinitionUpdate(BaseSchema):
    """Partial update body for an existing tag definition."""

    label: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    category: TagCategory | None = None
    allowed_values: list[str] | None = Field(default=None, max_length=50)
    color: str | None = Field(default=None, pattern=r"^#[0-9a-fA-F]{6}$")
    active: bool | None = None

    @field_validator("allowed_values")
    @classmethod
    def _normalize_values(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        cleaned = [value.strip() for value in values if value.strip()]
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("allowed_values must not contain duplicates")
        return cleaned

    @model_validator(mode="after")
    def _require_change(self) -> "TagDefinitionUpdate":
        if not any(
            value is not None
            for value in (
                self.label,
                self.description,
                self.category,
                self.allowed_values,
                self.color,
                self.active,
            )
        ):
            raise ValueError("at least one mutable field must be supplied")
        return self


class TagAssignmentCreate(BaseSchema):
    """Request body for attaching a tag value to a monitored resource."""

    tag_id: str = Field(min_length=1, max_length=96)
    resource_type: ResourceType = ResourceType.DEVICE
    resource_id: str = Field(min_length=1, max_length=160)
    value: str | None = Field(default=None, max_length=200)

    @field_validator("resource_id")
    @classmethod
    def _clean_resource_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("resource_id must not be blank")
        return cleaned


class BulkTagAssignment(BaseSchema):
    """Request body for assigning one tag value across many resources."""

    tag_id: str = Field(min_length=1, max_length=96)
    resource_type: ResourceType = ResourceType.DEVICE
    resource_ids: list[str] = Field(min_length=1, max_length=200)
    value: str | None = Field(default=None, max_length=200)

    @field_validator("resource_ids")
    @classmethod
    def _unique_ids(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values if value.strip()]
        if not cleaned:
            raise ValueError("at least one non-blank resource_id is required")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("resource_ids must not contain duplicates")
        return cleaned


class AssetTagStore(InMemoryStore):
    """Deterministic service managing tag definitions and their resource assignments."""

    def __init__(self) -> None:
        super().__init__("tag", "asset tag")
        self._assignments = InMemoryStore("asg", "tag assignment")

    def _validate_value(self, tag: dict[str, Any], value: str | None) -> str | None:
        allowed = tag.get("allowed_values") or []
        if allowed and (value is None or value not in allowed):
            raise ValidationError(
                f"Tag '{tag['key']}' only accepts values from its allowed set",
                error_code="TAG_VALUE_REJECTED",
                details={"allowed_values": allowed, "received": value},
            )
        return value

    def assign(
        self, org_id: str, tag_id: str, resource_type: ResourceType, resource_id: str,
        value: str | None,
    ) -> dict[str, Any]:
        """Validate and persist a tag assignment, rejecting duplicates with a 409."""
        tag = self.get(org_id, tag_id)
        if not tag["active"]:
            raise ConflictError(
                f"Tag '{tag['key']}' is inactive and cannot be assigned",
                error_code="TAG_INACTIVE",
            )
        accepted = self._validate_value(tag, value)
        for existing in self._assignments.all(org_id):
            if (
                existing["tag_id"] == tag_id
                and existing["resource_type"] == resource_type.value
                and existing["resource_id"] == resource_id
            ):
                raise ConflictError(
                    "This tag is already assigned to the resource",
                    error_code="TAG_ALREADY_ASSIGNED",
                    details={"assignment_id": existing["id"]},
                )
        return self._assignments.create(
            org_id,
            {
                "tag_id": tag_id,
                "tag_key": tag["key"],
                "resource_type": resource_type.value,
                "resource_id": resource_id,
                "value": accepted,
            },
        )

    def query_assignments(
        self, org_id: str, page: PaginationParams,
        *, tag_id: str | None, resource_type: ResourceType | None,
        resource_id: str | None,
    ) -> PaginatedResponse[dict[str, Any]]:
        """Filter and paginate assignments with optional resource and tag predicates."""
        return self._assignments.query(
            org_id,
            page,
            {"created_at", "updated_at", "tag_key", "resource_type", "resource_id"},
            lambda item: tag_id is None or item["tag_id"] == tag_id,
            lambda item: resource_type is None
            or item["resource_type"] == resource_type.value,
            lambda item: resource_id is None or item["resource_id"] == resource_id,
        )

    def coverage(self, org_id: str) -> dict[str, Any]:
        """Compute per-tag and per-resource-type assignment coverage statistics."""
        tags = self.all(org_id)
        assignments = self._assignments.all(org_id)
        by_tag: Counter[str] = Counter(item["tag_id"] for item in assignments)
        by_type: Counter[str] = Counter(item["resource_type"] for item in assignments)
        unique_resources = {
            (item["resource_type"], item["resource_id"]) for item in assignments
        }
        return {
            "tags_total": len(tags),
            "tags_active": sum(1 for tag in tags if tag["active"]),
            "assignments_total": len(assignments),
            "resources_tagged": len(unique_resources),
            "by_tag": dict(by_tag),
            "by_resource_type": dict(by_type),
            "unused_tags": [tag["id"] for tag in tags if by_tag[tag["id"]] == 0],
        }


_service = AssetTagStore()

_TAG_SORTS = {"created_at", "updated_at", "key", "namespace", "category", "label"}


@router.get("", response_model=PaginatedResponse[dict[str, Any]])
def list_tags(
    _auth: ReadAuth,
    db: DbSession,
    page: Page,
    namespace: str | None = Query(default=None, max_length=48),
    category: TagCategory | None = Query(default=None),
    active: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
) -> PaginatedResponse[dict[str, Any]]:
    """List tag definitions with namespace/category filters, search and pagination."""
    org_id = _tenant_id(_auth, db)
    needle = search.strip().lower() if search else None
    return _service.query(
        org_id,
        page,
        _TAG_SORTS,
        lambda item: namespace is None or item["namespace"] == namespace,
        lambda item: category is None or item["category"] == category.value,
        lambda item: active is None or item["active"] is active,
        lambda item: needle is None
        or needle in item["key"].lower()
        or needle in item["label"].lower(),
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_tag(_auth: WriteAuth, db: DbSession, payload: TagDefinitionCreate) -> dict[str, Any]:
    """Register a new tag definition in the calling tenant's taxonomy."""
    org_id = _tenant_id(_auth, db)
    values = payload.model_dump(mode="json")
    values["category"] = payload.category.value
    for existing in _service.all(org_id):
        if (
            existing["namespace"] == values["namespace"]
            and existing["key"] == values["key"]
        ):
            raise ConflictError(
                f"Tag '{values['namespace']}/{values['key']}' already exists",
                error_code="TAG_KEY_CONFLICT",
            )
    return _service.create(org_id, values)


@router.get("/summary")
def tag_summary(_auth: ReadAuth, db: DbSession) -> dict[str, Any]:
    """Return aggregate tag taxonomy statistics for the current tenant."""
    return _service.coverage(_tenant_id(_auth, db))


@router.get("/assignments", response_model=PaginatedResponse[dict[str, Any]])
def list_assignments(
    _auth: ReadAuth,
    db: DbSession,
    page: Page,
    tag_id: str | None = Query(default=None, max_length=96),
    resource_type: ResourceType | None = Query(default=None),
    resource_id: str | None = Query(default=None, max_length=160),
) -> PaginatedResponse[dict[str, Any]]:
    """List tag assignments with tag, resource-type and resource-id filters."""
    return _service.query_assignments(
        _tenant_id(_auth, db), page,
        tag_id=tag_id, resource_type=resource_type, resource_id=resource_id,
    )


@router.post("/assignments", status_code=status.HTTP_201_CREATED)
def assign_tag(_auth: WriteAuth, db: DbSession, payload: TagAssignmentCreate) -> dict[str, Any]:
    """Attach a validated tag value to a single monitored resource."""
    return _service.assign(
        _tenant_id(_auth, db), payload.tag_id, payload.resource_type,
        payload.resource_id, payload.value,
    )


@router.post("/assignments/bulk")
def bulk_assign_tags(
    _auth: WriteAuth, db: DbSession, payload: BulkTagAssignment,
) -> dict[str, Any]:
    """Assign one tag to many resources, reporting per-resource outcomes without partial rollback."""
    org_id = _tenant_id(_auth, db)
    results: list[dict[str, Any]] = []
    for resource_id in payload.resource_ids:
        try:
            record = _service.assign(
                org_id, payload.tag_id, payload.resource_type, resource_id, payload.value
            )
            results.append({"resource_id": resource_id, "success": True, "id": record["id"]})
        except (ConflictError, ValidationError, NotFoundError) as exc:
            results.append({
                "resource_id": resource_id,
                "success": False,
                "error_code": exc.error_code,
                "message": exc.message,
            })
    return {
        "requested": len(payload.resource_ids),
        "succeeded": sum(1 for item in results if item["success"]),
        "failed": sum(1 for item in results if not item["success"]),
        "results": results,
    }


@router.delete("/assignments/{assignment_id}")
def unassign_tag(_auth: WriteAuth, db: DbSession, assignment_id: str) -> dict[str, Any]:
    """Remove a previously assigned tag from a resource."""
    org_id = _tenant_id(_auth, db)
    _service._assignments.delete(org_id, assignment_id)
    return {"id": assignment_id, "deleted": True}


@router.get("/validate")
def validate_tag_value(
    _auth: ReadAuth, db: DbSession, tag_id: str, value: str | None = None,
) -> dict[str, Any]:
    """Check whether a value is permitted for a tag without creating an assignment."""
    org_id = _tenant_id(_auth, db)
    tag = _service.get(org_id, tag_id)
    try:
        accepted = _service._validate_value(tag, value)
        return {"valid": True, "tag_id": tag_id, "value": accepted}
    except ValidationError as exc:
        return {"valid": False, "tag_id": tag_id, "reason": exc.message}


@router.get("/coverage")
def tag_coverage(_auth: ReadAuth, db: DbSession) -> dict[str, Any]:
    """Compute tag-adoption coverage grouped by tag and resource type."""
    return _service.coverage(_tenant_id(_auth, db))


@router.get("/{tag_id}")
def get_tag(_auth: ReadAuth, db: DbSession, tag_id: str) -> dict[str, Any]:
    """Retrieve a single tag definition by identifier."""
    return _service.get(_tenant_id(_auth, db), tag_id)


@router.patch("/{tag_id}")
def update_tag(
    _auth: WriteAuth, db: DbSession, tag_id: str, payload: TagDefinitionUpdate,
) -> dict[str, Any]:
    """Apply a partial update to a tag definition, validating new allowed values."""
    org_id = _tenant_id(_auth, db)
    current = _service.get(org_id, tag_id)
    patch = payload.model_dump(mode="json", exclude_none=True)
    if payload.category is not None:
        patch["category"] = payload.category.value
    if "allowed_values" in patch:
        for assignment in _service._assignments.all(org_id):
            if (
                assignment["tag_id"] == tag_id
                and assignment["value"] is not None
                and assignment["value"] not in patch["allowed_values"]
            ):
                raise ConflictError(
                    "Existing assignments use values outside the new allowed set",
                    error_code="TAG_VALUE_IN_USE",
                    details={"resource_id": assignment["resource_id"]},
                )
    current.update(patch)
    current["active"] = patch.get("active", current["active"])
    return _service.update(org_id, tag_id, patch)


@router.delete("/{tag_id}")
def delete_tag(_auth: AdminAuth, db: DbSession, tag_id: str) -> dict[str, Any]:
    """Delete a tag definition together with every assignment that referenced it."""
    org_id = _tenant_id(_auth, db)
    tag = _service.get(org_id, tag_id)
    for assignment in list(_service._assignments.all(org_id)):
        if assignment["tag_id"] == tag_id:
            _service._assignments.delete(org_id, assignment["id"])
    _service.delete(org_id, tag_id)
    return {"id": tag_id, "deleted": True, "key": tag["key"]}

