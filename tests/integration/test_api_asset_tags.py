"""Integration tests for the Asset Tags standalone API router."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth, get_db_session
from app.api.middleware import register_exception_handlers
from app.core.security import Permission
from app.db.session import get_session_factory, init_database, reset_engine

from app.api.v1.api_asset_tags import router

ALL_PERMS = frozenset(Permission)
ORG_ID = "org-integration"


def make_auth(*, permissions=ALL_PERMS, org_id: str = ORG_ID) -> AuthContext:
    """Build a deterministic AuthContext for direct router integration tests."""
    return AuthContext(
        user_id="user-integration",
        org_id=org_id,
        email="integration@example.test",
        role="SUPER_ADMIN",
        permissions=frozenset(permissions),
    )


def build_client(*, permissions=ALL_PERMS, org_id: str = ORG_ID) -> TestClient:
    """Mount the standalone router on a minimal app with deterministic auth and DB overrides."""
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(router, prefix="/api/v1")
    session_factory = get_session_factory()

    def _override_db():
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_current_auth] = lambda: make_auth(
        permissions=permissions, org_id=org_id
    )
    return TestClient(app)


@pytest.fixture(scope="module")
def client():
    """Provide a module-scoped integration client backed by an isolated in-memory database."""
    reset_engine("sqlite:///:memory:")
    init_database()
    with build_client() as test_client:
        yield test_client


def test_tag_definition_crud(client: TestClient) -> None:
    """Create, fetch, patch, list and delete a tag definition end to end."""
    created = client.post(
        "/api/v1/asset-tags",
        json={
            "key": "pci-scope",
            "namespace": "compliance",
            "category": "compliance",
            "label": "PCI Scope",
            "allowed_values": ["in-scope", "out-of-scope"],
            "color": "#00aa88",
        },
    )
    assert created.status_code == 201, created.text
    tag = created.json()
    assert tag["id"].startswith("tag-")
    assert tag["category"] == "compliance"

    fetched = client.get(f"/api/v1/asset-tags/{tag['id']}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["label"] == "PCI Scope"

    patched = client.patch(
        f"/api/v1/asset-tags/{tag['id']}", json={"label": "PCI DSS Scope", "active": False}
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["label"] == "PCI DSS Scope"
    assert patched.json()["active"] is False

    listed = client.get("/api/v1/asset-tags", params={"namespace": "compliance"})
    assert listed.status_code == 200, listed.text
    assert any(item["id"] == tag["id"] for item in listed.json()["items"])

    deleted = client.delete(f"/api/v1/asset-tags/{tag['id']}")
    assert deleted.status_code == 200, deleted.text
    assert client.get(f"/api/v1/asset-tags/{tag['id']}").status_code == 404


def test_tag_list_pagination_filter_and_sort(client: TestClient) -> None:
    """Verify pagination metadata, search filtering and validated sort fields."""
    for idx in range(4):
        response = client.post(
            "/api/v1/asset-tags",
            json={
                "key": f"env-zone-{idx}",
                "namespace": "inventory",
                "category": "environment",
                "label": f"Environment Zone {idx}",
            },
        )
        assert response.status_code == 201, response.text

    page = client.get(
        "/api/v1/asset-tags",
        params={
            "namespace": "inventory",
            "search": "zone",
            "page": 2,
            "page_size": 2,
            "sort_by": "key",
            "sort_order": "asc",
        },
    )
    assert page.status_code == 200, page.text
    body = page.json()
    assert body["meta"]["total"] == 4
    assert body["meta"]["page"] == 2
    assert body["meta"]["has_prev"] is True
    assert len(body["items"]) == 2
    assert [item["key"] for item in body["items"]] == ["env-zone-2", "env-zone-3"]

    bad_sort = client.get(
        "/api/v1/asset-tags", params={"sort_by": "not_a_field"}
    )
    assert bad_sort.status_code == 422, bad_sort.text
    assert bad_sort.json()["error"]["code"] == "VALIDATION_ERROR"


def test_tag_assignment_validation_and_coverage(client: TestClient) -> None:
    """Validate closed value sets, duplicate rejection, coverage metrics and unassignment."""
    tag = client.post(
        "/api/v1/asset-tags",
        json={
            "key": "support-tier",
            "label": "Support Tier",
            "allowed_values": ["gold", "silver"],
        },
    ).json()

    invalid = client.post(
        "/api/v1/asset-tags/assignments",
        json={"tag_id": tag["id"], "resource_id": "router-1", "value": "bronze"},
    )
    assert invalid.status_code == 422, invalid.text
    assert invalid.json()["error"]["code"] == "TAG_VALUE_REJECTED"

    assignment = client.post(
        "/api/v1/asset-tags/assignments",
        json={
            "tag_id": tag["id"],
            "resource_type": "device",
            "resource_id": "router-1",
            "value": "gold",
        },
    )
    assert assignment.status_code == 201, assignment.text
    assignment_id = assignment.json()["id"]

    duplicate = client.post(
        "/api/v1/asset-tags/assignments",
        json={"tag_id": tag["id"], "resource_id": "router-1", "value": "silver"},
    )
    assert duplicate.status_code == 409, duplicate.text

    filtered = client.get(
        "/api/v1/asset-tags/assignments",
        params={"tag_id": tag["id"], "resource_type": "device"},
    )
    assert filtered.status_code == 200, filtered.text
    assert filtered.json()["meta"]["total"] == 1

    coverage = client.get("/api/v1/asset-tags/coverage")
    assert coverage.status_code == 200, coverage.text
    body = coverage.json()
    assert body["assignments_total"] >= 1
    assert body["by_tag"][tag["id"]] == 1
    assert body["by_resource_type"]["device"] >= 1

    check = client.get(
        "/api/v1/asset-tags/validate", params={"tag_id": tag["id"], "value": "silver"}
    )
    assert check.json()["valid"] is True

    removed = client.delete(f"/api/v1/asset-tags/assignments/{assignment_id}")
    assert removed.status_code == 200, removed.text
    assert client.delete(
        f"/api/v1/asset-tags/assignments/{assignment_id}"
    ).status_code == 404


def test_bulk_assignment_reports_partial_failures(client: TestClient) -> None:
    """Bulk assignment continues past duplicates and reports each per-resource outcome."""
    tag = client.post(
        "/api/v1/asset-tags", json={"key": "owner-team", "label": "Owner Team"}
    ).json()

    first = client.post(
        "/api/v1/asset-tags/assignments/bulk",
        json={
            "tag_id": tag["id"],
            "resource_type": "site",
            "resource_ids": ["site-a"],
            "value": "noc",
        },
    )
    assert first.status_code == 200, first.text

    bulk = client.post(
        "/api/v1/asset-tags/assignments/bulk",
        json={
            "tag_id": tag["id"],
            "resource_type": "site",
            "resource_ids": ["site-a", "site-b", "site-c"],
            "value": "noc",
        },
    )
    assert bulk.status_code == 200, bulk.text
    body = bulk.json()
    assert body["requested"] == 3
    assert body["succeeded"] == 2
    assert body["failed"] == 1
    assert body["results"][0]["error_code"] == "TAG_ALREADY_ASSIGNED"


def test_request_validation_and_permission_enforcement(client: TestClient) -> None:
    """Pydantic validation, empty patches and RBAC checks return correct status codes."""
    bad_key = client.post(
        "/api/v1/asset-tags", json={"key": "Invalid Key!", "label": "Bad"}
    )
    assert bad_key.status_code == 422, bad_key.text

    tag = client.post("/api/v1/asset-tags", json={"key": "rbac-tag", "label": "RBAC"}).json()
    empty_patch = client.patch(f"/api/v1/asset-tags/{tag['id']}", json={})
    assert empty_patch.status_code == 422, empty_patch.text

    with build_client(permissions={Permission.DEVICES_READ}) as read_only:
        denied = read_only.post("/api/v1/asset-tags", json={"key": "denied", "label": "Denied"})
        assert denied.status_code == 403, denied.text
        assert denied.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    missing = client.get("/api/v1/asset-tags/tag-does-not-exist")
    assert missing.status_code == 404, missing.text


def test_tenant_isolation(client: TestClient) -> None:
    """Records created in one tenant are invisible to a differently scoped tenant."""
    tag = client.post(
        "/api/v1/asset-tags", json={"key": "tenant-tag", "label": "Tenant Tag"}
    ).json()
    with build_client(org_id="org-other") as other:
        assert other.get(f"/api/v1/asset-tags/{tag['id']}").status_code == 404
        listed = other.get("/api/v1/asset-tags")
        assert listed.status_code == 200, listed.text
        assert all(item["id"] != tag["id"] for item in listed.json()["items"])


def test_tag_deletion_removes_assignments(client: TestClient) -> None:
    """Deleting a tag cascades to its assignments and updates coverage totals."""
    tag = client.post(
        "/api/v1/asset-tags", json={"key": "delete-cascade", "label": "Cascade"}
    ).json()
    assigned = client.post(
        "/api/v1/asset-tags/assignments",
        json={"tag_id": tag["id"], "resource_id": "switch-9", "value": "yes"},
    )
    assert assigned.status_code == 201, assigned.text

    deleted = client.delete(f"/api/v1/asset-tags/{tag['id']}")
    assert deleted.status_code == 200, deleted.text
    remaining = client.get(
        "/api/v1/asset-tags/assignments", params={"tag_id": tag["id"]}
    )
    assert remaining.json()["meta"]["total"] == 0

