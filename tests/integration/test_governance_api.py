"""Integration tests for governance simulation APIs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.db.seed import DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASSWORD, seed_enterprise_demo
from app.db.session import get_session_factory, init_database, reset_engine
from app.main import create_app


@pytest.fixture(scope="module")
def api_client():
    reset_engine("sqlite:///:memory:")
    init_database()
    with get_session_factory()() as db:
        seed_enterprise_demo(db, commit=True)

    app = create_app()
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def auth_headers(api_client):
    resp = api_client.post(
        "/api/v1/auth/login",
        json={"email": DEFAULT_ADMIN_EMAIL, "password": DEFAULT_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_policy_simulation(api_client: TestClient, auth_headers) -> None:
    evaluated = api_client.post(
        "/api/v1/governance/policies/evaluate",
        headers=auth_headers,
        json={
            "subject": "alice",
            "role": "VIEWER",
            "permission": "devices:read",
        },
    )
    assert evaluated.status_code == 200, evaluated.text
    assert evaluated.json()["allowed"] is True

    denied = api_client.post(
        "/api/v1/governance/policies/deny",
        headers=auth_headers,
        params={"subject": "alice"},
        json=["devices:read"],
    )
    assert denied.status_code == 200, denied.text

    rechecked = api_client.post(
        "/api/v1/governance/policies/evaluate",
        headers=auth_headers,
        json={
            "subject": "alice",
            "role": "VIEWER",
            "permission": "devices:read",
        },
    )
    assert rechecked.json()["source"] == "explicit_deny"


def test_access_review_and_audit_analysis(api_client: TestClient, auth_headers) -> None:
    old = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
    review = api_client.post(
        "/api/v1/governance/access-review",
        headers=auth_headers,
        json={
            "subjects": [
                {
                    "email": "stale@example.com",
                    "role": "ORG_ADMIN",
                    "permissions": ["admin:vault_rotate"],
                    "last_active_at": old,
                }
            ]
        },
    )
    assert review.status_code == 200, review.text
    assert {item["kind"] for item in review.json()} >= {"stale_access", "sensitive_permission"}

    analysis = api_client.post(
        "/api/v1/governance/audit-analysis",
        headers=auth_headers,
        json={
            "events": [
                {"actor_email": "bob@example.com", "action": "delete"} for _ in range(6)
            ]
        },
    )
    assert analysis.status_code == 200, analysis.text
    assert analysis.json()["total"] == 6
    assert analysis.json()["high_risk_events"] == 6
