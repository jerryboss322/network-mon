"""Integration tests for ingestion pipeline APIs."""

from __future__ import annotations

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


def test_dedupe_endpoint(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/ingestion/dedupe",
        headers=auth_headers,
        json={
            "records": [
                {"source": "snmp", "metric": "cpu", "value": 10},
                {"source": "snmp", "metric": "cpu", "value": 10},
            ]
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["duplicate_count"] == 1


def test_pipeline_endpoint(api_client: TestClient, auth_headers) -> None:
    resp = api_client.post(
        "/api/v1/ingestion/pipeline",
        headers=auth_headers,
        json={
            "records": [
                {"source": "snmp", "metric": "cpu", "value": 10, "ts": "now"},
                {"source": "snmp"},
            ]
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["output_count"] == 1
    assert body["output"][0]["measurement"] == 10


def test_batch_retry_and_budget(api_client: TestClient, auth_headers) -> None:
    batches = api_client.post(
        "/api/v1/ingestion/batch",
        headers=auth_headers,
        json={"records": [{"i": i} for i in range(5)], "max_size": 2},
    )
    assert batches.status_code == 200, batches.text
    assert [item["size"] for item in batches.json()] == [2, 2, 1]

    retries = api_client.post(
        "/api/v1/ingestion/retry-plan",
        headers=auth_headers,
        json={"max_attempts": 3, "base_delay": 0.5},
    )
    assert retries.status_code == 200, retries.text
    assert len(retries.json()) == 3

    budget = api_client.get(
        "/api/v1/ingestion/budget",
        headers=auth_headers,
        params={"rate_per_second": 2, "window_seconds": 30},
    )
    assert budget.status_code == 200, budget.text
    assert budget.json()["budget"] == 60
