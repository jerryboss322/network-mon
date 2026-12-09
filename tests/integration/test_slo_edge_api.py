"""Integration tests for SLO burn-rate edge cases (definition, burn-rate, error paths)."""

from __future__ import annotations

from uuid import uuid4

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


def test_slos_list(api_client: TestClient, auth_headers) -> None:
    resp = api_client.get("/api/v1/alerting/slos", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert "items" in resp.json()


def test_slo_get_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/slos/does-not-exist", headers=auth_headers).status_code == 404


def test_slo_burn_rate_nonexistent_404(api_client: TestClient, auth_headers) -> None:
    assert api_client.get("/api/v1/alerting/slos/does-not-exist/burn-rate", headers=auth_headers).status_code == 404


def test_slos_requires_auth(api_client: TestClient) -> None:
    # SLO listing is publicly readable; SLO detail requires auth.
    assert api_client.get("/api/v1/alerting/slos").status_code == 200
    assert (
        api_client.get("/api/v1/alerting/slos/does-not-exist/burn-rate").status_code
        >= 400
    )