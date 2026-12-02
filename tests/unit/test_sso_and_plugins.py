"""Unit tests for OIDC helpers and plugin runtime."""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import Permission, Role
from app.plugins.registry import PluginManifest, PluginRegistry, redact_settings
from app.sso.oidc import (
    authorization_url,
    decode_id_token_payload,
    generate_pkce_pair,
    map_claims_to_role,
    provider_presets,
    token_exchange_payload,
    validate_id_token,
    validate_state,
    verify_pkce,
)


@pytest.fixture
def provider():
    return provider_presets(client_id="client-1", audience="api://netpulse")[0]


class TestPkceAndState:
    def test_pkce_round_trip(self) -> None:
        verifier, challenge = generate_pkce_pair()
        assert verify_pkce(verifier, challenge)
        assert not verify_pkce("wrong", challenge)

    def test_state_validation(self) -> None:
        validate_state("abc", "abc")
        with pytest.raises(ValidationError):
            validate_state("abc", "def")
        with pytest.raises(ValidationError):
            validate_state("abc", None)


class TestOidcFlow:
    def test_authorization_url(self, provider) -> None:
        url = authorization_url(
            provider,
            redirect_uri="https://app.example.com/callback",
            state="state-1",
            nonce="nonce-1",
            code_challenge="challenge-1",
        )
        assert "code_challenge_method=S256" in url
        assert "state=state-1" in url
        assert "nonce=nonce-1" in url
        assert "openid" in url

    def test_token_payload(self, provider) -> None:
        payload = token_exchange_payload(
            provider, code="code-1", redirect_uri="https://app/cb", code_verifier="verifier"
        )
        assert payload["grant_type"] == "authorization_code"
        assert payload["code_verifier"] == "verifier"

    def test_valid_claims(self, provider) -> None:
        claims = {
            "iss": provider.issuer,
            "aud": "api://netpulse",
            "nonce": "nonce-1",
            "exp": time.time() + 300,
            "iat": time.time(),
            "sub": "user-1",
            "groups": ["netops"],
        }
        assert validate_id_token(claims, provider=provider, nonce="nonce-1")["sub"] == "user-1"

    @pytest.mark.parametrize(
        "overrides",
        [
            {"iss": "https://evil.example.com"},
            {"aud": "wrong"},
            {"nonce": "wrong"},
            {"exp": time.time() - 3600},
        ],
    )
    def test_invalid_claims_rejected(self, provider, overrides) -> None:
        claims = {
            "iss": provider.issuer,
            "aud": "api://netpulse",
            "nonce": "nonce-1",
            "exp": time.time() + 300,
        }
        claims.update(overrides)
        with pytest.raises(ValidationError):
            validate_id_token(claims, provider=provider, nonce="nonce-1")

    def test_role_mapping(self, provider) -> None:
        provider.role_map["netops"] = Role.NETOPS_ENGINEER
        assert map_claims_to_role({"groups": ["netops"]}, provider) is Role.NETOPS_ENGINEER
        assert map_claims_to_role({"groups": ["unknown"]}, provider) is Role.VIEWER

    def test_decode_payload(self) -> None:
        payload = {"sub": "user-1", "exp": 123}
        encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        assert decode_id_token_payload(f"header.{encoded}.sig") == payload
        with pytest.raises(ValidationError):
            decode_id_token_payload("not-a-jwt")

    def test_provider_presets(self) -> None:
        presets = provider_presets(client_id="client-1")
        assert {"generic", "okta", "azure", "google", "keycloak"} <= {item.key for item in presets}


class TestPluginRegistry:
    def _manifest(self, name: str = "demo.plugin") -> PluginManifest:
        return PluginManifest(
            name=name,
            version="1.0.0",
            hooks=("on_event", "on_schedule"),
            settings={"api_token": "secret", "region": "us-east-1"},
        )

    def test_manifest_validation(self) -> None:
        with pytest.raises(ValidationError):
            PluginManifest(name="X", version="1.0.0", hooks=("hook",)).validate()
        with pytest.raises(ValidationError):
            PluginManifest(name="valid.name", version="nope", hooks=("hook",)).validate()

    def test_registry_lifecycle(self) -> None:
        registry = PluginRegistry()
        record = registry.register(self._manifest())
        assert record.enabled
        assert registry.get("demo.plugin").id == record.id
        with pytest.raises(ConflictError):
            registry.register(self._manifest())
        registry.set_enabled("demo.plugin", False)
        assert registry.list(enabled_only=True) == []
        registry.unregister("demo.plugin")
        with pytest.raises(NotFoundError):
            registry.get("demo.plugin")

    def test_dispatch_isolates_failures(self) -> None:
        registry = PluginRegistry()

        def ok(payload: dict) -> str:
            return f"handled:{payload.get('value')}"

        def broken(_payload: dict) -> None:
            raise RuntimeError("boom")

        registry.register(self._manifest("good.plugin"), {"on_event": ok})
        registry.register(self._manifest("bad.plugin"), {"on_event": broken})
        results = registry.dispatch("on_event", payload={"value": 7})
        assert {item.plugin: item.success for item in results} == {
            "good.plugin": True,
            "bad.plugin": False,
        }
        assert next(item for item in results if item.plugin == "good.plugin").value == "handled:7"
        assert registry.get("bad.plugin").last_error == "boom"
        assert registry.health()["failing"] == 1

    def test_undeclared_hook_rejected(self) -> None:
        registry = PluginRegistry()
        with pytest.raises(ValidationError):
            registry.register(self._manifest(), {"undeclared": lambda payload: payload})

    def test_secret_redaction(self) -> None:
        redacted = redact_settings({"api_token": "secret", "nested": {"password": "x"}, "ok": 1})
        assert redacted["api_token"] == "***"
        assert redacted["nested"]["password"] == "***"
        assert redacted["ok"] == 1
