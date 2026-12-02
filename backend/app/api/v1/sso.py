"""OIDC and plugin runtime APIs (v1)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response, status
from pydantic import Field

from app.api.deps import AuthContext, get_db_session, require_permission
from app.core.exceptions import NotFoundError
from app.core.security import Permission, Role
from app.plugins.registry import PluginManifest, PluginRegistry
from app.schemas.common import BaseSchema
from app.sso.oidc import (
    authorization_url,
    generate_nonce,
    generate_pkce_pair,
    generate_state,
    map_claims_to_role,
    provider_presets,
    token_exchange_payload,
    validate_id_token,
    validate_state,
)

sso_router = APIRouter(prefix="/sso", tags=["Single Sign-On"])
plugin_router = APIRouter(prefix="/plugins", tags=["Plugin Runtime"])

AdminAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.ADMIN_SYSTEM_CONFIG))
]
ReadAuth = Annotated[
    AuthContext, Depends(require_permission(Permission.ADMIN_SYSTEM_READ))
]

_sessions: dict[str, dict[str, Any]] = {}
_registry = PluginRegistry()


class ProviderQuery(BaseSchema):
    client_id: str
    audience: str | None = None


class AuthorizeRequest(BaseSchema):
    provider_key: str
    client_id: str
    redirect_uri: str
    audience: str | None = None


class CallbackRequest(BaseSchema):
    state: str
    code: str
    claims: dict[str, Any] = Field(default_factory=dict)


class PluginCreate(BaseSchema):
    name: str
    version: str
    description: str = ""
    hooks: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    settings: dict[str, Any] = Field(default_factory=dict)


class DispatchRequest(BaseSchema):
    hook: str
    payload: dict[str, Any] = Field(default_factory=dict)


def _provider(key: str, client_id: str, audience: str | None = None) -> Any:
    for provider in provider_presets(client_id=client_id, audience=audience):
        if provider.key == key:
            return provider
    raise NotFoundError(f"Unknown OIDC provider '{key}'", error_code="OIDC_PROVIDER_NOT_FOUND")


@sso_router.get("/providers")
def list_providers(
    _auth: ReadAuth,
    client_id: str,
    audience: str | None = None,
) -> list[dict[str, Any]]:
    return [
        provider.to_dict()
        for provider in provider_presets(client_id=client_id, audience=audience)
    ]


@sso_router.post("/authorize")
def start_authorization(_auth: ReadAuth, payload: AuthorizeRequest) -> dict[str, Any]:
    provider = _provider(payload.provider_key, payload.client_id, payload.audience)
    state = generate_state()
    nonce = generate_nonce()
    verifier, challenge = generate_pkce_pair()
    _sessions[state] = {
        "verifier": verifier,
        "nonce": nonce,
        "provider_key": provider.key,
        "client_id": provider.client_id,
        "redirect_uri": payload.redirect_uri,
    }
    return {
        "state": state,
        "nonce": nonce,
        "authorization_url": authorization_url(
            provider,
            redirect_uri=payload.redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=challenge,
        ),
    }


@sso_router.post("/callback")
def complete_authorization(_auth: ReadAuth, payload: CallbackRequest) -> dict[str, Any]:
    session = _sessions.get(payload.state)
    if session is None:
        raise NotFoundError("Unknown OAuth state", error_code="OIDC_STATE_UNKNOWN")
    provider = _provider(session["provider_key"], session["client_id"])
    claims = validate_id_token(payload.claims, provider=provider, nonce=session["nonce"])
    role = map_claims_to_role(claims, provider)
    _sessions.pop(payload.state, None)
    return {
        "subject": claims.get("sub"),
        "email": claims.get("email"),
        "role": role.value,
        "token_request": token_exchange_payload(
            provider,
            code=payload.code,
            redirect_uri=session["redirect_uri"],
            code_verifier=session["verifier"],
        ),
    }


@plugin_router.get("")
def list_plugins(
    _auth: ReadAuth,
    enabled_only: bool = False,
) -> list[dict[str, Any]]:
    return _registry.list(enabled_only=enabled_only)


@plugin_router.post("", status_code=status.HTTP_201_CREATED)
def register_plugin(_auth: AdminAuth, payload: PluginCreate) -> dict[str, Any]:
    manifest = PluginManifest(
        name=payload.name,
        version=payload.version,
        description=payload.description,
        hooks=tuple(payload.hooks),
        permissions=tuple(payload.permissions),
        settings=payload.settings,
    )
    return _registry.register(manifest).to_dict()


@plugin_router.delete("/{name}", status_code=status.HTTP_204_NO_CONTENT)
def unregister_plugin(_auth: AdminAuth, name: str) -> Response:
    _registry.unregister(name)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@plugin_router.patch("/{name}/enabled")
def set_plugin_enabled(_auth: AdminAuth, name: str, enabled: bool) -> dict[str, Any]:
    return _registry.set_enabled(name, enabled).to_dict()


@plugin_router.post("/{name}/dispatch")
def dispatch_plugin(
    _auth: AdminAuth,
    name: str,
    payload: DispatchRequest,
) -> list[dict[str, Any]]:
    return [
        item.to_dict()
        for item in _registry.dispatch(payload.hook, payload=payload.payload, plugins=[name])
    ]


@plugin_router.get("/health")
def plugin_health(_auth: ReadAuth) -> dict[str, Any]:
    return _registry.health()
