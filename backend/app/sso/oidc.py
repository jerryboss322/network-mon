"""Provider-agnostic OIDC helpers with PKCE and claim validation.

The helpers are pure: they construct URLs and validate token claims without
performing network I/O. HTTP exchange and provider discovery are left to the
caller, which keeps the module testable and safe inside serverless handlers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from app.core.exceptions import ValidationError
from app.core.security import Role


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a PKCE verifier and its S256 challenge."""
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def verify_pkce(verifier: str, challenge: str) -> bool:
    """Verify a PKCE verifier against an S256 challenge."""
    expected = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return secrets.compare_digest(expected, challenge)


def generate_state() -> str:
    """Return a high-entropy OAuth state value."""
    return _b64url(secrets.token_bytes(24))


def generate_nonce() -> str:
    """Return a high-entropy OIDC nonce value."""
    return _b64url(secrets.token_bytes(24))


@dataclass(frozen=True, slots=True)
class OidcProvider:
    """Static OIDC provider configuration."""

    key: str
    label: str
    authorization_url: str
    token_url: str
    issuer: str
    client_id: str
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    audience: str | None = None
    role_claim: str = "groups"
    role_map: Mapping[str, Role] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "authorization_url": self.authorization_url,
            "token_url": self.token_url,
            "issuer": self.issuer,
            "client_id": self.client_id,
            "scopes": list(self.scopes),
            "audience": self.audience,
            "role_claim": self.role_claim,
            "role_map": {key: value.value for key, value in self.role_map.items()},
        }


def authorization_url(
    provider: OidcProvider,
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    extra_params: Mapping[str, str] | None = None,
) -> str:
    """Build the provider authorization URL with PKCE and anti-replay values."""
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(provider.scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if extra_params:
        params.update({str(key): str(value) for key, value in extra_params.items()})
    return f"{provider.authorization_url}?{urlencode(params)}"


def token_exchange_payload(
    provider: OidcProvider,
    *,
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> dict[str, str]:
    """Build the form payload for an authorization-code token exchange."""
    return {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": provider.client_id,
        "code_verifier": code_verifier,
    }


def validate_state(expected: str, received: str | None) -> None:
    """Reject an OAuth callback with missing or mismatched state."""
    if not received or not secrets.compare_digest(expected, received):
        raise ValidationError("OAuth state mismatch", error_code="OIDC_STATE_MISMATCH")


def validate_id_token(
    claims: Mapping[str, Any],
    *,
    provider: OidcProvider,
    nonce: str,
    now: float | None = None,
    leeway_seconds: int = 60,
) -> dict[str, Any]:
    """Validate standard ID-token claims and return the normalized claims."""
    issuer = claims.get("iss")
    if issuer != provider.issuer:
        raise ValidationError("ID token issuer mismatch", error_code="OIDC_ISSUER_MISMATCH")
    audience = provider.audience or provider.client_id
    token_audience = claims.get("aud")
    audiences = [token_audience] if isinstance(token_audience, str) else list(token_audience or [])
    if audience not in audiences:
        raise ValidationError("ID token audience mismatch", error_code="OIDC_AUDIENCE_MISMATCH")
    if claims.get("nonce") != nonce:
        raise ValidationError("ID token nonce mismatch", error_code="OIDC_NONCE_MISMATCH")
    reference = now if now is not None else time.time()
    expires = claims.get("exp")
    if not isinstance(expires, (int, float)) or reference - leeway_seconds >= expires:
        raise ValidationError("ID token expired", error_code="OIDC_TOKEN_EXPIRED")
    issued = claims.get("iat")
    if isinstance(issued, (int, float)) and issued > reference + leeway_seconds:
        raise ValidationError("ID token issued in the future", error_code="OIDC_TOKEN_FUTURE")
    return dict(claims)


def map_claims_to_role(
    claims: Mapping[str, Any],
    provider: OidcProvider,
    *,
    default: Role = Role.VIEWER,
) -> Role:
    """Map a configured claim value onto a built-in platform role."""
    raw = claims.get(provider.role_claim, [])
    values = [raw] if isinstance(raw, str) else list(raw or [])
    for value in values:
        mapped = provider.role_map.get(str(value))
        if mapped is not None:
            return mapped
    return default


def decode_id_token_payload(token: str) -> dict[str, Any]:
    """Decode an unsigned JWT payload for inspection (signature must be verified by caller)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValidationError("Malformed ID token", error_code="OIDC_TOKEN_MALFORMED")
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError("Malformed ID token payload", error_code="OIDC_TOKEN_MALFORMED") from exc


def provider_presets(
    *,
    client_id: str,
    audience: str | None = None,
    role_map: Mapping[str, Role] | None = None,
) -> list[OidcProvider]:
    """Return common provider templates with the caller's client identifier."""
    mapping = dict(role_map or {})
    presets = [
        ("generic", "Generic OIDC", "https://id.example.com", "https://id.example.com"),
        ("okta", "Okta", "https://tenant.okta.com", "https://tenant.okta.com"),
        ("azure", "Microsoft Entra ID", "https://login.microsoftonline.com/common/v2.0", "https://login.microsoftonline.com/common/v2.0"),
        ("google", "Google", "https://accounts.google.com", "https://oauth2.googleapis.com"),
        ("keycloak", "Keycloak", "https://keycloak.example.com/realms/netpulse", "https://keycloak.example.com/realms/netpulse"),
    ]
    return [
        OidcProvider(
            key=key,
            label=label,
            authorization_url=f"{authorization}/authorize",
            token_url=f"{token}/token",
            issuer=authorization,
            client_id=client_id,
            audience=audience,
            role_map=mapping,
        )
        for key, label, authorization, token in presets
    ]
