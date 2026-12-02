"""Provider-agnostic single sign-on helpers."""

from app.sso.oidc import (
    OidcProvider,
    authorization_url,
    decode_id_token_payload,
    generate_nonce,
    generate_pkce_pair,
    generate_state,
    map_claims_to_role,
    provider_presets,
    token_exchange_payload,
    validate_id_token,
    validate_state,
    verify_pkce,
)

__all__ = [
    "OidcProvider",
    "authorization_url",
    "decode_id_token_payload",
    "generate_nonce",
    "generate_pkce_pair",
    "generate_state",
    "map_claims_to_role",
    "provider_presets",
    "token_exchange_payload",
    "validate_id_token",
    "validate_state",
    "verify_pkce",
]
