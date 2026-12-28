"""Inbound access-token verification: OAuth 2.1 resource server with RFC 8707 audience binding.

The SDK serves Protected Resource Metadata (RFC 9728) and the ``WWW-Authenticate`` challenge;
this module decides whether a presented JWT is acceptable. It fails closed on every branch.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import anyio
import httpx
import jwt
from mcp.server.auth.provider import AccessToken

from mcp_gatekeeper.config import Settings

log = logging.getLogger("mcp_gatekeeper.auth")


class JWKSCache:
    """Async JWKS fetcher. Refetches on unknown ``kid`` (key rotation) but rate-limits refetches
    so an attacker spraying random ``kid`` values cannot turn us into a DoS amplifier against the IdP."""

    def __init__(self, url: str, http: httpx.AsyncClient, min_refresh_seconds: int = 60):
        self._url = url
        self._http = http
        self._min_refresh = min_refresh_seconds
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at = 0.0
        self._lock = anyio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK | None:
        if kid in self._keys:
            return self._keys[kid]
        async with self._lock:
            if kid not in self._keys and time.monotonic() - self._fetched_at >= self._min_refresh:
                await self._refresh()
        return self._keys.get(kid)

    async def _refresh(self) -> None:
        self._fetched_at = time.monotonic()
        try:
            resp = await self._http.get(self._url, timeout=5.0)
            resp.raise_for_status()
            jwks = jwt.PyJWKSet.from_dict(resp.json())
        except Exception:
            log.exception("JWKS refresh failed; keeping previous key set")
            return
        self._keys = {k.key_id: k for k in jwks.keys if k.key_id}


class JWTTokenVerifier:
    """Implements the SDK's ``TokenVerifier`` protocol."""

    def __init__(self, settings: Settings, http: httpx.AsyncClient):
        self._s = settings
        self._jwks = JWKSCache(settings.jwks_url, http, settings.jwks_min_refresh_seconds)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            return await self._verify(token)
        except jwt.PyJWTError as e:
            log.info("token rejected: %s", e)  # never log the token itself
            return None

    async def _verify(self, token: str) -> AccessToken | None:
        s = self._s
        header = jwt.get_unverified_header(token)

        if header.get("alg") not in s.allowed_algorithms:
            raise jwt.InvalidAlgorithmError(f"alg {header.get('alg')!r} not allowed")
        if s.require_at_jwt_typ and str(header.get("typ", "")).lower() not in ("at+jwt", "application/at+jwt"):
            raise jwt.InvalidTokenError("typ must be at+jwt (RFC 9068)")
        kid = header.get("kid")
        if not kid:
            raise jwt.InvalidTokenError("missing kid")
        key = await self._jwks.get(kid)
        if key is None:
            raise jwt.InvalidTokenError("unknown kid")

        claims: dict[str, Any] = jwt.decode(
            token,
            key=key,
            algorithms=s.allowed_algorithms,
            # RFC 8707: the token MUST have been issued for *this* resource.
            audience=s.resource_server_url,
            issuer=s.issuer_url,
            leeway=s.clock_skew_seconds,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )

        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) != 1 and s.reject_multi_audience_tokens:
            raise jwt.InvalidAudienceError("multi-audience tokens are not accepted")

        if claims["exp"] - claims["iat"] > s.max_token_lifetime_seconds:
            raise jwt.InvalidTokenError("token lifetime exceeds policy maximum")

        client_id = claims.get("client_id") or claims.get("azp")
        if not client_id:
            raise jwt.InvalidTokenError("missing client_id/azp")

        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=expand_scopes(_parse_scopes(claims), s.scope_implications),
            expires_at=int(claims["exp"]),
            resource=s.resource_server_url,  # lets the SDK's validate_token_resource double-check
            subject=claims["sub"],
            claims={k: claims[k] for k in ("iss", "act", "jti") if k in claims},
        )


def expand_scopes(granted: list[str], implications: dict[str, list[str]]) -> list[str]:
    """Add every scope implied by the granted ones, transitively. Safe with cycles."""
    result = list(dict.fromkeys(granted))
    for scope in result:  # the list grows while we walk it
        result += [s for s in implications.get(scope, []) if s not in result]
    return result


def _parse_scopes(claims: dict[str, Any]) -> list[str]:
    # RFC 9068 uses a space-delimited "scope"; Entra/Okta use an "scp" array or string.
    raw = claims.get("scope", claims.get("scp", ""))
    return raw.split() if isinstance(raw, str) else [str(x) for x in raw]
