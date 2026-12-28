"""Downstream calls without token passthrough.

The inbound token's audience is *this* server. It must never be forwarded to another API.
Instead, for each downstream call we perform an OAuth 2.0 Token Exchange (RFC 8693) and get a
narrow, short-lived token whose audience is that API and whose scopes are only what the tool needs.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import anyio
import httpx
from mcp.server.auth.provider import AccessToken

from mcp_gatekeeper.config import Downstream, Settings

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class DownstreamAuthError(RuntimeError):
    pass


@dataclass(frozen=True)
class _Cached:
    token: str
    expires_at: float


class TokenBroker:
    """Exchanges the caller's token for a downstream-scoped one, with a small per-principal cache."""

    def __init__(self, settings: Settings, http: httpx.AsyncClient):
        self._s = settings
        self._http = http
        self._cache: dict[tuple[str, ...], _Cached] = {}
        self._lock = anyio.Lock()

    async def token_for(self, inbound: AccessToken, downstream_name: str, scopes: set[str]) -> str:
        ds = self._downstream(downstream_name)
        if not scopes:
            raise DownstreamAuthError("must request at least one scope")
        over = scopes - ds.allowed_scopes
        if over:
            # Least privilege: the server itself is not allowed to ask for these, whatever the user holds.
            raise DownstreamAuthError(f"scopes {sorted(over)} exceed ceiling for {downstream_name!r}")

        # Cache key is bound to the *principal* (issuer+subject+client) so tokens never cross users,
        # and to the hash of the inbound token so a revoked/rotated session does not reuse old grants.
        principal = (str((inbound.claims or {}).get("iss", "")), inbound.subject or "", inbound.client_id)
        key = (*principal, hashlib.sha256(inbound.token.encode()).hexdigest(), downstream_name, *sorted(scopes))
        now = time.time()
        if (hit := self._cache.get(key)) and hit.expires_at - 10 > now:
            return hit.token

        async with self._lock:
            self._evict(now)
            token, expires_at = await self._exchange(inbound, ds, scopes, now)
            self._cache[key] = _Cached(token, expires_at)
        return token

    async def _exchange(self, inbound: AccessToken, ds: Downstream, scopes: set[str], now: float) -> tuple[str, float]:
        s = self._s
        resp = await self._http.post(
            s.token_exchange_url,  # type: ignore[arg-type]
            data={
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": inbound.token,  # sent to the *authorization server*, never to the API
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "requested_token_type": ACCESS_TOKEN_TYPE,
                "audience": ds.audience,
                "resource": str(ds.base_url),
                "scope": " ".join(sorted(scopes)),
            },
            auth=(s.token_exchange_client_id or "", s.token_exchange_client_secret or ""),
            timeout=10.0,
        )
        if resp.status_code != 200:
            raise DownstreamAuthError(f"token exchange failed: HTTP {resp.status_code}")
        body: dict[str, Any] = resp.json()

        token = body.get("access_token")
        if not token or body.get("token_type", "").lower() not in ("bearer", "n_a"):
            raise DownstreamAuthError("token exchange returned no usable access token")
        if token == inbound.token:
            raise DownstreamAuthError("authorization server echoed the inbound token; refusing passthrough")
        granted = set(str(body.get("scope", " ".join(scopes))).split())
        if not granted <= scopes:
            # An AS that grants *more* than requested would silently widen our blast radius.
            raise DownstreamAuthError(f"AS over-granted scopes: {sorted(granted - scopes)}")

        ttl = min(int(body.get("expires_in", s.downstream_token_max_ttl_seconds)), s.downstream_token_max_ttl_seconds)
        expires_at = now + ttl
        if inbound.expires_at:  # never outlive the user's own authorization
            expires_at = min(expires_at, inbound.expires_at)
        return token, expires_at

    def _downstream(self, name: str) -> Downstream:
        try:
            return self._s.downstreams[name]
        except KeyError:
            raise DownstreamAuthError(f"unknown downstream {name!r}") from None

    def _evict(self, now: float) -> None:
        for k in [k for k, v in self._cache.items() if v.expires_at <= now]:
            del self._cache[k]


class DownstreamClient:
    """The only sanctioned way for tools to call other APIs.

    * URLs are built from the registered ``base_url`` plus a relative path, so an agent-controlled
      argument cannot redirect the request (SSRF) or the minted token to another host.
    * Redirects are not followed, so the bearer token cannot leak to a redirect target.
    * A tripwire refuses to send the inbound token even if a future refactor tries to.
    """

    def __init__(self, settings: Settings, broker: TokenBroker, http: httpx.AsyncClient):
        self._s = settings
        self._broker = broker
        self._http = http

    async def request(
        self, inbound: AccessToken, downstream: str, method: str, path: str, *, scopes: set[str], **kwargs: Any
    ) -> httpx.Response:
        ds = self._s.downstreams[downstream]
        url = _safe_join(str(ds.base_url), path)
        token = await self._broker.token_for(inbound, downstream, scopes)
        if token == inbound.token:
            raise DownstreamAuthError("refusing to pass through the inbound token")
        headers = {**kwargs.pop("headers", {}), "Authorization": f"Bearer {token}"}
        return await self._http.request(method, url, headers=headers, follow_redirects=False, timeout=15.0, **kwargs)


def _safe_join(base: str, path: str) -> str:
    if not path.startswith("/") or path.startswith("//") or "\\" in path or ".." in path.split("/"):
        raise ValueError(f"unsafe downstream path: {path!r}")
    url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
    if urlsplit(url).netloc != urlsplit(base).netloc:
        raise ValueError("downstream path escaped the registered host")
    return url
