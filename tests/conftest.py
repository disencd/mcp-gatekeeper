"""Shared fixtures: an in-process fake IdP (JWKS + RFC 8693 token exchange) and a fake tickets API.

All outbound HTTP goes through one ``httpx.MockTransport`` that records every request, so tests can
assert exactly which token was sent where.
"""

from __future__ import annotations

import json
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable

import anyio
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from mcp_gatekeeper.app import build_app
from mcp_gatekeeper.config import Settings

warnings.filterwarnings("ignore", category=DeprecationWarning)

ISSUER = "https://idp.example.com"
RESOURCE = "https://mcp.example.com/mcp"
ORIGIN = "https://mcp.example.com"
TICKETS = "https://tickets.example.com"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_JWK = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_KEY.public_key())), "kid": "k1", "alg": "RS256", "use": "sig"}


def make_token(**overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER, "aud": RESOURCE, "sub": "alice", "client_id": "agent-1",
        "scope": "tickets:read", "iat": now, "exp": now + 300, "jti": f"j{now}",
    }
    headers = {"kid": overrides.pop("_kid", "k1")}
    alg = overrides.pop("_alg", "RS256")
    key = overrides.pop("_key", _KEY)
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, alg, headers=headers)


@dataclass
class FakeUpstreams:
    """Behaves like the IdP and the tickets API. Tweak ``exchange_response`` to simulate a misbehaving AS."""

    requests: list[httpx.Request] = field(default_factory=list)
    exchange_response: Callable[[dict[str, str]], httpx.Response] | None = None
    issued: list[str] = field(default_factory=list)
    override: Callable[[httpx.Request], httpx.Response | None] | None = None

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if self.override and req.url.host == "tickets.example.com":
            return self.override(req)
        if req.url.path == "/jwks":
            return httpx.Response(200, json={"keys": [_JWK]})
        if req.url.path == "/token":
            form = dict(httpx.QueryParams(req.content.decode()))
            if self.exchange_response:
                return self.exchange_response(form)
            tok = f"downstream-{len(self.issued)}-{form['scope']}"
            self.issued.append(tok)
            return httpx.Response(200, json={
                "access_token": tok, "token_type": "Bearer", "expires_in": 3600, "scope": form["scope"],
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            })
        if req.url.host == "tickets.example.com":
            if not req.headers.get("authorization", "").startswith("Bearer downstream-"):
                return httpx.Response(401)
            if req.url.path == "/tickets/OPS-1":
                return httpx.Response(200, json={"key": "OPS-1", "summary": "Disk full", "status": "open", "secret": "x"})
            if req.url.path == "/tickets":
                return httpx.Response(200, json=[{"key": "OPS-1", "summary": "Disk full", "status": "open"}])
            return httpx.Response(404)
        return httpx.Response(404)

    def to(self, host: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.host == host]


@pytest.fixture
def upstreams() -> FakeUpstreams:
    return FakeUpstreams()


@pytest.fixture
def http(upstreams: FakeUpstreams) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(upstreams.handler))


def make_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = dict(
        resource_server_url=RESOURCE,
        issuer_url=ISSUER,
        jwks_url=f"{ISSUER}/jwks",
        token_exchange_url=f"{ISSUER}/token",
        token_exchange_client_id="mcp-server",
        token_exchange_client_secret="s3cret",
        downstreams={"tickets": {"base_url": TICKETS, "audience": "tickets-api", "allowed_scopes": ["tickets.read"]}},
        tool_pinning="off",
    )
    base.update(overrides)
    return Settings(_env_file=None, **base)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def client(settings: Settings, http: httpx.AsyncClient):
    app = anyio.run(build_app, settings, http)
    with TestClient(app, base_url=ORIGIN) as c:
        yield c


def rpc(client: TestClient, method: str, params: dict | None = None, token: str | None = None) -> dict:
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    assert r.status_code == 200, (r.status_code, r.text)
    for line in r.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    return r.json()


def call_tool(client: TestClient, name: str, args: dict, token: str | None = None) -> dict:
    return rpc(client, "tools/call", {"name": name, "arguments": args}, token or make_token())["result"]


def tool_text(result: dict) -> str:
    return " ".join(c.get("text", "") for c in result.get("content", []))
