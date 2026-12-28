"""Checklist 1: OAuth 2.1 resource server with RFC 9728 metadata and RFC 8707 audience binding."""

import time

import jwt
import pytest
from pydantic import ValidationError

from conftest import ISSUER, RESOURCE, make_settings, make_token, rpc
from mcp_gatekeeper.auth import JWTTokenVerifier


@pytest.fixture
def verifier(settings, http):
    return JWTTokenVerifier(settings, http)


async def test_valid_token_accepted(verifier):
    at = await verifier.verify_token(make_token())
    assert at and at.subject == "alice" and at.client_id == "agent-1"
    assert at.scopes == ["tickets:read"] and at.resource == RESOURCE


@pytest.mark.parametrize(
    "overrides, why",
    [
        ({"aud": "https://other-service.example.com"}, "token issued for another service"),
        ({"aud": [RESOURCE, "https://other.example.com"]}, "multi-audience token"),
        ({"aud": None}, "no audience"),
        ({"iss": "https://evil-idp.example.com"}, "wrong issuer"),
        ({"exp": int(time.time()) - 120}, "expired"),
        ({"iat": int(time.time()), "exp": int(time.time()) + 86400}, "lifetime exceeds policy (not short-lived)"),
        ({"client_id": None}, "no client identity"),
        ({"sub": None}, "no subject"),
        ({"_kid": "unknown"}, "unknown signing key"),
        ({"_alg": "HS256", "_key": "x" * 32}, "symmetric alg (key-confusion attack)"),
    ],
)
async def test_rejected(verifier, overrides, why):
    assert await verifier.verify_token(make_token(**overrides)) is None, why


async def test_alg_none_rejected(verifier):
    now = int(time.time())
    tok = jwt.encode({"iss": ISSUER, "aud": RESOURCE, "sub": "a", "client_id": "c", "iat": now, "exp": now + 60},
                     None, "none", headers={"kid": "k1"})
    assert await verifier.verify_token(tok) is None


async def test_tampered_signature_rejected(verifier):
    head, body, sig = make_token().split(".")
    assert await verifier.verify_token(f"{head}.{body}.{sig[:-4]}AAAA") is None


async def test_scp_array_claims_supported(verifier):
    at = await verifier.verify_token(make_token(scope=None, scp=["tickets:read", "x"]))
    assert at and at.scopes == ["tickets:read", "x"]


async def test_jwks_refetch_is_rate_limited(verifier, upstreams):
    for i in range(20):
        await verifier.verify_token(make_token(_kid=f"spray-{i}"))
    assert len(upstreams.to("idp.example.com")) == 1


def test_config_refuses_symmetric_algs_and_plain_http():
    with pytest.raises(ValidationError):
        make_settings(allowed_algorithms=["RS256", "HS256"])
    with pytest.raises(ValidationError):
        make_settings(resource_server_url="http://mcp.example.com/mcp")


def test_unauthenticated_gets_rfc9728_challenge(client):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert 'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]


def test_wrong_audience_over_http_is_401(client):
    r = client.post("/mcp", headers={"Authorization": f"Bearer {make_token(aud='https://other.example.com')}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401


def test_protected_resource_metadata(client):
    meta = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert meta["resource"] == RESOURCE
    assert meta["authorization_servers"] == [ISSUER]
    assert meta["scopes_supported"] == ["tickets:read"]


def test_disallowed_host_header_rejected(client):
    r = client.post("/mcp", headers={"Host": "attacker.example", "Authorization": f"Bearer {make_token()}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code in (400, 421)


def test_valid_token_lists_tools(client):
    assert rpc(client, "tools/list", token=make_token())["result"]["tools"]


def test_token_is_checked_before_host_header(client):
    r = client.post("/mcp", headers={"Host": "attacker.example"}, json={})
    assert r.status_code == 401
