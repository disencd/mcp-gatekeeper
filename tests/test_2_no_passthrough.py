"""Checklist 2: never forward the caller's token; exchange it for a narrow, short-lived one."""

import time

import httpx
import pytest
from mcp.server.auth.provider import AccessToken

from conftest import call_tool, make_settings, make_token, tool_text
from mcp_gatekeeper.downstream import DownstreamAuthError, TokenBroker, _safe_join


def test_downstream_never_sees_inbound_token(client, upstreams):
    inbound = make_token()
    result = call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, inbound)
    assert not result.get("isError"), result
    assert result["structuredContent"] == {"key": "OPS-1", "summary": "Disk full", "status": "open"}  # extra field dropped

    api_calls = upstreams.to("tickets.example.com")
    assert len(api_calls) == 1
    sent = api_calls[0].headers["authorization"]
    assert inbound not in sent and sent == "Bearer downstream-0-tickets.read"

    # The inbound token went only to the AS's token endpoint, as an RFC 8693 subject_token.
    for r in upstreams.requests:
        if inbound in (r.headers.get("authorization", "") + r.content.decode()):
            assert r.url.path == "/token"


def test_exchange_request_is_narrow(client, upstreams):
    call_tool(client, "get_ticket", {"ticket_id": "OPS-1"})
    form = dict(httpx.QueryParams(next(r for r in upstreams.requests if r.url.path == "/token").content.decode()))
    assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert form["audience"] == "tickets-api"
    assert form["scope"] == "tickets.read"


def test_exchanged_tokens_are_cached_per_principal(client, upstreams):
    alice = make_token()
    call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, alice)
    call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, alice)
    call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, make_token(sub="bob"))
    sent = [r.headers["authorization"] for r in upstreams.to("tickets.example.com")]
    assert sent[0] == sent[1] != sent[2]  # bob never gets alice's downstream token


def test_as_over_granting_scopes_is_refused(client, upstreams):
    upstreams.exchange_response = lambda f: httpx.Response(200, json={
        "access_token": "downstream-wide", "token_type": "Bearer", "expires_in": 60, "scope": "tickets.read tickets.admin"})
    result = call_tool(client, "get_ticket", {"ticket_id": "OPS-1"})
    assert result["isError"]
    assert not upstreams.to("tickets.example.com")


def test_as_echoing_inbound_token_is_refused(client, upstreams):
    upstreams.exchange_response = lambda f: httpx.Response(200, json={
        "access_token": f["subject_token"], "token_type": "Bearer", "expires_in": 60})
    assert call_tool(client, "get_ticket", {"ticket_id": "OPS-1"})["isError"]
    assert not upstreams.to("tickets.example.com")


def _inbound(exp_in: int = 300) -> AccessToken:
    return AccessToken(token="inbound", client_id="c", scopes=[], subject="alice",
                       expires_at=int(time.time()) + exp_in, claims={"iss": "i"})


async def test_scope_ceiling_enforced(http):
    broker = TokenBroker(make_settings(), http)
    with pytest.raises(DownstreamAuthError, match="exceed ceiling"):
        await broker.token_for(_inbound(), "tickets", {"tickets.write"})
    with pytest.raises(DownstreamAuthError, match="unknown downstream"):
        await broker.token_for(_inbound(), "payroll", {"read"})


async def test_downstream_token_never_outlives_inbound(http):
    broker = TokenBroker(make_settings(), http)
    await broker.token_for(_inbound(exp_in=20), "tickets", {"tickets.read"})
    (cached,) = broker._cache.values()
    assert cached.expires_at <= time.time() + 20


@pytest.mark.parametrize("path", ["//evil.com/x", "/../admin", "/a/../../b", "https://evil.com/", "\\\\evil", "x"])
def test_ssrf_paths_rejected(path):
    with pytest.raises(ValueError):
        _safe_join("https://tickets.example.com/api", path)


def test_tool_input_cannot_smuggle_paths(client, upstreams):
    result = call_tool(client, "get_ticket", {"ticket_id": "../../admin"})
    assert result["isError"] and not upstreams.to("tickets.example.com")
