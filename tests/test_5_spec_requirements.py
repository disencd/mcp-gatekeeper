"""Requirements from the MCP 2026-07-28 specification not covered by the other files."""

import httpx
import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError

from conftest import call_tool, make_settings, make_token, tool_text
from mcp_gatekeeper.app import build_server
from mcp_gatekeeper.consent.redirects import RedirectURIError
from mcp_gatekeeper.consent.store import RegisteredClient
from mcp_gatekeeper.limits import RateLimiter


def test_rate_limit_window():
    now = [0.0]
    limiter = RateLimiter(2, 60, clock=lambda: now[0])
    assert limiter.retry_after("a") == 0 and limiter.retry_after("a") == 0
    assert limiter.retry_after("a") == 60
    assert limiter.retry_after("b") == 0  # separate users have separate budgets
    now[0] = 61
    assert limiter.retry_after("a") == 0


def test_tool_calls_are_rate_limited_per_user(client, settings):
    alice = make_token()
    for _ in range(settings.tool_rate_limit_per_minute):
        assert not call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, alice)["isError"]
    result = call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, make_token(client_id="agent-2"))
    assert result["isError"] and "rate limit" in tool_text(result)  # switching client does not reset it
    assert not call_tool(client, "get_ticket", {"ticket_id": "OPS-1"}, make_token(sub="bob"))["isError"]


HIDDEN = "\u200b\u202e\U000e0041\x1b"


def test_hidden_characters_stripped_from_output(client, upstreams):
    upstreams.override = lambda req: httpx.Response(
        200, json={"key": "OPS-1", "summary": f"Disk{HIDDEN} full", "status": "open"})
    result = call_tool(client, "get_ticket", {"ticket_id": "OPS-1"})
    assert result["structuredContent"]["summary"] == "Disk full"
    assert not any(c in tool_text(result) for c in HIDDEN)


def test_downstream_errors_do_not_leak_details(client, upstreams):
    upstreams.override = lambda req: (
        httpx.Response(500, text="db password=hunter2") if req.url.host == "tickets.example.com" else None
    )
    result = call_tool(client, "get_ticket", {"ticket_id": "OPS-1"})
    text = tool_text(result)
    assert result["isError"]
    assert "hunter2" not in text and "tickets.example.com" not in text, text


def test_server_checks_scopes_even_without_the_http_challenge(settings):
    import anyio

    server = build_server(settings)
    token = AccessToken(token="t", client_id="c", scopes=["profile"], subject="alice")

    async def call():
        reset = auth_context_var.set(AuthenticatedUser(token))
        try:
            await server.call_tool("get_ticket", {"ticket_id": "OPS-1"})
        finally:
            auth_context_var.reset(reset)

    with pytest.raises(ToolError, match="insufficient_scope"):
        anyio.run(call)


def test_invalid_origin_is_403(client):
    r = client.post("/mcp", headers={"Authorization": f"Bearer {make_token()}", "Origin": "https://evil.example",
                                     "Content-Type": "application/json"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 403


@pytest.mark.parametrize("scope", ["*", "files:*", "all", "full-access", "offline_access"])
def test_broad_scopes_cannot_be_advertised(scope):
    with pytest.raises(ValidationError):
        make_settings(scopes_supported=[scope])


def test_clients_with_unsafe_redirect_uris_cannot_be_created():
    with pytest.raises(RedirectURIError):
        RegisteredClient("c", "C", ["http://evil.example.com/cb"], frozenset({"tickets:read"}))


def test_consent_page_warns_about_localhost_redirects():
    from mcp_gatekeeper.consent.routes import _consent_page

    local = _consent_page("A", "a", "http://127.0.0.1:9000/cb", ["s"], "t").body.decode()
    remote = _consent_page("A", "a", "https://app.example.com/cb", ["s"], "t").body.decode()
    assert "Warning" in local and "Warning" not in remote and "<strong>app.example.com</strong>" in remote
