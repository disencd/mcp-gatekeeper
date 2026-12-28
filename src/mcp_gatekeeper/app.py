"""Application factory: wires verifier, metadata, transport security, headers, pinning, and tools."""

from __future__ import annotations

import httpx
from mcp.server.auth.middleware.bearer_auth import RequireAuthMiddleware
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.routing import Route

from mcp_gatekeeper.auth import JWTTokenVerifier
from mcp_gatekeeper.config import Settings
from mcp_gatekeeper.downstream import DownstreamClient, TokenBroker
from mcp_gatekeeper.http_security import SecurityHeadersMiddleware
from mcp_gatekeeper.limits import RequestRateLimitMiddleware
from mcp_gatekeeper.pinning import verify
from mcp_gatekeeper.server import SecureMCPServer
from mcp_gatekeeper.step_up import ScopeChallengeMiddleware
from mcp_gatekeeper.tools import tickets


def build_server(settings: Settings, http: httpx.AsyncClient | None = None) -> SecureMCPServer:
    http = http or httpx.AsyncClient()
    server = SecureMCPServer(
        "mcp-gatekeeper",
        token_verifier=JWTTokenVerifier(settings, http),
        auth=AuthSettings(
            issuer_url=settings.issuer_url,
            resource_server_url=settings.resource_server_url,  # served as RFC 9728 metadata
            scopes_supported=settings.scopes_supported,
            required_scopes=[],  # per-tool scopes are enforced in SecureMCPServer.call_tool
            validate_token_resource=True,  # SDK re-checks the RFC 8707 audience our verifier reports
        ),
        max_argument_bytes=settings.max_tool_argument_bytes,
        max_output_bytes=settings.max_tool_output_bytes,
        calls_per_minute=settings.tool_rate_limit_per_minute,
        injection_detection=settings.injection_detection,
    )
    downstream = None
    if settings.downstreams:
        downstream = DownstreamClient(settings, TokenBroker(settings, http), http)
    tickets.register(server, downstream)
    return server


async def build_app(settings: Settings, http: httpx.AsyncClient | None = None, *, extra_routes=()) -> Starlette:
    server = build_server(settings, http)
    verify(await server.all_tools(), settings.tool_manifest_path, settings.tool_pinning)  # fail closed on drift

    app = server.streamable_http_app(
        stateless_http=True,  # no session IDs to hijack; every request is authenticated on its own
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=settings.effective_allowed_hosts,
            allowed_origins=settings.allowed_origins,
        ),
    )
    _add_scope_challenge(app, server, settings)
    app.router.routes.extend(extra_routes)
    app.add_middleware(RequestRateLimitMiddleware, limit=settings.http_rate_limit_per_minute)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.resource_server_url.startswith("https://"))
    return app


def _add_scope_challenge(app: Starlette, server: SecureMCPServer, settings: Settings) -> None:
    """Insert the step-up challenge between the SDK's token check and its transport."""
    route = next(r for r in app.router.routes if isinstance(r, Route) and r.path == "/mcp")
    if not isinstance(route.app, RequireAuthMiddleware):
        raise RuntimeError("unexpected SDK layout: /mcp is not behind RequireAuthMiddleware")
    route.app.app = ScopeChallengeMiddleware(
        route.app.app,
        required_scopes=server.required_scopes,
        resource_metadata_url=str(build_resource_metadata_url(AnyHttpUrl(settings.resource_server_url))),
        max_body_bytes=settings.max_tool_argument_bytes * 6 + 16 * 1024,
    )
