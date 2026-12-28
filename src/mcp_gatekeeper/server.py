"""``SecureMCPServer``: an ``MCPServer`` whose tool surface is deny-by-default.

Every ``tools/call`` passes through :meth:`SecureMCPServer.call_tool`, which enforces, in order:

1. the tool was registered with an explicit policy (``@secure_tool``), never the bare ``@tool``
2. the caller is authenticated and holds *every* scope the tool requires
3. arguments match the declared schema exactly (unknown keys rejected, size capped)

``tools/list`` only shows tools the caller is authorized to use, and schemas are advertised with
``additionalProperties: false`` so well-behaved clients see the same strictness we enforce.
"""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, TypeVar

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, Tool, ToolAnnotations

from mcp_gatekeeper.limits import RateLimiter
from mcp_gatekeeper.sanitize import clean_result, looks_like_injection

audit = logging.getLogger("mcp_gatekeeper.audit")
F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class ToolPolicy:
    scopes: frozenset[str]
    read_only: bool


def current_principal() -> AccessToken:
    """The verified caller of the current request. Raises if called outside an authenticated request."""
    token = get_access_token()
    if token is None:
        raise ToolError("unauthenticated")
    return token


class SecureMCPServer(MCPServer):
    def __init__(
        self,
        *args: Any,
        max_argument_bytes: int = 64 * 1024,
        max_output_bytes: int = 256 * 1024,
        calls_per_minute: int = 60,
        injection_detection: str = "log",
        **kwargs: Any,
    ):
        super().__init__(*args, **kwargs)
        self._max_output_bytes = max_output_bytes
        self._limiter = RateLimiter(calls_per_minute)
        self._injection_detection = injection_detection
        self._policies: dict[str, ToolPolicy] = {}
        self._max_argument_bytes = max_argument_bytes

    def required_scopes(self, name: str) -> frozenset[str] | None:
        policy = self._policies.get(name)
        return policy.scopes if policy else None

    # -- registration ------------------------------------------------------------------------

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[F], F]:  # type: ignore[override]
        raise TypeError("use @server.secure_tool(scopes=...) so every tool carries an explicit policy")

    def secure_tool(
        self,
        *,
        scopes: Iterable[str],
        read_only: bool = True,
        destructive: bool = False,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
    ) -> Callable[[F], F]:
        scope_set = frozenset(scopes)
        if not scope_set:
            raise ValueError("every tool must require at least one scope")
        if read_only and destructive:
            raise ValueError("a tool cannot be both read_only and destructive")

        def decorator(fn: F) -> F:
            tool_name = name or fn.__name__
            if tool_name in self._policies:
                raise ValueError(f"duplicate tool {tool_name!r}")
            annotations = ToolAnnotations(
                read_only_hint=read_only, destructive_hint=destructive, idempotent_hint=read_only
            )
            super(SecureMCPServer, self).tool(
                name=tool_name, title=title, description=description, annotations=annotations
            )(fn)
            self._policies[tool_name] = ToolPolicy(scope_set, read_only)
            return fn

        return decorator

    # -- discovery ---------------------------------------------------------------------------

    async def all_tools(self) -> list[Tool]:
        """Every registered tool with strict schemas, regardless of caller (used for pinning)."""
        tools = await super().list_tools()
        for t in tools:
            t.input_schema = _strict(t.input_schema)
        return tools

    async def list_tools(self) -> list[Tool]:
        token = get_access_token()
        if token is None:
            return []  # fail closed
        held = set(token.scopes)
        return [t for t in await self.all_tools() if self._policies.get(t.name) and self._policies[t.name].scopes <= held]

    # -- invocation --------------------------------------------------------------------------

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None):  # type: ignore[override]
        token = get_access_token()
        who = {"sub": token.subject, "client_id": token.client_id} if token else {}

        def deny(reason: str) -> ToolError:
            audit.warning(json.dumps({"event": "tool_denied", "tool": name, "reason": reason, **who}))
            return ToolError(reason)

        if token is None:
            raise deny("unauthenticated")
        wait = self._limiter.retry_after((str((token.claims or {}).get("iss", "")), token.subject))
        if wait:
            raise deny(f"rate limit exceeded, retry in {int(wait) + 1}s")
        policy = self._policies.get(name)
        if policy is None:
            raise deny(f"unknown tool {name!r}")
        missing = policy.scopes - set(token.scopes)
        if missing:
            raise deny(f"insufficient_scope: requires {' '.join(sorted(missing))}")

        if len(json.dumps(arguments, default=str)) > self._max_argument_bytes:
            raise deny("arguments too large")
        tool = self._tool_manager.get_tool(name)
        allowed = set((tool.parameters if tool else {}).get("properties", {}))
        unknown = set(arguments) - allowed
        if unknown:
            raise deny(f"unknown arguments: {sorted(unknown)}")

        # Log argument *names* only: values may carry PII or secrets.
        audit.info(json.dumps({"event": "tool_call", "tool": name, "args": sorted(arguments), **who}))
        result = await super().call_tool(name, arguments, context)
        if isinstance(result, CallToolResult):
            result = clean_result(result)
            if len(result.model_dump_json()) > self._max_output_bytes:
                raise deny("tool output too large")
            if self._injection_detection != "off" and looks_like_injection(result):
                if self._injection_detection == "block":
                    raise deny("tool output withheld: possible prompt injection")
                audit.warning(json.dumps({"event": "possible_injection", "tool": name, **who}))
        return result


def _strict(schema: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``schema`` with ``additionalProperties: false`` on every object schema."""
    schema = copy.deepcopy(schema)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" or "properties" in node:
                node.setdefault("additionalProperties", False)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(schema)
    return schema
