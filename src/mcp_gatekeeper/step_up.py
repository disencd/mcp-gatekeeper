"""HTTP 403 ``insufficient_scope`` challenge so clients can request the missing scope (step-up).

Runs after token verification and before the MCP transport. ``SecureMCPServer.call_tool`` checks
scopes again, so this is about telling the client what to ask for, not the only line of defense.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

audit = logging.getLogger("mcp_gatekeeper.audit")


class ScopeChallengeMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        required_scopes: Callable[[str], frozenset[str] | None],
        resource_metadata_url: str,
        max_body_bytes: int,
    ):
        self.app = app
        self._required = required_scopes
        self._metadata_url = resource_metadata_url
        self._max_body = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > self._max_body:
                await _respond(send, 413, {"error": "request_too_large"})
                return
            if not message.get("more_body"):
                break

        needed = self._needed(scope, bytes(body))
        if needed:
            scopes = " ".join(sorted(needed))
            challenge = f'Bearer error="insufficient_scope", scope="{scopes}", resource_metadata="{self._metadata_url}"'
            await _respond(send, 403, {"error": "insufficient_scope", "scope": scopes}, challenge)
            return

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)

    def _needed(self, scope: Scope, body: bytes) -> frozenset[str] | None:
        """All scopes the requested tool needs, if the caller is missing any of them."""
        try:
            message = json.loads(body)
            if message.get("method") != "tools/call":
                return None
            name = message["params"]["name"]
            required = self._required(name)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return None  # malformed: let the transport reject it
        token = scope["user"].access_token
        if required is None or required <= set(token.scopes):
            return None
        event = {"event": "tool_denied", "tool": name, "reason": "insufficient_scope",
                 "sub": token.subject, "client_id": token.client_id}
        audit.warning(json.dumps(event))
        return required


async def _respond(send: Send, status: int, payload: dict, challenge: str | None = None) -> None:
    body = json.dumps(payload).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if challenge:
        headers.append((b"www-authenticate", challenge.encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
