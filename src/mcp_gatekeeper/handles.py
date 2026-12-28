"""State handles bound to the user (MCP spec: possession of a handle is not authentication).

Use this when a tool returns an ID that a later call reuses (cart, export job, workflow). In-memory:
back it with Redis or a database if you run more than one replica.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from typing import Any

from mcp.server.auth.provider import AccessToken


class HandleStore:
    def __init__(self, ttl_seconds: float = 900, max_per_user: int = 100, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._max = max_per_user
        self._clock = clock
        self._items: dict[tuple[str, str], dict[str, tuple[float, Any]]] = {}
        self._pruned_at = clock()

    def create(self, caller: AccessToken, value: Any) -> str:
        now = self._clock()
        if now - self._pruned_at >= self._ttl:  # forget users whose handles have all expired
            self._pruned_at = now
            self._items = {o: h for o, h in self._items.items() if any(exp > now for exp, _ in h.values())}
        items = self._live(caller)
        while len(items) >= self._max:
            del items[next(iter(items))]  # oldest first
        handle = secrets.token_urlsafe(32)
        items[handle] = (self._clock() + self._ttl, value)
        return handle

    def get(self, caller: AccessToken, handle: str) -> Any | None:
        """``None`` if unknown, expired, or owned by someone else (deliberately indistinguishable)."""
        item = self._live(caller).get(handle)
        return item[1] if item else None

    def _live(self, caller: AccessToken) -> dict[str, tuple[float, Any]]:
        if not caller.subject:
            raise ValueError("handles require an authenticated user")
        owner = (str((caller.claims or {}).get("iss", "")), caller.subject)
        items = self._items.setdefault(owner, {})
        now = self._clock()
        for handle in [h for h, (expires, _) in items.items() if expires <= now]:
            del items[handle]
        return items
