"""Rate limiting: per user for tool calls, per client IP for all HTTP requests.

In-memory sliding window: the limit applies per replica. Back it with Redis, or enforce it at your
gateway, if you run more than one.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Hashable

from starlette.types import ASGIApp, Receive, Scope, Send


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._hits: dict[Hashable, deque[float]] = {}
        self._pruned_at = clock()

    def retry_after(self, key: Hashable) -> float:
        """Record a call and return 0 if allowed, else the seconds to wait."""
        now = self._clock()
        if now - self._pruned_at >= self.window:  # drop idle keys, at most once per window
            self._pruned_at = now
            self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > now - self.window}
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return hits[0] + self.window - now
        hits.append(now)
        return 0.0


class RequestRateLimitMiddleware:
    """429 for any client IP that sends too many requests, including unauthenticated ones.

    Behind a load balancer, set ``FORWARDED_ALLOW_IPS`` to its address so uvicorn reports the real
    client IP; otherwise every caller shares one budget.
    """

    def __init__(self, app: ASGIApp, *, limit: int):
        self.app = app
        self._limiter = RateLimiter(limit)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            client = scope.get("client")
            wait = self._limiter.retry_after(client[0] if client else "unknown")
            if wait:
                headers = [(b"retry-after", str(int(wait) + 1).encode()), (b"content-length", b"0")]
                await send({"type": "http.response.start", "status": 429, "headers": headers})
                await send({"type": "http.response.body", "body": b""})
                return
        await self.app(scope, receive, send)
