"""Per-user, per-client consent, single-use tokens, and client registry.

The in-memory implementations are for development and tests. In production back these Protocols
with a shared store (Postgres/Redis) so consent and one-time tokens work across replicas.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcp_gatekeeper.consent.redirects import validate_registration


@dataclass(frozen=True)
class RegisteredClient:
    client_id: str
    client_name: str
    redirect_uris: list[str]
    allowed_scopes: frozenset[str]

    def __post_init__(self) -> None:
        for uri in self.redirect_uris:
            validate_registration(uri)


@dataclass(frozen=True)
class ConsentRecord:
    user_id: str
    client_id: str
    redirect_uri: str
    scopes: frozenset[str]
    expires_at: float


class ClientRegistry(Protocol):
    async def get(self, client_id: str) -> RegisteredClient | None: ...


class ConsentStore(Protocol):
    async def find(self, user_id: str, client_id: str) -> ConsentRecord | None: ...
    async def grant(self, record: ConsentRecord) -> None: ...
    async def revoke(self, user_id: str, client_id: str) -> None: ...


class OneTimeTokenStore(Protocol):
    async def issue(self, payload: dict[str, Any], binding: str, ttl_seconds: int) -> str: ...
    async def consume(self, token: str, binding: str) -> dict[str, Any] | None: ...


def has_valid_consent(rec: ConsentRecord | None, redirect_uri: str, scopes: frozenset[str]) -> bool:
    """Consent covers exactly one client *and* one redirect URI. New scopes or a different
    redirect URI require the user to consent again."""
    return bool(rec and rec.expires_at > time.time() and rec.redirect_uri == redirect_uri and scopes <= rec.scopes)


@dataclass
class InMemoryClientRegistry:
    clients: dict[str, RegisteredClient] = field(default_factory=dict)

    async def get(self, client_id: str) -> RegisteredClient | None:
        return self.clients.get(client_id)


@dataclass
class InMemoryConsentStore:
    records: dict[tuple[str, str], ConsentRecord] = field(default_factory=dict)

    async def find(self, user_id: str, client_id: str) -> ConsentRecord | None:
        return self.records.get((user_id, client_id))

    async def grant(self, record: ConsentRecord) -> None:
        self.records[(record.user_id, record.client_id)] = record

    async def revoke(self, user_id: str, client_id: str) -> None:
        self.records.pop((user_id, client_id), None)


@dataclass
class InMemoryOneTimeTokenStore:
    """Single-use, expiring, browser-bound tokens (CSRF tokens and OAuth ``state``).

    ``binding`` is a value only the legitimate browser holds (a ``__Host-`` cookie). A token stolen or
    planted by an attacker is useless without that cookie, which defeats login-CSRF / code injection.
    """

    _items: dict[str, tuple[str, float, dict[str, Any]]] = field(default_factory=dict)

    async def issue(self, payload: dict[str, Any], binding: str, ttl_seconds: int) -> str:
        token = secrets.token_urlsafe(32)
        self._items[_h(token)] = (_h(binding), time.time() + ttl_seconds, payload)
        return token

    async def consume(self, token: str, binding: str) -> dict[str, Any] | None:
        item = self._items.pop(_h(token), None)  # pop first: single use even on failure
        if item is None:
            return None
        bound, expires_at, payload = item
        if expires_at < time.time() or not hmac.compare_digest(bound, _h(binding)):
            return None
        return payload


def _h(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()
