"""Configuration. Every security-relevant knob lives here and defaults to the safe value.

All settings load from environment variables prefixed with ``MCP_`` (see ``.env.example``).
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, HttpUrl, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Symmetric and "none" algorithms are never acceptable for a resource server that verifies
# tokens with a *public* JWKS: allowing HS256 enables the classic key-confusion attack.
_FORBIDDEN_ALGS = {"none", "HS256", "HS384", "HS512"}
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _require_https(url: str, field: str) -> str:
    parts = urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOOPBACK):
        return url
    raise ValueError(f"{field} must use https (http is only allowed for loopback dev): {url}")


class Downstream(BaseModel):
    """A downstream API that tools may call. Tools can only reach APIs registered here."""

    base_url: HttpUrl
    audience: str
    """The audience/resource the exchanged token is minted for (RFC 8693 ``audience``/RFC 8707 ``resource``)."""
    allowed_scopes: frozenset[str]
    """Ceiling on what this server may ever request for this API. Least privilege lives here."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MCP_", env_file=".env", env_nested_delimiter="__", extra="ignore")

    # --- Resource server identity (RFC 9728 / RFC 8707) -------------------------------------
    resource_server_url: str = Field(description="Canonical URL of this MCP endpoint, e.g. https://mcp.example.com/mcp")
    issuer_url: str = Field(description="OAuth 2.1 authorization server issuer")
    jwks_url: str = Field(description="JWKS endpoint of the authorization server")
    scopes_supported: list[str] = ["tickets:read"]

    # --- Inbound token validation -----------------------------------------------------------
    allowed_algorithms: list[str] = ["RS256", "ES256", "PS256", "EdDSA"]
    clock_skew_seconds: int = 30
    max_token_lifetime_seconds: int = 3600
    """Reject access tokens whose ``exp - iat`` exceeds this. Enforces *short-lived* tokens even if the AS misbehaves."""
    reject_multi_audience_tokens: bool = True
    """A token valid for several resources can be replayed by any of them against the others."""
    require_at_jwt_typ: bool = False
    """Require the RFC 9068 ``typ: at+jwt`` header. Enable if your IdP sets it (prevents ID-token-as-access-token)."""
    jwks_min_refresh_seconds: int = 60

    # --- Downstream token exchange (RFC 8693) -- never pass the inbound token through --------
    token_exchange_url: str | None = None
    token_exchange_client_id: str | None = None
    token_exchange_client_secret: str | None = None
    downstream_token_max_ttl_seconds: int = 300
    downstreams: dict[str, Downstream] = {}

    # --- Tool surface ----------------------------------------------------------------------
    tool_pinning: Literal["enforce", "warn", "off"] = "enforce"
    tool_manifest_path: str = "tool-manifest.lock.json"
    max_tool_argument_bytes: int = 64 * 1024
    max_tool_output_bytes: int = 256 * 1024
    tool_rate_limit_per_minute: int = Field(default=60, ge=1)
    """Per user, per replica."""
    http_rate_limit_per_minute: int = Field(default=600, ge=1)
    """All HTTP requests per client IP, checked before authentication."""
    injection_detection: Literal["off", "log", "block"] = "log"
    """Keyword heuristic on tool output. Easy to bypass: a tripwire, not a defense."""
    scope_implications: dict[str, list[str]] = {}
    """Broader scope -> scopes it implies, e.g. {"tickets:write": ["tickets:read"]}."""

    # --- Transport -------------------------------------------------------------------------
    allowed_hosts: list[str] | None = None
    """Host header allowlist (DNS-rebinding protection). Defaults to the host of ``resource_server_url``."""
    allowed_origins: list[str] = []

    # --- OAuth proxy consent (only needed if this server brokers a third-party AS) -----------
    consent_enabled: bool = False
    upstream_authorize_url: str | None = None
    upstream_client_id: str | None = None
    upstream_callback_url: str | None = None
    consent_ttl_days: int = 90
    consent_issuer_url: str | None = None
    """The ``iss`` this server sends to MCP clients. Defaults to this server's origin."""

    @field_validator("resource_server_url", "issuer_url", "jwks_url", "token_exchange_url", "upstream_authorize_url", "consent_issuer_url")
    @classmethod
    def _https_only(cls, v: str | None, info) -> str | None:
        return None if v is None else _require_https(v, info.field_name)

    @field_validator("scopes_supported")
    @classmethod
    def _narrow_scopes(cls, v: list[str]) -> list[str]:
        bad = [s for s in v if "*" in s or s in ("all", "full-access", "offline_access")]
        if bad:
            raise ValueError(f"wildcard, omnibus and offline_access scopes must not be advertised: {bad}")
        return v

    @field_validator("allowed_algorithms")
    @classmethod
    def _asymmetric_only(cls, v: list[str]) -> list[str]:
        bad = _FORBIDDEN_ALGS.intersection(v)
        if bad:
            raise ValueError(f"forbidden JWT algorithms: {sorted(bad)}")
        return v

    @model_validator(mode="after")
    def _consistency(self) -> "Settings":
        if self.downstreams and not (self.token_exchange_url and self.token_exchange_client_id):
            raise ValueError("downstreams require token_exchange_url and token_exchange_client_id")
        if self.consent_enabled and not (
            self.upstream_authorize_url and self.upstream_client_id and self.upstream_callback_url
        ):
            raise ValueError("consent_enabled requires upstream_authorize_url, upstream_client_id, upstream_callback_url")
        return self

    @property
    def effective_allowed_hosts(self) -> list[str]:
        if self.allowed_hosts is not None:
            return self.allowed_hosts
        return [urlsplit(self.resource_server_url).netloc]

    @property
    def effective_consent_issuer(self) -> str:
        return self.consent_issuer_url or self.public_origin

    @property
    def public_origin(self) -> str:
        p = urlsplit(self.resource_server_url)
        return f"{p.scheme}://{p.netloc}"
