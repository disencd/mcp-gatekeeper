"""Redirect URI rules: exact match at authorization time, strict shape at registration time."""

from __future__ import annotations

from urllib.parse import urlsplit

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class RedirectURIError(ValueError):
    pass


def validate_registration(uri: str) -> str:
    """Called when a client registers a redirect URI."""
    if any(c in uri for c in "*\r\n \t") or len(uri) > 2048:
        raise RedirectURIError("wildcards, whitespace and oversized URIs are not allowed")
    p = urlsplit(uri)
    if p.fragment or "#" in uri:
        raise RedirectURIError("redirect URIs must not contain a fragment")
    if p.username or p.password:
        raise RedirectURIError("redirect URIs must not contain credentials")
    scheme = p.scheme.lower()
    if scheme == "https" and p.hostname:
        return uri
    if scheme == "http" and p.hostname in _LOOPBACK:
        return uri
    # MCP authorization spec: redirect URIs MUST be localhost or https. Everything else is refused.
    raise RedirectURIError("redirect URI must be https or http loopback")


def match_exact(requested: str | None, registered: list[str]) -> str:
    """Called at /authorize. Byte-for-byte comparison: no normalization, prefix, or wildcard matching,
    because every "lenient" comparison has a history of open-redirect bypasses."""
    if not requested:
        raise RedirectURIError("redirect_uri is required")
    for r in registered:
        if requested == r:
            return r
    raise RedirectURIError("redirect_uri does not exactly match a registered URI")
