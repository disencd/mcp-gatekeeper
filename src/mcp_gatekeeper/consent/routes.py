"""OAuth-proxy authorization endpoints with a first-party consent gate.

Flow::

    MCP client --/authorize--> [validate client, exact redirect_uri, PKCE, resource]
                               [per-user per-client consent?] --no--> consent page (CSRF, unframeable)
                                         |                                   |  POST /consent
                                         +---------------yes-----------------+
                                         v
                      302 to third-party AS with *our* single-use, browser-bound state + PKCE
                                         v
    third-party AS --/oauth/callback--> [consume state] --> complete_authorization(...) hook

``complete_authorization`` is where you exchange the upstream code, store upstream tokens server-side
(never hand them to the MCP client), and return your own new authorization code. This module then
redirects to the client's validated redirect URI with ``code``, ``state`` and ``iss``.

Not included: the ``/token`` endpoint that redeems your code (it must verify PKCE against
``pending["code_challenge"]``) and authorization server metadata.
"""

from __future__ import annotations

import base64
import hashlib
import html
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode, urlsplit

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_gatekeeper.config import Settings
from mcp_gatekeeper.consent.redirects import RedirectURIError, match_exact
from mcp_gatekeeper.consent.store import (
    ClientRegistry,
    ConsentRecord,
    ConsentStore,
    OneTimeTokenStore,
    has_valid_consent,
)

log = logging.getLogger("mcp_gatekeeper.consent")
BIND_COOKIE = "__Host-mcp_bind"  # CSRF binding for the consent form
STATE_COOKIE = "__Host-mcp_state"  # set only after consent, right before leaving for the third party
_PKCE_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
UserResolver = Callable[[Request], Awaitable[str | None]]
CompleteHook = Callable[[Request, dict[str, Any], str, str], Awaitable[str]]


async def _not_implemented(request: Request, pending: dict[str, Any], code: str, verifier: str) -> str:
    raise NotImplementedError("complete_authorization hook not implemented")


def consent_routes(
    settings: Settings,
    *,
    clients: ClientRegistry,
    consents: ConsentStore,
    tokens: OneTimeTokenStore,
    resolve_user: UserResolver,
    complete_authorization: CompleteHook = _not_implemented,
    login_url: str | None = None,
) -> list[Route]:
    async def authorize(request: Request) -> Response:
        q = request.query_params
        client = await clients.get(q.get("client_id", ""))
        if client is None:
            return _error_page("unknown client")
        try:
            redirect_uri = match_exact(q.get("redirect_uri"), client.redirect_uris)
        except RedirectURIError as e:
            # Never redirect to an unvalidated URI; show the error to the user instead.
            return _error_page(str(e))

        if q.get("response_type") != "code":
            return _error_page("response_type must be 'code'")
        if q.get("code_challenge_method") != "S256" or not _PKCE_CHALLENGE.match(q.get("code_challenge", "")):
            return _error_page("PKCE with S256 is required")
        client_state = q.get("state")
        if not client_state:
            return _error_page("state is required")
        if q.get("resource") != settings.resource_server_url:  # RFC 8707
            return _error_page("resource must identify this MCP server")
        scopes = frozenset(q.get("scope", "").split())
        if not scopes or not scopes <= client.allowed_scopes or not scopes <= set(settings.scopes_supported):
            return _error_page("requested scopes are not allowed for this client")

        user_id = await resolve_user(request)
        if user_id is None:
            if login_url:
                return RedirectResponse(f"{login_url}?{urlencode({'next': str(request.url)})}", 303)
            return _error_page("login required", 401)

        pending = {
            "user_id": user_id,
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "scopes": sorted(scopes),
            "client_state": client_state,
            "code_challenge": q["code_challenge"],
        }
        binding = request.cookies.get(BIND_COOKIE) or secrets.token_urlsafe(32)

        if has_valid_consent(await consents.find(user_id, client.client_id), redirect_uri, scopes):
            return await _to_upstream(pending)
        else:
            csrf = await tokens.issue({"kind": "consent", **pending}, binding, ttl_seconds=600)
            resp = _consent_page(client.client_name, client.client_id, redirect_uri, sorted(scopes), csrf)
        _set_cookie(resp, BIND_COOKIE, binding)
        return resp

    async def consent(request: Request) -> Response:
        # Defense in depth on top of the CSRF token: browsers always send Origin on cross-site POSTs.
        if request.headers.get("origin") != settings.public_origin:
            return _error_page("cross-origin consent submission rejected", 403)
        binding = request.cookies.get(BIND_COOKIE)
        form = await request.form()
        pending = await tokens.consume(str(form.get("csrf_token", "")), binding) if binding else None
        if pending is None or pending.get("kind") != "consent":
            return _error_page("invalid or expired consent request", 403)
        if await resolve_user(request) != pending["user_id"]:
            return _error_page("user changed during consent", 403)

        if form.get("decision") != "approve":
            return _client_redirect(pending, error="access_denied")

        await consents.grant(
            ConsentRecord(
                user_id=pending["user_id"],
                client_id=pending["client_id"],
                redirect_uri=pending["redirect_uri"],
                scopes=frozenset(pending["scopes"]),
                expires_at=time.time() + settings.consent_ttl_days * 86400,
            )
        )
        return await _to_upstream({k: v for k, v in pending.items() if k != "kind"})

    def _client_redirect(pending: dict[str, Any], **params: str) -> Response:
        # RFC 9207: include ``iss`` so clients can detect mix-up attacks.
        qs = urlencode({**params, "state": pending["client_state"], "iss": settings.effective_consent_issuer})
        uri = pending["redirect_uri"]
        return RedirectResponse(f"{uri}{'&' if '?' in uri else '?'}{qs}", 303)

    async def _to_upstream(pending: dict[str, Any]) -> Response:
        binding = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        state = await tokens.issue({"kind": "upstream", "pending": pending, "verifier": verifier}, binding, 600)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        qs = urlencode(
            {
                "response_type": "code",
                "client_id": settings.upstream_client_id,
                "redirect_uri": settings.upstream_callback_url,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": " ".join(pending["scopes"]),
            }
        )
        resp = RedirectResponse(f"{settings.upstream_authorize_url}?{qs}", 303)
        _set_cookie(resp, STATE_COOKIE, binding)
        return resp

    async def callback(request: Request) -> Response:
        binding = request.cookies.get(STATE_COOKIE)
        state = request.query_params.get("state", "")
        data = await tokens.consume(state, binding) if binding and state else None
        if data is None or data.get("kind") != "upstream":
            return _error_page("invalid, expired, or replayed state", 403)
        pending = data["pending"]
        if err := request.query_params.get("error"):
            return _client_redirect(pending, error="access_denied" if err == "access_denied" else "server_error")
        code = request.query_params.get("code")
        if not code:
            return _error_page("missing code")
        try:
            own_code = await complete_authorization(request, pending, code, data["verifier"])
        except NotImplementedError as e:
            return _error_page(str(e), 501)
        except Exception:
            log.exception("complete_authorization failed")
            return _client_redirect(pending, error="server_error")
        if own_code == code:
            log.error("complete_authorization returned the third-party code; refusing to forward it")
            return _client_redirect(pending, error="server_error")
        return _client_redirect(pending, code=own_code)

    return [
        Route("/authorize", authorize, methods=["GET"]),
        Route("/consent", consent, methods=["POST"]),
        Route("/oauth/callback", callback, methods=["GET"]),
    ]


def _form_action_source(redirect_uri: str) -> str:
    """Extra CSP source so the browser can follow the redirect chain back to a native client."""
    p = urlsplit(redirect_uri)
    if p.scheme == "https":
        return ""  # already covered
    # CSP source expressions cannot express IPv6 literals.
    return "http:" if p.hostname == "::1" else f"http://{p.netloc}"


def _set_cookie(resp: Response, name: str, value: str) -> None:
    resp.set_cookie(name, value, max_age=900, path="/", secure=True, httponly=True, samesite="lax")


def _error_page(message: str, status: int = 400) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><title>Error</title><p>{html.escape(message)}</p>", status)


def _consent_page(client_name: str, client_id: str, redirect_uri: str, scopes: list[str], csrf: str) -> HTMLResponse:
    e = html.escape
    items = "".join(f"<li><code>{e(s)}</code></li>" for s in scopes)
    host = urlsplit(redirect_uri).hostname or ""
    warning = (
        "<p><strong>Warning:</strong> this sends access to a program on your own computer. "
        "Approve only if you just started this sign-in yourself.</p>"
        if host in ("localhost", "127.0.0.1", "::1") else ""
    )
    body = f"""<!doctype html><html><head><meta charset="utf-8"><title>Authorize {e(client_name)}</title></head>
<body>
<h1>Authorize <strong>{e(client_name)}</strong>?</h1>
<p>Client ID: <code>{e(client_id)}</code></p>
<p>After you approve, you will be sent to <strong>{e(host)}</strong>:<br><code>{e(redirect_uri)}</code></p>
{warning}
<p>It will be able to:</p><ul>{items}</ul>
<form method="post" action="/consent">
  <input type="hidden" name="csrf_token" value="{e(csrf)}">
  <button name="decision" value="approve">Approve</button>
  <button name="decision" value="deny">Deny</button>
</form>
</body></html>"""
    resp = HTMLResponse(body)
    # Page-specific CSP (overrides the global default): no scripts, unframeable, form posts only to us.
    # Chrome applies form-action to redirects after submission, so the upstream AS must be allowed too.
    resp.headers["content-security-policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; "
        f"form-action 'self' https: {_form_action_source(redirect_uri)}".rstrip()
    )
    return resp
