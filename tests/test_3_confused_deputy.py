"""Checklist 3: per-user per-client consent, exact redirect URIs, CSRF/state, anti-framing."""

from urllib.parse import parse_qs, urlsplit

import anyio
import pytest
from starlette.testclient import TestClient

from conftest import ORIGIN, RESOURCE, make_settings
from mcp_gatekeeper.app import build_app
from mcp_gatekeeper.consent.redirects import RedirectURIError, validate_registration
from mcp_gatekeeper.consent.routes import BIND_COOKIE, consent_routes
from mcp_gatekeeper.consent.store import (
    InMemoryClientRegistry, InMemoryConsentStore, InMemoryOneTimeTokenStore, RegisteredClient,
)

CB = "https://app.example.com/callback"
CB2 = "https://app.example.com/other"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
UPSTREAM = "https://github.example.com/login/oauth/authorize"


class Env:
    def __init__(self, http):
        self.settings = make_settings(consent_enabled=True, upstream_authorize_url=UPSTREAM,
                                      upstream_client_id="mcp-proxy", upstream_callback_url=f"{ORIGIN}/oauth/callback")
        self.clients = InMemoryClientRegistry({"agent-1": RegisteredClient(
            "agent-1", "Acme <b>Agent</b>", [CB, CB2], frozenset({"tickets:read"}))})
        self.consents = InMemoryConsentStore()
        self.user = "alice"
        self.completed: list[tuple] = []

        async def resolve_user(request):
            return self.user

        async def complete(request, pending, code, verifier):
            self.completed.append((pending, code, verifier))
            return "gatekeeper-code"

        routes = consent_routes(self.settings, clients=self.clients, consents=self.consents,
                                tokens=InMemoryOneTimeTokenStore(), resolve_user=resolve_user,
                                complete_authorization=complete)
        self.app = anyio.run(lambda: build_app(self.settings, http, extra_routes=routes))


@pytest.fixture
def env(http):
    return Env(http)


@pytest.fixture
def browser(env):
    with TestClient(env.app, base_url=ORIGIN, follow_redirects=False) as c:
        yield c


def second_browser(env):
    # A separate cookie jar on the same app. Not used as a context manager so the app's lifespan
    # (the MCP session manager, which may only start once) is not entered twice.
    return TestClient(env.app, base_url=ORIGIN, follow_redirects=False)


def authz(**overrides):
    q = {"client_id": "agent-1", "redirect_uri": CB, "response_type": "code", "state": "client-xyz",
         "code_challenge": CHALLENGE, "code_challenge_method": "S256", "scope": "tickets:read", "resource": RESOURCE}
    q.update(overrides)
    return {k: v for k, v in q.items() if v is not None}


def csrf_from(html: str) -> str:
    return html.split('name="csrf_token" value="')[1].split('"')[0]


def approve(browser, csrf, decision="approve", origin=ORIGIN):
    headers = {"Origin": origin} if origin else {}
    return browser.post("/consent", data={"csrf_token": csrf, "decision": decision}, headers=headers)


# --- /authorize validation: errors are shown, never redirected -------------------------------

@pytest.mark.parametrize("overrides", [
    {"client_id": "unknown"},
    {"redirect_uri": "https://evil.example.com/callback"},
    {"redirect_uri": CB + "/"},                       # trailing slash
    {"redirect_uri": CB + "?x=1"},                    # extra query
    {"redirect_uri": CB.upper()},                     # case variation
    {"redirect_uri": "https://app.example.com/callback/../evil"},
    {"redirect_uri": "https://app.example.com.evil.com/callback"},
    {"redirect_uri": None},
    {"code_challenge_method": "plain"},
    {"code_challenge": None},
    {"state": None},
    {"resource": "https://other.example.com/mcp"},    # RFC 8707
    {"scope": "tickets:read tickets:admin"},
    {"response_type": "token"},                       # implicit flow is gone in OAuth 2.1
])
def test_bad_authorize_requests_are_not_redirected(browser, overrides):
    r = browser.get("/authorize", params=authz(**overrides))
    assert r.status_code == 400 and "location" not in r.headers


# --- consent page ------------------------------------------------------------------------------

def test_first_time_shows_unframeable_consent_page(browser):
    r = browser.get("/authorize", params=authz())
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "<script" not in r.text
    assert "Acme &lt;b&gt;Agent&lt;/b&gt;" in r.text  # client-controlled name is escaped
    assert CB in r.text and "tickets:read" in r.text  # user sees where codes go and what is granted
    assert BIND_COOKIE in r.cookies or BIND_COOKIE in browser.cookies


def test_approve_stores_per_user_per_client_consent_then_skips_page(browser, env):
    csrf = csrf_from(browser.get("/authorize", params=authz()).text)
    r = approve(browser, csrf)
    assert r.status_code == 303 and r.headers["location"].startswith(UPSTREAM)
    upstream_q = parse_qs(urlsplit(r.headers["location"]).query)
    assert upstream_q["client_id"] == ["mcp-proxy"] and upstream_q["code_challenge_method"] == ["S256"]
    assert upstream_q["state"][0] != "client-xyz"  # our own state, not the client's
    assert ("alice", "agent-1") in env.consents.records

    again = browser.get("/authorize", params=authz())
    assert again.status_code == 303 and again.headers["location"].startswith(UPSTREAM)


def test_consent_is_per_user(browser, env):
    approve(browser, csrf_from(browser.get("/authorize", params=authz()).text))
    env.user = "bob"
    assert browser.get("/authorize", params=authz()).status_code == 200  # bob must consent himself


def test_consent_is_per_redirect_uri(browser):
    approve(browser, csrf_from(browser.get("/authorize", params=authz()).text))
    assert browser.get("/authorize", params=authz(redirect_uri=CB2)).status_code == 200


def test_deny_redirects_with_access_denied(browser, env):
    r = approve(browser, csrf_from(browser.get("/authorize", params=authz()).text), decision="deny")
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert r.headers["location"].startswith(CB) and q == {"error": ["access_denied"], "state": ["client-xyz"], "iss": [ORIGIN]}
    assert not env.consents.records


# --- CSRF ----------------------------------------------------------------------------------

def test_consent_post_requires_same_origin(browser):
    csrf = csrf_from(browser.get("/authorize", params=authz()).text)
    assert approve(browser, csrf, origin="https://evil.example.com").status_code == 403
    assert approve(browser, csrf, origin=None).status_code == 403


def test_csrf_token_is_single_use(browser):
    csrf = csrf_from(browser.get("/authorize", params=authz()).text)
    assert approve(browser, csrf).status_code == 303
    assert approve(browser, csrf).status_code == 403


def test_csrf_token_bound_to_browser(browser, env):
    csrf = csrf_from(browser.get("/authorize", params=authz()).text)
    attacker = second_browser(env)
    attacker.get("/authorize", params=authz())  # attacker has their own binding cookie
    assert approve(attacker, csrf).status_code == 403
    assert not env.consents.records


def test_forged_csrf_rejected(browser):
    browser.get("/authorize", params=authz())
    assert approve(browser, "forged").status_code == 403


def test_user_switch_mid_consent_rejected(browser, env):
    csrf = csrf_from(browser.get("/authorize", params=authz()).text)
    env.user = "mallory"
    assert approve(browser, csrf).status_code == 403


# --- upstream callback state -------------------------------------------------------------------

def _start(browser):
    r = approve(browser, csrf_from(browser.get("/authorize", params=authz()).text))
    return parse_qs(urlsplit(r.headers["location"]).query)["state"][0]


def test_callback_completes_once(browser, env):
    state = _start(browser)
    r = browser.get("/oauth/callback", params={"code": "upstream-code", "state": state})
    assert r.status_code == 303 and r.headers["location"].startswith(CB + "?")
    assert parse_qs(urlsplit(r.headers["location"]).query) == {
        "code": ["gatekeeper-code"], "state": ["client-xyz"], "iss": [ORIGIN]}
    pending, code, verifier = env.completed[0]
    assert pending["redirect_uri"] == CB and pending["user_id"] == "alice" and code == "upstream-code" and verifier
    assert browser.get("/oauth/callback", params={"code": "c2", "state": state}).status_code == 403  # replay


def test_callback_state_bound_to_browser(browser, env):
    state = _start(browser)
    other = second_browser(env)
    assert other.get("/oauth/callback", params={"code": "c", "state": state}).status_code == 403
    assert not env.completed


def test_callback_rejects_unknown_state(browser):
    browser.get("/authorize", params=authz())
    assert browser.get("/oauth/callback", params={"code": "c", "state": "made-up"}).status_code == 403


# --- registration-time rules -------------------------------------------------------------------

@pytest.mark.parametrize("uri", [
    "https://app.example.com/*", "https://*.example.com/cb", "http://app.example.com/cb", "javascript:alert(1)",
    "data:text/html,x", "https://app.example.com/cb#frag", "https://user:pw@app.example.com/cb", "myapp:/cb",
    "com.example.app:/cb",
])
def test_registration_rejects(uri):
    with pytest.raises(RedirectURIError):
        validate_registration(uri)


@pytest.mark.parametrize("uri", ["https://app.example.com/cb", "http://127.0.0.1:8123/cb"])
def test_registration_accepts(uri):
    assert validate_registration(uri) == uri


@pytest.mark.parametrize("uri, source", [
    ("http://127.0.0.1:8123/cb", "http://127.0.0.1:8123"),
])
def test_consent_csp_allows_redirect_back_to_native_clients(browser, env, uri, source):
    env.clients.clients["native"] = RegisteredClient("native", "Native", [uri], frozenset({"tickets:read"}))
    r = browser.get("/authorize", params=authz(client_id="native", redirect_uri=uri))
    csp = r.headers["content-security-policy"]
    assert f"form-action 'self' https: {source}" in csp and "frame-ancestors 'none'" in csp


def test_third_party_code_is_never_forwarded_to_the_client(browser, env):
    state = _start(browser)
    r = browser.get("/oauth/callback", params={"code": "gatekeeper-code", "state": state})  # hook echoes it
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["error"] == ["server_error"] and "code" not in q
