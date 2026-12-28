# mcp-gatekeeper

A Python MCP server template (official `mcp` SDK v2, Streamable HTTP) that treats the server as a
privileged microservice: deny-by-default tools, audience-bound tokens, no token passthrough, and
confused-deputy defenses. One test file per checklist section.

```bash
uv venv && uv pip install -e ".[dev]"
pytest                                   # run the security test suite
cp .env.example .env                     # point at your IdP
python -m mcp_gatekeeper.pinning --update    # after changing tools: regenerate + review the lockfile
python -m mcp_gatekeeper                     # serve on 127.0.0.1:8000/mcp
```

## Architecture

```mermaid
flowchart TB
    agent["AI agent / MCP client"]
    idp["Authorization server<br/>(your identity provider)"]
    api["Downstream API<br/>(tickets)"]

    subgraph server["mcp-gatekeeper"]
        direction TB
        headers["Security headers<br/>http_security.py"]
        auth["1. Token check: signature, audience, lifetime<br/>auth.py"]
        host["2. Host and Origin check<br/>MCP SDK transport"]
        gate["3. Tool gate: scopes, rate limit, arguments,<br/>output cleaning, audit log<br/>step_up.py, server.py"]
        tool["4. Tool code<br/>tools/tickets.py"]
        broker["5. Token exchange, no passthrough<br/>downstream.py"]
        pin["Startup only: tool pinning<br/>pinning.py + tool-manifest.lock.json"]
        headers --> auth --> host --> gate --> tool --> broker
        pin -. "refuses to start on drift" .-> gate
    end

    agent -- "get token for this server" --> idp
    agent -- "request + Bearer token" --> headers
    auth -. "fetch public keys" .-> idp
    broker -- "swap user token (RFC 8693)" --> idp
    broker -- "narrow, short-lived token" --> api
```

The optional OAuth proxy flow (`consent/`), used only when this server signs users in to a
third-party service under its own client ID:

```mermaid
sequenceDiagram
    participant C as MCP client
    participant B as User's browser
    participant S as mcp-gatekeeper
    participant T as Third-party auth server
    C->>B: open /authorize
    B->>S: GET /authorize
    S->>S: check client, exact redirect URI, PKCE, resource, scopes
    opt no stored consent for this user and client
        S->>B: consent page (CSRF token, cannot be framed)
        B->>S: POST /consent (approve)
    end
    S->>B: redirect with single-use state and PKCE
    B->>T: user signs in
    T->>B: redirect with code
    B->>S: GET /oauth/callback
    S->>S: consume state, then run complete_authorization (you write this)
    S->>B: redirect to client with own code, state and iss
```

## Why this is needed

An MCP server is called by an AI agent, and text the agent reads can steer what it does next.

**Without these controls**, one planted instruction can become a data leak:

```mermaid
flowchart TB
    a["Attacker hides instructions<br/>in a support ticket"] --> b["Agent reads it<br/>and is tricked"]
    b --> c["Calls a powerful tool<br/>no per-tool scopes"]
    c --> d["Server forwards the user's<br/>broad token downstream"]
    d --> e["Data is changed<br/>or leaked"]
    classDef bad fill:#fde2e2,stroke:#c0392b,color:#000
    class a,b,c,d,e bad
```

**With them**, the agent can still be tricked, but what it can reach is limited:

```mermaid
flowchart TB
    a["Attacker hides instructions<br/>in a support ticket"] --> b["Agent reads it<br/>and is tricked"]
    b --> c{"Does the user's token have<br/>the tool's scope?"}
    c -- no --> x["Denied and logged"]
    c -- yes --> d{"Arguments match<br/>the schema?"}
    d -- no --> x
    d -- yes --> e["Downstream gets only a narrow,<br/>short-lived token"]
    e --> f["Damage limited to<br/>what that tool can do"]
    classDef bad fill:#fde2e2,stroke:#c0392b,color:#000
    classDef good fill:#e2f4e2,stroke:#27ae60,color:#000
    class a,b bad
    class x,e,f good
```

This limits the damage from prompt injection; it does not prevent it. A tricked agent can still
use any tool the user is allowed to use, so grant scopes sparingly.

| Risk | Control |
|---|---|
| A token for another app is replayed here | Audience binding |
| A downstream API receives a reusable user token | Token exchange |
| A malicious client reuses your earlier third-party approval | Per-client consent, exact redirect URIs |
| A tool description is changed to add instructions | Tool pinning |

## Checklist → code

| Requirement | Where | Notes |
|---|---|---|
| **1. OAuth 2.1 + RFC 9728 metadata** | `app.py` (SDK `AuthSettings`) | Serves `/.well-known/oauth-protected-resource/mcp`; 401s carry `WWW-Authenticate: Bearer resource_metadata=...` |
| **1. RFC 8707 audience binding** | `auth.py` | `aud` must equal `MCP_RESOURCE_SERVER_URL`; multi-audience tokens rejected; SDK `validate_token_resource` re-checks |
| JWT hygiene | `auth.py`, `config.py` | Asymmetric algs only (HS*/`none` refused at config load), required `iss/aud/exp/iat/sub/client_id`, max lifetime, rate-limited JWKS refetch |
| **2. No token passthrough** | `downstream.py` | RFC 8693 exchange per downstream + scope set; rejects AS over-grants and echoed tokens; tripwire if inbound token ever reaches an API |
| Narrow + short-lived downstream tokens | `downstream.py` | TTL capped (default 300s) and never outlives the inbound token; cache keyed by principal |
| SSRF / token leakage | `downstream.py` | Only registered base URLs, path traversal blocked, redirects not followed |
| **3. Per-user per-client consent** | `consent/` | Consent bound to (user, client, redirect URI, scopes); new scope or URI → re-consent |
| **3. Exact redirect URIs** | `consent/redirects.py` | Byte-exact match; only https or loopback http; wildcards and fragments refused |
| **3. CSRF / state** | `consent/store.py`, `routes.py` | Single-use, expiring, bound to a `__Host-` cookie; Origin check on POST; PKCE S256 required |
| **3. Clickjacking** | `http_security.py` | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` on every response |
| **4. Least privilege per tool** | `server.py` | `@secure_tool(scopes=...)` required (bare `@tool` raises); scopes checked on every call; `tools/list` filtered to what the caller may use |
| **4. Strict schemas** | `server.py` | Unknown args rejected (the SDK accepts them by default), `additionalProperties: false` advertised, size cap |
| **4. Pinned tool definitions** | `pinning.py`, `tool-manifest.lock.json` | Server refuses to start if any tool name/description/schema drifts; flags hidden Unicode (zero-width, bidi, tag chars) |
| Session hijacking | `app.py` | Stateless HTTP: no session IDs; each request authenticated independently. DNS-rebinding Host allowlist |
| Audit | `server.py` | JSON log line per allowed/denied call (sub, client, tool, arg *names* only) |

## MCP specification coverage (revision 2026-07-28)

Checked against the [security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
and the authorization, Streamable HTTP and tools pages.

| Spec requirement | Where |
|---|---|
| Rate limit tool calls | `limits.py`: per user, per replica (`MCP_TOOL_RATE_LIMIT_PER_MINUTE`) |
| Sanitize tool outputs | `sanitize.py`: strips invisible and control characters; output size cap |
| 403 `insufficient_scope` with the needed scopes | `step_up.py` |
| No wildcard, omnibus or `offline_access` scopes | `config.py` |
| Redirect URIs are https or localhost | `consent/redirects.py` |
| State cookie set only after consent | `consent/routes.py` |
| `iss` on authorization responses; localhost warning | `consent/routes.py` |
| `Origin` validation, header/body match | MCP SDK, covered by the Origin test |

Also implemented:

| Protection | Where | Notes |
|---|---|---|
| Scope hierarchies | `auth.py` | `MCP_SCOPE_IMPLICATIONS={"tickets:admin": ["tickets:read"]}` |
| User-bound state handles | `handles.py` | Use `HandleStore` in any tool that returns an ID a later call reuses |
| Request rate limit, including unauthenticated | `limits.py` | Per client IP. Behind a load balancer set `FORWARDED_ALLOW_IPS` |
| `iss` on consent-flow redirects | `consent/routes.py` | On success and error |
| Injection tripwire | `sanitize.py` | `MCP_INJECTION_DETECTION=log` (default), `block` or `off` |

Limits:

- **The injection tripwire is not a defense.** It matches a few English phrasings and is easy to bypass.
  Least-privilege scopes are what limit the damage.
- **`consent/` is not a complete authorization server.** It has no `/token` endpoint, client registration
  endpoint or authorization server metadata, and the protected resource metadata still points at
  `MCP_ISSUER_URL`. You must add these to run the proxy flow end to end.
- **Stores and rate limits are per process.** Share them across replicas.
- **Client-side requirements** (confirmation prompts, PKCE, SSRF during discovery, local sandboxing) are
  the MCP client's job.

## Adding a tool

```python
@server.secure_tool(scopes=["tickets:write"], read_only=False, title="Comment on ticket")
async def comment(ticket_id: TicketId, body: Annotated[str, Field(max_length=4000)]) -> str:
    r = await api().request(current_principal(), "tickets", "POST", f"/tickets/{ticket_id}/comments",
                            scopes={"tickets.write"}, json={"body": body})
```

Then add `tickets.write` to that downstream's `allowed_scopes`, add `tickets:write` to
`MCP_SCOPES_SUPPORTED`, run `python -m mcp_gatekeeper.pinning --update`, and review the lockfile diff.
Each step is a deliberate, reviewable widening of privilege.

## What your authorization server must do

Some checklist items are properties of the AS, not the resource server. Configure your IdP to:

- issue tokens bound to the `resource` parameter (RFC 8707) — the `aud` check here relies on it
- support RFC 8693 token exchange for the downstream audiences (Okta, Entra OBO, Keycloak, Auth0 all have a variant)
- issue short-lived access tokens and **rotate refresh tokens for public clients** (this server never sees refresh tokens; `max_token_lifetime_seconds` rejects long-lived access tokens as a backstop)

## Before production

- **Stores**: `consent/store.py` ships in-memory implementations. Back the Protocols with Redis/Postgres for multiple replicas.
- **OAuth proxy only**: `consent/` is needed only if this server uses its own client ID at a third-party AS. Implement `complete_authorization` (exchange upstream code, keep upstream tokens server-side, return your own new code) and `resolve_user` (your SSO session), then pass `consent_routes(...)` as `extra_routes` to `build_app`.
- **Opaque tokens**: add an RFC 7662 introspection verifier alongside `JWTTokenVerifier` if your IdP doesn't issue JWTs.
- **TLS termination** belongs at your gateway, as does any rate limit shared across replicas.
- **CI**: `tests/test_4_tool_hardening.py::test_committed_manifest_matches_code` fails if tools change without a lockfile update.

## License

[MIT](LICENSE)
