# Open dynamic client registration for the Projects MCP connector

Status: approved by Brittany for implementation (2026-12-16). Implemented in
`src/hosted_signin/dcr.rs`. It replaces the separate Muse exact-URI exception
for the Projects scope.

## 1. Current state

### Projects (crate-projects `main` @ 5c55f05)

- There is no registration route. The OAuth routes are listed at
  `src/hosted_signin.rs:1801-1808`, and the authorize error says DCR isn't
  supported (`:640-644`).
- Clients are either pinned client metadata documents (Claude, ChatGPT, Codex,
  OpenCode and Muse constants, `:90-100`) or one confidential operator client
  (`clients`, `:354`, built at `~:2032`). Nothing is ever fetched from a
  client-supplied URL. Metadata documents are pinned constants.
- `allows_redirect` (`:400-415`) compares raw strings: ChatGPT, Claude and Muse
  must match exactly. `codex_loopback` (`:430-446`) and `opencode_loopback`
  (`:450-456`) allow any port on `127.0.0.1` or `localhost`.
- `muse_client_id` (`:368-377`) returns `None` for the Projects scope, so Muse
  can't connect to Projects today.
- `authorize_problem` (`:646-651`) returns a 400 JSON error for an unknown
  client or redirect. It never redirects.
- `exchange` (`:1407-1418`) requires the same client, the exact same
  `redirect_uri` string, the same resource and an S256 verifier.
  `authorize_problem` (`:668`) accepts only `S256` with a 43-character
  challenge.
- `client_redirect` (`:416-422`) appends `iss` (RFC 9207) on the Projects
  scope. Metadata advertises `authorization_response_iss_parameter_supported`.
- Rate limits: 8 sign-in starts per minute and caps of 64 entries on pending
  logins, approvals, codes and grants (`LIMIT` and `STARTS_PER_WINDOW`,
  `:110-112`). The route body limit is 4096 bytes, and the authorize query is
  also capped at 4096 bytes.
- Connector grants: refresh tokens are sealed with `PROJECTS_MCP_KEY_B64` and
  bound to `(resource, client_id)` (`projects_connector.rs:38-41`). The session
  lives in the Worker's Durable Object store. Restarts lose in-memory state, so
  any client registry has to survive restarts, or every refresh would fail
  `invalid_client`.

### Crate Chat (crate-social `main` @ 2992412, `scripts/crate-hosted/mcp.mjs`)

- Open DCR at `/oauth/mcp/register` (`:101-112`). It accepts HTTPS, HTTP on
  `127.0.0.1`, `[::1]` and `localhost`, and private-use app schemes
  (`:36-40`). It rejects fragments and userinfo. Parsing is WHATWG, but there
  is no canonical-form check. Up to 5 URIs. `token_endpoint_auth_method` must
  be `none`. `client_name` is cut to 100 characters. Clients are stored
  without a TTL.
- Authorize matches the redirect by exact `includes` (`:124`), requires S256
  (`:134`), and binds the redirect to the code. Token checks the redirect again
  (`:242`). Consent escapes `client_name` (`:150`) but doesn't label it
  unverified.

### Atmosphere MCP (atmosphere-mcp `codex/hosted-do` @ c8ae93c, PR #7)

- `register()` (`src/hosted/oauth.js:36-42`) accepts HTTPS or loopback
  (`:130-134`, including `localhost`) with no fragment. Authorize matches
  exactly (`:48`) and requires S256 (`:57`). The redirect is bound to the code
  (`:63`) and checked at the token endpoint (`:79`).
- `do-store.js:48` has a `clients` table with `keep_until`. Grants extend it to
  their absolute deadline (`:78`, `:90-97`), and expired clients are swept
  (`:188`).

### What we reuse

Exact string binding and S256 from all three. The `keep_until` idea from
Atmosphere, generalized: Projects makes registrations stateless, so they never
need sweeping. The HTTPS and loopback acceptance set from Atmosphere. Crate
Chat's private-use schemes are not adopted.

## 2. Muse exact exception vs open DCR

| | Muse exact exception | Open DCR (HTTPS + RFC 8252 loopback) |
|---|---|---|
| Clients | Muse only; every new agent needs a code change and deploy | Any MCP client that does RFC 7591 |
| Phishing surface | None new | A third party can register a name and a redirect it controls and send a user an authorize link |
| Server state | None | None here (sealed client IDs); a registry elsewhere |
| Review cost | Tiny | URL parsing, consent and rate-limit rules (this doc) |

What contains the phishing risk: the code only reaches a registered redirect.
The user has to sign in as an agent account that is a member of the Space. The
consent screen shows "Unverified app" and the destination host. Access is
limited to the agent's assigned role. With those in place, open DCR is
acceptable, and it removes the per-client exception treadmill.

## 3. Rules (as implemented)

1. **Exact binding.** Registration stores `redirect_uris` verbatim. `/authorize`
   requires string equality with one of them, except for the loopback port
   (rule 2). `/oauth/token` requires string equality with the `/authorize`
   value (existing code).
2. **Loopback port.** Per RFC 8252 §7.3, an HTTP loopback redirect may use any
   port at request time. Scheme, host, path and query must still match
   exactly. A client may register with or without a port. Trade-off: a fixed
   port would break CLIs that pick an ephemeral port, and any local process
   could bind another port anyway. PKCE is the real defence.
3. **`localhost` is accepted, with exact host matching.** RFC 8252 §8.3
   discourages `localhost` because it can resolve to a non-loopback interface.
   Claude Code, mcp-remote and the pinned Codex and OpenCode documents use it,
   though, and refusing it would block them. A `localhost` registration only
   matches `localhost`, never `127.0.0.1` or `[::1]`, and vice versa. Only
   `127.0.0.1` exactly is accepted, not the rest of 127/8.
4. **Canonical parsing.** A URI must already equal its own WHATWG (`url` crate)
   serialization. That rejects uppercase hosts, an explicit default port
   (`:443`, `:80`), backslashes, dot segments, percent-encoded hosts and raw
   Unicode. IDNs must be sent as punycode, and the consent page shows the
   punycode form. Also rejected: any `#` (fragment), `*`, whitespace or control
   characters, userinfo, port 0, trailing-dot or empty DNS labels, single-label
   hosts, `localhost` or `*.localhost` over HTTPS, IP literals over HTTPS, HTTP
   to anything except loopback, and every other scheme. Non-default HTTPS
   ports are allowed; exact matching makes them harmless. Percent-encoded path
   bytes are kept as written and compared as strings, so `%63allback` is a
   different URI from `callback`.
5. **PKCE: S256 only** (existing check, unchanged).
6. **Consent.** Before the account card, a notice shows the `client_name` as
   escaped plain text labelled "Unverified app", and the redirect host (with
   the port, for loopback) in bold. No logos, and no client URL is rendered as
   a link.
7. **Limits.** At most 4 redirect URIs of 256 bytes each. `client_name` is at
   most 64 characters, with control characters removed. The body is at most
   4096 bytes. The sealed client_id is at most 1400 characters (it has to fit
   in the 4096-byte authorize query). `grant_types` must be a subset of
   `authorization_code` and `refresh_token`, and `response_types` must be
   `code`. Registration is limited to 5 per minute per `CF-Connecting-IP`,
   30 per minute globally, with at most 1024 tracked addresses.
8. **Storage.** None. The client_id is `dcr1.` followed by AES-256-GCM over
   `{client_name, redirect_uris, issued}`, using the connector key
   (`PROJECTS_MCP_KEY_B64`) with AAD `("projects-mcp-dcr-v1", resource)`. A
   forged, tampered or other-deployment ID is unknown. DCR is enabled exactly
   when connector refresh is (the key is configured on the Projects scope with
   account selection), so no new setting is needed.
9. **Public clients only.** Every registration gets
   `token_endpoint_auth_method: none` and no secret, whatever the client asked
   for (RFC 7591 §3.2.1). Clients that send `client_secret_*` are told `none`
   in the response.
10. **Cleanup: deferred.** With no storage, there is nothing to sweep. Grants
    keep their 30-day idle and 90-day caps.

## 4. Threats

- **Phishing via name or logo.** Logos and URLs are never stored or rendered.
  The name is escaped and labelled unverified, and the redirect host is shown.
  The remaining risk is a convincing name plus a convincing domain. The user
  still has to sign in as an agent account that belongs to the Space.
- **URL parsing differentials.** The canonical round-trip check means the
  stored string, the compared string and the string we redirect to are all
  identical and already WHATWG-canonical, so browsers parse them the same way.
  Homographs: non-ASCII is refused and punycode is shown verbatim.
- **SSRF.** No client-supplied URL is fetched. `logo_uri`, `client_uri`,
  `jwks_uri`, `software_statement` and URL-style client IDs are ignored. Only
  the existing pinned metadata documents are recognized.
- **Loopback interception.** Another local app can listen on the chosen port.
  PKCE (S256) means a stolen code is useless without the verifier.
- **Code exchange.** Codes are bound to the client, the exact redirect, the
  resource and the challenge. `iss` is added to every authorization response
  on this scope (RFC 9207) to defeat mix-up. Codes are single use and last
  60 seconds.
- **Open redirect.** Every validation failure at `/authorize` is a 400 JSON
  response, never a redirect. Redirects only go to a URI that passed the
  registered check.
- **Abuse and exhaustion.** Rate limits and size caps apply, and there is no
  per-registration storage. Existing caps of 64 on pending logins, approvals,
  codes and grants are unchanged.

## 5. Migration and rollback

- Pinned clients (Claude, ChatGPT, Codex, OpenCode), the confidential operator
  client and existing connector grants are unchanged. DCR only adds a new
  `dcr1.` client kind.
- Muse registers through `/oauth/register` with its exact callback. The
  separate Muse exact-URI PR for Projects is superseded. The weekly and rhythm
  pinned Muse document stays as it is.
- **Rollback:** revert this change and deploy. There is no runtime flag, so
  production settings stay as they are. After rollback, `dcr1.` IDs are
  unknown: `/authorize` refuses them, refresh fails with `invalid_client`, and
  issued access tokens fail at `/mcp` (the bearer check calls `knows_client`).
  In effect, those grants are revoked, and their sealed sessions simply expire.
  Rotating `PROJECTS_MCP_KEY_B64` has the same effect on DCR clients, and it
  also ends all connector refresh tokens.

## 6. Tests and deploy

- Unit tests (`dcr.rs`) cover the canonical accept and reject matrix, the
  loopback port rule and the rate limiter.
- Router end-to-end tests (`tests/projects_browser/open_dcr.rs`) run the full
  sequence: register, authorize, PDS sign-in, consent, code, token, then
  `/mcp`. They cover Muse, Claude
  (`https://claude.ai/api/mcp/auth_callback`) and ChatGPT
  (`https://chatgpt.com/connector_platform_oauth_redirect`), plus a loopback
  client on an ephemeral port. They also cover the Muse variant matrix,
  missing and plain PKCE, forged client IDs, a token redirect mismatch
  (`invalid_grant`), metadata and size caps, the per-IP and global limits, and
  the endpoint being absent without the key.
- The Worker allowlist gains `/oauth/register` (a Node test is included).
- Deploy follows the normal staged path (rehearsal first). There is no
  default-off flag: Brittany approved it as default-on, and it is gated on the
  existing connector key.

## 7. Risks and open decisions

- `localhost` is accepted (decided above). To tighten it, drop the one match
  arm in `canonical`.
- The per-IP limit trusts `CF-Connecting-IP`. The container is only reachable
  through the Worker, and the global limit bounds abuse regardless.
- Unused-registration cleanup is deferred; nothing is stored, so it isn't
  needed.
- Live acceptance needs Brittany to connect Muse, Claude and ChatGPT for real.
