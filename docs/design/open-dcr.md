# Open dynamic client registration for the Projects MCP connector

Status: approved by Brittany for implementation (2026-12-16). Implemented in
`src/hosted_signin/dcr.rs` on top of durable connector consents (#78). It
replaces the separate Muse exact-URI exception for the Projects scope. The
rules follow Collective's merged open registration (collective-social #124,
"Open MCP dynamic client registration with safeguards"); section 8 lists the
differences. Section 1 describes `main` before #78; line numbers are from then.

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

> Retired 2026-12-18: the shared Atmosphere MCP was retired (atmosphere-mcp#21).
> Kept as prior art for the DCR choices below; Projects never depended on it.
>
> Existing private guide-pointer records (`at.agentapps.space.guide`, rkey
> `self`, in the Space authority's repo) are left untouched: nothing deletes or
> migrates them, and Projects now ignores them. A public `listRecords` that
> returns 0 does not prove there are no private pointers; their actual count
> and state were not verified. The platform has confirmed `mcp.agentapps.at`
> is detached (no custom-domain match, NXDOMAIN).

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

1. **Exact binding.** Registration keeps `redirect_uris` verbatim (they must
   already be canonical, rule 4). `/oauth/authorize` requires string equality
   with one of them, except for the loopback port (rule 2). The code is bound
   to the exact `redirect_uri` string sent to `/oauth/authorize`, and
   `/oauth/token` requires that same string again. A mismatch is
   `invalid_grant` and doesn't spend the code.
2. **Loopback port (RFC 8252 §7.3).** For a registered `http` loopback
   redirect, `/oauth/authorize` accepts the same URI with any port from 1 to
   65535, or with no port. Scheme, host, path and query must match exactly.
   A registration with a port (`http://127.0.0.1:1234/cb`) and one without
   (`http://127.0.0.1/cb`) behave the same way. The port is not free at the
   token endpoint: `/oauth/token` must repeat the exact URI, port included,
   that `/oauth/authorize` received. Port 0 and the explicit default `:80`
   are refused (`:80` is not canonical). HTTPS redirects never vary in port.
3. **Loopback hosts.** `127.0.0.1`, `[::1]` and `localhost`, as #124 allows.
   RFC 8252 §8.3 discourages `localhost`, but existing CLIs use it. Hosts
   match exactly: a `localhost` registration only matches `localhost`, never
   `127.0.0.1` or `[::1]`, and vice versa. Only `127.0.0.1` itself is
   accepted, not the rest of 127/8.
4. **Canonical syntax.** A URI must already equal its own WHATWG (`url`
   crate) serialization and be at most 512 bytes. That rejects uppercase
   hosts, an explicit default port, backslashes, dot segments,
   percent-encoded hosts and raw Unicode. Also rejected: any `#` (even an
   empty fragment), `*`, whitespace or control characters, userinfo, and every
   scheme except `https` and loopback `http`. An HTTPS host must be a public
   DNS name in lowercase letter-digit-hyphen form with at least two labels,
   no punycode (`xn--`) label, no numeric last label, no IP literal and no
   `localhost`, using the default port only. This server's own host and its
   subdomains are refused. Percent-encoded path bytes are compared as
   written, so `%63allback` is not `callback`.
5. **PKCE S256 only**, with a 43-character challenge. `plain` and missing
   challenges are refused at `/oauth/authorize`.
6. **`iss`** (RFC 9207) is added to every authorization response on this
   scope, and metadata advertises `authorization_response_iss_parameter_supported`.
7. **Errors before redirect validation never redirect.** An unknown,
   forged or tampered `client_id`, an unregistered redirect, or a PKCE
   problem is a 400 JSON response with no `Location`.
8. **Consent.** Before the account card, a DCR client gets an
   "Unverified app" heading, its self-chosen name as escaped plain text (or
   the redirect host if it gave none), and the redirect host in bold. For
   loopback the host includes the port and says "an app on this device". No
   logos, no links, and no client URL is ever fetched. Pinned clients'
   consent pages are unchanged.
9. **Consent CSP.** See section 4.
10. **Limits.** One to five redirect URIs of at most 512 bytes each.
    `client_name` loses control and invisible formatting characters (Unicode
    Cc and Cf, such as bidirectional overrides), is trimmed and cut to 80
    characters. The route body limit is 4096 bytes. The sealed client ID must
    be at most 1400 characters so it fits in the 4096-byte authorize query;
    larger registrations get `invalid_client_metadata`.
    `token_endpoint_auth_method` must be absent or `none`; `grant_types` must
    include `authorization_code` and may add `refresh_token`;
    `response_types` must be `code`. Everything else (logos, URIs, JWKS,
    software statements, scopes) is dropped.
11. **Rate limits.** Fixed one-hour windows: 10 registrations per
    `CF-Connecting-IP` and 200 for the whole container, checked before the
    body is parsed, so invalid requests count too. Over the limit is 429
    `temporarily_unavailable` with `Retry-After` set to the seconds left in the
    window. The limiter is one mutex, so concurrent requests can't overshoot.
    It lives in memory: a restart resets the window. Cloudflare sets
    `CF-Connecting-IP` at the edge and the container is only reachable through
    the Worker; requests without it share the key `unknown`.
12. **Durable or a clear error.** A DCR client always goes through the #78
    durable connector path: the code exchange creates a sealed connector
    session and returns a refresh token, or fails with 503
    `temporarily_unavailable`. If the connector key (`PROJECTS_MCP_KEY_B64`)
    is absent, `/oauth/register` returns 503 `temporarily_unavailable`
    ("Dynamic client registration is not enabled on this server."), metadata
    has no `registration_endpoint`, and any `dcr1.` ID is unknown. The token
    endpoint also refuses a DCR client whose sign-in somehow didn't take the
    connector path, so it never gets a silent access-only grant.

## 4. Consent CSP

The Projects consent page sends `form-action 'self'`. The consent POST is
answered with a 303 to the client's redirect, and Chromium and WebKit apply
`form-action` to redirects after a form submission, so a cross-origin redirect
is blocked. Pinned clients' redirect origins could be listed statically, but a
DCR client's origin is arbitrary.

The fix is per response: when the consent page is for a DCR client whose
redirect passed validation, its CSP becomes `form-action 'self' <origin>`,
where `<origin>` is the exact `scheme://host[:port]` of this request's
validated redirect (`https://claude.ai`, `http://127.0.0.1:53682`). There is
never a wildcard, and no other page's CSP changes. The origin comes from the
canonical URI, so it can't carry quotes, spaces or semicolons. Pinned clients
keep exactly `form-action 'self'` (tested). If a pinned client turns out to
need the same treatment, it's a one-line change to apply this to every
validated redirect.

## 5. Storage, cleanup and revocation

- **No storage.** The client ID is `dcr1.` followed by AES-256-GCM over
  `{client_name, redirect_uris, issued}`, sealed with the connector key and
  AAD `("projects-mcp-dcr-v1", resource)`. A forged, tampered or
  other-deployment ID doesn't decrypt and is unknown. Registrations survive
  restarts without a store.
- **No cleanup is needed for rows.** With nothing stored per registration,
  there are no stale rows to sweep and nothing grows with abuse. Unused
  registrations still expire (section 5a). #124 stores clients
  without expiry and defers pruning to a follow-up, and its 5000-client cap
  exists because it stores them; neither applies here. Connector sessions
  for DCR grants are the same #78 sessions as every other connector, with
  the same 30-day idle and 90-day caps, and the same storage cleanup.
- **Stopping a grant.** `/oauth/revoke` with the refresh token ends that
  grant (as for any connector).
- **Stopping one abusive registration.** A stateless ID can't be deleted, but
  it can only reach its own registered redirect, through a sign-in by a
  Space member's agent account, with consent showing "Unverified app" and the
  host. To cut off DCR clients without touching anything else, change the
  AAD label (`projects-mcp-dcr-v1` to `-v2`) and deploy: every `dcr1.` ID
  becomes unknown, their refreshes fail `invalid_client` and their access
  tokens stop at `/mcp`, while pinned clients and their connector grants keep
  working. Clients can register again. Rotating `PROJECTS_MCP_KEY_B64` does
  the same but also ends every connector refresh token. A per-ID denylist is
  a possible follow-up if this is ever needed.

## 5a. Unused-registration lifecycle

- The registration time (`issued`, Unix seconds) is sealed into every client
  ID and returned as `client_id_issued_at`. An ID sealed without it (before
  this change; none reached production) counts as registered at
  `LEGACY_ISSUED`, 2026-12-16T00:00:00Z.
- **Window:** `UNUSED_WINDOW` is 30 days. A registration may start new
  authorizations at `/oauth/authorize` while `now < issued + 30 days`.
- **Used:** when a DCR grant is issued, and on every refresh, Projects writes
  a small marker to the Worker's internal store
  (`/dcr-client/<sha256(client_id)>`, key `projects-dcr-client-v1:…`, the
  same Durable Object storage and key gate as #78 connector sessions). It is
  sealed with the connector key (AAD: label, resource, client ID) and holds
  only `until`, the latest connector deadline issued to that client (30 days
  idle, 90 days absolute). It only moves forward.
- **Atomic with the grant** (as crate-planner #13 does): a DCR client's
  connector grant is never written alone. The container sends the sealed
  grant and the sealed marker to the internal `PUT /connector-commit/<slot>`;
  the Worker checks the grant's `If-Match` and the marker's
  `x-dcr-marker-if-match` and writes both inside one
  `ctx.storage.transaction`, or neither. A grant conflict is 412
  `x-conflict: grant` (the caller fails, as any stale connector write does);
  a marker conflict is 412 `x-conflict: marker` and the container re-reads
  the marker and retries (three tries). Any other result, including 404 from
  a Worker that predates the route, is 503 `temporarily_unavailable` and
  nothing was written; on refresh the old refresh token is untouched and
  works on retry. There is no prewrite and no marker-only write.
- **Commit last:** a new connector's upstream session is first saved
  unpublished (no connector secret, so no refresh token, revocation or
  access can use it, and no marker). Upstream restoration and the token
  response (`prepare_access`) run against it; only then does
  `publish_connector` bind the secret and commit grant and marker. After
  that only the in-memory access token is inserted and the built response
  returned. Any earlier failure removes the staged session (if that removal
  fails too, the leftover has no secret, no marker and an expiry) and never
  touches a marker, which may belong to another live grant of the client.
- **Unknown commit outcomes:** the Worker answers 4xx only before writing
  and 503 only after its transaction rolled back, so those are definite
  failures. A transport error, a lost reply or any 5xx (which might come
  from the platform after a commit) is ambiguous, and the container
  re-reads the session:
  - published with this issuance's secret: the commit happened. Nothing is
    deleted and the prebuilt token response is returned, since it matches
    the committed grant (a 503 would strand a grant the client can never
    use, because the authorization code is already spent);
  - still the exact staged version: removed by a CAS on that version;
  - anything else, or the read fails: left alone (unusable or a live grant;
    a staged leftover has no secret, no marker and an expiry) and 503.
  No path deletes without a CAS on the staged version.
- **Refresh with an unknown outcome:** if the re-read shows the rotated
  secret, the rotation committed and the old refresh token is spent; the
  container returns the new tokens it already built. If the re-read shows
  the old secret, nothing changed and the old token works on retry. If the
  re-read itself fails, the client gets 503 and may retry the old token:
  if the rotation did commit, that retry gets 503 with `Retry-After` for
  the 60-second reuse grace, then counts as a replay, which ends the
  session (`invalid_grant`, sign in again). This is the existing replay
  rule; a client that loses both the reply and the re-read must reconnect.
- **Past the window**, `/oauth/authorize` reads the marker. If `until` is in
  the future, the client has a live grant and may start new authorizations.
  Otherwise the response is 400 `invalid_client` with "This client
  registration expired unused. Register again at /oauth/register." (RFC 7591
  clients re-register on `invalid_client`.) If the store can't be read, the
  response is 503 `temporarily_unavailable`, never a redirect.
- **Never checked:** refresh, `/mcp` and revocation don't look at
  registration age or the marker. An existing grant keeps working until its
  own connector deadline.
- **Revocation and expiry:** once every grant's deadline has passed, the
  marker no longer extends the window. Revoking one grant doesn't shorten the
  marker, because another grant of the same client may still be live; the
  marker then lapses at that grant's deadline at the latest. A client whose
  marker #82 missed (its best-effort write failed) gets it with its next
  successful refresh, which commits the marker again.
- **Deploy order:** the Worker must have `/connector-commit` before the
  container uses it. The production workflow ships both in one
  `wrangler deploy`; if a new container ever meets an old Worker, grant
  issue and refresh fail with a retryable 503 and nothing is rotated.
- **Restarts:** the marker is in Durable Object storage, so it survives
  container restarts and deploys. Markers are a few hundred bytes, one per
  client that ever got a grant, and stop mattering once `until` passes.
- Tests: `open_dcr::an_unused_registration_stops_starting_authorizations_after_the_window`,
  `a_client_with_a_live_grant_keeps_working_past_the_window_and_across_restarts`
  and `registrations_sealed_without_a_time_count_from_the_lifecycle_date`,
  all with the injectable `dcr::TEST_CLOCK_SKEW` clock.

## 5b. Client address trust chain

1. **Cloudflare edge.** `project.crate.social` is a Workers custom domain
   (`deploy/projects/wrangler.jsonc`: `routes` custom_domain, `workers_dev:
   false`, `preview_urls: false`). Cloudflare sets `CF-Connecting-IP` on
   every request it hands to the Worker, overwriting any value the client
   sent.
2. **Worker.** `withClientAddress` in `deploy/projects/projects-worker.js`
   copies the edge `CF-Connecting-IP` onto the forwarded request explicitly
   and removes it if it's missing or longer than 64 bytes. It never reads
   `X-Forwarded-For`, `True-Client-IP`, `X-Real-IP` or
   `x-collective-client-ip`.
3. **Container.** It has no public port: Cloudflare containers are reached
   only through the Durable Object's `getTcpPort` (`ProjectsContainer.fetch`),
   and the only entry into that object is this Worker's `PROJECTS` binding.
   `EXPOSE 8084` in the Dockerfile is inside that private network.
4. **Rate limiter** (`register` in `src/hosted_signin/dcr.rs`) keys on
   `CF-Connecting-IP` alone. A missing or oversized header shares the one
   `unknown` bucket, never another client header.

Tests: the Worker test "the forwarded CF-Connecting-IP is the edge value,
whatever other address headers say" and
`open_dcr::the_rate_limit_keys_only_on_cf_connecting_ip`.

## 6. Threats

- **Phishing via name or logo.** Logos and URLs are never stored or rendered.
  The name is escaped, stripped of invisible characters and labelled
  unverified, and the redirect host is shown. The remaining risk is a
  convincing name plus a convincing domain. The user still has to sign in as
  an agent account that belongs to the Space.
- **URL parsing differentials.** The canonical round-trip check means the
  stored, compared and redirected strings are identical and already
  WHATWG-canonical. Non-ASCII and punycode hosts are refused, so there are no
  homographs.
- **SSRF.** No client-supplied URL is fetched. Only the existing pinned
  metadata documents are recognized.
- **Loopback interception.** Another local app can listen on the chosen port.
  PKCE (S256) means a stolen code is useless without the verifier.
- **Code exchange.** Codes are bound to the client, the exact redirect, the
  resource and the challenge, are single use and last 60 seconds. `iss`
  defeats mix-up.
- **Open redirect.** Every validation failure at `/authorize` is a 400 JSON
  response, never a redirect.
- **Abuse and exhaustion.** Rate limits and size caps apply, and there is no
  per-registration storage. Existing caps of 64 on pending logins,
  approvals, codes and grants are unchanged.

## 7. Compatibility, rollout and rollback

- Pinned clients (Claude, ChatGPT, Codex, OpenCode, Muse weekly/rhythm), the
  confidential operator client, existing connector grants and ambient agents
  are unchanged. DCR only adds the `dcr1.` client kind. No Muse client
  metadata document is published for Projects; Muse registers through
  `/oauth/register`.
- The Worker forwards `POST /oauth/register` and logs it with the fixed
  `{event:"oauth", route:"register", method, status}` line.
- **Rollout:** the normal Deploy Projects workflow, then a public smoke test
  and a disposable DCR exchange with an authorized test account (see the PR).
- **Rollback:** revert and deploy. `/oauth/register` disappears (the Worker
  returns 404), and `dcr1.` IDs become unknown: `/authorize` refuses them,
  refresh fails `invalid_client`, and issued access tokens fail at `/mcp`
  (the bearer check calls `knows_client`). Their sealed connector sessions
  are left in storage and expire under the normal idle cap. Redeploying
  this change revives grants whose sessions haven't expired.

## 8. Differences from Collective #124

| | #124 | Projects | Why |
|---|---|---|---|
| Storage | Stored clients, no expiry, cap 5000 (503) | Sealed, stateless IDs | Nothing to cap or sweep; restarts keep registrations |
| Policy switch | `open` or `allowlist` | Open only; rollback is a revert | Brittany approved default-on, gated on the connector key |
| Rate limit header | Worker sets `x-collective-client-ip` | `CF-Connecting-IP` | Set by Cloudflare at the edge; the container is only reachable through the Worker |
| Body cap | 8192 bytes | 4096 bytes | The existing route limit; 5 × 512-byte URIs fit |
| Registration size | No overall cap | Sealed ID at most 1400 characters | It must fit the 4096-byte authorize query |
| Consent CSP | With registration on, `form-action` adds loopback wildcards (`http://127.0.0.1:*` and so on) | Only the exact validated origin, on DCR consent pages | Narrower; also covers HTTPS redirects |
| Refresh tokens | Optional | Always durable (#78), or 503 | No silent access-only grants |
| Client secret methods | Refused | Refused | Same |

Everything else matches: canonical WHATWG form, 1–5 URIs of 512 characters,
lowercase LDH public hosts with no punycode, IP literal or own host, default
HTTPS port, loopback on `127.0.0.1`, `[::1]` and `localhost` with any port at
authorize, exact matching otherwise, S256 only, 80-character names without
Cc/Cf characters, 10 per address and 200 per hour, "Unverified app" with the
host, and no client URL fetched.

## 9. Tests

- Unit tests in `dcr.rs`: the canonical accept and reject matrix, the
  loopback port rule, names and the limiter.
- Router end-to-end tests in `tests/projects_browser/open_dcr.rs`, in
  process with the fake PDS and policy store: register, authorize, PDS
  sign-in, consent (notice and CSP), token exchange (wrong redirect first),
  `/mcp` read, a restart (new broker and router over the same key and
  stores), refresh, `/mcp` again, and refresh-token binding to the
  registration. This runs for Muse-like, Claude-like, ChatGPT-like and
  loopback (varying port) clients. Also: the rejection matrix, PKCE plain or
  missing, redirect mismatch at authorize and at token, forged, tampered and
  foreign IDs, the absent-key 503 with no grant, the per-address and global
  limits under concurrent requests, and pinned clients' unchanged consent
  page, CSP and durable exchange.
- The Worker test covers forwarding and the fixed log line.
