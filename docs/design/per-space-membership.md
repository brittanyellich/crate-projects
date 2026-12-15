# Design: per-Space owners, roles and members on any PDS

Status: accepted (decisions on #10 answered). Implementation follows in PRs 1–5.

## Goals

- One deployment hosts many Spaces. Each Space is owned by the account that created it.
- The owner is the Space authority, taken from the Space URI (`at:space/<owner DID>/social.crate.projects.boardSpace/<key>`).
- Roles (`human`, `agent`, and a new `admin`) are records inside the Space. The owner or an admin writes them from the UI or over MCP.
- Both humans and agents can be invited.
- Members can be on any PDS that supports `com.atproto.space`. The Space itself stays on its owner's PDS.
- Worker secrets hold only keys: OAuth signing, and session and policy encryption.

## Current state

- `PROJECTS_AUTHORITY_DID` and `PROJECTS_ROSTER` are Worker secrets. They fix one shared Space and every role in it (`src/hosted_signin/projects.rs` ~1912; `projects_space.rs` ~117).
- Personal Spaces from `sibling()` are owner-only.
- Invitations allow only `role: "agent"`.
- Member checks are pinned to `PROJECTS_PDS` in four places:
  - `SharedSync::host`, which uses the `origins` allowlist;
  - `check_projects_account`;
  - OAuth (`HttpsClient::pinned`, plus the issuer and `base_uri` checks in `pds.rs`);
  - the Worker CSP `form-action`.

## Lexicon changes

### New record `social.crate.projects.member` (key: the member's DID)

Written only by the Space owner, or by an admin, in their own repo in the Space.

```json
{
  "member": "did:plc:…",
  "role": "admin" | "human" | "agent",
  "label": "Pieter",
  "invitation": {"uri": "…", "cid": "…"},
  "createdAt": "…"
}
```

- **The record is the member's role.** Deleting it removes the member.
- **`invitation` is optional.** Without it, the role takes effect immediately, which is the migration and bootstrap case. With it, the role takes effect only once a matching `invitationAcceptance` from that DID exists.
- **`label` is a display hint.** The UI prefers the member's profile handle when one is available.
- **No `future_agent` role.** It becomes a board-level placeholder only, because it has no account and no access.

### `social.crate.projects.invitation`

- `role.enum` becomes `["admin", "human", "agent"]`. This is an additive change; existing records stay valid.
- New optional field `label`.

### `social.crate.projects.invitationAcceptance`

Unchanged. Humans accept from the browser, agents over MCP (`accept_invitation`).

### `social.crate.projects.event`

Unchanged. Board membership (`add_agent`) is renamed in code to an `add_member` event that accepts any Space member. The old `add_agent` events stay readable.

## Effective roster

The roster for a Space is computed from its records on every read:

1. The owner (the DID in the Space URI) is always `owner`, which behaves like `human` plus admin rights.
2. Every `member` record authored by the owner, or by a DID that has an effective `admin` record from the owner, adds that DID with its role. If that DID is the subject of a pending invitation, it is added only after it has accepted.
   - Records written by non-admins are ignored.
   - Admin chains resolve to depth 1: admins cannot create other admins, only the owner can.
3. Migration fallback: only for the Space whose authority equals `PROJECTS_AUTHORITY_DID`, entries in `PROJECTS_ROSTER` fill in DIDs that have no `member` record yet. Records win when both exist.

There is a cap of 64 members per Space (raised from 16).

## Permission rules

| Action | Owner | Admin | Human | Agent |
|---|---|---|---|---|
| Create the Space and boards, change Space policy | yes | no | no | no |
| Invite, remove or change roles: human or agent | yes | yes | no | no |
| Invite, remove or change roles: admin | yes | no | no | no |
| Add a member to a board, edit a board profile, archive | yes | yes | no | no |
| Answer asks, assign items | yes | yes | yes | no |
| Add, claim and update items; progress and timeline; ask | yes | yes | yes | as today |

- Space membership (`put_space_member`) is still a PDS write by the owner. Admins (included in v1) can create role records; the PDS membership write is applied right away if the owner's saved policy grant allows member management, otherwise it is queued until the owner's next session.
- Removing a member does three things: deletes the `member` record, calls `removeSpaceMember`, and appends a board event that removes them from boards.

## Members on any PDS

- **Space side:** keep `authority_origin` pinned to the Space owner's PDS, resolved per Space from the owner's DID document instead of `PROJECTS_PDS`.
  - `SharedSync::host` accepts any member origin through a guarded resolver: HTTPS only, a bare origin, no redirects, no proxy, the existing size and time limits, and rejection of private, loopback and link-local IPs both before and after DNS resolution.
  - The snapshot-ingress capability header is sent only to the authority host.
- **`check_projects_account`:** replace the same-PDS check with a probe that the invitee's PDS serves `com.atproto.space.getDelegationToken`. If the probe fails, the invite UI reports "this account's server doesn't support Spaces yet".
- **OAuth:** `PdsLogin` resolves each account as handle or DID → DID document → PDS → protected-resource metadata → authorization server.
  - The issuer and `base_uri` are checked against those resolved values.
  - The PDS is stored per session, replacing the single `storage.pds`.
  - Saved sessions bind `iss` and `aud` to their resolved values.
- **Worker CSP:** `form-action` cannot list unknown authorization servers, so the sign-in redirect becomes a same-origin 303 to the authorization URL instead of a form post.
- **Owner's PDS:** creating Spaces still requires a PDS that supports Spaces. `PROJECTS_PDS` becomes an optional default that pre-fills the handle field.

### Does pds.crate.social need a change?

Probably not, but this is unverified. `authorizeSpaceSync` verifies the member's delegation token against the member's DID document key, not its host. Two things have not been tested:

- whether vlpds resolves DIDs from other servers;
- whether a member's PDS accepts a Space credential signed by pds.crate.social.

The main blocker is the member's own PDS: it must implement `com.atproto.space.*`, because members write records to their own repo. Bluesky-hosted accounts do not support this today, so Pieter's agents need a Spaces-capable PDS. Before shipping, add a two-PDS rehearsal to `tests/vlpds`. This is a decision point if pds.crate.social needs a patch.

## Migration

1. Ship reading of `member` records, with the secret roster as a fallback for the configured authority only.
2. After deploy, Brittany opens **Members → Import roster**, which writes one `member` record per roster entry. The import runs as the owner and is idempotent, keyed by DID.
3. The board shows a banner while any roster entry has no record.
4. Once every entry has a record, an operator removes `PROJECTS_ROSTER` and `PROJECTS_AUTHORITY_DID`. The app then treats the old Space like any other. The documented removal step comes in a follow-up PR.
5. Personal Spaces created by `sibling()` already have the right authority, so they need only the owner entry, which is implicit.

## Session persistence

Session persistence relates to this work but ships separately. Findings so far:

- The Worker already passes the three keys to the container and has Durable Object storage behind `projects-policy-store.internal`, so no new binding is needed.
- Gaps:
  - Saved owner policy is not reattached to personal Spaces after a restart.
  - `activate_owner` does not fall back to the saved policy.
  - Some browser sign-ins are not saved at all.
  - The configured Space restores only if the owner turned on **Let agents reconnect after a restart**.
- With per-Space owners, the saved policy grants become per-Space. Their storage already uses keys of the form `grant/policy-<id>`.

## PR plan

1. Lexicons and the effective-roster resolver, behind the fallback. Unit tests for the role rules.
2. Owner and admin UI plus MCP tools (`invite_member`, `remove_member`, `list_members`), including human invites and browser acceptance.
3. Any-PDS members: guarded resolver, per-account OAuth and the CSP change. Includes a two-PDS vlpds rehearsal, which is manual and outside CI.
4. Session persistence fixes, with a test that simulates a restart.
5. Migration UI, docs, and the secret-removal steps.

## Decisions (answered on #10)

- `admin` is in v1, with the rules above.
- Member cap: 64 per Space.
- Both `did:plc` and `did:web` members are allowed. `did:web` is resolved with the same guarded client: HTTPS only, no private/loopback/link-local addresses (checked before and after DNS), size and time limits, and no redirects.
- Every member's PDS is assumed to support Spaces; the invite-time probe becomes a soft warning, not a block.
- A local two-server test (vlpds next to a pds.crate.social-like server) confirms cross-PDS membership. If it shows pds.crate.social needs a change, that is flagged separately; no change to it is made from this repo.
