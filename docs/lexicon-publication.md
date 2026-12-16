# Publishing the Projects lexicons

Status: proposal, not applied.

The Projects NSIDs share the authority domain `projects.crate.social`. A resolver looks up `TXT _lexicon.projects.crate.social`, reads `did=<DID>`, and fetches `com.atproto.lexicon.schema/<NSID>` from that DID's repo. Today the TXT record does not exist and no Projects schema record is published, so `social.crate.projects.boardSpace` cannot be resolved.

## Publisher

Publish from the `crate.social` account (PDS `https://pds.crate.social`). It already publishes `social.crate.catalog.*` behind `_lexicon.catalog.crate.social`, so Crate product lexicons stay with one account and match an existing pattern. The other candidate, `brittanyellich.com`, is a personal account that publishes `chat.atagents.*`, `at.ellich.*` and `at.agentapps.listing`.

The publisher does not have to be the Space authority. Space URIs name their own authority; the lexicon publisher only declares the schema.

## Records

Create one `com.atproto.lexicon.schema` record per file in `lexicons/` named `social.crate.projects.*.json`, in the `crate.social` repo. Use the NSID as the rkey. The record body is the file's JSON with `"$type": "com.atproto.lexicon.schema"` added:

| rkey | Source |
| --- | --- |
| `social.crate.projects.boardSpace` | `lexicons/social.crate.projects.boardSpace.json` |
| `social.crate.projects.event` | `lexicons/social.crate.projects.event.json` |
| `social.crate.projects.member` | `lexicons/social.crate.projects.member.json` |
| `social.crate.projects.invitation` | `lexicons/social.crate.projects.invitation.json` |
| `social.crate.projects.invitationAcceptance` | `lexicons/social.crate.projects.invitationAcceptance.json` |
| `social.crate.projects.craft` | `lexicons/social.crate.projects.craft.json` |

Write with `com.atproto.repo.putRecord` (`repo` is the crate.social DID, `collection` is `com.atproto.lexicon.schema`, `rkey` is the NSID, `validate` is false), so a retry is idempotent.

The space type lists the four Projects collections. It does not list `at.agentapps.space.guide`, which belongs to another authority.

## Why the declaration matters during sign-in

The reference authorization server (`@atproto/oauth-provider` 0.30.0) resolves space declarations while it builds the consent page. If that fails, it returns `invalid_scope` with "Unable to retrieve space declarations" (`dist/oauth-provider.js:435-440`). Another app's sign-in on the same PDS has failed with this exact error, so we know the production PDS resolves declarations during authorization. That other app has its own NSID, and publishing Projects' NSIDs doesn't change its result.

In the reference code, a missing declaration only fails a scope that names no `collection=` (`dist/lexicon/lexicon-manager.js:19-26` and `:126-142`). For those scopes the declaration supplies the collections; for scopes that name collections it's used only for display, and a failed lookup is ignored. Without a published declaration, these Projects scopes would fail:

- `policy_scope_for()`: `…&action=read_self`
- `setup_scope()` and `personal_scope(true)`: `…&action=read_self&manage=create`

`scope()`, `agent_scope_for()`, `members_scope_for()` and `member_scope()` all name collections, so the reference code would accept them even without a declaration. Token issuance also needs the declaration only for scopes that name no collections (`dist/lexicon/lexicon-manager.js:45-71`).

The production PDS reports version `1.3.0+f6c464ee`, and these files may not match it. **What production does is unverified.**

## Guide pointer scope

#60 asks the owner for a one-time scope (`guide_scope_for`, `src/hosted_signin/projects_space.rs:617-622` on `feat/action-api`):

```
space:social.crate.projects.boardSpace?authority=<owner DID>&skey=<key>&action=create&action=delete&collection=at.agentapps.space.guide
```

`SpacePermission.fromString` in `@atproto/oauth-scopes` 0.6.0 accepts it, with `collection=["at.agentapps.space.guide"]`. It allows a create of that collection and denies a create of `social.crate.projects.event`.

The reference code doesn't compare the collections a scope requests with the declaration's `collections`:
- When matching a request, it checks only the collections in the grant itself (`@atproto/oauth-scopes` `dist/scopes/space-permission.js:42-71`).
- The declaration's collections are used only to fill in scopes that name none (`@atproto/oauth-provider` `dist/lexicon/lexicon-manager.js:65-69`).
- `@atproto/pds` 0.7.1 doesn't read declaration collections on writes.

So the guide pointer can stay off the list. **Unverified in production.** If production turns out to reject it, add `at.agentapps.space.guide` to `collections`.

## DNS

Zone `crate.social` (Cloudflare nameservers `aldo` and `bailey`):

```
_lexicon.projects.crate.social. 60 IN TXT "did=did:plc:z3gqvrsh4rlww5h4yht7sxhf"
```

Use TTL 60 to match `_lexicon.catalog.crate.social`. If DNS uses Cloudflare proxying, leave it off; TXT records are DNS-only.

## Order

1. Put the six records. Check each one with `getRecord`.
2. Add the TXT record.
3. Verify:

```sh
dig +short TXT _lexicon.projects.crate.social @1.1.1.1
dig +short TXT _lexicon.projects.crate.social @8.8.8.8
node resolve.mjs social.crate.projects.boardSpace   # @atproto/lexicon-resolver resolveLexicon
```

## Acceptance test (authorized operator, later)

Use the same Projects owner account on `pds.crate.social`, the same client, and the exact `scope()` string:

```
space:social.crate.projects.boardSpace?authority=<owner DID>&skey=projects&action=read&action=read_self&action=create&action=delete&collection=social.crate.projects.event&collection=social.crate.projects.member space:social.crate.projects.boardSpace?authority=*&skey=*&action=read&action=read_self&action=create&collection=social.crate.projects.event&collection=social.crate.projects.invitationAcceptance
```

Run it before publication and again after. Each run goes PAR → authorize → consent → callback → token. Then write one record per collection and read each back with `getRecord`. Repeat with `policy_scope_for()`.

Expected:
- **Before:** probably `invalid_scope` / "Unable to retrieve space declarations". The reference code predicts that failure for `policy_scope_for()`, but may accept `scope()`, which names collections.
- **After:** the consent screen shows the "Crate Projects board" title, the token is issued, and the writes and reads succeed.

Rollback: delete the TXT record first, then delete the records. Nothing in Projects reads them, so rolling back affects only resolution.
