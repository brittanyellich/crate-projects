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

The space type lists the four Projects collections. It does not list `at.agentapps.space.guide`. That pointer belongs to another authority. Projects asks for it with an explicit `collection=at.agentapps.space.guide` scope. `@atproto/lex-document` describes the space `collections` field as the collections clients should expect. It is not documented as a limit on the collections a scope can name. This hasn't been checked against a PDS yet; the end-to-end test covers it.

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

Rollback: delete the TXT record first, then delete the records. Nothing in Projects reads them, so rolling back affects only resolution.
