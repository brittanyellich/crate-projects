# Design: trusting lease times on hosted boards

Status: proposal for decision. No code. Replaces the time rules held in #57. The skip-and-count fix ships separately and keeps today's clock.

## Problem

A hosted board is rebuilt by replaying `social.crate.projects.event` records from every member's repo. Members can write those records directly, without going through Projects. Leases (`claim`, `heartbeat`) expire against the event's `at`, which the writer chooses. Today a member can:

- **postdate** a claim or heartbeat, to hold an item longer or to block other agents;
- **backdate** an event, to make a lease look expired or to change which claim wins.

Guide-craft edits have the same weakness. Replay checks them against today's admins, so an admin demoted later loses their earlier edits, and a fix keyed on a writer-chosen time lets a demoted admin backdate new edits.

## What a fix must guarantee

1. **Trusted time:** lease and authorization decisions use a time the writer can't choose.
2. **Prefix stability:** the outcome of the event at revision n depends only on what was known when n was accepted. A later or rejected row, a new repo head, or the replay time can't change accepted history.
3. **Legacy safety:** existing boards replay exactly as today until they cut over, deterministically.
4. **Fails safe:** if the signer or store is down, Projects refuses or defers. It never accepts an untrusted time.
5. **Shared MCP fit:** the agreed action API (atmosphere-mcp contract 9f8e29b, agent-app-kit design §8) keeps working. Write proposals return records, Projects persists nothing in the Space, and the shared MCP writes the records into the agent's repo.

Rejected already (#57, 538fc59 and 2a8617b):

- **Repo head `rev`:** it changes with every later commit, and a self-hosted PDS chooses it.
- **Replay time:** it changes between replays.
- **The next revision's `at`:** it's writer-chosen, and a new successor row rewrites the bound for n.

None of these is stable.

## Option A: Projects-signed receipts

Projects signs `{kid, at, prev, space, repo, rkey, eventHash}` on its validated write paths (web, `/mcp`, action-API proposals) and puts the receipt in the event value. Replay verifies the receipt and uses `receipt.at` as the time.

- **Trusted time:** yes, for events Projects signed. Raw events can't create or extend a lease once the board cuts over.
- **Prefix stability, the flaw:** several repos can hold a candidate for `<board>-<n>`. Two agents with proposals for the same revision is normal, not an attack.
  - **Look-ahead tie-break:** "prefer the candidate the n+1 event names as `prev`" (rule 4(a) in my refined draft) looks ahead to n+1, so it contradicts prefix stability at n.
  - **Lowest-key tie-break:** "lowest (receipt.at, DID, hash)" alone is prefix-local, but the candidate set at n can still grow. Any validly signed proposal written late, because the shared MCP's `notAfter` isn't enforceable on replay, can displace the accepted event at n and orphan everything after it.
  - **The fix, and its cost:** making this stable needs Projects to issue at most one receipt per (board, revision), which needs durable issuer state. That's Option C's store, plus a key.
- **Demotion:** a proposal signed while someone was an admin stays valid until its `prev` goes stale. Closing that needs a roster event written to every board in the Space on demotion.
  - **Not atomic:** the member-record change and N board writes can partly fail, leaving some boards that still accept the old proposal. That's a failure-mode tradeoff. It needs retries and an "incomplete demotion" state, and it isn't a settled requirement.
- **Secret and key lifecycle:**
  - **Signing key:** a new Ed25519 signing secret, a settings change.
  - **Verifying keys:** kept forever, because retiring one would rewrite history.
  - **Rotation:** add the new key and mark the old one retired.
  - **Compromise:** needs a per-board revision cutoff captured at the moment it's marked, which is an incident action that changes history above the cutoff.
  - **Publishing:** the public key goes in `did.json` only if third parties must verify.
- **Legacy cutover:** per board, at the lowest revision whose accepted event has a valid receipt. Missing receipts are legacy below the cutover and skipped above it. Invalid receipts are always skipped.
- **Availability:** signer down means no receipts, so writes fail or fall back to legacy. Falling back above cutover means skipped events, so in practice writes must fail.
- **Action API:** the event value gains `receipt`, and the shared MCP writes it unchanged. No contract change is needed, but every proposal depends on the key.

## Option B: Projects-server-only lease writes

Lease state (who holds an item, until when) stops being derived from records. Projects keeps it as server state, set only by its own validated `claim` and `heartbeat` paths using server time. Records keep the claim as history (who claimed, which revision), but replay ignores `at` for lease purposes.

- **Trusted time:** yes. Only Projects' clock sets leases.
- **Prefix stability:** board history (items, status, crafts) stays a function of records. Leases sit outside replay, so they can't destabilise it.
- **Lease state storage:**
  - **In memory:** leases reset on restart. Since leases are 30-minute soft locks, the reset is a few minutes of possible double work. That's acceptable for a soft lock but visible.
  - **Durable:** this becomes Option C's store, limited to leases.
- **Demotion and authorization:** not solved. Guide-edit authorization still needs trusted ordering, so B covers leases only.
- **Secret and key lifecycle:** none.
- **Legacy cutover:** at deploy, every current lease becomes "held until restart time plus the lease length", then normal. There's no per-board logic.
- **Availability:** Projects down means nobody can claim. That's the same as today for Projects users.
- **Action API, the conflict:** `claim` and `heartbeat` stop being pure proposals. Projects must record the lease when it returns the proposal, before the shared MCP writes the record, which breaks "Projects persists nothing". If the write never lands, the lease is held with no record behind it.
  - **Workaround:** a pending lease that expires at `notAfter` unless the record is observed.
  - **Cost:** this needs a contract amendment with the kit owner.

## Option C: durable first-seen times

Projects records, in its existing Durable Object SQLite storage (`deploy/projects/wrangler.jsonc`, class `ProjectsContainer`, one instance, a single writer), the first time it verifiably observed each record:

`first_seen(space, repo, collection, rkey, cid) = Projects server time at first verified sync`

Replay uses `effective(e) = max(board_clock, min(e.at, first_seen(e)))`. Candidates at the same revision are ordered by `first_seen`, then repo DID.

- **Trusted time:** `first_seen` is Projects' clock.
  - **Postdating** is capped at when Projects saw the record.
  - **Backdating** is capped below by the board clock, which only moves on accepted events, and only shortens the writer's own lease.
  - **Live writes** through Projects get `first_seen` = receipt time when the write is accepted.
- **Prefix stability:** strong.
  - **No displacement:** a candidate observed later always has a later `first_seen`, so it can't displace an accepted one. That closes Option A's late-candidate problem without a key.
  - **Rows stay fixed:** each row's value is written once and never changed.
  - **Replay inputs:** replay depends only on records plus this append-only table.
- **Demotion:** Projects also records `first_seen` for member records, so the role change has a trusted time. A guide edit is authorized by the author's role at the edit's `first_seen`.
  - **Backdated edits fail:** an edit written after demotion is seen after the demotion, so it fails however its `at` is set.
  - **Earlier edits survive:** edits seen before the demotion stay.
  - **No roster events:** nothing is written to the boards, so there's no non-atomic fan-out.
- **Secret and key lifecycle:** none. The table is integrity-sensitive, not secret, and it isn't verifiable by third parties. Only Projects can attest to it, which matches "app replay is the enforcement".
- **Legacy cutover:** one deterministic step.
  - **First deploy:** every record that already exists gets `first_seen = cutover_time`, a constant stored once, and keeps its legacy ordering. Times on legacy events are `min(at, cutover_time)`, so existing honest history is unchanged and anything postdated past the cutover is clamped.
  - **After that:** new records are timed as they arrive.
  - **No per-board state:** none is needed.
- **Availability:** store unavailable means a newly seen record can't be timed. It's treated as pending, not applied, until the store is back. The board shows its last good state and nothing untrusted is accepted.
  - **Late observation:** if Projects is down while a raw record is written, it's timed when Projects next syncs. That's conservative, because its effective time only gets later.
  - **Restarts:** the store survives container restarts. Records written while Projects was offline all get the sync time, which can bunch near-simultaneous events. They're ordered by revision, so that's harmless.
- **Storage growth:** one row per event record, tens of bytes each, with no chat records (only `social.crate.projects.*`). Records can be pruned only by compacting a whole board, which is out of scope.
- **Action API:** no contract change. A proposal returns the record, the shared MCP writes it, and Projects times it on first observation.
  - **Lease delay:** a lease starts when the record is seen (the next sync after the write), not when it was proposed. In practice that's seconds, and it shortens the agent's own lease slightly.
  - **No receipts:** nothing about the record value changes.

## Comparison

| | A: signed receipts | B: server-only leases | C: durable first-seen |
|---|---|---|---|
| Trusted lease time | Yes | Yes | Yes |
| Prefix-stable history | Not with competing candidates, unless uniqueness is stored durably | Leases outside replay; history unchanged | Yes |
| Guide-edit authorization after demotion | Needs a roster fan-out (not atomic) | Not addressed | Yes, ordered by first-seen |
| New secret or key | Yes, with lifetime retention and compromise handling | No | No |
| Durable store | Yes, for stability | Optional (in memory loses leases on restart) | Yes (existing Durable Object SQLite) |
| Legacy cutover | Per board, at the first receipt | At deploy, leases reset | One constant cutover time |
| Signer or store down | Writes fail | No claims (as today) | New records pending, board serves last good state |
| Third-party verifiable | Yes, if the key is published | No | No |
| Action API contract | Unchanged (value gains `receipt`) | Amendment (pending leases) | Unchanged |
| Settings changes | Signing secret | None | None (storage already bound) |

## Recommendation

**Option C, durable first-seen times.** It meets all five guarantees with no new secret, uses storage the deployment already binds, fixes demotion without writing to every board, and leaves the shared MCP contract alone.

Option A is only worth it if third parties must verify Projects' timing without asking Projects. Even then it needs C's durable store to be stable. Option B is a reasonable stopgap for leases only, but it breaks "Projects persists nothing" and doesn't fix authorization.

## Open questions

1. **Storage reach:** can the Rust server reach the Durable Object's SQLite (via the Worker) at sync time, or does it need a small internal endpoint? I need to confirm this before building. It's an implementation question, not a settings change.
2. **Late observation:** should a record seen more than X minutes after its claimed `at` be flagged in the owner's "events ignored" area, as a signal of offline raw writes?
3. **Backup and restore:** losing the table falls back to a fresh cutover time. Is that an acceptable disaster-recovery story, or should it be backed up?
