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

Projects records the time it first verifiably observed each record, in Durable Object storage it already uses, and never changes that value afterwards.

### Storage path (substantiated against main e489f6d)

This path already carries the sealed policy grants, connector and browser sessions, and the space index:

1. The Rust server calls `http://projects-policy-store.internal/...` over plain HTTP (`src/hosted_signin/projects.rs`, gated on `PROJECTS_POLICY_WORKER=1`).
2. In `ProjectsContainer.start`, the Durable Object calls `container.interceptOutboundHttp("projects-policy-store.internal", ProjectsPolicyStore)` (`deploy/projects/projects-worker.js` ~147). The container's outbound requests to that host go to the `ProjectsPolicyStore` WorkerEntrypoint and never reach the internet.
3. `ProjectsPolicyStore.fetch` dispatches fixed path slots (`/grant`, `/connector-session/<id>`, `/browser-session/<id>`, `/space-index/<id>`) to the single Durable Object instance `getByName("project.crate.social")`. That instance uses `ctx.storage` (SQLite-backed, declared by `new_sqlite_classes` in `wrangler.jsonc`) with transactional compare-and-swap on an ETag.

Constraints and the change C needs:

- **Interception is only installed when a key secret is set** (`PROJECTS_POLICY_KEY_B64`, `PROJECTS_MCP_KEY_B64` or `PROJECTS_BROWSER_KEY_B64`). The deploy README says production sets all three, so the path exists in production.
  - C changes the code condition so the route is always installed. That's a code change, not a settings change.
  - I haven't verified production's environment directly.
- **The existing slots store one opaque value per key**, capped at 64 KiB, with whole-value compare-and-swap. That doesn't fit an append-only table with thousands of rows. C adds one new slot, `POST /first-seen/<space-id>`, implemented in the Durable Object with `ctx.storage.sql`. It runs an `INSERT OR IGNORE` batch in one transaction and returns the stored value for every key in the batch.
  - The Durable Object runs one request at a time and its SQL transactions are atomic, so concurrent syncs can't record two different times for the same key.
- **Values are not secret.** They aren't sealed with the policy key, and the space id in the path is the same hashed id the space index uses.

### Data model

- **Table `first_seen`:** `(space_id, repo, collection, rkey, cid) → (seen_ms, batch, legacy)`. The primary key is the record identity plus its CID, so a rewritten record is a new row. `batch` is a per-space counter that increases with each batch.
- **Table `space_cutover`:** `space_id → (cutover_ms, table_epoch)`. It's written once, in the same transaction as that space's first batch.
- **Table `meta`:** `table_epoch`, a random id created with the tables. If the tables are lost and recreated, the epoch changes, which is how loss is detected (see Recovery).

### Ingestion is atomic per verified snapshot

1. A sync round covers every member repo in the Space and runs as today: a verified full `getRepo` or an incremental `listRepoOps` checked against signed commits (#54).
2. Projects collects every `social.crate.projects.*` record in the round that isn't already known, as (repo, collection, rkey, cid).
3. It sends one batch per round. The Durable Object assigns a single `seen_ms` (its own clock at the start of the transaction) and the next `batch` number to every new row, then commits.
4. Projects applies the round's records to replay **only after** the batch commits, using the values it got back. If the call fails, the round's new records stay pending and the board keeps its last good state (see Availability).

So a round is the unit of observation. Records that arrive in the same round share one `seen_ms` and one `batch`.

### Order within a round (demotion and edits together)

Within a round, every row has the same observed time, so their order can't come from first-seen. The rules are deterministic and fail closed:

- **Membership first.** A member-record change seen in round k (a demotion, removal or admin grant) takes effect at round k, before any event in round k is authorized.
- **Edits in the same round as a demotion are refused.** A guide edit by an admin who is demoted in the same round is skipped and counted. The cost: if Projects was offline while an admin edited and was then demoted, that legitimate edit is lost. The owner sees it in the ignored count and can redo it.
- **Grants are not retroactive.** An admin grant in round k doesn't authorize an edit also seen in round k. Same tradeoff, and also fail-closed.
- **Writes through Projects aren't affected.** Projects records a live write in its own single-row batch when the write is accepted, so the same-round ambiguity only arises for raw writes or writes made while Projects was offline.

### Late visibility

Order is defined as **Projects' observation order**, not the order writers used.

- **Accepted history never changes.** A record seen late gets a later `seen_ms` and `batch`. Every row's value is fixed once written, and replay only reads records plus this table, so a late record can't move or displace anything already accepted.
- **A late record is judged against the state at the time it was seen.** For example, a guide edit written before a demotion but first seen after it is refused. That's conservative, never permissive.
- **Late candidates lose.** Among candidates at the same revision, the one with the lower `(batch, repo DID, cid)` wins, so a late-arriving candidate can't displace an accepted one.
- **Lease times of honest late records are unaffected** (see the formula below). The record's own `at` is earlier than first-seen, so `at` is used.

### Lease time formula (corrected wording)

`effective(e) = max(board_clock, min(e.at, first_seen(e)))`

A lease therefore starts **no later than** first-seen. It starts at the writer's `at` when that is earlier, but never before the board clock, which is the effective time of the last accepted event on that board.

- **Postdating** is capped at first-seen, so a member can't extend a lease past when Projects saw it.
- **Backdating** is allowed down to the board clock. It only shortens the writer's own lease, and it can't take an item another agent holds: that agent's lease started at or before the board clock, so a backdated claim still overlaps it and is rejected.
- **Through the shared MCP**, `at` is set when the proposal is made, which is just before first-seen, so the lease starts at proposal time.

My earlier text said "a lease starts when the record is seen". That was wrong for the formula and is replaced by the above.

### Telling legacy rows from new rows at startup

The tables are durable, and Projects' container is not, so restarts don't matter. The rules:

- **No `space_cutover` row for the Space yet** (the first sync after C deploys, or a brand-new Space): every record in that first verified round is inserted with `legacy = true`, `seen_ms = cutover_ms`, and the `space_cutover` row is written in the **same transaction**. There's no window where a record could be counted as both legacy and new.
- **A `space_cutover` row exists:** any record not in `first_seen` is new and gets the current round's time. Nothing seen after cutover can be marked legacy.

Replay rules for legacy rows:

- **Time:** `min(at, cutover_ms)` under the same formula.
- **Order between candidates:** legacy rows all share `batch = 0`, so ties fall back to main's existing order (`interleave_by_time` and its tie-break). Existing histories replay exactly as today, except that a postdated `at` is capped at the cutover time.
- **Authorization:** as on main, which means no replay-time check of guide-edit rights. That gap is noted in #59.

A brand-new Space has no history, so marking its first round as legacy is harmless.

### Recovery if the table is missing

- **Detection:**
  - Projects remembers the `table_epoch` it last saw, in memory, and the Durable Object returns the epoch with every batch.
  - After a container restart Projects has no remembered value. Instead it compares the space index, which records that the Space existed before, with the `space_cutover` row.
  - If the Space is in the index but has no cutover row, or the epoch has changed, that's table loss, not a new Space.
- **Behaviour on loss:**
  - The board keeps serving its last good in-memory state if there is one.
  - Projects reinitialises the Space with a new cutover in which every current record is legacy, logs the reset, and shows the owner a one-line "timing history was reset" note.
- **Cost of a reset:**
  - Postdated events are capped at the new cutover time, not the original, so they gain the extra time.
  - Same-revision ties fall back to legacy order, which could pick a different winner than before.
  - Authorization of old guide edits falls back to main's rules.
  - These are the same guarantees as a board that has never been timed, not worse.
- **Prevention:** Cloudflare's point-in-time recovery for SQLite-backed Durable Objects can restore the table. That's an operations decision, not part of this change.

### Remaining properties

- **Trusted time:** yes. Only the Durable Object's clock produces `seen_ms`.
- **Demotion:** solved with no writes to any board. There's no fan-out, so a demotion can't be left half-applied.
- **Secrets and keys:** none. The rows are integrity-sensitive but not secret.
- **Third-party verification:** none. Only Projects can attest to these times, which matches "app replay is the enforcement".
- **Availability:**
  - If the store can't be reached, a round's new records stay pending (not applied, not ignored) and the board serves its last good state. Live writes through Projects fail with a retryable error rather than being accepted untimed.
  - The cost is that Projects writes depend on the Durable Object, which already serves every request through the Worker.
- **Storage:** one row per Projects record version, about 100 bytes each. Chat records aren't included.
- **Action API:** no contract change. Proposals return records, the shared MCP writes them, and Projects times them on first observation. There's no `receipt` field and no key.

## Comparison

| | A: signed receipts | B: server-only leases | C: durable first-seen |
|---|---|---|---|
| Trusted lease time | Yes | Yes | Yes |
| Prefix-stable history | Not with competing candidates, unless uniqueness is stored durably | Leases outside replay; history unchanged | Yes |
| Guide-edit authorization after demotion | Needs a roster fan-out (not atomic) | Not addressed | Yes, ordered by first-seen |
| New secret or key | Yes, with lifetime retention and compromise handling | No | No |
| Durable store | Yes, for stability | Optional (in memory loses leases on restart) | Yes: a new `/first-seen` slot on the existing Durable Object store path |
| Legacy cutover | Per board, at the first receipt | At deploy, leases reset | Per Space, in the same transaction as its first batch |
| Signer or store down | Writes fail | No claims (as today) | New records pending, live writes fail retryably, board serves last good state |
| Third-party verifiable | Yes, if the key is published | No | No |
| Action API contract | Unchanged (value gains `receipt`) | Amendment (pending leases) | Unchanged |
| Settings changes | Signing secret | None | None (storage already bound) |

## Recommendation

**Option C, durable first-seen times.** It meets all five guarantees with no new secret, uses storage the deployment already binds, fixes demotion without writing to every board, and leaves the shared MCP contract alone.

Option A is only worth it if third parties must verify Projects' timing without asking Projects. Even then it needs C's durable store to be stable. Option B is a reasonable stopgap for leases only, but it breaks "Projects persists nothing" and doesn't fix authorization.

## Open questions

1. **Same-round refusal:** is refusing a guide edit seen in the same round as its author's demotion (fail-closed, counted) acceptable? The alternative is to accept it, which reopens a narrow window for a backdated edit after revocation.
2. **Always-on route:** should the `projects-policy-store.internal` interception be installed unconditionally (a code change)? Or should C refuse to run, staying on today's rules, when no key secret is set?
3. **Backup:** should point-in-time recovery for the Durable Object be part of the operations runbook?
4. **Late writes:** should a record first seen much later than its `at` be shown to the owner as a sign of offline raw writes?
