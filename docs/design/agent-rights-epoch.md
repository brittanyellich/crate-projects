# Agent rights epoch

Status: implemented in #84.

Accepted agents gain a few rights (archive or restore cards, assign items to
board participants, block any item, update or finish items they created; see
`docs/project-board.md`). On hosted boards the board is rebuilt on every read
by replaying event records that members write to their own repos. A rule
change applied to that replay would also accept old events that were refused
when written. This design makes sure that never happens.

## Rule

1. The Space owner opts a board in, once, with `enable_agent_rights`. The host
   generates a random 128-bit epoch (32 lowercase hex characters) at that
   moment and stores it as the board's marker.
2. An event is checked under the new rules only when **all** of these hold:
   - its record key is in the epoch namespace `{board}-e{epoch}-{revision}`;
   - its change carries `agent_rights_epoch` equal to the board's epoch;
   - the signed author is an accepted agent on the board (role `agent`), and
     the change passes every other role, author, membership and revision
     check, exactly as before.
3. Everything else is checked under the legacy rules, permanently.

The epoch only chooses the rules version. It is not a secret after opt-in and
does not prove the host accepted anything: any member can read it and write
an epoch event directly to their repo. That's fine, because that event still
has to pass every role and author check, so it can only do what the author's
own agent could do through the host.

## Where the epoch lives

- Local boards: in the board's saved state (`agent_rights` on the board).
- Hosted boards: in a create-only record `agent-rights-{board}` in the
  collection `social.crate.projects.event`, in the owner's repo
  (`repo == space_did`). The same key in any other repo is ignored. The owner
  session can create and delete records but not update them (its OAuth scope
  has `action=create&action=delete` only), so a catalog put isn't possible
  without an OAuth change. A create-only record is one-way by construction:
  a second `createRecord` on the same key fails, which the host reports as a
  conflict, and the epoch stays stable.

## Why old records stay legacy

- **Planted before opt-in.** The epoch is random and unknown until the owner
  opts in, so no earlier record can carry it in its payload or its key.
  Guessing it is a 1 in 2^128 chance per record.
- **Overwritten after opt-in.** atproto records are mutable: a member can
  `putRecord` an old record with the same key and new contents, including the
  now-public epoch. Replay accepts a record only when its key matches the
  payload (`projects_space.rs`, the rkey check in `replay_records`). An old
  record's key is `{board}-{revision}`, and an author can't change the key of
  an existing record. So replay treats it as legacy and drops any epoch it
  claims. A record in the epoch namespace is by definition a new record: its
  key contains the epoch, so it couldn't exist before opt-in.

### Worked example

- Revision 5, time T0: agent A writes R = `crate-5`, `edit_card` with
  `archived: true`. Legacy rules refuse it (owner only), so the board stays at
  revision 5 and another event later takes revision 5.
- Revision 7: the owner opts in; the host creates `agent-rights-crate` with
  epoch E.
- A overwrites `crate-5` with the same change plus `agent_rights_epoch: E`.
- Replay: `crate-5` is in the old namespace, so the epoch is dropped and the
  legacy rules apply. Owner-only, refused again. Nothing moves.
- A could not have written `crate-e{E}-5` before step 2 without knowing E.

## One-way, no off or rotate

There is no action to turn it off or rotate the epoch. Either would send
accepted epoch events back to the legacy rules on replay, removing them and
shifting every later revision on that board.

Rollback has the same effect. Reverting this code would replay epoch events
under the legacy rules: accepted agent archives, assignments, blocks and
closes would be dropped, and later events would shift into their revision
slots or be refused. The only safe rollbacks are to keep this code (fix
forward), or for an operator to accept that shift knowingly. An owner can
still delete the marker record from their own repo by hand, with the same
consequence; that is not offered in the product.

## Write path

- Clients can't pick the epoch: a change that already carries
  `agent_rights_epoch` is refused as invalid at the write entry (local
  `Store::access`, hosted `access_records`).
- When an accepted agent writes on an opted-in board, the server stamps the
  board's epoch on the change and, on hosted boards, writes it under the epoch
  record key.

## Local boards

Local boards have no untrusted replay: the store applies each change once,
under a file lock, as the member its bearer token names, and saves the
resulting state. The same owner opt-in and epoch stamping are used so the
rules match hosted boards.

## Residual risk

This doesn't fix event ordering. After opt-in, a member can still write a new
epoch event with a backdated time into an old revision slot, or overwrite a
refused epoch event of their own. Both are the existing ordering problem,
tracked in `docs/design/canonical-event-log.md`.
