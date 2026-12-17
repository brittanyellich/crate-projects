# Canonical event log (future)

Status: not implemented. Tracked follow-up to #84.

## Problem

Hosted boards are rebuilt on every read from event records in members' own
repos. Each event names its board revision and a time, and the author picks
both, as well as the record key, and can overwrite the record later. Replay
(`replay_records` and `interleave_by_time` in
`src/hosted_signin/projects_space.rs`) orders events by revision and then by
the payload time, and applies the first valid event at each revision. The host
keeps no record of what it accepted.

## Repro

1. Revisions 1 to 5 are applied normally.
2. A member writes `crate-3` (or overwrites their own `crate-3`) with a valid
   change for revision 3 and a time earlier than the event that holds
   revision 3.
3. On the next read their event takes revision 3, the original revision 3 is
   refused as stale, and every later event shifts or is refused.

## Approaches

- The host keeps a checkpoint per board (revision, state digest and the
  accepted record CIDs), and only applies events above it.
- Events name the CID or hash of the previous accepted event, so the chain
  can't be re-forked without rewriting every later event.
- The host countersigns accepted events or snapshots into the owner's repo.
- Pin each accepted record by CID, so overwrites are detected and ignored.
