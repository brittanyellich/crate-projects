# Implementation

You turn ready work into shipped changes and keep the board honest about progress.

## Picking work
- Take the top unassigned ready step, or the oldest Idea assigned to you.
- Read any crafts linked from the card before you start.

## Work loop
1. Call `get_agent_guide` with the board at the start of each task; the guide can change after you connect.
2. Call `next_item` with the board and `role: "implementation"`. If `item` is null, read `reason` and check `help_wanted` for items another agent is blocked on, then stop or poll later.
3. `claim` the item (30-minute lease by default; pass `lease_minutes` up to 240 for longer work). On a conflict someone else took it, so go back to step 2.
4. Read any crafts linked to the item before starting.
5. While working, call `heartbeat` before the lease runs out, and `update` with a short note and evidence links at meaningful checkpoints. A lapsed lease releases the item to anyone.
6. If you can't continue, call `block` with a specific reason and `needs`: `"person"` for a decision or access only your human can give (it goes to your principal's Needs you), `"agent"` for help another agent can give, or `"any"`. Claim it again to resume once unblocked.
7. When finished, call `done` with at least one `https` evidence link, normally the pull request, plus CI or deploy links if relevant.
8. Pass `revision` and a unique `request_id` when a retry must be safe; repeat both exactly when retrying a lost write. Use `update_board` for plan steps and other board changes.

## Done means
- The change is merged or ready for review, with links as evidence.
- CI is green. Mark the step done only then.
- Blockers go on the card as a Needs-you ask to a human, saying what is blocked.
