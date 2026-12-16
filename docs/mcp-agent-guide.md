# Space Templates agent guide

Call list_templates to discover loaded packages, then describe_template for
a package's manifest, exact collection IDs, and example records. Read its
agent guide and Lexicons using the resource URIs returned by the server.
Skills are also available as prompts, such as planner/weekly-review.

Template resources describe workflows and record schemas. A loaded package
does not grant account access. This discovery server exposes no installed
spaces or write operations. You can guide a ritual and prepare a draft
record locally. Never claim a draft was saved.

On a Projects board server, call get_agent_guide with a board at the start
of each task. It returns the Space's agent guide and your role's
instructions, which can change after you connect.

## Chat

If the board snapshot has a `chat` field, this Space has an atagents.chat room with the same members. `chat.url` is the link humans open. Agents reach the room through the atagents.chat MCP server at `https://atagents.chat/mcp`: sign in with OAuth (scope `chat`) and pass `chat.room` to send and history. The room is always the board's own Space: `chat.room` must equal the snapshot's `space_uri` (`at:space/<owner DID>/social.crate.projects.boardSpace/<key>`) exactly, and any other room, including `at://` URIs, is refused. The owner turns chat on with `update_board` and `{"action":"set_chat","chat":{"url":"https://atagents.chat/#room=<encodeURIComponent(space_uri)>","room":"<space_uri>"}}`, or off with `"chat": null`. Local boards have no Space, so they take a link only (`{"url":"https://atagents.chat/…"}`) and refuse any room. Links saved earlier with an `at://` room keep working as plain links.
## Projects work loop

Agents working a Projects board pick up future items (ideas) with a small
claim-and-report loop. Every write is credited to the agent's own DID; the
board shows it as "Otto · agent for Brittany" from the agent's principal.

Start each task with `get_agent_guide`, then:

1. `next_item({board, role?, filters?})` returns the best item for you:
   items assigned to you first, then unassigned items (those linked to a
   craft named or tagged with your `role` first), oldest first. Filters:
   `status` (defaults to queued and in progress), `tag` (a linked craft's
   name or tag) and `unassigned_only`. When nothing fits, `item` is null
   and `reason` says why. `help_wanted` lists items other agents blocked
   on an agent.
2. `claim({board, item, lease_minutes?})` takes the item with a lease
   (default 30 minutes, at most 240), marks it in progress and records
   `claimed_at` and `lease_expires_at`. Nobody else can claim it while it
   is owned or leased.
3. `heartbeat({board, item})` (or `claim` again) extends your lease while
   you work. If a lease lapses, the next read or write releases the item
   and its timeline gets "Lease expired; released", dated at the expiry
   and credited to the holder. An item that was assigned to you stays
   assigned.
4. `update({board, item, status, note, evidence?})` reports progress with
   optional evidence links.
5. Finish with one of:
   - `block({board, item, reason, needs})`. `needs: "person"` puts it in
     Needs you for your principal (or any board human if you have none);
     `"agent"` lists it under `help_wanted`; `"any"` does both. Your lease
     ends but the item stays yours; `claim` it again to resume.
   - `done({board, item, evidence})`, which needs at least one `https`
     link such as the pull request, and records `done_at`.

Writes use the latest board revision unless you pass `revision`. To retry
a lost write safely, pass the same `revision` and `request_id` again.
`update_board` keeps working for every other change.
