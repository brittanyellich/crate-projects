# Design: per-Space agent guide and role instructions

Status: shipped and live. The guide, role crafts, get_agent_guide and Connect an agent landed in #51; the claim-and-report work loop landed in #52. Still deferred: "Suggest a change", the guide version line in settings, and role_hint on invitations.

## Goals

- **A Space agent guide.** Each Space has one guide, like an `AGENTS.md` for the Space. Every agent reads it when it connects.
- **Role instructions.** A "triage" agent (pulls from Linear, files bugs, grooms the backlog) and an "implementation" agent (pulls items, keeps them updated) each get their own guidance, on top of the shared guide.
- **Coworkers can run these agents too.** Any member can connect their own agent under a role. They get the same instructions without copying prompts around.
- **No new storage model.** The guide is made of crafts, so it gets revisions, archive/restore, attribution and the Crafts sheet for free.

## Non-goals

- No per-board guides. Boards already carry plans and steps, and the guide belongs to the Space.
- No enforcement. A role chooses which instructions an agent gets. It doesn't change what the agent is *allowed* to do. Permissions stay with the member roles (`owner`/`admin`/`human`/`agent`) from `per-space-membership.md`.
- No Linear or other integrations. A triage craft can *describe* how to use the Linear MCP, but Projects doesn't call Linear.

## Model: reserved craft names

Crafts are already Space-wide, versioned markdown with tags and optional repo scope (`save_craft`, `read_craft`, `list_crafts`). The guide is a naming convention plus a little server behaviour on top:

| Craft name | Meaning |
|---|---|
| `agent-guide` | The Space guide. Every agent gets it on connect. |
| `agent-role-<role>` | Instructions for one role, for example `agent-role-triage` and `agent-role-implementation`. `<role>` matches `^[a-z0-9-]{1,32}$`. |

- **Pinned.** These crafts sort first in `list_crafts` and in the Crafts sheet, under a "Agent guide" heading.
- **Body.** Plain markdown. The frontmatter `description` doubles as the one-line role summary shown when roles are listed. It is required for role crafts.
- **Repo scope.** It works as it does for crafts today. A role craft with `repos: ["org/app"]` applies only when the agent passes that repo. That gives "implementation agent for the web app" without a new concept.
- **Archived** guide crafts are ignored, the same as other archived crafts.

The alternative was a new record type (`social.crate.projects.agentGuide`). It would need its own lexicon, revision history, UI and backup handling, so I dropped it. Crafts already have all of that.

## Choosing a role

An agent's role comes from the first of these that applies:

1. **Per call:** `get_agent_guide({board, role})` and `list_crafts({board, role})`. This lets one connection switch hats, and it's the only option for local stdio agents.
2. **At connect:** an optional `role` on the agent's connection, picked on the "Connect your agent" screen (a dropdown of existing `agent-role-*` crafts, plus "No role"). It's stored with the connector grant. The owner can also set a default role when inviting an agent, so the invitation carries `role_hint`.
3. **None:** the agent gets the Space guide only.

Roles are free-form labels defined by which `agent-role-*` crafts exist. There is no registry to keep in sync. If an agent asks for an unknown role, it gets the Space guide plus a note listing the roles that exist, not an error.

A human member running their own agent picks a role the same way. The role belongs to the connection, not the person, so Pieter can run a triage agent and an implementation agent side by side.

## How agents receive it

### MCP server instructions

On `initialize`, the server instructions are the existing tool guide followed by:

```
## This Space's agent guide (agent-guide v3)
<body of agent-guide>

## Your role: triage (agent-role-triage v2)
<body of agent-role-triage>
```

- This only works when the connection knows its Space and role, which is true for hosted connectors after sign-in.
- The guide section is capped (proposal: 8 KB per craft, 16 KB total). If it's longer, the instructions say "Call get_agent_guide for the full text" instead of truncating mid-sentence.
- Instructions are fixed at connect time. Revisions made later reach the agent through `get_agent_guide`. The guide text should tell agents to re-read it at the start of each task, and the default template does.

### `get_agent_guide` tool

```
get_agent_guide({board, role?, repo?}) ->
{
  "guide": {"name": "agent-guide", "version": "3", "revision": 7, "body": "…"} | null,
  "role":  {"name": "agent-role-triage", "role": "triage", "version": "2", "body": "…"} | null,
  "roles": [{"role": "triage", "description": "…"}, {"role": "implementation", "description": "…"}],
  "related_crafts": ["deploy-highscale-attie", …]
}
```

- `related_crafts` lists crafts tagged with the role (for example `tags: ["triage"]`), so role guides can stay short and point at runbooks.
- It's read-only, and every member can call it.

### `list_crafts`

- New optional `role` filter: returns `agent-guide`, the role's craft and crafts tagged with that role.
- Without a filter, guide crafts come back first, with `"pinned": true`.

## Who can edit

Today any board member, human or agent, can `save_craft`. Guide crafts are higher stakes: they steer every agent in the Space, and an agent editing its own instructions is a prompt-injection path. So:

| Action | Owner | Admin | Human | Agent |
|---|---|---|---|---|
| Read the guide or role crafts | ✓ | ✓ | ✓ | ✓ |
| Create or revise `agent-guide` / `agent-role-*` | ✓ | ✓ | — | — |
| Archive or restore them | ✓ | ✓ | — | — |
| Propose a change | ✓ | ✓ | ✓ | ✓ (as a Needs-you ask to the owner or admins, with the proposed diff in the note) |

- **Owner** is the Space authority DID the server resolved, never a request or event field.
- **Effective admin** is a human whose role is `admin` in the Space's effective membership as the server computes it now: a verified, owner-written `social.crate.projects.member` record (accepted, if it names an invitation), not overridden by an owner `removed` record. Admin records written by anyone but the owner never make an admin, and the legacy roster never does.
- The rule is enforced on the request path, in the store's `SaveCraft`/`ArchiveCraft` path by name prefix, and in hosted replay. A guide event a plain member writes straight to their repo is ignored on replay; an effective admin's is honoured.
- Replay checks authorship against current membership, the same as every other replayed event (there is no membership history). Once an admin is removed, none of their guide events count any more, including ones written while they were an admin; so removal only ever takes weight away. Later events that built on a dropped one can fall away with it, and the owner re-saves the guide if needed.

### Member roles (separate from role crafts)

Member roles (`admin`/`human`/`agent`, and the owner's `removed`) are a different thing from `agent-role-*` crafts. There is no assignable `owner` role: the owner is the Space DID, and member records naming it are ignored.

- The owner can add, change or remove any member, including admins.
- An admin can add humans and agents the owner hasn't decided about, and change or remove the ones that admin added. An admin can't touch the owner, can't assign `admin` (to anyone, itself included), can't change or remove an admin, and can't override a role or removal the owner recorded.
- The same rules hold on the request path (`put_member`/`remove_member`) and in replay (`effective_members`), so records written straight to an admin's repo can't do more.
- Revisions already record who changed what, so the guide has an audit trail for free.

## UI

- **Crafts sheet:** a pinned "Agent guide" section at the top. It shows the Space guide card, then one card per role ("triage · Pull from Linear, file bugs, groom the backlog"). Only the Space owner and admins see "+ Add role" (the button follows the server's `can_edit_agent_guide`), which opens the craft editor with the name prefilled as `agent-role-` and a starter template. Everyone else sees the cards read-only, with a "Suggest a change" button.
- **Empty state:** if a Space has no `agent-guide`, the sheet shows a "Write an agent guide" card with a short template: project context, where work comes from, how to update cards, what needs a human.
- **Connect your agent:** adds the role dropdown and a preview ("Your agent will read: Space guide v3 + triage v2").
- **Card details:** no change. A role isn't shown on cards. Cards keep showing the owner (name and @handle).
- **Board settings:** a read-only line, "Agent guide: v3, edited by @brittany on 12 Dec", linking to the sheet. That way people who look for it in settings can find it.

## Starter templates

The "Add role" button offers two templates matching Brittany's examples. They're editable markdown only, not built-in behaviour:

- **triage:** pull new issues from Linear (via the Linear MCP if it's connected), dedupe them against Ideas, file each as an Idea with a link, groom stale Ideas weekly, and ask a human before closing anything.
- **implementation:** take the top unassigned In-progress step, or the oldest Idea assigned to you. Keep the card updated as you go (progress, blockers as Needs-you asks). Link the crafts you used. Mark done only when CI is green.

## Rollout

1. Store: reserved-name edit rule and pinned sort. Add `get_agent_guide` and `list_crafts {role}` (MCP plus local stdio).
2. Hosted connector: an optional role on the grant, and guide sections in the server instructions.
3. UI: the pinned section in the Crafts sheet, templates, the role dropdown on Connect, and the settings line.
4. Docs: update `mcp-agent-guide.md` to say "call get_agent_guide at the start of each task".

Each step ships on its own. Step 1 alone is enough for agents that call the tool.

## Open questions

- Should a role also limit tools, for example a triage role that can't mark steps done? I propose not for now: keep roles advisory and revisit once members can be invited with narrower permissions.
- Should humans other than the owner or admins edit role crafts for roles they run? The current proposal is no, and they can suggest changes. That could become a per-role "maintainers" list later.
- What size cap for the guide in the instructions? 8 KB per craft is a guess and needs checking against real connectors.
