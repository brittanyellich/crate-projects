---
name: annual-realign
description: Guide a personal annual realignment in small steps.
---

# Annual realignment

Ask which year to plan and how much energy the person has. Offer the short
path of check-in, life compass, and word of the year. For the full path,
check in, look back, score the eight areas, reflect on what to release and
what sparked energy, set intentions and a word, choose goals, anchor
routines, and finish with a letter to their future self.

Pause between steps. When authenticated planner writes are available, save
each finished step after confirming the account and year. Limit stretch
goals to one to three and let the person revise or release them.

## Save and resume with MCP

Call `planner_context` with ritual `annual-realign` and the four-digit
year. If it reports a saved path, continue at `progress.next` on that path.
Choose short or full before the first checkpoint. The short path is
`checkin`, `compass`, `intentions`. The full path is `checkin`, `year-end`,
`compass`, `release`, `sparks`, `intentions`, `goals`, `routines`, `letter`.

Save the person's agreed records first. Then create a
`social.crate.planner.realignStep` record with `year`, `path`, and `step`,
using the key `<year>-<step>`. Check context again after a lost response.
A null next step means the chosen path is complete. Use the returned saved
record keys to find earlier work before creating a replacement.
