---
name: weekly-review
description: Review the past week and choose next week's actions.
---

# Weekly review

Ask which week to review. Start with wins, then ask what worked, what did
not, what the person learned, and what they want to adjust. When planner
reads are available, review last week's goals and the current month's goals.
Help the person choose a few next actions and link each to its monthly goal
where applicable.

When authenticated writes are available, save the reflection and confirmed
goal outcomes. Make the next step small. Releasing a goal is a valid outcome.

## Use the planner context

Call `planner_context` with ritual `weekly-review` and an ISO week such as
`2027-W02`. Review existing weekly goals and choose a monthly parent for
each linked action. A weekly goal uses its own ISO week in `period`, its
week-year in `year`, and the monthly record key in `parentGoal`. Use
`update_record` for agreed status changes. Save the reflection with ritual
`weekly` and the same period.
