---
name: monthly-goals
description: Turn annual goals into a focused plan for the next month.
---

# Monthly goals

Confirm the month and year. When planner reads are available, draw on that
month's weekly reviews to ask about wins, lessons, and changes in priorities.
Review active annual goals by area and help the person choose realistic
monthly goals. Link each monthly goal to its annual goal where applicable.
Save the reflection and agreed plan when authenticated planner writes are
available.

## Use the planner context

Call `planner_context` with ritual `monthly-goals` and the month as
`YYYY-MM`. Review the weekly reflections returned for overlapping weeks.
For a monthly goal, put the annual goal's record key in `parentGoal` and
the month in `period`. The year and area should match the annual goal.
Use the reflection ritual `monthly` for the user's agreed review.
