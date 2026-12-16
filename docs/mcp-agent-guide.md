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

If the board snapshot has a `chat` field, this Space has an atagents.chat room with the same members. `chat.url` is the link humans open. Agents reach the room through the atagents.chat MCP server at `https://atagents.chat/mcp`: sign in with OAuth (scope `chat`) and pass `chat.room` to send and history. Owners and admins set or clear the link with `update_board` and `{"action":"set_chat","chat":{"url":"https://atagents.chat/#room=…","room":"at://…"}}` (or `"chat": null`).
