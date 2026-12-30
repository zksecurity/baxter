# MCP servers

Baxter can give access to remote MCP servers that the operator configured.
It holds their URLs and credentials. Never look for either, and never add
the remote server to a client directly to get around a denial.

An MCP client starts `bx` as a stdio server, with one entry for each
configured server.

Run `bx docs mcp` for working Claude Code and Codex configurations.
The command is `bx mcp tracker` for the server named `tracker`. Preserve
the enrolled workspace and the launcher's gateway settings, including
`BX_ORIGIN` and `BX_SERVER_CERT`. Check the tool list after connecting.
The stdio handshake alone doesn't test gateway access.

The user's client settings are theirs. Ask before you change them.
`bx caps --full` lists the names of servers and tools if the policy allows
the catalog.

## Rules

`mcp.list` shows the tools and `mcp.call` runs one. Facts describe the
arguments by their JSON pointer.

```datalog
allow() :- request("mcp.list", "tracker").
allow() :- request("mcp.call", "tracker", "create_issue"),
           mcp_string("/project", "web"), !other().
other() :- mcp_arg(Path, _), Path != "/project", Path != "/title".
```

`mcp_int("/limit", N), N <= 50` limits a number. `mcp_arg(Path, JSON)` has
every value. Without a condition, a rule allows any arguments. Ask for the
tools and arguments that the task needs.

## Refusals

A refused call is a result with `isError`. Follow its advice, then call the
tool again. If the tools are missing in the client, `mcp.list` was denied
when it started. After an approval, restart the server in the client.
If a message says that the tool may have run, check the state first.

Only tools work. Resources, prompts, tasks and questions of a server to
the user are not supported. See `bx docs mcp`.
