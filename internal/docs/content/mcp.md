# MCP servers

`bx mcp <server>` serves the tools of a remote MCP server that the operator
configured. Your MCP client starts it and talks to it over stdio. Baxter
holds the URL and the credential, and checks each tool call against the
policy. You can only name a configured server.

`bx caps --full` lists the servers and their tools when the policy allows
the catalog. Otherwise ask the operator for the names.

## Set up a client

Start the client in an enrolled workspace. Add one entry per server.
The MCP process needs the gateway origin and the path to its pinned
certificate. Check that the client actually lists the expected tools.
The initial connection to `bx` can succeed without reaching Baxter.

For Codex, pass the variables from your environment in `config.toml`.

```toml
[mcp_servers.tracker]
command = "bx"
args = ["mcp", "tracker"]
env_vars = ["BX_ORIGIN", "BX_SERVER_CERT"]
```

For Claude Code, set these values in the server's environment. Replace
the example origin and path with the ones you use for `bx`.

```json
{
  "mcpServers": {
    "tracker": {
      "type": "stdio",
      "command": "bx",
      "args": ["mcp", "tracker"],
      "env": {
        "BX_ORIGIN": "https://baxter.internal:8443",
        "BX_SERVER_CERT": "/etc/baxter/tls/baxter.crt"
      }
    }
  }
}
```

If the launcher supplies `BX_DIR` or `BX_CEILING_DIRECTORIES`, preserve
those settings for the MCP process as well. Keep enrollment tokens and
the upstream MCP credential out of the client configuration.

## Access

Listing and calling are separate operations.

```prolog
# File issues in the web project
allow() :- request("mcp.list", "tracker").
allow() :- request("mcp.call", "tracker", "create_issue"),
           mcp_string("/project", "web"), !other().
other() :- mcp_arg(Path, _), Path != "/project", Path != "/title".
```

These facts describe the arguments of the call. A path is a JSON pointer,
such as `/project`, `/labels/0` or `/filter/state`.

- `mcp_arg(Path, JSON)` gives every value, at any depth, as compact JSON.
  `mcp_arg("/draft", "true")` is the boolean and not the string.
- `mcp_string(Path, Value)` gives the text of a string.
- `mcp_int(Path, Number)` gives an integer, for rules such as
  `mcp_int("/limit", N), N <= 50`. The number has no quotes in a rule.

A rule without them allows the tool with any arguments. A missing argument
has no fact. To allow no other arguments, list the known ones as above. In
a condition with `!` use `mcp_arg`, as the other two skip values of another
type. A grant is for one tool with exactly these arguments.

A denied call gives a result with `isError` and the reason. Follow it: use
`bx intent` or `bx request --policy <file>`, then call the tool again. A
denied list is an error of `tools/list`. Many clients only list the tools
when they start, so restart the server in the client after an approval.

## What is supported

- `tools/list` and `tools/call`, with text, images, audio, resource links,
  embedded resources and structured content in results.
- Clients that speak 2026-07-28 with `server/discover`, and clients that
  start with `initialize` for 2025-11-25 or 2025-06-18.
- Cancellation of a call. A call can take 5 minutes after its access was
  decided. A server can still finish a call that was cancelled.

Everything else is refused, also if the server has it: resources, prompts,
completion, subscriptions, tasks, sampling, elicitation, roots, logging,
progress and batches. A tool that needs input from the user fails. The
metadata, name and capabilities that your client sends stay in `bx`.

Arguments can have up to 256 KiB, 1024 values and 16 levels. Integers can
have up to 53 bits. An argument must be a property in the input schema of
the tool. Names that differ only in case are refused. A result can have
4 MiB. An agent can have 8 requests at once.

If a message says that the tool may have run, check before you call it again.
