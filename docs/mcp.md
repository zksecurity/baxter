# MCP servers

Baxter can call tools of remote [MCP](https://modelcontextprotocol.io)
servers for agents. An agent configures its MCP client to start
`bx mcp <server>`. It names one of the servers below and never gets the
URL or the credential.

```text
MCP client -- stdio --> bx mcp tracker -- QUIC, client certificate --> Baxter -- HTTPS, credential --> MCP server
```

This is not a tunnel. `bx` answers the MCP messages of the client itself.
It sends Baxter the name of a server and a tool, and the arguments. Baxter
is an MCP client of its own and writes each message to the server.

## Configure a server

```yaml
mcp:
  tracker:
    url: https://mcp.example.com/mcp
    description: Issue tracker of the web team.
    token: REPLACE_ME_TRACKER_MCP_TOKEN
    tools: [search_issues, create_issue]
```

- The name of the server has lowercase letters, digits and hyphens. Rules
  and agents use it.
- `url` is the endpoint of the Streamable HTTP transport. It must be HTTPS
  without a query. Baxter follows no redirects.
- `tools` lists the tools that agents can see and call. It is required and
  takes no patterns, so a new tool on the server is not available before
  you add it. A policy cannot allow one that is missing here.
- `token` is sent as `Authorization: Bearer <token>`. To use another
  header, set `inject: {header: "x-api-key: {}"}`. Leave `token` out for a
  server without authentication. Encrypt it like the other secrets.
- `ca` has the PEM of a private CA. It replaces the system roots for this
  server and allows a private address. Without it, Baxter only connects to
  public addresses.
- `description` is shown to agents, approvers and the policy agent.

Every agent uses the same token. Give it the least access that the listed
tools need, as the policy is the only thing that tells agents apart.
Baxter has no OAuth flow for MCP servers. Use a token that does not expire
soon, such as an API key or a personal access token of a service account.

A reload applies changes. A new URL or list of tools ends the grants for
the server, and approvals that agents have for it no longer apply. A new
token ends the grants only.

## Write a policy

Without a rule, everything is denied. The configuration alone gives no
access. Both operations work with `allow()`, `deny()`, `approval()` and
`auto()`.

```yaml
clients:
  claude:
    policy: |
      # Anyone can look
      allow() :- request("mcp.list", "tracker").
      allow() :- request("mcp.call", "tracker", "search_issues").

      # Low priority issues in one project, with these arguments only
      allow() :- request("mcp.call", "tracker", "create_issue"),
                 mcp_string("/project", "web"),
                 mcp_int("/priority", P), P >= 3,
                 !other().
      other() :- mcp_arg(Path, _),
                 Path != "/project", Path != "/priority", Path != "/title".

      # A person looks at the rest
      approval() :- request("mcp.call", "tracker").
```

| Fact | Meaning |
| --- | --- |
| `request("mcp.list", Server)` | List the enabled tools. |
| `request("mcp.call", Server, Tool)` | Call the tool. |
| `mcp_arg(Path, JSON)` | A value in the arguments as compact JSON, at any depth. |
| `mcp_string(Path, Value)` | The same for a string, decoded. |
| `mcp_int(Path, Number)` | The same for an integer. |

`Path` is a [JSON pointer](https://www.rfc-editor.org/rfc/rfc6901), such as
`/labels/0`. In a name, `~1` stands for a slash and `~0` for a tilde.

- **A rule without argument facts allows every argument.** Names of tools
  can mislead. Look at the input schema before you allow one.
- Close the list of arguments with a rule such as `other()` above.
  Otherwise an agent can add an argument that you did not think of.
- Use `mcp_arg` where a value must *not* be there. `mcp_string` has no fact
  for a number or an object, so a rule that only looks for a bad string
  misses them.
- To check each item of a list, forbid the bad ones:

  ```prolog
  allow() :- request("mcp.call", "tracker", "label"), !bad().
  bad() :- mcp_arg(P, V), matches(P, "/labels/[0-9]+"), !good(V).
  good("\"bug\"").
  good("\"docs\"").
  ```

- A policy sees one call. It cannot count calls or look at a result.

[`mcp_create_issue.dl`](../examples/policies/mcp_create_issue.dl) is a
[helper](policy-helpers.md) that does this for any server and project.

## Set up the agents

Install `bx` and [enroll the workspace](setup.md). Run `bx docs mcp` for
[client configuration examples](../internal/docs/content/mcp.md#set-up-a-client).
Make sure `bx` is on the client's `PATH`. Forward `BX_ORIGIN` and
`BX_SERVER_CERT` using [Codex's `env_vars`](https://developers.openai.com/codex/mcp/)
or [Claude Code's `env`](https://code.claude.com/docs/en/mcp). Check that
the tools appear. The stdio handshake can succeed even when `bx` cannot
reach the gateway.

Set the tool timeout of the client higher than its default if a policy
uses `auto()`, or if tools are slow. Baxter waits up to 5 minutes for a
tool.

To check a client upgrade, run the installed programs with temporary homes,
a local test gateway and local MCP servers. The test exercises discovery,
one permitted call and one denied call on each transport. Set one or
both variables. No provider login is needed.

```sh
BAXTER_TEST_CLAUDE=$(command -v claude) BAXTER_TEST_CODEX=$(command -v codex) \
  go test -count=1 -tags=e2e -run '^TestIntegrationRealMCPClients$' ./e2e
```

## Protocol

| Side | Versions |
| --- | --- |
| Client to `bx` (stdio) | 2026-07-28 with metadata in each request, 2025-11-25 and 2025-06-18 with `initialize` |
| Baxter to the server (Streamable HTTP) | The same three |

The two sides do not depend on each other. Baxter asks the configured
server for its versions with `server/discover`, and falls back to
`initialize` if the server does not know that. A client's version,
capabilities, headers and `_meta` only affect the answers of `bx`. None of
them reaches Baxter or the server. A client that asks `initialize` for
another version gets 2025-11-25, as the specification says, and has to
stop if it does not know it.

A server with an older version can need an MCP session. Baxter starts a
new one for each operation and ends it afterwards. So agents never share a
session, and none is left when the access ends.

What is refused:

- Every method other than `tools/list` and `tools/call`, and those for the
  start of a connection. Resources, prompts, completion, subscriptions,
  tasks and logging are not available. `bx` announces only `tools`.
- Questions of a server while it runs a tool: sampling, elicitation, roots
  and results that ask for more input. The call fails.
- The HTTP+SSE transport of 2024-11-05, the versions 2024-11-05 and
  2025-03-26, and servers that only run as a local command.
- Streams that a server wants to resume. The call fails, and the message
  says that the tool may have run.
- Tools whose definition has a name that is not `[A-Za-z0-9_.-]`, that is
  there twice, or that has invalid `x-mcp-header` annotations. They are left out of the list.
- Arguments that are not properties in the input schema. Baxter does not
  check their types. The server has to do that.

Other limits:

- A server that keeps state in an MCP session loses it after each call.
- Progress and log messages of a server are dropped.
- Baxter caches tool definitions for at most a minute per server and
  credential. With MCP 2026-07-28 it honors the shortest [freshness
  hint](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)
  from discovery and every page of tools. A missing or zero lifetime
  means the next request fetches a fresh list. A policy cannot detect
  a change in what a tool does.
- Results are data from the server, and can try to mislead the agent.
  Baxter does not filter them.
- Baxter withholds a response that contains the token as text. That is for
  servers that repeat a request by mistake. A malicious server already has
  the token and can hide it in a result.

## Logs

The event `mcp_request` has the agent, the grant, the server, the tool and
the status, and neither the arguments nor the result. The owner page shows
the names of the arguments of a granted call. A call that `auto()` sends to
the policy agent is different: its model provider gets the arguments, and
the policy that it writes can have some of them. Policies are in the log
file and on the owner page.
