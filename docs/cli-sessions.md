# Claude Code, Codex and ACP agents in a terminal

With `bx-session`, the [policy agent](setup.md#policy-agent) can decide `auto()`
requests from what you type to Claude Code, Codex or an
[Agent Client Protocol (ACP)](https://agentclientprotocol.com/protocol/v1/overview)
agent. T3 is optional.

`bx-session` is a Linux terminal client. It reads your keys, records each message where the agent
cannot write, and only then passes the message on. The program and its tools run
in a sandbox, or behind an SSH or container boundary that you have.

```
 your terminal ── bx-session ──pipes──▶ Claude Code / Codex / ACP agent, tools, bx
                      │                  (sandbox, SSH account or container)
                      ▼
                   journal ◀── bx-session bridge ◀──Unix socket── Baxter
```

## What Baxter trusts

A message counts as yours only if `bx-session` read it from the controlling terminal
that you started it in. These never count, whatever they say about their author:

| Source | Why not |
| --- | --- |
| Transcripts in `~/.claude` and `~/.codex` | The agent can write them. |
| Claude Code hooks such as `UserPromptSubmit` | Claude Code [also runs it](https://code.claude.com/docs/en/hooks#userpromptsubmit) for scheduled tasks, reports of background subagents and messages of other sessions, and the input does not say which. The agent can also run the hook's command. |
| `user` lines in program output, including ACP `user_message_chunk` | The program can create them. `codex queue` lets the agent add one. |
| ACP history replayed by `session/load` | The agent controls that history. Baxter already has the journal of the session. |
| Standard input, arguments, files and environment variables | A script can fill them. Without a terminal `bx-session` stops. |
| `/allow` for a tool | It is about the program's own permission. The command in it is the agent's. |

Pasted text is marked. The policy agent sees it as something you did not
necessarily write, so it cannot be the reason for a permission. Type the
instruction itself. This needs a terminal with bracketed paste, as current
ones have. In another terminal a paste looks typed.

The policy agent also sees the messages of the main agent, for what a "yes" is about.
They cannot allow anything on their own. If a message arrives while you are typing,
a short answer does not count for it: say what you mean in words.

### Limits

- **Your side has to be yours.** Anything that runs as you outside the boundary,
  such as another agent, an editor extension or a shared `tmux`, can type
  into your terminal or change the journal. Do not run other agents in that
  account without a boundary of their own. `bx-session` cannot detect this.
- **It does not judge what you say.** An agent can talk you into a yes. Keep the
  client policy narrow, and put `approval()` or `deny()` on what a conversation
  must not decide.
- **The network is shared** in the local sandbox, as the program needs its provider.
  The agent can reach services on `localhost`. Keep one that can type into a
  terminal or run commands behind a password, or use a separate machine.
- **The rest of the file system is readable** in the local sandbox, as far as you
  can read it, apart from your home, `/tmp` and `/run`.
- **Images, the programs' own full-screen interface and `/login` are not available.**
  Text and commands such as `/compact` go to the program.

Where these conditions do not hold, keep using your coding agent with an ordinary
client. [Messages you approve](setup.md#policy-agent) (`intents`) and
[Datalog approvals](policy-helpers.md) work there as before.

## Set up Baxter

Add a client for these sessions, with its own bootstrap token. An agent of this client
that `bx-session` did not start has no conversation, and Baxter refuses its `auto()`
requests. Other clients keep their sources, T3 included.

```yaml
clients:
  terminal:
    token-hash: "sha256:REPLACE_ME"
    policy: |
      auto() :- request("git.push", "github.com/acme/widgets", Branch),
                matches(Branch, "agent/{agent}/.*").
      approval() :- request("sign.commit").
policy-agent:
  api-key: REPLACE_ME
  intents: true # optional: approved messages as well
  cli:
    client: terminal
    socket: /run/baxter/cli.sock
```

Keep the path. Changing it disables the enrollments made under the old one.

## Run the bridge

`bx-session bridge` answers Baxter's reads on a Unix socket. It has no way to add a
message, and serves a conversation only while its `bx-session` is running. Install
[the user service](../examples/systemd/bx-session-bridge.service), or run it by hand:

```sh
bx-session bridge
```

By default the bridge listens at `$XDG_RUNTIME_DIR/bx-session/bridge.sock`.
Use a directory under `/run` or put the socket directly in the private
`--data` directory. The directory must only be writable by its owner.
Baxter has to reach that socket at `policy-agent.cli.socket`.

- **On the same machine**, give `--socket` a directory that Baxter's group can enter, for
  example with the line `d /run/bx-session-bridge 2750 you baxter` in `/etc/tmpfiles.d`.
  The socket is `0660`. The sandbox hides `/run` even from read-only mounts.
- **On another machine**, let the machine of Baxter fetch it over SSH, as the user that
  Baxter runs as. Use a key for this alone.

  ```sh
  ssh -N -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes \
    -L /run/baxter/cli.sock:/run/user/1000/bx-session/bridge.sock you@workstation
  ```

One Baxter reads one bridge. If the bridge or the tunnel is down, `auto()` requests
fail and nothing else changes.

## Start a session

Set `BX_ORIGIN`, `BX_SERVER_CERT` and the bootstrap token
[as for `bx`](setup.md) in your shell, and go to the project.

```sh
bx-session claude
bx-session codex -- -c model_reasoning_effort=high   # after --: for the program
bx-session acp -- opencode acp
bx-session acp -- copilot --acp --stdio
bx-session claude --rw ../shared --ro ~/go --env GOFLAGS
bx-session list
bx-session resume cli-0f3c…
```

| Input | |
| --- | --- |
| text, Enter | A message, also while the agent works. `\` at the end continues the line. |
| `/allow 3`, `/deny 3` | Answer request 3 of the program to run a tool. |
| `/answer 4 the dev branch` | Answer question 4. Your words count for Baxter, a bare number does not. |
| `/stop`, Ctrl-C | Interrupt the agent. |
| `/quit`, Ctrl-D | End the session. |

Lines with a bar or another mark in front are the agent's. Only `bx-session:` lines are
from `bx-session`.

**To withdraw a permission, say so.** The message is recorded before the agent gets
it, and Baxter reads the conversation again for each request. To stop everything at
once, quit: Baxter refuses all `auto()` requests from then on, even if a copy of the
agent's key is still in use somewhere. A crash of `bx-session` has the same effect.

**Resuming** opens the same conversation for the same Baxter identity, so your earlier
instructions hold again, as do your later limits on them. Start a new session for
work that should not have them. If a message cannot be recorded, the session ends.
A conversation can have 8 MiB.

**Subagents** use the identity of the session. Only your terminal input can
give them an instruction that Baxter trusts.

**Two sessions never share** an identity, a conversation or a permission. The permanent
binding is made with `bx init` before the agent starts, and is the same as
[for a T3 thread](setup.md#enroll-a-thread). It ends with the identity
(`max-identity-age`). History in the web interface shows such messages with
“Claude Code via bx-session”, “Codex via bx-session” or “ACP via bx-session”.

## Run an ACP agent

Use `bx-session acp [flags] -- PROGRAM [arguments...]` with an installed
agent that speaks ACP v1 over standard input and output. The command after
`--` runs inside the selected boundary. For example, an agent installed
on an SSH host can use the same local terminal and Baxter bridge.

```sh
bx-session acp --ssh agent@devbox --workspace /home/agent/widgets -- opencode acp
```

`bx-session` is the ACP client. You type directly in its terminal. It sends
text prompts, displays replies and tool requests, and handles cancellation.
It offers no access to the operator's files or terminal through ACP. The agent
needs its own tools and must already be able to authenticate where it runs.
Editor connections, HTTP transports and interactive ACP login are unsupported.

- If you type during a turn, Baxter records the message immediately. The agent
  receives it when the turn ends. `/stop` cancels the turn and drops queued
  prompts. Everything you typed stays in the journal.
- `/allow` selects `allow_once`. `/deny` selects `reject_once` or cancels
  the request. Ambiguous requests and those offering only a permanent grant
  are declined. These choices never grant Baxter access.
- `bx-session resume` uses [`session/resume` or `session/load`](https://agentclientprotocol.com/protocol/v1/session-setup)
  when the agent supports one. The bridge only serves the original journal
  after the agent confirms the session is open. If neither is supported, start
  a new session.
- The launcher saves the command and arguments for resume. Keep credentials
  out of them. Use the agent's own login or explicitly pass a variable by
  name, for example `bx-session acp --env OPENAI_API_KEY -- opencode acp`.

## Where the agent runs

### The local sandbox

This is the default. It needs `bubblewrap`, unprivileged user namespaces and Linux 6.12
or later with Landlock. Without them `bx-session` does not start the agent.

The agent has its own processes and `/tmp`. It cannot reach your terminal, the SSH agent,
the desktop, `tmux`, abstract Unix sockets, the journal, the bridge or the bootstrap token.
It can change the project directory, what you add with `--rw`, and its home.

Claude Code and Codex share `~/.local/share/bx-session/home` by default.
ACP programs get `home-PROGRAM` in the same directory, for example
`home-opencode`. Programs with the same executable name share that home.
Use `--home` for separate profiles, including different agents launched by
the same runner. Your own `~/.claude`, `~/.codex`, `.gitconfig` and `.ssh` are not in it.
Log in there once, before the first session:

```sh
mkdir -p -m 700 ~/.local/share/bx-session ~/.local/share/bx-session/home
HOME=~/.local/share/bx-session/home claude auth login
HOME=~/.local/share/bx-session/home codex login
```

After the agent has run, avoid using that home outside the sandbox. It may
hold hooks that an agent wrote. To log in again, use a new directory with
`--home`. The Claude Code and Codex modes also pass on provider variables
such as `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`.
For ACP, select provider variables individually with `--env`.

If the program is installed in your home, show its directory, for example
`--ro ~/.local/share/claude`. The programs in it must not be writable to the agent.

Codex has a sandbox of its own that may not start inside this one. Then use
`--codex-sandbox danger-full-access`. The commands stay in the sandbox of `bx-session`.

### An SSH account or a container

Use this for a stronger boundary, or for macOS and older kernels on the agent's side.
Only the pipes of the program cross it. No terminal, agent or port is forwarded.

```sh
bx-session claude --ssh agent@devbox --workspace /home/agent/widgets
bx-session codex --container widgets --workspace /work   # podman, or --engine docker
```

Install and log in to the program there, and [set up `bx`](setup.md) with the
token of the `terminal` client in the environment of non-interactive commands. SSH must
work without a prompt. Run `bx-session` on your side: the agent's account must not have
access to yours, such as an SSH key for it or its Docker socket.

Each session has an identity in `~/.local/state/bx-session` there. Sessions in the same
account can read each other's keys, and one could claim the ID of another
[before it does](setup.md#enroll-a-thread). Use an account or container for each if
that matters.

## Check the programs

The interfaces used are [`claude -p` with `stream-json`](https://code.claude.com/docs/en/headless),
[`codex app-server`](https://developers.openai.com/codex/app-server/) and ACP v1.
The real program tests exercise Claude Code 2.1.358, codex-cli 0.180.0,
OpenCode 2.7.0 and GitHub Copilot CLI 1.0.129. They use a local model fixture
and need no login. Set the variables for the programs you want to test.

```sh
BAXTER_TEST_CLAUDE=$(command -v claude) BAXTER_TEST_CODEX=$(command -v codex) \
  BAXTER_TEST_OPENCODE=$(command -v opencode) BAXTER_TEST_COPILOT=$(command -v copilot) \
  go test -count=1 -tags=e2e -run '^TestIntegrationReal(Claude|Codex|ACP)$' ./e2e
```

A program that sends something `bx-session` does not know can lose a feature or end the
session. It cannot add an instruction.
