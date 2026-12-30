# Setting up `bx` on an agent host

This guide covers the agent side: installing `bx`, the environment it reads,
the wrapper symlinks, and enrolling a workspace. To deploy Baxter itself,
see [deploy.md](deploy.md). For the architecture, see [design.md](design.md).
Baxter serves per-topic reference docs through `bx docs <topic>`
(`bx docs` shows the overview and topic list); they are fetched from the
Baxter, so they work once the workspace is enrolled.

## 1. What you need

Ask the Baxter operator for the following.

| Item | Used as | Notes |
| --- | --- | --- |
| Agent origin | `BX_ORIGIN` | `https://host[:port]` of the agent QUIC listener. The host must be reachable over UDP (port `8443` in the example). |
| Pinned server leaf certificate (PEM) | `BX_SERVER_CERT` | `bx` pins this certificate's public key; it does not use the system trust store for Baxter. |
| Bootstrap token | `BX_CLIENT_TOKEN_FILE` or `BX_CLIENT_TOKEN` | 47 characters, `gwc_` prefix. One per client; used only to enroll (by `bx init`, or by the first command that needs Baxter). See [deploy.md §2](deploy.md#2-generate-keys-and-client-tokens). |

Install `bx` and its agent skill on Linux (`amd64` or `arm64`).
The native GitHub proxy requires procfs and memfd sealing.

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bx ./cmd/bx
install -m 0755 bx /usr/local/bin/bx
bx --version
bx skill install "$HOME/.claude/skills/bx-github-ssh-cloud-access"
```

`bx skill install <dir>` writes `SKILL.md` and `references/` in the
directory your agents use for skills. It replaces an earlier installation
completely. Use `bx skill install --intent-first <dir>` if agents should
begin by proposing a message. Both variants describe the same policy
system. `bx skill` and `bx skill --intent-first` print the respective guide.
Linux releases ship `bx_<tag>_linux_<arch>.tar.gz` with the `bx` binary and both skill variants.
[deploy.md](deploy.md#install-the-bx-cli-and-wrapper-symlinks) shows how
to verify the download and install `bx` and the selected skill.

## 2. Environment variables

`bx` reads its configuration from the environment on every invocation; there
are no equivalent flags. Only the canonical Baxter origin is persisted in the
workspace enrollment record when `bx` enrolls (and checked against `BX_ORIGIN`
on later commands).

### Connection and enrollment

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `BX_ORIGIN` | yes | — | Baxter agent origin, `https://host[:port]`. |
| `BX_SERVER_CERT` | yes | — | Clean absolute path to the pinned server leaf certificate PEM. |
| `BX_CLIENT_TOKEN` | to enroll | — | Bootstrap token inline. Set exactly one of this or `BX_CLIENT_TOKEN_FILE`. With either set, `bx` enrolls on its own when a command needs Baxter. |
| `BX_CLIENT_TOKEN_FILE` | to enroll | — | Path to a regular file holding the bootstrap token (one trailing newline is stripped). |
| `BX_DIR` | no | upward `.bx` search | Clean absolute path of the state directory, used exactly (no search, no fallback to `.bx`). Set-but-empty is an error. |
| `BX_CEILING_DIRECTORIES` | no | — | Colon-separated clean absolute paths that stop the upward `.bx` search. As with `GIT_CEILING_DIRECTORIES`, an entry cannot contain `:`; use `BX_DIR` for a workspace below such a path. |

`bx` strips `BX_CLIENT_TOKEN`, `BX_CLIENT_TOKEN_FILE` and `GATEWAY_MCP_TOKEN`
from every child process it starts.

### Networking and TLS

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `BX_CA_FILE` | no | — | Optional PEM bundle of extra roots for locally relayed tools. The loopback server's certificate is trusted automatically. |

### Tool-specific

| Variable | Default | Purpose |
| --- | --- | --- |
| `BX_SSH_HOST` | host of `BX_ORIGIN` | Alias for explicit Baxter SSH destinations. Box names and hostnames come from the catalog. |
| `BX_HCLOUD_PROJECT` | — | Select a Hetzner project when several are available. |
| `BX_CLOUDFLARE_GRANT` | — | Select a Cloudflare route for `bx cf` (`<scope>@<zone>` or `<scope>@account`). |
| `BX_ALLOW_MISSING` | unset | `1`: `bx run` omits variables whose raw grants or stored secrets are unavailable. |
| `BX_WRAP_DEPTH` | internal, managed by `bx` | Internal wrapper nesting counter (max 16). Do not set it yourself; omitted from `bx --help`. |

`bx --help` prints the same list (excluding internal `BX_WRAP_DEPTH`).

Typical shell profile for an agent:

```sh
export BX_ORIGIN=https://baxter.internal:8443
export BX_SERVER_CERT=/etc/baxter/tls/baxter.crt
export BX_DIR=/var/lib/agents/$USER/bx      # private, outside the workspace
export PATH=/usr/local/lib/bx/bin:$PATH     # wrapper symlinks, see below
```

## 3. Wrapper symlinks

When `bx` is invoked through a symlink whose basename is `aws`, `cf`, `gh`,
`git`, `hcloud`, `scp` or `ssh`, it runs `bx <tool> <args...>`. Both `gh` and `bx gh` require native `gh` later on `PATH`, including for help. Use `bx help gh` for wrapper help. No other names are recognised. Put the links in a dedicated
directory that comes before the native tools in `PATH`, and use plain `ln -s`
(no `-f`) so native binaries are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/bx/bin
for tool in aws cf gh git hcloud scp ssh; do
  ln -s /usr/local/bin/bx "/usr/local/lib/bx/bin/$tool"
done
export PATH="/usr/local/lib/bx/bin:$PATH"
```

Install only the links you want; `bx <tool> ...` works without any links.
Leave out the `cf` link on machines where `cf` is Cloud Foundry's CLI: the
link comes first in `PATH`, so it would hide Cloud Foundry's `cf`.

- `bx` never creates these links itself.
- All wrappers, including `git`, find the native tool on `PATH` after skipping
  every `PATH` entry that resolves to `bx` itself, so the wrapper directory
  cannot recurse into itself. `BX_WRAP_DEPTH` caps nesting at 16 in case several
  `bx` installs overlap.
- To use a native tool with your own credentials, call its full path (for
  example `/usr/bin/git`) or drop the wrapper directory from `PATH`. A native
  `git` started from inside `bx git` still inherits the transient
  `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless you clear them.

`bx` is also invoked as an SSH signing program by Git (`gpg.ssh.program`, see
[Git](#5-git)); that is set per invocation and needs no symlink.

## 4. Enroll a workspace

```sh
export BX_CLIENT_TOKEN_FILE=/run/secrets/bx_token
bx init     # optional: the first command that needs Baxter enrolls too
bx caps     # client policy and message availability
bx status   # grants and requests
```

- **Names.** Baxter names every agent; no one picks a name. It hands out
  an adjective-noun pair from word lists built into Baxter (for example
  `brisk-otter`), with a numeric suffix (`brisk-otter-2`) only when it cannot
  find an unused pair, and never hands out a name twice. The name identifies
  the agent in the audit log and on the approval and Agents pages, and gives
  it the branch namespace `agent/<name>/`.
- **Automatic enrollment.** With a bootstrap token set, any `bx` command that
  needs Baxter and finds no enrollment enrolls first, prints
  `bx: enrolled with Baxter as <name>` once on stderr, and continues.
  Without a token it fails with the usual "not enrolled" error.
- `bx init` generates an ML-DSA-65 key locally, enrolls, and stores the key,
  recorded origin, and a short-lived client certificate in the state directory.
  Certificates last six hours by default. After 15 minutes, the next command
  that uses the identity generates a new key and requests a certificate over
  mutual TLS. A running command also renews at that deadline. For example,
  `bx run make` keeps an existing identity alive during a long build. The timer
  stops when the command exits. It cannot enroll or switch identities.
  The first authenticated request with the replacement retires the previous
  key, including on existing connections. The agent keeps its identity,
  current authorizations and messages. An open SSH stream still ends by the expiry of
  the certificate it presented when it connected.
- **Idle workspaces.** Between commands there is no timer. An ordinary
  workspace needs a new enrollment when its certificate expires or it reaches
  `enrollment_expires_at` (shown by `bx caps --full` and `bx status`).
  See [Direct T3 connections](#direct-t3-connections) for bound workspaces.
  An old backup can still authenticate until its key is retired or expires.
  Keep bootstrap tokens out of backups because they allow fresh enrollments.
- **State location.** With `BX_DIR` set, `bx` uses that exact path and creates
  it `0700` when it enrolls; the parent directory of `BX_DIR` must already exist,
  pass ownership and permission checks, and be writable by the agent. With
  `BX_DIR` unset, `bx` searches upward from the working directory for `.bx`
  (stopping at `BX_CEILING_DIRECTORIES`) and uses the nearest `.bx` it finds.
  A new enrollment always goes to `.bx` in the current directory, never into
  an ancestor `.bx` that holds none.
- **Do not commit `.bx`.** `bx` does not write `.gitignore` files or check Git
  tracking. Prefer `BX_DIR` outside the workspace; otherwise add `.bx/` to
  your ignore file. Sandboxed or shared setups should always use `BX_DIR`
  (see [deploy.md](deploy.md#sandboxed-agents)).
- **Never replaced while valid.** `bx init` on an identity Baxter accepts
  reports it (`status: unchanged`) and changes nothing. An ordinary identity
  Baxter rejects (expired, client CA rotated, client cut off or removed) is replaced
  by `bx init`, or by the next command when its certificate expired or its
  renewal is refused. An enrollment for a different origin, or a rejected one
  found in a parent directory, is replaced only by `bx init --replace`.

## 5. Git

**Baxter signing and commit identity (opt-in, once).** To sign commits or
annotated tags with Baxter key, configure SSH signing and set `user.name`
and `user.email` to match the `commit_identity` printed by `bx caps --full`:

```sh
git config --global gpg.format ssh
git config --global user.signingKey bx:baxter
git config --global user.name "Baxter Bot"      # match commit_identity in bx caps --full
git config --global user.email "bot@example.com" # match commit_identity in bx caps --full
git config --global commit.gpgSign true          # optional: sign every commit
git config --global tag.gpgSign true             # optional: sign every annotated tag
```

Commit and tag signing require separate `sign.commit` and `sign.tag`
decisions. Both use the enrolled identity and pinned QUIC endpoint.
With `user.signingKey bx:baxter`, native `git` outside `bx`'s environment
fails to sign.
Signed pushes are not supported.

**Walkthrough.** Substitute your repository below. If the task requires
a new user instruction and `bx caps` reports `intents: true`, submit a
message first. Send the full approval URL to the owner, then run `bx wait`.

```sh
bx intent "Clone OWNER/REPO, sign a commit and push a change to my own branch."
bx wait
```

Run these commands once the policy permits the task.

```sh
PREFIX=$(bx caps --full | awk '/^branch_prefix: / { print $2; exit }')
bx git clone https://github.com/OWNER/REPO.git
bx git -C REPO checkout -b "${PREFIX}change"
bx git -C REPO commit --allow-empty -S -m "fix: handle empty response"
bx git -C REPO push -u origin HEAD
```

(In real work, stage files with `bx git -C REPO add ...` instead of passing
`--allow-empty`.)

**What `bx git` changes.** No git configuration on disk (when an invocation
contacts Baxter, `bx` may still renew the workspace certificate and update
its enrollment record in the state directory). For each invocation it adds
transient environment settings (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`): a `url.ssh://git@bx.invalid/.insteadOf`
rewrite for GitHub URLs, a QUIC transport helper, and `gpg.ssh.program` pointing
to `bx`. It never sets `gpg.format`, `user.signingKey`, `user.name`,
`user.email` or `*.gpgSign`. When `BX_ORIGIN` and a bootstrap token are set and the workspace has no usable
enrollment, `bx git` enrolls once before starting `git` (warning and continuing
on failure); once enrolled, local commands that neither sign nor contact a
remote never contact Baxter. Native `git` run outside `bx`'s environment
never uses Baxter credentials for GitHub or signing (with the wrapper symlink
on `PATH`, bare `git` invokes `bx git`, and a native `git` started inside a
wrapped `bx git` inherits its routing environment). With the `ssh` symlink on
`PATH`, any `git` that talks SSH to Baxter host, `/usr/bin/git` included,
goes through `bx ssh`.

**Pushing.** Each branch update needs `git.push` on the destination
repository and branch. Use `git.delete_branch` for branch deletion.
Tags have separate `git.create_tag`, `git.move_tag` and `git.delete_tag`
operations. Review the [custom Git host setup](git-hosts.md) for private
servers, host keys and case handling.

**Registering the key on GitHub.** `bx caps --full` prints `signing_public_key` and a
ready-made `git_signing_config` line. Add `signing_public_key` to GitHub as an
SSH *signing* key, or to `gpg.ssh.allowedSignersFile` as
`<email> <signing_public_key>`.

**Signing with your own key.** Leave `user.signingKey` pointing at your own key
(or use `gpg.format=openpgp`/`x509`). `bx git` passes these through unchanged
and makes no Baxter calls for signing.

Details: `bx docs git`, `bx docs ssh`.

## 6. Requesting access

`bx caps` shows your identity, client policy and whether the client can
submit messages. `bx caps --full` adds connection and signing details.
The optional `baxter.catalog` operation exposes configured targets.
`bx status` shows the session and requests. See `bx docs requests`
for the exact commands and refusal codes.

Each client has a Datalog policy. An `allow()` decision permits a request.
A `deny()` decision vetoes it. Without a matching decision, Baxter denies
the request. The operator can delegate individual operations through
`approval()`, `auto()` or both.

### Owner review

For operations covered by `approval()`, submit a Datalog proposal. The
owner can inspect the policy, its imports and its lifetime before deciding.
The approved rules can authorize only operations the client policy
routes to that review.

```sh
printf '%s\n' 'allow() :- request("sign.commit").' >signing.dl
bx request --policy signing.dl
bx wait
```

Use `bx intent list` to inspect approvals. `bx intent rm <id>` withdraws
a reviewed policy, or a message and all earlier messages. This prevents
an agent from selectively undoing a later restriction. Ending a single
live authorization with `bx rm --grant <id>` cannot prevent a policy
from allowing another call.

### Policy agent

For operations covered by `auto()`, Baxter uses a policy agent. Configure
the sources of user instructions in the same `policy-agent` section.
Choose one source or several.

- `intents: true` lets the agent propose a message with `bx intent`. The
  owner must approve its exact text. Approved messages accumulate and
  stay available for later policy updates until withdrawn or expired.
  With only intents enabled, Baxter never reads a conversation.
- `t3` reads a conversation through T3's MCP service or a local Unix bridge.
  A conversation-only installation can omit `intents`.
- `slack` reads what the owner types in one [Slack thread per agent](#slack-threads).

```yaml
owner: alice
clients:
  build:
    token-hash: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
    policy: |
      gh_read_repo("acme/widgets").
      allow() :- request("git.fetch", "github.com/acme/widgets").
      approval() :- request("sign.commit").
      auto() :- request("git.push", "github.com/acme/widgets", Branch),
                matches(Branch, "agent/{agent}/.*").
policy-agent:
  api-key: REPLACE_ME
  intents: true
  # t3:
  #   client: build
  #   endpoint: https://t3.example.net/mcp
  #   token: REPLACE_ME
  #   # Optional for HTTPS. See "Pin the T3 server key" below.
  #   # spki-pins: ["sha256:REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"]
```

Replace the example token hash and protect the API key with SOPS.
Keep the client policy narrow. The model receives the instructions,
request facts and [helper documentation](policy-helpers.md). It can
update its policy when another request needs consideration. A refused
operation remains refused unless a later evaluation permits it. The model
cannot change the client policy. The owner's History page records
messages by source, requests and resulting policies for the live session.

### Direct T3 connections

Configure `client`, `endpoint` and `token` together. Use a dedicated
Baxter bootstrap client for this T3 installation. Other clients
can use approved messages when `intents` is enabled. Keep the T3 bearer
on the Baxter server and encrypt it with SOPS alongside the model API key.
Use a dedicated [T3 MCP session](https://t3.codes/docs/outside-agents)
with subject `mcp-client` and only the `orchestration:read` scope. The token
can read other conversations on that server. Protect it accordingly.
Rotate it before expiry and reload Baxter. The Baxter server contacts
T3 directly. `bx` never receives the MCP credential.

Use HTTPS for another machine. On the same machine, an address such as
`http://127.0.0.1:3773/mcp` also works. The endpoint must end in `/mcp`
and have no user info, query or fragment. Use a stable URL. Changing it
disables enrollments bound to the old source. Rotating the token or TLS
keys preserves their identity.

Run `t3 mcp url` on the T3 host to check the advertised endpoint. If T3
listens on loopback, `t3 serve --tailscale-serve` can expose the T3
service over HTTPS inside the tailnet. Another option is a reverse proxy
with an operator-managed key. Use the HTTPS URL ending in `/mcp` on
Baxter. Restrict access to the intended devices. A pin authenticates the
proxy, so protect its key and the local T3 listener from the agent.

#### Pin the T3 server key

By default Baxter verifies the HTTPS certificate chain, dates and hostname.
To also require a specific public key, set `policy-agent.t3.spki-pins` to a
list of one or two distinct SHA-256 digests of the leaf certificate's
SubjectPublicKeyInfo (SPKI). If a reverse proxy handles HTTPS, use its
leaf certificate. A mismatch stops the TLS handshake before Baxter sends
the MCP credential. Pins require HTTPS, including on loopback.

Obtain the public certificate from the operator over a trusted channel.
To print the pin from that copy, run this in Bash.

```bash
set -o pipefail
digest=$(openssl x509 -in t3-leaf.pem -noout -pubkey |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -r) && printf 'sha256:%s\n' "${digest%% *}"
```

Renewing a certificate with the same key keeps the pin valid. To change
keys, add the next pin, reload Baxter, switch the server key, then remove
the old pin and reload again. If the HTTPS service generates a new key
automatically, arrange to update the pins or leave `spki-pins` unset.
[Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve)
terminates HTTPS on the T3 host and
[can change the key on renewal](https://github.com/tailscale/tailscale/blob/main/feature/acme/cert.go#L739-L769).

#### Enroll a thread

Give each independent thread a private, persistent Baxter workspace.
[Share that workspace with its local subagents](#share-a-t3-enrollment-with-subagents)
when they should act as the same agent. Upgrade `bx`
before enabling the integration. An existing unbound identity for the
selected client needs a fresh enrollment. The first command that needs
Baxter, or an explicit `bx init`, uses `T3CODE_THREAD_ID` automatically
when the pinned gateway asks for an identifier. No T3 change or startup
network call is required.

**First claim wins.** The environment variable is a claim an agent can
change. Anyone with this client’s bootstrap access who knows an unused
ID can claim it first. Running `bx init` immediately at startup reduces
this window. Protect the T3 server, its data and other threads' workspace
files from the agent. Use the operator-controlled bridge below if the
launcher cannot accept this first-claim risk.

Baxter permanently binds the thread ID to one agent in the enrollment
namespace. A second workspace cannot take it. Normal key rotation keeps
the binding. After certificate expiry the original workspace can use
its current or staged key and the bootstrap credential to resume the
same agent. This does not extend `max-identity-age` or restore expired
grants. A revoked or expired enrollment, or loss of the workspace key,
requires a new thread.

On first use, `bx` generates a key and sends a certificate signing request
without a thread ID. For the selected client, Baxter requests the ID
without allocating an agent. Then `bx` saves the key in the private
workspace and syncs it to disk before sending the claim. The private key
stays on the agent host.

If enrollment stops, keep `pending-claim.json` private and run `bx init`
in the same workspace and T3 session. Baxter checks for the original
claim under the enrollment lock. It returns the same identity if the
key matches, or registers the saved key if the claim never arrived.
After saving the certificate, `bx` removes the pending file.

For `auto()` the first read starts at the beginning of the bound thread
and follows T3's page and text continuations. Baxter saves the verified
messages and cursor encrypted in SQLite. Subsequent checks reread the
last eight messages and anything newer. The warmed connection belongs
to that enrollment only. An unchanged short tail takes one HTTP request.
When the policy agent writes a rule, Baxter checks again before publishing
it. A new user instruction during the write supersedes the result.

**Send a new message to change or withdraw instructions.** T3 does not
supply a version for the older prefix. A changed tail or a rewind causes
a fresh read. Silent edits before the overlap can go undetected.
For a multi-page read, a moving thread timestamp requires another
matching sequence. Only direct web and mobile user messages supply
instructions. T3 can omit `sourceThreadId` or name the same thread.
Messages with a sender, another source thread, a subagent marker or
nonlocal visibility cannot authorize a request. If T3 combines a question
with the user's answer in a single user message, Baxter treats both as
user input.

A failed, incomplete, closed or mismatched thread suspends conversation
decisions even when approved messages are also configured. A first read
has up to a minute. Subsequent reads and individual RPCs have up to 20
seconds. A read allows at most 512 thread calls and 8 MiB of text.
The operational log's `auto_decision` events show the number of reads
and pages and the time spent fetching, summarizing and writing policy.
For a successful MCP read, `conversation_user_messages` counts all T3
user-message entries and `conversation_direct_messages` counts those
attributed to the user. A relay or delegated task can raise the first
count alone. A nonzero `conversation_unknown_sources` produces a warning.
Check the T3 version and run the [compatibility test](#check-t3-compatibility)
before changing permissions. These counts describe the last complete
snapshot and contain no message text or identifiers.

A disconnected caller cannot obtain a grant. A model call already in
progress can finish the policy update for a later request while the
session and instructions remain valid.

#### Share a T3 enrollment with subagents

Run the [launcher helper](../examples/t3/baxter_t3.py) once per agent
launch, **on the trusted T3 host before sandboxing**. Use Python 3.10+
and the T3 CLI for the same local T3 installation. Supply the actual
`T3CODE_THREAD_ID` from T3 and fixed paths controlled by the operator.
For example, with the helper from the `bx` archive installed on the host,
run this command from the launcher.

```sh
/usr/local/bin/baxter_t3.py --t3 /opt/t3/bin/t3 \
  --base-dir /home/agent/.t3 --storage /home/agent/.baxter
```

The helper asks T3 for thread metadata with `t3 thread show --messages 0`.
It follows only local `subagent` relationships, including nested delegations.
A fork starts a separate tree. An invalid, closed, moved, remote or
unresolvable thread stops setup. Do not fall back to a child enrollment.

Parse the JSON result in the launcher. Replace any inherited values for
both settings. Keep `T3CODE_THREAD_ID` unchanged for tools addressing the
child.

- `BX_T3_ROOT_THREAD_ID` selects the conversation for the initial claim.
- `BX_DIR` is `<storage>/<SHA-256 of root ID>/state`. Expose only its
  private parent directory to the sandbox, at the same absolute path.
  Bind a checked directory descriptor to avoid symlink races. Keep the
  other identities, T3 state and T3 credentials outside the sandbox.
  Any inner tool wrapper must use this selection and skip a second lookup.

Use the parent's existing directory layout when upgrading. If it differs,
map the resolved root to the original workspace in the trusted launcher.
Do not copy a key or move an existing claim. The first caller, including a
child in a separate checkout, enrolls that workspace. A later caller can
finish an interrupted claim with the saved key. All callers share approvals,
credentials, audit identity and policy history. The policy agent reads the
root conversation. A delegated prompt cannot authorize work on its own.

Upgrade `bx` **before** enabling this launcher. A previous client ignores
the root setting. Without the launcher, `bx` continues using the current
thread. Sharing needs access to one private workspace on the same host.
The [first-claim risk](#enroll-a-thread) still applies. Never let an agent
choose which workspace to mount.

#### Check T3 compatibility

Run this from a Baxter checkout before upgrading T3. It starts an isolated
loopback server with a temporary home and synthetic messages. It needs no
live credentials, provider or access to existing conversations. CI runs
the same check with the pinned T3 distribution.

```sh
BAXTER_TEST_T3=/opt/t3/bin/t3 go test -count=1 -tags=e2e \
  -run '^TestIntegrationRealT3$' ./e2e
```

If T3 changes its storage schema, update the disposable SQL fixture.
Production uses only the T3 CLI for launch and MCP for conversations.

### Long conversations

Only user messages and approved instructions advance the policy agent's
history. Between them Baxter keeps the last three agent or tool messages,
up to 8,000 characters apiece. When more than 64 KiB of new conversation
has accumulated, the policy model summarizes older exchanges in batches
and keeps about 24 KiB of recent exchanges. Each summary call counts
toward `max-calls-per-minute`. Baxter saves the rolling summary with a
fingerprint of the screened conversation prefix. After restart it
reuses a matching checkpoint and rebuilds one whose input changed.
Detected edits or withdrawals also invalidate the old goal and policy
for the next model request.

The summary provides background. Baxter checks policy quotes against
original messages and keeps user instructions verbatim. A bare agreement
cannot justify a write when its proposal has been removed or cut off.
If the rendered conversation still exceeds 400,000 bytes or a summary
fails, Baxter refuses the decision.

### T3 conversation bridge

As an alternative to a direct connection, configure only
`policy-agent.t3.socket`, for example `/run/baxter/t3.sock`.

The operator supplies a local HTTP service listening on the configured
Unix socket. This is an integration contract. Installing Baxter alone
does not install a T3 bridge. Protect the socket from the agent. Bind
each authenticated enrollment principal to its thread on the trusted side.
The client cannot select a thread or upload a transcript.

Baxter calls `GET /v1/conversation?principalId=<url-encoded-principal>`.
Return the same principal, `hasMore: false` and all messages oldest first.
A minimal response has this shape.

```json
{
  "principalId": "sha256:<enrollment-digest>",
  "hasMore": false,
  "items": [
    {"type":"user_message","createdBy":"user","creationSource":"web",
     "text":"Read the widgets repository.","textTruncated":false,
     "updatedAt":"2026-01-01T00:00:00Z"}
  ]
}
```

Only direct user messages from `web` or `mobile` carry user authority.
Agent text, tools and messages relayed by other threads cannot grant
access. Supply complete text and ordered timestamps. Baxter rejects
redirects, incomplete or mismatched responses and responses over 8 MiB.
The request timeout is five seconds. This integration does not traverse
child threads.

### Slack threads

Use `policy-agent.slack` to give the policy agent instructions in Slack.
Only the operator can bind a thread to an enrolled agent. You can enable
[review alerts](#slack-alerts-for-pending-reviews) independently.

> **An agent must have no way to post as the owner.** Slack shows a message
> sent with a [user token](https://docs.slack.dev/authentication/tokens) as
> if the person wrote it. Before you enable this, check that no agent can
> reach a Slack user token (`xoxp-`) of the owner, a Slack connector or MCP
> server that the owner signed in to, a workflow that posts for the owner,
> or a browser or desktop session of the owner. This includes other
> integrations and other machines. Whoever can post, edit or delete as the
> owner can instruct the policy agent. Baxter ignores posts that Slack marks
> as sent by an app, but Slack does not promise to mark all of them.

1. Create an [internal Slack app](https://api.slack.com/apps) in your own
   workspace for Baxter. Give the bot `channels:history` for a public
   channel or `groups:history` for a private channel. An internal app gets
   [at least 50 reads per minute](https://docs.slack.dev/reference/methods/conversations.replies).
   Some externally distributed apps get only one, which can prevent Baxter
   from verifying a policy before it takes effect.
2. Install it, keep the bot token (`xoxb-`) on the Baxter server and
   encrypt it with SOPS. It can read all channels the bot is in, so invite
   the bot only to the channel for this. Token rotation is not supported.
3. Enroll the agent. Use the permanent agent ID shown by `bx caps` or the
   Agents page. Changing the display name has no effect on the binding.
4. Start a thread and choose **Copy link** on its first message. For
   `https://acme.slack.com/archives/C0123ABCD/p1767225600000100`, the
   channel is `C0123ABCD`. Drop the `p` and put a dot before the last six
   digits to get the thread timestamp `1767225600.000100`.
5. Find the workspace ID (`T...`) in the URL of the Slack web app and use
   **Copy member ID** in your profile for the owner ID (`U...`). Add the
   binding and reload Baxter. The client's policy must use `auto()` for the
   operations the policy agent can decide.

```yaml
policy-agent:
  api-key: REPLACE_ME
  slack:
    token: xoxb-REPLACE_ME
    workspace: T0123ABCD
    owner: U0123ABCD
    threads:
      - agent: brisk-otter
        channel: C0123ABCD
        thread: "1767225600.000100"
```

An agent has at most one thread, and a thread has one agent. An agent
without a thread does not get instructions from Slack. `intents` can be on
too. `t3.socket` cannot be combined with `slack`. If an agent has both a T3
conversation and a Slack thread, Baxter refuses its `auto()` requests.
Changing a binding ends what the old one gave.

**Write complete instructions.** For example, “Push the relay fix to dev
in acme/widgets.” A bot can edit a question after you answer it. Baxter
therefore withholds other participants' text from the policy agent.
A reply like “yes, do that” gives it no task or target to authorize.

| In the owner's message | What Baxter does |
| --- | --- |
| Text, lists, links, inline code | Uses it as the instruction. |
| Quotes and code blocks | Shows them to the policy agent as pasted text, which cannot give permission. |
| Files, previews, forwarded messages | Tells the policy agent they were present and omits the contents. |
| Struck out text | Replaces it with a marker. |
| An edit before the owner's next message | Uses the new text. |
| An edit at or after the owner's next message | Refuses the thread because the order is ambiguous. |
| A deleted message | Removes its effect, including any restrictions. Workspace admins may be able to delete the owner's messages. |
| Anything it does not recognize | Refuses the thread. Some file uploads can be such messages. |

If Baxter refuses the thread, delete the message in question and write it
again. Deleting the first message closes the thread for good.

Baxter reads the whole thread for each `auto()` decision and checks again
before applying a new policy. It refuses the request if a read fails,
takes more than 30 seconds, exceeds 25 pages (about 5,000 messages), or
returns incomplete or inconsistent pages. All agents using the app share
its read limit.

The History page labels messages from the thread as **Slack**. If a read
fails, look for `conversation_problem` in the `auto_decision` event.
Examples include `not_in_channel`, `missing_scope` and
`owner_message_edited_after_later_one`. If `conversation_unknown_sources`
is nonzero, check which app posted as the owner.

### Slack alerts for pending reviews

Baxter can post a link in Slack when an agent asks for a review. The
owner follows the link, signs in to Baxter and approves or declines there.
This works with and without a policy agent.

Create a separate internal app with only the `chat:write` scope and invite
it to the channel. For a direct message, use your member ID as `channel`.

```yaml
notifications:
  slack:
    token: xoxb-REPLACE_ME
    workspace: T0123ABCD
    channel: C0123ABCD
    mention: U0123ABCD # optional
```

The alert includes the Baxter instance, agent ID, review type, link and
expiration time. It omits all agent-written text. The owner's device needs
network access to the review page.

Each pending review gets at most one alert, even on repeat submissions.
Baxter skips reviews that have already closed and limits each agent to
five alerts in ten minutes. It retries only when Slack returns a rate
limit. If delivery fails, the link printed by `bx` still works. Alerts
stay unchanged after a decision. See `review_alert_sent`,
`review_alert_failed` and `review_alert_skipped` in the log.

## 7. Other tools

| Command | What it does | Docs |
| --- | --- | --- |
| `bx gh ...` | Run native `gh` through the Baxter proxy. | `bx docs github` |
| `bx aws ...` | Run the AWS CLI through Baxter's local relay. | `bx docs aws` |
| `bx hcloud ...` | Run the Hetzner CLI through Baxter's local relay. | `bx docs hcloud` |
| `bx cf ...` | Native Cloudflare `cf` with its API requests sent through Baxter. | `bx docs cloudflare` |
| `bx ssh <account>@<box> [cmd]` | Open a shell or run a command by box name or hostname. Other hosts use native `ssh`. | `bx docs ssh` |
| `bx scp file <account>@<box>:/path` | Copy files over SFTP. Legacy `-O` requires command access. | `bx docs ssh` |
| `bx run PROG [ARGS...]` | Run a program with AWS/Hetzner access, forwarding bearers, raw or stored secrets. | `bx docs run`, `bearers`, `raw`, `tokenize` |

### AWS

Run the installed CLI with `bx aws --region us-east-1 ec2 describe-instances`.
If the `aws` symlink comes first on `PATH`, the same command starts with
`aws`. For a script using boto3, use
`AWS_DEFAULT_REGION=us-east-1 bx run python report.py`.

Baxter derives each permission from the request. An EC2 description uses
the action and region. An S3 object read also includes the exact object ARN.
See `bx docs aws` for the supported requests.

## 8. Troubleshooting

| Message | Fix |
| --- | --- |
| `BX_ORIGIN is not set` / `BX_SERVER_CERT is not set` | Export both (section 2). `BX_SERVER_CERT` must be a clean absolute path. |
| `no bootstrap token; set BX_CLIENT_TOKEN or BX_CLIENT_TOKEN_FILE to enroll` | Enrolling needs exactly one of them. |
| `bootstrap token must be 47 characters with prefix "gwc_" ...` | Wrong or truncated token; get a fresh one from the operator. |
| `BX_DIR is set but empty; ...` | Unset `BX_DIR` or give it an absolute path. |
| `workspace not found; run "bx init" to enroll` | No bootstrap token is set and the explicitly set `BX_DIR` does not exist yet, or (when `BX_DIR` is unset) no `.bx` exists above the working directory. Set the bootstrap token (then any command enrolls), or point `BX_DIR` at the existing state directory. |
| `client certificate expired` | Run `bx init` in the original workspace with the bootstrap credential. A T3-bound agent can resume within its enrollment lifetime. Ordinary clients receive a fresh name and no grants. |
| `enrollment has expired`, `enrollment is disabled` or `client certificate issuer changed` | Check the client configuration. For an ordinary client, `bx init` replaces a rejected identity. A retired T3 enrollment needs a new thread. |
| `external_id_required` or `external_id_bound` | Check that T3 supplied the thread ID and that the original workspace is still available. A claimed ID cannot move to another agent. |
| `... holds the enrollment <name> for <origin>, not for <BX_ORIGIN> ...` / `Baxter no longer accepts <name> (...), and its enrollment is in the parent directory ...` | `bx` does not replace these on its own. Run `bx init --replace` to replace that enrollment, or set `BX_DIR` to a different directory to keep it. |
| `the Baxter server is locked; an operator must unlock it before agents can use it` | Ask the operator to unlock Baxter. Offline `bx git` commands still work. |
| `bx <version> is too old. Upgrade bx to <min> or later.` | Install a newer `bx` (Baxter returned HTTP 426). |
| `missing sign:commit grant` | Check the `sign.commit` decision and the advice returned by Baxter. |
| `missing sign:tag grant` | Check the `sign.tag` decision. Commit signing does not cover tags. |
| `bx <tool>: <tool> not found in PATH` | Install the native tool; the wrapper directory alone is not enough. |
| `wrapper nesting limit exceeded (max 16); check PATH for duplicate bx binaries` | Remove duplicate `bx` installs or wrapper directories from `PATH`. |
| `SSH destination host does not match Baxter SSH host; ...` | Use the Baxter SSH hostname in the destination and in `BX_SSH_HOST`. |
| `invalid Baxter service CA: set BX_CA_FILE ...` | Leave `BX_CA_FILE` unset or supply an absolute path to a PEM file with extra trusted roots. |
