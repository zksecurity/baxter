# Baxter architecture

Baxter serves agents and operators on separate ports.

- **Agent QUIC listener (`listen.addr`, UDP `8443` in the example).** `bx`
  pins the server public key and uses TLS 1.3. HTTP/3 permits connections
  without a client certificate for `/gw/v1/enroll` and `/gw/v1/enroll/check`.
  These routes require the bootstrap credential. Resuming a bound identity
  also requires a signing request from its current or staged key.
  Operations on an enrolled identity, including certificate renewal,
  require mutual TLS. Baxter also checks that a forwarding bearer belongs
  to the authenticated identity. Git and box sessions use `baxter-ssh/1`
  over the same QUIC listener and require a client certificate at the
  handshake. Baxter checks each operation and can close sessions on expiry
  or revocation.
- **Owner UI HTTPS listener (`status-page.addr`, example port `8444`).** Uses a server certificate trusted by the operator's browser and signs users in through the configured OIDC provider for unlock, request approval, active sessions/grants, and the audit log. A sign-in ends after `status-page.session.idle` without use (default 24h; each authenticated request restarts it) or `status-page.session.max` after sign-in (default 30d), whichever comes first. Baxter enforces both on the server; the session cookie lasts `max`, so a use never needs a new cookie. A config reload applies shorter values to existing sessions at once. A longer `max` applies from the next sign-in, because existing cookies keep the lifetime they were issued with. A restart signs everyone out, since sessions are kept in memory only. A longer session keeps a stolen session cookie usable for longer, and Baxter learns about IdP group changes only at the next sign-in, so shorten `max` where browsers are shared or group removals must take effect quickly.

Enrollment allocates a unique durable agent name, binds it to the client
and its public key, and returns a short-lived ML-DSA-65 certificate.
Baxter chooses the name. Only a request to resume an existing bound
identity supplies its assigned name.

Baxter draws an adjective-noun pair (for example `brisk-otter`) uniformly
from two embedded word lists in `internal/agentname`. The lists exclude
offensive words, Git concepts, Baxter roles, homophones and words one edit
away from another listed word. Baxter tries up to 16 pairs for a fresh name.
If all were allocated, it adds the next suffix (`brisk-otter-2`,
`brisk-otter-3`, ...). Names are valid branch-ref components, `{agent}`
placeholder values, URL path segments and log values. Names are never
reused, even after an enrollment expires or Baxter restarts. Access to
the Git branch prefix `agent/<name>/` depends on the client policy.

Renewal stages a new public key for the same enrollment. The first
authenticated request with the replacement key retires the previous key.
The agent keeps its principal ID, grants and intent. The namespace store
persists per-slug counters, allocations, thread bindings and client cutoffs.
Baxter holds the namespace writer lock while it serves enrollment.

On first use, `bx` enrolls with the bootstrap token (`BX_CLIENT_TOKEN` or
`BX_CLIENT_TOKEN_FILE`) when one is set, prints the assigned name once
on stderr and continues. It keeps an identity Baxter accepts. For an
ordinary enrollment, it replaces a locally expired certificate or an
identity Baxter authoritatively rejects (`403 client_disabled`,
`403 enrollment_expired`, `401 certificate_expired` or a client CA rotation
confirmed by `POST /gw/v1/enroll/check`). A [T3-bound agent](#messages-and-policy-updates)
can resume the same identity with its key after certificate expiry.
Its thread stays reserved after the enrollment ends. An enrollment for
another origin or a rejected identity in a parent directory requires an
explicit `bx init --replace`.

Decrypted provider credentials and the client CA private key are held by Baxter process (with `PR_SET_DUMPABLE=0` on Linux). Keep the agent UDP listener on the private agent network and limit the owner UI and OIDC provider to operator devices. Follow the [deployment guide](deploy.md) for SOPS, client CA provisioning, and namespace recovery.

## TLS certificates

Configure an ECDSA certificate and key for each HTTPS listener. The UI always uses file paths. The agent listener's `listen.key` can also be an inline PEM key. Locked startup reads it before unlock, so there it must be a file path or a cleartext inline PEM; an encrypted inline PEM key works only with non-interactive startup, which decrypts the config first. Whether a key is encrypted is the operator's choice (Baxter forces no encryption), but keeping private keys in files or encrypted is safer. File-backed certificates reload on SIGHUP or file changes. You can use Tailscale, ACME, or a private CA. This example creates a CA with a DNS name constraint for `.internal` and issues both leaf certificates. Run it in Bash for process substitution. Keep private keys at mode `0600`.

```bash
umask 077

# 1. Create a private ECDSA P-256 root CA restricted to .internal
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
  -subj "/CN=Baxter Private CA" \
  -addext "basicConstraints = critical, CA:TRUE, pathlen:0" \
  -addext "keyUsage = critical, keyCertSign" \
  -addext "nameConstraints = critical, permitted;DNS:.internal" \
  -out ca.crt

# 2. Issue the agent and UI certificates.
issue_cert() {
  local name="$1" file="$2"
  openssl ecparam -name prime256v1 -genkey -noout -out "$file.key"
  openssl req -new -key "$file.key" -subj "/CN=$name" -out "$file.csr"
  openssl x509 -req -in "$file.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 \
    -extfile <(printf 'basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' "$name") \
    -out "$file.crt"
}
issue_cert baxter.internal baxter
issue_cert ui.example.internal ui
rm -f baxter.csr ui.csr
```

Install `baxter.crt` and `baxter.key` for `listen`, and `ui.crt` and `ui.key` for `status-page`. For direct UI access on port 8444, set `status-page.base-url` to `https://ui.example.internal:8444` and register `https://ui.example.internal:8444/login/callback` for the public PKCE client. Omit `idp.client-secret`.

Install `ca.crt` in the approvers' browser trust stores for the owner UI.

Set `BX_ORIGIN` to the advertised `agent.https-origin` and `BX_SERVER_CERT` to the agent listener's leaf certificate in PEM format. The client pins the public key. Native tools that need HTTPS talk to a temporary loopback proxy. The launcher passes its CA to the child through an inherited file descriptor and uses the enrolled workspace identity for the connection to Baxter.

## Access control

Every enrollment belongs to one configured client. The owner is the
one person identified by `owner` in the bootstrap configuration. The
agent authenticates with its enrollment certificate. The owner signs
in through the identity provider. The agent cannot approve a proposal.

### Request policies

Baxter derives facts from an actual operation and evaluates the client's
Datalog program. The first argument of `request` names the operation.
Other arguments describe its target, such as a repository and branch.
A missing suffix in a rule matches every value of that suffix. For
example, omitting a branch covers *all* branches on the repository.

```datalog
allow() :- request("git.fetch", "github.com/acme/widgets").
deny() :- request("git.push", "github.com/acme/widgets", "main").
approval() :- request("sign.commit").
auto() :- request("gh.read", "acme/widgets").
```

- `deny()` vetoes access. If the program derives nothing the request fails.
- `allow()` authorizes the operation directly.
- `approval()` permits a second evaluation against a policy approved by
  the owner. The owner sees its rules, imports and lifetime before
  approval. An approved policy cannot extend the client's delegated scope.
- `auto()` permits the policy agent to consider the request using the
  configured sources of user instructions. The generated Datalog policy
  must allow the request. The model cannot change the client policy.

Provider configuration, supported request shapes and identity checks
still apply. Use `bx docs policy` for the operation list, argument order
and examples. A service name or route alone is insufficient authority.
`baxter.catalog` allows a client to discover configured targets.
`request("baxter.logs", "bright-fern")` reads ordinary events attributed to
that stable enrollment ID. The gateway authorizes the target and filters
the records before streaming them. `request("baxter.logs")` covers the
entire gateway, including verbose records when enabled. See
[Keeping the log](deploy.md#keeping-the-log).

### Messages and policy updates

An agent can propose user instructions with `bx intent` when that input
is enabled. Review binds the agent identity and exact message to
the pending request. Only an approved message becomes a user instruction.
Messages accumulate for the enrollment without a timer. Changing them
invalidates decisions derived from earlier inputs. An agent withdrawing a
message also withdraws the earlier messages. The owner can revoke an
individual approval. Baxter accepts up to 512 approved messages totaling
at most 256 KiB. At the limit it refuses the next draft and keeps earlier
instructions intact.

The optional [direct T3 connection](setup.md#direct-t3-connections)
uses a server-held read-only MCP session. Baxter checks the HTTPS server
certificate and any configured [public key pins](setup.md#pin-the-t3-server-key)
before sending the credential. The enrollment store permanently
reserves each claimed thread ID, including after the agent is retired.
Only the selected client may make a first claim. The first claim relies
on the supplied ID. Before sending it, `bx` durably saves the key inside
the private workspace. Repeating the claim with that key after a crash
returns the original principal. Another key cannot claim it. Subsequent
requests use the enrollment binding.

The [local bridge](setup.md#t3-conversation-bridge) can instead supply
an ordered conversation for a principal over a trusted Unix socket. A
configuration with only intents does not access a conversation. Both
sources can feed the same policy agent. User and agent text have separate
roles. Agent text may explain a request but cannot grant authority.
For long threads the model summarizes older exchanges, with the original
user instructions preserved. The summary cannot supply evidence for a rule.

For a new request the policy agent can amend its policy using the
approved instructions. Baxter checks that the inputs are still current
before applying a model result. It evaluates the resulting program on
the actual request. A rejection grants no access. A later request or an
approved follow-up can prompt reconsideration within the delegated scope.

[Policy helpers](policy-helpers.md) are Datalog programs with documentation
and group metadata. Built-in helpers are embedded. The operator can add
trusted files relative to the configuration. Baxter expands the referenced
definitions and their dependencies before review and evaluation. The
policy agent receives the available helpers and their documentation.
Changes to the library participate in configuration reload.

### History and review

The owner can follow the History link from the Review page. History
shows the source of each message, the operations considered and policy
updates, newest first. An update links to the resulting policy and
includes a collapsed, highlighted diff. The policy page separates
descriptions from Datalog and lets the owner inspect imported rules.
History belongs to the enrollment. Its owner link is available beside
the grant count, from Review and in `bx caps`. It remains valid through
certificate rotation, a display name change, idle periods and restarts.
Reading history cannot create a session or extend a deadline. The display
retains up to 512 events and 1 MiB of message, request and policy text per
enrollment. An omitted prefix is indicated. Deleting or compacting the
enrollment removes the history and its conversation checkpoint.

**Policy** beside a grant count opens the active generated policy. Its
link follows updates and stops resolving when that policy ends. **View
Policy** in History always opens the recorded revision. **Auto** covers
decisions made from messages or a connected conversation. **Manual**
identifies Datalog approved directly. An approval for a message updates
the same policy agent. A manual policy is a separate source of access.

### Credentials and activity

The owner page groups application keys and named secrets under
**Credentials**. **Baxter** lists gateway credentials and the first 16
hex digits of the SHA-256 digest of the decoded database key. The
database stores the latest use of each configured credential. A visible
change of minute is saved immediately, and shutdown flushes the latest
timestamps. The log stays separate. Agent operations record the stable
enrollment ID in `agent_id`. The dashboard resolves the current display
name at render time. Rename events record the old and new names.

Under **Tokenized**, the administrator can switch off an individual
stored credential. Baxter ends its grants and hides the reference from
all agents, including its creator. Only the administrator can turn it
back on. The same reference returns, subject to the current policy.
Disabling a value cannot recall copies that an agent already received.

### Provider requests

The gateway selects the credential and route. A forwarding bearer
identifies a destination for an enrolled client. Baxter checks the actual
operation on every request through it. A bearer can therefore still
identify a route while the policy denies the operation.

- `secret.use` covers requests to the configured HTTPS destination.
  `secret.raw` exposes the actual value and requires `raw: true` in the
  secret definition. A disclosed value cannot be recalled.
- `secret.store` returns a reference. `secret.list` covers metadata.
  `secret.redeem` and `secret.delete` each check the exact reference.
  Storing a value does not confer either permission.
- `hcloud`, `storage` and `cloudflare` describe project or zone, method
  and path. A path rule covers all request bodies at that endpoint.
  Baxter also validates supported operations before sending them.
- `aws` describes a named IAM action, region and resources. A mapping
  can include a second resource ARN. For other services, `aws.api` covers
  the service, region, method, path with query and action if known.
  Restrict the separate API role in IAM because a resource in a body
  can be invisible to the policy. Named services never fall through to
  the API role after a refusal.
- `ssh.exec` and `ssh.sftp` are separate. A single executable can provide
  a shell, so limit the privileges of the account itself.
- `sign.commit` and `sign.tag` are independent from each other and from
  repository access. Baxter checks the configured identity and Git
  payload before using the signing key. Signatures can outlive access.

### Lifetimes and revocation

Datalog decides which operations an automatic policy allows. All cached
decisions for that policy share the enrollment's `policy-agent.idle`
deadline (default `24h`). A successful use of any decision moves the
deadline for all of them. A policy amendment rechecks existing operations
and ends any it no longer allows. Issued credentials retain their own
lifetimes and remain subject to revocation.

The enrollment keeps the last user timestamp and pause deadline across
restarts. On pause Baxter cancels automatic decisions and open operations
that depend on them, keeping the instructions and summary. Only a new
user message can resume the policy. Rereading old messages, agent replies
and denied requests cannot move the deadline.

A manually approved policy can have an idle timeout and an absolute
maximum. Activity can extend a refreshing approval only up to the
maximum. A live authorization also depends on the enrollment, service
configuration and the approval that produced it. Baxter checks these
conditions before use and ends active streams when access ends. Closing
an individual authorization does not prevent a policy from authorizing
a future request. Revoke the approval or change the client policy to
withdraw that authority.

A network interruption during a write can leave the result unknown.
Check the upstream state before retrying. Revocation cannot undo a write
already accepted by a provider or retrieve bytes already delivered.

## Audit log fields

Audit records use configured targets, verified identities and fixed
outcome codes. Git and GitHub action entries can contain escaped,
length-limited names supplied by a caller. Treat them as untrusted text.
Use a log ID from a refusal to identify the relevant entry. The optional
file log includes sensitive request details and approved instructions.
Restrict file access and arrange retention. See [deployment](deploy.md#keeping-the-log).

## Git transport and GitHub rulesets

Use [configured SSH hosts](git-hosts.md) for private Git servers or
GitLab. GitHub also checks the repository ID through its API. Repositories
use lowercase `host/path` keys. Branches and tags retain their case.
Baxter authorizes the changed refs before forwarding the pack. It does
not maintain repository mirrors or unpack each commit.

| Protection | Baxter check | GitHub setting to configure |
|---|---|---|
| Ref updates and deletions | Checks each branch or tag against the applicable Datalog operation | Protect release refs and default branches |
| Non-fast-forward / force pushes | None | Repository ruleset: **Block force pushes** on protected branch patterns (for example everything except `agent/**`) |
| Protected files and `.github/` edits | None (pushes use the configured SSH key) | Push ruleset: **Restrict file paths** (private/internal repos and their fork network) |
| Stale-ref race safety, `--atomic`, commit-only branches, connectivity, pack size limits | None | Enforced natively by GitHub `git-receive-pack` |
| Signed commits | None on push (`sign.commit` only governs signing through Baxter) | Repository ruleset: **Require signed commits** (checks commit signatures on branches; does not enforce annotated tag-object signatures) |
| Signed tags | None on push (`sign.tag` only governs signing through Baxter) | GitHub has no ruleset rule requiring signed tag objects (**Require signed commits** does not enforce them); restrict tag creation/updates with tag rulesets and verify tag signatures in CI or release tooling |
| PR merge target base | Enforces configured `allowed-bases` (exact list; the default branch is not implicitly added; any valid base when unset) and `github:contents:write` on the base, re-reading the PR immediately before calling GitHub merge | GitHub's merge API can only pin the head SHA, so Baxter cannot prevent a retarget between its final base read and GitHub's merge; GitHub rulesets on protected bases are the defence. |

Keep Baxter's SSH identity off every ruleset bypass list; an admin key or deploy key on a bypass list skips GitHub's rulesets. Workflows triggered on `push` will still execute agent-modified code on pushed branches.

### Git exit status

The exit status the agent receives for a fetch, clone or push is GitHub's only once Baxter knows it relayed all of GitHub's output: GitHub reported an exit status, both output streams (stdout and stderr) ended, and GitHub then answered a `keepalive@openssh.com` request Baxter sent on the connection. Otherwise the agent receives 255 and a message on stderr with a log id, as `ssh` reports a lost connection. The `git_relay_failed` entry records the relay failure. The push's `git_op` entry records GitHub's result as soon as Baxter has it, even when the agent is slow to read or delivery later fails. The rule applies to `git-upload-pack`, to `git-receive-pack`, and to a ref advertisement that ends without a flush.

The exit status alone does not show that the output is complete. OpenSSH sends it as soon as the command exits, before reading what is left in the command's pipes (`serverloop.c`, `server_loop2`, collects children before `channel_after_poll` reads; `session.c`, `session_exit_message`: "there could be some more data waiting in the pipe"), and RFC 4254 §6.10 sets no order between the exit status and data. Nor do the end of the streams show it: when the connection ends, for whatever reason (a TCP reset, an SSH disconnect, a MAC error, a failed write), `golang.org/x/crypto/ssh` ends every channel's streams exactly as the server's EOF and close would (`mux.go`, `loop` and `dropAll`). The keepalive reply settles it: replies pass through the same packet loop, in order, as the channel's data, EOF and close, so a reply proves the connection was still up after the end Baxter read. Baxter waits at most 15 seconds for it, the same bound as for the upstream dial and handshake.

GitHub, like OpenSSH, keeps the connection open until the client disconnects: a trace of `ssh -vvv` against GitHub shows the exit status, EOF and close, then the client's own close and disconnect ([git-lfs#5893](https://github.com/git-lfs/git-lfs/issues/5893)). A server that closes the connection as soon as the command ends cannot answer the keepalive, and Baxter reports its operations as failed. When the grant or session ends mid-operation, Baxter drops the agent's connection first; the keepalive wait ends with it.

A failed SSH window adjustment closes the upstream transport so the peer can exit even when it has used its full receive window. Baxter drains the output already buffered by SSH and reports `upstream_window_failed`. A push refusal is audited when the policy decision is made. If delivery of the rejection report or accompanying stderr fails while the agent is being served, Baxter records a delivery failure and sends exit 255. When the grant or session ends, it drops the agent connection and records the refusal.

## SSH box sessions

`bx ssh ops@web` matches a configured box name or hostname. OpenSSH connects to a helper over private pipes. The helper sends a structured request and separate control, data and stderr streams over QUIC. Baxter authorizes the box, account and mode, checks the upstream host key and starts a separate SSH session as that account. The box key stays on Baxter. Terminal resize requests and signals travel on the control stream. Agent, X11 and port forwarding are disabled.

Baxter can stop an active session. It can check the initial command or subsystem, but interactive input is a byte stream. Git ref checks apply to Git operations routed through Baxter. Programs started on the box use the box's own permissions.

A box command's exit status follows the same rule as Git's: the agent receives the box's exit status (or signal) only once the box reported it, both output streams ended with every byte delivered to the agent, and the box answered a `keepalive@openssh.com` request sent afterwards; the wait is at most 15 seconds. OpenSSH keeps the connection until the client disconnects (`serverloop.c`), so it answers. Otherwise the agent receives 255 with a message on stderr naming the box and a log id, and the `ssh_box_channel` audit entry records `exit_status` 255 and a `reason`: `output_incomplete` (writing to the agent failed), `upstream_window_failed` (an SSH window adjustment failed), `no_exit_status`, `upstream_unconfirmed` (no keepalive reply) or `cancelled` (the grant, session or Baxter ended; the agent's connection is dropped first, without a message). A failed SSH window adjustment closes the box transport and Baxter relays the output SSH already buffered. Baxter records the command result before closing its box channel. Baxter resets the shared box connection if the channel close write fails or is still blocked after 15 seconds. After sending CLOSE, it waits at most 15 seconds for an in-flight stdin write. If it is still pending, Baxter stops assigning sessions to that connection and closes it after its last active channel ends. The next session dials a fresh connection. Opening a channel and receiving its exec reply share the SSH dial timeout. A transport failure or timeout while opening the channel lets Baxter retry once on a fresh connection. Once it sends exec, Baxter never resends the command. If the reply is lost, Baxter retires the connection for new channels, sends exit 255 with a message that the command may or may not have run, and records `result: unknown` and `stage: exec_reply` in the `ssh_upstream_failed` audit entry. Agent reads can finish independently when the agent acknowledges CLOSE. Git closes its dedicated upstream connection after delivering the command result, which releases any pending stdin write.

## Native GitHub proxy

The `gh` symlink, `bx gh` and `bx run gh` all invoke the native GitHub CLI through the same proxy.

Baxter plans each request. Known operations use the same named checks
for native `gh` and direct clients. GitHub repository checks bind the
repository name to its ID. Reads of linked repositories, fork metadata
and project contents have their own checks. Project discovery requires
`gh.project.list` on the owner, and each returned project must pass
`gh.project.read`. Opaque project resolution and writing are independent
operations.

A request without a named REST operation can use `gh.api`. It matches
the method and host/path and cannot restrict the query or body. A denied
or malformed named request does not retry through that route. Git over
HTTPS has its own `git.https` operation. That path can update any ref the
credential can write. Use `bx git` over SSH for per-ref enforcement.

For GraphQL, Baxter selects one query or mutation. It evaluates all
selected fields and each top-level mutation, including selections
inside fragments and branches controlled by directives. Aliases do not
rename the underlying fields in policy. `graphql_arg` exposes canonical
JSON arguments. Arbitrary field policies lack the immutable repository
identity of a named operation. Use named operations when identity
matters. The GraphQL endpoint cannot be authorized by `gh.api`. See
[the operation guide](../internal/docs/content/policy.md#github-graphql)
for limits and examples.

The optional `gh_full().` helper covers all `gh.` operations. This can
include arbitrary GitHub mutations, such as writing refs through the
API. It grants no Git transport, signing or raw secret operations.

For a scoped write, Baxter reports a rejection only if GitHub's reply proves that nothing changed: HTTP 400, 401, 403, 404, 410, 422 or 429, or for a creation a null result with an error of a known type at the mutation itself. Every other failure is reported as unconfirmed. GitHub's own text is never passed on.

Workflow dispatch is disabled by default. To enable it, add exact combinations under `github.repos`. Use a trusted ref and consider what code and secrets the workflow can access if that ref moves. Each entry matches the entire input map. Omit `inputs` for no inputs.

```yaml
github:
  repos:
    acme/widgets:
      dispatches:
        - workflow-id: 45
          ref: dev
          inputs:
            suite: smoke
```

This allows `bx gh workflow run 45 -R acme/widgets --ref dev -f suite=smoke`
only if the policy also permits the corresponding `gh.workflow.dispatch`
request. The rule for a run rerun cannot authorize a dispatch.

Each invocation starts a loopback HTTP proxy with a random password. Native `gh` uses `HTTPS_PROXY` to send an authenticated HTTP CONNECT request, then negotiates TLS for the requested GitHub host. The local proxy terminates TLS with a certificate for that host. The temporary CA private key is used only to issue the allowed host certificates in memory.

On Linux, `bx` seals the public CA certificate in a memfd and passes it to the child as file descriptor 3. Both `SSL_CERT_FILE` for `gh` and Git's GitHub-specific `sslCAInfo` use `/proc/self/fd/3`. Helpers that close inherited descriptors lose access to the CA. Linux requires procfs and memfd sealing.

Every `gh` process gets the same placeholder `GH_TOKEN`. The proxy opens a separate mTLS connection to Baxter using the workspace client certificate, which identifies the agent. Baxter evaluates the agent's request and supplies the real credential upstream.

Because `gh` can launch a browser via `GH_BROWSER`, its configured `browser` setting, `BROWSER`, or the platform default (`xdg-open`), `bx run gh` always sets `GH_BROWSER` (and wraps any configured `BROWSER`) to `bx __gh-browser`. The wrapper resolves the real browser in `gh`'s precedence order, strips Baxter's proxy URL, synthetic `GH_TOKEN`, proxy CA variables, internal wrapper markers, and proxy `GIT_CONFIG_*` entries, and restores the caller's saved browser, proxy, and TLS environment variables before executing the browser. Other child processes spawned by `gh` (such as `gh` extensions or hooks) intentionally inherit the per-invocation proxy environment so they can talk to allowed GitHub hosts for the lifetime of that invocation.

## Restart behavior

The enrollment writer lock covers a single SQLite database, `baxter.db`.
The namespace keeps its canonical encoding and independent checkpoint.
An offline verifier reads the public certificate and enrollment metadata
without a key. At unlock Baxter also checks a keyed authenticator over
the namespace snapshot. A namespace write holds the database lock across
the existing filesystem fence. A failed write after creating the fence
prevents further changes until checkpoint recovery.

Baxter derives keys from the configured 32-byte database key using
HKDF-SHA-256 with the instance and namespace in the derivation context.
Only tokenized credentials are encrypted. Baxter seals those records
using XChaCha20-Poly1305 with independent random nonces before passing
them to SQLite. An HMAC index identifies stored secret references.
Other state, including approvals and conversation history, is readable
JSON. Baxter checks the records against their table and key when reading
them. Protect the whole directory and any copies of the database.

An approval and its history entry commit together. At restart, Baxter
checks the current enrollment, original deadlines and configuration
before restoring human approvals. The configuration check covers the
settings and helper definitions, excluding only `policy-agent.idle`. The
stored deadline and the new interval determine whether an active policy
can continue. The timeline is for the owner. Its
policy revisions cannot authorize anything. The policy agent must
decide again before a generated policy can take effect. Live grants,
pending requests, provider leases and bearer tokens remain process-local.
The saved T3 cursor and rolling summary can save work on that first
decision. The source must still answer. See [long conversations](setup.md#long-conversations).

Stored values, descriptions and references survive ordinary policy edits.
Baxter reserves the credential name and stores the value in one transaction.
Deleting a value leaves the name reserved. Imported numbered references
keep their authenticated counters.
A lock closes the database and clears the working keys and decrypted
stored values. Restoring an older, internally consistent copy can still
roll back revocations and counters. See [upgrade and recovery](deploy.md#upgrading).

Audit logs are independent of SQLite. On unlock, the gateway can reload
recent diagnostic records for `bx logs`. They never restore permissions,
approvals, sessions or policy history. For schema changes, see
[database migrations](database.md).
