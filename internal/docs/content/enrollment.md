# Set up a workspace identity

Get the agent HTTPS origin (`BX_ORIGIN`), pinned server leaf certificate PEM
path (`BX_SERVER_CERT`), and bootstrap token (`BX_CLIENT_TOKEN_FILE` or
`BX_CLIENT_TOKEN`) from the Baxter operator. With those set, the first `bx`
command that needs Baxter enrolls the workspace on its own, prints
`bx: enrolled with Baxter as <name>` once on stderr, and carries on.
`bx init` does the same enrollment explicitly:

```sh
export BX_ORIGIN=https://baxter.example:8443
export BX_SERVER_CERT=/etc/baxter/tls/baxter.crt
export BX_CLIENT_TOKEN_FILE=/run/secrets/bx_token
bx init   # optional: any command that needs Baxter enrolls first
```

You never pick a name. Baxter hands out a short, readable name such as
`brisk-otter` (an adjective and a noun from word lists built into Baxter),
adding a number such as `brisk-otter-2` only when it cannot find an unused
pair. It never hands out a name twice, even after the enrollment holding it
expires. The name is the agent's identity in the audit log, on the approval
and Agents pages, and in its branch namespace `agent/<name>/` (the `{agent}`
placeholder in access rules); `bx init` and `bx caps` print it. Keep the
bootstrap token and workspace private key out of command arguments, logs, and
version control. `bx` strips bootstrap token variables from every child
process it launches. Without a bootstrap token, a command that finds no
enrollment fails with "workspace not found; run "bx init" to enroll".

When `BX_DIR` is set, it must be a clean absolute path. `bx` stores state at
exactly that path, creating it with mode `0700` when it enrolls and its parent
passes ownership and mode checks, and never searches for or falls back to a
workspace `.bx`. A `BX_DIR` that is set but empty is an error.
When `BX_DIR` is unset, `bx` walks upward from the working directory to find
`.bx` (stopping at `BX_CEILING_DIRECTORIES`). A new enrollment always goes to
`.bx` in the current directory, never into a `.bx` in a parent directory that
holds none. `bx` does not write `.gitignore` files or check Git tracking, so state stored in a workspace `.bx` is not protected from being
committed, and it shows up as untracked in `git status`. Sandboxed or shared
setups should set `BX_DIR` to a private directory outside the workspace.

On subsequent commands, `bx` authenticates with mutual TLS. After 15 minutes,
a running command or the next command that uses the identity rotates the key
and renews the certificate. The agent keeps its name, grants and intent.
Certificates last six hours by default. Between commands no timer runs.
Renewal cannot extend the enrollment past `enrollment_expires_at`, shown
by `bx caps --full` and `bx status`.

`bx` never replaces an identity Baxter still accepts. Running `bx init`
again then reports the existing name (`status: unchanged`) and changes
nothing; use a different `BX_DIR` for a second identity.

For a client connected directly to T3, the first enrollment binds the thread
permanently. `bx` uses `T3CODE_THREAD_ID` automatically. Run `bx init` at
startup to claim the thread early, or let the first operation enroll.
If the host shares an enrollment with local T3 subagents, the launcher
sets `BX_DIR` and `BX_T3_ROOT_THREAD_ID` together. The first caller enrolls
the root thread. All callers then use the same agent, policy and history,
including callers in separate worktrees. Leave those settings unchanged.
Before sending the thread ID, `bx` saves a private pending key. If interrupted,
run `bx init` again in the same workspace and T3 session to finish enrollment.
Keep the original workspace. Its key and the bootstrap credential can
resume the same agent after certificate expiry (`status: resumed`), within
the original enrollment lifetime. Changing the environment cannot redirect
an existing enrollment. A retired agent's thread cannot be enrolled again.
An agent that `bx-session` started is bound to its operator's terminal
conversation in the same way. `bx-session` enrolled it. If its certificate has
expired, ask the user to send a message or to resume the session.

For ordinary clients, when Baxter rejects the identity (its enrollment expired, its client was
cut off or removed, its certificate expired, or the client CA was rotated),
`bx init` replaces it with a new identity and a new name, and prints
`bx: Baxter no longer accepts <old> (<reason>); enrolled as <new>`. A
command that finds its certificate expired, or whose renewal is refused,
does the same on its own when a bootstrap token is set. A rejection the
Baxter reports in answer to a later request ends that command with an error
that says to run `bx init`. `bx git` enrolls before starting Git.
For AWS, `bx` opens the Baxter session when the tool first calls the local
relay. A version check needs no enrollment. `bx hcloud` without a project
and `bx cf` without `BX_CLOUDFLARE_GRANT` run the native tool when
nothing is enrolled.

Two enrollments are only replaced by `bx init --replace`, never implicitly: one
for a different Baxter origin than `BX_ORIGIN`, and a rejected one that `bx`
found in a parent directory rather than in `BX_DIR` or the current directory.
`bx` explains which case applies; set `BX_DIR` to another directory instead to
keep the existing enrollment.

If the stored enrollment cannot be read, inspect the workspace. To start a
fresh enrollment, set `BX_DIR` to a new empty directory and run `bx init`.

Replacing an identity removes superseded workspace keys. Grants belong to
an identity, so the new identity
starts with none. If `bx init` reports a leftover generation it cannot remove,
clear any mount under the reported path and remove that generation before
retrying.

## HTTP API

Direct API clients must verify both the server hostname and the pinned server
leaf public key before sending the bootstrap token or presenting a client
certificate:

1. Generate an ML-DSA-65 private key and a signed PEM PKCS#10 CSR.
2. Send `POST /gw/v1/enroll` with `Authorization: Bearer <bootstrap-token>` and
   JSON `{"origin":"https://baxter.example:8443","csr":"<PEM CSR>"}`. The
   response's `name` is the name Baxter chose.
   For a direct T3 client, `400 external_id_required` means no name was
   allocated. Include `external_id` with the thread ID on the next POST.
   Save the private key durably before sending this claim. If the reply
   is lost, use the same key and `external_id` on the next attempt.
   Baxter checks for an existing claim before allocating a name.
   After certificate expiry omit `external_id` and use `resume` with
   the assigned name and a CSR signed by the current or staged key.
   (`POST /gw/v1/enroll/check` with `{"origin":"..."}` verifies the bootstrap
   token and returns the current client issuer SPKI digest without allocating a
   name.)
3. Save the returned `certificate` with its private key and present them via
   client TLS on subsequent `/gw/v1/*` requests without the bootstrap token.
4. Before `not_after`, generate a fresh ML-DSA-65 key and sign a new CSR.
   Send `POST /gw/v1/renew` with the current client certificate and
   `{"csr":"<PEM CSR>"}`. If `renewed` is true, save the replacement key
   and certificate together before using them. The first authenticated
   request with the new pair retires the old key.
5. Use `GET /gw/v1/capabilities` with the new pair to confirm the rotation
   and read `not_before`, `not_after` and `enrollment_expires_at`.
