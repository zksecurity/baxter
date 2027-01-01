# Deploying Baxter

Complete example configuration files live in [examples/baxter.yaml](../examples/baxter.yaml) and [examples/.sops.yaml](../examples/.sops.yaml).

## Upgrading from v0.9.0-rc.4 through rc.7

Stop Baxter and back up the state directory and matching configuration
before upgrading. Keep the existing database key, instance and namespace.
On unlock, Baxter verifies and converts the previous database in a single
transaction. If conversion fails, the previous records stay intact.
Older binaries cannot open the upgraded database. Use the matching
pre-upgrade backup if a rollback is necessary before accepting new work.

Only tokenized secrets remain encrypted in SQLite. Human approvals, policy
history, T3 messages, conversation summaries and last-use times are readable
by anyone who can read the database. Keep the private state directory
and backups restricted to the gateway operator. Review the
[log settings](#keeping-the-log) as well.

## Database setup and upgrade from v0.9.0-rc.3

Every gateway needs a unique `database.encryption-key` in its encrypted
configuration, even when agents never store secrets. Generate 32 random
bytes once with `openssl rand -base64 32`. Put the base64 result in the
following block, replacing the placeholder. The example SOPS rule
encrypts this field. Do not mark the block as bootstrap data.

```yaml
database:
  encryption-key: REPLACE_ME_DATABASE_KEY
```

Keep the key, instance name and namespace ID together in your recovery
plan. A missing, malformed or incorrect key prevents unlock. Changing the
key in the configuration does not rotate keys in an existing database.

For a **new gateway**, follow the namespace initialization steps below.
The first successful import converts the bootstrap snapshot to
`baxter.db` in `agent-identity.name-state-dir`. Baxter owns this directory.
Use a local filesystem, mode `0700` on the directory and `0600` on files.

For an **existing gateway**, follow these steps.

1. Stop Baxter. Record the output of `baxter verify-namespace` outside
   the state volume. Make a protected, consistent copy of the complete
   state directory and matching encrypted configuration.
2. Add the two lines above at the top level. To carry over live human
   approvals, keep every other decrypted byte and all policy helpers
   unchanged, including whitespace. If `tokenized.v1` exists, retain its
   original `tokenize.encryption-key`. Use a fresh database key.
3. Upgrade the gateway and `bx`. Update scripts that create credentials
   to supply a public name, for example `bx tokenize --name pg-username`.
   Existing references keep working. At unlock, Baxter verifies and imports
   the old namespace, stored secrets, reference counters and compatible
   approvals. An unrelated configuration change or an unreadable rc.3
   approval invalidates the old approval set. Review
   `approval_snapshot_rejected` and approve again if necessary. A missing
   or incorrect legacy secret key stops the import and leaves the original
   files intact.
4. Once the new database is durable, Baxter removes `snapshot.json`,
   `approvals.v1` and `tokenized.v1`. A restart can finish interrupted
   cleanup. Leave all files in place if unlock fails. Unexpected legacy
   files alongside a completed database are an error.
5. Check `bx caps` and the History link, then verify the expected
   stored references. The legacy key is no longer used for storage.
   Removing it later is a configuration edit that can invalidate human
   approvals.

Earlier binaries cannot read the database. For a rollback before resuming
traffic, restore the complete matching pre-upgrade backup. After Baxter
accepts new work, an old backup can revive revoked authority, restore a
deleted secret or reissue a name or reference. Compare the independent
namespace checkpoint before recovery. It covers the namespace only.
Never delete a SQLite journal by hand, mix files from different snapshots
or run two writers. Stop the gateway before copying its state.

## Upgrading from v0.9.0-rc.2

Direct T3 access is optional. Apply the database steps above as well.
Upgrade both binaries before [enabling direct T3 access](setup.md#direct-t3-connections).
After the first thread binding, rc.2 cannot read the enrollment snapshot.
Keep the enrollment store and its checkpoints. See the
[rc.3 release notes](../release-notes/v0.9.0-rc.3.md) for the upgrade details.

## Upgrading to v0.9.0-rc.2

Upgrade `baxter` and `bx` together and reinstall the agent skill. Preserve
the encrypted state and key material. Review the
[release notes](../release-notes/v0.9.0-rc.2.md) before writing state with
the new version. Replace older permission sets with a `policy` under
each client and choose a single `owner` matching the identity provider.
An omitted policy denies every operation. Use the
[configuration example](../examples/baxter.yaml) as a starting point.

## Upgrading from v0.5

Upgrade `baxter` and every `bx` together. The agent transport changed, so a
v0.5 client cannot contact a v0.6 server to receive an upgrade message.

1. Allow UDP from agent hosts to `listen.addr` (port 8443 in the example).
   Keep `BX_ORIGIN` and `BX_SERVER_CERT` unchanged. The operator HTTPS
   listener stays on TCP. Retire the old agent TCP and SSH listeners after
   the switch.
2. Remove the top-level `ssh` section and `agent.ssh-host`, `agent.ssh-port`
   and `agent.known-hosts-path` from the configuration. Keep the upstream
   keys and host pins in `boxes` and `github`, and the separate `signing` key.
3. Review SSH rules. `ssh:box1:agent` now covers shell and file access.
   Use `ssh:box1:agent:exec` for commands and shells or
   `ssh:box1:agent:sftp` for file transfers. Install OpenSSH on agents
   that use `bx ssh` or `bx scp`.
4. Add the required database key as described above. Existing v0.5
   tokenized values live only in memory and disappear at shutdown.
5. Install the matching Linux binaries and refresh the agent skill. Unlock
   Baxter and check connectivity from an agent with `bx status`.

## 1. Install the binary

Build from source with Go 1.27.5 or newer, as required by `go.mod`.

```sh
git clone https://github.com/zksecurity/baxter.git
cd baxter
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o baxter ./cmd/baxter
install -m 0755 baxter /usr/local/bin/baxter
```

### Verify a release download

From v0.5.0, releases include a static Linux `amd64` or `arm64` Baxter
binary, SHA-256 checksum files, and a Sigstore bundle. Set `TAG` to the
published signed release you want. Use a recent GitHub CLI with
`gh attestation verify`, sign in with `gh auth login`, and install cosign v3
or newer.

The release workflow signs with a short-lived certificate from Sigstore's
certificate authority, Fulcio. The certificate identifies the GitHub Actions
workflow at the release tag. The signature is recorded in Sigstore's public
transparency log, Rekor. See [Releasing](releasing.md) for how the tag is created.

The following commands authenticate `SHA256SUMS` with GitHub's attestation
store and with the downloaded Sigstore bundle. They then verify the Baxter
binary against the checksum for the selected architecture and install it.

```sh
REPO_URL=https://github.com/zksecurity/baxter
REPO=${REPO_URL#https://github.com/}
TAG=vX.Y.Z # replace with a published signed release
SIGNER=$REPO
case "$TAG" in
  v0.5.0|v0.6.0) SIGNER=rot256/agent-oidc-gateway ;;
esac
ARCH=amd64 # or arm64
(
  set -eu
  FILE="baxter_${TAG}_linux_${ARCH}"
  BUNDLE="baxter_${TAG}.sigstore.json"
  gh release download "$TAG" --repo "$REPO" -p "$FILE" -p SHA256SUMS -p "$BUNDLE"

  gh attestation verify SHA256SUMS \
    --repo "$REPO" \
    --signer-workflow "$SIGNER/.github/workflows/release.yml" \
    --source-ref "refs/tags/$TAG" \
    --deny-self-hosted-runners

  cosign verify-blob-attestation \
    --bundle "$BUNDLE" \
    --certificate-identity "https://github.com/$SIGNER/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --type slsaprovenance1 \
    SHA256SUMS

  awk -v file="$FILE" '$2 == file' SHA256SUMS | sha256sum -c --strict
  install -m 0755 "$FILE" /usr/local/bin/baxter
)
```

Check the installed build with `baxter -version`. It prints the version
without reading configuration.

To verify every asset, check a whole release with
[scripts/verify-release.sh](../scripts/verify-release.sh) from a checkout of
this repository. It needs every asset of the release: the two Linux Baxter
binaries, the two `bx` tarballs (Linux `amd64` and `arm64`), both
checksum files and the bundle, and fails if any is missing. It checks that each
checksum file lists exactly its assets and that every checksum matches, then
runs both attestation checks on all six subjects. The release workflow runs
the same script before it publishes a release.

```sh
gh release download "$TAG" --repo "$REPO" --dir "release-$TAG"
./scripts/verify-release.sh "$TAG" "release-$TAG"
```

### Install the `bx` CLI and wrapper symlinks

Releases ship both binaries for Linux on `amd64` and `arm64`.
`bx` carries its agent skill (`SKILL.md` and `references/`, the instructions an
agent reads to use `bx`): `bx skill` prints it and `bx skill install <dir>`
writes it as the directory `<dir>`. Install the skill where your agents read
skills, for example in `~/.claude/skills/bx-github-ssh-cloud-access`.

Each release from v0.5.0 on ships `bx` as `bx_<tag>_linux_<arch>.tar.gz`
(`amd64` or `arm64`), which holds the `bx` binary,
the default skill in `skill/` and the alternative intent-first skill in
`skill-intent-first/`. From v0.9.0-rc.6 it also includes the optional
[`baxter_t3.py` host helper](setup.md#share-a-t3-enrollment-with-subagents).
The commands below verify the download and install
`bx` and the selected skill. Set `REPO`, `TAG` and `SIGNER` as above, choose
`ARCH` for the target host, and set `SKILL_DIR` to the skill directory.

```sh
ARCH=amd64 # or arm64
SKILL_DIR="$HOME/.claude/skills/bx-github-ssh-cloud-access"
BIN_DIR="/usr/local/bin"
(
  set -eu
  tgz="bx_${TAG}_linux_${ARCH}.tar.gz"
  sums="bx_${TAG}_SHA256SUMS"
  bundle="baxter_${TAG}.sigstore.json"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  gh release download "$TAG" --repo "$REPO" --dir "$tmp" \
    -p "$tgz" -p "$sums" -p "$bundle"
  cosign verify-blob-attestation --bundle "$tmp/$bundle" \
    --certificate-identity "https://github.com/$SIGNER/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --type slsaprovenance1 "$tmp/$sums"
  (cd "$tmp" && sha256sum -c --strict --ignore-missing "$sums")
  tar -xzf "$tmp/$tgz" -C "$tmp" bx
  install -m 0755 "$tmp/bx" "$BIN_DIR/bx"
  # Optional for a trusted T3 launcher sharing enrollments with subagents.
  # tar -xzf "$tmp/$tgz" -C "$tmp" baxter_t3.py
  # install -m 0755 "$tmp/baxter_t3.py" "$BIN_DIR/baxter_t3.py"
  "$BIN_DIR/bx" skill install "$SKILL_DIR"
  # Or for the alternative intent-first skill:
  # "$BIN_DIR/bx" skill install --intent-first "$SKILL_DIR"
)
```

- `cosign` checks that `bx_<tag>_SHA256SUMS` was signed by this repository's
  release workflow for `$TAG` (see [Verify a release download](#verify-a-release-download)).
  The checksum check then verifies the tarball against that signed list, which
  also confirms it is the tarball for Linux on `$ARCH`.
- Nothing is installed unless both checks pass, and the commands exit non-zero
  on any failure, so they can run unattended.
- When upgrading from `gw`, update scripts and wrapper links to use `bx`.
  The installer leaves any existing `gw` executable untouched.
- `bx skill install` replaces `SKILL_DIR` in one step: the new skill is written
  next to it and swapped in, so no file of an older version remains. Pass
  `--intent-first` (`bx skill install --intent-first "$SKILL_DIR"`) to install
  the variant that starts with a proposed message. Installing either
  variant replaces the other. The installer refuses
  a directory that is neither empty nor an earlier skill install (one with a
  `SKILL.md`). The tarball's `skill/` and `skill-intent-first/` hold the same
  two skill variants, for hosts that copy them with their own tooling.

Run the same commands with a newer `TAG` to update. Releases before v0.5.0
ship a bare `gw_<tag>_linux_<arch>` binary without the skill and are not signed.

From source, build `bx` and install its skill the same way:

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bx ./cmd/bx
install -m 0755 bx /usr/local/bin/bx
/usr/local/bin/bx skill install "$HOME/.claude/skills/bx-github-ssh-cloud-access"
```

Run `bx --version` to verify the installed version (for example `bx v0.6.0`).

When `bx` is invoked through a symlink whose basename is one of the wrapped tool subcommands (`aws`, `cf`, `gh`, `git`, `hcloud`, `scp`, or `ssh`), it behaves identically to `bx <tool> <args...>`. Create those links during global installation in a dedicated wrapper directory placed earlier in `PATH` than the native tool directories, using plain `ln -s` (without `-f`) so existing native binaries in `/usr/local/bin` or `/usr/bin` are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/bx/bin
for tool in aws cf gh git hcloud scp ssh; do
  ln -s /usr/local/bin/bx "/usr/local/lib/bx/bin/$tool"
done
export PATH="/usr/local/lib/bx/bin:$PATH"
```

`cf` here is Cloudflare's CLI. On machines where `cf` is Cloud Foundry's CLI, leave `cf` out of the loop: the link comes first in `PATH` and would hide Cloud Foundry's `cf`.

`bx` never creates these symlinks at runtime. When launching an underlying tool, `bx` skips any `PATH` entry that resolves to the running `bx` executable and caps wrapper handoff depth (`BX_WRAP_DEPTH`, max 16) so overlapping installations cannot loop. To run a native tool directly with your own credentials, invoke its native path (for example `/usr/bin/git`, `/usr/local/bin/aws`, or `/usr/bin/gh`) or omit `/usr/local/lib/bx/bin` from `PATH`; note that a native `git` started inside an already-wrapped `bx git` process still inherits transient `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless cleared.

#### Sandboxed agents

Set `BX_DIR` to an absolute path for a per-agent private directory outside the workspace so state cannot be seen by other agents or committed into a repository. When `BX_DIR` is set, `bx` uses that exact path—creating it with mode `0700` if its parent passes ownership and mode checks—never walks upward, and never falls back to a workspace `.bx`. State stored in a workspace `.bx` is not protected from being committed (and `bx` does not write `.gitignore` files or inspect Git repositories to choose a state path).

`bx` accepts files and directories on its trust paths (state ancestors, its own executable) only when root or the calling user owns them, and opens parent directories with `O_PATH` so sandboxes that hide a parent directory (for example a search-only `$HOME` with only allowed subpaths mounted beneath it) still pass ownership and writability checks. Inside sandboxes that run commands in a user namespace mapping only the caller, such as bubblewrap-based agent sandboxes, root-owned files appear owned by the overflow uid (usually 65534); `bx` treats that uid like root when it is not mapped in the namespace. Files of other host users look the same from inside such a sandbox, so run sandboxed agents on hosts without untrusted local users.

## 2. Generate keys and client tokens

Install OpenSSL, OpenSSH client tools, [age](https://github.com/FiloSottile/age) (for `age-keygen` and `age`), and [SOPS](https://github.com/getsops/sops/releases) (tested with 3.13.3).

Work in a private directory and run with `umask 077`. From the repository root, copy both examples before inserting keys or other settings.

```sh
umask 077
cp examples/baxter.yaml baxter.sops.yaml
cp examples/.sops.yaml .sops.yaml
```

**TLS certificates.** Use ECDSA certificates for both `listen` and `status-page` (for example `prime256v1` or `secp384r1`). Both listeners serve TLS 1.3 with `X25519MLKEM768`. The [TLS certificate instructions](design.md#tls-certificates) include Bash commands to issue both certificates with a private CA. Install that CA in the owner's browser trust store and provision the agent listener’s server leaf certificate as the agent pin. Sending `SIGHUP` reloads the certificate files from disk.

**Passphrase-protected age identity.** Generate a hybrid ML-KEM-768/X25519 age identity and armor it with passphrase encryption. The default `age-keygen` in age v1.4 produces this key type. Baxter also accepts classic X25519 keys generated with `age-keygen -pq=false`. The scrypt work-factor ceiling is 18, which matches the age CLI default. Run this in Bash so a failure in either command surfaces.

```bash
set -o pipefail
age-keygen | age -p -a > baxter.age.asc
```

Copy the public recipient (`age1pq1...` for a hybrid key or `age1...` for a classic key) printed by `age-keygen` into `.sops.yaml` and Baxter's `-allowed-recipients` flag. Paste the entire contents of `baxter.age.asc` into the `age-identity: |` block in your working YAML, indenting every line by two spaces. Store the passphrase in your password manager. The SOPS file contains this encrypted identity alongside the bootstrap settings.

**Client CA and namespace.** Generate the client CA offline and initialize one durable namespace per managed Git namespace. Run namespace initialization as the baxter service account so it owns the state directory and snapshot files.

```sh
baxter init-ca --cert-out client-ca.pem --key-out client-ca-key.pem
baxter init-namespace --dir /var/lib/baxter/names
```

Put the CA PEMs in `agent-identity.ca-cert` and `agent-identity.ca-key` inside the SOPS config, keeping `# baxter-bootstrap` directly above `agent-identity.ca-cert` so the public CA certificate stays readable while locked and SOPS encrypts `agent-identity.ca-key` (Baxter does not enforce that; see below). Set `agent-identity.name-state-dir` to the absolute path and copy the printed `namespace_id` into `agent-identity.namespace-id`. Keep that namespace on durable local storage. To verify a final checkpoint and check snapshot fill, stop Baxter and run `baxter verify-namespace --dir /var/lib/baxter/names`. Record the namespace ID, revision, and SHA-256 outside the state volume.

The namespace snapshot is capped at 16 MiB (with 1/8 reserved for emergency cutoffs and client removals, holding roughly 36,000 live enrollment records at ~380 bytes each) and caps each active client to an equal share of the live enrollment byte budget so one bootstrap token cannot exhaust capacity for others. Baxter chooses every agent name; the namespace holds at most 65,536 distinct name stems, after which new names reuse a known stem with the next numeric suffix. Per-client shares are admission caps rather than reservations: if a new client is added after an existing client has already consumed more than its new share, enrollment can be refused until old records expire or an operator advances an existing client's `identities-not-before` cutoff. During enrollment, records past `agent-identity.max-identity-age` or predating a client cutoff are automatically compacted into their name stem's sequence counter without ever reissuing historical names. Lowering `agent-identity.max-identity-age` refuses identities older than the new value at once. A reload that raises it first removes the identities that expired under the old value, so they stay expired; live identities get the longer age. Raise it with a reload, not together with a restart: Baxter does not store the previous value, so a restart with a higher value accepts expired identities that were not yet compacted, while their certificate is valid. Because compaction evaluates expiry against the Baxter host clock, keep the host clock synchronized—a forward clock jump can prematurely compact and retire live records. Do not replace an existing namespace with a fresh one while `agent/<name>/` branches or pull requests remain in managed repositories: resetting counters reissues earlier names and passes ownership of those branches and PRs to new enrollments.

**Git relay and GitHub rulesets.** Git over SSH is a stateless relay with no local repository mirrors. Configure GitHub repository rulesets ("Block force pushes", "Restrict file paths", "Require signed commits") for object- and history-level push protection, and keep Baxter's SSH identity off every ruleset bypass list.

**Recover a namespace.** Stop Baxter. Confirm that your independent final checkpoint covers the last writer and that there were no writes after it. Use the checkpoint values from outside the recovered volume.

```sh
baxter recover-namespace --dir /var/lib/baxter/names \
  --expect-namespace-id "$EXPECTED_NAMESPACE_ID" \
  --expect-revision "$EXPECTED_REVISION" \
  --expect-sha256 "$EXPECTED_SHA256"
```

The recovery command verifies all three values while holding the namespace writer lock. It clears the fence only on an exact match. Start Baxter after recovery succeeds.

**Bootstrap bearer.** Generate a separate token for each client. The token is 47 characters long, with the `gwc_` prefix followed by 32 random bytes encoded in unpadded base64url.

```sh
if TOKEN_B64=$(openssl rand -base64 32); then
  TOKEN="gwc_$(printf '%s' "$TOKEN_B64" | tr '+/' '-_' | tr -d '=')"
  unset TOKEN_B64
  printf 'token: %s\nhash:  sha256:%s\n' \
    "$TOKEN" "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
fi
```

Put the `sha256:...` digest in `clients.<name>.token-hash` and give the bootstrap bearer to the client for enrollment. Replace any bootstrap token that differs from this format before using it again.

**OIDC client.** Register a public PKCE client at your IdP with the redirect URI formed by appending `/login/callback` to `status-page.base-url`. For example, use `https://ui.example.internal:8444/login/callback` for direct access to the UI on port 8444. Set `idp.issuer` and `idp.client-id` and omit `idp.client-secret`. See [identity provider requirements](identity-providers.md).

**Sign-in sessions.** A sign-in to the owner UI lasts until it goes unused for `status-page.session.idle` or until `status-page.session.max` after sign-in, whichever comes first; each page load or form submission restarts the idle timeout. Without `status-page.session` the defaults are `idle: 24h` and `max: 30d`. Values are Go durations or days (`7d`), positive and at most 365d, and `idle` must not exceed `max`; with only `max` below 24h, sessions last exactly `max`. The section stays in cleartext with the rest of `status-page`, so a locked Baxter instance uses it too, and a config reload applies new values to existing sessions at once: sessions older than a shorter `max`, or unused for longer than a shorter `idle`, end immediately. A longer `max` reaches existing sessions only partly: their cookies keep the lifetime they were issued with, so the browser still drops them at the old `max`, and the longer limit applies from the next sign-in. Longer sessions keep a stolen session cookie usable for longer and delay IdP group changes until the next sign-in, so shorten `max` where browsers are shared or group removals must take effect quickly.

```yaml
status-page:
  session:
    idle: 24h
    max: 30d
```

**UI connections.** The owner UI holds 128 connections. When all places are taken, a new connection takes the place of one on which nobody has signed in: from the IPv4 address or IPv6 `/64` network that has the most of those, the oldest without a running request, or else the oldest. So nobody can keep owners out from a few addresses without signing in. Baxter logs `status_connections_full` with the address that lost a connection, at most once a minute. A connection on which someone has signed in is never closed for this; if all 128 are, Baxter refuses new ones. A connection on which nobody has signed in is closed after 10 seconds without a request, others after 2 minutes.

Someone with very many addresses can still push out owners before they sign in, so let only the devices of the owner reach the UI. Behind a reverse proxy, all connections come from the proxy's address and Baxter cannot tell its clients apart: limit the connections of each client in the proxy.

**Approval window.** A proposal waits for the owner for `requests.expiry`
after submission. Retries do not extend that window. The default is 24h.
Use a positive Go duration or days (`7d`), up to 365d. A changed value
applies to proposals created after the reload.

```yaml
requests:
  expiry: 24h
```

## 3. Encrypt the config with SOPS

Remove unused integrations from the copied example. Set `owner` to the
unique username that can unlock the UI and approve requests. Leave
bootstrap fields readable as marked in the example SOPS configuration.

**Client policy.** Give each client a Datalog program. The example below
permits GitHub API reads, Git fetches and pushes to the agent's own
namespace in one repository. Other branches require an explicit policy
review, and `main` is always denied.

```yaml
clients:
  build:
    token-hash: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
    policy: |
      gh_read_repo("acme/widgets").
      allow() :- request("git.fetch", "github.com/acme/widgets").
      allow() :- request("git.push", "github.com/acme/widgets", Branch),
                 matches(Branch, "agent/{agent}/.*").
      approval() :- request("git.push", "github.com/acme/widgets").
      deny() :- request("git.push", "github.com/acme/widgets", "main").
```

Replace the example token hash. Each tag operation, branch deletion
and signature has a separate rule. Use [Git hosts](git-hosts.md) to
route other SSH remotes. See [policy helpers](policy-helpers.md) for
reusable rules and [policy agent setup](setup.md#policy-agent) for
approved messages, direct T3 connections and the optional Unix bridge. Agent input
cannot change the configured client policy.

**GitHub token scopes.** `github.token` serves every `bx gh` read and write. Git pushes and fetches use `github.ssh-key` instead. The token needs the following access. Without it, the listed reads degrade or fail as they do in `gh`:

| Classic token scope | Fine-grained token permission | Without it |
| --- | --- | --- |
| `repo` (required) | Repository: Metadata read; Contents, Pull requests, Issues and Actions read and write | GitHub shows Baxter no private repository, and every GitHub operation on one fails. |
| `read:org` (recommended; GitHub also accepts `write:org`, `admin:org`, `read:discussion` or `write:discussion` for team reviewers) | Organization: Members read (team reviewers in organization repositories) | `bx gh pr view`, `pr view --json reviewRequests` and `pr edit` work, but show a requested team without its name, slug or organization. Direct API reads (`pr-view`, and `pr-list` with `reviewRequests`) fail with `403 upstream_forbidden`, naming `read:org`. |
| `read:project` (optional; `project` implies it) | Organization or account: Projects read | Issue and pull request views degrade cleanly and show no projects, as `gh` does. Explicit list selections (`pr list --json projectItems`, `issue list --json projectItems`) fail with `403 upstream_forbidden`, as `gh` fails. |
| `workflow` (optional) | Repository: Workflows read and write | GitHub refuses to merge pull requests that change files under `.github/workflows/`. |
| (none) | Repository: Commit statuses read. Checks read cannot be granted to a fine-grained token. | Without Checks read, `bx gh pr view` (text and `-c`), `bx gh pr checks` and `--json statusCheckRollup` fail with `502 checks_forbidden`, matching `gh`. `--json` reads without `statusCheckRollup` and `pr merge` still work. |

A classic token with `repo` and `read:org`, the scopes `gh auth login` asks for, covers everything except projects and workflow-file merges. When Baxter starts, is unlocked or reloads its config, it reads a classic token's scopes from GitHub (`X-OAuth-Scopes` on `GET /rate_limit`). It logs `github_token_scope_missing` for each scope above that the token lacks, naming what degrades: a warning for `repo` and `read:org` (when none of the accepted team-reviewer scopes are present), a note for the optional ones. Only recognized classic scope names are recorded in the log; fine-grained and GitHub App tokens receive no `X-OAuth-Scopes` header and are not checked.

**AWS.** Set `aws.role-arn` to the IAM role that Baxter assumes for
permitted operations. Give the server an AWS identity through the SDK
credential chain or the encrypted `aws.access-key-id` and
`aws.secret-access-key` settings. Allow `sts:AssumeRole` and
`sts:SetSourceIdentity` for this relationship. Limit the role to the
actions and resources the deployment needs. `aws.region` selects the STS
region. Each tool request supplies its own service region.

For services outside S3, EC2, Lambda, SQS and STS, set
`aws.api-role-arn` to a separate role in the same AWS account.
Baxter checks each `aws.api` operation independently, including the
service, region, method, path with query and action where known. A
refused or unsupported operation on a modeled service cannot use this
role. Scope both roles to the resources and actions the deployment
needs. Keep credential issuance, delegation and IAM administration
out of the API role unless they are essential. Revocation cannot recall
credentials already created through AWS.

Use one Datalog rule for each action. Agents need network access only
to Baxter for these operations. The example permits sending to a queue
and lets the owner review a mapping to a particular function.

```datalog
allow() :- request("aws", "sqs", "SendMessage", "us-west-2",
                   "arn:aws:sqs:us-west-2:123456789012:jobs").
approval() :- request("aws", "lambda", "CreateEventSourceMapping", "us-west-2",
                      "arn:aws:sqs:us-west-2:123456789012:jobs",
                      "arn:aws:lambda:us-west-2:123456789012:function:worker").
```

Review the execution role before allowing function creation, code updates
or invocation. Code can exercise that role's permissions. Grant
the `iam` action `PassRole` only for individual execution roles. A deployment that
also supplies tags needs separate tag access. Queue policies can grant
other principals access, so restrict `CreateQueue`, `SetQueueAttributes`
and `AddPermission` accordingly.

**Cloudflare token lifetime.** Minted Cloudflare API tokens expire at the earlier of the grant end and `cloudflare.token-lifetime` (default `10m`, allowed `2m` to `12h`), extending on active use before expiry and minting a fresh token after expiry; a config reload applies a changed value to the next mint or extension. Shorter lifetimes make more Cloudflare API calls but leave a smaller window for an orphaned token.

Keep the standalone `# baxter-bootstrap` comment immediately above each top-level bootstrap section (`instance`, `listen`, `status-page`, `idp`, `unlock`, and `age-identity`) and directly above `agent-identity.ca-cert`. Put the marker directly above `ca-cert`, never above `agent-identity:` or any non-bootstrap section: SOPS applies a matching comment to everything beneath that key.

**What SOPS encrypts is your choice.** Baxter does not require any value to be encrypted: it loads a SOPS file whatever SOPS left in cleartext, on startup, unattended load, locked bootstrap, and reload. Secrets should be encrypted (`agent-identity.ca-key`, `secrets`, `github`, `clients`, `aws`, `hetzner`, `cloudflare`, `boxes`, `ssh`, `signing`, `idp.client-secret`, and inline PEM keys); the example rule encrypts everything except the bootstrap sections. Placing `# baxter-bootstrap` above a section (or custom SOPS rules such as `encrypted_regex`, `unencrypted_regex`, `unencrypted_suffix`, or `encrypted_comment_regex`) leaves that section readable by anyone who can read the file. What locked startup needs stays required: the bootstrap fields it reads must be cleartext (`status-page`, `listen`, `idp`, `unlock`, `instance`, `agent-identity.ca-cert` when `agent-identity` is set), and `age-identity`, if set, must be a readable armored age file (the passphrase-encrypted identity the unlock page decrypts). SOPS's MAC normally covers cleartext values too, so Baxter detects edits to them when it decrypts the file. SOPS's `mac_only_encrypted: true` is supported, but then the MAC covers only the encrypted values: anyone who can write the file can change its cleartext values (such as cleartext `access`, `lifetimes` or `credential-groups`) without Baxter noticing. YAML anchors, aliases, and merge keys (`<<`) are refused anywhere in the file: the locked bootstrap reads the YAML without resolving them, so with them the bootstrap values could differ from the decrypted config. Do not leave commented-out secrets (for example `# client-secret: ...`) inside `# baxter-bootstrap` sections: SOPS encrypts comments only outside unencrypted sections.

When `agent-identity` is configured, locked startup fails if `agent-identity.ca-cert` is missing or still encrypted. Gateways that omit `agent-identity` (no enrolled agents) start locked with an empty client CA pool.

```sh
sops --encrypt --in-place baxter.sops.yaml
```

Inspect the encrypted file for unexpected plaintext and verify that `age-identity` still holds the armored ciphertext. To verify decryption with stock SOPS, run this in Bash and enter the passphrase when age prompts.

```bash
SOPS_AGE_KEY_FILE=<(age --decrypt baxter.age.asc) sops --decrypt baxter.sops.yaml >/dev/null
```

Anyone with the public recipient and a new plaintext config can encrypt a replacement with stock SOPS. Editing an existing encrypted file with `sops edit` also requires a decryption identity. You can use `SOPS_AGE_KEY_FILE=<(age --decrypt baxter.age.asc) sops edit baxter.sops.yaml` in Bash or use a separately authorized maintenance identity if your key policy permits one.

Install the verified file at `/etc/baxter/baxter.sops.yaml` (mode `0640`, owned by `root:baxter`). Remove any temporary plaintext files containing private credentials. To deploy an update, stage the replacement next to the live file, then rename it over the live file. An unlocked Baxter server detects the change automatically. `systemctl reload baxter` forces an attempt and also reloads file-backed TLS certificates. The owner sessions page shows the time and result of the last attempt. A rejected reload keeps the previous configuration and retries the candidate with backoff capped at 15 seconds. A refused or uncertain namespace write locks enrollment and retires its live authority. If the namespace is fenced, recover it from an independent checkpoint before restarting. The candidate must preserve the bootstrap fields needed by its startup mode. Listener settings, TLS key and cert settings, instance name, OIDC settings, unlock principals, the `age-identity` blob, and the namespace path and ID require a restart. File-backed certificate contents can rotate at the configured paths.

For deployments using `age-plugin-sym`, keep the plugin on the operator's SOPS `PATH` and keep the `age1sym1...` recipient in your SOPS rule and allowlist. Omit `age-identity` if you only use that mode. With a file identity, pass its path via `-age-key-file`. To combine an embedded age identity with a TPM-sealed instance identity, use one SOPS key group for each public recipient, set `shamir_threshold: 2`, allow both recipients, and set both CLI minimums to 2.

## 4. Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-version` | `false` | Print the build version and exit without reading configuration |
| `-config` | *(required)* | Path to the SOPS-encrypted YAML config file |
| `-allowed-recipients` | *(required)* | Comma-separated SOPS recipients allowed in the file (`age1pq1...`, `age1...`, `age1sym1...`) |
| `-allowed-key-types` | `age` | Comma-separated SOPS key backend types allowed in the file |
| `-age-key-file` | | Path to a plain age identity file (repeatable or comma-separated) |
| `-ui-age-recipients` | | Comma-separated natively supported age recipients accepted as a pasted secret key on `/unlock` |
| `-min-key-groups` | `0` | Minimum required SOPS key groups (`0` = no extra minimum) |
| `-min-shamir-threshold` | `0` | Minimum effective SOPS Shamir threshold (`0` = no extra minimum) |
| `-status-addr` | | Override `status-page.addr` at startup |
| `-status-cert` | | Override `status-page.cert` at startup |
| `-status-key` | | Override `status-page.key` at startup |
| `-ui-client-id` | | Override `status-page.ui-client-id` / `idp.client-id` at startup |
| `-idp-issuer` | | Override `idp.issuer` at startup |
| `-unlock` | | Comma-separated principals (`user:<name>,idp:<group>`) allowed to unlock while locked |
| `-verbose` | `false` | Also log the details of every automatic decision |
| `-log-dir` | | Keep the whole log in files in this directory, see [Keeping the log](#keeping-the-log) |
| `-status-page-fd`, `-listen-fd` | | Inherit the status page TCP listener and the agent UDP socket, respectively. Each socket must match its configured address and have a distinct file descriptor above 2. |

### Using a cloud key to unlock the configuration

The default `-allowed-key-types age` excludes cloud keys. For a KMS-only
file, set both flags below and grant the gateway process permission to
decrypt with the selected key. The credentials in the encrypted file
are unavailable until after unlock. No age key is required.

| SOPS backend | `-allowed-key-types` | `-allowed-recipients` for one key |
|---|---|---|
| AWS KMS | `kms` | Key ARN for a simple recipient |
| Google Cloud KMS | `gcp_kms` | Full CryptoKey resource ID |
| Azure Key Vault | `azure_kv` | Versioned key URL |
| Huawei Cloud KMS | `hckms` | `region:key-uuid` |

Use the exact SOPS recipient identifier. An AWS role, encryption context
or profile changes it. With several recipients, allow every backend and
recipient in the file. If you also configure interactive age unlock with
no local identity, Baxter waits for user input before trying cloud keys.
The cloud key protects the SOPS configuration, which can include
`database.encryption-key`. Tokenized credentials are encrypted locally.

## 5. Run under systemd

Create a dedicated system user (`useradd --system --user-group --no-create-home --shell /usr/sbin/nologin baxter`) with read access to `/etc/baxter/baxter.sops.yaml` and the TLS certificate/key files under `/etc/baxter/tls/` (owned by `root:baxter`, mode `0640`).

Install [examples/systemd/baxter.service](../examples/systemd/baxter.service) as `/etc/systemd/system/baxter.service` and replace the `REPLACE_ME_*` recipients in `ExecStart=`. The unit:

- runs as `baxter` with no capabilities, keeps durable namespace state in `/var/lib/baxter` (`StateDirectory=baxter`), and prompts through the owner UI for the passphrase;
- makes system paths read-only, hides home directories, gives Baxter a private `/tmp` and minimal `/dev`, and sets `MemorySwapMax=0` and `LimitCORE=0`;
- limits socket address families to Unix, IPv4, and IPv6, filters system calls to `@system-service` without `@privileged` and `@resources`, and denies writable executable memory.

For a file-based age identity, use `LoadCredential=instance.age:/etc/baxter/instance.age` (mode `0400`, root-owned) or `LoadCredentialEncrypted=instance.age:/etc/baxter/instance.age.cred` after sealing the identity with `systemd-creds encrypt --with-key=host+tpm2 --name=instance.age`. Pass `-age-key-file %d/instance.age` in either case. To bind a port below 1024, set `CapabilityBoundingSet=` and `AmbientCapabilities=` to `CAP_NET_BIND_SERVICE`. Check the installed unit and start it:

```sh
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/baxter.service
systemd-analyze security baxter.service
systemctl enable --now baxter.service
journalctl -u baxter.service -f
```

### Keeping the log

Baxter writes JSON lines to stderr. A service manager may keep that output in a journal. `bx logs` reads Baxter's own recent log, independently of the journal.

By default, Baxter keeps up to **seven days** of events in
`agent-identity.name-state-dir`, with **512 MiB** shared across all
agents. These are plain JSON Lines files (mode `0600`), separate from
SQLite. Each file starts with the instance and namespace, followed by
events in write order. To inspect one agent directly on the gateway, run
the following in that directory.

```sh
jq 'select(.agent_id == "bright-fern")' recent*.jsonl
```

Baxter writes to `recent.jsonl`. When the UTC date changes or the file
reaches about 16 MiB, Baxter renames it to `recent-<timestamp>.jsonl`
and starts another. Each query applies the time limit to individual
events. Baxter removes whole expired files at unlock and rotation, and
drops the oldest files first to stay within the byte limit. A read in
progress keeps its original files open until it finishes. A crash can
lose a partial final line. The next unlock drops that fragment.
Pending requests still end on restart, and the owner UI's live tail
starts fresh. `-verbose` alone does not save debug traces to these files.

If the file cannot be opened, Baxter reports `log_window_open_failed`
and continues with up to 32 MiB of this process's events in memory.
Check permissions and the instance and namespace in the file header.
A write failure reports `log_file_write_failed` and uses the same fallback.
Baxter never restores approvals or other gateway state from logs.

Grant access with Datalog. For example, put the following rule in a client policy to let each agent debug its own activity with `bx logs --self`.

```prolog
allow() :- request("baxter.logs", A), matches(A, "{agent}").
```

For a support agent, `allow() :- request("baxter.logs", "bright-fern").` limits reads to `bx logs --agent bright-fern`. Scoped reads exclude verbose traces and events with no matching agent ID. A rule with just `request("baxter.logs")` includes **every** agent, gateway events and any verbose entries. See `bx docs logs` for decision fields and examples.

For a longer, verbose archive, set `-log-dir /var/lib/baxter/log`. This replaces the rolling file as the source for `bx logs`. Use a separate directory for each enrollment namespace. Baxter reads older files there by agent ID, and IDs are unique within a namespace. Each daily file contains one JSON object per line.

- `baxter-YYYY-MM-DD.jsonl` has the log of a day, in UTC. `bx logs --since 30d` reads these files, subject to the same 512 MiB response limit before filtering.
- `unauthenticated-YYYY-MM-DD.jsonl` has the lines caused by peers that Baxter has not authenticated. Anyone who can reach a listener can cause these, so this file stops at 256 MiB a day.

`-log-dir` turns on `-verbose`. These logs can include request details, configured names, model answers, token counts, timing and what a person later approved, declined or revoked. `decision_id`, `grant` and `request` connect related entries.

The daily archives are **unencrypted** and may include sensitive approval text. Keep the directory private and monitor disk usage. Baxter never deletes the daily files. You can delete or compress the files of earlier days. If an archive file cannot be written, Baxter goes on and logs `log_file_write_failed` to its output.

### Debugging one policy decision locally

For development only, set `BAXTER_TRACE_POLICY_INPUT` to one enrollment
ID and start the gateway with `-log-dir`. This writes separate
`policy-input-YYYY-MM-DD.jsonl` files. They contain **private conversation
text**, the current summary, site guidance, prior policy, request and model
answer. The conversation delimiter is replaced. Calls to the summarizer,
requests with workflow inputs or descriptions, and HTTP headers are
excluded. Neither the status page nor `bx logs` serves these files.
Remove the setting and restart after reproducing the issue. Delete trace
files when finished.

Find the `decision_id` in the audit log. From a matching source checkout,
inspect the last attempt with the following command.

```sh
go run ./internal/convscope/cmd/scopetool replay /private/policy-input-YYYY-MM-DD.jsonl DECISION_ID
```

Add `--explain` to prepare a request for a retrospective explanation
using the recorded answer. Both forms print JSON locally. The tool never
sends it or changes a policy. A new model response can only suggest why
the original decision was made. Older logs cannot recover missing inputs.

## 6. Network reachability

| Source | Destination | Port / Protocol | Purpose |
|---|---|---|---|
| Agents | Baxter `listen.addr` | UDP `8443` (QUIC, TLS 1.3) | Enrollment, approvals, HTTP/3 APIs, SDK relays, SSH, Git and signing |
| Owner | Baxter `status-page.addr` | TCP `8444` (example; HTTPS, TLS 1.3) | Web UI (`/`, `/unlock`, `/approve/<id>`, `/log`) |
| Owner | IdP `idp.issuer` | TCP `443` (HTTPS) | Browser OIDC sign-in |
| Baxter | IdP `idp.issuer` | TCP `443` (HTTPS) | OIDC discovery, JWKS, and code exchange |
| Baxter | GitHub (`api.github.com`, `github.com`, `uploads.github.com`) | TCP `443` (HTTPS), TCP `22` (SSH) | GitHub API operations and upstream Git SSH fetch/push relay |
| Baxter | AWS STS and the selected regional service endpoints | TCP `443` (HTTPS) | Assume the role and forward authorized requests |
| Baxter | Cloudflare API | TCP `443` (HTTPS) | Per-grant token minting and cleanup |
| Baxter | Hetzner API | TCP `443` (HTTPS) | Proxied Hetzner Cloud/Storage operations |
| Baxter | Configured `policy-agent.endpoint` (default `api.openai.com`) | TCP `443` (HTTPS) | Generate policies for `auto()` requests |
| Baxter | Optional `policy-agent.t3.endpoint` | HTTPS, or loopback HTTP | Read the bound conversation with a read-only T3 MCP session |
| Baxter | Optional `policy-agent.t3.socket` | Local Unix socket | Read a complete conversation through the operator's bridge |
| Baxter | Configured Git upstreams | TCP `22` or configured SSH port | Git fetch and push with pinned host keys |
| Baxter | Configured `secrets.*.destinations` | TCP `443` (HTTPS) | Forwarded secret requests (`/fwd/`) |
| Baxter | Configured `boxes.*.host` | TCP `22` (or configured `port`, SSH) | SSH commands, shells and SFTP |

Block agents from reaching `status-page.addr` and the IdP directly.

## 7. Unlock

When `age-identity`, an `age1sym1...` recipient, or `-ui-age-recipients` enables interactive unlock and the supplied file identities cannot decrypt the config, Baxter starts locked:

- When `agent-identity` is configured, the agent listener loads the cleartext `agent-identity.ca-cert` and completes mTLS handshakes for valid ML-DSA-65 client certificates (enforcing the same direct-chain and leaf profile checks; invalid or untrusted certificates are still rejected during the TLS handshake). When `agent-identity` is omitted, the agent listener uses an empty client CA pool.
- Without reading encrypted state, unknown routes return HTTP 404, wrong HTTP methods return HTTP 405, mTLS routes (control plane, GitHub operations, and `/gw/v1/renew`) return HTTP 401 without a client certificate and HTTP 503 with `{"error":{"code":"locked",...}}` when a valid client certificate is presented, and bootstrap enrollment (`/gw/v1/enroll`, `/gw/v1/enroll/check`) and bearer proxy routes (`/fwd/`, `/hcloud/`, `/hetzner/`) return HTTP 503 `locked` even without a client certificate, so `bx` commands report that Baxter is locked.
- Client revocation data (`clients` removal and `identities-not-before` cutoffs) lives in the encrypted config and is not consulted while locked; because nothing except HTTP 503 `locked` is served to authenticated agents, no access or state is exposed.
- If an unlocked Baxter instance re-locks enrollment after a namespace write failure, live authority and the client CA private key are retired immediately while the public client CA certificate stays in the listener's pool so enrolled agents still complete mTLS handshakes and receive HTTP 503 `locked` (or HTTP 503 `store_fenced` when the namespace store is fenced pending operator recovery). Terminal shutdown empties the client CA pool permanently and returns HTTP 503 `shutting_down` to in-flight requests.
- The UI serves `/login` and `/login/callback`. Signed-in principals listed in `unlock:` (or `-unlock`) can open the unlock form at `/` or `/unlock`.

To unlock:

1. Open `status-page.base-url` (for example `https://ui.example.internal:8444`) in a browser.
2. Sign in through your OIDC provider as a principal listed under `unlock:`.
3. Submit the unlock passphrase (and/or pasted age secret key if `-ui-age-recipients` is configured).

After unlock, Baxter validates the client CA, opens the namespace, and accepts enrollments. If no interactive unlock provider is configured, Baxter decrypts at startup and exits on failure.

## 8. Verify enrollment

On an agent host, point `bx` at Baxter origin, the pinned server leaf certificate, and the client bootstrap token (`BX_CLIENT_TOKEN_FILE` or `BX_CLIENT_TOKEN`), then enroll a workspace and verify the identity:

```sh
export BX_ORIGIN="https://baxter.internal:8443"
export BX_SERVER_CERT="/etc/baxter/tls/baxter.crt"
# Supply exactly one of BX_CLIENT_TOKEN_FILE or BX_CLIENT_TOKEN to enroll:
export BX_CLIENT_TOKEN_FILE=/run/secrets/bx_token
bx status   # enrolls first, printing the name Baxter chose
```

`bx` pins the agent listener's public key using `BX_SERVER_CERT`. Allow UDP from agent hosts to `listen.addr`. Clients and Baxter must both support QUIC. A TCP-only HTTPS reverse proxy cannot forward this traffic.

On `bx init` or the first command that needs Baxter, `bx` generates a
local ML-DSA-65 key pair and requests a certificate via `POST /gw/v1/enroll`.
Baxter chooses the agent's name. For direct T3 connections, `bx` saves
the key before claiming the thread. It stores the certificate alongside
the key in `BX_DIR` (or `.bx/` when `BX_DIR` is unset). Subsequent
commands authenticate over mTLS and renew automatically through
`POST /gw/v1/renew`.

For the full agent-side setup (environment variables, wrapper symlinks, Git signing), see [setup.md](setup.md).

Rotating the bootstrap bearer affects new enrollments and attempts to
resume a bound workspace after certificate expiry. To retire existing
enrollments for a client, advance `clients.<name>.identities-not-before`
to at least its durable enrollment watermark. For a CA compromise, rotate
to a fresh client CA key and keep the existing name store.

[Direct T3 connections](setup.md#direct-t3-connections) reserve a thread
ID permanently in the namespace. Retirement retains the ID, agent name,
client, principal ID and last public key fingerprint. These records count
toward the snapshot limit and client share. Keep the namespace and its
checkpoints when upgrading. Once it contains thread bindings, earlier
versions that cannot read those fields reject the snapshot.

Baxter encrypts each tokenized credential, including its description.
Legacy per-agent reference counters remain readable. Policy rules for
`secret.store`, `secret.list`, `secret.redeem` and
`secret.delete` control access independently. Deleting the last value keeps
the counter so that a later value gets a new reference. Ordinary policy
changes leave stored values intact.

Secrets agents store with `bx tokenize` are bounded to 64 MiB globally, with a per-client cap of `64 MiB / configured_clients` and a per-identity cap of 1 MiB and 64 secrets, counted over the secrets an identity stored that are not yet deleted. Like namespace enrollment shares, per-client shares are admission caps rather than reservations: if a new client is added while existing clients hold more than their new share, the new client may be refused until existing secrets are deleted. Stored secrets survive lock, restart and agent revocation. Agents must supply a short public name when storing a new credential. Baxter prefixes it with the authenticated agent ID. Each agent can use a name only once, even after deletion.

Use the switch under **Credentials → Tokenized** (`/secrets`) to disable or re-enable a credential. Disabled credentials still count toward the storage limits and disappear from all agent operations. Only the administrator can re-enable them. An agent with `secret.delete` can remove an enabled value with `bx tokenize --delete <ref>`.

Per-client active session limits (`clients.<name>.max-sessions`, default 128) reserve at least half of each client's slots for identities with approved grants (capping pending-only identities at `max-sessions / 2`) and give zero-grant SSH-only identities a separate bounded pool of `max-sessions`. Once a session enters `max-sessions`, it keeps counting against `max-sessions` until it ends rather than moving into the SSH-only pool.

## Upgrading from v0.3.x

Apply the earlier migration steps below together with the
[v0.6 changes](#upgrading-from-v05). The v0.4 tags did not produce a
published release.

1. Verify the Linux binaries and client archive as described above. Stop the
   old service and back up the encrypted configuration, TLS files, SSH keys,
   agent CA and namespace directory. Preserve the namespace ID and state.
2. Install `baxter` and [baxter.service](../examples/systemd/baxter.service).
   The example unit runs as `baxter:baxter`. Give it read access to
   `/etc/baxter/baxter.sops.yaml` and the TLS files, and write access to
   the existing namespace state under `/var/lib/baxter`. Adjust the unit
   and configuration together if keeping the previous paths. Keep existing
   listener origins and OIDC client IDs. If the ID used to be implicit, set
   `status-page.ui-client-id` to the registered ID before starting Baxter.
   The new default is `baxter-<instance>-ui`.
   Apply the [YAML field mapping](../release-notes/v0.4.0.md#migrate-yaml-keys)
   to decrypted configuration keys. Preserve external identifiers. When
   using [the example SOPS policy](../examples/.sops.yaml), update the
   filename rule and bootstrap comments to match `# baxter-bootstrap`,
   then re-encrypt and check that the required bootstrap fields remain
   readable. The older release notes use earlier service and file names.
3. Translate each client's intended access to Datalog. Review
   [policy helpers](policy-helpers.md) for GitHub reads and discovery.
4. Switch launchers and tool links to `bx`. Rename `GW_*` settings to
   `BX_*`, forwarded bearer variables to `<VAR>_BX_URL` and `<VAR>_BX_CA_FILE`,
   secret references to `bxref:` and the signing sentinel to `bx:baxter`.
   Install native `gh` on the agent host. The local proxy uses procfs and
   sealed memory files on Linux.
5. Check `bx --version` and run `bx init` without `--name` in a fresh
   workspace per agent. Baxter assigns the name. Use a new absolute `BX_DIR`
   if overriding discovery. A renamed `.gw` directory cannot be reused.
   Verify the policy with `bx caps` and check the permitted operations.
6. Install the selected skill as described above. See
   [policy agent setup](setup.md#policy-agent) if agents should propose
   instructions or use a trusted conversation source.

With the same configuration, owner-approved messages stay with the
original enrollment across restarts. New messages have no timer. Messages
approved with a deadline on an older version keep that deadline. Resuming
a bound enrollment after certificate expiry restores its untimed messages
without reviving manual policies. A change to `policy-agent.idle` alone
preserves approvals saved by this version. When upgrading from an older
version, start once with the original configuration before changing that
interval. Older approval records require the exact original configuration.

Baxter restores the automatic policy's idle deadline or paused state,
policy history and conversation checkpoints. Live grants, generated policy
authority, pending reviews and decision caches start empty. Stored secrets
require a fresh policy check on use. Audit logs stay in the configured log
directory or the in-memory ring.
