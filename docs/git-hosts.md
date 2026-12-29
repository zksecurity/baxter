# Git Hosts

Baxter relays Git over SSH. GitHub uses the existing `github` settings and
checks the repository ID with the API. For GitLab, a private server, or
another SSH host, set up a separate key and pin the server's host key.

```yaml
git:
  code.example.org:
    ssh-key: |
      <private deploy key>
    host-keys:
      - "ssh-ed25519 <public key from the server operator>"
    ssh-user: git
    ssh-upstream-addr: code.example.org:22
```

The last two fields show their defaults. Protect the private key in the
encrypted configuration. Verify the public key independently with the server
operator. The destination, port, user, key and pins all come from Baxter's
configuration. Clients learn the host names at enrollment or renewal. An
unconfigured host does not receive a Baxter credential. A server with only
custom Git hosts can omit the GitHub token and SSH key. Signing still needs
the configured commit identity.

Use the host and complete repository path in Datalog. For example, the
following policy permits cloning or fetching one repository, and pushing
only to its `staging` branch.

```datalog
allow() :- request("git.fetch", "code.example.org/team/tools/widgets").
allow() :- request("git.push", "code.example.org/team/tools/widgets", "staging").
```

```sh
bx git clone git@code.example.org:team/tools/widgets.git
bx git -C widgets push origin HEAD:staging
```

Baxter also recognizes `ssh://git@code.example.org/`, `ssh://code.example.org/`
and `https://code.example.org/` URLs. The upstream transport is always SSH.
A custom host uses the lowercase repository path in both the policy and
the upstream command. The SSH service must accept that spelling and a
`.git` suffix. Ref names retain their case. Authorization follows the path
on a custom host, so moving another repository to that path changes what
the rule reaches. Review the policy when reassigning a path.

A push proposing several ref updates must pass every check before any
updates are sent. Branch deletion, tag creation, tag replacement, tag
deletion, commit signing and tag signing each have distinct operations.
Provider-specific push options can perform extra actions and are refused
on custom hosts. The `gh.*` operations and `gh_full()` cover GitHub API calls
separately from this Git transport.

## Public repositories

These client policy rules let an agent clone public repositories and use
recognized repository reads in `bx gh` without asking for approval. Use
either rule on its own to allow just one of the two.

```datalog
allow() :- request("git.fetch", R), public_repo(R).
allow() :- request("gh.read", R), public_repo(R).
```

Baxter gets visibility from the same GitHub response that binds the
repository name to its ID. It supplies `public_repo(R)` only for that
read and only when GitHub reports `visibility: public` and `private: false`.
R is `github.com/owner/repo` for Git and `owner/repo` for the GitHub API.
Missing or inconsistent metadata and internal repositories give no fact.
These rules leave writes, signing, account listings and generic API calls
to other rules.

GitHub still authenticates Baxter. An API read can include data visible
to the configured account. Restrict the operation with `operation(Name)`
when only specific reads are needed. GitHub checks the SSH key separately
from the visibility lookup, so a change during a transfer may affect only
the next operation.

Related checks on one repository within a request can share the verified
result. Across requests Baxter keeps a bounded in-memory cache of repository
IDs, default branches, public status and entity tags per GitHub configuration.
It sends `If-None-Match` when it has a tag and reuses the result only after
GitHub confirms it with `304 Not Modified`. A failed lookup stops the request.

### GitLab

For GitLab, add `gitlab-api-url` to the keyed SSH host. Use the HTTPS
origin of the same GitLab instance that serves the SSH repository.
This explicitly trusts that API to describe repositories on this host.

```yaml
git:
  gitlab.example.org:
    ssh-key: |
      <private deploy key>
    host-keys:
      - "ssh-ed25519 <public key from the server operator>"
    gitlab-api-url: https://gitlab.example.org
```

The `git.fetch` rule above also covers these public repositories. To
limit it to this GitLab host, use the following rule on its own.

```datalog
allow() :- request("git.fetch", R), matches(R, "gitlab[.]example[.]org/.*"), public_repo(R).
```

Baxter skips the GitLab API when the client and approved policies have
no `public_repo` condition and the client has no `auto()` rule. With
`auto()` the policy agent can introduce a visibility condition while
deciding the request.

For an eligible fetch that needs visibility, Baxter sends an unauthenticated
GET to `/api/v4/projects/<encoded path>`. It checks the complete namespace
and requires `visibility: public`. If GitLab returns `repository_access_level`,
it must be `enabled`. When GitLab omits that field, Baxter verifies
unauthenticated access to the [branches API](https://docs.gitlab.com/api/branches/)
for the same project ID, requesting at most one branch.
A hidden project or repository (404) supplies no public fact. A separate rule can
still allow a private fetch. Redirects, service errors and mismatched
paths stop the fetch. Baxter checks GitLab again on the next operation.
The SSH server still checks the configured key. Access on a custom host
continues to follow the configured path.
