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
