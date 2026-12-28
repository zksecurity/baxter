# GitHub and git

## Native GitHub tools

Use `gh` when it is symlinked to `bx`, or invoke `bx gh` explicitly. Install
the native GitHub CLI later on `PATH`. Both forms and `bx run gh` launch
that binary with the same per-command HTTPS proxy. Native `gh` handles
arguments, help, output and exit status. Use `bx help gh` for wrapper help.

```sh
bx gh repo view OWNER/REPO --json nameWithOwner
bx gh pr list -R OWNER/REPO
bx gh issue view 7 -R OWNER/REPO
```

Baxter checks each request and attaches its GitHub credential upstream.
The CLI receives a synthetic token. Extensions and child processes can use the same proxy during the invocation. Browser launches lose the proxy settings.

## Listing repositories

```sh
bx gh repo list
bx gh repo list acme
bx gh api --paginate user/repos --jq '.[].full_name'
```

The first command lists repositories owned by the signed-in account. The
second names an owner. The third includes repositories the account can
access through collaboration and organizations. The matching Datalog
helpers are `gh_list_my_repos()`, `gh_list_repos("acme")` and
`gh_list_accessible_repos()`. A listing does not grant access to contents.

## GitHub API policy

A command can make several API requests. Each one needs authorization.
Named operations include `gh.read` for repository reads, `gh.pr.create`
for opening a pull request, `gh.pr.comment`, `gh.issue.create` and
`gh.run.rerun`. A merge also requires permission to push the base branch.
Workflow dispatch must satisfy the configured workflow, ref and inputs.

```datalog
allow() :- request("gh.read", "acme/widgets").
allow() :- request("gh.pr.create", "acme/widgets", Head, "main"), matches(Head, "agent/{agent}/.*").
```

The bundled helper `gh_read_repo("acme/widgets").` covers repository reads.
`gh_read_owner("acme").` includes repository discovery and reads for that
owner. Use the narrowest applicable rule. `gh_full().` intentionally grants
all modeled GitHub API operations, including account-wide access and
mutations. It does not grant Git transport, signatures or raw credentials.

For an unmapped REST request use `gh.api` with the method and host/path.
This rule cannot restrict the query or body. For GraphQL, use
`gh.graphql` with `query` or `mutation` and the selected field path.
Every selected field must pass. Arguments are available as canonical
JSON through `graphql_arg`. A policy for an arbitrary GraphQL field
cannot pin a repository to its immutable ID. Prefer named operations
where available. See `bx docs policy` for examples and parser limits.

## Git transport

```sh
bx git clone https://github.com/acme/widgets.git
bx git clone git@code.example.org:team/tools/widgets.git
bx git push origin HEAD:refs/heads/feature
```

Use an operator-configured host. The policy key is the lowercase hostname
and repository path, without credentials or `.git`. Baxter sends lowercase
paths to custom servers. Do not use a server where two repositories differ
only in case. A custom Git host needs no GitHub account or API credential.

```datalog
allow() :- request("git.fetch", "code.example.org/team/tools/widgets").
allow() :- request("git.push", "code.example.org/team/tools/widgets", "feature").
```

A push checks each changed ref. Branch deletion, tag creation, tag movement
and tag deletion use `git.delete_branch`, `git.create_tag`, `git.move_tag`
and `git.delete_tag`. A branch name has no implicit permission.
Revocation can close an active transfer. Check the remote refs before
retrying an interrupted push.

Use `bx git` for ref checks. The separate `git.https` operation used by
native Git over the GitHub HTTP proxy can carry arbitrary changes in a
receive-pack body. Do not request it for a branch-limited task.

## Interrupted Git operations

If your session or access ends during a fetch or push, Baxter drops the
connection. `bx git` prints `Connection to github.com closed by remote host.`
and git's result depends on how far it got. An early disconnect can give
`fatal: Could not read from remote repository.` and exit 128. If the
connection drops later it may exit 1 or even 0. Check the remote refs
before retrying a push.
