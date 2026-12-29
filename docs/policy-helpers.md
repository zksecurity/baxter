# Policy Helpers

A helper is a Datalog predicate. To use one, put a fact in the policy.

```prolog
gh_read_repo("acme/widgets").
gh_list_accessible_repos().
deny() :- request("git.push", "github.com/acme/widgets", "main").
```

Baxter finds the rules for each predicate and includes them before checking
the program. Facts and rules use the same evaluator as any other policy.
The library itself grants nothing. An explicit denial still wins.

## Included With Baxter

| Fact | What it covers |
| --- | --- |
| `gh_full().` | All `gh.*` API operations the configured credential can perform, including future operations, account settings, destructive writes, and mutations. |
| `gh_read_repo("acme/widgets").` | GitHub API reads of one repository, including code, issues, pull requests, and CI logs. |
| `gh_read_owner("acme").` | List and read repositories owned by one account or organization, including private and future repositories. |
| `gh_list_repos("acme").` | Repository metadata for `gh repo list acme`. |
| `gh_list_my_repos().` | Repository metadata for `gh repo list`, limited to the signed-in account's own repositories. |
| `k8s_read_namespace("prod", "web").` | Reads, watches and pod logs in one namespace of a Kubernetes cluster, with the discovery that kubectl needs. It leaves out secrets. |
| `gh_list_accessible_repos().` | The account listing and `gh api --paginate user/repos`, which also covers collaborations and organization memberships visible to the configured credential. |

Use `gh_full().` only for an explicitly unrestricted GitHub task. It is an
[ordinary Datalog rule](../internal/convscope/helpers/gh_full.dl) that matches
the `gh.` prefix. It covers API changes to branches and tags. Direct Git
transport, commit and tag signing and access to the raw token are separate.
An explicit denial still wins, and may also rule out a more general API
request that could do the denied work.

The GitHub CLI [limits repo list to the specified owner](https://cli.github.com/manual/gh_repo_list).
For the broader listing, use the [authenticated repository endpoint](https://docs.github.com/en/rest/repos/repos#list-repositories-for-the-authenticated-user).
For example, run `bx gh api --paginate user/repos --jq '.[].full_name'`.
Git transport is separate. To clone the example repository, also allow
`request("git.fetch", "github.com/acme/widgets")`.

## Add a Helper

Put a file named after the predicate beside the operator's configuration
or in a subdirectory. List its relative path in the YAML.

```yaml
policy-library:
  files:
    - policies/release_check.dl
  groups:
    releases:
      title: Releases
      icon: gh
```

A file contains an opening comment followed by Datalog. The
[release check example](../examples/policies/release_check.dl) reads
release notes and workflow runs. Here is a smaller example of a file
named `inspect.dl` that builds on another helper.

```prolog
# inspect(Repo)
# @group: releases
# @title: Inspect Repository
# @description: Read the GitHub repository {Repo}.
# @risk: low
# Use for inspection without cloning or modifying the repository.
# Example: inspect("acme/widgets").

gh_read_repo(Repo) :- inspect(Repo).
```

- The operator controls the files and their directory. They can supply
  instructions to the policy agent and change access. Keep the directory
  outside agent workspaces. Only explicitly listed files are loaded.
- The opening block of consecutive `#` lines is the documentation. Write
  the signature first, then when to use it, limits, and an example. The
  policy agent receives this text in **Policy Helpers** on each call.
  Comments below the first blank line stay with the implementation.
- Optional `@group`, `@title`, and `@description` lines control the owner
  view. The description includes each parameter in braces and is also
  given to the policy agent. Values are inserted as plain text.
- Optional `@risk` sets a **display rating** of `low`, `medium` or `high`.
  Baxter omits it from the policy agent's instructions and the expanded
  Datalog. Editing only this line leaves grants and approvals in force.
- A group is a display heading. The built-in groups are `gh`, `git`, `aws`, `cloudflare`, `hetzner`, `kubernetes`, `ssh`, `sign`,
  `secret-api`, `secret-raw`, `baxter`, `everywhere`, and `custom`.
  Helpers without a group use `custom`. Use a service icon such as `gh`
  or `aws`, the generic shield, or a single emoji. Groups can share a
  logo and remain separate. Only `@group` chooses the group. Its title
  and icon have no effect on access.
- The file must consume its predicate in a rule body. It can derive
  decisions or facts for other helpers. Use unique predicate names.
  All included definitions share the policy's Datalog namespace.

Baxter embeds the [default files](../internal/convscope/helpers) in the
binary. It validates the library at startup and on reload, including
unused definitions. File changes trigger reload even if the YAML is
unchanged. A failed reload leaves the last working configuration in place.
Built-in names cannot be overridden.

## How a Policy Uses a Helper

When the policy agent writes `inspect("acme/widgets").`, Baxter includes
`inspect.dl` and then `gh_read_repo.dl`. Each file is included once. The
policy agent quotes the user instruction that justifies a helper. Client
policies and owner-reviewed drafts can use the same predicates.

The Datalog tab shows the written policy first. Expand a signature under
**Imports** to see its definition. A helper's presentation comes from
the configured library. Comments in an agent's draft cannot hide rules
or replace the operator's description. Baxter keeps the expanded program
for enforcement and review, so an approved policy retains its meaning
when a file changes.

## Risk on the Agents Page

The page rates the operation by default. For example, a read may have
no marker, a write an amber marker and a delete a red one. Open the marker
to see the reason. A helper can raise or lower the displayed level. You
might mark a helper that writes to one knowledge base as `low` and one
that publishes public releases as `high`.

Baxter checks which installed helpers actually allowed this request.
When several rules allow it independently, the page uses the highest
applicable rating. A separate unrestricted write rule therefore keeps
its usual warning alongside a low-risk knowledge base helper. If Baxter
cannot establish which helper applied, it uses the operation's rating.
An annotation in a draft has no effect. Only the operator's installed
helper files can supply ratings. Ratings never change access.
