# GitHub operations

Use `gh` when it is symlinked to `bx`, or invoke `bx gh` explicitly. Install
the native GitHub CLI later on `PATH`. Both forms and `bx run gh` launch
that binary with the same per-command HTTPS proxy. Native `gh` handles
arguments, help, output and exit status. Use `bx help gh` for wrapper help.

```sh
bx gh repo view OWNER/REPO --json nameWithOwner
bx gh pr list -R OWNER/REPO
bx gh issue view 7 -R OWNER/REPO
```

The CLI receives a placeholder token. On the first GitHub request the
proxy opens a workspace session. Baxter attaches its credential upstream
after checking the policy. Extensions and child processes can use the
same proxy during the invocation. Browser launches lose the proxy settings.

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

## Native commands

Use `-R OWNER/REPO` or `GH_REPO=OWNER/REPO` to avoid extra remote
discovery. For `pr create`, pass `--head BRANCH`. A command may need
a read before a write. Linked issues, fork metadata and logs can need
additional read decisions. Use `bx docs policy` for operation arguments.

A recognized request stays on its named route. Invalid requests and
denials do not switch to a broader rule. An unmapped REST request can
match `request("gh.api", "GET", "api.github.com/user")`. GraphQL uses
the selected operation and fields, including fragments and aliases.
The REST rule cannot authorize the GraphQL endpoint. Dispatch requires
an exact operator rule as well as a matching Datalog decision.

Use [bx git](/gw/v1/docs/git) for pushes and signing. GitHub API access
can include API writes to refs. It does not confer `git.push`,
`git.https`, `sign.commit` or `sign.tag`.

## HTTP API

Use `POST /gw/v1/github/<operation>` with the workspace client certificate.
Repository routes take `repo` as `owner/name`. Project routes identify
the project separately. These routes never accept a GitHub token from
the workspace.

| Route suffix | Request fields | Datalog operation |
| --- | --- | --- |
| `pr-create` | `title`, `body`, `head`, optional `base`, `draft` and `projects` (titles) | `gh.pr.create` |
| `pr-list` | Optional `state`, `head`, `base`, `author`, `assignee`, `labels`, `draft`, `search`, `limit`, `fields` | `gh.read` |
| `pr-view` | `number`, optional `include_comments` | `gh.read` |
| `pr-diff` | `number`, optional `name_only` | `gh.read` |
| `pr-edit` | `number` and `title` or `body` (with optional `add_projects`/`remove_projects` titles, alone too), `state` (`open` or `closed`), or `draft` | `gh.pr.edit` or `gh.pr.state` |
| `pr-comment` | `number`, nonempty `body` | `gh.pr.comment` |
| `pr-review` | `number`, `event` (`APPROVE`, `COMMENT`, or `REQUEST_CHANGES`), optional/required `body` | `gh.pr.review`, `gh.pr.approve` or `gh.pr.request_changes` |
| `pr-merge` | `number`, `method` (`merge`, `squash`, or `rebase`), `expected_head_sha` | `gh.pr.merge` and `git.push` on the base |
| `issue-list` | Optional `state`, `author`, `assignee`, `labels`, `milestone`, `mention`, `search`, `limit`, `fields` | `gh.read` |
| `issue-view` | `number`, optional `include_comments` | `gh.read` |
| `issue-create` | `title`, `body`, optional `labels` and `projects` (titles) arrays | `gh.issue.create` |
| `issue-comment` | `number`, nonempty `body` | `gh.issue.comment` |
| `issue-set-state` | `number`, `state` (`open` or `closed`), optional `state_reason` | `gh.issue.state` or `gh.pr.state` |
| `issue-edit` | `number`, `add_projects` and/or `remove_projects` (project titles) | `gh.issue.edit` |
| `ci-runs` | Optional `limit`, `branch`, `event`, `status`, `workflow`, `actor`, `created`, `commit` | `gh.read` |
| `ci-run-view` | Exactly one of `run_id` and `job_id`, optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts` | `gh.read` |
| `ci-log` | Exactly one of `run_id` and `job_id`, optional `attempt`, `failed_only`, `step_logs` | `gh.read` |
| `ci-rerun` | `run_id`, optional `failed_only` | `gh.run.rerun` |
| `repo-view` | Optional `include_readme` and `branch` | `gh.read` |
| `project-list` | `owner`, `limit` (1-1000); no `repo` | `gh.project.list` and `gh.project.read` for each visible project |
| `project-view` | `owner`, `number`, optional `include_fields`; no `repo` | `gh.project.read` |
| `project-field-list` | `owner`, `number`, `limit` (1-1000); no `repo` | `gh.project.read` |
| `project-item-list` | `owner`, `number`, `limit` (1-1000); no `repo` | `gh.project.read` |
| `project-item-find` | `owner`, `number`, issue or pull request `url`; no `repo` | `gh.project.read` |
| `project-item-add` | `owner`, `number`, issue or pull request `url`; no `repo` | `gh.project.write` |
| `project-item-create` | `owner`, `number`, `title`, `body`; no `repo` | `gh.project.write` |
| `project-item-archive` | `owner`, `number`, `item_id`, optional `undo`; no `repo` | `gh.project.write` |
| `project-item-delete` | `owner`, `number`, `item_id`; no `repo` | `gh.project.write` |
| `project-item-edit` | `project_id`, `item_id`, `field_id` and one of `text`, `number`, `date`, `single_select_option_id`, `iteration_id`, or `clear`; no `repo` | `gh.project.write` |
| `project-draft-edit` | `draft_id` (`DI_...`), `title` and/or `body`; no `repo` | `gh.project.write` |
| `project-edit` | `owner`, `number` and any of `title`, `short_description`, `readme`, `public`, `closed`; no `repo` | `gh.project.write` |

Named reads can be restricted by `operation`. Adding a project to an
issue or PR also checks project access. Resolving opaque project IDs
requires `gh.project.resolve` before the write decision.

Supply `body` on both create routes even when empty. On `pr-edit`, omit
unchanged fields (`body: ""` clears an existing PR body); send `draft` changes
on their own (`false` marks ready, `true` converts to draft, repeating current
state returns `unchanged`). On `issue-set-state`, `state_reason` can be
`completed` or `not_planned` when closing (omit or `reopened` when reopening);
state changes return `changed`, `unchanged`, or `merged` (for already-merged
PRs, with no write). A missing grant may include a `need` hint.

Requests are capped at 256 KiB of encoded JSON (omit unused optional fields
instead of sending `null`). Responses are capped at 1 MiB, with up to 10 pages
of 100 items per collection on views (failing explicitly rather than returning
partial data; `commentsCount` is authoritative even when `include_comments` is
false).

- `pr-list` and `issue-list` default to `open` and `limit` 30 (max 100). `search` accepts plain keywords only (qualifiers, Boolean operators, parentheses, and `@me` are rejected). Responses return `pull_requests` or `issues` (plus `total_count` under a repository grant) and accept `fields` from the view field sets (plus `commits`, `files`, and `latestReviews` on `pr-list`).
- `issue-view` omits linked issues that fail their own read check.
  Fork metadata on pull requests and runs depends on access to the fork.
- `pr-diff` returns `diff` (or `diff_base64` for non-UTF-8 bytes), or `files` when `name_only` is true, capped at 1 MiB.
- `repo-view` returns repository metadata and optionally `readme` (`include_readme`, optional `branch`).
- `ci-runs` defaults to 20 results (max 100). `ci-run-view` returns one run and its jobs/steps by `run_id` or `job_id` (optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts`). The `/gw/v1/github/ci-log` HTTP endpoint returns a bounded 16 KiB raw job excerpt, or up to a 256 KiB `<job>\t<step>\t<line>` tail excerpt when `step_logs` is true, setting `truncated` when capped. `ci-rerun` reruns a whole workflow or `failed_only` jobs for the given run ID.
