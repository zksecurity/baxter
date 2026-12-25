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

Baxter checks each API request separately. Repository permissions apply to
`OWNER/REPO`. For example, creating a PR can require both a metadata read and
a PR write. A PR write grant covers the repository, including other PRs.

| Native command | Repository permission |
| --- | --- |
| `repo view`, README, `release view` | `github:contents:read` |
| `issue list`, `issue view` | `github:issues:read` |
| `issue comment` | `github:issues:write` |
| `issue create` | `github:issues:write` and `github:contents:read` |
| `pr list`, `pr view` | `github:pull-requests:read` |
| `pr create` (including drafts), `pr comment`, `pr edit` (title and body only) | `github:pull-requests:write` |
| `workflow list`, `workflow view`, `run list`, `run view`, jobs and annotations | `github:actions:read` |
| `run rerun`, `run rerun --failed` | `github:actions:write` |
| `workflow run` | `github:actions:write` plus an exact operator rule for workflow ID, ref and inputs. Without `--ref`, also `github:contents:read` |

Under an approved intent, run the command directly. A dispatch requires its
own decision for the exact workflow, ref and inputs. A rerun decision cannot
authorize it. For `bx git push`, Baxter checks each destination ref and requests
automatic access for the exact target, such as
`github:contents:write=OWNER/REPO@agent/alice/fix`.

`pr view` and `pr list` accept every `--json` field. `closingIssuesReferences`
shows only issues in repositories where you hold `github:issues:read`, including
the pull request's own repository. Project and status check fields are empty.
Without `github:contents:read` on the other repository, these are empty too: the
head repository of a fork's pull request, the branch and commit of a fork's run,
and the parent of a fork. `release view` shows no download or upload URLs.
`issue view --json closedByPullRequestsReferences` shows only pull requests in
repositories where you hold `github:pull-requests:read`, including the issue's
own repository. The refusal of an unsupported field names it.

In a GraphQL query, these fields and the `subIssues`, `blockedBy` and `blocking`
fields of an issue accept only the page size `gh` uses, `first: 50` for
`blockedBy` and `blocking` and `first: 100` for the others. Other arguments
could reveal linked items you cannot read, so they are refused.

The pull request grant also shows the login, ID and name of the head
repository's owner, so `OWNER:BRANCH` selects a pull request from a fork.
`headRepository` stays empty unless you hold `github:contents:read` on the fork.

In a terminal, `gh` first asks GitHub about the repositories of the git remotes,
which scoped grants do not support. Pass `-R OWNER/REPO` or set
`GH_REPO=OWNER/REPO`. For `pr create`, also pass `--head BRANCH`.

`issue view` and `issue comment` do not accept a pull request number, because an
issues grant does not cover pull requests. Use the `pr` commands.

`gh` 2.46 changes a release tag that contains `#` or a percent escape such as
`%41` before Baxter sees it, so `release view 'v1#2'` can show release `v1`. Use a
newer `gh`, or `gh api` with the tag escaped (`repos/OWNER/REPO/releases/tags/v1%232`).

`run list --branch` and `--commit` leave out the runs of forks where you do not
hold `github:contents:read`. Other run lists show such a run without its branch
and commit. Baxter reads at most 1,000 entries for a run list. If more match and
those do not fill your `--limit`, the command fails instead of returning a part
of the list. Use a lower `--limit` or a filter such as `--created`.

`pr edit` with `--base`, labels, reviewers, assignees, projects or a milestone
is refused. Use a same-repository head and an allowed base for PR creation.

Extra options can fail after `gh` has already written something, because newer
versions send them as separate requests. `pr edit --add-reviewer` with `--title`
or `--body` changes those first. `pr create` with `--reviewer` or `--assignee`,
and `issue create` with `--type`, `--parent` or `--blocked-by`, first create the
item. Look for it on GitHub before retrying, or you create a second one.

When GitHub rejects a write, Baxter says so and nothing changed. After a timeout,
a server error or an unreadable reply, the write may have happened. Baxter then
says that it could not be confirmed: check GitHub before retrying. A scoped
request can be up to 512 KiB, enough for a body of 65,536 characters, GitHub's
limit. A larger one is refused with HTTP 413. A response can be up to 4 MiB. For
a long list, ask for fewer items or fields.

An existing `github:full` grant bypasses repository and operation
checks across the configured account, including dispatch restrictions.
Use `bx git` for scoped pushes and signing.

With an approved `github:full` grant, `bx run git` supports Git over HTTPS.

## Direct API and Git permissions

The table describes the typed HTTP API and Git relay. Native `gh` uses the proxy policy above.

Target is `OWNER/REPO` with GitHub's exact spelling, or `OWNER/NUMBER` for a
project. Write implies read of the same category. Projects require their own
permissions.

| Permission | Target | Covers |
| --- | --- | --- |
| `github:full` | None | Dangerous. Full access through the proxy as the configured GitHub account. |
| `github:contents:read` | `OWNER/REPO` | Clone, fetch, `gh repo view`. |
| `github:contents:write` | `OWNER/REPO[@<branch-pattern>][ delete]` or `OWNER/REPO@tag:<tag-pattern>[ delete][ update]` | Push matching branches or tags; merge into a matching base branch. Bare `OWNER/REPO` means every branch (`@*`), never tags. Pattern: exact name or one trailing `*`. `delete` allows deleting matching refs, `update` moving existing tags. Also lets pushes change `.github/workflows/`. |
| `github:pull-requests:read` | `OWNER/REPO` | `pr list`, `pr view`, `pr checks`, `pr diff`. |
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `edit`, `ready`, `close`, `reopen`, `comment`, `review` (including approve), the PR side of `merge`. |
| `github:issues:read` | `OWNER/REPO` | `issue list`, `issue view`. |
| `github:issues:write` | `OWNER/REPO` | `issue create`, `comment`, `close`, `reopen`. |
| `github:actions:read` | `OWNER/REPO` | `run list`, `run view` (logs), `run watch`. |
| `github:actions:write` | `OWNER/REPO` | `run rerun`. |
| `github:projects:read` | `OWNER/NUMBER` | A GitHub project (user or organization): `project view`, `field-list`, `item-list`; `project list` shows only these projects. |
| `github:projects:write` | `OWNER/NUMBER` | `project item-add`, `item-create`, `item-edit`, `item-archive`, `item-delete`, `edit`, `close`, and `--project` on `issue`/`pr create` and `edit`. Implies read. |

Under the usual policy the four GitHub read permissions (also defined as the
`github-read` capability) and `github:contents:write` on
`OWNER/REPO@agent/<name>/*` are standing access: used without `bx add`. Check
`standing` in `bx caps`. Quote targets containing `*` or a space.

## `bx git`

Use `bx git <args>` for the SSH relay and Baxter signing. GitHub URLs
(`https://github.com/...`, `git@github.com:...`) are routed through Baxter
for the invocation. With a `github:full` grant, see [Native GitHub
tools](#native-github-tools) for Git over HTTPS. Other remotes use your own
transport. With `BX_ORIGIN` and a bootstrap token set, `bx git` enrolls once
before starting Git when the workspace has no usable enrollment. It warns
and continues if that attempt fails. With a usable enrollment, local commands
run locally. While routing is active,
`git remote -v` shows `ssh://git@bx.invalid/`.

Push refusals show per ref, for example
`! [remote rejected] feat/x -> feat/x (Baxter: access denied: missing github:contents:write OWNER/REPO@feat/x; run: bx add 'github:contents:write=OWNER/REPO@feat/x')`.

When policy would refuse that pair, the refusal says so and names your own
branches instead (push there, or ask the human). Under the usual policy they
are standing access, so no `bx add` is needed, for example
`! [remote rejected] HEAD -> main (Baxter: access denied: missing github:contents:write OWNER/REPO@main; Baxter policy does not allow it: ask the human, or use github:contents:write OWNER/REPO@agent/<name>/* instead (standing access: no bx add needed))`.

Refs outside `refs/heads/` and `refs/tags/` are always refused. Deletes need
`delete`; tags need a `@tag:` grant, moving a tag needs `update`. Force pushes
and file-path rules are GitHub's (rulesets), not Baxter's.

When the grant ends during a fetch or push (a human revokes it, `bx rm`, or it
expires) or your session ends, Baxter drops the connection and `bx git`
prints `Connection to github.com closed by remote host.`. git's result
depends on how far it got: dropped early it prints
`fatal: Could not read from remote repository.` and exits 128; later it may
exit 1 or even 0. Add the grant again with `bx add` and retry.

Git LFS is not supported: Baxter relays git objects only. git-lfs's SSH
commands are refused (`Git LFS is not supported through Baxter: git
fetch and push work, LFS objects do not`), so LFS downloads and uploads fail.
To clone or fetch without LFS content, run
`GIT_LFS_SKIP_SMUDGE=1 bx git clone ...`; LFS-tracked files stay pointer
files. Pushing new LFS objects is not possible; ask the human.
