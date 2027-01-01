# Policies

Baxter checks the configured Datalog policy on each push, command and API
request. The owner can also review a policy you write.

```sh
bx request --policy docs.dl
bx wait
```

```prolog
# Fix the docs and open a pull request
allow() :- request("gh.read", "acme/widgets").
allow() :- request("git.fetch", "github.com/acme/widgets").
allow() :- request("git.push", "github.com/acme/widgets", B), matches(B, "agent/{agent}/.*").
allow() :- request("gh.pr.create", "acme/widgets", H, "main"), matches(H, "agent/{agent}/.*").
```

- `allow() :- ...` is one way to a yes. A comma is "and". For "or", write two rules.
- `deny() :- ...` wins over an allowance.
- The configured policy can route the request to the policy agent with
  `auto()` or permit an owner-reviewed policy with `approval()`. A request
  with no applicable rule is denied.
- Variables start with a capital letter. `_` is any value. Each rule ends with a full stop.
- `matches(X, "regex")` compares all of X. Write a backslash twice. `{agent}` is your name.
- `=`, `!=`, `<`, `<=`, `>` and `>=` compare. `!p(X)` is "not".
- A rule that leaves out the last arguments of a request allows all of them.
- Lines with `#` are for the person who reads it. Say what the work is.

Ask for the least access that fits the task. The server checks rules and
imports before presenting the policy for approval. Use `bx intent list`
to see existing approvals. `bx intent rm <intent_id>` withdraws that
policy. For a message it also withdraws earlier messages, so an agent
cannot undo a later instruction and resume an older one.
Each manual policy has a lifetime. Baxter shows the terms before approval.
When refresh is enabled, use extends the idle deadline up to the maximum
lifetime. Revoking the approval ends the access it provided immediately.

When intents are enabled, `bx intent "Fix the failing relay test"` drafts
a message. If the owner approves, it becomes a user instruction to the
policy agent. An approved follow-up adds to earlier messages. A later
request can cause the policy agent to update its policy. Use
`bx request --intent <file> --policy <file>` to submit both together.
Only the manual policy has a timer. Messages stay with the enrollment
until withdrawn. Automatic policies pause after 24 hours of inactivity
by default. Each successful use postpones the pause for all decisions
under that policy, including those already cached. Only a new message
from the user, including a newly approved message, can resume the policy.

## Git and GitHub

Include the host in Git targets, for example `github.com/acme/widgets`.
GitHub API operations use `gh.` independently of the command that made
the request. `gh_owner(Repo, Owner)` supplies the owner of the GitHub
repository on a recognized repository request.

To allow public repository reads without a prompt, put these rules in the
client policy. Each rule is independent.

```prolog
allow() :- request("git.fetch", R), public_repo(R).
allow() :- request("gh.read", R), public_repo(R).
```

For `git.fetch`, R includes the host. For `gh.read`, R is `owner/repo`.
GitHub must confirm public visibility for that repository. A GitLab SSH
host configured with `gitlab-api-url` can also supply `public_repo(R)`
for a fetch when its project and repository are both public. Changes to
visibility take effect on the next operation, even if a grant is still
live. A missing fact means Baxter has no proof of public visibility.

These are authenticated reads of public repositories. A `gh.read` can
include information visible to the configured account, such as CI logs.
The rules give no access to arbitrary REST or GraphQL requests, account
listings, writes or signing.

The built-in helpers are ordinary Datalog. You can use
`gh_read_repo("acme/widgets").` for one repository, or
`gh_read_owner("acme").` to list and read that owner's repositories.
For listing metadata alone use `gh_list_repos("acme").` or
`gh_list_my_repos().` for the currently authenticated owner.
`gh_list_accessible_repos().` also allows
`bx gh api --paginate user/repos --jq '.[].full_name'` to include
repositories shared with the account.
`gh_full().` allows every GitHub API operation, including destructive
writes, mutations, and future operations. It excludes direct Git
transport and signing. The API itself can change refs.

For an unrecognized REST request, name the method and host/path, for example
`allow() :- request("gh.api", "GET", "api.github.com/user").` Query
parameters and request bodies are outside that match. Never use a path rule
to restrict them.

## GitHub GraphQL

Recognized operations still use their repository checks. For other GraphQL
queries and mutations, Baxter checks each selected field and each top-level
mutation. A policy must cover every check. A rule for the HTTP endpoint
does not authorize a document.

```prolog
allow() :- request("gh.graphql", "query", "viewer.login").
allow() :- request("gh.graphql", "query", "repositoryOwner.login"),
           graphql_string("repositoryOwner", "login", "acme").
```

Fields use the schema names without aliases. A type condition appears as
in `node.<Repository>.name`. Variables and their defaults are resolved.
`graphql_arg(Path, Name, JSON)` binds an argument on this field or an
ancestor. `graphql_string(Path, Name, Value)` exposes a decoded string.
Sibling aliases have independent arguments. Both sides of a conditional
selection need permission. A field rule can cover future fields unknown to
Baxter, subject to document size limits. Unknown directives and subscriptions
are refused. A generic field policy cannot pin an arbitrary node to an
immutable repository ID. Prefer repository operations when they fit.

## Signing and Secrets

`sign.commit` and `sign.tag` are independent. The signing request carries
no repository identity. With `secret.use`, Baxter sends the token only to
the configured destination. `secret.raw` exposes the value itself, where
enabled by the operator. Stored values have their own `secret.redeem` and
`secret.delete` rules on the exact reference.

## Operations

- `request("gh.read", Repository)`: Read code, issues, pull requests, runs and logs through the GitHub API.
- `request("git.https", Method, Path)`: One HTTP request through the native Git proxy to github.com. This includes the whole query and body. A receive-pack request can update any ref. Prefer git.fetch or git.push with bx git.
- `request("git.fetch", GitRepository)`: Clone or fetch a repository from its Git host.
- `request("git.push", GitRepository, Branch)`: Push commits to the branch. A merge is a push to the target branch.
- `request("git.delete_branch", GitRepository, Branch)`: Delete the branch.
- `request("git.create_tag", GitRepository, Tag)`: Create the tag. A version tag can start a release.
- `request("git.move_tag", GitRepository, Tag)`: Point an existing tag at another commit.
- `request("git.delete_tag", GitRepository, Tag)`: Delete the tag.
- `request("gh.pr.create", Repository, Head, Base)`: Open a pull request from the branch Head into Base.
- `request("gh.pr.comment", Repository, Number)`: Comment on the pull request.
- `request("gh.pr.edit", Repository, Number)`: Change pull request text or its projects. Changing a project also needs project access.
- `request("gh.pr.approve", Repository, Number)`: Submit an approving review on this pull request.
- `request("gh.pr.request_changes", Repository, Number)`: Submit a review requesting changes on this pull request.
- `request("gh.pr.review", Repository, Number)`: Submit a comment-only pull request review.
- `request("gh.pr.merge", Repository, Number)`: Merge the pull request. Also requires git.push to its base branch.
- `request("gh.pr.state", Repository, Number)`: Close, reopen or change draft status on the pull request.
- `request("gh.issue.edit", Repository, Number)`: Change the projects of an issue. Also needs project access.
- `request("gh.issue.state", Repository, Number)`: Close or reopen the issue.
- `request("gh.issue.create", Repository)`: Open an issue.
- `request("gh.issue.comment", Repository, Number)`: Comment on the issue.
- `request("gh.run.rerun", Repository, Number, Jobs)`: Rerun a workflow run. Jobs is "failed" for only the failed ones.
- `request("gh.workflow.dispatch", Repository, Workflow, Ref, Inputs)`: Start the workflow on a branch or tag. It can deploy or publish. Inputs is "none" or all of them, sorted and encoded as in a URL, such as "deploy=false&suite=unit". They can change what it does, so name them in a rule.
- `request("gh.project.list", Owner)`: Discover project numbers under an owner. Only projects allowed by gh.project.read are returned and counted.
- `request("gh.project.resolve")`: Look up an opaque project or draft ID for a change. The change needs gh.project.write on the resolved project.
- `request("gh.project.read", Project)`: Read the GitHub project owner/number.
- `request("gh.project.write", Project)`: Change the GitHub project owner/number and its items.
- `request("gh.graphql", Kind, Field)`: One GitHub GraphQL field. Kind is query or mutation. Every returned field and each top-level mutation needs permission. Field is the full path without aliases, such as viewer.repositories.nodes.nameWithOwner. graphql_arg(Path, Name, Value) gives arguments on this path as JSON.
- `request("gh.api", Method, Path)`: One HTTP request with the access of the whole account, such as gh.api, PUT, api.github.com/repos/acme/widgets/pulls/7/merge. This merges, approves and changes settings.
- `request("sign.commit")`: Sign a git commit as the owner. It does not say for which repository.
- `request("sign.tag")`: Sign a git tag as the owner. It does not say for which repository.
- `request("ssh.exec", Host, Account, Command)`: Run the command on the host as this account. A shell has no command, and can run any. Compare a command only as a whole: a pattern such as "ls .*" also matches "ls; rm x".
- `request("ssh.sftp", Host, Account)`: Read and write files on the host as this account.
- `request("aws", Service, Action, Region, Resource, Function)`: One IAM action, such as s3, GetObject, eu-west-1, arn:aws:s3:::logs/app.txt. Resource is an ARN, and is missing if the action is for the whole account, such as s3, ListAllMyBuckets. Function is the ARN of the Lambda function that an event source is connected to.
- `request("aws.api", AWSService, Region, Method, Path, AWSAction)`: A request to another service of AWS than S3, EC2, Lambda, SQS and STS, as it is sent, such as cloudfront, us-east-1, GET, /2020-05-31/distribution. AWSService is its name in the AWS CLI. The path has the query. Many services take each request as POST / and have an AWSAction, such as dynamodb, eu-west-1, POST, /, GetItem. A request does not show on what, such as which table. Without an action it can do anything that the service does at this path.
- `request("cloudflare", Zone, Method, Path)`: Send this request to the API of Cloudflare, such as POST /client/v4/zones/0a1b/dns_records. Zone is its name, or "account" for what belongs to the whole account. Without a method: every request.
- `request("hcloud", Project, Method, Path)`: Send this request to the API of Hetzner Cloud, such as DELETE /v1/servers/7. Without a method: every request.
- `request("storage", Project, Method, Path)`: Send this request to the API of Hetzner Storage, such as GET /v1/storage_boxes. Without a method: every request.
- `request("secret.use", Secret, Destination, Method, Path)`: Use the secret against the destination, a URL. The agent does not see it. Method and Path are of the request.
- `request("secret.raw", Secret)`: Hand the value of the secret itself to the agent.
- `request("secret.store")`: Store a secret and return its reference. Access to the value requires a separate rule.
- `request("secret.list")`: List metadata for stored secrets the agent created or has accessed.
- `request("secret.redeem", Reference)`: Hand the agent the value of a secret that an agent stored. That agent wrote its description.
- `request("secret.delete", Reference)`: Delete a secret that an agent stored. That agent wrote its description.
- `request("baxter.catalog")`: Show configured repository restrictions, box accounts, secret names and destinations, Cloudflare scopes and Hetzner projects in bx caps. This does not allow using them.
- `request("baxter.logs", Agent)`: Read events for one agent ID. Omit Agent only for the entire gateway log, including all other agents.
