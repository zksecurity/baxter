# Policies

A policy says what you may do. You write it, a person approves it, and
Baxter runs it on each thing you do: each push, each command, each API request.

```sh
bx request --policy docs.dl
bx wait
```

```prolog
# Fix the docs and open a pull request
allow() :- request("github.read", "acme/widgets").
allow() :- request("git.fetch", "github.com/acme/widgets").
allow() :- request("git.push", "github.com/acme/widgets", B), matches(B, "agent/{agent}/.*").
allow() :- request("github.pr.create", "acme/widgets", H, "main"), matches(H, "agent/{agent}/.*").
```

- `allow() :- ...` is one way to a yes. A comma is "and". For "or", write two rules.
- What no rule allows is not covered, and an intent can still allow it.
- `deny() :- ...` refuses, also what another policy or your intent allows.
- Variables start with a capital letter. `_` is any value. Each rule ends with a full stop.
- `matches(X, "regex")` compares all of X. Write a backslash twice. `{agent}` is your name.
- `=`, `!=`, `<`, `<=`, `>` and `>=` compare. `!p(X)` is "not".
- A rule that leaves out the last arguments of a request allows all of them.
- Lines with `#` are for the person who reads it. Say what the work is.

Ask for what the task needs, and no more: the person sees each rule, and a policy
gives no more than that person may approve. Baxter checks a policy before it asks
anyone, and says what is wrong, such as an operation that does not exist.

A policy adds to what you have, up to 16 at a time. `bx intent list` shows them and
`bx intent rm <intent_id>` ends one, with all it gave. With `--intent <file>`, the
request also has the text of your task, which replaces your current intent.

A command can start others, so a rule for a command helps with narrow tasks but
is not a barrier: the account is. Stored secrets of other agents need `bx add`.

## Operations

- `request("github.read", Repository)`: Read code, issues, pull requests, runs and logs through the GitHub API.
- `request("git.fetch", GitRepository)`: Clone or fetch a repository from its Git host.
- `request("git.push", GitRepository, Branch)`: Push commits to the branch. A merge is a push to the target branch.
- `request("git.delete_branch", GitRepository, Branch)`: Delete the branch.
- `request("git.create_tag", GitRepository, Tag)`: Create the tag. A version tag can start a release.
- `request("git.move_tag", GitRepository, Tag)`: Point an existing tag at another commit.
- `request("git.delete_tag", GitRepository, Tag)`: Delete the tag.
- `request("github.pr.create", Repository, Head, Base)`: Open a pull request from the branch Head into Base.
- `request("github.pr.comment", Repository, Number)`: Comment on the pull request.
- `request("github.pr.edit", Repository, Number)`: Change the title or description of the pull request.
- `request("github.issue.create", Repository)`: Open an issue.
- `request("github.issue.comment", Repository, Number)`: Comment on the issue.
- `request("github.run.rerun", Repository, Number, Jobs)`: Rerun a workflow run. Jobs is "failed" for only the failed ones.
- `request("github.workflow.dispatch", Repository, Workflow, Ref, Inputs)`: Start the workflow on a branch or tag. It can deploy or publish. Inputs is "none" or all of them, sorted and encoded as in a URL, such as "deploy=false&suite=unit". They can change what it does, so name them in a rule.
- `request("github.project.read", Project)`: Read the GitHub project owner/number.
- `request("github.project.write", Project)`: Change the GitHub project owner/number and its items.
- `request("github.api", Method, Path)`: One HTTP request with the access of the whole account, such as github.api, PUT, api.github.com/repos/acme/widgets/pulls/7/merge. This merges, approves and changes settings.
- `request("sign.commit")`: Sign a git commit as the owner. It does not say for which repository.
- `request("sign.tag")`: Sign a git tag as the owner. It does not say for which repository.
- `request("ssh.exec", Host, Account, Command)`: Run the command on the host as this account. A shell has no command, and can run any. Compare a command only as a whole: a pattern such as "ls .*" also matches "ls; rm x".
- `request("ssh.sftp", Host, Account)`: Read and write files on the host as this account.
- `request("aws", Service, Action, Region, Resource, Function)`: One IAM action, such as s3, GetObject, eu-west-1, arn:aws:s3:::logs/app.txt. Resource is an ARN, and is missing if the action is for the whole account, such as s3, ListAllMyBuckets. Function is the ARN of the Lambda function that an event source is connected to. Without any argument it is everything that the AWS role can do.
- `request("aws.api", AWSService, Region, Method, Path, AWSAction)`: A request to another service of AWS than S3, EC2, Lambda, SQS and STS, as it is sent, such as cloudfront, us-east-1, GET, /2020-05-31/distribution. AWSService is its name in the AWS CLI. The path has the query. Many services take each request as POST / and have an AWSAction, such as dynamodb, eu-west-1, POST, /, GetItem. A request does not show on what, such as which table. Without an action it can do anything that the service does at this path.
- `request("cloudflare", Zone, Method, Path)`: Send this request to the API of Cloudflare, such as POST /client/v4/zones/0a1b/dns_records. Zone is its name, or "account" for what belongs to the whole account. Without a method: every request.
- `request("hcloud", Project, Method, Path)`: Send this request to the API of Hetzner Cloud, such as DELETE /v1/servers/7. Without a method: every request.
- `request("storage", Project, Method, Path)`: Send this request to the API of Hetzner Storage, such as GET /v1/storage_boxes. Without a method: every request.
- `request("secret.use", Secret, Destination, Method, Path)`: Use the secret against the destination, a URL. The agent does not see it. Method and Path are of the request.
- `request("secret.raw", Secret)`: Hand the value of the secret itself to the agent.
- `request("secret.redeem", Reference)`: Hand the agent the value of a secret that an agent stored. That agent wrote its description.
- `request("secret.delete", Reference)`: Delete a secret that an agent stored. That agent wrote its description.
- `request("baxter.logs")`: Read Baxter's log, of all agents.
