---
name: bx-github-ssh-cloud-access
description: "How to get credentials and remote access through Baxter's `bx` client for GitHub repositories, pull requests, issues and CI, git push and commit signing, SSH to configured boxes, AWS, Cloudflare, Hetzner, Kubernetes and secrets. Use whenever a task needs any of these."
---
# Using `bx`

Always use `bx` and check `bx caps` before accessing services through Baxter.
Baxter holds the credentials. Use the approved route and never ask for or handle raw tokens or keys.
`bx caps --full` shows configured resources when the policy allows discovery.
`bx docs policy` explains the Datalog operations.

## Getting access

Use existing access directly. The client policy can allow, deny, request
owner review or ask the policy agent about an operation. With no decision
the operation is denied.

If intents are enabled, propose a message with `bx intent`. Describe the
task, repositories, branches, services and actions precisely. An approved
message joins earlier instructions. A configured conversation integration
can also supply user instructions. Never assume a chat is connected.

```sh
bx intent "Fix the typo in acme/widgets. Read the repo, sign the commit, push my fix branch and open a pull request."
```

## Human review

When a submission prints `approval_url`, send one message immediately.
Replace `approval_url` with the full URL exactly as printed. Keep the angle brackets.

```text
Please approve <approval_url>
```

Run `bx wait` in the same turn with a timeout of at least 60 seconds.
Stop if the human declines. Approval of a message sends it to the policy
agent as a user instruction. Baxter checks each operation against Datalog.

## Working with Baxter

```sh
bx git clone https://github.com/acme/widgets.git
cd widgets
bx git checkout -b agent/<name>/fix-typo
# Edit the file and test the change.
bx git commit -am "fix the typo in the examples"
bx git push -u origin HEAD
bx gh pr list -R acme/widgets
```

Use the name shown by `bx caps`. A Git branch prefix has no special
authority. Check the rules before assuming you can push to it. GitHub API
access, Git transport, commit signing and tag signing are independent.

Keep enrollment files and all bearer values out of logs, chat and commits.
Use `bx run` to pass a reference to a program. Prefer forwarding to an
approved destination. An authorized raw reference gives the program the
actual secret.

If a request fails, follow the printed advice. A new approved message can
clarify a denied action or extend the task. State what changed and why.
For a policy review, put precise Datalog in a file and run
`bx request --policy <file>`. If no rule authorizes a review, stop and tell
the user what was denied. Respect retry delays.

## References

- [GitHub and Git](references/github.md) covers repository lists, API requests, branches and tags.
- [Signing](references/signing.md) covers commits, tags and verification.
- [SSH](references/ssh.md) covers shells and file transfers.
- [Secrets](references/secrets.md) covers forwarding, storage and `bx run`.
- [AWS](references/aws.md) covers IAM actions and service requests.
- [Cloudflare](references/cloudflare.md) covers scopes, zones and accounts.
- [Hetzner](references/hetzner.md) covers projects, DNS, Storage Boxes and Terraform.
- [Kubernetes](references/kubernetes.md) covers `kubectl`, clusters and namespaces.
- [Requests and refusals](references/requests.md) covers review, lifetimes, exit codes and errors.

`bx skill` prints the installed client’s instructions. `bx skill install <dir>`
writes the skill and references, replacing the contents of an earlier
installation. Add `--intent-first` to either command for the version that
starts by sending a message. Both use the same policy agent.
