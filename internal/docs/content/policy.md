# Policies

A policy says what you may do. You write it, a person approves it, and
Baxter runs it on each thing you do: each push, each command, each API request.

```sh
bx request --policy docs.dl
bx wait
```

```prolog
# Fix the docs and open a pull request
allow() :- request("read", "acme/widgets").
allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/{agent}/.*").
allow() :- request("pr.create", "acme/widgets", H, "main"), matches(H, "agent/{agent}/.*").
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

- `request("read", Repository)`: Read everything in the repository: clone and fetch, code, issues, pull requests, runs and logs.
- `request("git.push", Repository, Branch)`: Push commits to the branch. A merge is a push to the target branch.
- `request("git.delete_branch", Repository, Branch)`: Delete the branch.
- `request("git.create_tag", Repository, Tag)`: Create the tag. A version tag can start a release.
- `request("git.move_tag", Repository, Tag)`: Point an existing tag at another commit.
- `request("git.delete_tag", Repository, Tag)`: Delete the tag.
- `request("pr.create", Repository, Head, Base)`: Open a pull request from the branch Head into Base.
- `request("pr.comment", Repository, Number)`: Comment on the pull request.
- `request("pr.edit", Repository, Number)`: Change the title or description of the pull request.
- `request("issue.create", Repository)`: Open an issue.
- `request("issue.comment", Repository, Number)`: Comment on the issue.
- `request("run.rerun", Repository, Number, Jobs)`: Rerun a workflow run. Jobs is "failed" for only the failed ones.
- `request("workflow.dispatch", Repository, Workflow, Ref, Inputs)`: Start the workflow on a branch or tag. It can deploy or publish. Inputs is "none" or all of them, sorted and encoded as in a URL, such as "deploy=false&suite=unit". They can change what it does, so name them in a rule.
- `request("project.read", Project)`: Read the GitHub project owner/number.
- `request("project.write", Project)`: Change the GitHub project owner/number and its items.
- `request("github.api", Method, Path)`: One HTTP request with the access of the whole account, such as github.api, PUT, api.github.com/repos/acme/widgets/pulls/7/merge. This merges, approves and changes settings.
- `request("sign.commit")`: Sign a git commit as the owner. It does not say for which repository.
- `request("sign.tag")`: Sign a git tag as the owner. It does not say for which repository.
- `request("ssh.exec", Host, Account, Command)`: Run the command on the host as this account. A shell has no command, and can run any. Compare a command only as a whole: a pattern such as "ls .*" also matches "ls; rm x".
- `request("ssh.sftp", Host, Account)`: Read and write files on the host as this account.
- `request("aws", Service, Action, Region, Resource, Function)`: One IAM action, such as s3, GetObject, eu-west-1, arn:aws:s3:::logs/app.txt. Resource is an ARN, and is missing if the action is for the whole account, such as s3, ListAllMyBuckets. Function is the ARN of the Lambda function that an event source is connected to. Without any argument it is everything that the AWS role can do.
- `request("cloudflare", Zone, Method, Path)`: Send this request to the API of Cloudflare, such as POST /client/v4/zones/0a1b/dns_records. Zone is its name, or "account" for what belongs to the whole account. Without a method: every request.
- `request("hcloud", Project, Method, Path)`: Send this request to the API of Hetzner Cloud, such as DELETE /v1/servers/7. Without a method: every request.
- `request("storage", Project, Method, Path)`: Send this request to the API of Hetzner Storage, such as GET /v1/storage_boxes. Without a method: every request.
- `request("secret.use", Secret, Destination, Method, Path)`: Use the secret against the destination, a URL. The agent does not see it. Method and Path are of the request.
- `request("secret.raw", Secret)`: Hand the value of the secret itself to the agent.
- `request("secret.redeem", Reference)`: Hand the agent the value of a secret that an agent stored. That agent wrote its description.
- `request("secret.delete", Reference)`: Delete a secret that an agent stored. That agent wrote its description.
- `request("baxter.logs")`: Read Baxter's log, of all agents.

## Names

Requests to Hetzner also have names. DELETE /v1/servers/7 in the project ci is both of these, and a rule can use either:

    request("hcloud", "ci", "DELETE", "/v1/servers/7")
    request("hcloud.server.delete", "ci", "7")

A name takes the project, and then what is in brackets below. An ID is a number. Write each name out: a variable for the operation is "hcloud" here. For reading everything in a project, use request("hcloud", "ci", "GET").

- `hcloud.action`, `hcloud.certificate_action`, `hcloud.firewall_action`, `hcloud.floating_ip_action`, `hcloud.image_action`, `hcloud.load_balancer_action`, `hcloud.network_action`, `hcloud.primary_ip_action`, `hcloud.server_action`, `hcloud.volume_action`, `hcloud.zone_action`, `storage.box_action`: list; [ActionID] get
- `hcloud.certificate`: list, create; [Certificate] get, update, delete, list_actions, retry; [Certificate, ActionID] get_action
- `hcloud.datacenter`: list; [Datacenter] get
- `hcloud.firewall`: list, create; [Firewall] get, update, delete, list_actions, apply_to_resources, remove_from_resources, set_rules; [Firewall, ActionID] get_action
- `hcloud.floating_ip`: list, create; [FloatingIP] get, update, delete, list_actions, assign, change_dns_ptr, change_protection, unassign; [FloatingIP, ActionID] get_action
- `hcloud.image`: list; [Image] get, update, delete, list_actions, change_protection; [Image, ActionID] get_action
- `hcloud.iso`: list; [ISO] get
- `hcloud.load_balancer_type`: list; [LoadBalancerType] get
- `hcloud.load_balancer`: list, create; [LoadBalancer] get, update, delete, list_actions, add_service, add_target, attach_to_network, change_algorithm, change_dns_ptr, change_protection, change_type, delete_service, detach_from_network, disable_public_interface, enable_public_interface, remove_target, update_service, get_metrics; [LoadBalancer, ActionID] get_action
- `hcloud.location`: list; [Location] get
- `hcloud.network`: list, create; [Network] get, update, delete, list_actions, add_route, add_subnet, change_ip_range, change_protection, delete_route, delete_subnet, get_members; [Network, ActionID] get_action
- `hcloud.placement_group`: list, create; [PlacementGroup] get, update, delete
- `hcloud.pricing`: list
- `hcloud.primary_ip`: list, create; [PrimaryIP] get, update, delete, list_actions, assign, change_dns_ptr, change_protection, unassign; [PrimaryIP, ActionID] get_action
- `hcloud.server_type`: list; [ServerType] get
- `hcloud.server`: list, create; [Server] get, update, delete, list_actions, add_to_placement_group, attach_iso, attach_to_network, change_alias_ips, change_dns_ptr, change_protection, change_type, create_image, detach_from_network, detach_iso, disable_backup, disable_rescue, enable_backup, enable_rescue, poweroff, poweron, reboot, rebuild, remove_from_placement_group, request_console, reset, reset_password, shutdown, get_metrics; [Server, ActionID] get_action
- `hcloud.ssh_key`: list, create; [SSHKey] get, update, delete
- `hcloud.volume`: list, create; [Volume] get, update, delete, list_actions, attach, change_protection, detach, resize; [Volume, ActionID] get_action
- `hcloud.zone`: list, create; [Zone] get, update, delete, list_actions, change_primary_nameservers, change_protection, change_ttl, import_zonefile, get_zonefile; [Zone, ActionID] get_action
- `hcloud.zone_rrset`: [Zone] list, create; [Zone, Record, RecordType] get, update, delete, add_records, change_protection, change_ttl, remove_records, set_records, update_records
- `storage.box_type`: list; [StorageBoxType] get
- `storage.box`: list, create; [StorageBox] get, update, delete, list_actions, change_protection, change_type, disable_snapshot_plan, enable_snapshot_plan, reset_password, rollback_snapshot, update_access_settings, get_folders; [StorageBox, ActionID] get_action
- `storage.box_snapshot`: [StorageBox] list, create; [StorageBox, Snapshot] get, update, delete
- `storage.box_subaccount`: [StorageBox] list, create; [StorageBox, Subaccount] get, update, delete, change_home_directory, reset_subaccount_password, update_access_settings
