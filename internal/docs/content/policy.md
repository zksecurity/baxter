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

For ACTION below, write one of the actions behind it. An ID is a number. Write each name out: a variable for the operation is "hcloud" here. For reading everything in a project, use request("hcloud", "ci", "GET").

- `request("hcloud.action.list", Project)`
- `request("hcloud.action.get", Project, ActionID)`
- `request("hcloud.certificate.ACTION", Project)`: list, create
- `request("hcloud.certificate.ACTION", Project, Certificate)`: get, update, delete, list_actions, retry
- `request("hcloud.certificate.get_action", Project, Certificate, ActionID)`
- `request("hcloud.certificate_action.list", Project)`
- `request("hcloud.certificate_action.get", Project, ActionID)`
- `request("hcloud.datacenter.list", Project)`
- `request("hcloud.datacenter.get", Project, Datacenter)`
- `request("hcloud.firewall.ACTION", Project)`: list, create
- `request("hcloud.firewall.ACTION", Project, Firewall)`: get, update, delete, list_actions, apply_to_resources, remove_from_resources, set_rules
- `request("hcloud.firewall.get_action", Project, Firewall, ActionID)`
- `request("hcloud.firewall_action.list", Project)`
- `request("hcloud.firewall_action.get", Project, ActionID)`
- `request("hcloud.floating_ip.ACTION", Project)`: list, create
- `request("hcloud.floating_ip.ACTION", Project, FloatingIP)`: get, update, delete, list_actions, assign, change_dns_ptr, change_protection, unassign
- `request("hcloud.floating_ip.get_action", Project, FloatingIP, ActionID)`
- `request("hcloud.floating_ip_action.list", Project)`
- `request("hcloud.floating_ip_action.get", Project, ActionID)`
- `request("hcloud.image.list", Project)`
- `request("hcloud.image.ACTION", Project, Image)`: get, update, delete, list_actions, change_protection
- `request("hcloud.image.get_action", Project, Image, ActionID)`
- `request("hcloud.image_action.list", Project)`
- `request("hcloud.image_action.get", Project, ActionID)`
- `request("hcloud.iso.list", Project)`
- `request("hcloud.iso.get", Project, ISO)`
- `request("hcloud.load_balancer_type.list", Project)`
- `request("hcloud.load_balancer_type.get", Project, LoadBalancerType)`
- `request("hcloud.load_balancer.ACTION", Project)`: list, create
- `request("hcloud.load_balancer.ACTION", Project, LoadBalancer)`: get, update, delete, list_actions, add_service, add_target, attach_to_network, change_algorithm, change_dns_ptr, change_protection, change_type, delete_service, detach_from_network, disable_public_interface, enable_public_interface, remove_target, update_service, get_metrics
- `request("hcloud.load_balancer.get_action", Project, LoadBalancer, ActionID)`
- `request("hcloud.load_balancer_action.list", Project)`
- `request("hcloud.load_balancer_action.get", Project, ActionID)`
- `request("hcloud.location.list", Project)`
- `request("hcloud.location.get", Project, Location)`
- `request("hcloud.network.ACTION", Project)`: list, create
- `request("hcloud.network.ACTION", Project, Network)`: get, update, delete, list_actions, add_route, add_subnet, change_ip_range, change_protection, delete_route, delete_subnet, get_members
- `request("hcloud.network.get_action", Project, Network, ActionID)`
- `request("hcloud.network_action.list", Project)`
- `request("hcloud.network_action.get", Project, ActionID)`
- `request("hcloud.placement_group.ACTION", Project)`: list, create
- `request("hcloud.placement_group.ACTION", Project, PlacementGroup)`: get, update, delete
- `request("hcloud.pricing.list", Project)`
- `request("hcloud.primary_ip.ACTION", Project)`: list, create
- `request("hcloud.primary_ip.ACTION", Project, PrimaryIP)`: get, update, delete, list_actions, assign, change_dns_ptr, change_protection, unassign
- `request("hcloud.primary_ip.get_action", Project, PrimaryIP, ActionID)`
- `request("hcloud.primary_ip_action.list", Project)`
- `request("hcloud.primary_ip_action.get", Project, ActionID)`
- `request("hcloud.server_type.list", Project)`
- `request("hcloud.server_type.get", Project, ServerType)`
- `request("hcloud.server.ACTION", Project)`: list, create
- `request("hcloud.server.ACTION", Project, Server)`: get, update, delete, list_actions, add_to_placement_group, attach_iso, attach_to_network, change_alias_ips, change_dns_ptr, change_protection, change_type, create_image, detach_from_network, detach_iso, disable_backup, disable_rescue, enable_backup, enable_rescue, poweroff, poweron, reboot, rebuild, remove_from_placement_group, request_console, reset, reset_password, shutdown, get_metrics
- `request("hcloud.server.get_action", Project, Server, ActionID)`
- `request("hcloud.server_action.list", Project)`
- `request("hcloud.server_action.get", Project, ActionID)`
- `request("hcloud.ssh_key.ACTION", Project)`: list, create
- `request("hcloud.ssh_key.ACTION", Project, SSHKey)`: get, update, delete
- `request("hcloud.volume.ACTION", Project)`: list, create
- `request("hcloud.volume.ACTION", Project, Volume)`: get, update, delete, list_actions, attach, change_protection, detach, resize
- `request("hcloud.volume.get_action", Project, Volume, ActionID)`
- `request("hcloud.volume_action.list", Project)`
- `request("hcloud.volume_action.get", Project, ActionID)`
- `request("hcloud.zone.ACTION", Project)`: list, create
- `request("hcloud.zone.ACTION", Project, Zone)`: get, update, delete, list_actions, change_primary_nameservers, change_protection, change_ttl, import_zonefile, get_zonefile
- `request("hcloud.zone.get_action", Project, Zone, ActionID)`
- `request("hcloud.zone_action.list", Project)`
- `request("hcloud.zone_action.get", Project, ActionID)`
- `request("hcloud.zone_rrset.ACTION", Project, Zone)`: list, create
- `request("hcloud.zone_rrset.ACTION", Project, Zone, Record, RecordType)`: get, update, delete, add_records, change_protection, change_ttl, remove_records, set_records, update_records
- `request("storage.box_type.list", Project)`
- `request("storage.box_type.get", Project, StorageBoxType)`
- `request("storage.box.ACTION", Project)`: list, create
- `request("storage.box.ACTION", Project, StorageBox)`: get, update, delete, list_actions, change_protection, change_type, disable_snapshot_plan, enable_snapshot_plan, reset_password, rollback_snapshot, update_access_settings, get_folders
- `request("storage.box.get_action", Project, StorageBox, ActionID)`
- `request("storage.box_action.list", Project)`
- `request("storage.box_action.get", Project, ActionID)`
- `request("storage.box_snapshot.ACTION", Project, StorageBox)`: list, create
- `request("storage.box_snapshot.ACTION", Project, StorageBox, Snapshot)`: get, update, delete
- `request("storage.box_subaccount.ACTION", Project, StorageBox)`: list, create
- `request("storage.box_subaccount.ACTION", Project, StorageBox, Subaccount)`: get, update, delete, change_home_directory, reset_subaccount_password, update_access_settings
