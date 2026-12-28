# Hetzner

Use `BX_HCLOUD_PROJECT` to select a configured project. Omit it only when
Baxter can select a single project from the visible catalog (`bx caps --full`). The gateway
checks each API request, including lookups the client makes for you.

```sh
BX_HCLOUD_PROJECT=prod bx hcloud server list
BX_HCLOUD_PROJECT=prod bx hcloud storage-box list
BX_HCLOUD_PROJECT=staging bx hcloud server create --name dev-1 --type <type> --image <image>
BX_HCLOUD_PROJECT=staging bx run terraform plan
```

## Cloud and Storage

These are separate APIs. To read both in a single project, use

```datalog
allow() :- request("hcloud", "prod", "GET").
allow() :- request("storage", "prod", "GET").
```

Add a path to narrow a rule, for example `request("hcloud", "prod",
"GET", "/v1/servers")`. A create command also sends POST requests.
A method and path rule applies to every body at that endpoint. Include
the intended lookup and write operations when describing the task.

## Refusals

Check the project, API and HTTP method before requesting a policy change.
The relay also enforces supported routes, request size, body validation
and ownership checks for managed certificate domains. A policy cannot
override those checks. Use `bx docs hcloud` for details.
