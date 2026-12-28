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
override those checks.

## Terraform and other tools

Use `BX_HCLOUD_PROJECT=PROJECT bx run terraform plan`. Programs launched
through `bx run` can also use the [AWS relay](/gw/v1/docs/aws).

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset so it uses the environment supplied by
`bx run`. Provider v1.71.0 can try the public Storage endpoint when
`endpoint_hetzner` is set and `endpoint` is empty.

## HTTP API

`bx hcloud` and `bx run` obtain a project bearer
(`audience: "hetzner/<project>"`) from `POST /gw/v1/bearers`. Only the
relay uses it when talking to Baxter. The server can reuse a live bearer
for the same identity, project and peer IP. The relay sends requests to
`/hcloud/<project>/v1` (Hetzner Cloud) and `/hetzner/<project>/v1`
(Hetzner Storage Boxes). Request bodies buffered for policy inspection
are capped at 64 MiB (returning HTTP 413 when exceeded). Policy refusals are
JSON in Hetzner's error shape (`{"error":{"code":...,"message":...}}`) with
Baxter's own codes. A `grant_missing` error includes `need` and any
available review advice. Other refusals are `permission_denied` or `invalid_request`. Refusals for a
failing upstream stay plain-text HTTP 502, which Hetzner clients retry by
status. Upstream responses
buffered in memory — pre-flight policy lookups (resource and collection
fetches) and record-scoped DNS zone reads buffered for projection — are also
capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream
responses stream without a Baxter size limit. See
[Fixed bearers](/gw/v1/docs/bearers) for bearer issuance, inspection, and
deletion routes.
