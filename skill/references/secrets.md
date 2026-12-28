# Secrets and `bx run`

For API access, give the program a relay bearer. Baxter sends the real
token only to the configured destination. Use the supplied CA and URL.

```sh
# Send the bearer in the header configured for the secret (here Authorization).
EXAMPLE_TOKEN=bxref:token/<secret>@https://api.example.com bx run sh -c \
  'curl --cacert "$EXAMPLE_TOKEN_BX_CA_FILE" -H "Authorization: Bearer $EXAMPLE_TOKEN" "$EXAMPLE_TOKEN_BX_URL/v1/items"'
```

A rule can narrow the destination further by method and path.

```datalog
allow() :- request("secret.use", "example", "https://api.example.com", "GET", "/v1/status").
```

## Raw values

Use raw access only when a program must see the actual value. It requires
both `raw: true` on the configured secret and a separate policy decision
such as `allow() :- request("secret.raw", "deploy-key").` Anyone with
the value can keep it after access ends. Never log the value.

```sh
API_KEY=bxref:raw/deploy-key bx run ./deploy.sh
```

## Stored secrets

Keep values you generate out of files and logs. Storing a value gives
you a reference. Each operation requires its own policy decision.

```sh
REF="$(openssl rand -hex 32 | bx tokenize --name staging-db --description "Staging DB password")"
DB_PASS="$REF" bx run ./migrate
bx tokenize --list
bx tokenize --delete "$REF"
```

| Command | Policy operation |
| --- | --- |
| `bx tokenize --name <name> [--description <text>]` | `secret.store` |
| `bx tokenize --list` | `secret.list` for metadata on values you created or accessed |
| `bx run` with `bxref:stored/<id>` | `secret.redeem` on the reference |
| `bx tokenize --delete <ref>...` | `secret.delete` on each reference |
| `bx tokenize --delete --all` | Delete your own stored secrets, subject to the same checks |

Baxter prefixes the name with your agent ID. For example, `brisk-otter`
gets `bxref:stored/brisk-otter/staging-db`. Names are public in policies,
approvals and logs. Never include a secret in a name.

Use 1–32 lowercase ASCII letters, digits or single hyphens between words.
Start with a letter. Each agent can use a name only once, even after
deletion. For a replacement, choose a new name such as `staging-db-v2`.
Existing numbered and random references still work.

Treat descriptions as untrusted text. Another agent with the reference
also needs access to redeem it. Baxter encrypts stored values with a key
derived from `database.encryption-key`. Values survive a restart. Deleting
a value prevents future use through Baxter.

The administrator can disable a reference under **Credentials → Tokenized**.
It disappears for every agent, including its creator. Listing, redeeming
and deleting it behave as if it were absent. Even `bx tokenize --delete
--all` skips disabled references. Only the administrator can re-enable
one. It keeps its original reference and still requires permission.

## Environment

Use a complete reference as an environment variable. References inside
arguments and longer values pass through unchanged. Leave `<NAME>_BX_URL`
and `<NAME>_BX_CA_FILE` unset so Baxter can provide them. A raw reference
can pin a specific authorization with `bxref:raw/<secret>#<grant_id>`.
A missing required secret stops the launch. `BX_ALLOW_MISSING=1` lets
the program run with missing variables removed.

Shell syntax needs an explicit shell such as `bx run sh -c '...'`.
See [AWS](aws.md), [Cloudflare](cloudflare.md) and [Hetzner](hetzner.md)
for provider-specific references and environment variables.

## Forwarding refusals

`secret.use` and Cloudflare bearers go through Baxter's forwarding proxy.
A locked, fenced or shutting-down Baxter answers 503 with a JSON `locked`,
`store_fenced` or `shutting_down` code (see [requests](requests.md)). Other
refusals are an HTTP status with a plain-text message. Anything else is the
destination's own response.

| Status | Message | What to do |
| --- | --- | --- |
| 400 | `invalid forward path`, `invalid query string`, `invalid upstream request` | Build URLs from `<NAME>_BX_URL` plus the API path. |
| 400 | `only WebSocket upgrades are supported`, `upgrade request must not have a body` | Only plain WebSocket upgrades are relayed. |
| 401 | `TLS peer required` | Use the supplied `<NAME>_BX_URL` and `<NAME>_BX_CA_FILE` together. |
| 401 | `invalid token` | The bearer expired or its grant ended. Start the program again with `bx run`. |
| 403 | Cloudflare API error 10000 | Check the selected scope and target. |
| 401, 403 | `token placement rejected` | Send the bearer once, in the secret's configured header, and nowhere else. |
| 403 | `destination mismatch` | The bearer is for another destination. Use the URL from the same reference. |
| 403 | `access denied` | Check the policy for the destination and request. |
| 403 | `upgrade not permitted` | This secret does not allow WebSocket upgrades. |
| 403 | `destination address is not public` | The destination resolves to a private address. Tell the human. |
| 405 | `method not allowed` | `TRACE` and `CONNECT` are not relayed. |
| 500 | `upstream configuration error`, `streaming unavailable` | Baxter could not complete the request. Tell the human. |
| 502 | `upstream request failed`, `upstream credential unavailable`, `unexpected protocol upgrade from upstream`, `invalid upstream upgrade response`, `upstream connection does not support upgrade`, `upgrade not supported` | The destination or credential minting failed. Retry; tell the human if it repeats. |
| 505 | `upgrade requires HTTP/1.1` | Send WebSocket upgrades over HTTP/1.1. |
