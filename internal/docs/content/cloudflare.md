# Cloudflare

Select the configured scope and target with `BX_CLOUDFLARE_GRANT`. Use a
zone name for a zone scope or `account` for an account scope. A visible
catalog (`bx caps --full`) can help identify the scope. Selecting a route
does not authorize any API request.

## DNS

```sh
export BX_CLOUDFLARE_GRANT=dns-edit@example.com
bx cf zones list
bx cf dns records list --zone <zone-id>
bx cf dns records create --zone <zone-id> \
  --body '{"type":"A","name":"www","content":"192.0.2.1"}'
```

If `cf` is a link to `bx` earlier in `PATH`, plain `cf ...` is the same as
`bx cf ...`.

For example, a rule to read DNS records in the zone could be

```datalog
allow() :- request("cloudflare", "example.com", "GET", Path),
           matches(Path, "/client/v4/zones/[^/]+/dns_records").
```

Creating a record also needs a rule for POST. A path rule covers every
body sent to that path.

## Workers

```sh
export BX_CLOUDFLARE_GRANT=workers@account
bx cf workers list
bx cf deploy
```

Account requests use `request("cloudflare", "account", Method, Path)`.
Set `CLOUDFLARE_ACCOUNT_ID` if the CLI cannot discover the account.

## Other clients

Use a Cloudflare reference to give a program a relay URL and bearer.

```sh
CF_API_TOKEN=bxref:cloudflare/dns-edit@example.com bx run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_BX_URL/zones"'
```

Keep the supplied base URL and CA settings. The relay checks each
request. Avoid `cf auth login` and commands that contact other hosts
directly. If an API command fails, check the selected scope, target
and policy. Without a configured scope, `bx run` reports
`no Cloudflare scopes available to this client` (exit 1).
Local commands such as `bx cf --help` need no API access.

## HTTP API

`bx cf` mints a forwarding bearer (`audience: "cloudflare/<scope>@<target>"`)
from `POST /gw/v1/bearers` and points `cf` at
`/fwd/https/<api host>/<api path>`, built from `api_base_url` in
`GET /gw/v1/capabilities`. Baxter replaces the bearer in
`Authorization: Bearer` with the minted token.
