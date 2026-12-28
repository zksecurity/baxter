# Raw secrets

Use `bx run` when a child must receive an actual secret. For API
requests prefer [forwarding](/gw/v1/docs/run) so the token stays on
Baxter. A raw value can be copied and kept after the policy expires.

```sh
DEPLOY_KEY=bxref:raw/deploy-key bx run ./deploy.sh
```

The operator must enable raw access on the secret. An applicable policy
must also allow `request("secret.raw", "deploy-key")`. Each launch is
checked independently. The policy has no counter. You can pin the
reference to a live authorization using `bxref:raw/deploy-key#<grant_id>`.

If a required value is unavailable, the child does not start. With
`BX_ALLOW_MISSING=1`, the child can run with missing variables removed.
See [stored secrets](/gw/v1/docs/tokenize) for values created by agents.

## HTTP API

With `baxter.catalog`, `GET /gw/v1/capabilities` lists configured
secret names and which support raw access. Access to the catalog is
independent from permission to receive a value.

Send a batch to `POST /gw/v1/raw/redeem` with the workspace client
certificate. Omit the `Authorization` header and environment variable
names. A `bxref:` string itself carries no authority.

```json
{
  "items": [{"secret":"deploy-key","max_value_bytes":65536}],
  "allow_missing": false,
  "available_value_bytes": 65536
}
```

Include one item per consumer variable in order. Set `"grant"` only to pin
a specific ID. Use `{"stored":"<id>","max_value_bytes":N}` for stored
values. Those need `secret.redeem` on the exact reference.

Batches accept up to 128 items and 16 KiB of JSON. Each value is at most
64 KiB and the encoded response at most 1 MiB. Each delivered item
counts against `available_value_bytes`. The response includes `results`
with zero-based `index` and `value` fields. With `allow_missing`, missing
items can have `error` objects instead. Invalid selectors and size overflows
still abort the batch. Never log the response. A lost response stops the
launch without automatically repeating the request.
