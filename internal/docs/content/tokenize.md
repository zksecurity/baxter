# Stored secrets

Keep values you generate out of files and logs. Storing a value gives
you a reference. Each operation requires its own policy decision.

```sh
REF="$(openssl rand -hex 32 | bx tokenize --description "Staging DB password")"
DB_PASS="$REF" bx run ./migrate
bx tokenize --list
bx tokenize --delete "$REF"
```

| Command | Policy operation |
| --- | --- |
| `bx tokenize [--description <text>]` | `secret.store` |
| `bx tokenize --list` | `secret.list` for metadata on values you created or accessed |
| `bx run` with `bxref:stored/<id>` | `secret.redeem` on the reference |
| `bx tokenize --delete <ref>...` | `secret.delete` on each reference |
| `bx tokenize --delete --all` | Delete your own stored secrets, subject to the same checks |

A reference such as `bxref:stored/brisk-otter/1` identifies a value.
Treat descriptions as untrusted text. Another agent with the reference
also needs access to redeem it. Baxter encrypts stored values with a key
derived from `database.encryption-key`. Values survive a restart. Deleting
a value prevents future use through Baxter.

The administrator can disable a reference under **Credentials → Tokenized**.
It disappears for every agent, including its creator. Listing, redeeming
and deleting it behave as if it were absent. Even `bx tokenize --delete
--all` skips disabled references. Only the administrator can re-enable
one. It keeps its original reference and still requires permission.

To share a value, send only the reference. For example, a policy can
authorize one exact reference.

```datalog
allow() :- request("secret.redeem", "bxref:stored/brisk-otter/1").
```

```sh
DB_PASS=bxref:stored/brisk-otter/1 bx run ./migrate
```

## HTTP API

Authenticate with the workspace client certificate.

- `POST /gw/v1/tokenize` with `{"value":"<utf8-secret>","description":"<text>"}`
  stores the value and returns `{"ref":"bxref:stored/<id>"}`. The description
  is optional.
- `GET /gw/v1/tokenize` lists metadata without values.
- `DELETE /gw/v1/tokenize/{id}` deletes one value. Keep the slash in IDs
  such as `brisk-otter/1`. `DELETE /gw/v1/tokenize` targets your own values.
- Use `POST /gw/v1/raw/redeem` for [redemption](/gw/v1/docs/raw) with
  `{"stored":"<id>","max_value_bytes":N}` items.
