# Baxter log

Start with your own events. The default window is seven days, oldest first.

```sh
bx logs --self --since 1h
bx logs --agent bright-fern --since 30m
bx logs --self | jq 'select(.msg == "auto_decision")'
```

## Access

`--self` uses your enrollment ID. `--agent` takes a stable agent ID such
as `bright-fern`, independent of any display name. Baxter checks the target
in Datalog and sends only ordinary events with that exact `agent_id`.
Unattributed events, gateway startup details and verbose model traces
stay out of these reads. The selected agent's approval drafts and Git ref
names can appear. A valid ID with no matching events gives an empty result.
On denial, follow the review instructions in the error.

This rule gives each agent access to its own events.

```prolog
allow() :- request("baxter.logs", A), matches(A, "{agent}").
```

Where client policy permits review, request access to one specific agent
with a rule like this.

```sh
echo 'allow() :- request("baxter.logs", "bright-fern").' | bx request --policy -
```

Plain `bx logs` asks for the **entire gateway log**. A rule with
`request("baxter.logs")` covers every agent and repository, including
other agents' approval drafts and ref names. It also covers scoped reads.
Use a specific ID or the self rule above when that is all you need.

## Debugging a refusal

Each JSON line has `time`, `level`, `msg` and event-specific fields.
Compare `gateway_start` on successive events to spot a restart. To diagnose
a missing review, find its `request` ID in `request_created` and compare
`expires_at` with the next gateway start. Restarts clear pending reviews
even before their deadlines. If an error includes a log ID, search for
it in `log_id`.

For `auto_decision`, check `operation`, `decision`, `policy_source` and
`reason`. Where available, `policy_revision` identifies the entry in the
owner's History. `policy_written` indicates a new revision.

| Reason | What happened |
| --- | --- |
| `no_matching_rule` | No rule allowed this request. |
| `policy_deny` | A rule denied it. |
| `approval_required` | No approved manual policy covered it. |
| `no_user_message` | The policy agent had no user instruction to work from. |
| `agent_declined` | The policy agent declined to write a policy. |
| `previous_refusal` | Baxter already refused this request under the same instructions. |
| `instructions_changed` | The conversation changed during a policy update. Baxter discarded the draft. |
| `conversation_timeout` | Reading the conversation exceeded a deadline. |
| `conversation_unavailable` | Baxter could not verify the conversation. |
| `policy_paused` | The policy was idle. A new user message can resume it. |
| `no_eligible_ref` | Baxter found no branch or tag eligible for a push to this repository. |

For an automatic decision, compare `approved_messages` with
`conversation_direct_messages` when available. `conversation_failed`,
`conversation_ms`, `summary_calls`, `summary_ms`, `judge_calls` and
`judge_ms` distinguish reading a chat, summarizing and calling the policy
writer. When a T3 read must restart, `conversation_rewind` records the
reason. Compare `conversation_pages` and `conversation_page_ms` to see
the cost of reading T3. Model calls report `reasoning_effort`. A non-success
HTTP response from the model includes `model_status`.

## Retention

The default window survives restarts after unlock. `--since` accepts
durations up to `365d`. More than seven days requires an operator-configured
archive (`-log-dir`). The 512 MiB limit applies across all agents before
filtering. If older entries were dropped, `bx logs` warns on stderr.
The CLI streams complete lines. Check its exit status before treating
the output as complete.

Some lines are not kept for `bx logs`, though Baxter still writes
them to its own output: lines caused by connections that did not
authenticate (requests without a client certificate, bootstrap token or
bearer, SSH connections without a valid certificate, failed sign-ins to
the approval pages, too many connections to those pages, HTTP
server errors) and TLS handshake errors. Anyone who can reach Baxter
can cause those, and they would otherwise push out the entries you are
looking for.

Baxter logs `gateway_logs_read_started` before sending any data. The
`gateway_logs_read` entry records the number of lines and bytes written
and whether the transfer completed. Both include the reader's `agent_id`,
its grant, and the requested `log_agent_id` for scoped reads.

## HTTP

`GET /gw/v1/logs` with the workspace's client certificate returns the lines
as `application/x-ndjson`. Use `?agent=bright-fern&since=1h` for one
enrollment. Omitting `agent` requests the entire log. Empty, repeated or
malformed agent parameters return HTTP 400. `?since=30d` returns HTTP
400 `log_not_kept` if there is no archive. The response carries
`X-Gw-Logs-Truncated: true`
when the oldest lines of the window were dropped. Without a live
`gateway:logs` grant it returns HTTP 403 `grant_missing` with
the requested agent ID as the `target` in `need`, or an empty target for
the entire gateway. If the grant ends
while the response is being sent, Baxter aborts the HTTP stream.
Check for a read error even if the last line is complete. Sending may take up to ten
minutes. Each identity can have one read in progress: a second read
while the first is still being sent returns HTTP 429 `limit_reached`.
