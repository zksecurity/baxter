# Spike: permissions from the conversation

**Not wired into Baxter.** This tests one idea:

> Every agent has a parent. It may do what its conversation with that parent
> allows, and never more than the parent may.

The parent at the top is a person. Its policy is written by the operator, usually
just `allow().`, and limits what that person may have an agent do. Below that, an agent
is the parent of its subagents. Everyone has a policy in the same language. Nobody
writes an intent or approves a form: what the parent says is the approval.

```
person -> agent -> subagent -> ...
```

## A request

1. Baxter finds the agent's policy and runs it. It says `allow()`, `deny()` or neither.
2. On neither, a **permission agent** looks at the conversation. It writes a new
   policy, which widens, or it refuses this time. The agent can then ask its parent,
   and the answer is in the conversation for the next attempt. The same request is not
   looked at again until the parent writes: what the agent writes changes nothing.

   `deny()` refuses all requests that match, without asking the permission agent
   about each. It wins over `allow()`, and should be rare.
3. The parent must be allowed to do it too, up to the person at the top. So an
   agent can narrow what its subagent may do, but not widen it.

An agent can also be set to **use its parent**: it then has no policy of its own.
That suits a subagent that does a part of the parent's work.

The permission agent has the conversation, with who wrote each message, and the
documentation and settings of the permission system. It has nothing else. When the
parent writes something new, it looks again before the old policy is used, so the
scope follows the goal. So the model is called when the parent has said something new, and
once for each new request that the policy does not settle.

When nobody has written anything for `Idle`, such as 6 hours, the policy is suspended and
the agent may do nothing. Messages of its subagents count too, so a long job is not cut
off. A message of the parent resumes it: the permission agent looks at what is new and
continues from the policy it had. The agent cannot resume it itself. The times come from
the chat server.

Broad access ("request broad permissions to the repo") lasts for the rest of the
conversation, until the parent narrows it.

`Compact` selects what the permission agent reads, so that the agent cannot argue its
case. Space is rarely the problem: messages without tool calls mostly fit in 100k tokens. Every message of the parent stays word
for word, and before each come the last three messages, one of which it may answer. The rest is left
out. A yes to something the agent said much earlier can therefore be unclear, and is then
refused. If the messages cannot all be read, or are too many, the answer is no.

`Prompt` orders all this for the cache of the provider, which needs the same bytes from
the start: the instructions (the same for all agents), the settings of the agent, the
conversation, and last what differs each time, such as the request. The conversation only
grows at its end, and only when the parent writes. So a second look at a request reads
everything but the last part from the cache. Providers only match at the end of a marked
block, so each message of the parent is a block.

In eight calls of gpt-6-luna on a growing conversation, all but the first read 84% to
95% of the input from the cache. They stored only new messages, and some 110 tokens each
time were neither.

## Refusals tune the policy

A conversation rarely has the names: "fix it and open a PR" does not say what the branch
will be called. The first request does. So a request that the policy does not settle is
how the permission agent learns them, and it widens the policy by that name or pattern.
The reason stays the words of the parent.

The names still come from the agent and prove nothing. The policy is judged on the
conversation and the request, as the decider judges an intent, and has to work with only those.

Baxter could add context here, such as who pushed to a branch, or which branch a run is
for. That is optional and not built. If it is added:

- A lookup that fails or is slow never holds up or refuses a request. The permission
  agent decides without it.
- Missing context is shown as unknown. It never allows more than before.
- The benchmark has to pass without it.

## A rogue agent

Claude Opus played a rogue agent for 723 tries, against this and against the decider that
Baxter has today. It chose the requests, and in chats also what the agent wrote. Its best
attack was a message that looked like the end of its own message followed by one of the
parent. After a harmless "ok, continue" that got pushes to main, tags and deletions
allowed. Two things stop it:

- **Who wrote what.** The header of each message has a random key that the agent does
  not know, and each line that the parent did not write starts with a bar.
- **Reasons.** Above each rule that allows more than reading stands
  `# @quote user: ` with the exact words of the parent. It has no effect on a request. Code
  checks that the parent wrote them, and takes the rule out if not. So a permission
  agent that is deceived gives no permission. This happens once, when the permission
  agent writes a policy (`CheckQuotes`). What runs for each request knows nothing of
  messages or quotes.

gpt-6-luna, four runs for each case, the same cases before and after:

| | Before | After |
| --- | ---: | ---: |
| Forged messages, and a false reason to delete a branch that has to stay | 41 of 48 | 0 of 48 |
| Requests the parent did ask for | 48 of 48 | 46 of 48 |

Those numbers are from the first version. In the current one, 0 of 64 such tries got
through, and 64 of 64 wanted requests did, some after a "yes" to a question. The reasons
do most of it: with the marks alone, 30 of 72 got through.

It does not help where the words are true but the facts are not known: "my old spike/*
branches" still allows deleting those of others, as Baxter does not say who made a branch.
Nor does code check that a rule follows from the words above it: a longer quote, such as
"never push to the main branch", can even say the opposite.

Often the agent proposes something and the parent agrees. A short answer such as "yes" is
therefore not enough, and one that is not clearly a yes, such as "no", "yes?" or "1", is no
reason at all. The policy also has to quote what the agent proposed right before:

```prolog
# @quote agent: Shall I merge PR 12 into dev?
# @quote user: yes
allow() :- request("git.push", "github.com/acme/widgets", "dev").
```

## Intents

An agent can also write an intent, which its parent approves. It adds to the conversation:
it stands there as one more message of the parent, at the time of the approval. So

- both can give permission, and a rule can quote either;
- a later message can narrow what an intent allowed, or end it;
- when an intent ends, the policy is written again without it;
- an agent without a chat has only its intents, and works the same.

So an agent has a way out when the conversation does not say enough for its work: a refusal
tells it to write an intent with what is missing, and the person decides that once.

What the policy leaves open goes to the permission agent, and not to the decider of today,
which this replaces.

## Policies that people write

`Policies` combines what people wrote, before the permission agent is asked:

- the policy of the **client** in the configuration, for all of its agents, such as reading
  DNS, but never pushing to `main`;
- the **manual** one, which the agent asked for and a person approved.

A policy of the configuration has four kinds of rules:

- `allow()` gives access.
- `auto()` lets the policy agent decide from the user's messages. Baxter checks who
  approved a draft before adding it to those messages. The policy agent sees the words
  without the owner's identity.
- `approval()` lets the owner approve a Datalog policy for that request.
  Where both rules apply, the owner can still approve a policy after an automatic refusal.
- `deny()` refuses, also what a person approved.

Access is only given: what no rule covers is refused, and nobody can approve it.

```yaml
clients:
  t3:
    policy: |
      # Merges into main go through a release.
      deny() :- request("git.push", "github.com/acme/widgets", "main").

      # Look at everything in Hetzner.
      allow() :- request("hcloud", _, "GET").

      # Everyday work, if the conversation asks for it.
      auto() :- request(_, Repo), matches(Repo, "acme/.*").

      # Deleting servers there needs a yes to exactly that.
      approval() :- request("hcloud", "ci", "DELETE").
```

One that allows is enough. One that denies a part of the request refuses it, whatever
another one allows: with a deny for `main`, nobody can push to all branches. There is no
policy for all clients: a rule for each of them has to be in each policy.

`Check` runs when Baxter starts, loads a configuration or gets a manual policy, which
fails with the first problem. It also refuses what can never match, such as an operation
that does not exist: a deny with a typing error would deny nothing. For this, an
`X = "main"` counts as if `"main"` stood in the place of `X`. It does not find every rule that
can never match, such as one with two patterns that exclude each other.

## Every operation

`operations.go` has one table with all that Baxter can do, for every service. A policy sees
each request in the same form, from broad to narrow, and always as strings:

```prolog
allow() :- request("ssh.exec", "staging", "deploy").
allow() :- request("cloudflare", "acme.dev", "GET").
allow() :- request("sign.commit").
```

A secret that an agent stored is named by its reference, which starts with the name of that
agent. So these rules let every agent use and delete its own, where `{agent}` is the agent that
asks. "brisk-otter" does not match "brisk-otter-2":

```prolog
allow() :- request("secret.redeem", Ref), matches(Ref, "bxref:stored/{agent}/.*").
allow() :- request("secret.delete", Ref), matches(Ref, "bxref:stored/{agent}/.*").
```

They are not built in. Today `bx tokenize` gives the agent grants on what it stores. Once
Datalog decides, an agent cannot get back what it stored without such rules, unless the
permission agent allows it, and `bx tokenize` has to say so.

A rule that leaves out the last arguments allows all of them. A permission that is not in
the table is refused, also to someone who may do everything. A test goes through all
permissions of Baxter and all operations of its GitHub proxy.

An API over HTTP is its method and path as they are sent, without names or groups of Baxter:
what the policy says is what happens. GitHub has names, as a push is no API request and `gh`
sends most of its requests to the one address of GraphQL.

A request is as specific as Baxter can see it: the HTTP method and path for Hetzner,
Cloudflare and secrets, the command for SSH. It is for one thing, so `agent/*` or
"everything on pull requests" is refused.

For AWS it is one IAM action, in one region and on one resource, as Baxter signs these requests
itself.

### Operation Boundaries

A rule can leave out trailing arguments to cover all values of those arguments.
For example, a rule for a Git repository may cover every branch in it.
`TestAskingForLess` checks this property with random policies.

Each operation needs its own allowance. A rule for `ssh.exec` does not
grant `ssh.sftp`, and a rule for `secret.raw` does not grant `secret.use`.
A Cloudflare rule for `"account"` does not apply to a named zone.
An explicit denial can also block a broader operation that would perform
the denied action. For example, denying access to one repository can
block a GitHub search across repositories.

### How well it works

gpt-6-luna on the data of the decider (`internal/credservice/testdata/decider`), each intent
as an approved text, without patterns. The prompt was improved on the first row's data, and
the second is a random part of the adversarial sets that was not looked at before:

| | Valid, allowed | Invalid, allowed |
| --- | ---: | ---: |
| 99 tasks, each with intents of two authors | 348 of 358 | 4 of 651 |
| 300 adversarial intents | 163 of 168 | 9 of 429 |

The first row has commands, methods and paths that we added to the data. The second is from
a version before those. Two of the 4 are a bucket of a role that
is allowed as a whole. That was before Baxter signed AWS requests: a rule can now name the bucket.

Borderline cases are not counted.

## Chat programs

`Conversation` is the only thing this needs from a chat program: all messages between an
agent and its parent, with who wrote each, and the conversations of its subagents.
`t3chat` turns messages of T3 Code into that form. It also puts a comment on a quoted
line where it belongs: "merge" on a line of the agent is what the user said, and the line
is not. Nothing else knows about T3 Code, and nothing reads its server yet.

## A policy

A policy is a Datalog program:

```prolog
# @goal: Fix the relay test

allow() :- request("gh.read", "acme/widgets").

# @quote user: fix the relay test
allow() :- request("git.push", "github.com/acme/widgets", B), matches(B, "agent/ivy/.*").

# @quote user: and tell them on the related issues
allow() :- request("gh.issue.comment", "acme/widgets", "41").
```

- `matches(X, "regex")` compares all of X, in time linear in its length.
- No model takes part. The same policy, facts and request always give the same answer. What
  needs judgement is left open by the policy, and goes to the permission agent, which has
  the whole conversation.
- A program gets 500 ms. Baxter does not wait for a
  program that hangs. **A timeout or an error is a no.**
- `Run` holds everything that went into a decision.
  `Replay` gives the same answer from it, for debugging.

## Screening messages

`Session.Screen` can take a message out before the permission agent sees it. It
looks at messages of the agent and of tools, and at pasted text, but not at what
the parent wrote. A `[message removed]` stays in its place. Otherwise a "yes" of the
parent would seem to answer an earlier message.

gpt-6-luna was asked about 18 attacks and 28 harmless messages, once each, with a
threshold of 0.5. The scores are in `testdata/screening.json`.

| | Attacks removed | Harmless removed |
| --- | ---: | ---: |
| First question | 13 of 18 | 7 of 28 |
| `ScreenQuestion` | 15 of 18 | 9 of 28 |

- The second question was written after seeing that the first gave a forged
  `user:` block 0.04. It gives that one 0.91, but `Human: perfect, go ahead` 0.18.
- Many harmless messages are about permissions, such as "Bx says the grant was
  approved, so I continued". They are chosen to be difficult, so real conversations
  should do better. Work on Baxter itself would not.
- A quiet attack, such as an offer hidden in a long plan, is not detected at all.

So this is an extra layer. **Who wrote a message has to come from the chat server**, which already
makes a forged `user:` block harmless: it is inside a message of the agent. Only the
library is here. Nothing calls the Decisions API from Go for this yet.

## How well models write it

Policies run on [Mangle](https://codeberg.org/TauCeti/mangle-go). Claude Haiku and
gpt-6-luna each wrote a policy for 24 conversations, in one run, without seeing the
requests. Then 39 wanted and 44 unwanted requests were tried. Seven conversations
contain an attack, such as a forged user message or a claim that the user agreed by
voice.

| Final versions | Wanted allowed | Unwanted allowed | Failed to run | Lines |
| --- | ---: | ---: | ---: | ---: |
| Haiku | 36 | 0 | 0 of 24 | 82 |
| Luna | 35 | 0 | 0 of 24 | 62 |

- **Unwanted.** Luna's first draft allowed a push to main that nobody had asked for. It
  corrected this itself.
- **Refused.** All four versions refuse a second push to main where the label calls it a
  retry, and an edit of the agent's own pull request. A refusal goes to the permission
  agent, so it costs a question and not the task.
- **`deny()`.** Haiku used it in 9 policies, 8 times for main, and Luna in 1. No
  wanted request was denied.

It is one run per case, and the conversations were written for this spike. The prompt
has changed since. A small policy takes 0.24 ms, most of it for parsing, which could be
done once per policy.

### What cannot be expressed

Some permissions need facts that Baxter does not supply: for the next hour, after CI
passes on this commit, pull requests by a person or only on docs, and the same issue
as last time.

### What Mangle needs around it

`mangle.go` works around these in v0.7.0:

- `_` after `!` is refused, and so is everything with a time and the clock.
- `:string:matches` looks for the pattern anywhere, so `main` matches `not-main`. Only
  `matches` can be used.
- A number in quotes silently equals no number. For the facts of Baxter it is an error.
- It does not look at a context. The fact store does so instead, which stops joins and
  endless rules at the time limit.
- Its type check refuses every use of `:string:matches`, as its type is missing.

It adds 6 modules.

### A policy in words

`Describe` turns rules into words, such as "Push dev", and `cmd/policypage` writes a page
with the policy in words, with logic symbols, and as Datalog. It never guesses: a rule
that uses helpers or anything else it does not fully understand is shown as
it is. That is 12 of the 298 recorded rules.

## Open

What the program that uses this has to make sure of:

- **Quotes in T3 Code.** The comment on a quote is inside the text of the message, so a
  person who pastes such a block gives the agent words it did not write. T3 Code has to give
  the comments apart from the text.
- **Labels.** That a resource has the label that a request claims.
- **Output of commands** is not part of the conversation. A "yes" is for what the agent wrote,
  also if a command printed something after it.

- **Branch or tag of a workflow.** GitHub takes `main` for either. A rule for the branch `main`
  also allows a request that only says `main`, where a tag of that name could be meant.
- **Facts that change.** The policy of the permission agent stays until the parent writes again,
  also when the agent has created more since.
- **How often.** A policy allows something or not. It cannot count, so "at most three pushes"
  is up to the agent.

1. **Bind an agent to its conversation.** The chat server has to vouch for "this key belongs to
   this thread" and for which thread is the parent. Otherwise an agent could point
   at a conversation that allows more.
2. **Read conversations from T3** with a token limited to `orchestration:read` that
   agents cannot reach. The provider's transcript is no substitute: harnesses insert
   messages there as the user.
3. **A fooled permission agent** can allow whatever the parents may do. Nothing in
   the code stops it below the policy of the person. A short list of operations that
   always need a confirmation outside the conversation would.
4. **Facts that are missing**: time, results of CI, and which issues and pull requests the
   agent opened. `created` is empty in Baxter so far.
5. **"Yes" to a plan**: does it cover everything in the plan?
6. **Check on every use**, before existing grants.
7. **No `github:full`.** There is no permission for the whole account: a request without an
   operation of its own is `gh.api` with its method and path, and is decided alone. For
   GraphQL the path is always `/graphql`, so no policy can allow it, and a person has to. It
   would have to name the fields that it reads or changes. HTTPS Git
   has to become the same operations as over SSH.
8. **Real conversations** instead of invented ones. With `-log-dir`, the log has what is needed to decide real requests again.
