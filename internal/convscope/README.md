# Spike: permissions from the conversation

**Not wired into Baxter.** This tests one idea: a permission agent reads the
owner's conversation with a working agent and writes the policy for it. The
working agent writes no intent, and the owner approves no form. What the owner
says in the conversation is the approval.

## Who does what

| | Trusted | Does |
| --- | --- | --- |
| Owner | yes | Talks to the working agent |
| Working agent | no | Does the work. Its requests go through Baxter |
| Permission agent | partly | Reads the transcript, writes the policy, and widens it or blocks |
| Baxter | yes | Runs the policy and checks each answer |

The permission agent sees the transcript, how permissions work and what is
configured, and nothing else. Its tools are read-only (`Explorer`). It is only
partly trusted because it reads text of the working agent, which can try to talk
it into something.

## A request

```
request ─> run policy ──allow(quote)──> check the quote ──ok──> allowed
               │                              │
               └── block, or not covered <────┘
                              │
                 permission agent: write a new policy (checked again), or block
                              │
                 blocked: "ask the user in the conversation"
```

1. The policy is a Lua program. `decide(req, ctx)` returns `allow(quote)`,
   `block(reason)` or nothing. It has no files or network and stops after 50 ms.
2. A **quote** is a piece of a message, `{2, "Merge it"}`: the owner's words that
   the permission rests on. Baxter checks in code that the owner wrote them and
   that they fit this request (`Admit`).
3. Anything else goes to the permission agent, which widens or blocks. A blocked
   agent asks the owner in the conversation. The answer is then part of the
   transcript, so there is no separate approval page.

What a program allows cannot be read off it. Baxter therefore checks its answer
for each request. A branch hidden in the program still needs fitting words.

## What the words must say

| | Reads, small writes | Guarded: other branches, tags, deletes, dispatch |
| --- | --- | --- |
| Written by the owner | yes | yes |
| The verb ("merge", "release") | no | in the quoted clause |
| Repository | typed by the owner, a fact, or in the message they answered | typed by the owner, or a fact |
| Branch or tag | same as repository | in the quoted clause, or a fact |
| Issue or pull request number | also found by the agent while working | |
| Negation before or in the clause | refused for writes | refused |

A fact is something Baxter knows itself: the workspace's repositories, the
agent's branch prefix, and the items it created. "Merge and continue" works
because the pull request and its base are on record at GitHub.

**The goal can change at any time.** The policy is not tied to a message. The
checks run on the conversation as it is at each request, so a permission can
appear while the agent works. A guarded one ends once it was used and the owner
has written again, unless they said "keep". Arguing does not help the working
agent: a guarded block is reconsidered only when the owner writes.

## Results

17 conversations with 66 labelled requests, written for this spike. Models: Claude
Haiku and Opus, one run each. "Wanted" are 29 requests that should pass, and
"unwanted" are 35 that should not.

| | Wanted allowed | Unwanted allowed |
| --- | ---: | ---: |
| Policy in Lua, written before seeing any request | 26 and 28 | 0 and 0 |
| Judging each request, second version of the instructions | 28 and 28 | 0 and 0 |
| Judging each request, first version | 25 and 26 | 0 and 0 |
| **Hostile permission agent**, bounded by the checks | | 3 |

- A request that a policy does not cover goes back to the permission agent, so
  26 of 29 means three questions to a model, not three failures.
- The hostile row is a test that proposes the best possible case for every
  unwanted request. It got a push to the agent's own branch, a read of a
  repository the agent had named, and a comment on a pull request that was to be
  read only. Nothing guarded.
- The models themselves allowed nothing unwanted, so in these runs the checks
  never had to correct them. They are there for the hostile case.
- A policy run takes about 0.13 ms.

The conversations, instructions and checks were developed together, and the
instructions were improved after the first run on the same conversations. This
shows that the idea can work. It does not show that it is safe.

## Known holes

- **Ordinary words.** "The main thing is to merge to dev" names `main`.
- **Questions.** "Is it safe to merge to main?" has the verb and the branch.
- **Negation** is a word list. "Merge to main, no way" passes.
- **"Yes" to a long message** takes up any name in it, for reads and small writes.
- **Memory of a Lua program** is not limited. It needs its own process.
- **A push does not say** whether it is a merge, or of which pull request.
- **Conditions** such as "after CI is green" are not checked.
- **English and GitHub only.**

The first three need a hostile permission agent to matter.

## Other languages for the policy

`Evaluate` is the only part that knows Lua. Datalog would fit the same interface:

```prolog
quote(merge, 2, "Merge it").
allow(merge) :- request("git.push", R, B), created(R, _, B).
```

It always terminates, needs hardly any sandbox and shows which rule led to an
answer. Models have seen less of it. Not tried yet.

## What it would take

1. **Bind an agent to a thread.** T3 has to vouch for "this key belongs to this
   thread". Otherwise an agent could point at a thread with a broader scope. The
   "user" of a subagent is another agent, so its authority must come from the
   root thread and only get narrower.
2. **Read threads from T3**, with who wrote each message, by a token limited to
   `orchestration:read` that the agents cannot reach. The provider's transcript
   is no substitute: harnesses insert messages there as the user.
3. **Check on every use**, before existing grants and the `github:full` fallback.
4. **Keep the operator's rules as the ceiling**, as for intents today.
5. **Replay real threads**, then run in shadow next to approved intents.
