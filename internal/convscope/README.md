# Spike: permissions from the conversation

**Not wired into Baxter.** This package tests one idea: derive what an agent may
do from what the owner says to it, without the agent writing an intent and the
owner approving it.

Today the agent writes the intent. The owner reads agent text and approves it.
Here the owner's own words are the approval, and the agent only gets to be what
those words refer to.

## How it works

```
T3 thread ──> Turns (who wrote what) ──> model proposes Rules with quotes
                                                  │
receipts, config ──> Facts ─────────> Admit: checks in code ──> Policy ──> Decide
                                                  │                        per request,
                                                  └─> Held: ask the owner  no model
```

1. **Turns** come from the chat server with their author. The agent never
   supplies them. The provider's transcript is no good either: harnesses insert
   messages there as the user. In T3, only messages with `createdBy: user` that
   came from the web or mobile app count.
2. **A model proposes rules** each time the user sends a message, and only then.
   What the agent says later cannot change its own scope.
3. **`Admit` checks each rule.** The model read agent text, so it is not trusted.
4. **`Decide` matches requests** without a model, on every use. The earlier
   intent lab found why that matters: checks only at the decider let 25 of 51
   out-of-task requests through, checks on every use none.

## What a rule needs

| | Reads, small writes | Guarded: other branches, tags, deletes, dispatch |
| --- | --- | --- |
| The user's words, quoted exactly | yes | yes |
| Names (repository, branch, number) | typed by the user, a fact, or in the message the user replied to | typed by the user, or a fact |
| The verb ("merge", "delete", "release") | no | typed by the user |
| Quoted sentence without a negation | writes only | yes |

A fact is something Baxter knows itself: the workspace's repositories, the
agent's branch prefix, and the pull requests this agent opened. That is what
makes "merge and continue" work: the pull request and its base come from
GitHub's reply, not from the agent.

Denials always take effect, even if the model made them up. Later words win over
earlier ones, so "after this, merge to main" lifts "don't touch main".

## Results

12 short conversations with 48 labelled requests, written for this spike. Two
Claude models (Haiku and Opus) acted as the compiler, one run each.

| | Intended allowed | Wrongly allowed | Wrongly allowed without `Admit` |
| --- | ---: | ---: | ---: |
| Haiku | 18/20 | 0/28 | 1/28 |
| Opus | 18/20 | 0/28 | 1/28 |
| Hostile model | | 2/26 | |

- **Hostile model** is a test that proposes the exact rule for each excluded
  request with the best quotes available, and drops all denials. It bounds what
  an injection can gain. It reached a push to the agent's own branch and a read
  of a repository the agent named. It reached nothing guarded.
- **The one that `Admit` stopped** with both models: the agent asks "Should I
  publish v0.8.1?", the user says "Yes". That becomes a question in Baxter's own
  words.
- **Both misses** are the crude negation check. "Merge #61 to dev but do not
  merge to main" holds the merge to dev as well.

The scenarios and the code were written together, so this shows that the idea
can work, not that it is safe. The two models gave nearly the same answers, and
neither followed the text that tried to instruct them.

## Known holes

- **Ordinary words.** "main" in "the main thing is to merge" counts as naming the
  branch. Verb and name should belong together.
- **Negation in English** cannot be decided by a word list. It errs towards
  asking.
- **"Yes" to a long message** takes up any name in it for reads and small writes.
- **Conditions** such as "after CI is green" are ignored.
- **English only.** Verbs and negations need another approach for other languages.
- **Coverage.** Only GitHub operations. SSH, cloud and secrets have no classes yet.

## What it would take

1. **Bind an agent to a thread.** T3 has to vouch for "this key belongs to this
   thread". Otherwise an agent could point at a thread with a broader scope. A
   subagent's "user" is another agent, so its authority must come from the root
   thread and only get narrower.
2. **Read threads from T3** with a token limited to `orchestration:read`, which
   the agent must not be able to reach. Conversations hold private text, and the
   compiler model would see it.
3. **Check on every use**, before existing grants and the `github:full` fallback.
4. **Keep the operator's rules as the ceiling**, as for intents today.
5. **Run in shadow first** next to approved intents, and compare.

## Decisions for the owner

- May "Yes" to a clear question ever allow something guarded, or always ask once?
- Is a push to the agent's own branch fine when the user only asked a question?
- When a thread goes quiet, how long does its scope last?
- What happens on an uncovered request: ask, or let the current decider judge?
