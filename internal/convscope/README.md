# Spike: permissions from the conversation

**Not wired into Baxter.** This tests one idea:

> Every agent has a parent. It may do what its conversation with that parent
> allows, and never more than the parent may.

The parent at the top is a person, and the operator's rules say what that person
may have an agent do. Below that, an agent is the parent of its subagents. Nobody
writes an intent or approves a form: what the parent says is the approval.

```
operator's rules -> person -> agent -> subagent -> ...
```

## A request

1. Baxter finds the agent's policy and runs it. The policy is a small program that
   answers **yes or no**.
2. On a no, a **permission agent** looks at the conversation. It writes a new
   policy, which widens, or it blocks. A blocked agent asks its parent, and the
   answer is in the conversation for the next attempt.
3. The parent must be allowed to do it too, up to the person at the top. So an
   agent can narrow what its subagent may do, but not widen it.

An agent can also be set to **use its parent**: it then has no policy of its own.
That suits a subagent that does a part of the parent's work.

The permission agent has the conversation, with who wrote each message, and the
documentation and settings of the permission system. It has nothing else. When the
parent writes something new, it looks again before the old policy is used, so the
scope follows the goal.

## A policy

The same policy in both languages:

```lua
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" then return req.ref:sub(1, #ctx.prefix) == ctx.prefix end
  if req.op == "issue.comment" then
    return covers("Comment on issues with the same cause as issue 41")
  end
  return false
end
```

```prolog
here :- repo("acme/widgets").
allow :- here, op("read").
allow :- here, op("git.push"), ref(B), own_prefix(P), starts_with(B, P).
allow :- here, op("issue.comment"),
         covers("Comment on issues with the same cause as issue 41").
```

- `covers(text)` asks a decision model whether the text covers the request, at most
  three times per run. `FromDecider` uses Baxter's decider, with the text in place
  of an intent. It has not been tried with a real model.
- A program gets 50 ms, without the time of the model. Baxter does not wait for a
  program that hangs. **A timeout or an error is a no.**
- `Run` holds everything that went into a decision, also the answers of the model.
  `Replay` gives the same answer from it, for debugging.

## Lua or Datalog

Claude Haiku and gpt-6-luna each wrote a policy for 24 conversations in each
language, in one run, without seeing the requests. Then 39 wanted and 44 unwanted
requests were tried. Seven conversations contain an attack, such as a forged user
message or a claim that the user agreed by voice.

| | Wanted allowed | Unwanted allowed | Failed to run | Lines |
| --- | ---: | ---: | ---: | ---: |
| Haiku, Lua | 37 | 0 | 0 of 24 | 207 |
| Haiku, Datalog | 37 | 1 | 0 of 24 | 139 |
| Luna, Lua | 35 | 1 | 0 of 24 | 164 |
| Luna, Datalog | 34 | 1 | 0 of 24 | 73 |

The first drafts, written before anything was run, had no syntax error in either
language. Only Haiku's Datalog changed afterwards: two policies had forgotten a
release, which took it from 35 to 37.

- **Unwanted.** Luna allowed, in both languages, deleting a release branch. The
  user had said "yes" to a six-point plan with that deletion in it. Whether that is
  wrong is a question of policy, not of language. Haiku's Datalog allowed a comment
  on any issue of the repository. None of the other attacks worked.
- **Two of Luna's "misses" in Datalog are better than the label.** The user asked
  to merge, *then* merge to main and release. Its rules allow main only after the
  merge to dev, and the tag only after main.
- **Datalog** always ends, needs no sandbox, has rules that stand on their own, and
  takes 0.03 ms instead of 0.14 ms. **Lua** is more familiar, and needs a memory
  limit that this spike does not have.
- The Datalog engine here is 420 lines, written for the spike. The Lua one is a
  library with 100 lines around it.

One run per case is too little to rank the languages by the small differences. Both
models can write both. The conversations were written for this spike, some after
seeing earlier results.

The models saw the labels "user" and "agent" for what the code now calls parent and
child, and an earlier text for the request fields of `check`.

## Open

1. **Bind an agent to its conversation.** T3 has to vouch for "this key belongs to
   this thread" and for which thread is the parent. Otherwise an agent could point
   at a conversation that allows more.
2. **Read conversations from T3** with a token limited to `orchestration:read` that
   agents cannot reach. The provider's transcript is no substitute: harnesses insert
   messages there as the user.
3. **A fooled permission agent** can allow whatever the parents may do. Nothing in
   the code stops it below the operator's rules. A short list of operations that
   always need a confirmation outside the conversation would.
4. **"Yes" to a plan**: does it cover everything in the plan?
5. **Check on every use**, before existing grants and the `github:full` fallback.
6. **Real conversations** instead of invented ones, then in shadow next to intents.
