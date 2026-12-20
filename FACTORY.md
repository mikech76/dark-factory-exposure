# Factory design

## Seats

| Seat | Harness | Model | Owns |
|---|---|---|---|
| lead (mikech76/lead) | OpenCode | opencode-go/deepseek-v4.1-flash (effort high) | intake of the stage spec, numbered plan, dispatch with the complete task pasted, integration, final report |
| builder (mikech76/builder) | OpenCode | opencode-go/deepseek-v4.1-flash (effort high) | implementation: code, local checks, small commits, handoff with the full committed revision |
| checker (mikech76/checker) | OpenCode | opencode/subq-savant-1.4-free (effort high) | independent verification: re-reads the requirements, runs the checks itself, ACCEPTED or REJECTED with reasons |

The mandates in `mandates/` describe only how each seat works - nothing about the track.

## Workflow

1. The human pastes the stage spec into the room (the only human input per stage).
2. lead reads the spec, posts a numbered plan with acceptance criteria, and dispatches
   each item to its owner, pasting the complete task.
3. builder implements, commits, and hands off with files, commands and the revision hash.
4. checker verifies the committed revision independently and answers ACCEPTED or REJECTED.
5. lead routes rejections back to builder and integrates when checker accepts.

## Design choices and why

- Three seats is the smallest roster that still allows an independent check: the
  builder never marks its own work as accepted.
- One shared result repository; every seat commits into it, so the Git history shows
  who did what.
- The checker is a different model from the builder so the review is not the same
  blind spots twice.

## What failed and what changed

- The first lead seat ran on opencode/subq-savant-1.4-free, whose ACP turn stalled in
  the Band runtime. The seat was switched to opencode-go/deepseek-v4.1-flash, which
  runs normally. The checker seat runs on opencode/subq-savant-1.4-free.
- A model quota outage stopped the seats once; after the quota was lifted the seats
  continued on opencode-go/deepseek-v4.1-flash. The final seat configuration is the
  one in the table above and in `mandates/`.

## Measured costs and time

- Wall-clock time of the submitted run: 9 h 43 min, from the first seat message
  (05:57 UTC) to the stage 4 ACCEPTED verdict (15:40 UTC) on 18 December 2026.
- Stage 1 accepted at 08:08 UTC (2 h 11 min); stage 2 at 09:40 UTC (1 h 31 min later);
  stage 3 at 11:00 UTC (1 h 21 min later); stage 4 at 15:40 UTC (4 h 40 min later).
  The time includes a stalled first lead seat and a model quota outage.
- Models: lead and builder opencode-go/deepseek-v4.1-flash (list price $0.15 per
  million input tokens, $0.60 per million output tokens), checker
  opencode/subq-savant-1.4-free (free tier); all effort high.
- Token usage: see `usage.json`. It is empty: every seat runs OpenCode, and
  `harness usage` reads only Claude Code and Codex session logs; `band usage`
  recorded no agent-session UUIDs for these seats. The models are listed above and
  the complete room log (7665 messages) is in `room.json`.

## How the factory catches bad results

- The checker never accepts the builder's working tree: it re-runs the harness
  itself on a byte-exact `git archive` of the committed revision.
- It writes its own black-box probes from the spec text rather than from the
  samples: 78 probes on stage 4, all passing at `a449265`, plus SIGKILL restart
  durability (9/9), v4 export/import round-trips, stage-3 to stage-4 upgrade
  continuation, and a 100-deployment x 60-day world audit (9091 requests, slowest
  0.047 s).
- The lead integrates only after an ACCEPTED verdict; the next stage starts only
  then.
- Caught in this run: a stray `__pycache__/app.cpython-312.pyc` in the stage-2
  commit (removed in follow-up `1f18071`, history not rewritten), and a
  working-tree harness report that was not proof of the committed revision (the
  checker re-ran the harness on the clean archive).
- In a later dictionary-first run of the same factory, the entity dictionary
  caught a wrong import-floor assumption (D28): the lead ruled spec-wins,
  recorded Erratum E1, and the implementation was fixed in `cec5263`.
