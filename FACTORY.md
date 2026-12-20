# Factory design

## Seats

| Seat | Harness | Model | Owns |
|---|---|---|---|
| lead (mikech76/lead) | OpenCode | opencode-go/deepseek-v4.1-flash (effort high) | intake of the stage spec, numbered plan, dispatch with the complete task pasted, integration, final report |
| builder (mikech76/builder) | OpenCode | opencode-go/deepseek-v4.1-flash (effort high) | implementation: code, local checks, small commits, handoff with the full committed revision |
| checker (mikech76/checker) | OpenCode | opencode/subq-savant-1.4-free (effort high) | independent verification: re-reads the requirements, runs the checks itself, ACCEPTED or REJECTED with reasons |

The mandates in `mandates/` describe only how each seat works - nothing about the track.

The table lists the final configuration. Seats changed models during the run (see
`What failed and what changed`); `room.json` keeps the full per-seat history.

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
  (05:57 UTC) to the stage 4 ACCEPTED verdict (15:40 UTC) on 18 December 2026;
  10 h 6 min from the owner's initial post (05:35 UTC).
- Stage 1 accepted at 08:08 UTC (2 h 11 min); stage 2 at 09:40 UTC (1 h 31 min later);
  stage 3 at 11:00 UTC (1 h 21 min later); stage 4 at 15:40 UTC (4 h 40 min later).
  The time includes a stalled first lead seat and a model quota outage.
- Models: lead and builder opencode-go/deepseek-v4.1-flash (list price $0.15 per
  million input tokens, $0.60 per million output tokens), checker
  opencode/subq-savant-1.4-free (free tier); all effort high.
- Token usage (`usage.json` is empty: every seat runs OpenCode, and `harness usage`
  reads only Claude Code and Codex session logs; `band usage` recorded no
  agent-session UUIDs for these seats). Measured from the local OpenCode session
  database for the 66 sessions in the result repository between 05:30 and 15:46 UTC
  on 18 December (the cost column is 0 for the free models):
  - input excluding cached context: 3.0M tokens; cached context reads: 114.6M
    (total input 117.6M); output: 0.38M; reasoning: 0.56M.
  - by model: opencode-go/deepseek-v4.1-flash, 28 sessions, 1.7M input +
    82.1M cache read; opencode/deepseek-v4.1-flash-free, 13 sessions, 0.73M +
    18.6M; opencode/subq-savant-1.4-free, 16 sessions, 0.55M + 13.9M; plus
    1 session on opencode-go/beam-free and 8 restart sessions with zero tokens
    (muse-ember-1.1-free, big-pickle, no model) - 66 in total.
  - most of the input is cache reads because each seat resends the conversation
    context on every step.
  - what it would cost at list prices if all of it were billed: about $2.4 at
    DeepSeek prices ($0.15/M input, $0.60/M output, cached input cheaper), about
    $16 for a $1/$5 model, about $49 for a $3/$15 model - for 9 h 43 min of
    wall-clock work.
- The complete room log (7665 messages) is in `room.json`.

## Scope of the submitted run and the room log

- The submitted run is the three-seat factory's four-stage run on 18 December 2026
  in the result repository: from the owner's initial post (05:35 UTC) to the
  stage-4 ACCEPTED verdict at 15:40 UTC (commit `a449265`).
- `room.json` is the complete, unchanged room export from the BAND console, as the
  participant guide requires. Later experiments ran in the same room, so the export
  also contains them; they happened after the submitted run was accepted and are
  not part of it (see the follow-up section in `README.md`).
- A11 (19 December) was a deliberately solo experiment in
  `experiments/runs/A11-solo/repo`, without builder or checker seats. Lead-only
  code edits visible in that segment belong to that experiment, not to the
  three-seat run.
- The builder read the published sample tests as API reference. The tests and the
  harness were not modified, and a literal-overlap check between the sample tests
  and `stage-4/app.py` finds no fixture-specific constants - the shared strings are
  API field names and UI labels. The checker wrote its 78 probes from the spec text.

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
