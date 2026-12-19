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

## Measured costs and time

- Wall-clock time per stage: not tracked precisely.
- Token usage: see `usage.json`. It is empty: every seat runs OpenCode, and
  `harness usage` reads only Claude Code and Codex session logs. The seats' models
  are listed in the table above.

## How the factory catches bad results

- The checker runs the harness itself on the committed revision; a failing suite is a
  REJECTED with the failing check named.
- The lead only integrates after an ACCEPTED review.
