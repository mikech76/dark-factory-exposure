# Starfield x BAND: Dark Factory submission

Track: **Exposure** (backend tracking deployments, advisories, exposures and daily patch plans).

Team: Michael Chechin (mikech76) with a three-seat Band factory.

## How to read this repository

- `mandates/` - one mandate per seat: what the seat owns and how it hands work off.
- `stage-1/` ... `stage-4/` - the Exposure service as the factory built it, one complete
  service per stage (Dockerfile, RUN.md, source). Each stage folder is the service at
  that stage, not a later one.
- `room.json` - the full Band room log of the submitted run.
- `usage.json` - token usage of the seats.
- `FACTORY.md` - how the factory is set up, what worked, what failed, and what it cost.

## Running a stage

See the `RUN.md` inside each stage folder. Every service is a single container:

    docker build -t exposure-sN stage-N
    docker run -e PORT=8080 -p 8080:8080 exposure-sN

## Checking a stage with the harness

    python -m harness run --track exposure --repo <this repo> --stage N --out <new dir>

## Follow-up work

After stage 4 was accepted at `a449265`, the same factory was run in separate
worktrees to compare process variants (test-first brief, minimal brief, skills
pack, dictionary-first, combined). Those runs did not change `stage-1/` to
`stage-4/`; the accepted stage 4 remains `a449265` and the stage folders are
byte-identical to their acceptance revisions.
