# Exposure — stage 3

The service is a single Python 3.12 program (`app.py`) using only the standard
library. It keeps its journal in `EXPOSURE_STATE_DIR` (default `/data`) so state
survives a container restart, including an abrupt kill.

Stage 3 builds on stage 1 and stage 2 and adds release `requires`, top-level
packages and exposure `via`, the stage-3 plan rules with requirements carried out
together and multi-upgrade sets, `as_of` reads of exposures, the summary and
deployments, and stage-3 export/import preserving history and import of stage-1
and stage-2 export documents.

## Build

From the result repository root (`result/`):

```sh
docker build -t exposure-stage-3 ./stage-3
```

## Run

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

The service listens on `0.0.0.0:$PORT` (default `8080`). Keep the container's
`/data` directory (same container restart, or mount a volume there) to retain
state across restarts:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-3
```

`GET http://127.0.0.1:8080/health` answers `200` once the service is ready, and
`GET http://127.0.0.1:8080/dashboard` serves the operations dashboard page.
