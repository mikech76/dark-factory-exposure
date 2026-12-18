# Exposure — stage 4

The service is a single Python 3.12 program (`app.py`) using only the standard
library. It keeps its journal in `EXPOSURE_STATE_DIR` (default `/data`) so state
survives a container restart, including an abrupt kill.

Stage 4 builds on stages 1, 2 and 3 and adds advisory amendments and
withdrawals, exploit flags of earlier `since` days, late scans and the
`known` reads, accepted risk through `/acceptances`, and import of stage-1,
stage-2 and stage-3 export documents. Historical exposures are worked out
moment by moment from scans and advisory revisions, so a late scan or an
amendment rewrites the days it covers.

## Build

From the result repository root (`result/`):

```sh
docker build -t exposure-stage-4 ./stage-4
```

## Run

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

The service listens on `0.0.0.0:$PORT` (default `8080`). Keep the container's
`/data` directory (same container restart, or mount a volume there) to retain
state across restarts:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-4
```

`GET http://127.0.0.1:8080/health` answers `200` once the service is ready, and
`GET http://127.0.0.1:8080/dashboard` serves the operations dashboard page.
