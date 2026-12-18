# Exposure — stage 2

The service is a single Python 3.12 program (`app.py`) using only the standard
library. It keeps its journal in `EXPOSURE_STATE_DIR` (default `/data`) so state
survives a container restart, including an abrupt kill.

Stage 2 adds the four ecosystems (`plain`, `wren`, `heron`, `crane`) with their
own version orders, shared plan slots, `POST /yanks`, `POST /freezes`, import of
stage-1 export documents, and the unauthenticated `GET /dashboard` page.

## Build

From the result repository root (`result/`):

```sh
docker build -t exposure-stage-2 ./stage-2
```

## Run

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

The service listens on `0.0.0.0:$PORT` (default `8080`). Keep the container's
`/data` directory (same container restart, or mount a volume there) to retain
state across restarts:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-2
```

`GET http://127.0.0.1:8080/health` answers `200` once the service is ready, and
`GET http://127.0.0.1:8080/dashboard` serves the operations dashboard page.
