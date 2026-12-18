# Exposure — stage 1

The service is a single Python 3.12 program (`app.py`) using only the standard
library. It keeps its journal in `EXPOSURE_STATE_DIR` (default `/data`) so state
survives a container restart, including an abrupt kill.

## Build

From the result repository root (`result/`):

```sh
docker build -t exposure-stage-1 ./stage-1
```

## Run

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

The service listens on `0.0.0.0:$PORT` (default `8080`). Keep the container's
`/data` directory (same container restart, or mount a volume there) to retain
state across restarts:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-1
```

`GET http://127.0.0.1:8080/health` answers `200` once the service is ready.
