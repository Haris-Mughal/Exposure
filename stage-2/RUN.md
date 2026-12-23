# Exposure Stage 2 - build and run

Build the image from this folder (`result/stage-2`):

```sh
docker build -t exposure-stage-2 .
```

Start the service (state is kept in `/data` inside the container):

```sh
docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
```

Check health:

```sh
curl -i http://127.0.0.1:8080/health
```

Expected: `200` with body `{"status":"ok"}`.

The operations dashboard is served anonymously from the same image:

```sh
curl -i http://127.0.0.1:8080/dashboard
```

Expected: `200` with `Content-Type: text/html; charset=utf-8`.

Restarting (including a hard kill) keeps all accepted state - including yanks,
freezes and completed idempotent responses - because every response is
committed to the SQLite event log in `DATA_DIR` (`/data`) before it is sent:

```sh
docker restart --signal KILL exposure-stage-2
```
