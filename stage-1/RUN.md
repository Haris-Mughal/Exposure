# Exposure Stage 1 — build and run

Build the image from this folder (`result/stage-1`):

```sh
docker build -t exposure-stage-1 .
```

Start the service (state is kept in `/data` inside the container):

```sh
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check health:

```sh
curl -i http://127.0.0.1:8080/health
```

Expected: `200` with body `{"status":"ok"}`.

Restarting (including a hard kill) keeps all accepted state because every
response is committed to the SQLite event log in `DATA_DIR` (`/data`) before it
is sent:

```sh
docker restart --signal KILL exposure-stage-1
```
