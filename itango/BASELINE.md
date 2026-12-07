# iTango fork of Tinode — baseline

Branch: `itango/postgres-only`. Upstream: `tinode/chat` master `fd8801cd` (API 0.25).

## What changed versus upstream

- **PostgreSQL only.** The MySQL, MongoDB and RethinkDB adapters, their tests,
  compose files and config blocks are gone. `server/db/postgres/schema.sql` now
  holds the reference schema (it used to live in `server/db/mysql/`).
- `docker/docker-compose/itango.dev.yml`: development database on `localhost:55432`.
- `itango/tinode.dev.conf`: development server config (PostgreSQL on 55432, group
  cap 2000 for load tests, **email verification disabled**). Not for production.
- `loadtest/wsload`: a small WebSocket load generator and smoke test.

## Running locally

```sh
docker compose -f docker/docker-compose/itango.dev.yml up -d
go build -tags postgres -o /tmp/tinode ./server
go build -tags postgres -o /tmp/tinode-db ./tinode-db
/tmp/tinode-db -config=itango/tinode.dev.conf            # first run only
cd server && /tmp/tinode -config=../itango/tinode.dev.conf -static_data=../itango/static
```

The server must be started from `server/`: it loads the email templates from
`templ/` relative to the working directory.

- Client endpoint: `ws://localhost:6060/v0/channels?apikey=KEY` (the API is served
  from the root path, there is no `/v0` prefix in the base URL).
- Secrets in `{acc}` / `{login}` are **base64** (they decode into `[]byte`).
- The request `id` is a field of the client message (`{"acc":{"id":"2",…}}`),
  not of the enclosing frame.
- Expvar: `http://localhost:6060/debug/vars`.
- The default API key of upstream development setups works with the default
  `api_key_salt`; generate your own with `keygen/` for anything real.

## Load test

```sh
go build -o /tmp/wsload ./loadtest/wsload
/tmp/wsload -apikey KEY -setup -count 2000 -out /tmp/u.tsv     # users + one group
/tmp/wsload -apikey KEY -in /tmp/u.tsv -n 2000 -msgs 20 -ramp 15 -mode p2p
/tmp/wsload -apikey KEY -in /tmp/u.tsv -n 300 -msgs 5 -mode group
/tmp/wsload -apikey KEY -in /tmp/u.tsv -n 2000 -mode me -hold 20
```

Every session connects, sends `{hi}`, logs in, subscribes to `me`, attaches to
the target topic, then publishes and waits for its own `{data}` echo. `-debug`
prints the raw frames of the first two sessions.

## Baseline numbers (2026-12-07, unmodified Tinode logic)

Environment: **not a server**. Apple M4 Max, 16 cores, 128 GB, macOS; the
server (Go, 16 processes), PostgreSQL 17 in Docker and the load generator all
ran on the same machine. Numbers are for relative comparison only.

| Scenario | Result |
|----------|--------|
| Setup: create 2000 accounts + add them to a group | 8.6 s, 20 parallel connections |
| 1:1, 200 sessions × 100 messages, no pause | 20 000 msgs, **1 532 msg/s**, p50 67 ms, p99 210 ms |
| 1:1, 500 sessions × 100 messages, no pause | 50 000 msgs, **1 369 msg/s**, p50 291 ms, p99 758 ms |
| 1:1, 2000 sessions × 20 messages | 40 000 msgs, **1 720 msg/s**, p50 436 ms, p99 991 ms |
| Group (2000 members), 300 sessions × 5 messages | 1 500 msgs, 144 msg/s published, p50 8 ms, p99 71 ms |
| 2000 connections, logged in, held 20 s | all connected; server RSS 267 MB, Go `Alloc` 36 MB, `HeapInuse` 101 MB |

Reading:

- **Throughput is flat at roughly 1 400–1 700 messages per second whatever the
  number of sessions**, while latency grows with concurrency. That points at a
  server-side bottleneck, most likely PostgreSQL: every publish runs a
  transaction, and a 1:1 publish also updates the offline peer's unread
  counters. This was **not** profiled; confirm before optimising.
- **Fan-out is cheap**: 144 msg/s into a 2000-member group is about 290 000
  deliveries per second with single-digit median latency.
- **Connections are cheap**: 2000 logged-in sessions cost well under 300 MB.
- For comparison, upstream reports 50 000 concurrent sessions and 1 500
  sessions in one group on a 4 vCPU / 16 GB AWS instance with MySQL. That test
  only connected and published slowly; it did not measure throughput.
