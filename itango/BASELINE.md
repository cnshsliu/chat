# iTango fork of Tinode — baseline

Branch: `itango/delete-on-receipt` (on top of `itango/postgres-only`). Upstream: `tinode/chat` master `fd8801cd` (API 0.25).

## What changed versus upstream

### Delete-on-receipt (branch `itango/delete-on-receipt`)

Once every active member of a topic has acknowledged storing a message
(`{note recv}`, `recvseqid`), the server physically deletes it. Recipients keep
their local copies, so this is silent: no `dellog` entry, no `{pres del}`.

- `server/recv_offline.go`: acknowledgements for topics that are **not loaded**
  are no longer dropped. Upstream unloads a topic a few seconds after its last
  session detaches and discarded every `{note}` to an unloaded topic, so a
  client that fetched missed messages and then acknowledged them lost the ack.
  They are now validated and persisted on the hub goroutine.
- `Session.note`: a `read` note from a session that is not attached is routed
  like `recv` instead of being rejected with 409.
- `Adapter.MessageDeleteDelivered(topic, inactiveSince)`: deletes
  `messages WHERE seqid <= MIN(recvseqid)` over the topic's live subscriptions
  whose user was seen after `inactiveSince` (30 days, a package variable for
  now). `filemsglinks` cascade, so attached files become garbage-collectable.
- The sweep runs after each persisted acknowledgement, at most once per second
  per loaded topic (`Topic.deliveredSwept`).

Rules that follow from the decisions in the PRD:

- **"Received" means any one device of the user** (D8): the sending device
  already holds the message, so the sender's automatic `recvseqid` counts and
  the sender's other devices do not hold anything back.
- A member who has not acknowledged keeps everything after their position.
- A member offline for more than 30 days (`users.lastseen`) no longer holds
  messages back. `lastseen` is written when a session detaches; a user who
  stays online for over 30 days without detaching is treated as inactive by
  this rule.
- Not covered here: time-based expiry (TTL), which is the next step.

Known consequences:

- A client paging history backwards can get a short or empty page while newer
  messages exist; pages are bounded by `seqid`, not by "give me N messages".
  `tinode-js`' behaviour here has not been checked.
- A channel reader's subscription never advances `recvseqid`, so a topic with
  channel readers keeps everything until TTL. Channels are to be disabled.

### Expiry of unacknowledged messages (TTL)

`server/retention.go`. A background sweep, every `sweep_period` seconds
(default 60), physically deletes messages older than a per-kind limit:

| Kind | Topic names | Default |
|------|-------------|---------|
| 1:1 chats and notes to self | `p2p…`, `slf…` | 180 days |
| Groups with at most `large_group_members` members (default 50) | `grp…` | 60 days |
| Larger groups | `grp…` | 30 days |

- Config block `message_retention` in `tinode.conf` (durations in **hours**;
  `0` means default). `inactive_after` also governs delete-on-receipt.
  The expiry sweep itself is off unless `enabled` is true; the development
  config enables it.
- Group size comes from `topics.subcnt`, which Tinode refreshes when a topic
  is unloaded, so a group is classified by its size as of its last unload.
- Silent like the other sweep: no `dellog`, no `{pres del}`. The topic's
  `seqid` counter is untouched.
- Every cluster node runs the sweep with a jittered tick; the DELETEs are
  idempotent.
- Each pass is one DELETE per kind joining `messages` to `topics`. There is
  no index on `messages.createdat`, so a pass scans the table; that is fine
  while the table only holds unacknowledged messages.
- `-debug_retention` logs every pass, including empty ones.
- **Time zones**: the columns are `TIMESTAMP` without zone holding UTC
  wall-clock time. The adapter converts its time arguments with `.UTC()`;
  without that, a caller in a non-UTC zone was off by its offset, and the
  sweep deleted nothing (found in the end-to-end run, not by the tests,
  because the tests inserted times through the same encoding).
- `itango/tinode.ttltest.conf` is a throwaway config (1:1 1 h, groups 2/3 h,
  sweep every 5 s) used once to watch the sweep remove old load-test data; it
  is not tracked by git.

Tests: `TestRetention*` and `TestSweepExpiredMessages*` in
`server/retention_test.go`; `TestMessageDeleteOlderThan` in
`server/db/postgres/tests`.

A compiled server binary (`server/server`, 67 MB) was committed by mistake in
an earlier commit; the branch history was rewritten to drop it and `.gitignore`
now lists the binaries.

### Encryption at rest of message content (branch `itango/encryption-at-rest`)

`server/store/encrypt.go`. Message content is sealed with AES-256-GCM in the
store layer, right before `MessageSave` and right after `MessageGetAll`, so
no adapter and no SQL knows about it.

- **Envelope**: a fresh random data key per message seals the JSON of the
  content; the data key is itself sealed with the active master key. The
  stored `content` column becomes
  `{"itango.enc":1,"ver":1,"kid":"…","dek":"…","n":"…","ct":"…"}`. Same
  content encrypted twice gives different rows. About 250 bytes of overhead
  per message.
- **Key ring**: config block `"encryption": {"active_key": "k2", "keys":
  {"k1": "<base64 32 bytes>", "k2": "…"}}`. Every message carries the id of
  the key it was sealed with. **Rotation** = add the new key, make it active,
  keep the old one until the rows sealed with it are gone (at most the longest
  retention, 180 days). Removing a key makes its rows unreadable. A key in the
  environment variable `TINODE_MASTER_KEY` is used when the block is absent
  (key id `env`); keys in the config win over it.
- **Off by default**: with no block and no variable, nothing is encrypted
  (upstream behaviour) and a warning is logged. Rows written before
  encryption was enabled stay plaintext and are read as they are.
- **Wrong key**: `restoreContent` fails, the request for history is aborted
  with a warning in the log. The client is not told: upstream's
  `replyGetData` only logs database errors and sends no `{ctrl}`, so the
  client waits until its own timeout. Not changed here.
- **What is not encrypted**: the message `head` (server reads `mime`,
  `webrtc`, `replace` from it), sender, timestamps, seq ids, subscriptions,
  credentials, profile fields. The development config has a public key
  (`dev1`); generate a real one with `openssl rand -base64 32`.
- **`tinode-db`** understands the same `encryption` block. With a block it
  seals the sample data it loads; without one the sample data stays
  plaintext, which the server reads anyway.
- **Push**: `push_include_content` (default `false`) removes the message text
  from push notifications. They still carry topic, sender, time and seq, so
  the client shows "new message" and fetches the text itself.

Tests: `server/store/encrypt_test.go` (round trip of text, Drafty and arrays;
non-determinism; legacy rows; key rotation; retired key; wrong key; tampered
ciphertext; bad configs; environment key), `server/push_content_test.go`.

End to end against the development database: the five delivery checks pass;
rows written afterwards are envelopes with no plaintext inside; the 100
plaintext rows of an old chat are still returned with their text; after
rotating the active key old rows still open and new rows carry the new key id.

### Encryption at rest of personal data (branch `itango/pii-encryption`)

`server/store/encrypt_pii.go` and `server/db/postgres/pii.go`. Design note:
[docs/ITANGO-C5.md](../docs/ITANGO-C5.md). With the same `encryption` block
as message content:

- **Sealed**: `auth.uname`, `credentials.value` (and `synthetic`, composed
  from it), the tags in a personal namespace (`alias`, `basic`, `email`,
  `tel`; configurable with `tag_namespaces`) in `usertags`/`topictags` and in
  the `users.tags`/`topics.tags` arrays, and the profiles `users.public` /
  `topics.public` (message envelope).
- **Deterministic**: equal values must still match, so the nonce of a login,
  credential or tag is derived from the column key and the value; each column
  has its own key and is bound as associated data. Stored as
  `enc1:<key id>:<base64url>`. Not sealed: `trusted`, subscription data,
  other tags, message `head` and metadata.
- **Where**: in the PostgreSQL adapter, where these values meet SQL. With no
  block every helper returns its argument (upstream behaviour).
- **Legacy rows**: plaintext rows are read as they are, found by lookups
  (every stored form is tried) and sealed the next time the row is written.
  `tinode-db -config=… -encrypt-pii` converts them all at once (server
  stopped; one transaction per table; run it right after enabling encryption,
  before users change tags).
- **Rotation**: add the new key, make it active, keep the old one, run
  `-encrypt-pii`, then remove the old one. A key removed too early makes its
  rows unreadable (login not found, profile fails, search finds nothing).
- **Schema 118**: the five columns are `TEXT` now (`tinode-db -upgrade`).
- **Limits**: personal tags cannot be prefix-matched; with encryption
  switched off after it was on, sealed logins do not work until the key ring
  is back. Details in the design note.

Tests: `server/store/encrypt_pii_test.go`,
`server/db/postgres/tests/zz_pii_test.go` (store layer, encryption off and
on; legacy rows; rotation; upgrade 117 → 118).

End to end against the development database: upgraded 117 → 118; with the
2000 load accounts still in plaintext, delivery, member-aux and external
login checks pass and the old accounts log in; a new account is stored as
`enc1:dev1:…`; after the server is stopped, `-encrypt-pii` rewrites 6041 rows
(auth 2015, usertags 2000, users 2015, topics 11) and a second run rewrites
none; with the server back, every check and every login passes again.

### Product items (branch `itango/product-d`)

**External login: `oidc` authentication scheme** (`server/auth/oidc`).

- The client presents an ID token of an external OpenID Connect provider as
  the secret: `{acc user="new" scheme="oidc" secret=<token> login=true …}` the
  first time, `{login scheme="oidc" secret=<token>}` afterwards. The secret is
  base64 like every secret in the JSON protocol.
- The signature is verified offline against the provider's JWKS (RS256 and
  ES256; cached for `jwks_cache` seconds, fetched again on an unknown key id),
  then issuer, audience, `exp`, `nbf`, `iat` (with `clock_skew`).
- The account is bound to the provider's (issuer, subject) pair, stored as
  the unique login of an ordinary auth record (a digest, because the login
  column holds 32 characters). A valid token of a subject that never signed up
  is refused; signing up and logging in are two steps.
- Config `auth_config.oidc`: `issuer`, `audience` (required), `jwks_url`,
  `algorithms`, `clock_skew`, `jwks_cache`. Session tokens for later logins
  still come from the `token` scheme.
- Not taken from the token: name, email, picture. The client sends the
  profile it wants in `desc.public` when it creates the account.
- `tinode-db -config=itango/tinode-db.dev.conf -upgrade` is needed once: the
  schema is at version 117 now.

**Member data visible in the topic: `sub.aux`** (`subscriptions.aux JSON`).

- `{set topic=X sub:{aux:<json|null>}}` by a member for themselves; every
  member gets it in `{get what="sub"}` as `aux` of the member entry; the
  others are told with `{pres what="upd"}`. Limit 2048 bytes. Works from a
  session that is not attached to the topic.
- This is what the "AI agent is replying for me here" badge is built on.

**Channels** are refused unless `enable_channels` is true (default false).

Checks: `wsload -check-aux` (9 checks, including channels), `wsload -check-oidc
<key.pem>` (10 checks against a miniature provider run by wsload; the
development config points `auth_config.oidc` at it; the key
`itango/test-idp-key.pem` is not tracked).

### Direct media upload (PRD R-M2, design in `itango/MEDIA.md`)

`media.Handler` is unchanged, so a deployment on `fs` proxies uploads exactly as
before. A handler which can offload the upload implements the new optional
`media.DirectUploader`:

- `server/media/media.go`: `DirectUpload` and `DirectUploader` — `UploadLocation`
  reserves a file and returns where to PUT it, `CompleteUpload` reports what the
  storage holds.
- `server/media/s3/s3.go`: both implemented with `PresignPutObject`. The content
  type and the length are signed into the address — measured, not assumed:
  `X-Amz-SignedHeaders = cache-control;content-length;content-type;host` — which is
  what lets `max_size` and the type still be enforced when this server never sees a
  byte, replacing the sniffing the proxying path does at `hdl_files.go:288`.
- `Location` is recorded at reservation time, before any content exists: the garbage
  collector deletes by location, so leaving it empty would abandon the object in the
  bucket forever while the database row was collected.
- `server/hdl_files.go`: `?mode=direct` and `?mode=complete` on the upload endpoint,
  refused with 405 when the handler cannot do it. The size limit is checked on the
  claim and again against the measured length, and an oversized object is deleted.
  Ownership of the reservation is checked: `mode=complete` must not finalize another
  user's file.
- `server/media/s3/s3.go`: the CORS rule written for a new bucket now allows `PUT`
  too. It used to allow only `GET, HEAD`, so any bucket created by this code would
  have blocked a browser from uploading directly.
- Not covered: the gRPC upload path (`LargeFileReceive`), which still proxies.
- The reply to `mode=direct` carries `fid`: the file ID is generated here, so without
  it a client could never call `mode=complete`. Found while writing phase 2.

### Tests

- Unit: `recv_offline_test.go` (offline acknowledgement), `topic_test.go`
  (`TestAckSweep*`), `session_test.go` (routing of `read` notes),
  `hdl_files_direct_test.go` (the two upload modes: refusals, bad requests, the
  address the client gets, ownership, oversize), `media/s3/s3_test.go` (against a
  fake S3: the signed headers, the reservation, the measured size, the bucket CORS).
- Adapter: `TestMessageDeleteDelivered` in `db/postgres/tests` (needs the
  database from `itango.dev.yml`; `tests/test.conf` now points at 55432 and
  the tests read it from the working directory at init, so `-config` does not
  work): `go test -tags postgres ./server/db/postgres/tests/`.
- End to end: `/tmp/wsload -apikey KEY -in /tmp/u.tsv -check-delivery` runs
  five protocol-only checks (1:1 loaded, 1:1 unloaded, group with a member
  that has not acknowledged, group fully acknowledged). All five fail on the
  previous build and pass on this one.

Performance after the change (same machine, same caveats as below): 1:1 with
`-ack` (every received message acknowledged) reaches 2 521 msg/s at 500
sessions and 2 127 msg/s at 2000 sessions, i.e. no cost of the sweep is
visible. The numbers are higher than the baseline below, most likely because
of machine state, not because of this change.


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

**Production**: `itango/prod/make-config.py` writes the production
configuration of the chat server and the gateway from the development config:
fresh secrets, group cap 500, retention on with the agreed periods, email
confirmation required, CORS limited to the web client's origin, TLS from
Let's Encrypt. See [itango/prod/README.md](prod/README.md). With confirmation
required, a sign-in of an unconfirmed account mails a new code
(`server/session.go`); the web client has the sign-up and the code entry.

**As a login service on the Mac** (2026-12-09): `itango/local/install-mac.sh`
installs the launchd agent `ai.tknet.itango-chat`, which runs
`itango/local/run-chat.sh` at login and restarts it when it dies. The script
builds `server/tinode` from the checkout when the sources are newer, and uses
the development config and database. Log: `~/Library/Logs/itango-chat.log`.
`install-mac.sh status | stop | uninstall`. After pulling new server code run
`install-mac.sh` again to rebuild and restart. It needs Docker Desktop (the
database container); a test that wants port 6060 for its own server must stop
it first (`install-mac.sh stop`).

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
