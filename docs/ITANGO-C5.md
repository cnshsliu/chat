# C5: personal data encrypted at rest

Design note for the encryption of searchable personal data (plan item C5).
What it is, where each field is sealed, and what is deliberately left in
plaintext. How to run it: `itango/BASELINE.md`, section "Encryption at rest of
personal data".

## What is sealed

With an `encryption` block (or `TINODE_MASTER_KEY`), the same key ring that
seals message content also seals:

| Column | Content | Construction |
|---|---|---|
| `auth.uname` | `<scheme>:<login>` | deterministic |
| `credentials.value` | email, phone | deterministic |
| `credentials.synthetic` | `method:<value>` or `<userid>:method:<value>` | composed from the sealed value |
| `usertags.tag`, `users.tags` | tags in a personal namespace | deterministic |
| `topictags.tag`, `topics.tags` | tags in a personal namespace | deterministic |
| `users.public`, `topics.public` | profile (`fn`, photo) | the message envelope (random nonce) |

A **personal tag** is one whose namespace is listed in `tag_namespaces`
(default `alias`, `basic`, `email`, `tel`). Other tags (`city:sf`, promotion
tags, bare words) stay plaintext: they are search terms, not personal data.

## Deterministic construction

Message content is never looked up, so it gets a random nonce per row.
Logins, credential values and tags are looked up by equality and carry
unique indexes, so the same value must seal to the same string:

- the key of a column is `HMAC-SHA256(master key, "itango-pii/v1/key" ‖ column)`;
- the nonce is `HMAC-SHA256(column key, "itango-pii/v1/iv" ‖ value)[:12]`;
- the value is sealed with AES-256-GCM under the column key, with the column
  name as associated data.

Consequences: equal values give equal ciphertexts in one column (that is the
point), different columns give different ciphertexts for one value, a
ciphertext moved to another column does not open. An attacker who holds the
database sees which rows share a login, email or tag, as with a hash, and
nothing else. The usual SIV caveat applies: a low-entropy value can be
confirmed by guessing it, because the construction is deterministic.

Stored form: `enc1:<key id>:<base64url(nonce ‖ ciphertext ‖ tag)>`, about
100 characters for a login, 140 for an email. The columns were widened from
`VARCHAR(32/96/128/192)` to `TEXT` (schema version 118).

## Where it happens

Message content is sealed in the store layer because no SQL touches it. The
values here meet SQL in equality tests (`WHERE uname = ?`, `IN (?)`), in
`CONCAT` and in unique indexes, so the adapter does it, at the query
boundary. `server/db/postgres/pii.go` lists the helpers; with encryption off
each returns its argument and the queries are upstream's.

| Store call | Adapter | Sealed on write | Opened on read |
|---|---|---|---|
| `Users.AddAuthRecord`, `UpdateAuthRecord` | `AuthAddRecord`, `AuthUpdRecord` | `uname` | |
| `Users.GetAuthRecord` | `AuthGetRecord` | | `uname` |
| `Users.GetAuthUniqueRecord` | `AuthGetUniqueRecord` | | lookup tries every stored form |
| `Users.Create`, `Update` | `UserCreate`, `UserUpdate` | `public`, `tags` | |
| `Users.Get`, `GetAll` | `UserGet`, `UserGetAll` | | `public`, `tags` |
| `Users.UpdateTags` | `UserUpdateTags` | `usertags`, `users.tags` | returned list |
| `Users.GetByCred` | `UserGetByCred` | | lookup by `synthetic` |
| `Users.UpsertCred` | `CredUpsert` | `value`, `synthetic` | |
| `Users.ConfirmCred` | `CredConfirm` | `synthetic := method:'+'value` (already sealed) | |
| `Users.DelCred` | `CredDel` | lookup by `value` | |
| `Users.GetActiveCred`, `GetAllCreds` | `CredGetActive`, `CredGetAll` | | `value` |
| `Users.FindSubs`, `FindOne` | `Find`, `FindOne` | lookup by `tag` | `public`, matched tags |
| `Topics.Create`, `Update` | `TopicCreate`, `TopicUpdate` | `public`, `tags` | |
| `Topics.Get` | `TopicGet` | | `public`, `tags` |
| `Topics.GetUsers`, `GetSubs`, `Users.GetTopics` | `UsersForTopic`, `SubsForUser` | | `public` denormalized into the subscription |

"Lookup tries every stored form": a value may be stored sealed with the active
key, sealed with a retired key, or in plaintext (a row written before
encryption was enabled). `FieldForms` returns those forms in that order and
the query uses `IN (…)` over them. So a login written yesterday in plaintext
still works this morning.

## Rows written before encryption was enabled

They are read as they are and sealed the next time that row is written (the
tag reset, a profile update, a login change). Rows that are never written
again are converted by `tinode-db -encrypt-pii` (server stopped): it reads
and rewrites every row of the six tables, one transaction per table, and
reports how many rows it sealed.

Until that is done, two rows can hold one value in different forms: a
plaintext login and the same login registered later (sealed) do not collide
on the unique index. Lookups report the sealed row first. The conversion
stops with an error naming the table when two rows would become the same
value; delete one by hand and run again.

## Key rotation

Each stored value carries its key id. Rotation: add the new key, make it
active, keep the old one; old rows open, lookups try both keys, new rows
carry the new id. Run `tinode-db -encrypt-pii` to move the old rows to the
new key, then remove the old one. **Removing a key before that makes its rows
unreadable**: the login is not found, the profile fails to load, the search
finds nothing, the credential is not returned. This is the same contract as
for message content.

## What is deliberately not sealed

- `users.trusted`, `topics.trusted`: written by the authentication plugins
  (OIDC claims, roles), read by the server, not personal data the user gave.
- `subscriptions.*` (`private`, `aux`): the member's own note on a contact
  and the member data visible in the topic; local to the user's account.
- `credentials.method`, `resp`, `retries`, `done`; the `scheme` column of
  `auth`; the `userid` prefix of an unvalidated `synthetic` (a user id).
- Message `head`, sender, timestamps, sequence ids, devices, file metadata.
- Tags outside `tag_namespaces`.
- `users.public` / `topics.public` are sealed with the message envelope, which
  is not deterministic: the database cannot search inside a profile, and the
  server never does.

## Limits

- **Tags in a personal namespace cannot be prefix-matched** any more: the
  promotion matcher (`POSITION(promoPrefix IN tag) = 1`) sees a ciphertext.
  Keep promotion tags out of `tag_namespaces`.
- **A sealed value with encryption switched off** is returned as stored; the
  server splits `auth.uname` on `:` and gets the key id instead of a login,
  so nobody can log in until a key ring is configured again. Put the key ring
  back; do not "fix" the rows.
- **`CredConfirm` and `CredFail`** update `done`/`retries`/`synthetic` without
  touching `value`: a plaintext credential confirmed after encryption was
  enabled keeps a plaintext value and a plaintext `synthetic` until
  `-encrypt-pii` runs. Lookups still find it (the plaintext form is tried).
- **Lengths and equality leak**: the length of a sealed value and the equality
  of two values in one column are visible in the database (see above).
- **`topics.tags` and `users.tags`** (the JSON arrays) hold the sealed forms;
  anything that reads them outside the adapter must open them with
  `store.RestoreTags`.
- **Upstream bug fixed on the way**: `UserUpdate`/`TopicUpdate` expanded a
  `Tags` slice with several entries into an SQL list and failed; the update
  now binds the slice as one argument (`server/db/postgres/adapter.go`).

## Tests

- `server/store/encrypt_pii_test.go`: round trip, determinism, field binding,
  plaintext passthrough, rotation, removed key, damaged values, tags, tag
  forms, profiles, config validation, re-encryption.
- `server/db/postgres/tests/zz_pii_test.go` (PostgreSQL required), through the
  store layer with encryption off and on: create, read, search, update, delete
  of users, logins, credentials, tags and topics; legacy plaintext rows; key
  rotation; the schema upgrade 117 → 118.
- `go test ./server/... -count=1` and
  `go test -tags postgres ./server/db/postgres/tests/ -count=1` are green.
