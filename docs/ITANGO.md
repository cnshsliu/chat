# iTango changes to the Tinode server and protocol

This fork differs from upstream in the ways listed here. Everything not
mentioned behaves as documented in [API.md](API.md).

## Server behaviour

| Area | Change | Config |
|------|--------|--------|
| Database | PostgreSQL only | `store_config.use_adapter: postgres` |
| Message storage | Messages every active member has acknowledged (`{note recv}`) are deleted from the server right away, silently (no `dellog`, no `{pres del}`). Recipients keep their local copies. | `message_retention.inactive_after` |
| Message storage | Messages nobody acknowledged expire: 1:1 and notes to self after 180 days, groups of at most 50 members after 60 days, larger groups after 30 days. | `message_retention` (`enabled` off by default) |
| Message storage | A member offline for more than `inactive_after` (30 days) no longer holds messages back. | |
| Acknowledgements | `{note recv}` and `{note read}` for a topic that is not loaded are persisted instead of dropped; a session does not need to be attached to send `{note read}`. | |
| Encryption | Message content is sealed with AES-256-GCM before it is stored. | `encryption` (off by default) or `TINODE_MASTER_KEY` |
| Encryption | The same block also seals logins, credential values, personal tags and profiles. Existing rows are converted once with `tinode-db -encrypt-pii` (server stopped). | `encryption.tag_namespaces` |
| Push | Push notifications carry no message text unless `push_include_content` is true. | |
| Channels | Creating or reading channels is refused unless `enable_channels` is true. | |
| Accounts | The production configuration requires the email address to be confirmed (`acc_validation.email.required`); an account cannot be created without one, and a sign-in of an unconfirmed account mails a new code. `itango/prod/make-config.py` writes that configuration with fresh secrets. | |
| Login | New authentication scheme `oidc`: log in with an ID token of an external OpenID Connect provider. | `auth_config.oidc` |

### Personal data at rest

With `encryption` configured, `auth.uname`, `credentials.value`, the tags
whose namespace is in `tag_namespaces` (default `alias`, `basic`, `email`,
`tel`) and `users.public` / `topics.public` are sealed as well as message
content. Logins, credential values and tags use a deterministic construction
so that lookups and unique indexes keep working; each stored value is
`enc1:<key id>:…`. Rows written before are read as they are and sealed the
next time they are written, or all at once:

```
tinode-db -config=tinode.conf -upgrade         # once: schema 118 widens the columns
# stop the chat server
tinode-db -config=tinode.conf -encrypt-pii
```

Key rotation is the same as for messages, plus `-encrypt-pii` before the old
key is removed. Design, call paths and limits: [ITANGO-C5.md](ITANGO-C5.md).

## Protocol additions

### Member data visible in the topic: `sub.aux`

A member can publish a small JSON value about themselves in one topic; the
other members see it in the member list. Intended use: mark that an AI agent
is replying for this member here (avatar badge).

```
{set topic=<grp> sub:{aux:{agent:true}}}     // set (replaces the previous value), max 2048 bytes
{set topic=<grp> sub:{aux:null}}             // clear
{get topic=<grp> what:"sub"}                 // -> {meta sub:[{..., aux:{...}}]}
```

Only the member themselves may set it (`sub.user` must be absent or the
requester); the session need not be attached. After a change the other
members receive `{pres what="upd"}` and are expected to refetch the member
list.

### History that is gone: `missing` in the reply to `{get what="data"}`

Because acknowledged and expired messages are deleted, a page of history can
come back shorter than requested. The final `{ctrl}` of the request reports the
sequence numbers it was asked for but no longer has, as half-open ranges:

```
{get topic=X data:{since:7, before:11}}
{data seq:7}… {data seq:8}… {data seq:10}…
{ctrl code:208 params:{what:"data", count:3, missing:[{low:9, hi:10}]}}
```

A client must record those as unavailable instead of asking for them again.
Not reported when the page was cut by `limit`, or for windows longer than 4096
sequence numbers.

### Agent-sent messages

No protocol change: a message published by the member's agent carries a
header, e.g. `{pub topic=X head:{"x-itango-agent":true} content:...}`. Headers
are stored and delivered unchanged.

## Database schema

Schema version 117 (upstream 0.25 ships 116): `subscriptions.aux JSON`.
Run `tinode-db -upgrade` (or start the server with `UPGRADE_DB=true` in
Docker) before starting a server on an existing database.

## Development

See [itango/BASELINE.md](../itango/BASELINE.md).
