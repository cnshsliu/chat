# Production configuration

The development config (`itango/tinode.dev.conf`) keeps public keys and open
settings on purpose. Production does not. `make-config.py` writes a complete
configuration from it, with fresh secrets and the launch decisions applied:

```sh
itango/prod/make-config.py --domain chat.example.com --web-origin https://app.example.com \
    --db postgresql://tinode:PASSWORD@db.internal:5432/tinode?sslmode=require \
    --letsencrypt-email ops@example.com \
    --smtp-host smtp.example.com --smtp-port 587 --smtp-user noreply@example.com \
    --smtp-password '…' --mail-from '"iTango" <noreply@example.com>'
```

Output, in `itango/prod/out/` (ignored by git, mode 600):

| File | For |
|------|-----|
| `tinode.prod.conf` | the chat server: `tinode -config=itango/prod/out/tinode.prod.conf` |
| `gateway.prod.toml` | the gateway, with the same token key: the session tokens the chat server issues are accepted there |
| `api-keys.txt` | the API keys of the clients by app (`web`, `ios`, `android`) and `root` for `tinode-db -add_root`; never ship `root` in a client |
| `SECRETS.txt` | every generated secret, for the password vault |

Run `tinode-db -config=…/tinode.prod.conf` once against the empty database:
it creates the database and the schema. Run the server from `server/`, as in
development (it loads the email templates relative to the working directory).
It refuses to start while a `@@REPLACE_ME@@` is left (the sender address of the
validation mail is the first thing it checks), except for the optional ones
marked below.

## What it changes, and why

| Setting | Production | Why (decision) |
|---------|-----------|----------------|
| `uid_key`, `auth_config.token.key`, `api_key_salt`, `encryption.keys` | generated | the development values are public |
| `max_subscriber_count` | 500 | launch decision; development uses 2000 for load tests |
| `message_retention` | on: 1:1 180 days, groups ≤ 50 members 60 days, larger 30 days, members inactive 30 days no longer hold messages | "delete on receipt is hard, keep the periods" |
| `acc_validation.email.required` | `["auth"]` | every normal account confirms its email address; `debug_response` and the SMS validator are removed |
| `media.fs.cors_origins`, `allowed_origins` | the web client's origin only | uploads and WebSockets from anywhere were a development need |
| `tls` | on, certificates from Let's Encrypt for `--domain` (`--no-tls` when a reverse proxy terminates TLS) | |
| `push` (fcm, stdout) | off | no push service is configured yet |
| `auth_config.oidc` | placeholders (optional) | external login is off until a provider is chosen |
| `abuse_report_login` | from `--abuse-login`, else off | where the clients send abuse reports (the account's login; the server names it in `{hi}` as soon as the account exists — creating it later needs no restart) |
| `acc_gc_config` | on | accounts that never confirmed their email are deleted after 30 days |

## Email confirmation and the clients

With `required: ["auth"]` the server answers a correct password with
`{ctrl 300 "validate credentials"}` until the email is confirmed; the session is
not signed in. The client sends `{login … cred:[{meth:"email", resp:<code>}]}`.
A sign-in of an unconfirmed account mails a new code (iTango change in
`server/session.go`): the session is not authenticated at that point, so the
client cannot ask for the message itself. A wrong code mails nothing.

Accounts can only be created with an email address (the server refuses
otherwise). The web client has the sign-up and the code entry; a native client
needs the same two screens.

## Checklist before opening the service

1. Secrets generated with `make-config.py`, stored in the vault, the files never committed.
2. SMTP works: create an account, receive the mail. `host_url` in the mail is `https://<domain>/`.
3. TLS: the certificate is issued, the redirect from :80 works.
4. The API keys are built into the clients; the `root` key is not.
5. The gateway runs with `gateway.prod.toml` (same token key), its CORS origin is the web client.
6. Retention sweep is on (it is, in the generated config) and `uploads/` is on a disk with room.
7. The web client is served from `--web-origin`, and from nowhere else.
