#!/usr/bin/env python3
"""Writes the production configuration of the chat server and the gateway.

    itango/prod/make-config.py --domain chat.example.com --web-origin https://app.example.com \
        --db postgresql://tinode:PASSWORD@db.internal:5432/tinode?sslmode=require \
        --letsencrypt-email ops@example.com --smtp-host smtp.example.com --smtp-port 587 \
        --smtp-user noreply@example.com --smtp-password '…' --mail-from '"iTango" <noreply@example.com>'

Everything the development config keeps public is replaced by freshly
generated secrets: the user ID key, the session token key, the API key salt
(and API keys signed with it), and the key of the encryption at rest. The
result goes to itango/prod/out/ (never committed):

    tinode.prod.conf    the chat server's config
    gateway.prod.toml   the gateway's config: same token key, so that the
                        session tokens the chat server issues are accepted
    api-keys.txt        the API keys for the clients, by app
    SECRETS.txt         every generated secret, for the password vault

What is switched on or tightened, compared with the development config:

    max_subscriber_count     500 (development: 2000 for load tests)
    message_retention        on, with the agreed periods: 1:1 180 days, groups
                             of up to 50 members 60 days, larger groups 30 days,
                             members inactive for 30 days no longer hold
                             messages back
    acc_validation.email     required for every normal account; the debug
                             response and the SMS validator are removed
    media.fs.cors_origins    the web client's origin only
    media.use_handler        'fs' unless --media-handler=s3; then the client uploads
                             straight to the bucket and this server only signs and
                             checks the address (--attachment-days expires it)
    allowed_origins          the web client's origin only (WebSocket)
    tls                      on, certificates from Let's Encrypt for --domain
    fcm, stdout pushes       off (no push service is configured yet)

Without --smtp-* the mail settings are placeholders: the server starts, but
no validation mail can be sent until they are filled in.
"""

import argparse
import base64
import json
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from strip_jsonc import load as load_jsonc  # noqa: E402

PLACEHOLDER = '@@REPLACE_ME@@'


def b64(n):
    return base64.b64encode(secrets.token_bytes(n)).decode()


def api_key(sequence, is_root, salt):
    """One API key signed with the salt, through the server's own keygen."""
    out = subprocess.run(
        ['go', 'run', './keygen', '-sequence', str(sequence), '-isroot', str(is_root), '-salt', salt],
        cwd=REPO, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith('API key'):
            return line.rsplit(': ', 1)[1].strip()
    raise SystemExit('keygen gave no key:\n' + out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--domain', required=True, help='domain the chat server is reached at')
    ap.add_argument('--web-origin', required=True, help='origin the web client is served from, e.g. https://app.example.com (no path, no trailing slash)')
    ap.add_argument('--db', required=True, help='PostgreSQL of the chat server, as a URL or "user:password@host:port/dbname"')
    ap.add_argument('--gateway-db', help='PostgreSQL of the gateway (default: the chat server\'s; tables are prefixed gw_)')
    ap.add_argument('--letsencrypt-email', default='', help='address Let\'s Encrypt notifies about certificates')
    ap.add_argument('--no-tls', action='store_true', help='TLS is terminated by a reverse proxy in front')
    ap.add_argument('--smtp-host', default='', help='SMTP server for validation mails')
    ap.add_argument('--smtp-port', default='587')
    ap.add_argument('--smtp-user', default='')
    ap.add_argument('--smtp-password', default='')
    ap.add_argument('--mail-from', default='', help='sender address, e.g. "iTango" <noreply@example.com>')
    ap.add_argument('--output', default=os.path.join(HERE, 'out'))
    ap.add_argument('--abuse-login', default='', help='login of the account that receives abuse reports (empty leaves reports off; the account may be created later — the server asks again until it exists)')
    ap.add_argument('--media-handler', choices=['fs', 's3'], default='fs',
                    help="where attachments are stored: 'fs' keeps them on this server (default), 's3' sends the client to an S3-compatible bucket")
    ap.add_argument('--s3-bucket', default='', help='bucket for attachments when --media-handler=s3')
    ap.add_argument('--s3-region', default='', help='region of the bucket, e.g. ap-guangdong or auto (Cloudflare R2)')
    ap.add_argument('--s3-endpoint', default='',
                    help="endpoint of an S3-compatible service, e.g. https://s3.ap-guangdong.myqcloud.com (empty for AWS). "
                         "Write the scheme when it is not https — the generated config never disables TLS, so a bare "
                         "host becomes https:// and a plain-HTTP MinIO is unreachable (pass http://host:port instead)")
    ap.add_argument('--s3-access-key', default='', help='access key id for the bucket')
    ap.add_argument('--s3-secret-key', default='', help='secret access key for the bucket')
    ap.add_argument('--s3-path-style', action='store_true',
                    help='address the bucket as <endpoint>/<bucket>/… instead of <bucket>.<endpoint>/… (MinIO and some vendors need it)')
    ap.add_argument('--attachment-days', type=int, default=30,
                    help='how long a bucket created by the server keeps attachments (PRD Q4: a relay, not an archive); 0 leaves the bucket alone')
    ap.add_argument('--force', action='store_true', help='overwrite existing files (the old secrets stop working)')
    args = ap.parse_args()

    if '://' in args.db:
        db_url = args.db
        db = None
    else:
        creds, host = args.db.split('@', 1)
        user, password = creds.split(':', 1)
        host, dbname = host.rsplit('/', 1)
        host, port = host.rsplit(':', 1) if ':' in host else (host, '5432')
        db = {'User': user, 'Passwd': password, 'Host': host, 'Port': port, 'DBName': dbname, 'SSLMode': 'require',
              'max_open_conns': 50, 'max_idle_conns': 50, 'conn_max_lifetime': 60, 'sql_timeout': 10}
        db_url = f'postgresql://{user}:{password}@{host}:{port}/{dbname}?sslmode=require'

    out = args.output
    os.makedirs(out, exist_ok=True)
    names = ['tinode.prod.conf', 'gateway.prod.toml', 'api-keys.txt', 'SECRETS.txt']
    existing = [n for n in names if os.path.exists(os.path.join(out, n))]
    if existing and not args.force:
        sys.exit('refusing to overwrite ' + ', '.join(existing) + f' in {out}; move them away or pass --force')

    cfg = load_jsonc(os.path.join(REPO, 'itango', 'tinode.dev.conf'))

    uid_key = b64(16)
    token_key = b64(32)
    api_salt = b64(32)
    enc_key = b64(32)
    keys = {
        'web': api_key(1, 0, api_salt),
        'ios': api_key(2, 0, api_salt),
        'android': api_key(3, 0, api_salt),
        'root': api_key(1, 1, api_salt),
    }

    # --- the chat server -----------------------------------------------------
    cfg['listen'] = ':6060'
    cfg['grpc_listen'] = ':16060'
    cfg['api_key_salt'] = api_salt
    cfg['max_subscriber_count'] = 500
    cfg['abuse_report_login'] = args.abuse_login
    cfg['allowed_origins'] = [args.web_origin]
    cfg['media']['handlers']['fs']['cors_origins'] = [args.web_origin]
    cfg['media']['handlers']['fs']['upload_dir'] = '/var/lib/itango/uploads'
    if args.media_handler == 's3':
        # The bytes of an attachment then go between the client and the bucket: this
        # server only issues and checks the address (PRD R-M2, itango/MEDIA.md).
        cfg['media']['use_handler'] = 's3'
        cfg['media']['handlers']['s3'] = {
            'bucket': args.s3_bucket or PLACEHOLDER,
            'region': args.s3_region or PLACEHOLDER,
            'endpoint': args.s3_endpoint,
            'access_key_id': args.s3_access_key or PLACEHOLDER,
            'secret_access_key': args.s3_secret_key or PLACEHOLDER,
            'force_path_style': args.s3_path_style,
            'disable_ssl': False,
            'serve_url': '/v0/file/s/',
            # A browser uploads PUT and downloads GET from this origin.
            'cors_origins': [args.web_origin],
            # Long enough for one upload to finish, short enough that an abandoned
            # address is not a standing invitation.
            'presign_ttl': 900,
            'cache_control': 'max-age=86400',
            'attachment_days': args.attachment_days,
        }

    cfg['tls'] = {
        'enabled': not args.no_tls,
        'http_redirect': ':80',
        'strict_max_age': 604800,
        'autocert': {'cache': '/var/lib/itango/letsencrypt', 'email': args.letsencrypt_email or PLACEHOLDER, 'domains': [args.domain]},
        'cert_file': '', 'key_file': '',
    }

    cfg['auth_config']['token'] = {'expire_in': 1209600, 'serial_num': 1, 'key': token_key}
    # External login is off until a provider is configured.
    cfg['auth_config']['oidc'] = {'issuer': PLACEHOLDER, 'audience': PLACEHOLDER, 'jwks_url': PLACEHOLDER}

    cfg['store_config']['uid_key'] = uid_key
    cfg['store_config']['use_adapter'] = 'postgres'
    cfg['store_config']['adapters'] = {'postgres': db} if db else {'postgres': {'dsn': db_url}}

    email = cfg['acc_validation']['email']
    email['add_to_tags'] = True
    # Every normal account must validate its email (decision of 2026-12-09).
    email['required'] = ['auth']
    c = email['config']
    c['host_url'] = f'https://{args.domain}/'
    c['smtp_server'] = args.smtp_host or PLACEHOLDER
    c['smtp_port'] = args.smtp_port
    c['sender'] = args.mail_from or PLACEHOLDER
    c['login'] = args.smtp_user or PLACEHOLDER
    c['sender_password'] = args.smtp_password or PLACEHOLDER
    c['smtp_helo_host'] = args.domain
    c['insecure_skip_verify'] = False
    c.pop('debug_response', None)  # a fixed code that always passes: never in production
    # No SMS: the phone number is optional and not verified.
    cfg['acc_validation'] = {'email': email}

    cfg['encryption'] = {'active_key': 'prod1', 'keys': {'prod1': enc_key}}

    cfg['message_retention'] = {
        'enabled': True, 'inactive_after': 720, 'sweep_period': 0,
        'p2p_ttl': 4320, 'small_group_ttl': 1440, 'large_group_ttl': 720, 'large_group_members': 50,
    }
    # No push service yet: nothing leaves the server.
    for handler in cfg['push']:
        handler['config']['enabled'] = False
    cfg['acc_gc_config'] = {'enabled': True, 'gc_period': 3600, 'gc_block_size': 10, 'gc_min_account_age': 30}
    cfg['plugins'] = []

    conf_path = os.path.join(out, 'tinode.prod.conf')
    with open(conf_path, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write('\n')

    # --- the gateway ---------------------------------------------------------
    gateway_db = args.gateway_db or db_url
    gateway = f'''# iTango model gateway, production. Written by itango/prod/make-config.py.
# The token key and serial are those of the chat server: the gateway verifies
# the session tokens the chat server issues.
listen = ":8088"
database_url = "{gateway_db}"
token_key = "{token_key}"
token_serial = 1
free_daily_credits = 1.0
sticky_ttl = "30m"
upstream_timeout = "60s"
max_body_bytes = 1048576
max_output_tokens = 256
estimate_bytes_per_token = 3
log_format = "json"
log_level = "info"

[cors]
origins = ["{args.web_origin}"]

# Model providers: only those that pledge not to train on the data. Do not put
# their keys here if this file is tracked; pass GATEWAY_PROVIDERS instead.
'''
    with open(os.path.join(out, 'gateway.prod.toml'), 'w', encoding='utf-8') as f:
        f.write(gateway)

    with open(os.path.join(out, 'api-keys.txt'), 'w', encoding='utf-8') as f:
        f.write('# API keys of the clients, signed with api_key_salt of tinode.prod.conf.\n')
        f.write('# root: for tinode-db -add_root / administration, never in a client.\n')
        for app, key in keys.items():
            f.write(f'{app}: {key}\n')

    with open(os.path.join(out, 'SECRETS.txt'), 'w', encoding='utf-8') as f:
        f.write(f'''# Secrets generated on {__import__('datetime').datetime.now().isoformat(timespec='seconds')}
# for {args.domain}. Keep in the password vault. Losing one of them:
#   uid_key       user and topic IDs change meaning: the database is unusable
#   token_key     every session is signed out; the gateway needs the new value too
#   api_key_salt  every client must be rebuilt with a new API key
#   encryption    every stored message, profile and login becomes unreadable
uid_key = {uid_key}
token_key = {token_key}   # serial 1
api_key_salt = {api_salt}
encryption_prod1 = {enc_key}
''' + ''.join(f'api_key_{app} = {key}\n' for app, key in keys.items()) +
          ('''
# Not generated here but held by tinode.prod.conf (mode 0600): the bucket
# credentials. The bucket also needs the lifecycle rule the server writes only when it
# creates the bucket itself; if the bucket already exists, set the expiry there too, and
# allow PUT in its CORS.
s3_bucket = %s
s3_endpoint = %s
s3_access_key_id = %s
''' % (args.s3_bucket or '(none)', args.s3_endpoint or '(aws)', args.s3_access_key or '(none)') if args.media_handler == 's3' else ''))

    for n in names:
        os.chmod(os.path.join(out, n), 0o600)

    left = [n for n in names if PLACEHOLDER in open(os.path.join(out, n), encoding='utf-8').read()]
    print(f'written to {out}: {", ".join(names)}')
    if left:
        print(f'still to fill in ({PLACEHOLDER}) in: {", ".join(left)}')
    print('next: the database must be created with the same uid_key, so run\n'
          f'  tinode-db -config {conf_path}\nonce against the empty database (it creates the schema).')


if __name__ == '__main__':
    main()
