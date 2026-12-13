"""Manage an isolated LAN test deployment. Never reset a DB or replace signing keys."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CHAT = HERE.parents[1]
WEB = CHAT.parent / 'web'
GW = CHAT.parent / 'gateway'
HOME = Path.home() / 'Library/Application Support/iTango-LAN'
DOMAIN = f'gui/{os.getuid()}'
AGENTS = Path.home() / 'Library/LaunchAgents'
DB = 'itango_lan'
sys.path.insert(0, str(HERE.parent / 'prod'))
from strip_jsonc import load


def run(*args, **opts):
    sp.run(args, check=True, **opts)


def output(*args):
    return sp.check_output(args, text=True).strip()


def random_key(n=32):
    return base64.b64encode(secrets.token_bytes(n)).decode()


def network():
    addr = output('ipconfig', 'getifaddr', 'en0')
    mask = re.search(r'inet ' + re.escape(addr) + r' netmask (0x\w+)', output('ifconfig', 'en0'))
    iface = ipaddress.ip_interface(addr + '/' + str(ipaddress.IPv4Address(int(mask[1], 16))))
    if not any(iface.network.subnet_of(ipaddress.ip_network(n)) for n in
               ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')) or iface.network.prefixlen < 24:
        sys.exit('Expected private Wi-Fi subnet /24 or narrower')
    return addr, str(iface.network)


def configure(ip):
    config = HOME / 'chat.json'
    origins = [f'https://{host}:8443' for host in ('itango.local', ip)]
    if not config.exists():
        dbs = output('docker', 'exec', 'itango-pg', 'psql', '-U', 'postgres', '-Atc',
                     'select datname from pg_database').splitlines()
        if DB in dbs or (HOME / 'gateway.toml').exists():
            sys.exit('Existing LAN installation: restore original private configuration')
        c = load(HERE.parent / 'tinode.dev.conf')
        # keygen writes both the ordinary app key and its private salt. Capture, never log.
        keygen = sp.check_output(['go', 'run', './keygen'], cwd=CHAT, text=True)
        client = re.search(r'API key .*?\[ordinary\]: (\S+)', keygen)[1]
        salt = re.search(r'HMAC salt: (\S+)', keygen)[1]
        c.update(listen='127.0.0.1:16080', grpc_listen='', expvar='', allowed_origins=origins,
                 api_key_salt=salt, abuse_report_login='', acc_validation={}, push=[],
                 encryption={'active_key': 'lan1', 'keys': {'lan1': random_key()}})
        token = random_key()
        c['auth_config'] = {'basic': c['auth_config']['basic'],
                            'token': dict(expire_in=1209600, serial_num=1, key=token)}
        store = c['store_config']
        store['uid_key'] = random_key(16)
        pg = store['adapters']['postgres']
        pg.update(Host='127.0.0.1', DBName=DB)
        store['adapters'] = {'postgres': pg}
        c['media']['handlers']['fs'].update(upload_dir=str(HOME / 'uploads'), cors_origins=origins)
        (HOME / 'uploads').mkdir(exist_ok=True)
        (HOME / 'client.key').write_text(client)
        # New registrations cannot spend upstream credits. The owner issues finite codes.
        (HOME / 'gateway.toml').write_text(f'''listen = "127.0.0.1:18089"
 database_url = "postgresql://{pg['User']}:{pg['Passwd']}@127.0.0.1:{pg['Port']}/{DB}?sslmode=disable"
 token_key = "{token}"
 token_serial = 1
 free_daily_credits = 0
 max_output_tokens = 2048
 upstream_timeout = "120s"
 [cors]
 origins = {json.dumps(origins)}
 [[providers]]
 id = "ruaara"
 base_url = "https://l40s.ruaara.com/v1/chat/completions"
 api_key = {json.dumps(os.environ['L40S_API_KEY'])}
 [[providers.models]]
 id = "qwen4-35b-a3b"
 credits_in = 1.0
 credits_out = 3.0
''')
        config.write_text(json.dumps(c))
    elif json.loads(config.read_text())['allowed_origins'] != origins:
        sys.exit('Wi-Fi address changed; restore the DHCP reservation before starting')
    if not (HOME / 'initialized').exists():
        run('go', 'run', '-tags', 'postgres', './tinode-db', f'-config={config}', cwd=CHAT)
        (HOME / 'initialized').touch()


def link(name, target):
    tmp = HOME / (name + '.next')
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target)
    tmp.replace(HOME / name)


def switch(target):
    active = HOME / 'current'
    if not (target / 'sw.js').is_file():
        sys.exit('No complete release available')
    if active.exists():
        link('previous', active.resolve())
    link('current', target)
    print('Web:', target)


def deploy():
    out = Path(tempfile.mkdtemp(dir=HOME, prefix='release-'))
    env = dict(os.environ, VITE_LAN_CLIENT_KEY=(HOME / 'client.key').read_text())
    env.pop('L40S_API_KEY', None)
    run('npm', 'run', 'build', '--', '--outDir', out, cwd=WEB, env=env)
    if not any(env['VITE_LAN_CLIENT_KEY'] in f.read_text() for f in out.glob('assets/*.js')):
        sys.exit('Missing LAN client key')
    switch(out)


def services(ip, net):
    env = dict(LAN_IP=ip, LAN_NET=net, LAN_HOME=str(HOME), XDG_DATA_HOME=str(HOME),
               XDG_CONFIG_HOME=str(HOME))
    return {
        'orb': (['/usr/bin/open', '-gj', '-a', 'OrbStack'], HOME, {}),
        'chat': ([HOME / 'tinode', f'-config={HOME}/chat.json', '-static_data=-'], CHAT / 'server', {}),
        'gateway': ([HOME / 'gateway', 'serve', '--config', HOME / 'gateway.toml'], HOME, {}),
        'proxy': ([shutil.which('caddy'), 'run', '--config', HERE / 'Caddyfile'], HOME, env),
        'mdns': (['/usr/bin/dns-sd', '-P', 'iTango', '_https._tcp', 'local.', '8443', 'itango.local.', ip], HOME, {})
    }


def control(action, jobs):
    for name, (argv, cwd, env) in jobs.items():
        label = 'ai.tknet.itango-lan-' + name
        path = AGENTS / (label + '.plist')
        target = DOMAIN + '/' + label
        loaded = sp.run(['launchctl', 'print', target], stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0
        if action == 'status':
            print(label, 'loaded' if loaded else 'stopped')
            continue
        if action == 'stop':
            if loaded:
                run('launchctl', 'bootout', target)
            path.unlink(missing_ok=True)
            continue
        log = str(HOME / (name + '.log'))
        spec = plistlib.dumps(dict(Label=label, ProgramArguments=list(map(str, argv)),
            WorkingDirectory=str(cwd), RunAtLoad=True, KeepAlive=name != 'orb', ThrottleInterval=10,
            StandardOutPath=log, StandardErrorPath=log, EnvironmentVariables=env))
        if loaded:
            if not path.exists() or path.read_bytes() != spec:
                sys.exit(f'Launch settings changed for {label}; stop then start')
            if action == 'restart':
                run('launchctl', 'kickstart', '-k', target)
            continue
        path.write_bytes(spec)
        run('plutil', '-lint', path)
        run('launchctl', 'bootstrap', DOMAIN, path)


def main(cmd):
    os.umask(0o077)
    if cmd == 'check':
        run('bash', HERE / 'check-lan.sh')
    elif cmd == 'probe':
        run('node', HERE / 'probe.mjs', cwd=HOME, env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(HOME / 'root.crt')))
    elif cmd == 'deploy':
        deploy()
    elif cmd == 'rollback':
        switch((HOME / 'previous').resolve())
    elif cmd == 'code':
        run(HOME / 'gateway', 'addcode', '--config', HOME / 'gateway.toml', '--credits', '10', '--count', '1')
    elif cmd in ('install', 'start', 'restart', 'stop', 'status'):
        if cmd in ('stop', 'status'):
            control(cmd, services('', ''))
            return
        ip, net = network()
        jobs = services(ip, net)
        if not shutil.which('caddy'):
            sys.exit('brew install caddy first')
        if cmd == 'install':
            HOME.mkdir(exist_ok=True)
            AGENTS.mkdir(exist_ok=True)
            if not (HOME / 'gateway.toml').exists() and not os.getenv('L40S_API_KEY'):
                sys.exit('Set L40S_API_KEY in the local environment')
            if output('docker', 'port', 'itango-pg', '5432/tcp') != '127.0.0.1:55432':
                sys.exit('Restrict itango-pg to loopback first')
            run('go', 'build', '-tags', 'postgres', '-o', HOME / 'tinode', './server', cwd=CHAT)
            run('go', 'build', '-o', HOME / 'gateway', './cmd/itango-gateway', cwd=GW)
            configure(ip)
            (HOME / 'network').write_text(f'ip={ip}\n')
            root = HOME / 'root.crt'
            if not root.is_symlink():
                root.symlink_to('caddy/pki/authorities/local/root.crt')
            deploy()
            cmd = 'restart'
        if (HOME / 'network').read_text().strip() != f'ip={ip}':
            sys.exit('Wrong Wi-Fi address')
        run('caddy', 'validate', '--config', HERE / 'Caddyfile', env=dict(os.environ, **jobs['proxy'][2]))
        control(cmd, jobs)
    else:
        sys.exit('manage.sh install|start|stop|restart|status|check|probe|deploy|rollback|code')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) == 2 else '')
