#!/bin/bash
set -euo pipefail
cd "$HOME/Library/Application Support/iTango-LAN"
source ./network
for port in 55432 6060 16060 16080 18089; do
  hosts=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN -Fn | sed -n 's/^n//p')
  [[ $hosts = "127.0.0.1:$port" ]] || exit 1
done
curl -fsS --noproxy '*' http://127.0.0.1:18089/healthz
for host in itango.local "$ip"; do
  url=https://$host:8443
  get() { curl --noproxy '*' --max-time 6 --cacert root.crt -sS "$url$1" "${@:2}"; }
  get / -f | cmp - current/index.html
  get /sw.js -f | cmp - current/sw.js
  for path in /debug/vars /demo.html /gateway.toml /healthz; do
    [[ $(get "$path" -o /dev/null -w '%{http_code}') = 404 ]]
  done
  [[ $(get /v1/ai/models -o /dev/null -w '%{http_code}') = 401 ]]
  echo "$url TLS + PWA + gateway auth + isolation OK"
done
NODE_EXTRA_CA_CERTS="$PWD/root.crt" node - <<'JS'
const fs = require('fs');
const ws = new WebSocket('wss://itango.local:8443/v0/channels?apikey=' + fs.readFileSync('client.key','utf8').trim());
const timeout = setTimeout(()=>process.exit(1),6000);
ws.onopen = () => ws.send(JSON.stringify({hi:{id:'1',ver:'0.25',ua:'iTango LAN check'}}));
ws.onerror = () => process.exit(1);
ws.onmessage = e => {
  const {ctrl} = JSON.parse(e.data);
  if (!ctrl || ctrl.code >= 300) throw Error(ctrl?.text);
  console.log('Tinode WSS hi',ctrl.code); clearTimeout(timeout); ws.close();
};
JS
