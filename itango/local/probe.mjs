// Optional synthetic account; no inference or user chat. Run via manage.sh probe.
import fs from 'node:fs';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
const key = fs.readFileSync('client.key','utf8').trim();
const host = 'itango.local:8443';
const ws = new WebSocket(`wss://${host}/v0/channels?apikey=${key}`);
let seq = 0;
const pending = new Map();
ws.onmessage = ({data}) => {
  const {ctrl} = JSON.parse(data);
  if (!ctrl) return;
  console.log('control', ctrl.id, ctrl.code);
  pending.get(ctrl.id)?.(ctrl);
};
async function send(name, params) {
  const id = String(++seq);
  const reply = new Promise(resolve => pending.set(id,resolve));
  ws.send(JSON.stringify({[name]: {id, ...params}}));
  const ctrl = await reply;
  assert.ok(ctrl.code < 300, name);
  return ctrl;
}
const timeout = setTimeout(() => {console.error('timeout on request',seq); process.exit(1)}, 15000);
let logged = false;
try {
  await new Promise((resolve,reject) => {ws.onopen=resolve; ws.onerror=reject});
  await send('hi',{ver:'0.25',ua:'LAN probe'});
  const name = 'probe'+randomBytes(6).toString('hex');
  const secret = Buffer.from(name+':'+randomBytes(15).toString('hex')).toString('base64');
  await send('acc',{user:'new',scheme:'basic',secret,login:false,cred:[{meth:'email',val:name+'@example.org'}]});
  const {params:{token}} = await send('login',{scheme:'basic',secret});
  logged = true;
  const {topic} = await send('sub',{topic:'new',set:{desc:{public:{fn:'LAN probe'}}}});
  await send('pub',{topic,content:'synthetic hello'});
  const r = await fetch(`https://${host}/v1/ai/models`,{headers:{Authorization:'Bearer '+token}});
  assert.equal(r.status,200);
  assert.match(await r.text(),/qwen4-35b-a3b/);
  const f = new FormData();
  f.set('file',new Blob(['test'],{type:'text/plain'}),'test.txt');
  const upload = await fetch(`https://${host}/v0/file/u/`,{method:'POST',headers:{'X-Tinode-APIKey':key,'X-Tinode-Auth':'Token '+token},body:f});
  assert.ok(upload.ok,'upload '+upload.status);
  await send('del',{what:'topic',topic,hard:true});
  console.log('signup/login, group publish, Qwen catalogue and file upload OK');
} finally {
  try { if (logged) await send('del',{what:'user',hard:true}); }
  finally {ws.close();clearTimeout(timeout)}
}
