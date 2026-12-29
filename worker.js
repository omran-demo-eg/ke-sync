/* ke-sync — Cloudflare Worker backend for كريم التشطيبات
   - encrypted record sync between devices
   - client portal hosting (encrypted chunks) + revocable tokens
   - web push (VAPID / aes128gcm)
   Storage: D1 (env.DB)
*/
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'access-control-allow-headers': 'content-type,x-ke-key,x-ke-space',
  'access-control-max-age': '86400'
};
let schemaReady = null;
function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = (async () => {
      const stmts = [
        `CREATE TABLE IF NOT EXISTS spaces(id TEXT PRIMARY KEY, key TEXT NOT NULL, created INTEGER)`,
        `CREATE TABLE IF NOT EXISTS recs(space TEXT, coll TEXT, rid TEXT, ts INTEGER, dev TEXT, data TEXT, PRIMARY KEY(space,coll,rid))`,
        `CREATE TABLE IF NOT EXISTS ops(seq INTEGER PRIMARY KEY AUTOINCREMENT, space TEXT, coll TEXT, rid TEXT, ts INTEGER, dev TEXT)`,
        `CREATE INDEX IF NOT EXISTS ops_space ON ops(space, seq)`,
        `CREATE TABLE IF NOT EXISTS pages(token TEXT, part INTEGER, data TEXT, PRIMARY KEY(token, part))`,
        `CREATE TABLE IF NOT EXISTS page_meta(token TEXT PRIMARY KEY, space TEXT, ver INTEGER, parts INTEGER, title TEXT, updated INTEGER, live INTEGER DEFAULT 1)`,
        `CREATE TABLE IF NOT EXISTS subs(token TEXT, endpoint TEXT, sub TEXT, created INTEGER, PRIMARY KEY(token, endpoint))`,
        `CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)`,
        `CREATE TABLE IF NOT EXISTS assets(path TEXT, part INTEGER, data TEXT, mime TEXT, PRIMARY KEY(path, part))`
      ];
      for (const s of stmts) { try { await env.DB.exec(s); } catch (e) { } }
      return true;
    })().catch(e => { schemaReady = null; throw e; });
  }
  return schemaReady;
}
function json(o, status = 200, extra) {
  return new Response(JSON.stringify(o), {
    status,
    headers: Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, CORS, extra || {})
  });
}
function b64u(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDec(s) {
  s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function nowSec() { return Math.floor(Date.now() / 1000); }

/* ---------- VAPID ---------- */
async function getVapid(env) {
  const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('vapid').first();
  if (row && row.v) return JSON.parse(row.v);
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const rec = { pub: b64u(pubRaw), d: jwk.d, x: jwk.x, y: jwk.y, created: nowSec() };
  await env.DB.prepare('INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)').bind('vapid', JSON.stringify(rec)).run();
  return rec;
}
async function vapidJwt(env, aud) {
  const v = await getVapid(env);
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: v.d, x: v.x, y: v.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const header = b64u(new TextEncoder().encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = b64u(new TextEncoder().encode(JSON.stringify({ aud: aud, exp: nowSec() + 12 * 3600, sub: 'mailto:ke-finish@mail.instinct.com' })));
  const data = new TextEncoder().encode(header + '.' + payload);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data);
  return header + '.' + payload + '.' + b64u(sig);
}
/* ---------- web push payload (RFC 8291 aes128gcm) ---------- */
async function hkdf(ikm, salt, info, len) {
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: salt, info: info }, base, len * 8);
  return new Uint8Array(bits);
}
async function encryptPush(payloadStr, p256dhB64, authB64) {
  const uaPub = b64uDec(p256dhB64);
  const auth = b64uDec(authB64);
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const te = new TextEncoder();
  const info1 = new Uint8Array([...te.encode('WebPush: info\u0000'), ...uaPub, ...ephPub]);
  const prk = await hkdf(shared, auth, info1, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(prk, salt, te.encode('Content-Encoding: aes128gcm\u0000'), 16);
  const nonce = await hkdf(prk, salt, te.encode('Content-Encoding: nonce\u0000'), 12);
  const plain = new Uint8Array([...te.encode(payloadStr), 2]); // 0x02 = last record delimiter
  const cekKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, cekKey, plain));
  const rs = new Uint8Array([0, 0, 0x10, 0]); // 4096
  const idlen = new Uint8Array([ephPub.length]);
  const body = new Uint8Array(16 + 4 + 1 + ephPub.length + ct.length);
  body.set(salt, 0); body.set(rs, 16); body.set(idlen, 20); body.set(ephPub, 21); body.set(ct, 21 + ephPub.length);
  return body;
}
async function sendPush(env, sub, payloadObj) {
  try {
    const s = JSON.parse(sub);
    if (!s || !s.endpoint || !s.keys) return { ok: false, why: 'bad-sub' };
    const url = new URL(s.endpoint);
    const jwt = await vapidJwt(env, url.origin);
    const v = await getVapid(env);
    const body = await encryptPush(JSON.stringify(payloadObj), s.keys.p256dh, s.keys.auth);
    const res = await fetch(s.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Encoding': 'aes128gcm',
        'TTL': '86400',
        'Urgency': 'normal',
        'Authorization': 'vapid t=' + jwt + ', k=' + v.pub
      },
      body
    });
    if (res.status === 404 || res.status === 410) return { ok: false, gone: true, status: res.status };
    return { ok: res.ok, status: res.status };
  } catch (e) {
    return { ok: false, why: String(e && e.message || e) };
  }
}

/* ---------- auth helper ---------- */
async function authSpace(env, req, body) {
  const space = String(req.headers.get('x-ke-space') || (body && body.space) || '').trim();
  const key = String(req.headers.get('x-ke-key') || (body && body.key) || '').trim();
  if (!space || space.length < 8) return { err: json({ error: 'space' }, 400) };
  if (!key || key.length < 16) return { err: json({ error: 'key' }, 400) };
  const row = await env.DB.prepare('SELECT key FROM spaces WHERE id=?').bind(space).first();
  if (!row) {
    await env.DB.prepare('INSERT INTO spaces(id,key,created) VALUES(?,?,?)').bind(space, key, nowSec()).run();
    return { space, key, created: true };
  }
  if (row.key !== key) return { err: json({ error: 'unauthorized' }, 401) };
  return { space, key, created: false };
}

/* ---------- portal loader (no client data inside) ---------- */
function loaderHtml(token, vapid) {
  return `<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0E1B33"><title>متابعة المشروع — م. كريم</title>
<link rel="manifest" href="/p/${token}/manifest.webmanifest">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>
*{box-sizing:border-box}html,body{margin:0;padding:0;background:#F7F3EC;color:#1B2431;font-family:-apple-system,BlinkMacSystemFont,"SF Arabic","Segoe UI",Tahoma,Arial,sans-serif}
.wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px}
.card{width:100%;max-width:380px;background:#fff;border-radius:22px;padding:26px 20px;box-shadow:0 24px 60px rgba(14,27,51,.14);text-align:center}
.mark{width:56px;height:56px;border-radius:16px;background:#122341;margin:0 auto 14px;display:flex;align-items:center;justify-content:center}
.kick{font-size:10.5px;letter-spacing:1.6px;color:#B87333;font-weight:800}
h1{font-size:17px;margin:8px 0 4px;color:#0E1B33}
p.sub{font-size:12px;color:#6E7A8C;margin:0 0 18px;line-height:1.8}
label{display:block;text-align:right;font-size:11.5px;font-weight:700;color:#3A4657;margin:0 0 6px}
input{width:100%;height:46px;border:1px solid #E7DFD2;border-radius:13px;padding:0 14px;font-size:15px;font-family:inherit;background:#FCFAF6;direction:ltr;text-align:left}
button{width:100%;height:48px;margin-top:12px;border:0;border-radius:13px;background:#0E1B33;color:#fff;font-size:14.5px;font-weight:800;font-family:inherit}
button:disabled{opacity:.6}
.err{color:#B23B3B;font-size:12px;font-weight:700;margin-top:10px;min-height:16px}
.foot{font-size:10px;color:#8A94A6;margin-top:16px}
.spin{width:22px;height:22px;border:2.5px solid #E7DFD2;border-top-color:#B87333;border-radius:50%;margin:6px auto 0;animation:sp .8s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
</style></head><body>
<div class="wrap"><div class="card" id="card">
  <div class="mark"><svg width="34" height="34" viewBox="0 0 120 120"><g stroke="#CB8E4E" stroke-width="7" fill="none" stroke-linecap="square"><path d="M37 33 V87"/><path d="M37 60 L57 33"/><path d="M37 60 L57 87"/><path d="M77 33 V87"/><path d="M77 33 H97"/><path d="M77 60 H93"/><path d="M77 87 H97"/></g></svg></div>
  <div class="kick">م. كريم عيسى شحاتة</div>
  <h1 id="ttl">متابعة المشروع</h1>
  <p class="sub" id="sub">اكتب باسورد المتابعة اللي وصلك من المهندس عشان تشوف مشروعك.</p>
  <div id="form">
    <label for="pw">باسورد المتابعة</label>
    <input id="pw" type="password" inputmode="text" autocomplete="current-password" placeholder="••••••••">
    <button id="go" type="button">دخول</button>
    <div class="err" id="err"></div>
  </div>
  <div id="load" hidden><div class="spin"></div></div>
  <div class="foot">بياناتك مشفّرة ومحمية · صفحة رسمية تابعة لمكتب م. كريم</div>
</div></div>
<script>
(function(){
var T=${JSON.stringify(token)}, VAPID=${JSON.stringify(vapid)};
var KEY='ke-portal-pw-'+T;
function b64uDec(s){s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';var bin=atob(s),o=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)o[i]=bin.charCodeAt(i);return o}
function te(s){return new TextEncoder().encode(s)}
async function deriveKey(pw,saltB64){
  var base=await crypto.subtle.importKey('raw',te(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:b64uDec(saltB64),iterations:120000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
}
async function decryptChunks(pw){
  var r=await fetch('/p/'+T+'/data',{cache:'no-store'});
  if(!r.ok) throw new Error('gone');
  var j=await r.json();
  if(!j||!j.chunks||!j.chunks.length) throw new Error('empty');
  var key=await deriveKey(pw,j.salt);
  var all='';
  for(var i=0;i<j.chunks.length;i++){
    var c=b64uDec(j.chunks[i]);
    var iv=c.slice(0,12), data=c.slice(12);
    var pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:iv},key,data);
    all+=new TextDecoder().decode(pt);
  }
  return all;
}
async function open(pw){
  var html=await decryptChunks(pw);
  try{localStorage.setItem(KEY,pw)}catch(e){}
  try{localStorage.setItem('ke-portal-ver',String(window.__ver||0))}catch(e){}
  document.open();document.write(html);document.close();
}
function fail(msg){document.getElementById('err').textContent=msg;document.getElementById('go').disabled=false;document.getElementById('load').hidden=true;document.getElementById('form').hidden=false}
window.addEventListener('DOMContentLoaded',function(){
  var go=document.getElementById('go'), pw=document.getElementById('pw');
  go.addEventListener('click',async function(){
    var v=pw.value.trim(); if(!v){return}
    go.disabled=true;document.getElementById('form').hidden=true;document.getElementById('load').hidden=false;
    try{await open(v)}catch(e){fail('الباسورد غلط أو اللينك اتوقف')}
  });
  pw.addEventListener('keydown',function(e){if(e.key==='Enter')go.click()});
  var saved=null;try{saved=localStorage.getItem(KEY)}catch(e){}
  if(saved){go.disabled=true;document.getElementById('form').hidden=true;document.getElementById('load').hidden=false;open(saved).catch(function(){try{localStorage.removeItem(KEY)}catch(e){}fail('')})}
});
/* push subscribe hook available to the rendered page */
window.KE_PORTAL={token:T,vapid:VAPID,subscribe:async function(){
  if(!('serviceWorker' in navigator)||!('PushManager' in window)) throw new Error('nosupport');
  var reg=await navigator.serviceWorker.register('/p/'+T+'/sw.js',{scope:'/p/'+T+'/'});
  await navigator.serviceWorker.ready;
  var perm=await Notification.requestPermission();
  if(perm!=='granted') throw new Error('denied');
  var sub=await reg.pushManager.getSubscription();
  if(!sub){sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:b64uDec(VAPID)})}
  await fetch('/p/'+T+'/sub',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sub:sub.toJSON()})});
  return sub.toJSON();
}};
})();
</script></body></html>`;
}
const SW_JS = `self.addEventListener('install',function(e){self.skipWaiting()});
self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim())});
self.addEventListener('push',function(e){
  var d={title:'تحديث على مشروعك',body:'فيه جديد على صفحة متابعة مشروعك',url:'./'};
  try{if(e.data){var p=e.data.json();if(p&&p.title)d.title=p.title;if(p&&p.body)d.body=p.body}}catch(err){}
  e.waitUntil(self.registration.showNotification(d.title,{body:d.body,icon:'/p/icon-192.png',badge:'/p/icon-192.png',dir:'rtl',lang:'ar',tag:'ke-update',data:{url:d.url}}));
});
self.addEventListener('notificationclick',function(e){
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(function(list){
    for(var i=0;i<list.length;i++){if(list[i].url.indexOf('/p/')>=0){return list[i].focus()}}
    return self.clients.openWindow(e.notification.data&&e.notification.data.url||'./');
  }));
});`;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try {
      await ensureSchema(env);

      /* ---------- public ---------- */
      if (path === '/api/vapid') return json({ key: (await getVapid(env)).pub });
      if (path === '/api/health') return json({ ok: true, t: nowSec() });

      if (path === '/api/space' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const cur = await env.DB.prepare('SELECT COALESCE(MAX(seq),0) AS s FROM ops WHERE space=?').bind(a.space).first();
        return json({ ok: true, cursor: (cur && cur.s) || 0, created: !!a.created });
      }

      if (path === '/api/sync' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const since = Number(body.since) || 0;
        const ops = Array.isArray(body.ops) ? body.ops.slice(0, 400) : [];
        for (const op of ops) {
          if (!op || !op.coll || !op.rid) continue;
          const ts = Number(op.ts) || Date.now();
          const dev = String(op.dev || '').slice(0, 40);
          const cur = await env.DB.prepare('SELECT ts,dev FROM recs WHERE space=? AND coll=? AND rid=?').bind(a.space, op.coll, op.rid).first();
          if (cur && (cur.ts > ts || (cur.ts === ts && cur.dev > dev))) continue;
          await env.DB.prepare('INSERT OR REPLACE INTO recs(space,coll,rid,ts,dev,data) VALUES(?,?,?,?,?,?)')
            .bind(a.space, op.coll, op.rid, ts, dev, op.data == null ? null : String(op.data)).run();
          await env.DB.prepare('INSERT INTO ops(space,coll,rid,ts,dev) VALUES(?,?,?,?,?)')
            .bind(a.space, op.coll, op.rid, ts, dev).run();
        }
        const maxRow = await env.DB.prepare('SELECT COALESCE(MAX(seq),0) AS s FROM ops WHERE space=?').bind(a.space).first();
        const cursor = (maxRow && maxRow.s) || 0;
        const changed = await env.DB.prepare(
          'SELECT DISTINCT coll,rid FROM ops WHERE space=? AND seq>? ORDER BY seq LIMIT 500'
        ).bind(a.space, since).all();
        const out = [];
        for (const c of (changed.results || [])) {
          const r = await env.DB.prepare('SELECT coll,rid,ts,dev,data FROM recs WHERE space=? AND coll=? AND rid=?').bind(a.space, c.coll, c.rid).first();
          if (r) out.push({ coll: r.coll, rid: r.rid, ts: r.ts, dev: r.dev, data: r.data });
        }
        return json({ ok: true, cursor, ops: out });
      }

      /* ---------- publish a portal page ---------- */
      if (path === '/api/page' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const token = String(body.token || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
        if (!token) return json({ error: 'token' }, 400);
        const chunks = Array.isArray(body.chunks) ? body.chunks : [];
        if (!chunks.length) return json({ error: 'chunks' }, 400);
        await env.DB.prepare('DELETE FROM pages WHERE token=?').bind(token).run();
        for (let i = 0; i < chunks.length; i++) {
          await env.DB.prepare('INSERT OR REPLACE INTO pages(token,part,data) VALUES(?,?,?)').bind(token, i, chunks[i]).run();
        }
        await env.DB.prepare('INSERT OR REPLACE INTO page_meta(token,space,ver,parts,title,updated,live) VALUES(?,?,?,?,?,?,1)')
          .bind(token, a.space, Number(body.ver) || 1, chunks.length, String(body.title || '').slice(0, 120), nowSec()).run();
        if (body.salt) {
          await env.DB.prepare('INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)').bind('salt:' + token, String(body.salt)).run();
        }
        return json({ ok: true, url: url.origin + '/p/' + token + '/', parts: chunks.length });
      }
      if (path === '/api/page' && req.method === 'DELETE') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const token = String(body.token || '');
        await env.DB.prepare('DELETE FROM pages WHERE token=?').bind(token).run();
        await env.DB.prepare('DELETE FROM subs WHERE token=?').bind(token).run();
        await env.DB.prepare('UPDATE page_meta SET live=0, ver=ver+1 WHERE token=?').bind(token).run();
        return json({ ok: true });
      }

      /* ---------- portal routes ---------- */
      let m = path.match(/^\/p\/([A-Za-z0-9_-]+)(\/.*)?$/);
      if (m) {
        const token = m[1];
        const rest = m[2] || '/';
        const meta = await env.DB.prepare('SELECT * FROM page_meta WHERE token=?').bind(token).first();
        if (rest === '/sw.js') return new Response(SW_JS, { headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-cache' } });
        if (rest === '/manifest.webmanifest') return new Response(JSON.stringify({
          name: 'متابعة المشروع — م. كريم', short_name: 'متابعة', start_url: './', scope: './', display: 'standalone',
          background_color: '#F7F3EC', theme_color: '#0E1B33', dir: 'rtl', lang: 'ar',
          icons: [{ src: '/p/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/p/icon-512.png', sizes: '512x512', type: 'image/png' }]
        }), { headers: { 'content-type': 'application/manifest+json; charset=utf-8' } });
        if (rest === '/ver') return json({ ver: meta ? meta.ver : 0, live: meta ? !!meta.live : false });
        if (rest === '/data') {
          if (!meta || !meta.live) return json({ error: 'gone' }, 410);
          const rows = await env.DB.prepare('SELECT part,data FROM pages WHERE token=? ORDER BY part').bind(token).all();
          const chunks = (rows.results || []).map(r => r.data);
          const saltRow = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('salt:' + token).first();
          return json({ ver: meta.ver, salt: saltRow ? saltRow.v : '', chunks });
        }
        if (rest === '/sub' && req.method === 'POST') {
          if (!meta || !meta.live) return json({ error: 'gone' }, 410);
          const body = await req.json().catch(() => ({}));
          const sub = body && body.sub;
          if (!sub || !sub.endpoint) return json({ error: 'sub' }, 400);
          await env.DB.prepare('INSERT OR REPLACE INTO subs(token,endpoint,sub,created) VALUES(?,?,?,?)')
            .bind(token, sub.endpoint, JSON.stringify(sub), nowSec()).run();
          return json({ ok: true });
        }
        /* default: loader page */
        if (!meta || !meta.live) {
          return new Response(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>اللينك اتوقف</title><style>html,body{margin:0;height:100%;background:#F7F3EC;font-family:-apple-system,"SF Arabic",Tahoma,Arial,sans-serif;color:#1B2431}.w{height:100%;display:flex;align-items:center;justify-content:center;padding:20px}.c{max-width:340px;background:#fff;border-radius:22px;padding:28px 22px;text-align:center;box-shadow:0 20px 50px rgba(14,27,51,.12)}h1{font-size:18px;margin:0 0 8px;color:#0E1B33}p{font-size:12.5px;color:#6E7A8C;line-height:1.9;margin:0}</style></head><body><div class="w"><div class="c"><h1>اللينك اتوقف</h1><p>لينك المتابعة ده مابقاش شغال.<br>كلّم م. كريم عشان يبعتلك لينك جديد.</p></div></div></body></html>`,
            { status: 410, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
        }
        const v = await getVapid(env);
        return new Response(loaderHtml(token, v.pub), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
      }
      if (path === '/p/icon-192.png' || path === '/p/icon-512.png') {
        return Response.redirect('https://ke-finish.surge.sh/icons/icon-192.png', 302);
      }

      /* ---------- push ---------- */
      if (path === '/api/asset' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const ap = String(body.path || '').replace(/^\.?\/+/, '');
        if (!ap) return json({ error: 'path' }, 400);
        const data = String(body.data || '');
        const mime = String(body.mime || 'application/octet-stream');
        await env.DB.prepare('DELETE FROM assets WHERE path=?').bind(ap).run();
        const CH = 200000;
        let part = 0;
        for (let i = 0; i < data.length; i += CH) {
          await env.DB.prepare('INSERT OR REPLACE INTO assets(path,part,data,mime) VALUES(?,?,?,?)').bind(ap, part++, data.slice(i, i + CH), mime).run();
        }
        return json({ ok: true, path: ap, parts: part, url: url.origin + '/a/' + ap });
      }
      if (path.indexOf('/a/') === 0 && req.method === 'GET') {
        const ap = decodeURIComponent(path.slice(3));
        const rows = await env.DB.prepare('SELECT part,data,mime FROM assets WHERE path=? ORDER BY part').bind(ap).all();
        const list = rows.results || [];
        if (!list.length) return new Response('not found', { status: 404, headers: CORS });
        const body = list.map(r => r.data).join('');
        return new Response(body, { headers: Object.assign({ 'content-type': list[0].mime || 'application/octet-stream', 'cache-control': 'no-cache' }, CORS) });
      }
      if (path === '/api/push' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const a = await authSpace(env, req, body);
        if (a.err) return a.err;
        const token = String(body.token || '');
        const rows = await env.DB.prepare('SELECT endpoint,sub FROM subs WHERE token=?').bind(token).all();
        const list = rows.results || [];
        let sent = 0, gone = 0;
        for (const r of list) {
          const res = await sendPush(env, r.sub, { title: body.title || 'تحديث على مشروعك', body: body.body || 'فيه جديد على صفحة المتابعة' });
          if (res.ok) sent++;
          if (res.gone) { gone++; await env.DB.prepare('DELETE FROM subs WHERE token=? AND endpoint=?').bind(token, r.endpoint).run(); }
        }
        return json({ ok: true, subs: list.length, sent, gone });
      }
      if (path === '/api/push/test') {
        const v = await getVapid(env);
        return json({ ok: true, vapid: v.pub });
      }
      return json({ error: 'not found', path }, 404);
    } catch (e) {
      return json({ error: 'server', message: String(e && e.message || e) }, 500);
    }
  }
};
