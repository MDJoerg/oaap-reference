"""The phone's app under /m (RFC-0142 §3, stage 1: reading only).

A progressive web app (PWA): one page of our own HTML and JS, a manifest,
a service worker, two icons -- no framework, no external font or script.
It reads the situation picture (`/m/api/lage`, the scope situation.pick
chose) and shows three screens: Lage, Instanzen, Woche; an instance opens
its detail. The last picture is kept on the phone and shown with its age
when there is no connection.

Where am I (Jörg, 29.11.: „man erkennt am Home Icon und innerhalb der App
nicht, wo man gerade ist“): the app carries the node's alias in its name,
its header and the colour of its icon, so two nodes on one phone differ.
Many tenants: the instances are grouped by tenant, each group folds.
The store is one tap away (updates, security corrections, runs).

The app lives under /m/ (with the slash): a service worker's scope is a
prefix, and "/m" would also govern /meine-instanzen.

Signed in with the normal login (stage 1): the gateway's session cookie
reaches /m like every portal page. Stage 0 measured that the manifest
behind the login installs when its link says crossorigin="use-credentials"
(RFC-0142 §12).

Paired (stage 2, §4/§4a): the app keeps a list of identities -- one per
pairing, each with its device token and a non-extractable WebCrypto key
in IndexedDB that renews the token silently. A call carries the token in
`Authorization` (never a cookie), so several accounts of one node live
side by side; the top bar names the active one, „Alle“ merges their Lage.
Without a pairing the app works as in stage 1, with the browser's login.

Pure: strings and bytes for the routes in app.py.
"""
import json
import struct
import zlib

THEME = "#0b3d5c"
SW_VERSION = "m-4"


def colour_hex(key):
    return "#%02x%02x%02x" % icon_colour(key)


def manifest(name, short, key=""):
    theme = colour_hex(key) if key else THEME
    return {
        "id": "/m/",
        "name": name,
        "short_name": short,
        "start_url": "/m/?src=app",
        "scope": "/m/",
        "display": "standalone",
        "background_color": theme,
        "theme_color": theme,
        "lang": "de",
        "icons": [
            {"src": "/m/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/m/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/m/icon-512.png", "sizes": "512x512", "type": "image/png",
             "purpose": "maskable"},
        ],
    }


# ------------------------------------------------------------------ icon

# One background per node, chosen from the node's alias: two nodes on one
# phone get two colours (Jörg, 29.11.). Dark enough for the white ring.
ICON_COLOURS = [(11, 61, 92), (106, 27, 154), (0, 105, 92), (173, 20, 87),
                (21, 101, 192), (78, 52, 46), (55, 71, 79), (130, 60, 0)]


def icon_colour(key):
    if not key:
        return ICON_COLOURS[0]
    return ICON_COLOURS[zlib.crc32(key.encode("utf-8")) % len(ICON_COLOURS)]


def _png(size, bg=(11, 61, 92), fg=(255, 255, 255), dot=(64, 196, 120)):
    """A dark square, a light ring and a green dot -- pure Python."""
    rows = bytearray()
    c = size / 2
    r_out, r_in, r_dot = (size * 0.30) ** 2, (size * 0.20) ** 2, (size * 0.11) ** 2
    for y in range(size):
        rows.append(0)
        for x in range(size):
            d = (x - c) ** 2 + (y - c) ** 2
            rows.extend(dot if d <= r_dot else bg if d <= r_in else fg if d <= r_out else bg)

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b""))


_ICONS = {}


def icon(size, key=""):
    """The icon in the colour of the node `key` (its alias)."""
    if size not in (192, 512):
        return None
    bg = icon_colour(key)
    if (size, bg) not in _ICONS:
        _ICONS[(size, bg)] = _png(size, bg=bg)
    return _ICONS[(size, bg)]


# ------------------------------------------------------------------ service worker

SERVICE_WORKER = """// OAAP Lage (RFC-0142 §3): keeps the app's shell for offline opening.
const C = '%s';
const SHELL = ['/m/', '/m/manifest.webmanifest', '/m/icon-192.png', '/m/icon-512.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(C).then(c => c.addAll(SHELL.map(u =>
    new Request(u, {credentials: 'include'})))).catch(() => null));
  self.skipWaiting();
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== C)
    .map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (u.pathname.startsWith('/m/api/')) return;      // the page keeps the picture
  if (e.request.mode === 'navigate' || SHELL.includes(u.pathname)) {
    e.respondWith(fetch(e.request).then(r => {
      if (r.ok && !r.redirected && u.pathname.startsWith('/m/')) {
        const copy = r.clone();
        caches.open(C).then(c => c.put(u.pathname, copy));
      }
      return r;
    }).catch(() => caches.match(u.pathname)));
  }
});
// RFC-0142 §5: a push carries the subject only (D5); the tap opens the app
// under the identity it was for
self.addEventListener('push', e => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch (x) { m = {title: e.data ? e.data.text() : ''}; }
  const o = {body: '', icon: '/m/icon-192.png', badge: '/m/icon-192.png',
             data: {url: m.url || '/m/', devices: m.devices || []}};
  if (m.tag) { o.tag = m.tag; o.renotify = true; }
  e.waitUntil(self.registration.showNotification(m.title || 'OAAP Lage', o));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const d = e.notification.data || {};
  const url = '/m/' + (d.devices && d.devices.length ? '?id=' + encodeURIComponent(d.devices[0]) : '');
  e.waitUntil(self.clients.matchAll({type: 'window', includeUncontrolled: true}).then(cs => {
    for (const c of cs) {
      if (new URL(c.url).pathname.startsWith('/m')) {
        return c.focus().then(w => (w || c).navigate(url)).catch(() => self.clients.openWindow(url));
      }
    }
    return self.clients.openWindow(url);
  }));
});
""" % SW_VERSION


# ------------------------------------------------------------------ the page

PAGE = """<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="__THEME__">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="__SHORT__">
<link rel="manifest" href="/m/manifest.webmanifest" crossorigin="use-credentials">
<link rel="apple-touch-icon" href="/m/icon-192.png">
<title>__NAME__</title>
<style>
:root{--bg:#f4f6f8;--card:#fff;--fg:#14202b;--mute:#5d6b78;--line:#dde3e8;
--red:#c62828;--yellow:#b7791f;--green:#2e7d32;--grey:#8a96a1;--info:#1d5f8a;--bar:__THEME__}
@media (prefers-color-scheme:dark){:root{--bg:#0e151b;--card:#17212a;--fg:#e6edf3;
--mute:#9aa8b4;--line:#26333e;--red:#ef5350;--yellow:#e0a84a;--green:#66bb6a;--grey:#7d8a96;
--info:#64b5f6}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.4 system-ui,-apple-system,
"Segoe UI",Roboto,sans-serif;padding-bottom:calc(72px + env(safe-area-inset-bottom))}
header{background:var(--bar);color:#fff;padding:calc(10px + env(safe-area-inset-top)) 16px 10px;
position:sticky;top:0;z-index:2}
header h1{font-size:18px;margin:0}
header .band{position:absolute;left:0;right:0;top:0;height:4px}
.who{margin-left:auto;border:1px solid rgba(255,255,255,.5);border-radius:14px;background:none;color:#fff;
font:inherit;font-size:13px;padding:4px 10px;max-width:46%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.idc{display:flex;gap:10px;align-items:center}
.sw{flex:0 0 14px;height:14px;border-radius:4px}
.tag{display:inline-block;font-size:12px;padding:1px 7px;border-radius:9px;color:#fff;margin-right:6px}
.err{color:var(--red)}
header .sub{font-size:13px;opacity:.85}
main{padding:12px 12px 0;max-width:640px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:0 0 10px;
padding:12px 14px}
.row{display:flex;gap:10px;align-items:flex-start}
.dot{flex:0 0 12px;height:12px;border-radius:50%;margin-top:5px;background:var(--grey)}
.red{background:var(--red)}.yellow{background:var(--yellow)}.green{background:var(--green)}
.info{background:var(--info)}.grey{background:var(--grey)}
.mute{color:var(--mute);font-size:13px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);
margin:18px 4px 8px}
.tap{cursor:pointer;min-height:48px}
.calm{text-align:center;padding:28px 14px;font-size:18px}
nav{position:fixed;bottom:0;left:0;right:0;display:flex;background:var(--card);
border-top:1px solid var(--line);padding-bottom:env(safe-area-inset-bottom);z-index:2}
nav button{flex:1;border:0;background:none;color:var(--mute);font:inherit;font-size:14px;
padding:12px 0 14px;min-height:56px}
nav button.on{color:var(--fg);font-weight:600;box-shadow:inset 0 3px 0 var(--bar)}
.bars{display:flex;align-items:flex-end;gap:6px;height:70px;margin:8px 0 2px}
.bars div{flex:1;background:var(--info);border-radius:3px 3px 0 0;min-height:2px}
.days{display:flex;gap:6px}.days span{flex:1;text-align:center;font-size:11px;color:var(--mute)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:15px}
.kv b{font-weight:500;color:var(--mute)}
a{color:var(--info)}
.back{border:0;background:none;color:#fff;font:inherit;padding:0 10px 0 0;font-size:20px}
.warn{background:var(--yellow);color:#111;padding:8px 14px;font-size:14px}
details.grp{margin:0 0 10px}
details.grp>summary{list-style:none;cursor:pointer;background:var(--card);border:1px solid var(--line);
border-radius:12px;padding:12px 14px;min-height:48px;display:flex;gap:10px;align-items:flex-start}
details.grp>summary::-webkit-details-marker{display:none}
details.grp>summary .chev{margin-left:auto;color:var(--mute);transition:transform .15s}
details.grp[open]>summary .chev{transform:rotate(90deg)}
details.grp>.in{padding:8px 0 0 12px}
.links a{display:block;padding:8px 0;min-height:40px}
label.f{display:block;margin:0 0 12px;font-size:14px;color:var(--mute)}
label.f input,label.f select{display:block;width:100%;margin-top:4px;font:inherit;font-size:16px;
padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--fg)}
.btn{display:inline-block;border:0;border-radius:10px;background:var(--bar);color:#fff;font:inherit;
padding:12px 18px;min-height:48px;margin:4px 8px 4px 0}
.btn.sec{background:none;color:var(--fg);border:1px solid var(--line)}
.big{font-size:20px;word-break:break-all;margin:6px 0 10px}
.qr{width:200px;max-width:100%;background:#fff;padding:8px;border-radius:8px}
.qr svg{width:100%;height:auto;display:block}
label.chk{display:block;padding:8px 0;min-height:40px}
label.chk input{width:20px;height:20px;vertical-align:-4px}
</style>
</head>
<body>
<header><div class="band" id="band" hidden></div><div class="row" style="align-items:center">
<button class="back" id="back" hidden aria-label="Zurück">‹</button>
<div style="min-width:0"><h1 id="title">__NAME__</h1><div class="sub" id="sub">__NODE__</div></div>
<button class="who" id="who" aria-label="Konten">Konten</button></div></header>
<div class="warn" id="warn" hidden></div>
<main id="main"><div class="card calm mute">Lade die Lage …</div></main>
<nav id="nav">
<button data-v="lage" class="on">Lage</button>
<button data-v="inst">Instanzen</button>
<button data-v="woche">Woche</button>
<button data-v="link" id="navlink" hidden>Kampagnen</button>
</nav>
<script>
"use strict";
const KEY = 'oaap.m.lage';
const NAME = document.getElementById('title').textContent;
let NODE = document.getElementById('sub').textContent;
const OPEN_KEY = 'oaap.m.open';
const IDS_KEY = 'oaap.m.ids', ACT_KEY = 'oaap.m.active';
let opened = {};
try{opened=JSON.parse(localStorage.getItem(OPEN_KEY)||'{}')||{};}catch(e){}
let pic = null, who = null, view = 'lage', detail = null, stale = false, sl = null, made = null;
// stage 4: the screen *Kampagnen* -- fetched when it opens; the form for a new link
let camp = null, campErr = '', linkForm = false;
const slOn=()=>!!(sl&&(sl.ok||sl.read));
// RFC-0142 §4a: the identities of this phone -- one per pairing
let ids = [];
try{ids=(JSON.parse(localStorage.getItem(IDS_KEY)||'[]')||[]).filter(x=>x&&x.id);}catch(e){}
let active = localStorage.getItem(ACT_KEY)||'';     // a device id, 'all', or '' (the browser's login)
if(active&&active!=='all'&&!ids.some(x=>x.id===active))active=ids.length?ids[0].id:'';
let all = {}, pairCode = '', pkOpt = {}, cookieOk = null, fromAll = false;
const $ = s => document.querySelector(s);
function saveIds(){try{localStorage.setItem(IDS_KEY,JSON.stringify(ids));localStorage.setItem(ACT_KEY,active);}catch(e){}}
function cur(){return ids.find(x=>x.id===active)||null;}
// stage 2b: an identity of another node carries that node's address (base);
// at home base is '' and every path stays relative
const at=(p,path)=>((p&&p.base)||'')+path;
const hostOf=b=>{try{return new URL(b).host;}catch(e){return '';}};
const PAL=['#1565c0','#6a1b9a','#00695c','#ad1457','#ef6c00','#4e342e','#37474f','#2e7d32'];
function idColour(p){let h=0;const t=(p.user||'')+'|'+(p.tenant||'')+'|'+(p.id||'');
  for(let i=0;i<t.length;i++)h=(h*31+t.charCodeAt(i))>>>0;return PAL[h%PAL.length];}
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const ub64u=t=>Uint8Array.from(atob(t.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((t.length+3)%4)),c=>c.charCodeAt(0));
// the device key: made here, never leaves the phone (IndexedDB keeps the CryptoKey itself)
function idb(){return new Promise((ok,no)=>{const r=indexedDB.open('oaap-m',1);
  r.onupgradeneeded=()=>r.result.createObjectStore('keys');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error);});}
async function keyDo(mode,fn){const db=await idb();return new Promise((ok,no)=>{const t=db.transaction('keys',mode);
  const q=fn(t.objectStore('keys'));t.oncomplete=()=>ok(q&&q.result);t.onerror=()=>no(t.error);});}
const keyPut=(id,k)=>keyDo('readwrite',s=>s.put(k,id));
const keyGet=id=>keyDo('readonly',s=>s.get(id));
const keyDel=id=>keyDo('readwrite',s=>s.delete(id));
async function renew(p){
  // D3: silently, with the device key -- no fingerprint for opening the app
  try{const k=await keyGet(p.id);if(!k){p.err='Geräteschlüssel fehlt — neu koppeln.';saveIds();return false;}
    const ts=Math.floor(Date.now()/1000);
    const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k,
      new TextEncoder().encode('oaap-device-renew|'+p.id+'|'+ts));
    const r=await fetch(at(p,'/auth/device/renew'),{method:'POST',credentials:'omit',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({device:p.id,ts:ts,sig:b64u(sig)})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok||!j.ok){p.err=j.error||('Erneuern: Fehler '+r.status);saveIds();return false;}
    p.token=j.token;p.expires=Date.parse(j.expires);p.err='';saveIds();return true;
  }catch(e){return false;}}
async function api(p,path,opts){
  // with an identity: its token, no cookie; without: the browser's login (stage 1)
  opts=Object.assign({cache:'no-store'},opts||{});
  if(!p){opts.credentials='include';return fetch(path,opts);}
  opts.credentials='omit';
  if(!p.token||!(p.expires-Date.now()>60000))await renew(p);
  const go=()=>fetch(at(p,path),Object.assign({},opts,{headers:Object.assign({},opts.headers||{},
    {'Authorization':'Bearer '+(p.token||'')})}));
  let r=await go();
  if(r.status===401&&await renew(p))r=await go();
  return r;}
function devName(){const u=navigator.userAgent;
  const os=/Android/.test(u)?'Android':/iPhone|iPad/.test(u)?'iPhone':/Windows/.test(u)?'Windows':/Mac/.test(u)?'Mac':'Gerät';
  const br=/Firefox\\//.test(u)?'Firefox':/EdgA?\\//.test(u)?'Edge':/Chrome\\//.test(u)?'Chrome':/Safari\\//.test(u)?'Safari':'';
  return os+(br?' · '+br:'');}
async function pair(code,name,base){
  // base: '' for this node, 'https://<other node>' for a pairing elsewhere (stage 2b)
  if(!window.isSecureContext||!(window.crypto&&crypto.subtle))throw new Error('Koppeln geht nur über https.');
  base=base||'';
  const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const raw=await crypto.subtle.exportKey('raw',kp.publicKey);
  let r;
  try{r=await fetch(base+'/auth/device/pair',{method:'POST',credentials:'omit',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({code:code,name:name,key:b64u(raw)})});}
  catch(e){throw new Error(base?hostOf(base)+' antwortet nicht (Adresse, oder ein Knoten vor Stufe 2b).':'Keine Verbindung.');}
  const j=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
  if(!j.ok)throw new Error(j.error||('Fehler '+r.status));
  if(ids.some(x=>x.id===j.device&&(x.base||'')!==base))throw new Error('Zufällig dieselbe Gerätekennung — bitte noch einmal koppeln.');
  await keyPut(j.device,kp.privateKey);
  const w=j.who||{};
  const p={id:j.device,token:j.token,expires:Date.parse(j.expires),user:w.user||'',tenant:w.tenant_label||'',
    label:(w.user||'')+(w.tenant_label?' · '+w.tenant_label:'')+(base?' · '+hostOf(base):''),
    passkey:false,err:'',base:base};
  ids.push(p);active=p.id;saveIds();if(base)tellForeign();return p;}
async function tellForeign(){
  // the home node's page Geräte lists this phone's pairings elsewhere -- a reminder
  // for a lost phone (§4a: one tap per node)
  const fr=ids.filter(x=>x.base).map(x=>({host:hostOf(x.base),user:x.user||''}));
  for(const p of ids.filter(x=>!x.base)){
    try{await api(p,'/auth/device/foreign',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({foreign:fr})});}catch(e){}}}
async function prepPasskey(p){
  // fetched before the tap: Safari wants credentials.create() right inside the gesture
  try{const r=await api(p,'/auth/device/passkey',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    const j=await r.json();if(j.ok)pkOpt[p.id]=j;}catch(e){}}
async function addPasskey(p){
  const o=pkOpt[p.id];if(!o)throw new Error('Keine Verbindung — gleich noch einmal.');
  delete pkOpt[p.id];
  const c=await navigator.credentials.create({publicKey:{challenge:ub64u(o.challenge),
    rp:{id:o.rp,name:'OAAP Lage'},user:{id:ub64u(o.user_handle),name:p.user||'oaap',displayName:p.label||p.user||'oaap'},
    pubKeyCredParams:[{type:'public-key',alg:-7}],attestation:'none',timeout:60000,
    authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'preferred',userVerification:'required'}}});
  const r=await api(p,'/auth/device/passkey',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({clientDataJSON:b64u(c.response.clientDataJSON),attestationObject:b64u(c.response.attestationObject)})});
  const j=await r.json().catch(()=>({}));if(!j.ok)throw new Error(j.error||('Fehler '+r.status));
  p.passkey=true;saveIds();}
// RFC-0142 §5: push per identity. One subscription per app (origin + the
// node's key) serves every identity of this node; each identity hands it
// to its own pairing, the node sends one push per subscription.
let pushInfo = {};
const canPush=()=>'serviceWorker' in navigator&&'PushManager' in window&&'Notification' in window;
async function pushGet(p){
  try{const r=await api(p,'/auth/device/push');const j=await r.json().catch(()=>({ok:false}));
    pushInfo[p.id]=j;if(j.ok&&p.push!==j.on){p.push=j.on;saveIds();}return j;}
  catch(e){return pushInfo[p.id]={ok:false,error:'Keine Verbindung'};}}
async function pushSub(key){
  const reg=await navigator.serviceWorker.ready;
  let s=await reg.pushManager.getSubscription();
  const k=s&&s.options&&s.options.applicationServerKey;
  if(s&&k&&b64u(k)!==key){await s.unsubscribe();s=null;}
  if(!s)s=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:ub64u(key)});
  return s.toJSON();}
async function pushPost(p,body){
  const r=await api(p,'/auth/device/push',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json().catch(()=>({}));if(!j.ok)throw new Error(j.error||('Fehler '+r.status));
  if(pushInfo[p.id]){pushInfo[p.id].on=j.on;pushInfo[p.id].chosen=j.chosen;}
  p.push=j.on;saveIds();return j;}
async function pushOn(p){
  // the permission first, right inside the tap (Safari wants the gesture)
  if(Notification.permission!=='granted'){const g=await Notification.requestPermission();
    if(g!=='granted')throw new Error('Benachrichtigungen sind für diese App nicht erlaubt (Einstellungen des Handys).');}
  const j=pushInfo[p.id]&&pushInfo[p.id].ok?pushInfo[p.id]:await pushGet(p);
  if(!j.ok)throw new Error(j.error||'Push ist hier nicht verfügbar.');
  const sub=await pushSub(j.key);p.pushEp=sub.endpoint;
  await pushPost(p,{sub:sub});}
async function pushOff(p){
  await pushPost(p,{sub:null});p.pushEp='';saveIds();
  if(!ids.some(x=>x.push)){try{const reg=await navigator.serviceWorker.ready;
    const s=await reg.pushManager.getSubscription();if(s)await s.unsubscribe();}catch(e){}}}
async function pushSync(){
  // the browser may renew or drop a subscription: hand the current one
  // to every identity that has push on (silently -- the permission holds)
  if(!canPush()||Notification.permission!=='granted')return;
  const on=ids.filter(x=>x.push&&!x.base);if(!on.length)return;
  try{const reg=await navigator.serviceWorker.ready;let s=await reg.pushManager.getSubscription();
    for(const p of on){if(s&&p.pushEp===s.endpoint)continue;
      const j=pushInfo[p.id]&&pushInfo[p.id].ok?pushInfo[p.id]:await pushGet(p);if(!j.ok||!j.on&&!p.pushEp)continue;
      const sub=s?s.toJSON():await pushSub(j.key);s=s||{endpoint:sub.endpoint,toJSON:()=>sub};
      await pushPost(p,{sub:sub});p.pushEp=sub.endpoint;saveIds();}}catch(e){}}
function fillPush(box,p){
  box.textContent='';
  if(p.base){box.appendChild(el('div','mute','Kein Push von '+hostOf(p.base)+
    ' — von dort bleibt die E-Mail (Push kommt nur vom Knoten dieser App).'));return;}
  if(!canPush()){box.appendChild(el('div','mute','Push geht in diesem Browser nicht'+
    (/iPhone|iPad/.test(navigator.userAgent)?' — auf dem iPhone erst „Zum Home-Bildschirm“, dann aus der App koppeln.':'.')));return;}
  const j=pushInfo[p.id];
  if(!j){box.appendChild(el('div','mute','Push: lade …'));pushGet(p).then(()=>fillPush(box,p));return;}
  if(!j.ok){box.appendChild(el('div','mute','Push: '+(j.error||'nicht verfügbar')));return;}
  const b=el('button',j.on?'btn sec':'btn',j.on?'Push ausschalten':'Push einschalten');
  b.onclick=async()=>{b.disabled=true;try{if(j.on)await pushOff(p);else await pushOn(p);warn('');}
    catch(e){warn('Push: '+(e.message||e));}fillPush(box,p);};
  box.appendChild(b);
  if(!j.on){box.appendChild(el('div','mute','Meldungen dieses Kontos zusätzlich zur E-Mail aufs Handy — nur die Betreffzeile.'));return;}
  const chosen=new Set(j.chosen||[]);
  const d=el('details','grp');const sm=el('summary');
  sm.appendChild(el('span','','Welche Meldungen: '+chosen.size+' von '+(j.types||[]).length));
  sm.appendChild(el('span','chev','›'));d.appendChild(sm);const inn=el('div','in');
  let cat='';(j.types||[]).forEach(t=>{if(t.category_word!==cat){cat=t.category_word;inn.appendChild(el('div','mute',cat));}
    const l=el('label','chk');const c=document.createElement('input');c.type='checkbox';c.checked=chosen.has(t.type);
    c.onchange=async()=>{const now=[...inn.querySelectorAll('input')].filter(x=>x.checked).map(x=>x.value);
      try{await pushPost(p,{types:now});sm.firstChild.textContent='Welche Meldungen: '+now.length+' von '+(j.types||[]).length;}
      catch(e){warn('Push: '+(e.message||e));c.checked=!c.checked;}};
    c.value=t.type;l.appendChild(c);l.appendChild(document.createTextNode(' '+t.title));inn.appendChild(l);});
  d.appendChild(inn);box.appendChild(d);}
async function forget(p){
  try{await api(p,'/auth/device/forget',{method:'POST'});}catch(e){}
  try{await keyDel(p.id);}catch(e){}
  try{localStorage.removeItem(KEY+'.'+p.id);}catch(e){}
  ids=ids.filter(x=>x!==p);delete all[p.id];
  if(active===p.id||(active==='all'&&ids.length<2))active=ids.length?ids[0].id:'';saveIds();
  if(p.base)tellForeign();}
function cacheKey(){return KEY+(active?'.'+active:'');}
function el(tag, cls, text){const e=document.createElement(tag);if(cls)e.className=cls;
  if(text!==undefined&&text!==null)e.textContent=String(text);return e;}
function hm(iso){if(!iso)return '';const d=new Date(iso);if(isNaN(d))return iso;
  return d.toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'});}
function dayTime(iso){const d=new Date(iso);if(isNaN(d))return iso||'';
  return d.toLocaleDateString('de-DE',{weekday:'short',day:'2-digit',month:'2-digit'})+' '+hm(iso);}
function entryCard(e, showInst, idp){
  const c=el('div','card row'+(e.instance&&pic.instances[e.instance]?' tap':''));
  c.appendChild(el('span','dot '+e.level));
  const t=el('div');
  if(idp){const g=el('span','tag',idp.label||idp.user);g.style.background=idColour(idp);t.appendChild(g);}
  t.appendChild(el('span','',e.text));
  const meta=[];const tl=(pic.tenants||{})[e.tenant];if(tl)meta.push(tl);
  if(e.since)meta.push('seit '+dayTime(e.since));
  if(e.when)meta.push(dayTime(e.when)+(e.who?' · '+e.who:''));
  if(meta.length)t.appendChild(el('div','mute',meta.join(' · ')));
  if(e.matter)seenLine(t,e,idp||cur());
  c.appendChild(t);
  if(e.instance&&pic.instances[e.instance]){const k=e.instance,mine=pic;
    c.onclick=()=>{if(idp){fromAll=true;active=idp.id;pic=mine;}openDetail(k);};}
  return c;}
// RFC-0142 D7, stage 3: „Lage gesehen“ -- who has seen an open matter,
// and a button for whoever has not. It mails nothing and closes nothing,
// so no fingerprint; the node judges who may.
let seenMsg = {};
function seenLine(t,e,p){
  const sn=e.seen||[];const id=(e.tenant||'')+'/'+e.matter;
  if(sn.length)t.appendChild(el('div','mute','Gesehen: '+sn.map(x=>x.person+' '+dayTime(x.at)).join(', ')));
  const m=seenMsg[id];if(m)t.appendChild(el('div',m.err?'err':'mute',m.t));
  if(!p||p.base||sn.some(x=>x.person===p.user)||(m&&!m.err))return;
  const b=el('button','btn sec','Gesehen');b.style.marginTop='6px';
  b.onclick=async ev=>{ev.stopPropagation();b.disabled=true;
    try{const r=await api(p,'/m/api/gesehen',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({tenant:e.tenant,matter:e.matter})});
      const j=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
      seenMsg[id]=j.ok?{t:j.message||'Gesehen.'}:{err:true,t:j.error||('Fehler '+r.status)};}
    catch(x){seenMsg[id]={err:true,t:x.message||String(x)};}
    render();load();};
  t.appendChild(b);}
function section(main, title, rows, empty){
  main.appendChild(el('h2','',title));
  if(!rows.length){if(empty)main.appendChild(el('div','card mute',empty));return;}
  rows.forEach(e=>main.appendChild(entryCard(e)));}
function renderLage(main){
  const u=pic.unusual||[], d=pic.deviations||[], c=pic.coming||[];
  if(!u.length&&!d.length&&!c.length){
    const k=el('div','card calm');k.appendChild(el('div','','Alles ruhig'));
    k.appendChild(el('div','mute','Nichts Auffälliges, nichts anders als üblich.'));
    main.appendChild(k);askCard(main,'Was war heute los? ');storeCard(main);return;}
  if(u.length)section(main,'Auffällig',u);
  if(d.length)section(main,'Anders als üblich',d);
  if(c.length)section(main,'Kommt',c);
  if((pic.node_switches||{}).reboot)actCard(main,'');
  if(!u.length)main.insertBefore(el('div','card mute','Nichts Auffälliges.'),main.firstChild);
  askCard(main,'Was war heute los? ');storeCard(main);}
function num(n){return (n===null||n===undefined)?'–':Number(n).toLocaleString('de-DE');}
function renderInst(main){
  const ks=Object.keys(pic.instances||{});
  const order={red:0,yellow:1,green:2,grey:3};
  ks.sort((a,b)=>(order[pic.instances[a].light]-order[pic.instances[b].light])||a.localeCompare(b));
  if(!ks.length){main.appendChild(el('div','card mute','Keine Instanzen.'));return;}
  const card=k=>{const i=pic.instances[k];
    const c=el('div','card row tap');c.appendChild(el('span','dot '+i.light));
    const t=el('div');t.style.flex='1';
    t.appendChild(el('div','',k+(i.channel==='test'?' (Test)':'')));
    const m=[i.state_text];
    if(i.views_today!==null)m.push('heute '+num(i.views_today)+(i.views_usual!==null?' (üblich '+num(i.views_usual)+')':''));
    if(i.cpu!==null)m.push('CPU '+Math.round(i.cpu)+' %');
    t.appendChild(el('div','mute',m.join(' · ')));c.appendChild(t);
    c.onclick=()=>openDetail(k);return c;};
  const tl=i=>i.label||(pic.tenants||{})[i.tenant]||i.tenant||'Knoten';
  const groups={};ks.forEach(k=>{const g=tl(pic.instances[k]);(groups[g]=groups[g]||[]).push(k);});
  const names=Object.keys(groups);
  if(names.length<2){ks.forEach(k=>main.appendChild(card(k)));storeCard(main);return;}
  // many tenants (Jörg, 29.11.): one folding group per tenant, the worst first
  const worst=g=>Math.min(...groups[g].map(k=>order[pic.instances[k].light]));
  names.sort((a,b)=>(worst(a)-worst(b))||a.localeCompare(b));
  const word=['rot','gelb','grün','grau'];
  names.forEach(g=>{const d=el('details','grp');if(opened[g])d.open=true;
    const s=el('summary');s.appendChild(el('span','dot '+['red','yellow','green','grey'][worst(g)]));
    const t=el('div');t.appendChild(el('div','',g));
    const cnt=[0,0,0,0];groups[g].forEach(k=>cnt[order[pic.instances[k].light]]++);
    const m=[groups[g].length+(groups[g].length===1?' Instanz':' Instanzen')];
    cnt.forEach((n,x)=>{if(n&&x<2)m.push(n+' '+word[x]);});
    t.appendChild(el('div','mute',m.join(' · ')));s.appendChild(t);s.appendChild(el('span','chev','›'));
    d.appendChild(s);const inner=el('div','in');groups[g].forEach(k=>inner.appendChild(card(k)));d.appendChild(inner);
    d.addEventListener('toggle',()=>{if(d.open)opened[g]=1;else delete opened[g];
      try{localStorage.setItem(OPEN_KEY,JSON.stringify(opened));}catch(e){}});
    main.appendChild(d);});
  storeCard(main);}
// RFC-0142 §7: „Frag den Assistenten“ -- the tenant's chat with a started
// question (the chat's ?frage=: a draft of a new conversation, never sent by
// itself). The chat reads the picture with its tools (source `lage`) and
// proposes; the buttons stay here. Only where the node names a chat.
function askCard(main,frage){
  const c=(who||{}).chat;if(!c||active==='all')return;
  const k=el('div','card links');const a=el('a','','Frag den Assistenten');
  a.href=c.replace(/[/]+$/,'')+'/?frage='+encodeURIComponent(frage)+'&kontext=lage';
  a.target='_blank';a.rel='noopener';k.appendChild(a);main.appendChild(k);}
function storeCard(main){
  main.appendChild(el('h2','','Store'));
  const c=el('div','card links');
  [['/store?care=update','Apps mit Update'],['/store?care=security','Apps mit offenen Sicherheitsmeldungen'],
   ['/store/laeufe','Läufe (alle aktualisieren, übernehmen, neu bauen)']].forEach(x=>{
    const a=el('a','',x[1]);a.href=x[0];c.appendChild(a);});
  main.appendChild(c);}
// RFC-0142 stage 4 / RFC-0144 §4: the screen *Kampagnen* -- what the links
// and campaigns this person may read did: today, the last 7 days against the
// 7 before, the best day, 14 days as bars. Counts only.
async function fetchCamp(){
  if(active==='all')return;
  try{const r=await api(cur(),'/m/api/kampagnen');
    const ct=r.headers.get('content-type')||'';
    const j=ct.includes('json')?await r.json().catch(()=>({ok:false})):{ok:false,error:'Anmeldung abgelaufen'};
    if(!j.ok){campErr=j.error||('Fehler '+r.status);camp=null;}else{camp=j;campErr='';}}
  catch(e){campErr='Keine Verbindung — die Kampagnen kommen, wenn das Netz wieder da ist.';}
  if(view==='link'&&!detail&&!busy())render();}
function shortDay(d){const x=String(d||'').split('-');return x.length===3?x[2]+'.'+x[1]+'.':String(d||'');}
function spark(series){const top=Math.max(1,...series);const b=el('div','bars');b.style.height='36px';b.style.gap='2px';
  series.forEach(v=>{const bar=el('div');bar.style.height=Math.max(3,Math.round(v*100/top))+'%';
    if(!v)bar.style.opacity='.25';b.appendChild(bar);});return b;}
function sevenLine(x){return '7 Tage '+num(x.last7)+' (davor '+num(x.prev7)+')';}
function campCard(c){const d=el('div','card');
  const t=el('div','',c.title);t.style.paddingLeft=((c.depth-1)*14)+'px';d.appendChild(t);
  d.appendChild(el('div','mute',[sevenLine(c),'gesamt '+num(c.total),c.archived?'archiviert':''].filter(Boolean).join(' · ')));
  if(c.series&&c.series.length)d.appendChild(spark(c.series));return d;}
function linkCard(l){const c=el('div','card');
  const top=el('div','row');const t=el('div');t.style.flex='1';t.style.minWidth='0';
  t.appendChild(el('div','',l.title||l.url));
  t.appendChild(el('div','mute',[l.title?l.url:'',l.channel,l.campaign].filter(Boolean).join(' · ')));
  top.appendChild(t);if(l.paused){const g=el('span','tag','pausiert');g.style.background='var(--grey)';top.appendChild(g);}c.appendChild(top);
  const m=['heute '+num(l.today),sevenLine(l)];if(l.best&&l.best[1])m.push('bester Tag '+shortDay(l.best[0])+' ('+num(l.best[1])+')');
  c.appendChild(el('div','mute',m.join(' · ')));
  const to=el('div','mute','→ '+l.target);to.style.wordBreak='break-all';c.appendChild(to);
  if(l.series&&l.series.length)c.appendChild(spark(l.series));
  linkActs(c,l);return c;}
function linkActs(c,l){
  // pause, resume, retarget -- with the fingerprint, like every action (§6);
  // only who may (the node judges again)
  if(!l.may)return;
  const p=cur(),mk='L:'+l.id,k=l.owner;
  const say=t=>{const d=el('div','mute',t);d.style.marginTop='6px';c.appendChild(d);};
  if(!p)return say('Pausieren und Umleiten gehen mit einem gekoppelten Konto und Fingerabdruck.');
  if(p.base)return say('Pausieren und Umleiten gehen in der App von '+hostOf(p.base)+'.');
  if(!p.passkey)return say('Für Pausieren und Umleiten zuerst unter Konten „Fingerabdruck hinterlegen“.');
  const m=actMsg[mk];if(m){const d=el('div',m.err?'err':'',m.t);d.style.marginTop='6px';c.appendChild(d);}
  const row=el('div');row.style.cssText='display:flex;flex-wrap:wrap;gap:8px;margin-top:8px';c.appendChild(row);
  const btn=(t,fn,sec)=>{const b=el('button','btn'+(sec?' sec':''),t);b.onclick=fn;row.appendChild(b);};
  if(pend&&pend.mk===mk){
    if(pend.retarget){const lab=el('label','f','Neues Ziel (https://…)');const inp=el('input');inp.type='url';
      inp.inputMode='url';inp.autocapitalize='none';inp.value=l.target;lab.appendChild(inp);c.insertBefore(lab,row);
      btn('Weiter',()=>{const v=inp.value.trim();
        if(!v.startsWith('https://')||v.indexOf(' ')>=0){warn('Das Ziel muss mit https:// beginnen.');return;}
        if(v===l.target){warn('Das ist das bisherige Ziel.');return;}
        warn('');ask(p,k,'shortlink-retarget',{link:l.id,url:l.url,from:l.target,to:v},mk);});}
    else if(!pend.q)c.insertBefore(el('div','mute','Frage den Knoten …'),row);
    else{const d=el('div','',pend.q.title);d.style.marginTop='6px';d.style.wordBreak='break-all';c.insertBefore(d,row);
      btn('Mit Fingerabdruck bestätigen',confirmAct);}
    btn('Abbrechen',()=>{pend=null;render();},true);return;}
  btn(l.paused?'Fortsetzen':'Pausieren',()=>ask(p,k,l.paused?'shortlink-resume':'shortlink-pause',
    {link:l.id,url:l.url},mk),!l.paused);
  btn('Ziel ändern',()=>{pend={mk:mk,k:k,p:p,retarget:true};delete actMsg[mk];render();},true);}
function renderLink(main){
  if(made||linkForm)return renderLinkForm(main);
  if(sl&&sl.ok){const b=el('button','btn','Neuer Kurzlink');b.onclick=()=>{linkForm=true;render();};main.appendChild(b);}
  if(!camp){main.appendChild(el('div','card mute',campErr||'Lade die Kampagnen …'));return;}
  const gs=camp.groups||[];
  if(!gs.length){main.appendChild(el('div','card mute',camp.why||'Noch keine Kurzlinks.'));return;}
  const many=gs.length>1||gs.some(g=>g.instance);
  gs.forEach(g=>{const pre=many?g.title+' · ':'';
    if(g.problem)main.appendChild(el('div','card err',g.problem));
    const cs=(g.campaigns||[]).filter(c=>!c.archived||c.last7||c.prev7);
    if(cs.length){main.appendChild(el('h2','',pre+'Kampagnen'));cs.forEach(c=>main.appendChild(campCard(c)));}
    main.appendChild(el('h2','',pre+'Kurzlinks'));
    if(!(g.links||[]).length)main.appendChild(el('div','card mute','Keine Kurzlinks.'));
    (g.links||[]).forEach(l=>main.appendChild(linkCard(l)));});
  main.appendChild(el('div','mute',(camp.through?'Zahlen bis '+shortDay(camp.through)+', „heute“ live. ':'')+
    'Ein Link wird nie gelöscht, nur pausiert.'));
  askCard(main,'Welche Aktion lief diese Woche gut? ');}
function renderLinkForm(main){
  // Jörg, 29.11.: posts entstehen am Handy -- den Link gleich hier machen und teilen
  if(!sl||!sl.ok){linkForm=false;main.appendChild(el('div','card mute',(sl&&sl.why)||'Hier lassen sich keine Kurzlinks anlegen.'));return;}
  if(made){const c=el('div','card');c.appendChild(el('div','mute','Neuer Kurzlink'));
    const u=el('div','big',made.url||made.message);c.appendChild(u);
    if(made.qr){const q=el('div','qr');q.innerHTML=made.qr;c.appendChild(q);}
    const row=el('div');row.style.marginTop='10px';
    if(made.url&&navigator.share){const b=el('button','btn','Teilen');
      b.onclick=()=>navigator.share({url:made.url,title:made.title||undefined}).catch(()=>null);row.appendChild(b);}
    if(made.url){const b=el('button','btn sec','Kopieren');b.onclick=()=>{
      (navigator.clipboard?navigator.clipboard.writeText(made.url):Promise.reject()).then(()=>{b.textContent='Kopiert';},
        ()=>{const r=document.createRange();r.selectNodeContents(u);const s=getSelection();s.removeAllRanges();s.addRange(r);});};row.appendChild(b);}
    const n=el('button','btn sec','Noch einen');n.onclick=()=>{made=null;render();};row.appendChild(n);
    const bk=el('button','btn sec','Zu den Kampagnen');bk.onclick=()=>{made=null;linkForm=false;render();fetchCamp();};row.appendChild(bk);
    c.appendChild(row);c.appendChild(el('div','mute','Ziel: '+made.target));main.appendChild(c);return;}
  const f=el('form','card');
  const fld=(lab,inp)=>{const l=el('label','f',lab);l.appendChild(inp);f.appendChild(l);return inp;};
  // stage 4: a bound Verantwortliche makes the link for one of THEIR instances
  let inst=null;
  if(sl.instances&&sl.instances.length){inst=document.createElement('select');sl.instances.forEach(x=>{
    const o=document.createElement('option');o.value=x[0];o.textContent=x[1];inst.appendChild(o);});fld('Für die Instanz',inst);}
  const t=document.createElement('input');t.type='url';t.required=true;t.placeholder='https://…';t.autocomplete='url';
  t.inputMode='url';t.pattern='https://.+';fld('Ziel (https://…)',t);
  const ti=document.createElement('input');ti.maxLength=200;ti.placeholder='z. B. Post Sommerfest';fld('Titel',ti);
  const ch=document.createElement('select');(sl.channels||[]).forEach(x=>{const o=document.createElement('option');
    o.value=x[0];o.textContent=x[1];if(x[0]==='social')o.selected=true;ch.appendChild(o);});fld('Kanal',ch);
  const go=el('button','btn','Kurzlink anlegen');go.type='submit';f.appendChild(go);
  const no=el('button','btn sec','Abbrechen');no.type='button';no.onclick=()=>{linkForm=false;render();};f.appendChild(no);
  f.appendChild(el('div','mute',(sl.service?'Beim Kurzlinkdienst '+sl.service+'. ':'')+'Ein Link wird nie gelöscht, nur pausiert — unter Kampagnen.'));
  f.onsubmit=async ev=>{ev.preventDefault();go.disabled=true;go.textContent='Lege an …';
    const body={target:t.value,title:ti.value,channel:ch.value};if(inst)body.instance=inst.value;
    try{const r=await api(cur(),'/m/api/kurzlink',{method:'POST',
        headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      const j=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
      if(!j.ok){warn(j.error||('Fehler '+r.status));go.disabled=false;go.textContent='Kurzlink anlegen';return;}
      warn('');made=Object.assign({title:ti.value},j);render();
    }catch(e){warn('Keine Verbindung — nichts angelegt.');go.disabled=false;go.textContent='Kurzlink anlegen';}};
  main.appendChild(f);}
// RFC-0144 §4: the tenant's campaigns, the last 7 full days (UTC) against the 7 before
function campNums(main){
  const cs=pic.campaigns||{};const ts=Object.keys(cs);if(!ts.length)return;
  ts.forEach(t=>{const g=cs[t];const c=el('div','card');
    c.appendChild(el('div','mute','Kampagnen, 7 Tage bis '+new Date(g.through+'T12:00:00Z').toLocaleDateString('de-DE')
      +(pic.scope==='node'&&ts.length>1?' · '+g.label:'')));
    const kv=el('div','kv');kv.style.marginTop='6px';
    const add=(a,b)=>{kv.appendChild(el('b','',a));kv.appendChild(el('span','',b));};
    add('Alle',num(g.last7)+' Aufrufe (Vorwoche '+num(g.prev7)+')'+(g.arrived7?', '+num(g.arrived7)+' angekommen, '+num(g.stayed7)+' geblieben':''));
    (g.rows||[]).forEach(r=>add(r.title,num(r.last7)+' (Vorwoche '+num(r.prev7)+')'+(r.arrived7?' · '+num(r.arrived7)+' angekommen, '+num(r.stayed7)+' geblieben':'')));
    if(g.more)add('…','und '+g.more+' weitere');
    c.appendChild(kv);main.appendChild(c);});}
function renderWoche(main){
  section(main,'Anders als üblich',pic.deviations||[],'Nichts war anders als üblich.');
  campNums(main);
  section(main,'Was passiert ist',pic.happened||[],'Keine Aktionen in den letzten sieben Tagen.');
  askCard(main,'Was war diese Woche anders als üblich? ');}
function renderDetail(main,k){
  const i=pic.instances[k];if(!i){detail=null;return render();}
  const c=el('div','card');const r=el('div','row');r.appendChild(el('span','dot '+i.light));
  r.appendChild(el('div','',i.state_text+(i.channel==='test'?' · Test':' · Produktion')));c.appendChild(r);
  const kv=el('div','kv');kv.style.marginTop='10px';
  const add=(a,b)=>{kv.appendChild(el('b','',a));kv.appendChild(el('span','',b));};
  if(i.label&&pic.scope==='node')add('Mandant',i.label);
  if(i.views_today!==null)add('Heute',num(i.views_today)+' Aufrufe'+(i.views_usual!==null?' (üblich '+num(i.views_usual)+')':''));
  if(i.views_week!==null)add('7 Tage',num(i.views_week)+(i.views_week_usual!==null?' (üblich '+num(i.views_week_usual)+')':''));
  if(i.cpu!==null)add('CPU',Math.round(i.cpu)+' %');
  if(i.mem!==null)add('Speicher',Math.round(i.mem)+' MB');
  c.appendChild(kv);main.appendChild(c);
  if(i.days7&&i.days7.length){const s=el('div','card');s.appendChild(el('div','mute','Aufrufe, 7 Tage'));
    const top=Math.max(1,...i.days7.map(x=>x[1]));const b=el('div','bars');const d=el('div','days');
    i.days7.forEach(x=>{const bar=el('div');bar.style.height=Math.round(x[1]*100/top)+'%';
      bar.title=x[0]+': '+x[1];b.appendChild(bar);
      d.appendChild(el('span','',new Date(x[0]+'T12:00:00Z').toLocaleDateString('de-DE',{weekday:'short'})));});
    s.appendChild(b);s.appendChild(d);main.appendChild(s);}
  if(i.check){const s=el('div','card');s.appendChild(el('div','mute','Seiten-Check'+(i.check.at?' vom '+dayTime(i.check.at):'')));
    s.appendChild(el('div','',i.check.red+' rot · '+i.check.yellow+' gelb'));
    const L=i.check.lights||{};const ls=Object.keys(L).filter(a=>L[a]);
    if(ls.length){const r2=el('div','row');r2.style.flexWrap='wrap';r2.style.marginTop='6px';
      ls.forEach(a=>{const x=el('span','row');x.style.alignItems='center';x.style.gap='4px';
        x.appendChild(el('span','dot '+L[a]));x.appendChild(el('span','mute',a));r2.appendChild(x);});s.appendChild(r2);}
    main.appendChild(s);}
  const mine=e=>e.instance===k;
  const rows=[...(pic.unusual||[]).filter(mine),...(pic.deviations||[]).filter(mine),...(pic.coming||[]).filter(mine)];
  if(rows.length)section(main,'Lage',rows);
  const h=(pic.happened||[]).filter(mine);if(h.length)section(main,'Diese Woche',h);
  actCard(main,k);
  const a=el('div','card');const l=el('a','','Im Portal öffnen');l.href=at(cur(),'/instances/'+encodeURIComponent(k));
  a.appendChild(l);main.appendChild(a);
  askCard(main,'Wie steht es um die Instanz „'+k+'“? ');}
// RFC-0142 §6, stage 3: actions. A tap asks the node for a question bound
// to exactly this action; a second tap answers it with the fingerprint
// (Safari wants credentials.get() right inside the gesture), and the
// answer rides with the action to /m/api -- the node checks both.
let pend = null, actMsg = {};
// `mk` names where the question and its answer show: the instance's card
// (its key), or one short link's (stage 4: 'L:'+id)
async function ask(p,k,action,params,mk){
  mk=(mk===undefined)?k:mk;
  if(action==='maintenance'&&params.on&&params.message===undefined){
    pend={k:k,mk:mk,p:p,action:action,params:params,text:true};render();return;}
  const body=JSON.stringify({instance:k,action:action,params:params});
  pend={k:k,mk:mk,p:p,action:action,params:params,body:body,q:null};delete actMsg[mk];render();
  try{const r=await api(p,'/auth/device/confirm',{method:'POST',headers:{'Content-Type':'application/json'},body:body});
    const q=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
    if(!q.ok)throw new Error(q.error||('Fehler '+r.status));
    if(pend&&pend.mk===mk&&pend.body===body)pend.q=q;}
  catch(e){pend=null;actMsg[mk]={err:true,t:e.message||String(e)};}
  render();}
async function confirmAct(){
  const x=pend;if(!x||!x.q)return;let m;
  try{const c=await navigator.credentials.get({publicKey:{challenge:ub64u(x.q.challenge),rpId:x.q.rp,
      allowCredentials:[{type:'public-key',id:ub64u(x.q.credential)}],userVerification:'required',timeout:60000}});
    const proof=b64u(new TextEncoder().encode(JSON.stringify({id:b64u(c.rawId),
      clientDataJSON:b64u(c.response.clientDataJSON),authenticatorData:b64u(c.response.authenticatorData),
      signature:b64u(c.response.signature)})));
    const r=await api(x.p,'/m/api/aktion',{method:'POST',
      headers:{'Content-Type':'application/json','X-OAAP-Device-Proof':proof},body:x.body});
    const j=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
    m=j.ok?{t:j.message||'Erledigt.'}:{err:true,t:j.error||('Fehler '+r.status)};}
  catch(e){m={err:true,t:(e&&e.name==='NotAllowedError')?'Abgebrochen — nichts geschehen.':(e.message||String(e))};}
  pend=null;actMsg[x.mk]=m;render();load();if(view==='link')fetchCamp();}
function actCard(main,k){
  const p=cur();const c=el('div','card');c.appendChild(el('div','mute','Aktionen'));main.appendChild(c);
  const say=t=>{const d=el('div','mute',t);d.style.marginTop='6px';c.appendChild(d);};
  if(!p)return say('Aktionen gehen mit einem gekoppelten Konto und Fingerabdruck — unter Konten koppeln.');
  if(p.base)return say('Aktionen für '+hostOf(p.base)+' gehen in dessen eigener App oder im Portal.');
  if(!p.passkey)return say('Für Aktionen zuerst unter Konten „Fingerabdruck hinterlegen“.');
  const m=actMsg[k];if(m){const d=el('div',m.err?'err':'',m.t);d.style.marginTop='6px';c.appendChild(d);}
  const row=el('div');row.style.cssText='display:flex;flex-wrap:wrap;gap:8px;margin-top:10px';c.appendChild(row);
  const btn=(t,fn,sec)=>{const b=el('button','btn'+(sec?' sec':''),t);b.onclick=fn;row.appendChild(b);return b;};
  if(pend&&pend.mk===k){
    if(pend.text){const l=el('label','f','Satz für Besucher (freiwillig)');const inp=el('input');inp.maxLength=500;
      inp.placeholder='Wir sind gleich wieder da.';l.appendChild(inp);c.insertBefore(l,row);
      btn('Weiter',()=>{const x=pend;ask(x.p,k,x.action,Object.assign({},x.params,{message:inp.value.trim()}));});}
    else if(!pend.q){const d=el('div','mute','Frage den Knoten …');c.insertBefore(d,row);}
    else{const d=el('div','',pend.q.title+(k?' — '+k:''));d.style.marginTop='6px';c.insertBefore(d,row);
      btn('Mit Fingerabdruck bestätigen',confirmAct);}
    btn('Abbrechen',()=>{pend=null;render();},true);return;}
  const go=(a,prm)=>()=>ask(p,k,a,prm);
  if(k===''){// stage 3, third part: the node's own -- the planned reboot
    const rb=(pic.node_switches||{}).reboot;
    if(rb)btn('Neustart um einen Tag verschieben ('+rb.at+' → '+rb.to+')',go('reboot-postpone',{at:rb.at,to:rb.to}));
    return;}
  const s=(pic.switches||{})[k]||{};
  // stage 3, third part: a bound person sees what the binding allows
  // (`may`, bindings.ACTIONS); an administrator gets no list -- everything
  const can=a=>!s.may||s.may.indexOf(a)>=0;let any=false;
  const b2=(a,t,fn,sec)=>{if(can(a)){any=true;btn(t,fn,sec);}};
  if(s.asleep){b2('wake','Aufwecken',go('wake',{}));if(!any)say('Aufwecken darf hier, wer die Instanz betreut.');return;}
  b2('maintenance',s.maintenance?'Wartung aus':'Wartung an',go('maintenance',{on:!s.maintenance}));
  b2('restart','Neu starten',go('restart',{}),true);
  b2('login-required',s.login?'Anmeldung freigeben':'Anmeldung erzwingen',go('login-required',{on:!s.login}),true);
  if(s.ai!=='all')b2('ai-fetchers','Alle KI-Abrufer sperren',go('ai-fetchers',{level:'all'}),true);
  if(s.ai)b2('ai-fetchers','KI-Abrufer zulassen',go('ai-fetchers',{level:''}),true);
  b2('site-check:run','Seiten-Check jetzt prüfen',go('site-check',{op:'run'}),true);
  // stage 3, second part: versions, each with from -> to on the button and
  // again in the question; only where a way exists (F1)
  const pr=s.promote,bk=s.back;
  if(pr)b2('promote','Test → Produktion ('+pr.now+' → '+pr.version+')',
    go('promote',{from:pr.from,version:pr.version,now:pr.now}));
  if(bk)b2('rollback','Zurück auf '+bk.version+' (läuft: '+bk.now+')',
    go('rollback',{artifact:bk.artifact,version:bk.version,now:bk.now}),true);
  if(s.image_back)b2('rebuild','Zurück auf das vorige Abbild',go('rebuild-back',{}),true);
  if(!any)say('Als Beobachter liest du die Lage dieser Instanz; schalten dürfen Betreuer und Verantwortliche.');}
function renderIds(main){
  // RFC-0142 §4a: the identities of this phone, „Alle“, and a new pairing
  main.appendChild(el('h2','','Konten auf diesem Handy'));
  const pick=(id)=>{active=id;saveIds();view='lage';detail=null;pic=null;camp=null;linkForm=false;made=null;restore();load();};
  if(ids.length>1){const c=el('div','card tap idc');
    c.appendChild(el('span','sw'));c.lastChild.style.background='linear-gradient(90deg,'+ids.map(idColour).join(',')+')';
    const t=el('div');t.appendChild(el('div','','Alle'));t.appendChild(el('div','mute','Die Lage aller Konten zusammen'));
    c.appendChild(t);if(active==='all')c.appendChild(el('b','','✓'));c.onclick=()=>pick('all');main.appendChild(c);}
  ids.forEach(p=>{const c=el('div','card');const top=el('div','idc tap');
    const sw=el('span','sw');sw.style.background=idColour(p);top.appendChild(sw);
    const t=el('div');t.style.flex='1';t.appendChild(el('div','',p.label||p.user));
    t.appendChild(el('div','mute',[p.user,p.role,p.base?'Knoten '+hostOf(p.base):
      p.passkey?'Fingerabdruck hinterlegt':'ohne Fingerabdruck'].filter(Boolean).join(' · ')));
    if(p.err)t.appendChild(el('div','err',p.err));
    top.appendChild(t);if(active===p.id)top.appendChild(el('b','','✓'));top.onclick=()=>pick(p.id);c.appendChild(top);
    const row=el('div');row.style.marginTop='8px';
    if(!p.base&&!p.passkey&&window.PublicKeyCredential){const b=el('button','btn','Fingerabdruck hinterlegen');
      if(!pkOpt[p.id])prepPasskey(p);
      b.onclick=async()=>{b.disabled=true;try{await addPasskey(p);warn('');}catch(e){warn('Fingerabdruck: '+(e.message||e));
        prepPasskey(p);}render();};row.appendChild(b);}
    const out=el('button','btn sec','Abmelden');out.onclick=async()=>{
      if(!confirm('„'+(p.label||p.user)+'“ auf diesem Handy abmelden? Die Kopplung endet auch im Portal.'))return;
      out.disabled=true;await forget(p);pic=null;restore();if(ids.length||active==='')load();render();};
    row.appendChild(out);c.appendChild(row);
    const pb=el('div');pb.style.marginTop='8px';fillPush(pb,p);c.appendChild(pb);main.appendChild(c);});
  if(cookieOk){const c=el('div','card tap idc');c.appendChild(el('span','sw grey'));
    const t=el('div');t.appendChild(el('div','','Anmeldung im Browser'));
    t.appendChild(el('div','mute','ohne Kopplung, so lange die Anmeldung gilt'));c.appendChild(t);
    if(active==='')c.appendChild(el('b','','✓'));c.onclick=()=>pick('');main.appendChild(c);}
  main.appendChild(el('h2','',ids.length?'Weiteres Konto koppeln':'Handy koppeln'));
  const f=el('form','card');
  const fld=(lab,inp)=>{const l=el('label','f',lab);l.appendChild(inp);f.appendChild(l);return inp;};
  const code=document.createElement('input');code.required=true;code.autocomplete='one-time-code';
  code.autocapitalize='characters';code.placeholder='z. B. K7PM 4QXA';code.value=pairCode;fld('Code aus dem Portal (Geräte → Handy koppeln)',code);
  const nm=document.createElement('input');nm.maxLength=60;nm.value=devName();fld('Name dieses Handys (im Portal sichtbar)',nm);
  const go=el('button','btn','Koppeln');go.type='submit';f.appendChild(go);
  f.appendChild(el('div','mute','Ein anderes Konto: im Portal mit dem anderen Konto anmelden, dort einen Code erzeugen.'));
  f.onsubmit=async ev=>{ev.preventDefault();go.disabled=true;go.textContent='Kopple …';
    try{await pair(code.value,nm.value);pairCode='';warn('');view='ids';pic=null;await load();render();}
    catch(e){warn(e.message||String(e));go.disabled=false;go.textContent='Koppeln';}};
  main.appendChild(f);
  // stage 2b: another node in this app -- its address (or the link of its
  // QR code, which carries the code too) and a code from ITS portal
  main.appendChild(el('h2','','Anderen Knoten koppeln'));
  const f2=el('form','card');
  const fld2=(lab,inp)=>{const l=el('label','f',lab);l.appendChild(inp);f2.appendChild(l);return inp;};
  const adr=document.createElement('input');adr.required=true;adr.inputMode='url';adr.autocapitalize='none';
  adr.placeholder='z. B. oaap.example.de';fld2('Adresse des anderen Knotens (oder der Link seines QR-Codes)',adr);
  const code2=document.createElement('input');code2.autocomplete='one-time-code';code2.autocapitalize='characters';
  code2.placeholder='z. B. K7PM 4QXA';fld2('Code aus dem Portal jenes Knotens (Geräte → Handy koppeln)',code2);
  const go2=el('button','btn','Koppeln');go2.type='submit';f2.appendChild(go2);
  f2.appendChild(el('div','mute','Jener Knoten erscheint hier als eigenes Konto und unter „Alle“. Push kommt nur von '+
    location.host+'; von dort bleibt die E-Mail.'));
  f2.onsubmit=async ev=>{ev.preventDefault();let base='',c=code2.value.trim();
    try{const a=adr.value.trim();const u=new URL(/^https?:[/][/]/i.test(a)?a:'https://'+a);
      if(!c)c=u.searchParams.get('pair')||'';base='https://'+u.host;}
    catch(e){warn('Das ist keine Adresse.');return;}
    if(!c){warn('Der Code fehlt.');return;}
    if(hostOf(base)===location.host)base='';     // the own node after all
    go2.disabled=true;go2.textContent='Kopple …';
    try{await pair(c,nm.value,base);warn('');view='ids';pic=null;await load();render();}
    catch(e){warn(e.message||String(e));go2.disabled=false;go2.textContent='Koppeln';}};
  main.appendChild(f2);}
function renderAll(main){
  const rows=[];const order={red:0,yellow:1,info:2,green:3,grey:4};
  ids.forEach(p=>{const q=all[p.id];if(!q||!q.pic)return;
    ['unusual','deviations','coming'].forEach(k=>(q.pic[k]||[]).forEach(e=>rows.push([e,p,q.pic])));});
  ids.forEach(p=>{const q=all[p.id];if(q&&q.error){const c=el('div','card');const g=el('span','tag',p.label||p.user);
    g.style.background=idColour(p);c.appendChild(g);c.appendChild(el('span','err',q.error));main.appendChild(c);}});
  if(!rows.length){const k=el('div','card calm');k.appendChild(el('div','','Alles ruhig'));
    k.appendChild(el('div','mute','In keinem Konto etwas Auffälliges.'));main.appendChild(k);return;}
  rows.sort((a,b)=>(order[a[0].level]??5)-(order[b[0].level]??5));
  main.appendChild(el('h2','','Auffällig, alle Konten'));
  const keep=pic;rows.forEach(r=>{pic=r[2];main.appendChild(entryCard(r[0],false,r[1]));});pic=keep;}
function header(){
  const p=cur();const w=(p&&p.who)||who||{};
  const place=w.node||NODE||'';
  $('#title').textContent=detail||(w.node?'Lage · '+w.node:w.tenant_label?'Lage · '+w.tenant_label:NAME);
  const band=$('#band');band.hidden=!p&&active!=='all';
  band.style.background=active==='all'?'linear-gradient(90deg,'+ids.map(idColour).join(',')+')':p?idColour(p):'';
  if(w.colour){document.documentElement.style.setProperty('--bar',w.colour);
    const m=document.querySelector('meta[name=theme-color]');if(m)m.content=w.colour;}
  $('#who').textContent=active==='all'?'Alle':p?(p.label||p.user):(ids.length?'Browser':'Konten');
  return place;}
function render(){
  const main=$('#main');main.textContent='';
  const place=header();
  $('#nav').style.display=view==='ids'?'none':'';
  document.querySelectorAll('nav button').forEach(b=>{b.hidden=(active==='all'&&b.dataset.v!=='lage')||
    (b.dataset.v==='link'&&!slOn());});
  if(view==='ids'){$('#back').hidden=false;$('#title').textContent='Konten';
    $('#sub').textContent=place;renderIds(main);window.scrollTo(0,0);return;}
  if(active==='all'&&!detail){$('#back').hidden=true;
    $('#sub').textContent=ids.length+' Konten'+(stale?' (offline)':'');renderAll(main);window.scrollTo(0,0);return;}
  if(!pic){main.appendChild(el('div','card calm mute','Noch keine Lage.'));return;}
  const where=pic.scope==='node'?'ganzer Knoten':'Mandant '+(pic.label||pic.scope);
  $('#sub').textContent=(place?place+' · ':'')+where+' · Stand '+hm(pic.measured)+(stale?' (offline)':'');
  $('#back').hidden=!detail;if(detail)$('#title').textContent=detail;
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.v===view));
  if(detail)return renderDetail(main,detail);
  if(view==='lage')renderLage(main);else if(view==='inst')renderInst(main);
  else if(view==='link')renderLink(main);else renderWoche(main);
  window.scrollTo(0,0);}
function openDetail(k){detail=k;history.pushState({d:k},'');render();}
$('#back').onclick=()=>{if(view==='ids'){view='lage';render();}else history.back();};
$('#who').onclick=()=>{view='ids';detail=null;render();};
window.onpopstate=()=>{detail=null;if(fromAll){fromAll=false;active='all';}render();};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{view=b.dataset.v;
  if(detail){detail=null;history.back();}render();if(view==='link'&&!linkForm&&!made)fetchCamp();});
function warn(t){const w=$('#warn');w.hidden=!t;w.textContent=t||'';}
const busy=()=>(view==='link'&&!detail&&(linkForm||!!made))||view==='ids'||!!pend;
async function fetchLage(p){
  // one identity's picture -> {pic, who, sl} or {error, login}
  const r=await api(p,'/m/api/lage');
  const ct=r.headers.get('content-type')||'';
  if(r.redirected||!ct.includes('json'))return {error:'Anmeldung abgelaufen',login:true};
  const j=await r.json().catch(()=>({ok:false}));
  if(!r.ok||!j.ok)return {error:j.error||(p&&p.err)||('Fehler '+r.status),login:r.status===401};
  if(j.view){j.view.switches=j.switches||{};j.view.node_switches=j.node_switches||{};}
  if(p){p.who=j.who;p.role=(j.who||{}).role||'';
    if(j.who&&j.who.tenant_label&&!p.tenant){p.tenant=j.who.tenant_label;}saveIds();}
  return {pic:j.view,who:j.who,sl:j.shortlinks||null,note:j.note};}
async function loadAll(){
  const res=await Promise.all(ids.map(p=>fetchLage(p).catch(()=>({error:'Keine Verbindung',off:true}))));
  ids.forEach((p,x)=>{const q=res[x];if(q.pic!==undefined||!all[p.id])all[p.id]=q;
    else all[p.id]=Object.assign({},all[p.id],{error:q.error});
    if(q.pic)try{localStorage.setItem(KEY+'.'+p.id,JSON.stringify({pic:q.pic,who:q.who}));}catch(e){}});
  stale=res.every(q=>q.off);warn(stale?'Keine Verbindung — letzte bekannte Lage.':'');if(!busy())render();}
async function load(){
  if(active==='all')return loadAll().catch(()=>null);
  try{
    const p=cur();
    const q=await fetchLage(p);
    if(q.error){
      if(!p&&q.login){cookieOk=false;
        if(!pic){view='ids';warn(ids.length?'':'Dieses Handy ist noch nicht gekoppelt — Code aus dem Portal eingeben, '+
          'oder im Browser anmelden.');if(!ids.length){const a=el('a','',' Anmelden');a.href='/';$('#warn').appendChild(a);}
          render();return;}
        warn('Anmeldung abgelaufen — bitte neu öffnen.');const a=el('a','',' Anmelden');a.href='/';$('#warn').appendChild(a);}
      else warn((p?(p.label||p.user)+': ':'')+q.error);
      stale=true;if(!busy())render();return;}
    if(!p)cookieOk=true;
    pic=q.pic;who=q.who;sl=q.sl;stale=false;warn('');
    $('#navlink').hidden=!slOn();if(view==='link'&&!slOn())view='lage';
    if(view==='link'&&!(sl&&sl.ok))linkForm=false;
    const j={note:q.note};
    try{localStorage.setItem(cacheKey(),JSON.stringify({pic:pic,who:who}));}catch(e){}
    if(!pic){warn(j.note||'Die Lage wird gerade zum ersten Mal berechnet.');}
    // the minute's reload must not wipe a link being typed or just made
    if(view==='link'&&!detail&&!busy())fetchCamp();
    if(view==='link'&&!detail&&(linkForm||made)&&sl&&sl.ok){if(pic)$('#sub').textContent=(NODE?NODE+' · ':'')+
      (pic.scope==='node'?'ganzer Knoten':'Mandant '+(pic.label||pic.scope))+' · Stand '+hm(pic.measured);return;}
    render();
  }catch(e){stale=true;warn('Keine Verbindung — letzte bekannte Lage.');if(!busy())render();}
}
function restore(){
  // the last picture of the active identity (offline opening)
  if(active==='all'){ids.forEach(p=>{try{const s=JSON.parse(localStorage.getItem(KEY+'.'+p.id)||'null');
    if(s&&!all[p.id])all[p.id]={pic:s.pic,who:s.who};}catch(e){}});return;}
  try{const s=JSON.parse(localStorage.getItem(cacheKey())||'null');if(s){pic=s.pic;who=s.who;stale=true;}}catch(e){}}
// a code from the portal's QR (/m/?pair=…): straight to the pairing form
try{const u=new URL(location.href);const c=u.searchParams.get('pair');
  if(c){pairCode=c;view='ids';u.searchParams.delete('pair');history.replaceState(null,'',u.pathname+u.search);}
  // a tap on a push (§5): the identity it was for
  const d=u.searchParams.get('id');
  if(d){if(ids.some(x=>x.id===d)){active=d;saveIds();}u.searchParams.delete('id');
    history.replaceState(null,'',u.pathname+u.search);}}catch(e){}
restore();if(pic||active==='all'||view==='ids')render();
load();
setInterval(()=>{if(document.visibilityState==='visible')load();},60000);
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')load();});
if('serviceWorker' in navigator)navigator.serviceWorker.register('/m/sw.js',{scope:'/m/'}).then(()=>pushSync()).catch(()=>null);
if(ids.some(x=>x.base)&&ids.some(x=>!x.base))setTimeout(tellForeign,5000);
</script>
</body>
</html>
"""


def page(name, short, node="", key=""):
    """The page; `key` colours its header like the icon (the node, or the
    tenant) -- where am I, at a glance."""
    from html import escape
    return (PAGE.replace("__THEME__", colour_hex(key) if key else THEME).replace("__NAME__", escape(name))
            .replace("__SHORT__", escape(short)).replace("__NODE__", escape(node)))


def api_answer(view, scope, user, role, note="", shortlinks=None, node="", colour="",
               tenant_label="", switches=None, node_switches=None, chat=""):
    """The JSON /m/api/lage returns; `shortlinks` says whether the screen
    *Kampagnen* has something to read and can make a link here ({ok, read,
    why, channels, service[, instances]}). `node`,
    `colour` and `tenant_label` name the place for the app's top bar --
    a paired app's shell is the same for everybody (stage 2). `chat` is
    the tenant's chat for „Frag den Assistenten“ (§7), '' without one."""
    return {"ok": True, "view": view, "note": note,
            "who": {"user": user, "role": role, "scope": scope, "node": node,
                    "colour": colour, "tenant_label": tenant_label, "chat": chat or ""},
            "shortlinks": shortlinks or {"ok": False, "why": "", "channels": []},
            # stage 3: the switches' state now, per instance of the view
            "switches": switches or {},
            # stage 3, third part: the node's own (the planned reboot)
            "node_switches": {k: v for k, v in (node_switches or {}).items() if v}}


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False)
