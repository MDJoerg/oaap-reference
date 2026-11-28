"""The phone's app under /m (RFC-0142 §3, stage 1: reading only).

A progressive web app (PWA): one page of our own HTML and JS, a manifest,
a service worker, two icons -- no framework, no external font or script.
It reads the situation picture (`/m/api/lage`, the scope situation.pick
chose) and shows three screens: Lage, Instanzen, Woche; an instance opens
its detail. The last picture is kept on the phone and shown with its age
when there is no connection.

The app lives under /m/ (with the slash): a service worker's scope is a
prefix, and "/m" would also govern /meine-instanzen.

Signed in with the normal login (stage 1): the gateway's session cookie
reaches /m like every portal page. Stage 0 measured that the manifest
behind the login installs when its link says crossorigin="use-credentials"
(RFC-0142 §12).

Pure: strings and bytes for the routes in app.py.
"""
import json
import struct
import zlib

THEME = "#0b3d5c"
SW_VERSION = "m-1"


def manifest(name, short):
    return {
        "id": "/m/",
        "name": name,
        "short_name": short,
        "start_url": "/m/?src=app",
        "scope": "/m/",
        "display": "standalone",
        "background_color": THEME,
        "theme_color": THEME,
        "lang": "de",
        "icons": [
            {"src": "/m/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/m/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/m/icon-512.png", "sizes": "512x512", "type": "image/png",
             "purpose": "maskable"},
        ],
    }


# ------------------------------------------------------------------ icon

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


def icon(size):
    if size not in (192, 512):
        return None
    if size not in _ICONS:
        _ICONS[size] = _png(size)
    return _ICONS[size]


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
</style>
</head>
<body>
<header><div class="row" style="align-items:center">
<button class="back" id="back" hidden aria-label="Zurück">‹</button>
<div><h1 id="title">__SHORT__</h1><div class="sub" id="sub">…</div></div></div></header>
<div class="warn" id="warn" hidden></div>
<main id="main"><div class="card calm mute">Lade die Lage …</div></main>
<nav id="nav">
<button data-v="lage" class="on">Lage</button>
<button data-v="inst">Instanzen</button>
<button data-v="woche">Woche</button>
</nav>
<script>
"use strict";
const KEY = 'oaap.m.lage';
const SHORT = document.getElementById('title').textContent;
let pic = null, who = null, view = 'lage', detail = null, stale = false;
const $ = s => document.querySelector(s);
function el(tag, cls, text){const e=document.createElement(tag);if(cls)e.className=cls;
  if(text!==undefined&&text!==null)e.textContent=String(text);return e;}
function hm(iso){if(!iso)return '';const d=new Date(iso);if(isNaN(d))return iso;
  return d.toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'});}
function dayTime(iso){const d=new Date(iso);if(isNaN(d))return iso||'';
  return d.toLocaleDateString('de-DE',{weekday:'short',day:'2-digit',month:'2-digit'})+' '+hm(iso);}
function entryCard(e, showInst){
  const c=el('div','card row'+(e.instance&&pic.instances[e.instance]?' tap':''));
  c.appendChild(el('span','dot '+e.level));
  const t=el('div');t.appendChild(el('div','',e.text));
  const meta=[];const tl=(pic.tenants||{})[e.tenant];if(tl)meta.push(tl);
  if(e.since)meta.push('seit '+dayTime(e.since));
  if(e.when)meta.push(dayTime(e.when)+(e.who?' · '+e.who:''));
  if(meta.length)t.appendChild(el('div','mute',meta.join(' · ')));
  c.appendChild(t);
  if(e.instance&&pic.instances[e.instance])c.onclick=()=>openDetail(e.instance);
  return c;}
function section(main, title, rows, empty){
  main.appendChild(el('h2','',title));
  if(!rows.length){if(empty)main.appendChild(el('div','card mute',empty));return;}
  rows.forEach(e=>main.appendChild(entryCard(e)));}
function renderLage(main){
  const u=pic.unusual||[], d=pic.deviations||[], c=pic.coming||[];
  if(!u.length&&!d.length&&!c.length){
    const k=el('div','card calm');k.appendChild(el('div','','Alles ruhig'));
    k.appendChild(el('div','mute','Nichts Auffälliges, nichts anders als üblich.'));
    main.appendChild(k);return;}
  if(u.length)section(main,'Auffällig',u);
  if(d.length)section(main,'Anders als üblich',d);
  if(c.length)section(main,'Kommt',c);
  if(!u.length)main.insertBefore(el('div','card mute','Nichts Auffälliges.'),main.firstChild);}
function num(n){return (n===null||n===undefined)?'–':Number(n).toLocaleString('de-DE');}
function renderInst(main){
  const ks=Object.keys(pic.instances||{});
  const order={red:0,yellow:1,green:2,grey:3};
  ks.sort((a,b)=>(order[pic.instances[a].light]-order[pic.instances[b].light])||a.localeCompare(b));
  if(!ks.length){main.appendChild(el('div','card mute','Keine Instanzen.'));return;}
  const multi=pic.scope==='node'&&new Set(ks.map(k=>pic.instances[k].tenant)).size>1;
  ks.forEach(k=>{const i=pic.instances[k];
    const c=el('div','card row tap');c.appendChild(el('span','dot '+i.light));
    const t=el('div');t.style.flex='1';
    t.appendChild(el('div','',k+(i.channel==='test'?' (Test)':'')));
    const m=[i.state_text];if(multi&&i.label)m.push(i.label);
    if(i.views_today!==null)m.push('heute '+num(i.views_today)+(i.views_usual!==null?' (üblich '+num(i.views_usual)+')':''));
    if(i.cpu!==null)m.push('CPU '+Math.round(i.cpu)+' %');
    t.appendChild(el('div','mute',m.join(' · ')));c.appendChild(t);
    c.onclick=()=>openDetail(k);main.appendChild(c);});}
function renderWoche(main){
  section(main,'Anders als üblich',pic.deviations||[],'Nichts war anders als üblich.');
  section(main,'Was passiert ist',pic.happened||[],'Keine Aktionen in den letzten sieben Tagen.');}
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
  const a=el('div','card');const l=el('a','','Im Portal öffnen');l.href='/instances/'+encodeURIComponent(k);
  a.appendChild(l);main.appendChild(a);}
function render(){
  const main=$('#main');main.textContent='';
  if(!pic){main.appendChild(el('div','card calm mute','Noch keine Lage.'));return;}
  $('#sub').textContent=(pic.label||'')+' · Stand '+hm(pic.measured)+(stale?' (offline)':'');
  $('#back').hidden=!detail;$('#title').textContent=detail||SHORT;
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.v===view));
  if(detail)return renderDetail(main,detail);
  if(view==='lage')renderLage(main);else if(view==='inst')renderInst(main);else renderWoche(main);
  window.scrollTo(0,0);}
function openDetail(k){detail=k;history.pushState({d:k},'');render();}
$('#back').onclick=()=>history.back();
window.onpopstate=()=>{detail=null;render();};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{view=b.dataset.v;
  if(detail){detail=null;history.back();}render();});
function warn(t){const w=$('#warn');w.hidden=!t;w.textContent=t||'';}
async function load(){
  try{
    const r=await fetch('/m/api/lage',{credentials:'include',cache:'no-store'});
    const ct=r.headers.get('content-type')||'';
    if(r.redirected||!ct.includes('json')){warn('Anmeldung abgelaufen — bitte neu öffnen.');
      const a=el('a','',' Anmelden');a.href='/m/';$('#warn').appendChild(a);stale=true;render();return;}
    const j=await r.json();
    if(!r.ok||!j.ok){warn(j.error||('Fehler '+r.status));stale=true;render();return;}
    pic=j.view;who=j.who;stale=false;warn('');
    try{localStorage.setItem(KEY,JSON.stringify({pic:pic,who:who}));}catch(e){}
    if(!pic){warn(j.note||'Die Lage wird gerade zum ersten Mal berechnet.');}
    render();
  }catch(e){stale=true;warn('Keine Verbindung — letzte bekannte Lage.');render();}
}
try{const s=JSON.parse(localStorage.getItem(KEY)||'null');if(s){pic=s.pic;who=s.who;stale=true;render();}}catch(e){}
load();
setInterval(()=>{if(document.visibilityState==='visible')load();},60000);
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')load();});
if('serviceWorker' in navigator)navigator.serviceWorker.register('/m/sw.js',{scope:'/m/'}).catch(()=>null);
</script>
</body>
</html>
"""


def page(name, short):
    from html import escape
    return (PAGE.replace("__THEME__", THEME).replace("__NAME__", escape(name))
            .replace("__SHORT__", escape(short)))


def api_answer(view, scope, user, role, note=""):
    """The JSON /m/api/lage returns."""
    return {"ok": True, "view": view, "note": note,
            "who": {"user": user, "role": role, "scope": scope}}


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False)
