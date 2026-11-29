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

Pure: strings and bytes for the routes in app.py.
"""
import json
import struct
import zlib

THEME = "#0b3d5c"
SW_VERSION = "m-2"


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
</style>
</head>
<body>
<header><div class="row" style="align-items:center">
<button class="back" id="back" hidden aria-label="Zurück">‹</button>
<div><h1 id="title">__NAME__</h1><div class="sub" id="sub">__NODE__</div></div></div></header>
<div class="warn" id="warn" hidden></div>
<main id="main"><div class="card calm mute">Lade die Lage …</div></main>
<nav id="nav">
<button data-v="lage" class="on">Lage</button>
<button data-v="inst">Instanzen</button>
<button data-v="woche">Woche</button>
<button data-v="link" id="navlink" hidden>Kurzlink</button>
</nav>
<script>
"use strict";
const KEY = 'oaap.m.lage';
const NAME = document.getElementById('title').textContent;
const NODE = document.getElementById('sub').textContent;
const OPEN_KEY = 'oaap.m.open';
let opened = {};
try{opened=JSON.parse(localStorage.getItem(OPEN_KEY)||'{}')||{};}catch(e){}
let pic = null, who = null, view = 'lage', detail = null, stale = false, sl = null, made = null;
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
    main.appendChild(k);storeCard(main);return;}
  if(u.length)section(main,'Auffällig',u);
  if(d.length)section(main,'Anders als üblich',d);
  if(c.length)section(main,'Kommt',c);
  if(!u.length)main.insertBefore(el('div','card mute','Nichts Auffälliges.'),main.firstChild);
  storeCard(main);}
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
function storeCard(main){
  main.appendChild(el('h2','','Store'));
  const c=el('div','card links');
  [['/store?care=update','Apps mit Update'],['/store?care=security','Apps mit offenen Sicherheitsmeldungen'],
   ['/store/laeufe','Läufe (alle aktualisieren, übernehmen, neu bauen)']].forEach(x=>{
    const a=el('a','',x[1]);a.href=x[0];c.appendChild(a);});
  main.appendChild(c);}
function renderLink(main){
  // Jörg, 29.11.: posts entstehen am Handy -- den Link gleich hier machen und teilen
  if(!sl||!sl.ok){main.appendChild(el('div','card mute',(sl&&sl.why)||'Hier lassen sich keine Kurzlinks anlegen.'));return;}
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
    c.appendChild(row);c.appendChild(el('div','mute','Ziel: '+made.target));main.appendChild(c);return;}
  const f=el('form','card');
  const fld=(lab,inp)=>{const l=el('label','f',lab);l.appendChild(inp);f.appendChild(l);return inp;};
  const t=document.createElement('input');t.type='url';t.required=true;t.placeholder='https://…';t.autocomplete='url';
  t.inputMode='url';t.pattern='https://.+';fld('Ziel (https://…)',t);
  const ti=document.createElement('input');ti.maxLength=200;ti.placeholder='z. B. Post Sommerfest';fld('Titel',ti);
  const ch=document.createElement('select');(sl.channels||[]).forEach(x=>{const o=document.createElement('option');
    o.value=x[0];o.textContent=x[1];if(x[0]==='social')o.selected=true;ch.appendChild(o);});fld('Kanal',ch);
  const go=el('button','btn','Kurzlink anlegen');go.type='submit';f.appendChild(go);
  f.appendChild(el('div','mute','Beim Kurzlinkdienst '+(sl.service||'')+'. Ein Link wird nie gelöscht, nur pausiert — im Portal.'));
  f.onsubmit=async ev=>{ev.preventDefault();go.disabled=true;go.textContent='Lege an …';
    try{const r=await fetch('/m/api/kurzlink',{method:'POST',credentials:'include',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({target:t.value,title:ti.value,channel:ch.value})});
      const j=await r.json().catch(()=>({ok:false,error:'Fehler '+r.status}));
      if(!j.ok){warn(j.error||('Fehler '+r.status));go.disabled=false;go.textContent='Kurzlink anlegen';return;}
      warn('');made=Object.assign({title:ti.value},j);render();
    }catch(e){warn('Keine Verbindung — nichts angelegt.');go.disabled=false;go.textContent='Kurzlink anlegen';}};
  main.appendChild(f);}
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
  const where=pic.scope==='node'?'ganzer Knoten':'Mandant '+(pic.label||pic.scope);
  $('#sub').textContent=(NODE?NODE+' · ':'')+where+' · Stand '+hm(pic.measured)+(stale?' (offline)':'');
  $('#back').hidden=!detail;$('#title').textContent=detail||NAME;
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.v===view));
  if(detail)return renderDetail(main,detail);
  if(view==='lage')renderLage(main);else if(view==='inst')renderInst(main);
  else if(view==='link')renderLink(main);else renderWoche(main);
  window.scrollTo(0,0);}
function openDetail(k){detail=k;history.pushState({d:k},'');render();}
$('#back').onclick=()=>history.back();
window.onpopstate=()=>{detail=null;render();};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{view=b.dataset.v;
  if(detail){detail=null;history.back();}render();});
function warn(t){const w=$('#warn');w.hidden=!t;w.textContent=t||'';}
const busy=()=>view==='link'&&!detail;
async function load(){
  try{
    const r=await fetch('/m/api/lage',{credentials:'include',cache:'no-store'});
    const ct=r.headers.get('content-type')||'';
    if(r.redirected||!ct.includes('json')){warn('Anmeldung abgelaufen — bitte neu öffnen.');
      const a=el('a','',' Anmelden');a.href='/m/';$('#warn').appendChild(a);stale=true;if(!busy())render();return;}
    const j=await r.json();
    if(!r.ok||!j.ok){warn(j.error||('Fehler '+r.status));stale=true;if(!busy())render();return;}
    pic=j.view;who=j.who;sl=j.shortlinks||null;stale=false;warn('');
    $('#navlink').hidden=!(sl&&sl.ok);if(view==='link'&&!(sl&&sl.ok))view='lage';
    try{localStorage.setItem(KEY,JSON.stringify({pic:pic,who:who}));}catch(e){}
    if(!pic){warn(j.note||'Die Lage wird gerade zum ersten Mal berechnet.');}
    // the minute's reload must not wipe a link being typed or just made
    if(view==='link'&&!detail&&sl&&sl.ok){if(pic)$('#sub').textContent=(NODE?NODE+' · ':'')+
      (pic.scope==='node'?'ganzer Knoten':'Mandant '+(pic.label||pic.scope))+' · Stand '+hm(pic.measured);return;}
    render();
  }catch(e){stale=true;warn('Keine Verbindung — letzte bekannte Lage.');if(!busy())render();}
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


def page(name, short, node="", key=""):
    """The page; `key` colours its header like the icon (the node, or the
    tenant) -- where am I, at a glance."""
    from html import escape
    return (PAGE.replace("__THEME__", colour_hex(key) if key else THEME).replace("__NAME__", escape(name))
            .replace("__SHORT__", escape(short)).replace("__NODE__", escape(node)))


def api_answer(view, scope, user, role, note="", shortlinks=None):
    """The JSON /m/api/lage returns; `shortlinks` says whether the screen
    *Kurzlink* can make one here ({ok, why, channels, service})."""
    return {"ok": True, "view": view, "note": note,
            "who": {"user": user, "role": role, "scope": scope},
            "shortlinks": shortlinks or {"ok": False, "why": "", "channels": []}}


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False)
