#!/usr/bin/env python3
"""Short links in the portal, RFC-0144 stage 1 (reference 0.1.411).

The node's half and the portal's half of the tab *Kurzlinks* and the card in
the tenant settings, without containers:

  1. who may (bindings, D8): every bound person reads again, a
     Verantwortliche writes, a Betreuer does not;
  2. the node's call: create/pause/resume/retarget with THIS instance as the
     source (the provider sets the owner), every refusal, the log, the view
     rewritten; no delete;
  3. the view: only the listed fields (no pin, no creator id), today's
     counts, an unusable service, nothing written on a node without one;
  4. the worker: the two spool actions, judged like every other one;
  5. the portal: the tab on both pages, the panel's forms per `may`, the QR
     code of an own link only, the requests it queues, the tenant page.

What this file cannot check: a real provider behind a real app network --
measured on oaap-test (RFC-0144 §13).

Run: python3 test/test_shortlinks_portal.py
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-slportal-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
import appctl as a                                             # noqa: E402
import bindings                                                # noqa: E402

a.reload_gateway = lambda: None
a.refresh_cases_sites = lambda: False
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


print("=== 1. wer darf (D8) ===")
ok("jede Bindung liest neu, nur Verantwortliche schreiben",
   "shortlinks:read" in bindings.ACTIONS["observer"]
   and "shortlinks" not in bindings.ACTIONS["caretaker"]
   and "shortlinks" in bindings.ACTIONS["owner"])
ok("'Neu lesen' ist shortlinks:read, alles andere shortlinks",
   bindings.action("shortlinks", {"op": "refresh"}) == "shortlinks:read"
   and bindings.action("shortlinks", {"op": "create"}) == "shortlinks")
ok("eine Instanzaktion: Verwalter oder Bindung", "shortlinks" in a.INSTANCE_ADMIN_ACTIONS)

# ---------------------------------------------------------------- the node
os.makedirs(a.APPS_DIR, exist_ok=True)
tid = a.ensure_default_tenant()
tenants = a.load_tenants()
tenants["t-other"] = {"label": "andere", "slug": "andere"}
a.save_tenants(tenants)


def inst(app, channel="production", tenant=None, **kw):
    return {"app_id": app, "name": app, "tenant": tenant or tid, "channel": channel,
            "version": "1.0.0", "container": f"oaap-app-{app}", "svc_port": 8000, **kw}


reg = a.load_registry()
reg["instances"].update({
    "web": inst("web"),
    "go": inst("wegweiser", provides=["shortlinks"], version="0.8.0"),
    "shop": inst("shop", shortlinks_create=True),
    "web-probe": inst("web", rehearsal={"of": "web", "expires": "2099-01-01"}),
    "fremd": inst("fremd", tenant="t-other"),
})
reg["instances"]["go"]["name"] = "go"
a.save_registry(reg)
d = os.path.join(DATA, "data", "identity")
os.makedirs(d, exist_ok=True)
USERS = [
    {"username": "root", "roles": ["server_admin"], "tenant": "", "active": True},
    {"username": "tina", "roles": ["tenant_admin"], "tenant": tid, "active": True},
    {"username": "otto", "roles": ["tenant_admin"], "tenant": "t-other", "active": True},
    {"username": "vera", "roles": ["user"], "tenant": tid, "active": True},
    {"username": "bert", "roles": ["user"], "tenant": tid, "active": True},
    {"username": "olli", "roles": ["user"], "tenant": tid, "active": True},
    {"username": "uli", "roles": ["user"], "tenant": tid, "active": True},
]
json.dump(USERS, open(os.path.join(d, "users.json"), "w", encoding="utf-8"))
reg = a.load_registry()
reg["instances"]["web"]["people"] = [
    {"person": "vera", "role": "owner"}, {"person": "bert", "role": "caretaker"},
    {"person": "olli", "role": "observer"}]
a.save_registry(reg)

# The provider, as the contract answers (Wegweiser 0.8.0's shapes).
CALLS = []
LINKS = {}


def fake_http(key, prov, method, path, body=None, source="", timeout=8):
    CALLS.append((key, method, path, body, source))
    if key != "go":
        return None, None
    if path == "about":
        return 200, {"contract": a.SHORTLINKS_CONTRACT, "app": "wegweiser", "version": "0.8.0",
                     "area": "k", "hosts": ["https://go.example"]}
    if path == "links" and method == "GET":
        return 200, {"links": list(LINKS.values())}
    if path.startswith("stats"):
        return 200, {"links": [{"id": "L1", "calls": 3, "visitors": 2}]}
    if path == "links" and method == "POST":
        lid = f"L{len(LINKS) + 1}"
        LINKS[lid] = {"id": lid, "key": f"k{lid}", "url": f"https://go.example/k/k{lid}",
                      "target_url": body["target_url"], "title": body.get("title", ""),
                      "channel": body.get("channel", ""), "owner": source, "disabled": False,
                      "created_by": "platform:shortlinks", "created_by_name": "Plattform",
                      "pin_hash": "geheim", "created_at": f"2026-11-28T10:0{len(LINKS)}:00Z",
                      "updated_at": "x", "campaign": None}
        return 201, {"link": dict(LINKS[lid], qr_svg="<svg/>")}
    if path.startswith("links/") and method == "PATCH":
        lid = path.split("/")[1]
        link = LINKS.get(lid)
        if not link or link["owner"] != source:
            return 404, {"error": {"message": "Link unbekannt", "code": "not_found"}}
        if "disabled" in body:
            link["disabled"] = body["disabled"]
        if "target_url" in body:
            link["target_url"] = body["target_url"]
        return 200, {"link": link}
    return 405, None


a.shortlinks_http = fake_http


def refusal(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except a.ShortlinksRefused as e:
        return str(e)
    return ""


def log_lines():
    try:
        return [json.loads(x) for x in open(a.TENANT_LOG, encoding="utf-8") if x.strip()]
    except OSError:
        return []


def view():
    try:
        return json.load(open(a.SHORTLINKS_VIEW, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


print("\n=== 3a. ohne benannten Dienst keine Datei ===")
ok("kein Mandant hat einen Dienst: nichts geschrieben",
   a.shortlinks_view_write() is False and not os.path.exists(a.SHORTLINKS_VIEW))
web = a.load_registry()["instances"]["web"]
ok("ohne Dienst: die Ablehnung nennt den Weg",
   "tenant settings (Kurzlinks)" in refusal(a.shortlinks_job, "web", web,
                                            {"op": "create", "target": "https://x.example"}))

print("\n=== 2. der Aufruf des Knotens ===")
okay, said = a.tenant_shortlinks_apply(tid, "go", who="tina", role="tenant_admin",
                                       ask=lambda i, p: fake_http("go", i, "GET", p))
ok("den Dienst benennen (dieselbe Funktion wie die Kommandozeile)", okay, said)
ok("... und die Sicht steht danach schon da", tid in (view().get("tenants") or {}), view())
CALLS.clear()
msg = a.shortlinks_job("web", web, {"op": "create", "target": "https://web.example/sommer?utm=1",
                                    "title": "  Flyer   Sommer ", "channel": "print"},
                       who="vera", role="bound:owner")
c = [x for x in CALLS if x[1] == "POST"]
ok("anlegen: POST links mit dieser Instanz als Quelle", c and c[0][4] == "web" and c[0][2] == "links", CALLS)
ok("... Ziel, Kanal, Titel (Leerraum zusammengezogen), kein owner im Rumpf",
   c and c[0][3] == {"target_url": "https://web.example/sommer?utm=1", "channel": "print",
                     "title": "Flyer Sommer"}, c)
ok("... die Antwort nennt den Kurzlink", "https://go.example/k/kL1" in msg, msg)
for bad in ("http://web.example", "javascript:alert(1)", "https://", "ftp://x", "https://a b.example",
            "https://x.example/" + "a" * 2000):
    ok(f"Ziel abgelehnt: {bad[:30]}", "https://" in refusal(
        a.shortlinks_job, "web", web, {"op": "create", "target": bad}))
ok("ein unbekannter Kanal wird abgelehnt", "channel:" in refusal(
    a.shortlinks_job, "web", web, {"op": "create", "target": "https://x.example", "channel": "fax"}))
ok("loeschen gibt es nicht", "unknown operation" in refusal(
    a.shortlinks_job, "web", web, {"op": "delete", "link": "L1"}))
probe = a.load_registry()["instances"]["web-probe"]
ok("eine Generalprobe macht keine Kurzlinks", "rehearsal" in refusal(
    a.shortlinks_job, "web-probe", probe, {"op": "create", "target": "https://x.example"}))
CALLS.clear()
a.shortlinks_job("web", web, {"op": "pause", "link": "L1"}, who="vera", role="bound:owner")
ok("pausieren: PATCH {disabled: true}, Quelle web",
   ("go", "PATCH", "links/L1", {"disabled": True}, "web") in CALLS, CALLS)
a.shortlinks_job("web", web, {"op": "resume", "link": "L1"})
ok("fortsetzen: {disabled: false}", LINKS["L1"]["disabled"] is False)
a.shortlinks_job("web", web, {"op": "retarget", "link": "L1", "target": "https://web.example/neu"})
ok("neues Ziel", LINKS["L1"]["target_url"] == "https://web.example/neu")
shop = a.load_registry()["instances"]["shop"]
ok("der Link einer anderen Instanz: der Dienst sagt 404, der Knoten einen Satz",
   "no such short link" in refusal(a.shortlinks_job, "shop", shop, {"op": "pause", "link": "L1"}))
ok("eine Link-ID mit fremden Zeichen erreicht den Dienst nicht",
   refusal(a.shortlinks_job, "web", web, {"op": "pause", "link": "../about"}) == "which link?")
lines = [x for x in log_lines() if x.get("action") == "instance.shortlinks"]
ok("jede Aenderung im Protokoll des Mandanten, mit Person und Rolle",
   len(lines) >= 4 and lines[0].get("who") == "vera" and lines[0].get("role") == "bound:owner"
   and "create https://go.example/k/kL1" in lines[0].get("detail", ""), lines[:2])

print("\n=== 3b. die Sicht ===")
v = (view().get("tenants") or {}).get(tid) or {}
row = (v.get("links") or [{}])[0]
ok("Dienst, Bereich, Adressen, nutzbar", v.get("usable") and v.get("area") == "k"
   and v.get("hosts") == ["https://go.example"] and v.get("provider_name") == "go", v)
ok("der Link mit Besitzer und den Zahlen von heute",
   row.get("owner") == "web" and row.get("today_calls") == 3 and row.get("today_visitors") == 2, row)
ok("nur die gelisteten Felder: keine PIN, keine Kennung des Anlegers",
   "pin_hash" not in row and "created_by" not in row and row.get("created_by_name") == "Plattform", row)
if os.name == "posix":
    ok("die Datei ist 0600", (os.stat(a.SHORTLINKS_VIEW).st_mode & 0o777) == 0o600)
reg = a.load_registry()
reg["instances"]["go"]["provides"] = []
a.save_registry(reg)
a.shortlinks_view_write()
v = (view().get("tenants") or {}).get(tid) or {}
ok("ein Dienst, der nicht mehr anbietet: unbenutzbar, keine Links",
   v.get("usable") is False and v.get("error") == "unusable" and v.get("links") == [], v)
reg["instances"]["go"]["provides"] = ["shortlinks"]
a.save_registry(reg)
a.shortlinks_view_write()
ok("die Minute liest die Sicht neu", "shortlinks_view_write()" in
   __import__("inspect").getsource(a.state_index_minute))

print("\n=== 4. der Worker ===")
QUEUE = os.path.join(a.SPOOL_DIR, "queue")
_rid = [0]


def queue(**req):
    _rid[0] += 1
    rid = f"r{_rid[0]}"
    os.makedirs(QUEUE, exist_ok=True)
    with open(os.path.join(QUEUE, f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump({"id": rid, **req}, f)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        a.cmd_process_deploys(None)
    with open(os.path.join(a.SPOOL_DIR, "results", f"{rid}.json"), encoding="utf-8") as f:
        return json.load(f)


NEW = {"op": "create", "target": "https://web.example/w"}
r = queue(action="shortlinks", instance="web", by="vera", **NEW)
ok("Verantwortliche legt an", r.get("ok"), r)
r = queue(action="shortlinks", instance="web", by="bert", **NEW)
ok("Betreuer nicht", not r.get("ok") and "requires server_admin" in r.get("message", ""), r)
r = queue(action="shortlinks", instance="web", by="olli", op="refresh")
ok("Beobachter liest neu", r.get("ok"), r)
r = queue(action="shortlinks", instance="web", by="olli", **NEW)
ok("... legt aber nicht an", not r.get("ok"), r)
r = queue(action="shortlinks", instance="web", by="uli", op="refresh")
ok("ohne Bindung nicht einmal lesen", not r.get("ok"), r)
r = queue(action="shortlinks", instance="web", by="otto", **NEW)
ok("der tenant_admin eines anderen Mandanten nicht", not r.get("ok"), r)
r = queue(action="shortlinks", instance="web", by="tina", **NEW)
ok("der tenant_admin des Mandanten", r.get("ok"), r)
APPLIED = []
real_apply = a.tenant_shortlinks_apply
a.tenant_shortlinks_apply = lambda label, instance, who="", role="", ask=None: (
    APPLIED.append((label, instance, who, role)) or (True, "named"))
r = queue(action="tenant-shortlinks", instance="", by="tina", args={"instance": "go"})
ok("tenant-shortlinks: der tenant_admin fuer den eigenen Mandanten",
   r.get("ok") and APPLIED[-1] == (tid, "go", "tina", "tenant_admin"), (r, APPLIED))
r = queue(action="tenant-shortlinks", instance="", by="tina", args={"instance": "go", "tenant": "t-other"})
ok("... ein fremder Mandant im Auftrag zaehlt nicht", r.get("ok") is False or APPLIED[-1][0] == tid,
   (r, APPLIED[-1]))
n = len(APPLIED)
r = queue(action="tenant-shortlinks", instance="", by="vera", args={"instance": "go"})
ok("eine Verantwortliche benennt keinen Dienst", not r.get("ok") and len(APPLIED) == n, r)
r = queue(action="tenant-shortlinks", instance="", by="root", args={"tenant": "t-other"})
ok("der server_admin fuer einen benannten Mandanten; leer heisst aus",
   r.get("ok") and APPLIED[-1][:2] == ("t-other", "off"), APPLIED[-1])
a.tenant_shortlinks_apply = real_apply

# ---------------------------------------------------------------- the portal
print("\n=== 5. das Portal ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
import app as portal                                           # noqa: E402
import instance_view as iv                                     # noqa: E402

ok("der Reiter auf beiden Seiten, neben der Seitenstatistik",
   "kurzlinks" in iv.TAB_KEYS and "kurzlinks" in portal.BOUND_TAB_KEYS
   and iv.TAB_KEYS.index("kurzlinks") == iv.TAB_KEYS.index("statistik") + 1
   and iv.TAB_KEYS[-1] == "verwaltung")
ok("beide Vorlagen tragen den Abschnitt",
   portal.BOUND_BODY.count("tab == 'kurzlinks'") == 1
   and portal.INSTANCE_EDIT_BODY.count("tab == 'kurzlinks'") == 1)

TMP = tempfile.mkdtemp(prefix="oaap-slportal-p-")
portal.SHORTLINKS_VIEW_FILE = a.SHORTLINKS_VIEW
portal.SPOOL_DIR = os.path.join(TMP, "spool")
portal.SPOOL_QUEUE = os.path.join(portal.SPOOL_DIR, "queue")
portal.SPOOL_RESULTS = os.path.join(portal.SPOOL_DIR, "results")
os.makedirs(portal.SPOOL_RESULTS, exist_ok=True)
portal.load_instances = lambda: a.load_registry()["instances"]
portal.load_tenants = a.load_tenants
portal.resolve_tenant = lambda ref: ref or ""
portal._deploy_now = lambda name: None
SEEN_ACT = []
DENY = {"on": False}


def fake_may(name, act):
    SEEN_ACT.append((name, act))
    return ("nein", 403) if DENY["on"] else None


portal.require_instance_may = fake_may
portal.require_user_admin = lambda: None
portal._same_origin = lambda: True
ROLE = {"r": "tenant_admin"}
portal.caller_scope = lambda: (ROLE["r"], tid)
portal.caller_roles = lambda: {ROLE["r"]}
cl = portal.app.test_client()

tab = portal._shortlinks_tab("web", a.load_registry()["instances"]["web"])
ok("der Reiter zeigt nur die eigenen Links (Besitzer = Schluessel der Instanz)",
   tab["state"] == "named" and tab["usable"] and tab["links"]
   and all(x["owner"] == "web" for x in tab["links"]), tab)
ok("... die Probe: ein eigener Zustand",
   portal._shortlinks_tab("web-probe", a.load_registry()["instances"]["web-probe"])["state"] == "rehearsal")
ok("... ein anderer Mandant ohne Dienst: keiner",
   portal._shortlinks_tab("fremd", a.load_registry()["instances"]["fremd"])["state"] == "none")

from jinja2 import Environment, StrictUndefined                # noqa: E402
env = Environment(undefined=StrictUndefined, autoescape=True)
panel = env.from_string(portal.SHORTLINKS_PANEL)
I = {"key": "web", "address_url": "https://web.example", "sl": tab}
owner_html = panel.render(i=I, may=bindings.ACTIONS["owner"])
care_html = panel.render(i=I, may=bindings.ACTIONS["caretaker"])
ok("Verantwortliche: anlegen, pausieren, neues Ziel, neu lesen",
   'value="create"' in owner_html and 'value="pause"' in owner_html
   and 'value="retarget"' in owner_html and 'value="refresh"' in owner_html)
ok("Betreuer: sieht und liest neu, aber kein Formular, das schreibt",
   "https://go.example/k/kL1" in care_html and 'value="refresh"' in care_html
   and 'value="create"' not in care_html and 'value="pause"' not in care_html)
ok("jedes Formular traegt den Reiter mit",
   owner_html.count('<form') == owner_html.count('name="tab" value="kurzlinks"'))
ok("das Ziel des neuen Links ist die Adresse der Instanz", 'value="https://web.example"' in owner_html)
ok("ohne Dienst: der Weg zur Mandantenverwaltung, kein Formular",
   "Mandant → Kurzlinks" in panel.render(i={"key": "x", "address_url": "", "sl": {"state": "none"}},
                                         may=portal._EVERYTHING))

r = cl.get("/instances/web/shortlinks/qr.svg?link=L1")
ok("QR-Code eines eigenen Links: SVG", r.status_code == 200 and b"<svg" in r.data[:300]
   and r.headers["Content-Type"].startswith("image/svg"), (r.status_code, r.data[:100]))
ok("... gefragt mit shortlinks:read", SEEN_ACT[-1] == ("web", "shortlinks:read"), SEEN_ACT[-1:])
r = cl.get("/instances/shop/shortlinks/qr.svg?link=L1")
ok("QR-Code eines fremden Links: 404", r.status_code == 404)

SENT = []


def answer_once(answer):
    for _ in range(100):
        for fn in os.listdir(portal.SPOOL_QUEUE) if os.path.isdir(portal.SPOOL_QUEUE) else []:
            req = json.load(open(os.path.join(portal.SPOOL_QUEUE, fn), encoding="utf-8"))
            os.remove(os.path.join(portal.SPOOL_QUEUE, fn))
            SENT.append(req)
            json.dump(dict(answer, id=req["id"]),
                      open(os.path.join(portal.SPOOL_RESULTS, req["id"] + ".json"), "w"))
            return
        time.sleep(0.05)


def post(url, form, answer=None):
    t = threading.Thread(target=answer_once, args=(answer or {"ok": True, "message": "done"},))
    t.start()
    r = cl.post(url, data=form, headers={"X-OAAP-User": "vera"})
    t.join()
    return r


r = post("/instances/web/shortlinks", {"op": "create", "target": " https://web.example/x ",
                                       "title": "Flyer", "channel": "print", "tab": "kurzlinks",
                                       "owner": "shop"})
ok("anlegen: ein Auftrag shortlinks, ohne owner, Ziel getrimmt",
   SENT and SENT[-1].get("action") == "shortlinks" and SENT[-1].get("op") == "create"
   and SENT[-1].get("target") == "https://web.example/x" and "owner" not in SENT[-1], SENT[-1:])
ok("... gefragt mit shortlinks, zurueck in den Reiter",
   SEEN_ACT[-1] == ("web", "shortlinks") and "tab=kurzlinks" in r.headers.get("Location", ""),
   (SEEN_ACT[-1:], r.headers.get("Location")))
r = post("/instances/web/shortlinks", {"op": "refresh", "tab": "kurzlinks"})
ok("neu lesen: gefragt mit shortlinks:read", SEEN_ACT[-1] == ("web", "shortlinks:read"))
n = len(SENT)
r = cl.post("/instances/web/shortlinks", data={"op": "delete", "link": "L1"})
ok("eine unbekannte Aktion erreicht den Spool nicht", len(SENT) == n and r.status_code == 303)
DENY["on"] = True
r = cl.post("/instances/web/shortlinks", data={"op": "create", "target": "https://x.example"})
ok("abgewiesen: kein Auftrag", len(SENT) == n and r.status_code == 403)
DENY["on"] = False

body = cl.get("/tenant/shortlinks").get_data(as_text=True)
ok("Mandantenseite: der Dienst, zur Wahl go, die anfragende App, alle Links mit Instanz",
   "<strong>go</strong>" in body and 'value="go" selected' in body
   and "/instances/shop?tab=kurzlinks" in body and "https://go.example/k/kL1" in body
   and "/instances/web?tab=kurzlinks" in body, body[-2500:])
ok("... keine Produktivinstanz ohne Angebot zur Wahl", 'value="shop"' not in body and 'value="web"' not in body)
n = len(SENT)
r = cl.post("/tenant/shortlinks", data={"instance": "go", "tenant": "andere"})
ok("tenant_admin mit fremdem Mandanten: kein Auftrag", len(SENT) == n and r.status_code == 303)
r = post("/tenant/shortlinks", {"instance": "go"})
ok("tenant_admin: ein Auftrag tenant-shortlinks ohne Mandant",
   SENT[-1].get("action") == "tenant-shortlinks" and SENT[-1].get("args") == {"instance": "go"}, SENT[-1])
ROLE["r"] = "server_admin"
r = post("/tenant/shortlinks?tenant=andere", {"instance": "off"})
ok("server_admin: mit dem gewaehlten Mandanten",
   SENT[-1].get("args") == {"instance": "off", "tenant": "t-other"}, SENT[-1])
ok("die Wege dorthin: Karte des tenant_admin und Zeile des server_admin",
   'href="/tenant/shortlinks"' in portal.TENANT_BODY
   and 'href="/tenant/shortlinks?tenant={{ t.label }}"' in portal.TENANT_BODY)

print(f"\n{'OK' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
