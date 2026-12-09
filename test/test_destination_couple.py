#!/usr/bin/env python3
"""Destination aus Kopplung (RFC-0136 §15, D9-D13).

Festgehalten wird, was die Kopplung über Mandanten und Knoten verspricht --
jede Regel mit Gegenprobe:

- D9: der Knoten löst das Ticket selbst ein; der Schlüssel landet als
  Bearer-Geheimnis der Destination und NIRGENDS sonst (nicht im Ergebnis,
  nicht im Protokoll, nicht in der Spool-Datei, nicht in destinations.json);
- jede Prüfung, die scheitern kann, kommt VOR dem Einlösen: ein abgewiesenes
  Anlegen lässt den Code unverbraucht;
- D10: platform-key, app-client, twin-client; andere Arten abgewiesen;
- D11: Ablauf in der Destination, im Lagebild und im Wochenbericht;
  „Neu koppeln“ tauscht nur den Schlüssel, nur vom selben Aussteller und
  derselben Art; die Zuordnungen bleiben;
- D12: wer Destinationen anlegt -- der tenant_admin nur mit Erlaubnis und nur
  auf öffentliche Adressen;
- D13: trägt das Ticket ein Zertifikat, vertraut das Einlösen nur ihm (und dem
  Pin), und das Gateway vertraut beim Aufruf nur ihm (tls_trust_pool).

Aussteller ist das echte identity (Flask-Testclient), Empfänger der echte
Host (appctl) mit dem Spool-Worker. Braucht flask/werkzeug und für den
TLS-Teil openssl, kein Docker. Aufruf: python3 test/test_destination_couple.py
"""
import ast
import contextlib
import importlib
import io
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, HTTPServer

from template_src import resolve  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
SERVICES = os.path.join(PLATFORM, "services")
DATA = tempfile.mkdtemp(prefix="oaap-dest-couple-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, PLATFORM)
sys.path.insert(0, SERVICES)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


try:
    import flask  # noqa: F401
    from jinja2 import Environment
except ImportError:
    print("SKIP  flask/jinja2 fehlt.")
    sys.exit(1)

import coupling as cp  # noqa: E402
import report  # noqa: E402
import situation  # noqa: E402
import appctl as m  # noqa: E402

NETS = {"oaap_default": ["172.18.0.0/16"], "oaap-inst-andere-bot": ["172.30.5.0/24"]}
m.docker_subnets = lambda net=None: [ipaddress.ip_network(s) for k, v in NETS.items()
                                     for s in v if net is None or k == net]
m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
m.reload_gateway = lambda: None
m.write_external_caddy = lambda *a, **kw: None
m.image_uid = lambda img: None
m.recreate_instance_containers = lambda name, *a, **kw: None
m.container_env = lambda container: None
os.makedirs(m.CADDY_APPS_DIR, exist_ok=True)
os.makedirs(m.APPS_DIR, exist_ok=True)
DEFAULT = m.ensure_default_tenant()
KUNDE, _ = m.tenant_create("kunde")        # stellt aus
ANDERE, _ = m.tenant_create("andere")      # koppelt
DRITTE, _ = m.tenant_create("dritte")      # ein anderer Aussteller
ID_DIR = os.path.join(DATA, "data", "identity")
os.makedirs(ID_DIR, exist_ok=True)
for k, v in {"SESSION_SECRET": "s", "SETUP_TOKEN": "t", "INTERNAL_API_KEY": "i",
             "OAAP_IDENTITY_DATA_DIR": ID_DIR}.items():
    os.environ[k] = v


def user(name, roles, tenant="", kind="person", active=True):
    return {"username": name, "roles": roles, "tenant": tenant, "groups": [], "active": active,
            "password_hash": "", "kind": kind}


json.dump([user("root", ["server_admin", "user"]),
           user("karin", ["tenant_admin", "user"], KUNDE),
           user("anna", ["tenant_admin", "user"], ANDERE),
           user("ute", ["user"], ANDERE),
           user("dora", ["tenant_admin", "user"], DRITTE),
           user("m-lager", ["user"], KUNDE, "machine"),
           user("m-dritt", ["user"], DRITTE, "machine")],
          open(os.path.join(ID_DIR, "users.json"), "w"))
json.dump({"setup_done": True, "server_admin_migrated": True, "support_migrated": True,
           "tenant_migrated": True}, open(os.path.join(ID_DIR, "state.json"), "w"))
IDENTITY_DIR = os.path.join(SERVICES, "identity")
sys.path.insert(0, IDENTITY_DIR)
sys.modules.pop("app", None)
ident = importlib.reload(importlib.import_module("app"))
sys.path.remove(IDENTITY_DIR)
sys.modules.pop("app", None)
ident.TENANTS_FILE = m.TENANTS_FILE
ident.GATES_FILE = m.GATES_FILE
ident.AUDIT_LOG = m.TENANT_LOG
ident.THROTTLE_FILE = os.path.join(ID_DIR, "throttle.json")
ident._login_blocked = lambda b: False
ident._login_failed = lambda b: None
ident._external_host = lambda: "node.example"
cl = ident.app.test_client()
H = {ident.INTERNAL_HEADER: "i"}
TID_OF = {"https://kunde.node.example": KUNDE, "https://dritte.node.example": DRITTE}

# Namen ohne Netz: kunde/dritte liegen öffentlich, innen.example.com nicht.
DNS = {"kunde.node.example": "93.184.216.34", "dritte.node.example": "93.184.216.35",
       "app.kunde.node.example": "93.184.216.36"}
_real_gai = m.socket.getaddrinfo


def _gai(host, port, *a, **kw):
    if host in DNS:
        return [(2, 1, 6, "", (DNS[host], int(port or 443)))]
    return _real_gai(host, port, *a, **kw)


m.socket.getaddrinfo = _gai

# the redemption reaches the issuing identity's door -- the wire is the
# only part replaced (the TLS part is measured below with a real server)
CALLS = []


def fake_redeem(tk, timeout=15):
    CALLS.append(tk.get("code"))
    tid = TID_OF.get(m._couple_origin(tk.get("address")))
    r = cl.post("/couple-door/redeem", json={"code": tk.get("code")},
                headers={"X-OAAP-Couple-Tenant": tid or "", "X-OAAP-Client": "198.51.100.7"})
    return r.status_code, r.get_json() or {}


REAL_REDEEM = m.couple_redeem_call
m.couple_redeem_call = fake_redeem


def issue(actor="karin", principal="m-lager", days="30", label="Lager für andere", **extra):
    code, link = cp.new_code(), cp.new_link()
    r = cl.post("/internal/couplings", headers=H, json={
        "actor": actor, "principal": principal, "roles": ["user"], "instance": "",
        "label": label, "days": days, "window": "60",
        "code_hash": cp.digest(code), "link_hash": cp.digest(link)})
    c = (r.get_json() or {}).get("coupling") or {}
    tk = cp.key_ticket(c, code, link)
    tk.update(extra)
    return cp.encode(tk), tk


def code_open(tk):
    rec = next((r for r in ident.load_couplings() if r.get("code_hash") == cp.digest(tk["code"])), {})
    return rec.get("state") == "open"


def log(tid, action):
    return [e for e in m.read_tenant_log(tid, limit=500) if e["action"] == action]


def refused(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except m.DestinationRefused as e:
        return str(e)
    return ""


QUEUE = os.path.join(m.SPOOL_DIR, "queue")
_rid = [0]


def queue(by, op, **args):
    _rid[0] += 1
    rid = f"c{_rid[0]}"
    os.makedirs(QUEUE, exist_ok=True)
    path = os.path.join(QUEUE, f"{rid}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"id": rid, "instance": "", "action": "destination-admin", "by": by,
                   "op": op, "args": args}, f)
    with contextlib.redirect_stdout(io.StringIO()):
        m.cmd_process_deploys(None)
    with open(os.path.join(m.SPOOL_DIR, "results", f"{rid}.json"), encoding="utf-8") as f:
        res = json.load(f)
    res["_spool_left"] = os.path.exists(path)
    return res


def secret_of(tid, name):
    return (m.load_dest_secrets().get(tid) or {}).get(name, "")


def bearer_ok(key):
    with ident.app.test_request_context("/verify"):
        return ident._by_key(key, "")[0] is not None


print("=== das Ticket lesen, bevor etwas eingelöst wird ===")
line, tk = issue()
ok("ein Plattformschlüssel: Ziel = Ort des Ausstellers", m.couple_ticket_facts(line)[1]
   == "https://kunde.node.example", m.couple_ticket_facts(line))
ok("... mit Pfad darunter", m.couple_ticket_facts(line, "/twin/v1")[1]
   == "https://kunde.node.example/twin/v1")
for label_, mut, want in (
        ("eine Freigabe (twin-share) gehört auf die Seite Integration",
         {"kind": "twin-share"}, "page Integration"),
        ("ein Tor-Zugang (gate-access)", {"kind": "gate-access"}, "does not make a destination"),
        ("eine umgeschriebene Tür", {"redeem": "https://evil.example/platform/couple/redeem"},
         "not its issuer's door"),
        ("ohne https-Adresse", {"address": "http://kunde.node.example"}, "no https address"),
        ("ohne Code", {"code": "x"}, "no redemption code"),
        ("ein abgelaufenes Fenster", {"until": "2020-01-01T00:00:00Z"}, "window has passed")):
    bad = dict(tk, **mut)
    if "address" in mut:
        bad["redeem"] = mut["address"] + "/platform/couple/redeem"
    ok(f"abgewiesen: {label_}", want in refused(m.couple_ticket_facts, cp.encode(bad)),
       refused(m.couple_ticket_facts, cp.encode(bad)))
ok("abgewiesen: ein Pfad mit ..", "path is" in refused(m.couple_ticket_facts, line, "/a/../b"))
ok("abgewiesen: kein Ticket", "not readable" in refused(m.couple_ticket_facts, "hallo"))
app_tk = dict(tk, kind="app-client", app="https://app.kunde.node.example",
              apis=[{"name": "orders", "url": "https://app.kunde.node.example/api/orders"}])
ok("ein Abo einer App (app-client): Ziel = Adresse der App",
   m.couple_ticket_facts(cp.encode(app_tk))[1] == "https://app.kunde.node.example")
ok("... und noch nichts eingelöst", not CALLS and code_open(tk))

print("")
print("=== koppeln (D9) ===")
target, ans = m.destination_couple(ANDERE, "kunde-lager", line, who="root")
d = m.load_destinations()[ANDERE]["kunde-lager"]
key = secret_of(ANDERE, "kunde-lager")
ok("die Destination: http, Ziel = Ort des Ausstellers, Bearer, Geheimnis gesetzt",
   d["kind"] == "http" and d["target"] == {"direct": "https://kunde.node.example"}
   and d["auth"] == {"type": "bearer"} and d["secret"] is True and key, d)
ok("... der Schlüssel ist ein echter Schlüssel von m-lager beim Aussteller",
   bearer_ok(key) and ans.get("principal") == "m-lager", ans)
ok("... die Kopplung steht in der Destination, ohne Schlüssel und ohne Code",
   d.get("coupled", {}).get("address") == "https://kunde.node.example"
   and d["coupled"]["kind"] == "platform-key" and d["coupled"]["principal"] == "m-lager"
   and d["coupled"]["expires"] and "trust" not in d
   and key not in json.dumps(m.load_destinations()) and tk["code"] not in json.dumps(m.load_destinations()),
   d)
ok("... das Ticket ist verbraucht (beim Aussteller eingelöst)", not code_open(tk))
ok("... im Protokoll des Empfängers destination.couple, ohne Schlüssel und Code",
   log(ANDERE, "destination.couple") and key not in json.dumps(m.read_tenant_log(limit=2000))
   and tk["code"] not in json.dumps(m.read_tenant_log(limit=2000)), log(ANDERE, "destination.couple"))
ok("... und beim Aussteller coupling.redeem", log(KUNDE, "coupling.redeem"))
out = io.StringIO()
with contextlib.redirect_stdout(out):
    print(m._dest_line(ANDERE, "kunde-lager", d, m.load_dest_secrets(), m.load_registry()))
ok("oaap destination list nennt die Kopplung und wie man erneuert",
   "coupled: platform-key of https://kunde.node.example as m-lager" in out.getvalue()
   and "recouple" in out.getvalue() and key not in out.getvalue(), out.getvalue())

print("")
print("=== Prüfungen vor dem Einlösen ===")
line2, tk2 = issue()
n = len(CALLS)
ok("derselbe Name noch einmal: abgewiesen, Code unverbraucht",
   "already has a destination" in refused(m.destination_couple, ANDERE, "kunde-lager", line2)
   and code_open(tk2) and len(CALLS) == n)
ok("ein ungültiger Name: abgewiesen, Code unverbraucht",
   "destination name" in refused(m.destination_couple, ANDERE, "X", line2) and code_open(tk2))
ok("'mail' ist das Postfach: abgewiesen",
   "mailbox" in refused(m.destination_couple, ANDERE, "mail", line2) and code_open(tk2))
bad = dict(tk2, address="https://localhost", redeem="https://localhost/platform/couple/redeem")
ok("ein Ziel auf diesem Rechner: abgewiesen, ohne Einlösen",
   "this machine" in refused(m.destination_couple, ANDERE, "lokal", cp.encode(bad)) and len(CALLS) == n)
inner = dict(tk2, address="https://innen.invalid", redeem="https://innen.invalid/platform/couple/redeem")
ok("tenant_admin (2.7.1): ein Name, der nicht öffentlich auflöst -- abgewiesen, ohne Einlösen",
   refused(m.destination_couple, ANDERE, "innen", cp.encode(inner), by_tenant=True) != ""
   and len(CALLS) == n)

print("")
print("=== Einlösen scheitert ===")
spent = cp.encode(tk)       # schon eingelöst
r_ = refused(m.destination_couple, ANDERE, "zweimal", spent)
ok("ein verbrauchtes Ticket: die Absage des Ausstellers, keine Destination",
   "abgelaufen oder schon eingelöst" in r_ and "zweimal" not in m.load_destinations().get(ANDERE, {}), r_)
m.couple_redeem_call = lambda tk_, timeout=15: (200, {"kind": "twin-client", "key": "k_ABC"})
r_ = refused(m.destination_couple, ANDERE, "falsch", line2)
ok("antwortet der Aussteller eine andere Art: abgewiesen, „verbraucht“ gesagt",
   "another kind" in r_ and "spent" in r_ and "falsch" not in m.load_destinations()[ANDERE], r_)
m.couple_redeem_call = lambda tk_, timeout=15: (200, {"kind": "platform-key", "key": "k ABC"})
r_ = refused(m.destination_couple, ANDERE, "falsch", line2)
ok("ein Schlüssel, der in keine Kopfzeile passt: abgewiesen", "cannot be carried" in r_, r_)
m.couple_redeem_call = lambda tk_, timeout=15: (200, {"kind": "platform-key", "key": "k_A",
                                                      "address": "https://evil.example"})
r_ = refused(m.destination_couple, ANDERE, "falsch", line2)
ok("eine Antwort für eine andere Adresse: abgewiesen", "another address" in r_, r_)
m.couple_redeem_call = fake_redeem

print("")
print("=== der Spool-Weg (Portal) und D12 ===")
r = queue("ute", "couple", tenant=ANDERE, name="ute-weg", ticket=line2)
ok("ein Benutzer koppelt nicht; Code unverbraucht", not r["ok"] and code_open(tk2), r)
r = queue("anna", "couple", tenant=ANDERE, name="anna-weg", ticket=line2)
ok("der tenant_admin ohne Erlaubnis koppelt nicht", not r["ok"] and "server_admin" in r["message"]
   and code_open(tk2), r)
m.tenant_set_admin_may(ANDERE, "destinations", True, who="root", role="server_admin")
r = queue("anna", "couple", tenant=ANDERE, name="anna-weg", ticket=line2, path="/twin/v1")
dd = m.load_destinations()[ANDERE].get("anna-weg") or {}
ok("mit Erlaubnis: gekoppelt, vom Mandanten, mit Pfad", r["ok"] and dd.get("author") == "tenant_admin"
   and dd["target"] == {"direct": "https://kunde.node.example/twin/v1"} and "gekoppelt" in r["message"], r)
k2 = secret_of(ANDERE, "anna-weg")
ok("... der Schlüssel nicht im Ergebnis und nicht in der Spool-Datei",
   k2 and k2 not in json.dumps(r) and not r["_spool_left"], r)

print("")
print("=== Neu koppeln (D11) ===")
reg = m.load_registry()
reg["instances"]["andere-bot"] = {"tenant": ANDERE, "name": "bot", "destinations": {"lager": "kunde-lager"}}
m.save_registry(reg)
line3, tk3 = issue(days="60")
before = dict(m.load_destinations()[ANDERE]["kunde-lager"])
ans3 = m.destination_recouple(ANDERE, "kunde-lager", line3, who="root")
after = m.load_destinations()[ANDERE]["kunde-lager"]
ok("ein neuer Schlüssel, länger gültig; Ziel und Zuordnung bleiben",
   secret_of(ANDERE, "kunde-lager") not in ("", key) and bearer_ok(secret_of(ANDERE, "kunde-lager"))
   and after["coupled"]["expires"] > before["coupled"]["expires"]
   and after["target"] == before["target"]
   and m.load_registry()["instances"]["andere-bot"]["destinations"] == {"lager": "kunde-lager"}, after)
ok("... der alte Schlüssel gilt beim Aussteller noch (bis zu seinem Ende)", bearer_ok(key))
ok("... im Protokoll destination.recouple", log(ANDERE, "destination.recouple"))
line4, tk4 = issue(actor="dora", principal="m-dritt")
ok("ein Ticket eines anderen Ausstellers: abgewiesen, Code unverbraucht",
   "nothing redeemed" in refused(m.destination_recouple, ANDERE, "kunde-lager", line4)
   and code_open(tk4))
line5, tk5 = issue()
other_kind = cp.encode(dict(tk5, kind="app-client", app="https://kunde.node.example"))
ok("ein Ticket einer anderen Art: abgewiesen, Code unverbraucht",
   "nothing redeemed" in refused(m.destination_recouple, ANDERE, "kunde-lager", other_kind)
   and code_open(tk5))
m.destination_add(ANDERE, "handarbeit", "http", "https://kunde.node.example", "bearer", secret="abc-123")
ok("eine Destination ohne Kopplung: neu koppeln abgewiesen (set-secret)",
   "set-secret" in refused(m.destination_recouple, ANDERE, "handarbeit", line5) and code_open(tk5))
r = queue("anna", "recouple", tenant=ANDERE, name="kunde-lager", ticket=line5)
ok("der tenant_admin koppelt eine Destination des Betreibers nicht neu", not r["ok"]
   and code_open(tk5), r)

print("")
print("=== D13: Zertifikat im Ticket ===")
PEM = ("-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n")
line6, tk6 = issue(ca=PEM, pin="sha256//AAAA")
m.destination_recouple(ANDERE, "kunde-lager", line6, who="root")
d6 = m.load_destinations()[ANDERE]["kunde-lager"]
tf = os.path.join(m.DEST_TRUST_DIR, f"{ANDERE}-kunde-lager.pem")
ok("das Zertifikat liegt als Datei für das Gateway (öffentlich lesbar), der Pin in der Destination",
   d6.get("trust") == {"pin": "sha256//AAAA", "file": f"{ANDERE}-kunde-lager.pem"}
   and open(tf).read() == PEM and (os.name == "nt" or oct(os.stat(tf).st_mode & 0o777) == "0o644"), d6)
caddy = open(os.path.join(m.CADDY_APPS_DIR, m.DEST_SITE), encoding="utf-8").read()
ok("das Gateway vertraut beim Aufruf nur diesem Zertifikat (tls_trust_pool)",
   f"tls_trust_pool file /etc/caddy/apps/dest-trust/{ANDERE}-kunde-lager.pem" in caddy
   and "header_up Authorization" in caddy, caddy)
line7, tk7 = issue()
m.destination_recouple(ANDERE, "kunde-lager", line7, who="root")
caddy = open(os.path.join(m.CADDY_APPS_DIR, m.DEST_SITE), encoding="utf-8").read()
ok("ein Ticket ohne Zertifikat (öffentlich vertraut): Pin und Datei weg, normale Kette",
   "trust" not in m.load_destinations()[ANDERE]["kunde-lager"] and not os.path.exists(tf)
   and "tls_trust_pool" not in caddy)
line8, tk8 = issue(ca=PEM, pin="sha256//AAAA")
m.destination_couple(ANDERE, "weg-damit", line8, who="root")
tf8 = os.path.join(m.DEST_TRUST_DIR, f"{ANDERE}-weg-damit.pem")
existed = os.path.exists(tf8)
m.destination_remove(ANDERE, "weg-damit")
ok("entfernt: die Datei geht mit", existed and not os.path.exists(tf8))

print("")
print("=== D11: Lagebild und Wochenbericht ===")
ds = m.load_destinations()
ds[ANDERE]["kunde-lager"]["coupled"]["expires"] = m.coupling.iso(time.time() + 5 * 86400 + 60)
ds[ANDERE]["anna-weg"]["coupled"]["expires"] = m.coupling.iso(time.time() - 86400 - 60)
m.save_destinations(ds)
due = m.couplings_due()
ok("fällig: die in 5 Tagen und die abgelaufene, die länger gültige nicht",
   sorted((c["name"], c["days"]) for c in due) == [("anna-weg", -2), ("kunde-lager", 5)], due)
tenants = {tid: (t or {}).get("label") for tid, t in m.load_tenants().items()}
views = situation.build({"now": int(time.time()), "tenants": tenants, "couplings": due})
coming = views[ANDERE]["coming"]
ok("Lagebild des Mandanten: kommt -- „endet in 5 Tagen“ (gelb) und „abgelaufen“ (rot), Link auf die Seite",
   any("kunde-lager" in e["text"] and "in 5 Tagen" in e["text"] and e["level"] == "yellow"
       and e["link"].startswith("/destinationen") for e in coming)
   and any("anna-weg" in e["text"] and "abgelaufen" in e["text"] and e["level"] == "red" for e in coming),
   coming)
ok("... nicht im Lagebild eines anderen Mandanten, aber in dem des Knotens",
   not any(e.get("kind") == "coupling" for e in views[KUNDE]["coming"])
   and len([e for e in views["node"]["coming"] if e.get("kind") == "coupling"]) == 2)
md = report.build([], ["2026-12-07"], "Bericht", scope_is_node=False,
                  couplings=[dict(c, tenant="") for c in due])
ok("Wochenbericht: Abschnitt „Gekoppelte Destinationen“ mit beiden und dem Weg",
   "## Gekoppelte Destinationen" in md and "kunde-lager" in md and "endet in 5 Tagen" in md
   and "ist abgelaufen" in md and "Neu koppeln" in md, md)
md0 = report.build([], ["2026-12-07"], "Bericht", scope_is_node=False, couplings=[])
ok("... ohne fällige keine Zeile", "Gekoppelte" not in md0)

print("")
print("=== die Seite ===")
APP_PY = os.path.join(PLATFORM, "services", "portal", "app.py")
tree = ast.parse(io.open(APP_PY, encoding="utf-8").read())
body = next(resolve(tree, n.value) for n in tree.body if isinstance(n, ast.Assign)
            and any(getattr(t, "id", "") == "DESTINATIONS_BODY" for t in n.targets))
TPL = Environment(autoescape=True).from_string(body)
dfile = os.path.join(DATA, "destinations-view.json")
with open(dfile, "w", encoding="utf-8") as f:
    json.dump({"destinations": m.load_destinations()}, f)
import time as _t  # noqa: E402
from datetime import datetime  # noqa: E402
ns = {"json": json, "DESTINATIONS_FILE": dfile, "default_tenant_id": lambda: DEFAULT,
      "load_tenants": m.load_tenants, "tenant_id_by_label": lambda l: None,
      "load_instances": lambda: {}, "_time": _t, "datetime": datetime}
for node in tree.body:
    if isinstance(node, ast.Assign) and any(getattr(t, "id", "") in ("DEST_AUTH_WORDS", "CHECK_SAP_PATH",
                                                                     "COUPLE_KIND_WORDS")
                                            for t in node.targets):
        exec(compile(ast.Module([node], []), APP_PY, "exec"), ns)
    if isinstance(node, ast.FunctionDef) and node.name in ("_destinations_facts", "_dest_coupled_view"):
        exec(compile(ast.Module([node], []), APP_PY, "exec"), ns)
facts = ns["_destinations_facts"](ANDERE)
row = next(r_ for r_ in facts["rows"] if r_["name"] == "kunde-lager")
ok("die Zeile: gekoppelt, von wem, als wer, bis wann, bald",
   row["coupled"]["address"] == "https://kunde.node.example" and row["coupled"]["principal"] == "m-lager"
   and row["coupled"]["soon"] and row["coupled"]["kind"] == "Plattformschlüssel", row)
html_s = TPL.render(f=facts, admin=True, label="andere", q="?tenant=andere", msg=None, error=None)
ok("server_admin: Karte „Destination aus Kopplung“ und „Neu koppeln“ an gekoppelten Zeilen",
   'action="/destinationen/couple?tenant=andere"' in html_s
   and html_s.count('action="/destinationen/recouple') == 2
   and "noch 5 Tage" in html_s and "abgelaufen" in html_s, html_s)
ok("... „Geheimnis setzen“ nur an der Destination ohne Kopplung",
   html_s.count('action="/destinationen/secret') == 1, html_s.count('action="/destinationen/secret'))
ok("... und nie ein Schlüssel auf der Seite",
   all(v not in html_s for v in (m.load_dest_secrets().get(ANDERE) or {}).values()))
html_t = TPL.render(f=dict(facts, may=False), admin=False, label="andere", q="", msg=None, error=None)
ok("tenant_admin ohne Erlaubnis: keine Karte, kein Formular", "/destinationen/couple" not in html_t
   and "<form" not in html_t, html_t)

print("")
print("=== D13: das Einlösen über TLS (echter Server) ===")
if not shutil.which("openssl"):
    print("SKIP  openssl fehlt -- der TLS-Teil läuft im Linux-Runner.")
else:
    tdir = tempfile.mkdtemp(prefix="oaap-couple-tls-")

    def mkcert(name):
        crt, keyf = os.path.join(tdir, name + ".crt"), os.path.join(tdir, name + ".key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", keyf, "-out", crt], check=True, capture_output=True)
        return crt, keyf

    crt, keyf = mkcert("a")
    crt_b, _kb = mkcert("b")
    pem_a, pem_b = open(crt).read(), open(crt_b).read()
    pin_a = cp.pin_of(ssl.PEM_cert_to_DER_cert(pem_a))
    pin_b = cp.pin_of(ssl.PEM_cert_to_DER_cert(pem_b))
    GOT = []

    class Door(BaseHTTPRequestHandler):
        def do_POST(self):
            GOT.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"kind": "platform-key", "key": "k_TLS-1"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Door)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, keyf)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = {"redeem": f"https://localhost:{port}/platform/couple/redeem", "code": "c1_" + "x" * 43}
    st, a = REAL_REDEEM(dict(base, ca=pem_a, pin=pin_a), timeout=5)
    ok("Zertifikat und Pin aus dem Ticket: eingelöst, der Code kam an",
       st == 200 and a.get("key") == "k_TLS-1" and GOT and GOT[-1]["code"] == base["code"], (st, a))
    n_ = len(GOT)
    st, a = REAL_REDEEM(dict(base), timeout=5)
    ok("ohne Zertifikat im Ticket (öffentliche Kette): abgewiesen, nichts gesendet",
       st == 502 and "not one this ticket trusts" in a.get("error", "") and len(GOT) == n_, (st, a))
    st, a = REAL_REDEEM(dict(base, ca=pem_b, pin=pin_b), timeout=5)
    ok("ein anderes Zertifikat im Ticket: abgewiesen, nichts gesendet",
       st == 502 and len(GOT) == n_, (st, a))
    st, a = REAL_REDEEM(dict(base, ca=pem_a, pin=pin_b), timeout=5)
    ok("das richtige Zertifikat, aber ein anderer Pin: abgewiesen, nichts gesendet",
       st == 502 and "another key" in a.get("error", "") and len(GOT) == n_, (st, a))
    srv.shutdown()

print("")
print(f"{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
