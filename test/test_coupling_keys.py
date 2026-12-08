#!/usr/bin/env python3
"""Kopplung für Plattformschlüssel (RFC-0136 Stufe 2, erster Teil).

Festgehalten wird, was die Kopplung eines Plattformschlüssels verspricht --
jede Regel mit Gegenprobe:

- ausstellen: dieselben Regeln wie die Tür für angezeigte Schlüssel (eigener
  Mandant, keine Rolle, die man selbst nicht hat, keine Prinzipale der
  Plattform, keine Fähigkeit als Begrenzung); identity bekommt nur die Hashes
  von Code und Link; der Prinzipal bleibt, wie er ist, ein Schlüssel entsteht
  noch nicht (D4); die Adresse ist der Ort des Mandanten;
- einlösen (Code oder Link): 200 mit dem Schlüssel genau einmal, dann 410;
  die Rechte des Ausstellers werden beim Einlösen NOCH EINMAL gefragt;
- zurückziehen: nur im eigenen Mandanten; eine Person bleibt aktiv; ein
  Ticket eines Tors geht weiter über die Seite „Tore“;
- das Aufräumen nach 30 Tagen entfernt nie den Prinzipal eines
  Plattformschlüssel-Tickets;
- das Gateway: die Tür der Kopplung steht an jedem Ort, auch ohne Tor;
- das Portal: zwei Knöpfe, die Ticketseite, die Seite „Kopplungen“.

Braucht flask/werkzeug (identity und Portal echt), kein Docker. Aufruf:
python3 test/test_coupling_keys.py
"""
import ast
import base64
import contextlib
import html as _html
import importlib
import io
import json
import os
import re
import sys
import tempfile
import time
import types
from urllib.parse import unquote

from template_src import resolve  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
SERVICES = os.path.join(PLATFORM, "services")
PORTAL = os.path.join(SERVICES, "portal")
DATA = tempfile.mkdtemp(prefix="oaap-coupling-keys-")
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
except ImportError:
    print("SKIP  flask fehlt.")
    sys.exit(1)

import coupling as cp  # noqa: E402
import appctl as m  # noqa: E402

m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
m.reload_gateway = lambda: None
m.write_external_caddy = lambda *a, **kw: None
os.makedirs(m.CADDY_APPS_DIR, exist_ok=True)
os.makedirs(m.APPS_DIR, exist_ok=True)
DEFAULT = m.ensure_default_tenant()
KUNDE, _ = m.tenant_create("kunde")
ANDERE, _ = m.tenant_create("andere")
ID_DIR = os.path.join(DATA, "data", "identity")
os.makedirs(ID_DIR, exist_ok=True)
for k, v in {"SESSION_SECRET": "s", "SETUP_TOKEN": "t", "INTERNAL_API_KEY": "i",
             "OAAP_IDENTITY_DATA_DIR": ID_DIR}.items():
    os.environ[k] = v


def user(name, roles, tenant="", kind="person", active=True):
    return {"username": name, "roles": roles, "tenant": tenant, "groups": [], "active": active,
            "password_hash": "", "kind": kind}


USERS = [user("root", ["server_admin", "user"]),
         user("karin", ["tenant_admin", "user"], KUNDE),
         user("heidi", ["tenant_admin", "user"], KUNDE),
         user("uwe", ["user"], KUNDE),
         user("anna", ["tenant_admin", "user"], ANDERE),
         user("m-lager", ["user"], KUNDE, "machine"),
         user("m-alt", ["user"], KUNDE, "machine"),
         user("instance:kunde-x", ["user"], KUNDE, "machine")]
json.dump(USERS, open(os.path.join(ID_DIR, "users.json"), "w"))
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
EXT = {"host": "node.example"}
ident._external_host = lambda: EXT["host"]
cl = ident.app.test_client()
H = {ident.INTERNAL_HEADER: "i"}


def log(tid, action):
    return [e for e in m.read_tenant_log(tid, limit=500) if e["action"] == action]


def set_user(name, **kw):
    with ident.users_rw() as us:
        ident.find_user(us, name).update(kw)
        ident.save_users(us)


def make(actor="karin", principal="m-lager", roles=("user",), instance="", label="Lager-Skript",
         days="30", window="15", code=None, link=None):
    code = code or cp.new_code()
    link = link or cp.new_link()
    r = cl.post("/internal/couplings", headers=H, json={
        "actor": actor, "principal": principal, "roles": list(roles), "instance": instance,
        "label": label, "days": days, "window": window,
        "code_hash": cp.digest(code), "link_hash": cp.digest(link)})
    return r.status_code, (r.get_json() or {}), code, link


def redeem(code, tenant=KUNDE):
    return cl.post("/couple-door/redeem", json={"code": code},
                   headers={"X-OAAP-Couple-Tenant": tenant, "X-OAAP-Client": "10.0.0.7"})


def keys_of(p):
    return [k for k in ident.load_keys() if k["principal"] == p]


def bearer_ok(key):
    with ident.app.test_request_context("/verify"):
        return ident._by_key(key, "")[0] is not None


print("=== ausstellen ===")
st, j, code, link = make()
c = j.get("coupling") or {}
ok("201: eine Kopplung der Art platform-key, Adresse = Ort des Mandanten, Tür und Link",
   st == 201 and c.get("kind") == "platform-key" and c.get("state") == "open"
   and c.get("address") == "https://kunde.node.example"
   and c.get("redeem") == "https://kunde.node.example/platform/couple/redeem"
   and c.get("browser") == "https://kunde.node.example/platform/couple/"
   and c.get("principal") == "m-lager" and c.get("roles") == ["user"] and c.get("key_days") == 30
   and c.get("tenant") == KUNDE and c.get("issuer") == "karin", (st, j))
ok("... ohne Hash in der Antwort; Code und Link stehen nirgends in identity",
   "code_hash" not in json.dumps(j) and code not in open(ident.COUPLINGS_FILE).read()
   and link not in open(ident.COUPLINGS_FILE).read()
   and code not in json.dumps(m.read_tenant_log(KUNDE, limit=500)))
ok("... noch kein Schlüssel, und der Prinzipal ist unverändert (D4: er war schon da)",
   keys_of("m-lager") == [] and ident.find_user(ident.load_users(), "m-lager")["active"] is True)
ok("... im Protokoll coupling.issue mit der Person",
   any(e["who"] == "karin" and "platform key" in e.get("detail", "") for e in log(KUNDE, "coupling.issue")))

n0 = len(ident.load_couplings())
for label_, kw, want_st, want in (
        ("der Admin eines anderen Mandanten", {"actor": "anna"}, 403, "anderen Mandanten"),
        ("ein Benutzer", {"actor": "uwe"}, 403, "erfordert"),
        ("eine Rolle, die der Prinzipal nicht hält", {"roles": ("tenant_admin",)}, 403, "haelt diese Rollen"),
        ("server_admin im Schlüssel (RFC-0027 D2)", {"actor": "root", "roles": ("server_admin",)}, 403, "server_admin"),
        ("ein Prinzipal der Plattform", {"principal": "instance:kunde-x"}, 403, "nur die Plattform"),
        ("eine Fähigkeit als Begrenzung", {"instance": "oaap.twin"}, 403, "Fähigkeit"),
        ("ein unbekannter Prinzipal", {"principal": "niemand"}, 404, "gibt es nicht"),
        ("ohne Bezeichnung", {"label": ""}, 400, "Bezeichnung"),
        ("ein Fenster über 7 Tage", {"window": "20000"}, 400, "Fenster"),
        ("366 Tage", {"days": "366"}, 400, "Gueltigkeit")):
    st_, j_, _c, _l = make(**kw)
    ok(f"abgewiesen: {label_} ({want_st})", st_ == want_st and want in (j_.get("error") or ""), (st_, j_))
r = cl.post("/internal/couplings", headers=H, json={
    "actor": "karin", "principal": "m-lager", "roles": ["user"], "label": "x",
    "code_hash": "klartext", "link_hash": cp.digest("b")})
ok("ohne echte Hashes: 400 (das Portal macht Code und Link)", r.status_code == 400)
ok("... und keine der Absagen hat ein Ticket hinterlassen", len(ident.load_couplings()) == n0)
ok("... die Absage einer fremden Person steht im Protokoll des Mandanten",
   any(e["who"] == "anna" for e in log(KUNDE, "coupling.refused")))
EXT["host"] = ""
st_, j_, _c, _l = make()
EXT["host"] = "node.example"
ok("ohne äußere Adresse: 400 mit Satz", st_ == 400 and "äußere Adresse" in j_.get("error", ""), j_)
st_, j_, _c, _l = make(code=code)
ok("derselbe Code zweimal: abgewiesen", st_ == 400 and "schon benutzt" in j_.get("error", ""), j_)
r = cl.post("/internal/couplings", json={"actor": "karin"})
ok("ohne internen Schlüssel: kein Zugang", r.status_code in (401, 403), r.status_code)

print("")
print("=== einlösen (Programm) ===")
res = redeem(code, tenant=ANDERE)
ok("am Ort eines anderen Mandanten: 404", res.status_code == 404)
res = redeem(code)
a = res.get_json() or {}
ok("200: der Schlüssel, Prinzipal, Rollen, Adresse, Ablauf und wie er benutzt wird",
   res.status_code == 200 and a.get("kind") == "platform-key" and a.get("key", "").startswith("oaapk_")
   and a.get("principal") == "m-lager" and a.get("roles") == ["user"]
   and a.get("address") == "https://kunde.node.example" and a.get("expires")
   and a.get("use", "").startswith("Authorization: Bearer"), a)
kr = keys_of("m-lager")
ok("... der Schlüssel entsteht jetzt: von der Kopplung, 30 Tage, ohne Begrenzung",
   len(kr) == 1 and kr[0]["created_by"] == f"coupling:{c['id']}" and kr[0]["instance"] == ""
   and kr[0]["roles"] == ["user"], kr)
ok("... und er gilt als Bearer", bearer_ok(a.get("key", "")))
rec = next(x for x in ident.load_couplings() if x["id"] == c["id"])
ok("... das Ticket: eingelöst, von wo, welcher Schlüssel, welcher Weg",
   rec["state"] == "redeemed" and rec["redeemed_from"] == "10.0.0.7" and rec["key_id"] == kr[0]["id"]
   and rec["via"] == "code", rec)
ok("... im Protokoll coupling.redeem, ohne den Schlüssel",
   log(KUNDE, "coupling.redeem") and a["key"] not in json.dumps(m.read_tenant_log(KUNDE, limit=500)))
res = redeem(code)
ok("derselbe Code noch einmal: 410", res.status_code == 410 and res.get_json()["error"] == cp.GONE)

print("")
print("=== einlösen (Mensch über den Link) ===")
st, j, code2, link2 = make(label="Dashboard Halle", instance="kunde-dash", window="60")
g = cl.get(f"/couple-door/{link2}", headers={"X-OAAP-Couple-Tenant": KUNDE})
page_ = g.get_data(as_text=True)
ok("GET zeigt, was entsteht: Bezeichnung, Prinzipal, Begrenzung, Knopf -- kein Schlüssel, kein SM59",
   g.status_code == 200 and "Dashboard Halle" in page_ and "m-lager" in page_ and "kunde-dash" in page_
   and "Schlüssel jetzt erzeugen" in page_ and "oaapk_" not in page_ and "SM59" not in page_
   and "zum Tor" not in page_, page_[-900:])
ok("... HEAD auch, und beides verbraucht nichts",
   cl.head(f"/couple-door/{link2}", headers={"X-OAAP-Couple-Tenant": KUNDE}).status_code == 200
   and len(keys_of("m-lager")) == 1)
p = cl.post(f"/couple-door/{link2}", headers={"X-OAAP-Couple-Tenant": KUNDE, "X-OAAP-Client": "10.0.0.9"})
pp = p.get_data(as_text=True)
key2 = (re.search(r"oaapk_[A-Za-z0-9_-]+", pp) or [""])[0]
ok("der Klick: der Schlüssel einmal, mit „Authorization: Bearer“ und der Begrenzung, ohne SM59",
   p.status_code == 200 and key2 and "Authorization: Bearer" in _html.unescape(pp)
   and "kunde-dash" in pp and "SM59" not in pp and p.headers.get("Cache-Control") == "no-store", pp[-900:])
kd = [k for k in keys_of("m-lager") if k["instance"] == "kunde-dash"]
ok("... auf die Instanz begrenzt, Weg „link“", len(kd) == 1 and next(
    x for x in ident.load_couplings() if x["id"] == j["coupling"]["id"])["via"] == "link", kd)
p = cl.post(f"/couple-door/{link2}", headers={"X-OAAP-Couple-Tenant": KUNDE})
ok("ein zweiter Klick: 410", p.status_code == 410)

print("")
print("=== die Rechte werden beim Einlösen noch einmal gefragt ===")
for what, change, undo in (
        ("die Ausstellerin ist kein tenant_admin mehr", ("heidi", {"roles": ["user"]}),
         ("heidi", {"roles": ["tenant_admin", "user"]})),
        ("die Ausstellerin ist deaktiviert", ("heidi", {"active": False}), ("heidi", {"active": True})),
        ("der Prinzipal ist deaktiviert", ("m-lager", {"active": False}), ("m-lager", {"active": True})),
        ("der Prinzipal hat die Rolle nicht mehr", ("m-lager", {"roles": []}), ("m-lager", {"roles": ["user"]})),
        ("die Ausstellerin hat die Rolle nicht mehr", ("heidi", {"roles": ["tenant_admin"]}),
         ("heidi", {"roles": ["tenant_admin", "user"]}))):
    st_, j_, c_, _l = make(actor="heidi", label="spät")
    before = len(keys_of("m-lager"))
    set_user(change[0], **change[1])
    res = redeem(c_)
    set_user(undo[0], **undo[1])
    ok(f"{what}: 410, kein Schlüssel", st_ == 201 and res.status_code == 410
       and len(keys_of("m-lager")) == before, (st_, res.status_code, j_))
ok("... und jeder Grund steht im Protokoll (ohne Code)",
   sum("ticket:" in e.get("who", "") and "from 10.0.0.7" in e.get("detail", "")
       for e in log(KUNDE, "coupling.refused")) >= 5)
st_, j_, c_, _l = make(actor="heidi", label="wieder")
ok("mit allen Rechten zurück: dasselbe Ticket geht durch", redeem(c_).status_code == 200)

print("")
print("=== zurückziehen ===")
st, j, code3, _l = make(principal="uwe", label="Uwes Skript")
cid = j["coupling"]["id"]
r = cl.post(f"/internal/couplings/{cid}/withdraw", headers=H, json={"actor": "anna"})
ok("der Admin eines anderen Mandanten: 404", r.status_code == 404)
r = cl.post(f"/internal/couplings/{cid}/withdraw", headers=H, json={"actor": "uwe"})
ok("ein Benutzer: 403", r.status_code == 403)
r = cl.post(f"/internal/couplings/{cid}/withdraw", headers=H, json={"actor": "karin"})
ok("die eigene tenant_admin: 200", r.status_code == 200 and r.get_json() == {"ok": True}, r.get_json())
ok("... die PERSON uwe bleibt aktiv (sie hatte keinen Schlüssel)",
   ident.find_user(ident.load_users(), "uwe")["active"] is True)
ok("... das Ticket ist zurückgezogen, Einlösen 410",
   next(x for x in ident.load_couplings() if x["id"] == cid)["state"] == "withdrawn"
   and redeem(code3).status_code == 410)
r = cl.post(f"/internal/couplings/{cid}/withdraw", headers=H, json={"actor": "karin"})
ok("noch einmal: 409", r.status_code == 409)
recs = ident.load_couplings()
recs.append({"id": "9a7e0001", "kind": "gate-access", "tenant": KUNDE, "gate": "sap", "principal": "gate-sap-1",
             "label": "x", "issued": "2099-01-01T00:00:00Z", "until": "2099-01-02T00:00:00Z", "state": "open"})
ident._save(ident.COUPLINGS_FILE, recs)
r = cl.post("/internal/couplings/9a7e0001/withdraw", headers=H, json={"actor": "karin"})
ok("das Ticket eines Tors: 400, es geht über die Seite „Tore“", r.status_code == 400
   and "Tore" in r.get_json()["error"])

print("")
print("=== aufräumen nach 30 Tagen ===")
recs = [x for x in ident.load_couplings() if x["id"] != "9a7e0001"]
recs.append({"id": "01d00001", "kind": "platform-key", "tenant": KUNDE, "principal": "m-alt",
             "roles": ["user"], "label": "alt", "issued": "2026-01-01T00:00:00Z",
             "until": "2026-01-01T00:15:00Z", "state": "open", "code_hash": "0" * 64, "link_hash": "1" * 64})
ident._save(ident.COUPLINGS_FILE, recs)
set_user("m-alt", active=False)        # später vom Admin deaktiviert, nie ein Schlüssel
gdoc = m.load_gates()
gdoc["gates"][m.gates.gate_key(KUNDE, "sap")] = {"name": "sap", "tenant": KUNDE, "user": "sap",
                                                 "process": "", "fields": []}
m.save_gates(gdoc) if hasattr(m, "save_gates") else json.dump(gdoc, open(m.GATES_FILE, "w"))
ident.coupling_create(KUNDE, "sap", "https://kunde.node.example/gate/sap", "sap", "SAP", "30", "15",
                      "karin", cp.digest(cp.new_code()), cp.digest(cp.new_link()))
ok("das alte Ticket fällt aus der Liste ...", not any(x["id"] == "01d00001" for x in ident.load_couplings()))
ok("... aber sein Prinzipal bleibt: er gehörte nie dem Ticket", ident.find_user(ident.load_users(), "m-alt"))

print("")
print("=== die Liste ===")


def listed(actor):
    return (cl.get("/internal/couplings", query_string={"actor": actor}, headers=H).get_json() or {})


lk = listed("karin")["couplings"]
ok("der tenant_admin sieht die Plattformschlüssel-Kopplungen seines Mandanten, ohne Hash",
   any(x["kind"] == "platform-key" for x in lk) and all(x["tenant"] == KUNDE for x in lk)
   and "code_hash" not in json.dumps(lk), lk[:2])
ok("ein anderer Mandant sieht keine", listed("anna")["couplings"] == [])

print("")
print("=== das Gateway ===")
other = "\n".join(m.gate_site_lines(ANDERE))
ok("ein Mandant ohne Tor hat jetzt die Tür der Kopplung, sonst nichts",
   "handle /platform/couple/* {" in other and f"header_up X-OAAP-Couple-Tenant {ANDERE}" in other
   and "handle /gate/*" not in other, other[:400])

print("")
print("=== das Portal ===")
sys.path.insert(0, PORTAL)
sys.modules.pop("app", None)
portal = importlib.import_module("app")
import gates_view as gv  # noqa: E402


class Resp:
    def __init__(self, code, body):
        self.status_code, self._b = code, body

    def json(self):
        return self._b


def via_ident(method):
    def call(url, json=None, params=None, timeout=None, **_kw):
        path = "/" + url.split("://", 1)[-1].split("/", 1)[1]
        r = getattr(cl, method)(path, json=json, query_string=params, headers=H)
        return Resp(r.status_code, r.get_json(silent=True))
    return call


portal.INTERNAL.post = via_ident("post")
portal.INTERNAL.get = via_ident("get")
TRUSTED = {}
portal.coupling.probe_trust = lambda host, *a, **kw: dict(TRUSTED)


def text_of(resp):
    resp = resp[0] if isinstance(resp, tuple) else resp
    return resp if isinstance(resp, str) else resp.get_data(as_text=True)


def post_keys(actor, roles_hdr, **form):
    with portal.app.test_request_context("/keys/create", method="POST", data=form,
                                         headers={"X-OAAP-User": actor, "X-OAAP-Roles": roles_hdr}):
        return text_of(portal.keys_create())


tree = ast.parse(open(os.path.join(PORTAL, "app.py"), encoding="utf-8").read())


def tpl(name):
    from jinja2 import Environment
    b = next(resolve(tree, n.value) for n in tree.body if isinstance(n, ast.Assign)
             and any(getattr(t_, "id", "") == name for t_ in n.targets))
    return Environment(autoescape=True).from_string(b)


fh = tpl("KEY_NEW_BODY").render(principals=[{"username": "m-lager", "kind": "machine", "roles": ["user"]}],
                                all_roles=["user"], instances=[], is_server_admin=False,
                                form=portal._key_form(), windows=cp.WINDOW_CHOICES)
ok("das Formular: „Kopplung erzeugen“ ist der erste Knopf (Enter), „Schlüssel sofort zeigen“ der zweite",
   fh.index('value="couple"') < fh.index('value="show"') and "Kopplung erzeugen" in fh
   and "Schlüssel sofort zeigen" in fh and '<option value="15" selected' in fh
   and '<option value="10080"' in fh, fh[fh.find("Übergabe"):][:900])

n_keys = len(keys_of("m-lager"))
body = post_keys("karin", "tenant_admin,user", principal="m-lager", roles="user", instance="",
                 label="Node-RED Halle 2", days="10", how="couple", window="60")
line_ = _html.unescape((re.search(r"OAAP-COUPLE1\.[A-Za-z0-9_-]+", body) or [""])[0])
tk = cp.decode(line_) if line_ else {}
ok("„Kopplung erzeugen“: die Ticketseite mit Zeile, Datei, Link und curl",
   tk.get("kind") == "platform-key" and tk.get("user") == "m-lager" and tk.get("roles") == ["user"]
   and tk.get("redeem") == "https://kunde.node.example/platform/couple/redeem"
   and tk.get("links", {}).get("browser", "").startswith("https://kunde.node.example/platform/couple/")
   and tk.get("key_days") == 10 and "Als Datei herunterladen" in body and "curl" in body
   and "pin" not in tk, (tk, body[:400]))
ok("... noch kein Schlüssel; Code und Link nicht in identity",
   len(keys_of("m-lager")) == n_keys and tk.get("code", "x") not in open(ident.COUPLINGS_FILE).read())
until = next(x for x in ident.load_couplings() if x.get("label") == "Node-RED Halle 2")["until"]
issued = next(x for x in ident.load_couplings() if x.get("label") == "Node-RED Halle 2")["issued"]
ok("... das gewählte Fenster (1 Stunde)", time.mktime(time.strptime(until, "%Y-%m-%dT%H:%M:%SZ"))
   - time.mktime(time.strptime(issued, "%Y-%m-%dT%H:%M:%SZ")) == 3600, (issued, until))
res = redeem(tk.get("code", ""))
ok("... und der Code aus der Zeile löst ein", res.status_code == 200
   and len(keys_of("m-lager")) == n_keys + 1, res.get_json())
TRUSTED.update(cp.trust_of(b"0" * 10, False) if False else {"pin": "sha256//abc=", "ca": "-----BEGIN"})
body = post_keys("karin", "tenant_admin,user", principal="m-lager", roles="user", label="intern",
                 days="10", how="couple", window="15")
tk2 = cp.decode(_html.unescape((re.search(r"OAAP-COUPLE1\.[A-Za-z0-9_-]+", body) or [""])[0]))
ok("eine nicht öffentlich vertraute Adresse: pin und ca im Ticket, --pinnedpubkey auf der Seite",
   tk2.get("pin") == "sha256//abc=" and tk2.get("ca") == "-----BEGIN" and "--pinnedpubkey" in body, tk2)
TRUSTED.clear()
body = post_keys("anna", "tenant_admin,user", principal="m-lager", roles="user", label="fremd",
                 days="10", how="couple", window="15")
ok("eine Absage: das Formular mit dem Satz von identity, kein Ticket",
   "anderen Mandanten" in body and "OAAP-COUPLE1." not in body, body[-600:])
body = post_keys("karin", "tenant_admin,user", principal="m-lager", roles="user", label="sofort",
                 days="10", how="show")
ok("„Schlüssel sofort zeigen“ bleibt der alte Weg (das Geheimnis jetzt oder nie)",
   "jetzt oder nie" in body and "OAAP-COUPLE1." not in body)

portal._same_origin = lambda: True
portal._messages_target = lambda: (KUNDE, "kunde", "tenant_admin")
st, j, code4, _l = make(label="zum Zurückziehen")
cid4 = j["coupling"]["id"]
with portal.app.test_request_context("/kopplungen/withdraw", method="POST", data={"coupling": cid4},
                                     headers={"X-OAAP-User": "karin", "X-OAAP-Roles": "tenant_admin,user"}):
    r = portal.couplings_withdraw()
loc = unquote(r.headers.get("Location", ""))
ok("„Zurückziehen“ auf der Seite Kopplungen: zurück mit Satz, Ticket zurückgezogen",
   r.status_code == 303 and f"Kopplung {cid4} zurückgezogen." in loc
   and redeem(code4).status_code == 410, loc)
with portal.app.test_request_context("/kopplungen/withdraw", method="POST", data={"coupling": "x"},
                                     headers={"X-OAAP-User": "karin", "X-OAAP-Roles": "tenant_admin,user"}):
    r = portal.couplings_withdraw()
ok("... ohne gültige Kennung: Satz", "err=" in r.headers.get("Location", ""))

cs = listed("karin")["couplings"]
cv = gv.coupling_view(cs, KUNDE)
ch = tpl("COUPLINGS_BODY").render(v=cv, label="kunde", q="", msg=None, error=None)
ok("die Seite Kopplungen: Art „Plattformschlüssel“, für wen, der Schlüssel verlinkt",
   "Plattformschlüssel" in ch and "<code>m-lager</code>" in ch and 'href="/keys/' in ch
   and "Schlüssel ausstellen" in ch, ch[:600])
st, j, _c5, _l5 = make(label="offen")
cv = gv.coupling_view(listed("karin")["couplings"], KUNDE)
ch = tpl("COUPLINGS_BODY").render(v=cv, label="kunde", q="", msg=None, error=None)
_rows = ch.split("<tr>")
_mine = next((r_ for r_ in _rows if f"value=\"{j['coupling']['id']}\"" in r_), "")
_gate = next((r_ for r_ in _rows if 'value="sap"' in r_), "")
ok("... eine offene: Zurückziehen über die Seite Kopplungen; die des Tors weiter über die Tore",
   'action="/kopplungen/withdraw' in _mine and "/tore/withdraw" not in _mine
   and 'action="/tore/withdraw' in _gate and "c1_" not in ch and "oaapk_" not in ch, (_mine, _gate))
kh = tpl("KEYS_LIST_BODY").render(keys=[], root="", scope_note="", msg=None, error=None)
ok("die Seite Zugänge verweist auf die Kopplungen", 'href="/kopplungen"' in kh)

print("")
print("=== eine Freigabe für einen Partner (RFC-0145 Stufe 2, twin-share) ===")
with ident.users_rw() as us:
    us.append(user("client:muster", ["user"], KUNDE, "machine"))
    ident.save_users(us)
SUMMARY = {"root": "urn:oaap:obj:1", "root_title": "Kunde Muster", "relations": ["hasPart"],
           "types": ["t.kunde.Knoten"], "groups": None, "personal": False, "geheim": "x"}


def make_share(principal="client:muster", instance="oaap.twin", roles=("user",), actor="karin"):
    code, link = cp.new_code(), cp.new_link()
    r = cl.post("/internal/couplings", headers=H, json={
        "actor": actor, "principal": principal, "roles": list(roles), "instance": instance,
        "label": "Freigabe client:muster", "days": "365", "window": "1440", "kind": "twin-share",
        "share": SUMMARY, "code_hash": cp.digest(code), "link_hash": cp.digest(link)})
    return r.status_code, (r.get_json() or {}), code, link


st, j, code6, link6 = make_share()
c6 = j.get("coupling") or {}
ok("201: eine Kopplung der Art twin-share für den Client der Freigabe, mit dem, was geteilt wird",
   st == 201 and c6.get("kind") == "twin-share" and c6.get("share", {}).get("root_title")
   == "Kunde Muster" and "geheim" not in c6.get("share", {}), j)
for args, why in ((dict(principal="m-lager", instance=""), "ein Prinzipal, der kein Client ist"),
                  (dict(instance=""), "ohne Begrenzung auf den Zwilling"),
                  (dict(roles=("user", "keyuser")), "mit einer Rolle mehr")):
    st_, j_, _c, _l = make_share(**args)
    ok(f"twin-share {why}: 400", st_ == 400 and "Freigabe" in j_.get("error", ""), (st_, j_))
g = cl.get(f"/couple-door/{link6}", headers={"X-OAAP-Couple-Tenant": KUNDE})
p = cl.post(f"/couple-door/{link6}", headers={"X-OAAP-Couple-Tenant": KUNDE})
ok("der Browser-Link einer Freigabe: Satz statt Knopf, Klick ohne Schlüssel, Ticket bleibt offen",
   g.status_code == 400 and "Eingehende Freigaben" in g.get_data(as_text=True)
   and p.status_code == 400 and "oaapk_" not in p.get_data(as_text=True)
   and next(x for x in ident.load_couplings() if x["id"] == c6["id"])["state"] == "open",
   (g.status_code, p.status_code))
res = redeem(code6)
a6 = res.get_json() or {}
ok("einlösen mit dem Code: der Schlüssel des Clients, begrenzt auf den Zwilling, mit Zwilling und Freigabe",
   res.status_code == 200 and a6.get("kind") == "twin-share" and a6.get("principal") == "client:muster"
   and a6.get("instance") == "oaap.twin" and a6.get("twin") == "https://kunde.node.example/twin/v1"
   and a6.get("share", {}).get("root_title") == "Kunde Muster"
   and [k["instance"] for k in keys_of("client:muster")] == ["oaap.twin"], a6)
make_share()
ok("... eine offene auf der Seite Kopplungen als „Freigabe für einen Partner“",
   "Freigabe für einen Partner" in tpl("COUPLINGS_BODY").render(
       v=gv.coupling_view(listed("karin")["couplings"], KUNDE), label="kunde", q="", msg=None,
       error=None))

# the portal: provider issues, partner redeems
portal._integration_scope = lambda: (KUNDE, "kunde", "tenant_admin")
SHARES = [{"client": "client:muster", "root": "urn:oaap:obj:1", "root_title": "Kunde Muster",
           "relations": ["hasPart"], "types": ["t.kunde.Knoten"], "groups": None,
           "personal": ["contact"], "reasons": {"contact": "Ansprechpartner des Kunden, Vertrag §3"},
           "size": 3, "state": None}]
INCOMING = []
portal._integration_twin = lambda tid, what: {"shares": SHARES, "incoming": INCOMING}.get(what, [])
with portal.app.test_request_context("/zugaenge/integration/freigabe-koppeln", method="POST",
                                     data={"client": "client:muster", "window": "60"},
                                     headers={"X-OAAP-User": "karin", "X-OAAP-Roles": "tenant_admin,user"}):
    body = text_of(portal.integration_share_couple())
line7 = _html.unescape((re.search(r"OAAP-COUPLE1\.[A-Za-z0-9_-]+", body) or [""])[0])
tk7 = cp.decode(line7) if line7 else {}
ok("Portal: „Kopplung erzeugen“ an der Freigabe -> Ticket twin-share mit Zwilling, ohne Browser-Link",
   tk7.get("kind") == "twin-share" and tk7.get("user") == "client:muster"
   and tk7.get("twin") == "https://kunde.node.example/twin/v1" and "links" not in tk7
   and "Eingehende Freigaben" in body and "Kunde Muster" in body, (tk7, body[:300]))
ok("Stufe 3: das Ticket nennt das personenbezogene Feld mit Grund (durch identity hindurch)",
   tk7.get("share", {}).get("personal") == {"contact": "Ansprechpartner des Kunden, Vertrag §3"}
   and "Ansprechpartner des Kunden" in _html.unescape(body), tk7.get("share"))
ok("Stufe 3: identity behält ein altes personal: false",
   ident._share_summary({"personal": False})["personal"] is False
   and ident._share_summary({"personal": {"a": "b" * 300}})["personal"]["a"] == "b" * 200)
ENQ = []
_real_enqueue = portal.management_api.enqueue
portal.management_api.enqueue = lambda *a_, **k_: ENQ.append(a_) or "0" * 32
with portal.app.test_request_context("/zugaenge/integration/neu", method="POST", data={
        "kind": "share", "label": "muster2", "reads": "t.kunde.Knoten",
        "share_root": "urn:oaap:obj:1", "share_relations": "hasPart",
        "share_personal": "contact = Ansprechpartner des Kunden\r\n\r\nmobile = Rückruf bei Störung"},
        headers={"X-OAAP-User": "karin", "X-OAAP-Roles": "tenant_admin,user",
                 "Origin": "https://kunde.node.example", "Host": "kunde.node.example"}):
    portal._same_origin = lambda: True
    portal.integration_new()
portal.management_api.enqueue = _real_enqueue
ok("Stufe 3: das Formular gibt die Felder mit Grund als key=reason;… an den Auftrag",
   ENQ and ENQ[-1][3].get("share_personal")
   == "contact = Ansprechpartner des Kunden;mobile = Rückruf bei Störung", ENQ[-1:] )
KEPT = {}


def twin_post(url, json=None, headers=None, timeout=None, **_kw):
    KEPT.update(json or {}, url=url)
    return Resp(201, {"ok": True, "incoming": {"label": (json or {}).get("label")}})


def couple_post(url, json=None, timeout=None, verify=True, allow_redirects=False, **_kw):
    r = redeem((json or {}).get("code", ""))
    return Resp(r.status_code, r.get_json(silent=True))


portal.TWIN_INTERNAL.post = twin_post
portal.requests.post = couple_post
portal._place_url = lambda label, path="": "https://partner.example" + path
with portal.app.test_request_context("/zugaenge/integration/eingehend", method="POST",
                                     data={"label": "muster", "ticket": line7},
                                     headers={"X-OAAP-User": "anna", "X-OAAP-Roles": "tenant_admin,user"}):
    r = portal.integration_incoming_add()
loc = unquote(r.headers.get("Location", ""))
ok("Portal des Partners: einlösen, den Schlüssel an den eigenen Zwilling, niemandem zeigen",
   r.status_code == 302 and "eingelöst" in loc and KEPT.get("key", "").startswith("oaapk_")
   and KEPT["key"] not in loc and KEPT.get("label") == "muster"
   and KEPT.get("address") == "https://kunde.node.example"
   and KEPT.get("bell_base") == f"https://partner.example/twin/v1/inbound/share/{KUNDE}"
   and KEPT.get("summary", {}).get("root_title") == "Kunde Muster", (loc, {k: v for k, v in KEPT.items() if k != "key"}))
with portal.app.test_request_context("/zugaenge/integration/eingehend", method="POST",
                                     data={"label": "zwei", "ticket": line7},
                                     headers={"X-OAAP-User": "anna", "X-OAAP-Roles": "tenant_admin,user"}):
    r = portal.integration_incoming_add()
ok("... dasselbe Ticket ein zweites Mal: der Satz des Anbieters", "abgelaufen oder schon eingelöst"
   in unquote(r.headers.get("Location", "")), r.headers.get("Location"))
with portal.app.test_request_context("/zugaenge/integration/eingehend", method="POST",
                                     data={"label": "drei", "ticket": line_},
                                     headers={"X-OAAP-User": "anna", "X-OAAP-Roles": "tenant_admin,user"}):
    r = portal.integration_incoming_add()
ok("... das Ticket eines Plattformschlüssels: kein Ticket einer Freigabe",
   "kein Ticket einer Freigabe" in unquote(r.headers.get("Location", "")))
INCOMING.append({"id": 1, "label": "muster", "address": "https://kunde.node.example",
                 "principal": "client:muster", "summary": {"root_title": "Kunde Muster",
                                                           "types": ["t.kunde.Knoten"]},
                 "state": "refused", "objects": 7, "left_count": 2, "read_at": "2026-12-06T10:00:00Z",
                 "last_error": "Der Anbieter lehnt das Lesen ab (HTTP 401)", "bell": True,
                 "ended_at": "2026-12-06T10:00:00Z",
                 "personal": {"contact": "Ansprechpartner des Kunden, Vertrag §3"}})
ih = tpl("INTEGRATION_BODY").render(label="kunde", clients=[], hooks=[], shares=SHARES,
                                     incoming=INCOMING, receivers=[], job=None,
                                     windows=cp.WINDOW_CHOICES, error=None, msg=None)
ok("Seite Integration: Freigabe mit „Kopplung erzeugen“, eingehende mit Zustand und „erneut lesen“",
   "/zugaenge/integration/freigabe-koppeln" in ih and "Eingehende Freigaben" in ih
   and "Freigabe beendet am 2026-12-06" in ih and "2 ausgetreten" in ih and "erneut lesen" in ih
   and "oaapk_" not in ih, ih[ih.find("Eingehende"):][:600])
ok("Stufe 3: Seite Integration nennt Felder mit Grund (Freigabe und eingehende)",
   ih.count("<code>contact</code> (Ansprechpartner des Kunden") == 2,
   ih.count("<code>contact</code> (Ansprechpartner des Kunden"))
ob_html = tpl("TWIN_OBJECT_BODY").render(obj={"type": "t.kunde.MusterKnoten", "title": "Kunde Muster",
    "groups": {}, "merged_aliases": [], "replica": {"share": "muster", "address": "https://kunde.node.example",
    "personal": {"contact": "Ansprechpartner des Kunden"}, "ended_at": "2026-12-06T10:00:00Z"}},
    type_title="Knoten", bare_id="1", at=None, error=None, msg=None)
ok("Stufe 3: Objektseite einer Kopie: Freigabe, beendet mit Datum, Feld mit Grund",
   "Freigabe beendet am" in ob_html and "2026-12-06" in ob_html
   and "Ansprechpartner des Kunden" in ob_html, ob_html[:500])
ok("Löschen: der Knopf auf der Objektseite nur mit can_erase",
   "/loeschen" in tpl("TWIN_OBJECT_BODY").render(obj={"type": "K", "title": "x", "groups": {}},
                                                 bare_id="1", can_erase=True)
   and "/loeschen" not in tpl("TWIN_OBJECT_BODY").render(obj={"type": "K", "title": "x",
                                                              "groups": {}}, bare_id="1"))
PV = {"title": "Erika Beispiel", "type": "Kunde", "rows": {"attributes": 3, "groups": 1},
      "series": 1, "merged": 1, "pointing": 2, "shares": ["client:muster"], "allowed": True}
eh = tpl("TWIN_ERASE_BODY").render(pv=PV, bare_id="1", backup_until="09.12.2026",
                                   rows_labels=[("groups", "Gruppen"), ("attributes", "Werte samt Geschichte")])
ok("Löschen: Vorschau mit Zählung, Freigabe, Sicherungsdatum, Titel tippen, Grund, Hülle",
   "Werte samt Geschichte" in eh and "client:muster" in eh and "09.12.2026" in eh
   and 'name="confirm"' in eh and 'name="reason"' in eh and 'name="whole"' in eh
   and "2 Beziehung(en)" in eh, eh[:600])
eh3 = tpl("TWIN_ERASE_BODY").render(pv=dict(PV, shares_live=[], shares_ended=["client:alt"]),
                                    bare_id="1", rows_labels=[])
ok("Löschen: eine beendete Freigabe -- ihr Partner erfährt es nicht, keine laufende genannt",
   "client:alt" in eh3 and "erfahren von der Löschung nichts" in eh3
   and "laufenden Freigabe" not in eh3, eh3[:600])
eh4 = tpl("TWIN_ERASE_BODY").render(pv=dict(PV, shares_live=[], shares_ended=["client:alt", "client:zu"],
                                             shares_noted=["client:alt"]), bare_id="1", rows_labels=[])
ok("Löschen (RFC-0145 §13): beendete Freigabe mit offenem Weg bekommt die Löschnachricht, "
   "eine mit geschlossenem Weg erfährt nichts",
   "Löschnachricht an ihre Klingel" in eh4 and "client:alt" in eh4.split("Löschnachricht")[0]
   and "der Weg zu ihnen ist geschlossen" in eh4
   and "client:zu" in eh4.split("der Weg zu ihnen")[0].split("Löschnachricht")[-1], eh4[:900])
eh2 = tpl("TWIN_ERASE_BODY").render(pv=dict(PV, allowed=False, why="erasing is a tenant_admin action"),
                                    bare_id="1", rows_labels=[])
ok("Löschen: nicht erlaubt -> der Satz, kein Formular",
   "tenant_admin action" in eh2 and 'name="confirm"' not in eh2, eh2[:400])
th = tpl("TWIN_ERASURES_BODY").render(rows=[{"at": "2026-12-06T18:00:00Z", "by": "jo", "type": "Kunde",
                                             "objects": 2, "rows": 17, "series": 1, "whole": False,
                                             "reason": "Auskunft und Löschung"}], msg=None, error=None)
ok("Löschen: die Spur mit Typ, Zahlen, Grund", "Kunde" in th and "17" in th
   and "Auskunft und Löschung" in th and "bleibt" in th, th[:400])
th2 = tpl("TWIN_ERASURES_BODY").render(rows=[], msg=None, error=None, notes=[
    {"event": 9, "share": "client:alt", "state": "sent", "word": "Kopie beim Partner gelöscht",
     "since": "2026-12-06T18:00:00Z", "sent_at": "2026-12-06T18:00:09Z", "erased": 1,
     "failures": 0, "last_error": None},
    {"event": 9, "share": "client:lauf", "state": "feed", "word": "über den Strom",
     "since": "2026-12-06T18:00:00Z", "sent_at": None, "erased": 0, "failures": 0,
     "last_error": None}],
    paths=[{"hook": 7, "share": "client:alt", "live": False, "ended_at": "2026-12-01T00:00:00Z",
            "closed_at": None, "closed_why": None, "notes": 1},
           {"hook": 8, "share": "client:zu", "live": False, "ended_at": "2026-11-01T00:00:00Z",
            "closed_at": "2026-12-02T00:00:00Z", "closed_why": "geschlossen von tenant:jo", "notes": 0},
           {"hook": 9, "share": "client:lauf", "live": True, "ended_at": None, "closed_at": None,
            "closed_why": None, "notes": 1}])
ok("Löschungen (§13): Nachrichten an beendete Freigaben mit Stand, nicht die über den Strom",
   "Löschnachrichten an beendete Freigaben" in th2 and "Kopie beim Partner gelöscht" in th2
   and "über den Strom" not in th2, th2[:900])
ok("Löschungen (§13): Wege zu beendeten Freigaben, offen mit Knopf und Name zum Tippen, "
   "geschlossen mit Grund, laufende nicht",
   "/zwilling/loeschungen/weg/7/schliessen" in th2 and 'placeholder="alt"' in th2
   and "/weg/8/schliessen" not in th2 and "geschlossen von tenant:jo" in th2
   and "client:lauf" not in th2.split("Wege zu beendeten")[1], th2[th2.find("Wege"):][:700])

print("=== RFC-0145 §14.2: eine App legt eine Freigabe an (identity) ===")
_probe = cp.probe_trust
cp.probe_trust = lambda *a, **k: {}
APPSUM = {"root": "urn:oaap:obj:2", "root_title": "Kunde Zwei", "relations": ["^stockPartOf"],
          "types": ["StockNode"], "groups": ["bestand.node"],
          "personal": {"stockEmail": "Ansprechpartner des Kunden, für Rückfragen"},
          "link": "https://kunde-bestand.node.example/konto?id=a1", "by": "kunde-x"}


def app_share(inst="kunde-x", principal="client:app-kunde-x-0a0b0c"):
    r = cl.post("/internal/app-shares", headers=H, json={
        "instance": inst, "principal": principal, "share": APPSUM, "label": "Freigabe Kunde Zwei"})
    return r.status_code, (r.get_json() or {})


st, j = app_share()
ok("Schalter aus: identity stellt kein Ticket aus (D14)",
   st == 403 and "Freigaben anlegen" in j.get("error", ""), (st, j))
m.tenant_app_shares_apply(KUNDE, True, who="karin")
st, j = app_share(principal="client:app-andere-0a0b0c")
ok("eine App koppelt nur ihre eigenen Freigaben", st == 400, (st, j))
st, j = app_share(inst="gibts-nicht", principal="client:app-gibts-nicht-0a0b0c")
ok("eine Instanz, die es nicht gibt: 403", st == 403, (st, j))
st, j = app_share()
tk = cp.decode(j.get("ticket", "")) if j.get("ticket") else {}
ok("Schalter an: 201, ein Ticket der Art twin-share mit Rückweg und persönlichen Feldern samt Grund",
   st == 201 and tk.get("kind") == "twin-share" and tk.get("user") == "client:app-kunde-x-0a0b0c"
   and tk.get("share", {}).get("link") == APPSUM["link"]
   and tk.get("share", {}).get("personal", {}).get("stockEmail", "").startswith("Ansprechpartner")
   and tk.get("share", {}).get("by") == "kunde-x", (st, j, tk))
u = ident.find_user(ident.load_users(), "client:app-kunde-x-0a0b0c") or {}
ok("... der Prinzipal der Freigabe ist eine Maschine im Mandanten der Instanz, nur user",
   u.get("kind") == "machine" and u.get("tenant") == KUNDE and u.get("roles") == ["user"], u)
m.tenant_app_shares_apply(KUNDE, False, who="karin")
ok("Schalter wieder aus: das offene Ticket löst nicht ein (beim Einlösen neu gefragt)",
   redeem(tk.get("code", "")).status_code == 410)
m.tenant_app_shares_apply(KUNDE, True, who="karin")
st, j = app_share()
tk2 = cp.decode(j.get("ticket", "")) if j.get("ticket") else {}
res = redeem(tk2.get("code", ""))
a7 = res.get_json() or {}
ok("Schalter an: einlösen gibt den Schlüssel des Clients, begrenzt auf den Zwilling",
   res.status_code == 200 and a7.get("principal") == "client:app-kunde-x-0a0b0c"
   and a7.get("instance") == "oaap.twin" and a7.get("share", {}).get("link") == APPSUM["link"], a7)
r = cl.post("/internal/app-shares/end", headers=H, json={"principal": "client:app-kunde-x-0a0b0c",
                                                          "by": "instance:kunde-x"})
ok("beenden: jeder Schlüssel widerrufen, der Prinzipal deaktiviert",
   r.status_code == 200 and all(k.get("revoked") for k in keys_of("client:app-kunde-x-0a0b0c"))
   and ident.find_user(ident.load_users(), "client:app-kunde-x-0a0b0c")["active"] is False,
   r.get_json())
st, j = app_share()
ok("nach dem Ende: kein neues Ticket für denselben Prinzipal", st == 403, (st, j))
ok("Protokoll: tenant.app-shares und app_share.end im Mandanten",
   log(KUNDE, "tenant.app-shares") and log(KUNDE, "app_share.end"))
cp.probe_trust = _probe
ih = tpl("INTEGRATION_BODY").render(
    label="kunde", clients=[], hooks=[], incoming=[], receivers=[], job=None,
    windows=cp.WINDOW_CHOICES, error=None, msg=None, app_shares=True,
    shares=[dict(SHARES[0], client="client:app-kunde-x-0a0b0c", by="kunde-x", ref="a1")])
ok("Seite Integration: Schalter „Apps dürfen Freigaben anlegen: ja“, App-Freigabe mit Herkunft und "
   "„Freigabe beenden“ statt Kopplung",
   "Apps dürfen Freigaben anlegen:</strong> ja" in ih and "angelegt von <strong>kunde-x" in ih
   and "/zugaenge/integration/app-freigabe-beenden" in ih
   and "/zugaenge/integration/freigabe-koppeln" not in ih, ih[ih.find("Freigaben für"):][:1500])

print("")
print("=== der Schlüssel eines Clients des Zwillings (RFC-0147 Stufe 2, twin-client) ===")
_probe2 = cp.probe_trust
cp.probe_trust = lambda *a, **k: {}
with ident.users_rw() as us:
    us.append(user("client:viewer", ["user"], KUNDE, "machine"))
    ident.save_users(us)


def make_client(principal="client:viewer", instance="oaap.twin", roles=("user",)):
    code, link = cp.new_code(), cp.new_link()
    r = cl.post("/internal/couplings", headers=H, json={
        "actor": "karin", "principal": principal, "roles": list(roles), "instance": instance,
        "label": "Integration viewer", "days": "90", "window": "1440", "kind": "twin-client",
        "code_hash": cp.digest(code), "link_hash": cp.digest(link)})
    return r.status_code, (r.get_json() or {}), code, link


ok("Kopplungsarten: twin-client bekannt, ein Schlüssel des Zwillings",
   "twin-client" in cp.KINDS and "twin-client" in cp.KEY_KINDS and "twin-client" in cp.TWIN_KINDS)
st, j, code8, link8 = make_client()
c8 = j.get("coupling") or {}
ok("201: eine Kopplung der Art twin-client, noch kein Schlüssel",
   st == 201 and c8.get("kind") == "twin-client" and not keys_of("client:viewer"), j)
for args, why in ((dict(principal="m-lager", instance=""), "ein Prinzipal, der kein Client ist"),
                  (dict(instance=""), "ohne Begrenzung auf den Zwilling"),
                  (dict(roles=("user", "keyuser")), "mit einer Rolle mehr")):
    st_, j_, _c, _l = make_client(**args)
    ok(f"twin-client {why}: 400", st_ == 400 and "Client" in j_.get("error", ""), (st_, j_))
g = cl.get(f"/couple-door/{link8}", headers={"X-OAAP-Couple-Tenant": KUNDE})
gt = g.get_data(as_text=True)
ok("der Browser-Link: ein Knopf, der Schlüssel des Clients für den Zwilling über REST und MCP",
   g.status_code == 200 and "Integrations-Clients" in gt and "REST und MCP" in gt
   and "oaapk_" not in gt, gt[:400])
p = cl.post(f"/couple-door/{link8}", headers={"X-OAAP-Couple-Tenant": KUNDE})
pt = p.get_data(as_text=True)
ok("der Klick: Schlüssel einmal, mit den Adressen für REST, OpenAPI und MCP",
   p.status_code == 200 and "oaapk_" in pt and "https://kunde.node.example/twin/v1/mcp" in pt
   and "/twin/v1/openapi.json" in pt and "OAAP_TWIN_KEY" in pt
   and [k["instance"] for k in keys_of("client:viewer")] == ["oaap.twin"], pt[:600])
st, j, code9, _l9 = make_client()
res = redeem(code9)
a9 = res.get_json() or {}
ok("einlösen mit dem Code: JSON mit Schlüssel, Zwilling, OpenAPI und MCP",
   res.status_code == 200 and a9.get("kind") == "twin-client"
   and a9.get("twin") == "https://kunde.node.example/twin/v1"
   and a9.get("openapi") == "https://kunde.node.example/twin/v1/openapi.json"
   and a9.get("mcp") == "https://kunde.node.example/twin/v1/mcp" and "share" not in a9, a9)
ok("... ein zweites Mal: 410", redeem(code9).status_code == 410)
tkc = cp.client_ticket({"address": "https://kunde.node.example", "principal": "client:viewer",
                        "redeem": "https://kunde.node.example/platform/couple/redeem",
                        "browser": "https://kunde.node.example/platform/couple/"}, "c1_x", "L")
ok("das Ticket nennt beide Wege der Tür und den Browser-Link",
   tkc["kind"] == "twin-client" and tkc["mcp"].endswith("/twin/v1/mcp")
   and tkc["openapi"].endswith("/twin/v1/openapi.json")
   and tkc["links"]["browser"].endswith("/platform/couple/L"))
# the portal: Koppeln is the default, „Schlüssel sofort zeigen“ stays
portal._integration_clients = lambda tid: [{"label": "viewer", "reads": ["t.kunde.Knoten"],
                                            "writes": [], "rate": 120}]
with portal.app.test_request_context("/zugaenge/integration/viewer/schluessel", method="POST",
                                     data={"days": "30", "window": "60", "how": "couple"},
                                     headers={"X-OAAP-User": "karin",
                                              "X-OAAP-Roles": "tenant_admin,user"}):
    portal._same_origin = lambda: True
    body = text_of(portal.integration_key("viewer"))
line8 = _html.unescape((re.search(r"OAAP-COUPLE1\.[A-Za-z0-9_-]+", body) or [""])[0])
tk8 = cp.decode(line8) if line8 else {}
ok("Portal: „Koppeln“ am Client -> Ticket twin-client mit REST, MCP und Browser-Link",
   tk8.get("kind") == "twin-client" and tk8.get("user") == "client:viewer"
   and tk8.get("mcp") == "https://kunde.node.example/twin/v1/mcp" and tk8.get("links", {}).get("browser")
   and tk8.get("key_days") == 30 and "oaapk_" not in body, (tk8, body[:300]))
ok("... die Seite Kopplungen nennt sie „Client des Zwillings“ mit Zurückziehen",
   "Client des Zwillings" in tpl("COUPLINGS_BODY").render(
       v=gv.coupling_view(listed("karin")["couplings"], KUNDE), label="kunde", q="", msg=None,
       error=None))
ih2 = tpl("INTEGRATION_BODY").render(
    label="kunde", clients=[{"label": "viewer", "reads": ["t.kunde.Knoten"], "writes": [],
                             "client_keys": [], "rate": 120,
                             "usage": {"total": 9, "limited": 4, "faces": {
                                 "rest": {"calls": 5, "refused": 4},
                                 "mcp": {"calls": 4, "refused": 0}}}}],
    hooks=[], incoming=[], receivers=[], job=None, windows=cp.WINDOW_CHOICES, error=None,
    msg=None, app_shares=False, shares=[])
ok("Seite Integration: Koppeln, Schlüssel sofort zeigen, Grenze je Minute mit Zähler",
   'value="couple"' in ih2 and 'value="show"' in ih2 and "/zugaenge/integration/viewer/grenze" in ih2
   and 'name="rate" value="120"' in ih2 and "4 × an der Grenze" in ih2, ih2[ih2.find("<h2>Clients"):][:2000])
ENQ2 = []
portal.management_api.enqueue = lambda *a_, **k_: ENQ2.append(a_) or "0" * 32
with portal.app.test_request_context("/zugaenge/integration/viewer/grenze", method="POST",
                                     data={"rate": "30"}, headers={"X-OAAP-User": "karin",
                                                                   "X-OAAP-Roles": "tenant_admin,user"}):
    portal.integration_rate("viewer")
portal.management_api.enqueue = _real_enqueue
ok("„Setzen“ gibt die Grenze als Auftrag twin-client-rate weiter",
   ENQ2 and ENQ2[-1][2] == "twin-client-rate" and ENQ2[-1][3] == {
       "tenant": "kunde", "label": "viewer", "rate": "30"}, ENQ2)
# the host keeps the limit in the client's record
_saved = {}
m.load_twin_clients = lambda: {"viewer": {"tenant": KUNDE, "reads": ["t.kunde.Knoten"]}} \
    if not _saved else _saved["c"]
m.save_twin_clients = lambda c: _saved.update(c=c)
okr, msgr = m.twin_client_rate("viewer", KUNDE, "30", who="karin")
ok("appctl: die Grenze steht im Eintrag des Clients, mit Protokoll",
   okr and _saved["c"]["viewer"].get("rate") == 30 and "30 Aufrufe" in msgr
   and log(KUNDE, "twin.client.rate"), (okr, msgr, _saved))
okr2, _m2 = m.twin_client_rate("viewer", KUNDE, "120", who="karin")
ok("... der Standard wieder: das Feld fällt weg", okr2 and "rate" not in _saved["c"]["viewer"])
ok("... 0, 7000 und fremder Mandant: abgewiesen",
   not m.twin_client_rate("viewer", KUNDE, "0")[0] and not m.twin_client_rate("viewer", KUNDE, "7000")[0]
   and not m.twin_client_rate("viewer", ANDERE, "30")[0])
cp.probe_trust = _probe2

print("")
print("ALL PASS" if not fails else f"{fails} FAILURES")
sys.exit(1 if fails else 0)
