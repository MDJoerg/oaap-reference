#!/usr/bin/env python3
"""Rechte für Teams (RFC-0131 §12, oaap.core.authorization 0.6).

Ein Team hat im Realm die Gruppe /Teams/<kurzname> (D8). Ein
Berechtigungspaket an diese Gruppe zu hängen ging schon seit 0.2 -- nur
kannte niemand die Teams. Jetzt:

    - `team_rights` (rein): die Teams des Mandanten mit dem, was ihre Gruppe
      gibt; nur eigene Abbildungen und Pakete, der Pfad wie eine Abbildung
      ihn speichert (`Teams/x`);
    - Identity `GET /internal/authz/teams` und an der Verwaltungs-Tür `teams`:
      nur der eigene Mandant (tenant_admin), ein server_admin nennt ihn, ein
      normaler Benutzer bekommt 403; tenants.json bleibt unberührt;
    - der Knoten nennt der Seite die Apps mit offener Verwaltungs-Tür
      (`rights_apps`): nur Produktion des Mandanten, mit Adresse;
    - die Seite „Organisation“ zeigt je Team die Pakete und den Link
      „Paket zuordnen“; ohne Antwort von Identity „nicht lesbar“.

Aufruf: python3 test/test_team_rights.py
"""
import importlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
SERVICES = os.path.join(PLATFORM, "services")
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
    sys.exit(0)

sys.path.insert(0, SERVICES)
import authorization as authz  # noqa: E402

print("=== team_rights (rein) ===")
ST = {"collections": {"c1": {"name": "Paket Lesen", "tenant": "t-a"},
                      "c2": {"name": "Paket Schreiben", "tenant": "t-a"},
                      "c3": {"name": "Paket ohne eigene Abbildung", "tenant": "t-a"},
                      "cx": {"name": "Fremdes Paket", "tenant": "t-b"}},
      "mappings": {"m1": {"tenant": "t-a", "group": "Teams/vertrieb", "collection": "c2"},
                   "m2": {"tenant": "t-a", "group": "Teams/vertrieb", "collection": "c1"},
                   "m3": {"tenant": "t-b", "group": "Teams/vertrieb", "collection": "cx"},
                   "m4": {"tenant": "t-a", "group": "Verein/Trainer", "collection": "c1"},
                   # verdorben (darf es nie geben, add_mapping prüft): je eine Abbildung,
                   # die über die Grenze zeigt -- jede Prüfung muss allein halten
                   "m5": {"tenant": "t-a", "group": "Teams/vertrieb", "collection": "cx"},
                   "m6": {"tenant": "t-b", "group": "Teams/vertrieb", "collection": "c3"}}}
ORG = {"teams": [{"slug": "vertrieb", "title": "Vertrieb",
                  "group": {"path": "/Teams/vertrieb", "state": "made"}},
                 {"slug": "lager", "title": "Lager"},
                 {"title": "kaputt"}, "auch kaputt"]}
tr = authz.team_rights(ST, "t-a", ORG)
ok("zwei Teams, kaputte Einträge übergangen", [t["slug"] for t in tr] == ["vertrieb", "lager"], tr)
ok("Vertrieb gibt beide eigenen Pakete, sortiert, kein fremdes",
   tr[0]["collections"] == ["Paket Lesen", "Paket Schreiben"], tr[0])
ok("Pfad wie in einer Abbildung (ohne führenden Schrägstrich)", tr[0]["group"] == "Teams/vertrieb")
ok("Team ohne Gruppensatz: Pfad aus dem Kurznamen, Zustand none, nichts gegeben",
   tr[1] == {"slug": "lager", "title": "Lager", "group": "Teams/lager",
             "group_state": "none", "collections": []}, tr[1])
ok("anderer Mandant sieht nur sein Paket, auch über verdorbene Abbildungen",
   authz.team_rights(ST, "t-b", ORG)[0]["collections"] == ["Fremdes Paket"],
   authz.team_rights(ST, "t-b", ORG))
ok("ohne org: leer", authz.team_rights(ST, "t-a", None) == [])

print("\n=== Identity ===")
DATA = tempfile.mkdtemp(prefix="oaap-team-rights-")
os.environ["SESSION_SECRET"] = "test-session-secret"
os.environ["SETUP_TOKEN"] = "test-setup-token"
os.environ["INTERNAL_API_KEY"] = "test-internal-key"
os.environ["OAAP_IDENTITY_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(SERVICES, "identity"))
sys.modules.pop("app", None)
m = importlib.reload(importlib.import_module("app"))
m.USERS_FILE = os.path.join(DATA, "users.json")
m.KEYS_FILE = os.path.join(DATA, "api-keys.json")
m.THROTTLE_FILE = os.path.join(DATA, "login-throttle.json")
m.AUDIT_LOG = os.path.join(DATA, "audit.jsonl")
m.TENANTS_FILE = os.path.join(DATA, "tenants.json")
m.AUTHZ_FILE = os.path.join(DATA, "authorization.json")
m.AUTHZ_LOCK_FILE = os.path.join(DATA, "authorization.lock")
with open(m.TENANTS_FILE, "w", encoding="utf-8") as f:
    json.dump({"tenants": {
        "t-default": {"label": "default"},
        "t-a": {"label": "pxx", "org": {"teams": [
            {"slug": "vertrieb", "title": "Vertrieb",
             "group": {"path": "/Teams/vertrieb", "state": "made"}}]}},
        "t-b": {"label": "sgl", "org": {"teams": [
            {"slug": "geheim", "title": "Geheimprojekt",
             "group": {"path": "/Teams/geheim", "state": "made"}}]}}}}, f)
TENANTS_BEFORE = open(m.TENANTS_FILE, "rb").read()


def user(uid, name, roles, tenant, kind="human"):
    return {"id": uid, "username": name, "display_name": name, "password_hash": "x",
            "kind": kind, "roles": roles, "groups": [], "tenant": tenant, "active": True,
            "session_epoch": 0}


with open(m.USERS_FILE, "w", encoding="utf-8") as f:
    json.dump([user("u-op", "joerg", ["server_admin", "admin", "user"], "t-default"),
               user("u-chef", "chef", ["tenant_admin", "user"], "t-a"),
               user("u-ben", "ben", ["user"], "t-a"),
               user("u-inst", "instance:rr", ["user"], "t-a", "machine")], f)

c = m.app.test_client()
H = {"X-OAAP-Internal-Key": "test-internal-key"}
r = c.post("/internal/authz/register", headers=H, json={
    "app": "vereinsportal", "version": "0.1.0", "declaration": {
        "objects": [{"key": "news", "title": "News", "activities": ["read"]}],
        "role_templates": [{"key": "leser", "title": "Leser",
                            "grants": [{"object": "news", "activities": ["read"]}]}]}})
assert r.status_code == 200, r.get_json()
with m.authz_rw() as st:
    st["instances"]["vp"] = {"app": "vereinsportal", "tenant": "t-a"}
    st["instances"]["rr"] = {"app": "rollen-rechte", "tenant": "t-a", "administer": True}
    m.save_authz(st)
r = c.post("/internal/authz/roles", headers=H, json={
    "actor": "chef", "app": "vereinsportal", "template": "leser", "name": "Leser"})
rid = (r.get_json() or {}).get("role", {}).get("id")
r = c.post("/internal/authz/collections", headers=H, json={
    "actor": "chef", "name": "Paket Leser", "roles": [rid]})
cid = (r.get_json() or {}).get("collection", {}).get("id")
r = c.post("/internal/authz/mappings", headers=H, json={
    "actor": "chef", "group": "/Teams/vertrieb", "collection": cid})
ok("Abbildung an die Team-Gruppe (gab es schon)", r.status_code == 201, r.get_json())

r = c.get("/internal/authz/teams?actor=chef", headers=H)
j = r.get_json() or {}
ok("tenant_admin: sein Team mit dem Paket",
   r.status_code == 200 and j.get("teams") == [{
       "slug": "vertrieb", "title": "Vertrieb", "group": "Teams/vertrieb",
       "group_state": "made", "collections": ["Paket Leser"]}], j)
ok("... und kein Team eines anderen Mandanten", "Geheimprojekt" not in r.get_data(as_text=True))
r = c.get("/internal/authz/teams?actor=chef&tenant=t-b", headers=H)
ok("tenant_admin kann keinen anderen Mandanten nennen",
   "Geheimprojekt" not in r.get_data(as_text=True), r.get_json())
r = c.get("/internal/authz/teams?actor=ben", headers=H)
ok("normaler Benutzer: 403", r.status_code == 403, r.status_code)
r = c.get("/internal/authz/teams?actor=joerg", headers=H)
ok("server_admin ohne Mandant: 400", r.status_code == 400, r.get_json())
r = c.get("/internal/authz/teams?actor=joerg&tenant=sgl", headers=H)
ok("server_admin mit Mandant: dessen Teams",
   r.status_code == 200 and [t["slug"] for t in r.get_json()["teams"]] == ["geheim"], r.get_json())
r = c.get("/internal/authz/teams?actor=chef")
ok("ohne internen Schlüssel: nichts", r.status_code in (401, 403), r.status_code)

users = m.load_users()
_r, KEY = m.issue_key(users, "instance:rr", ["user"], "oaap.authz.admin", "admin", 90, "root")
r = c.get("/authz/admin/teams?on_behalf_of=u-chef", headers={"Authorization": "Bearer " + KEY})
ok("Verwaltungs-Tür: teams für den tenant_admin",
   r.status_code == 200 and r.get_json()["teams"][0]["collections"] == ["Paket Leser"],
   (r.status_code, r.get_json()))
r = c.get("/authz/admin/teams?on_behalf_of=u-ben", headers={"Authorization": "Bearer " + KEY})
ok("... für einen normalen Benutzer: 403", r.status_code == 403, r.status_code)
r = c.post("/authz/admin/teams", headers={"Authorization": "Bearer " + KEY},
           json={"on_behalf_of": "u-chef"})
ok("... nur lesen: POST teams gibt es nicht", r.status_code == 404, r.status_code)
ok("tenants.json unverändert", open(m.TENANTS_FILE, "rb").read() == TENANTS_BEFORE)

print("\n=== Knoten: Apps mit offener Verwaltungs-Tür ===")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-team-rights-node-")
sys.path.insert(0, PLATFORM)
import appctl as a  # noqa: E402

REG = {"instances": {
    "pxx-rr": {"tenant": "t-a", "channel": "production", "address": "rechte.pxx.node.test"},
    "pxx-rr-test": {"tenant": "t-a", "channel": "test", "address": "rechte-t.pxx.node.test"},
    "pxx-vp": {"tenant": "t-a", "channel": "production", "address": "vp.pxx.node.test"},
    "pxx-rr-noaddr": {"tenant": "t-a", "channel": "production"},
    "sgl-rr": {"tenant": "t-b", "channel": "production", "address": "rechte.sgl.node.test"}}}
a.load_registry = lambda: REG
a._authz_admin_open = lambda k: k in ("pxx-rr", "pxx-rr-test", "pxx-rr-noaddr", "sgl-rr")
a.instance_tenant_ref = lambda i: i.get("tenant")
a.is_rehearsal = lambda i: False
AUTO = {"pxx-rr-noaddr": ["rr2.pxx.node.test"]}
a.instance_auto_hosts = lambda k, i, ext_host=None: AUTO.get(k, [])
apps = a.org_rights_apps("t-a")
ok("nur Produktion des Mandanten mit offener Tür; eigene Adresse, sonst die automatische",
   [x["url"] for x in apps] == ["https://rechte.pxx.node.test/", "https://rr2.pxx.node.test/"],
   apps)
AUTO.clear()
ok("ohne jede Adresse: nicht verlinkt",
   [x["url"] for x in a.org_rights_apps("t-a")] == ["https://rechte.pxx.node.test/"])
src = open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read()
ok("die Ansicht trägt rights_apps", '"rights_apps": org_rights_apps(tid)' in src)

print("\n=== Portal: Seite „Organisation“ ===")
sys.path.insert(0, os.path.join(SERVICES, "portal"))
sys.modules.pop("app", None)
portal = importlib.import_module("app")
TEN = {"t-a": {"label": "pxx", "org": {"company": {"owner": "anna"}, "teams": [
    {"slug": "vertrieb", "title": "Vertrieb", "owner": "bert",
     "group": {"path": "/Teams/vertrieb", "state": "made", "owner": "made"}},
    {"slug": "lager", "title": "Lager", "owner": "carla",
     "group": {"path": "/Teams/lager", "state": "made", "owner": "made"}}]}}}
portal.load_tenants = lambda: TEN
portal._tenant_org_target = lambda: ("t-a", "tenant_admin", None)
PART = {"read": "2026-12-05T10:00:00", "systems": {},
        "rights_apps": [{"name": "rechte", "url": "https://rechte.pxx.node.test/"},
                        {"name": "falsch", "url": "javascript:alert(1)//"}]}
portal._org_view_part = lambda tid: PART
ASKED = []


class Resp:
    def __init__(self, code, body):
        self.status_code, self._b = code, body

    def json(self):
        return self._b


ANSWER = {"r": Resp(200, {"teams": [{"slug": "vertrieb", "collections": ["Paket Leser"]},
                                    {"slug": "lager", "collections": []}]})}


def fake_get(url, params=None, timeout=None):
    if not url.endswith("/internal/authz/teams"):
        return Resp(200, {"users": []})     # der Rahmen der Seite fragt nach Konten
    ASKED.append((url, dict(params or {})))
    if isinstance(ANSWER["r"], Exception):
        raise ANSWER["r"]
    return ANSWER["r"]


portal.INTERNAL.get = fake_get


def text_of(resp):
    resp = resp[0] if isinstance(resp, tuple) else resp
    return resp if isinstance(resp, str) else resp.get_data(as_text=True)
with portal.app.test_request_context("/tenant/org", headers={"X-OAAP-User": "chef"}):
    body = portal.tenant_org_page()
    body = text_of(body)
ok("Spalte Rechte, Vertrieb mit Paket, Lager „keine“",
   "<th>Rechte</th>" in body and "Paket Leser" in body and ">keine<" in body, body[-3000:])
ok("Link „Paket zuordnen“ mit der Gruppe des Teams",
   'href="https://rechte.pxx.node.test/mappings/new?group=Teams/vertrieb"' in body, body[-3000:])
ok("eine Adresse ohne https wird nicht verlinkt", "javascript:" not in body)
ok("Identity als die Person gefragt, ohne Mandant (tenant_admin)",
   ASKED and ASKED[-1][0].endswith("/internal/authz/teams")
   and ASKED[-1][1] == {"actor": "chef"}, ASKED)
import requests  # noqa: E402
ANSWER["r"] = requests.ConnectionError("weg")
with portal.app.test_request_context("/tenant/org", headers={"X-OAAP-User": "chef"}):
    body = portal.tenant_org_page()
    body = text_of(body)
ok("Identity antwortet nicht: „nicht lesbar“, Seite geht", "nicht lesbar" in body)
ANSWER["r"] = Resp(404, {})
portal._tenant_org_target = lambda: ("t-a", "server_admin", None)
PART["rights_apps"] = []
with portal.app.test_request_context("/tenant/org?tenant=pxx", headers={"X-OAAP-User": "joerg"}):
    body = portal.tenant_org_page()
    body = text_of(body)
ok("server_admin nennt den Mandanten; ältere Identity (404): „nicht lesbar“",
   ASKED[-1][1] == {"actor": "joerg", "tenant": "t-a"} and "nicht lesbar" in body, ASKED[-1])
ok("ohne App: Satz statt Link", "(nicht installiert)" in body and "Paket zuordnen" not in body)

print("")
print("FAILED" if fails else "OK", f"({fails} failure(s))" if fails else "")
sys.exit(1 if fails else 0)
