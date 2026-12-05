"""Company and teams of a tenant, RFC-0131 stage 1 (reference 0.1.429).

Without containers:
  1. the rules (services/teams.py): short names, the name in the product (D5),
     no foreign prefix (§7.2), the rows of the page;
  2. tenant_org_apply: a team with its realm group (D8, created not filled;
     a tenant without a way to make it still gets its team, with the reason),
     an area through the store system's setup door for the first owner (D4,
     D7), present taken as it is, refusals written to the log;
  3. the spool action `tenant-org` judges role and tenant from the actor's
     record (D3), and the portal page reaches the node only through it.

What this file cannot check: Forgejo and the realm themselves -- measured on
oaap-test (RFC-0131 §10). The connector's half has its own tests
(oaap-store/apps/forgejo/oaap/test_setup.py).

Run: python3 test/test_teams.py
"""
import copy
import inspect
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-teams-")
sys.path.insert(0, PLATFORM)
import appctl as a                                             # noqa: E402
import teams                                                   # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    if cond:
        print(f"  PASS  {label}")
    else:
        fails += 1
        print(f"  FAIL  {label} {detail}")


print("=== Regeln ===")
ok("Kurzname aus dem Titel, Umlaute, Länge mit Mandant",
   teams.propose_slug("Vertrieb & Außendienst", "pxx") == "vertrieb-aussendienst"
   and len("pxx-" + teams.propose_slug("x" * 80, "pxx")) == teams.MAX_NAME)
ok("Kurzname: gut", teams.slug_error("pxx", "vertrieb") == "" and teams.slug_error("pxx", "a1") == "")
ok("Kurzname: leer, Großbuchstaben, Rand-Bindestrich, doppelt, zu lang",
   all(teams.slug_error("pxx", s) for s in ("", "Vertrieb", "-v", "v-", "a--b", "a_b", "x" * 37))
   and teams.slug_error("pxx", "x" * 36) == "")
ok("Name im Produkt (D5)", teams.area_name("pxx") == "pxx"
   and teams.area_name("pxx", "vertrieb") == "pxx-vertrieb")
ok("kein fremdes Präfix (§7.2)",
   teams.name_error("pxx", "pxx", []) == "" and teams.name_error("pxx", "pxx-a", ["a"]) == ""
   and teams.name_error("pxx", "pxx-b", ["a"]) and teams.name_error("pxx", "pxy", ["a"])
   and teams.name_error("pxx", "abc-a", ["a"]))
ok("Owner: Realm-Person mit Mandantenpräfix wird zum Login im Produkt",
   teams.owner_login("ws375", "ws375.anna375") == "anna375"
   and teams.owner_login("ws375", "anna375") == "anna375"
   and teams.owner_login("ws375", "ws3751.x") == "ws3751.x")
ok("Gruppe im Realm /Teams/<kurzname> (D8)", teams.group_path("vertrieb") == "/Teams/vertrieb")
ok("Owner ist ein Login", teams.owner_error("anna") == "" and teams.owner_error("a b")
   and teams.owner_error(""))
ok("eigene Bereiche: ein geteiltes Produkt zeigt nie fremde",
   [i["id"] for i in teams.own_items("pxx", [{"id": "pxx"}, {"id": "pxx-a"}, {"id": "pxy"},
                                              {"id": "abc-pxx"}, "kaputt"])] == ["pxx", "pxx-a"])
org = teams.org_of({"org": {"company": {"owner": "anna", "areas": {"pxx-git": {"at": "2026-12-05T08"}}},
                            "teams": [{"slug": "b", "title": "Beta", "owner": "bert"},
                                      {"slug": "a", "title": "Alpha", "owner": "anna"}, {"x": 1}]}})
rows = teams.rows("pxx", org, [{"key": "pxx-git", "name": "git",
                                "items": [{"id": "pxx", "owners": ["anna"]}]},
                               {"key": "pxx-git2", "name": "git2", "error": "antwortet nicht"}])
ok("Zeilen: Unternehmen zuerst, Teams nach Titel, kaputte Einträge weg",
   [r["name"] for r in rows] == ["pxx", "pxx-a", "pxx-b"])
ok("Zellen: present mit Owner, absent, unknown bei Fehler",
   [c["state"] for c in rows[0]["cells"]] == ["present", "unknown"]
   and rows[0]["cells"][0]["owners"] == ["anna"] and rows[1]["cells"][0]["state"] == "absent"
   and rows[0]["cells"][0]["made_at"] == "2026-12-05")
ok("keine Mitglieder im Datensatz (D1)",
   "members" not in inspect.getsource(teams.rows) and "members" not in inspect.getsource(teams.org_of))

print("\n=== tenant_org_apply ===")
TID = "t-pxx"
store = {"tenants": {TID: {"label": "pxx", "name": "PXX GmbH"},
                     "t-other": {"label": "abc"}}}
calls = {"setup": [], "groups": [], "audit": [], "view": []}
reg = {"instances": {
    "pxx-git": {"tenant": TID, "setup": {"path": "/oaap/setup"}, "mcp_store": "forgejo", "mcp": {"path": "/oaap/mcp"},
                "channel": "production", "container": "c1", "svc_port": 8000},
    "pxx-wiki": {"tenant": TID, "channel": "production"},
    "pxx-git-test": {"tenant": TID, "setup": {"path": "/oaap/setup"}, "mcp_store": "forgejo", "mcp": {"path": "/oaap/mcp"},
                     "channel": "test"},
    "abc-git": {"tenant": "t-other", "setup": {"path": "/oaap/setup"}, "mcp_store": "forgejo", "mcp": {"path": "/oaap/mcp"},
                "channel": "production"}}}
answers = {}
group_state = {"v": ("ok", "", {"created": ["Teams/vertrieb"]})}


def fake_setup_call(key, inst, method, body=None, query="", actor="root", recipe=""):
    calls["setup"].append((key, method, query, copy.deepcopy(body), actor))
    if method == "GET" and not query:
        return {"v": 1, "kinds": ["area"]}, ""
    if method == "GET":
        return {"items": [{"id": "pxx"}, {"id": "abc-x"}]}, ""
    return answers.get("post", ({"results": [{"result": "made", "note": "Organisation angelegt"}]}, ""))


a.load_tenants = lambda: copy.deepcopy(store["tenants"])
a.save_tenants = lambda t: store.__setitem__("tenants", copy.deepcopy(t))
a.load_registry = lambda: copy.deepcopy(reg)
a.setup_call = fake_setup_call
a.realm_groups_ensure = lambda t, g, accept="", out=print: (calls["groups"].append(g)
                                                             or group_state["v"])
a.audit_tenant = lambda *x, **k: calls["audit"].append((x, k))
real_view_write = a.org_view_write
a.org_view_write = lambda only=None: calls["view"].append(only)
a.resolve_tenant = lambda ref: ref if ref in store["tenants"] else None
a.instance_tenant_ref = lambda inst: inst.get("tenant")

ok("Kandidaten: nur Produktion mit Konnektor und Tür, nur dieser Mandant",
   [k for k, _ in a.org_candidates(TID)] == ["pxx-git"])

okv, msg = a.tenant_org_apply(TID, "team", {"slug": "vertrieb", "title": "Vertrieb", "owner": "bert"},
                              who="pxx-ta", role="tenant_admin")
t = store["tenants"][TID]["org"]["teams"][0]
ok("Team angelegt mit Gruppe im Realm", okv and t["slug"] == "vertrieb" and t["owner"] == "bert"
   and t["group"] == {"path": "/Teams/vertrieb", "state": "made", "note": ""}
   and calls["groups"] == [["/Teams/vertrieb"]], msg)
ok("im Protokoll mit Akteur", any(x[0] == "tenant.org" and k.get("who") == "pxx-ta"
                                  for x, k in calls["audit"]))
okv, msg = a.tenant_org_apply(TID, "team", {"slug": "vertrieb", "title": "Nochmal", "owner": "bert"})
ok("zweimal derselbe Kurzname: abgelehnt", not okv and "schon" in msg)
n = len(calls["groups"])
for bad in ({"slug": "Ver trieb", "title": "x", "owner": "a"}, {"slug": "v", "title": "", "owner": "a"},
            {"slug": "v", "title": "x", "owner": "a b"}, {"slug": "x" * 40, "title": "x", "owner": "a"}):
    okv, msg = a.tenant_org_apply(TID, "team", bad)
    ok(f"abgelehnt ohne Realm-Aufruf: {bad}", not okv and len(calls["groups"]) == n, msg)
ok("Ablehnungen stehen im Protokoll", sum(1 for x, k in calls["audit"] if x[3:4] == ("denied",)) >= 4)
group_state["v"] = ("none", "this tenant has no provider, so no realm to make groups in", {})
okv, msg = a.tenant_org_apply(TID, "team", {"slug": "lager", "title": "Lager", "owner": "carl"})
t2 = [x for x in store["tenants"][TID]["org"]["teams"] if x["slug"] == "lager"][0]
ok("ohne Realm: Team trotzdem, Grund steht dabei", okv and t2["group"]["state"] == "none"
   and "no provider" in t2["group"]["note"] and "nicht angelegt" in msg, msg)
group_state["v"] = ("ok", "", {"present": ["/Teams/einkauf"]})
okv, msg = a.tenant_org_apply(TID, "team", {"slug": "einkauf", "title": "Einkauf", "owner": "dora"})
t3 = [x for x in store["tenants"][TID]["org"]["teams"] if x["slug"] == "einkauf"][0]
ok("bestehende Gruppe wird genommen, wie sie ist", okv and t3["group"]["state"] == "present", msg)

calls["setup"].clear()
okv, msg = a.tenant_org_apply(TID, "area", {"instance": "pxx-git", "team": "vertrieb"}, who="pxx-ta",
                              role="tenant_admin")
post = [c for c in calls["setup"] if c[1] == "POST"]
ok("Bereich des Teams: Einrichtungstür, Owner des Teams, privat, Akteur",
   okv and post and post[0][0] == "pxx-git" and post[0][4] == "pxx-ta"
   and post[0][3]["items"] == [{"kind": "area", "id": "pxx-vertrieb", "title": "Vertrieb",
                                "owner": "bert", "visibility": "private"}], (msg, post))
ok("gemerkt: wo und von wem, nicht wer Mitglied ist",
   set(store["tenants"][TID]["org"]["teams"][0]["areas"]["pxx-git"]) == {"at", "by", "result"})
ok("danach neu gelesen (nur dieser Mandant)", calls["view"][-1] == TID)
okv, msg = a.tenant_org_apply(TID, "area", {"instance": "pxx-git", "team": "", "owner": "anna"})
ok("Unternehmen: Name = Mandant, Owner aus dem Formular, gemerkt",
   okv and calls["setup"][-1][3]["items"][0]["id"] == "pxx"
   and calls["setup"][-1][3]["items"][0]["title"] == "PXX GmbH"
   and store["tenants"][TID]["org"]["company"]["owner"] == "anna", msg)
n = len(calls["setup"])
for bad, word in (({"instance": "abc-git", "team": "vertrieb"}, "gehört nicht"),
                  ({"instance": "pxx-git-test", "team": "vertrieb"}, "gehört nicht"),
                  ({"instance": "pxx-wiki", "team": "vertrieb"}, "gehört nicht"),
                  ({"instance": "pxx-git", "team": "fremd"}, "gibt es nicht"),
                  ({"instance": "pxx-git", "team": "", "owner": "a b"}, "Login")):
    okv, msg = a.tenant_org_apply(TID, "area", bad)
    ok(f"Bereich abgelehnt ohne Aufruf: {bad}", not okv and word in msg and len(calls["setup"]) == n, msg)
answers["post"] = ({"results": [{"result": "refused", "note": "„bert“ hat noch kein Konto in Forgejo"}]}, "")
okv, msg = a.tenant_org_apply(TID, "area", {"instance": "pxx-git", "team": "lager"})
ok("Owner ohne Konto (D7): Satz des Konnektors, nichts gemerkt, im Protokoll",
   not okv and "kein Konto" in msg
   and "pxx-git" not in [x for x in store["tenants"][TID]["org"]["teams"] if x["slug"] == "lager"][0]["areas"]
   and calls["audit"][-1][0][3] == "failed", msg)
answers["post"] = (None, "die Einrichtungstür von 'pxx-git' antwortete 503")
okv, msg = a.tenant_org_apply(TID, "area", {"instance": "pxx-git", "team": "lager"})
ok("Tür antwortet nicht: abgelehnt mit Grund", not okv and "503" in msg)
answers["post"] = ({"results": [{"result": "present", "note": "gibt es schon"}]}, "")
okv, msg = a.tenant_org_apply(TID, "area", {"instance": "pxx-git", "team": "lager"})
ok("present zählt als da", okv)
ok("unbekannte Aktion", a.tenant_org_apply(TID, "drop", {}) == (False, "unknown op 'drop'"))

print("\n=== Ansicht ===")
a.org_view_write = real_view_write
a.ORG_VIEW = os.path.join(os.environ["OAAP_DATA_DIR"], "org-view.json")
a.APPS_DIR = os.environ["OAAP_DATA_DIR"]
a.org_view_write(only=TID)
v = a.org_view_read()
sysv = v["tenants"][TID]["systems"]
ok("Ansicht: nur Systeme mit Art area, nur eigene Bereiche",
   list(sysv) == ["pxx-git"] and [i["id"] for i in sysv["pxx-git"]["items"]] == ["pxx"], v)
ok("Ansicht 0600 (Namen und Owner gehören dem Mandanten)",
   os.name == "nt" or (os.stat(a.ORG_VIEW).st_mode & 0o777) == 0o600)

print("\n=== Spool und Portal ===")
src = open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read()
h = src[src.index('elif action == "tenant-org":'):][:900]
ok("Spool: Mandant und Rolle aus dem Datensatz des Akteurs (acting_tenant)",
   "acting_tenant(actor" in h and "ORG_OPS" in h and "tenant_org_apply(tid_o" in h)
ok("via portal", '"tenant-org": "portal"' in src)
psrc = open(os.path.join(PLATFORM, "services", "portal", "app.py"), encoding="utf-8").read()
pg = psrc[psrc.index('@app.post("/tenant/org")'):][:1500]
ok("Portal: Verwaltung, gleiche Herkunft, nur über den Spool",
   "_tenant_org_target()" in pg and "_same_origin()" in pg and '"action": "tenant-org"' in pg)
ok("Portal-Image hat teams.py",
   "COPY teams.py ." in open(os.path.join(PLATFORM, "services", "portal", "Dockerfile"),
                             encoding="utf-8").read())
ok("authz setup nutzt dieselbe Gruppenfunktion",
   "realm_groups_ensure(t, groups" in inspect.getsource(a._authz_setup_groups))

print("")
print("FAILED" if fails else "OK", f"({fails} failure(s))" if fails else "")
sys.exit(1 if fails else 0)
