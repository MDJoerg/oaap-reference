#!/usr/bin/env python3
"""Die eigene API einer App als Angebot (RFC-0147 §11, Manifest 0.30 `apis`).

Was hier festgehalten wird -- jede Regel mit ihrer Gegenprobe:

- app_apis: die Erklärung im Manifest (Präfix unter einer Route mit Anmeldung,
  nie '/', nie public/may_be_public, keine Überschneidung, OpenAPI als Datei);
  Präfixe nach ganzen Abschnitten; `..` und kodierte Schrägstriche passen nie;
  die Kopie der Beschreibung aus dem Paket;
- identity: ein Abo-Schlüssel (mit `paths`) erreicht nur seine Präfixe, nie die
  Seiten der App, nie eine andere Instanz, nie außerhalb von /verify; die
  Grenze je Abo gibt 429 mit Retry-After; gezählt wird je Tag/Schlüssel/API/
  Klasse/Ergebnis; die Türen für App-Clients (anlegen, Liste, Grenze, Schlüssel,
  entfernen) und die Kopplung `app-client`; die Schlüsseltür für Personen stellt
  für `api:` nichts aus;
- appctl: Manifest 0.30 ist bekannt, `apis` steht im Instanz-Eintrag.

Aufruf: python3 test/test_app_apis.py  (identity-Teil braucht flask, sonst SKIP)
"""
import importlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
SERVICES = os.path.join(PLATFORM, "services")
DATA = tempfile.mkdtemp(prefix="oaap-apis-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, PLATFORM)
sys.path.insert(0, SERVICES)

fails = 0
skips = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


def skip(label, why):
    global skips
    skips += 1
    print(f"SKIP  {label} ({why})")


import app_apis as aa  # noqa: E402

ROUTES = [{"path": "/", "roles": ["user"]}, {"path": "/public", "roles": ["public"]},
          {"path": "/open", "roles": ["user"], "may_be_public": True}]


def man(*apis, routes=None):
    return {"routes": ROUTES if routes is None else routes, "apis": list(apis)}


GOOD = {"name": "docs", "title": "Hilfe lesen", "path": "/api/v1", "openapi": "api/openapi.json"}

print("")
print("app_apis: die Erklärung im Manifest")
ok("A1 gültige Erklärung ohne Fehler", aa.declaration_errors(man(GOOD)) == [],
   aa.declaration_errors(man(GOOD)))
ok("A2 ohne apis: nichts zu sagen, leer im Eintrag",
   aa.declaration_errors({"routes": ROUTES}) == [] and aa.apis_of({"routes": ROUTES}) == [])
ok("A3 apis_of normalisiert (writes false)", aa.apis_of(man(GOOD)) == [
    {"name": "docs", "title": "Hilfe lesen", "path": "/api/v1", "openapi": "api/openapi.json",
     "writes": False}])
for label, bad, word in (
        ("'/' als Präfix", dict(GOOD, path="/"), "nie '/'"),
        ("Präfix mit '/' am Ende", dict(GOOD, path="/api/"), "endet ohne"),
        ("'..' im Präfix", dict(GOOD, path="/api/../x"), "je Abschnitt"),
        ("unter einer public-Route", dict(GOOD, path="/public/api"), "ohne Anmeldung"),
        ("unter einer may_be_public-Route", dict(GOOD, path="/open/api"), "ohne Anmeldung"),
        ("Name 'mcp'", dict(GOOD, name="mcp"), "nicht 'mcp'"),
        ("OpenAPI mit '..'", dict(GOOD, openapi="../x.json"), "ohne '..'"),
        ("OpenAPI nicht .json", dict(GOOD, openapi="api/openapi.yaml"), ".json"),
        ("unbekanntes Feld", dict(GOOD, extra=1), "unbekannte Felder"),
        ("writes keine Wahrheit", dict(GOOD, writes="ja"), "writes")):
    errs = aa.declaration_errors(man(bad))
    ok(f"A4 abgelehnt: {label}", any(word in e for e in errs), errs)
errs = aa.declaration_errors(man(GOOD, dict(GOOD, name="more", path="/api/v1/more")))
ok("A5 überschneidende Präfixe abgelehnt", any("überschneidet" in e for e in errs), errs)
errs = aa.declaration_errors(man(GOOD, dict(GOOD, name="docs", path="/api/v2")))
ok("A6 Name doppelt abgelehnt", any("zweimal" in e for e in errs), errs)
errs = aa.declaration_errors(man(GOOD, routes=[{"path": "/x", "roles": ["user"]}]))
ok("A7 Präfix unter keiner Route abgelehnt", any("keiner Route" in e for e in errs), errs)
ok("A8 höchstens vier Einträge", aa.declaration_errors(man(*[
    dict(GOOD, name=f"a{i}", path=f"/a{i}") for i in range(5)])) != [])

print("")
print("app_apis: Pfade nach ganzen Abschnitten")
ok("P1 der Präfix selbst und darunter", aa.under("/api/v1", "/api/v1")
   and aa.under("/api/v1/search", "/api/v1"))
ok("P2 nie /api/v10 oder /api", not aa.under("/api/v10", "/api/v1") and not aa.under("/api", "/api/v1"))
for uri, want in (("/api/v1/search?q=x", "/api/v1/search"), ("/api/v1/docs/a%20b", "/api/v1/docs/a b"),
                  ("/api/v1/../admin", None), ("/api/v1/%2e%2e/admin", None),
                  ("/api/v1%2fadmin", None), ("/api/v1/x%5cy", None), ("api/v1", None)):
    ok(f"P3 Pfad von {uri!r} ist {want!r}", aa.request_path(uri) == want, aa.request_path(uri))
paths = aa.key_paths(aa.apis_of(man(GOOD)), ["docs", "mcp"], "/mcp")
ok("P4 key_paths: gewählte API und MCP-Tür", paths == [{"name": "docs", "path": "/api/v1"},
                                                      {"name": "mcp", "path": "/mcp"}], paths)
ok("P5 ohne MCP-Tür keine MCP-Zeile", aa.key_paths(aa.apis_of(man(GOOD)), ["mcp"], "") == [])
ok("P6 match nennt die API", aa.match("/api/v1/search", paths) == "docs"
   and aa.match("/mcp", paths) == "mcp" and aa.match("/admin", paths) == "")
ok("P7 Klassen: GET liest, POST schreibt", aa.call_class("GET") == "read"
   and aa.call_class("post") == "write")
ok("P8 Form der Pfade eines Abos", aa.key_paths_error(paths) == ""
   and aa.key_paths_error([]) != "" and aa.key_paths_error([{"name": "x", "path": "/"}]) != "")

print("")
print("app_apis: die Beschreibung aus dem Paket")
pkg = tempfile.mkdtemp(prefix="oaap-apis-pkg-")
os.makedirs(os.path.join(pkg, "api"))
DOC = {"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
       "servers": [{"url": "https://elsewhere"}], "paths": {"/search": {"get": {}}}}
with open(os.path.join(pkg, "api", "openapi.json"), "w", encoding="utf-8") as f:
    json.dump(DOC, f)
with open(os.path.join(pkg, "api", "bad.json"), "w", encoding="utf-8") as f:
    json.dump({"swagger": "2.0"}, f)
dest = os.path.join(tempfile.mkdtemp(), "out")
pub, drop = aa.extract(pkg, [dict(GOOD), dict(GOOD, name="old", openapi="api/bad.json"),
                             dict(GOOD, name="gone", openapi="api/none.json"),
                             dict(GOOD, name="none", openapi="")], dest)
ok("E1 gültige Datei kopiert, je API eine", pub == ["docs"]
   and os.path.isfile(os.path.join(dest, "docs.json")), (pub, drop))
ok("E2 kein OpenAPI 3.x und fehlende Datei gesagt, nicht kopiert",
   [d["name"] for d in drop] == ["old", "gone"] and "OpenAPI 3" in drop[0]["reason"], drop)
srv = aa.with_servers(DOC, "https://help.bec.example/api/v1")
ok("E3 servers kommt von der Instanz, nie aus der Datei",
   srv["servers"] == [{"url": "https://help.bec.example/api/v1"}]
   and DOC["servers"][0]["url"] == "https://elsewhere")
if hasattr(os, "symlink"):
    try:
        os.symlink(os.path.join(pkg, "api", "openapi.json"), os.path.join(pkg, "api", "link.json"))
        pub, drop = aa.extract(pkg, [dict(GOOD, openapi="api/link.json")], dest + "2")
        ok("E4 ein Link wird nie gefolgt", pub == [] and drop, (pub, drop))
    except OSError:
        skip("E4 Link", "symlink hier nicht erlaubt")

print("")
print("appctl: Manifest 0.30")
try:
    import appctl as ac
    ok("C1 der Knoten liest Manifest 0.30", ac.MANIFEST_MINOR >= 30)
    ok("C2 der Instanz-Eintrag kennt apis", '"apis": app_apis.apis_of(m)' in open(
        os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read())
    # F8: the gateway names the API prefixes of the route that serves them
    ac.api_prefixes_of = lambda scope: ["/api/v1"] if scope == "bec-help" else []
    site = "\n".join(ac.site_body([{"path": "/admin", "roles": ["admin"]},
                                   {"path": "/", "roles": ["user"]}],
                                  "c", 8000, scope="bec-help", tenant="T-bec"))
    vs = [ln.strip() for ln in site.splitlines() if ln.strip().startswith("uri /verify")]
    ok("C3 F8: die Route / nennt &apis=/api/v1, /admin nicht",
       any(v.endswith("&apis=/api/v1") and "roles=user" in v for v in vs)
       and not any("apis=" in v for v in vs if "roles=admin" in v), vs)
    site2 = "\n".join(ac.site_body([{"path": "/", "roles": ["user"]}], "c", 8000,
                                   scope="bec-other", tenant="T-bec"))
    ok("C4 F8: eine Instanz ohne apis bleibt wie bisher", "apis=" not in site2)
except Exception as e:  # noqa: BLE001
    skip("appctl", f"nicht ladbar: {e}")

# ---------------------------------------------------------------------------
print("")
print("identity: der Abo-Schlüssel")
try:
    import flask  # noqa: F401
except ImportError:
    flask = None
if flask is None:
    skip("identity", "flask fehlt")
else:
    idata = tempfile.mkdtemp(prefix="oaap-apis-identity-")
    os.environ.update(SESSION_SECRET="s", SETUP_TOKEN="t", INTERNAL_API_KEY="k",
                      OAAP_IDENTITY_DATA_DIR=idata,
                      OAAP_THROTTLE_DB=os.path.join(idata, "throttle.sqlite"),
                      ASSERTION_KEY_FILE=os.path.join(idata, "assertion.key"))
    sys.path.insert(0, os.path.join(SERVICES, "identity"))
    sys.modules.pop("app", None)
    ident = importlib.import_module("app")
    TENANTS = {"T-bec": "bec", "T-other": "other"}
    ident.resolve_tenant = lambda ref: ref if ref in TENANTS else None
    ident._label_of = lambda tid: TENANTS.get(tid, "")
    ident.place_origin = lambda tid: "https://bec.example"
    users = [
        {"username": "bec_admin", "kind": "human", "roles": ["tenant_admin", "user"],
         "groups": [], "tenant": "T-bec", "active": True, "id": "u-1"},
        {"username": "oth_admin", "kind": "human", "roles": ["tenant_admin", "user"],
         "groups": [], "tenant": "T-other", "active": True, "id": "u-2"},
    ]
    ident.load_users = lambda: users
    ident.save_users = lambda u: None
    keys = []
    ident.load_keys = lambda: keys
    ident._save = (lambda orig: (lambda path, data: None if path == ident.KEYS_FILE
                                 else orig(path, data)))(ident._save)
    ident._touch_key = lambda kid: None
    ident._login_blocked = lambda key: False
    ident._login_failed = lambda key: None
    ident.audit = lambda *a, **k: None
    cl = ident.app.test_client()
    H = {"X-OAAP-Internal-Key": "k"}

    def post(path, **body):
        return cl.post(path, json=body, headers=H)

    PATHS = [{"name": "docs", "path": "/api/v1"}]
    r = post("/internal/app-clients", actor="bec_admin", instance="bec-help", label="partner-a",
             paths=PATHS)
    ok("I1 App-Client angelegt: api:<instance>.<label>", r.status_code == 201
       and r.get_json()["principal"] == "api:bec-help.partner-a", (r.status_code, r.get_data()))
    u = ident.find_user(users, "api:bec-help.partner-a") or {}
    ok("I2 Maschine des Mandanten, Rolle user, Pfade im Eintrag", u.get("kind") == "machine"
       and u.get("tenant") == "T-bec" and u.get("roles") == ["user"]
       and u["app_client"]["paths"] == PATHS and u["app_client"]["rate"] == 120, u)
    r = post("/internal/app-clients", actor="bec_admin", instance="bec-help", label="partner-a",
             paths=PATHS)
    ok("I3 dasselbe Abo zweimal: 409", r.status_code == 409, r.status_code)
    r = post("/internal/app-clients", actor="bec_admin", instance="bec-help", label="x",
             paths=PATHS)
    r2 = post("/internal/app-clients", actor="bec_admin", instance="bec-help", label="p-b",
              paths=[{"name": "docs", "path": "/"}])
    ok("I4 schlechter Name und Pfad '/' abgelehnt", r.status_code == 400 and r2.status_code == 400,
       (r.status_code, r2.status_code))

    r = post("/internal/app-clients/key", actor="bec_admin", principal="api:bec-help.partner-a",
             days=30)
    body = r.get_json() or {}
    ok("I5 Schlüssel sofort: Instanz und Pfade im Schlüssel", r.status_code == 201
       and body["key"]["instance"] == "bec-help" and body["key"]["paths"] == PATHS,
       (r.status_code, body))
    tok = body.get("secret", "")
    r = post("/internal/app-clients/key", actor="oth_admin", principal="api:bec-help.partner-a")
    ok("I6 der Admin eines anderen Mandanten: 404", r.status_code == 404, r.status_code)
    r = post("/internal/keys", actor="bec_admin", principal="api:bec-help.partner-a",
             roles=["user"], instance="bec-help", days=30)
    ok("I7 die Schlüsseltür für Personen stellt für api: nichts aus", r.status_code in (400, 403),
       (r.status_code, r.get_data()))

    def verify(uri, inst="bec-help", method="GET", token=None):
        return cl.get(f"/verify?instance={inst}&tenant=T-bec&roles=user",
                      headers={"Authorization": "Bearer " + (token or tok),
                               "X-Forwarded-Uri": uri, "X-Forwarded-Method": method})

    r = verify("/api/v1/search?q=x")
    ok("V1 im Präfix: durchgelassen (204)", r.status_code == 204, (r.status_code, r.get_data()))
    r = verify("/admin")
    ok("V2 eine Seite der App: 403 insufficient_scope mit dem Präfix", r.status_code == 403
       and "insufficient_scope" in r.headers.get("WWW-Authenticate", "")
       and "/api/v1" in r.get_data(as_text=True), (r.status_code, r.headers, r.get_data()))
    r = verify("/api/v10")
    ok("V3 /api/v10 ist nicht /api/v1: 403", r.status_code == 403, r.status_code)
    r = verify("/api/v1/../admin")
    ok("V4 '..' im Pfad: 403", r.status_code == 403, r.status_code)
    r = verify("/api/v1/search", inst="bec-other")
    ok("V5 eine andere Instanz: 403", r.status_code == 403, r.status_code)
    with ident.app.test_request_context("/internal/x", headers={"Authorization": "Bearer " + tok}):
        user, _m, refusal = ident._by_key(tok, "bec-help")
    ok("V6 außerhalb von /verify (kein Pfad): abgewiesen", user is None and refusal is not None
       and refusal[1] == 403, refusal)
    r = verify("/api/v1/search", method="POST")
    ok("V7 Schreiben im Präfix geht an die App (die App prüft selbst)", r.status_code == 204,
       r.status_code)

    r = post("/internal/app-clients/rate", actor="bec_admin", principal="api:bec-help.partner-a",
             rate=2)
    ok("L1 Grenze gesetzt", r.status_code == 200 and r.get_json()["rate"] == 2, r.get_data())
    r = post("/internal/app-clients/rate", actor="bec_admin", principal="api:bec-help.partner-a",
             rate=0)
    ok("L2 Grenze 0 abgelehnt", r.status_code == 400, r.status_code)
    ident._RATE.clear()
    codes = [verify("/api/v1/search").status_code for _ in range(3)]
    r = verify("/api/v1/search")
    ok("L3 über der Grenze: 429 mit Retry-After", codes[:2] == [204, 204] and codes[2] == 429
       and r.status_code == 429 and int(r.headers.get("Retry-After", "0")) >= 1,
       (codes, r.status_code, dict(r.headers)))
    post("/internal/app-clients/rate", actor="bec_admin", principal="api:bec-help.partner-a",
         rate=120)

    r = cl.get("/internal/app-clients", query_string={"actor": "bec_admin"}, headers=H)
    cs = (r.get_json() or {}).get("clients") or []
    c = cs[0] if cs else {}
    us = c.get("usage") or {}
    ok("U1 Liste: ein Abo mit seinem Schlüssel", len(cs) == 1 and len(c.get("keys") or []) == 1,
       cs)
    ok("U2 gezählt: durchgelassen, abgewiesen, gebremst",
       us.get("docs", {}).get("passed", 0) >= 4 and us.get("-", {}).get("refused", 0) >= 3
       and us.get("docs", {}).get("limited", 0) >= 1, us)
    ok("U3 die letzte Abweisung in Worten", bool((c.get("last_refusal") or {}).get("text")), c)
    import sqlite3
    db = sqlite3.connect(os.path.join(idata, "api-usage.sqlite"))
    cols = [d[1] for d in db.execute("PRAGMA table_info(usage)")]
    rows = db.execute("SELECT api FROM usage").fetchall()
    db.close()
    ok("U4 kein Pfad unter dem Präfix, keine Anfrage, keine Adresse in der Zählung",
       cols == ["day", "key", "api", "cls", "result", "n"]
       and all(a in ("docs", "-") for (a,) in rows), (cols, rows))
    r = cl.get("/internal/app-clients", query_string={"actor": "oth_admin"}, headers=H)
    ok("U5 ein anderer Mandant sieht das Abo nicht", (r.get_json() or {}).get("clients") == [],
       r.get_data())

    import coupling
    st, ans = ident.coupling_create_key("bec_admin", "api:bec-help.partner-a", ["user"],
                                        "bec-help", "Abo partner-a", 30, 60,
                                        coupling.digest("c" * 20), coupling.digest("l" * 20),
                                        kind="app-client")
    ok("K1 Kopplung app-client für das Abo", st == 201, (st, ans))
    st2, ans2 = ident.coupling_create_key("bec_admin", "api:bec-help.partner-a", ["user"],
                                          "bec-help", "x", 30, 60, coupling.digest("d" * 20),
                                          coupling.digest("m" * 20), kind="platform-key")
    st3, _a3 = ident.coupling_create_key("bec_admin", "api:bec-help.partner-a", ["user"],
                                         "bec-other", "x", 30, 60, coupling.digest("e" * 20),
                                         coupling.digest("n" * 20), kind="app-client")
    ok("K2 nicht als platform-key, nicht für eine andere Instanz", st2 == 400 and st3 == 403,
       (st2, ans2, st3))
    if st == 201:
        st, red, _rec = ident.coupling_redeem("T-bec", "10.0.0.9", code="c" * 20)
        ok("K3 Einlösen: Schlüssel mit den Pfaden des Abos", st == 200
           and red.get("kind") == "app-client" and red.get("paths") == PATHS
           and red.get("instance") == "bec-help", (st, red))
        newk = next((k for k in keys if k.get("created_by", "").startswith("coupling:")), {})
        ok("K4 der eingelöste Schlüssel trägt paths", newk.get("paths") == PATHS, newk)

    r = post("/internal/app-clients/remove", actor="bec_admin", principal="api:bec-help.partner-a")
    ok("R1 entfernt: Schlüssel zurückgezogen, Prinzipal weg", r.status_code == 200
       and len(r.get_json()["revoked"]) >= 1
       and ident.find_user(users, "api:bec-help.partner-a") is None, r.get_data())
    r = verify("/api/v1/search")
    ok("R2 danach: 401", r.status_code == 401, r.status_code)

    def bare(uri, apis="/api/v1", **hdr):
        q = f"/verify?instance=bec-help&tenant=T-bec&roles=user" + (f"&apis={apis}" if apis else "")
        return cl.get(q, headers=dict({"X-Forwarded-Uri": uri}, **hdr))

    r = bare("/api/v1/status")
    ok("F8 ohne Schlüssel unter einem API-Präfix: 401 mit Satz, keine Weiterleitung",
       r.status_code == 401 and "Bearer" in r.headers.get("WWW-Authenticate", "")
       and "Schnittstellen" in r.get_data(as_text=True), (r.status_code, r.headers))
    r = bare("/api/v1/status", **{"Sec-Fetch-Mode": "navigate"})
    ok("F8 ein Browser, der dorthin navigiert: weiter die Anmeldung (303)", r.status_code == 303,
       r.status_code)
    r = bare("/admin")
    r2 = bare("/api/v1/status", apis="")
    r3 = bare("/api/v10")
    ok("F8 außerhalb der Präfixe, ohne apis, /api/v10: weiter 303",
       (r.status_code, r2.status_code, r3.status_code) == (303, 303, 303),
       (r.status_code, r2.status_code, r3.status_code))
    r = bare("/api/v1/%2e%2e/admin")
    ok("F8 '..' kodiert: kein Präfix, weiter 303", r.status_code == 303, r.status_code)

print("")
print(f"{fails} Fehler, {skips} übersprungen")
sys.exit(1 if fails else 0)
