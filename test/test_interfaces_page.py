#!/usr/bin/env python3
"""Die Seite „Schnittstellen“ (RFC-0147 §7, Stufe 3).

Festgehalten werden die Regeln, nicht das Aussehen:

A. Der Auftrag `interfaces-gateways` (appctl, über den Spool): Er liest die
   Sichten der MCP-Gateways GENAU dieses Mandanten durch ihre Einrichtungstür.
   Gateways anderer Mandanten und Generalproben liest er nicht. Er prüft die
   Rolle aus dem Datensatz des Auftraggebers: tenant_admin des eigenen
   Mandanten und server_admin dürfen, der Admin eines anderen Mandanten nicht.
   Im Stand liegen Kennung, Titel, Schlüsselkennung, Besitzer und Zähler, nie
   ein Feld, das das Gateway sonst noch schickt (ein Digest als Köder).
B. Die Aufbereitung (interfaces_view): Zwilling mit Abos und Nutzung, Tore,
   Gateways mit „noch nicht gelesen“, Routen ohne Anmeldung: vom Paket und
   geöffnet, solange die Öffnung wirkt; nichts aus einer Generalprobe oder
   einem anderen Mandanten. Die OpenAPI wird lesbar, ohne etwas zu laden.
C. Die Vorlagen rendern, neue Pfade sind englisch (§9.1), Beschriftungen
   deutsch (D1).
D. Die OpenAPI eines Tors (RFC-0147 §2) entsteht aus seiner Feldliste: jedes
   Feld mit Art und Pflicht, nichts sonst; ihr Beispiel besteht die Prüfung
   des Tors; die Version folgt der Liste; ein Ursprung nur, wenn er einer ist.

Braucht jinja2, kein Docker. Aufruf: python3 test/test_interfaces_page.py
"""
import ast
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from template_src import resolve  # noqa: E402

PLATFORM = os.path.join(HERE, "..", "platform")
SERVICES = os.path.join(PLATFORM, "services")
PORTAL = os.path.join(SERVICES, "portal")
DATA = tempfile.mkdtemp(prefix="oaap-interfaces-")
os.environ["OAAP_DATA_DIR"] = DATA

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


try:
    from jinja2 import Environment
except ImportError:
    print("SKIP  jinja2 fehlt.")
    sys.exit(1)

# ------------------------------------------------------------------ A. appctl
sys.path.insert(0, PLATFORM)
sys.path.insert(0, SERVICES)
import appctl as m                                            # noqa: E402

m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
m.reload_gateway = lambda: None
m.write_external_caddy = lambda *a, **kw: None
os.makedirs(m.CADDY_APPS_DIR, exist_ok=True)
os.makedirs(m.APPS_DIR, exist_ok=True)
m.ensure_default_tenant()
KUNDE, _ = m.tenant_create("kunde")
ANDERE, _ = m.tenant_create("andere")

SETUP = {"path": "/oaap/setup"}
reg = m.load_registry()
reg["instances"].update({
    "kunde-gw": {"app_id": "mcp-gateway", "tenant": KUNDE, "mcp_sources": {"read": True},
                 "setup": SETUP},
    "kunde-gw-alt": {"app_id": "mcp-gateway", "tenant": KUNDE, "mcp_sources": {"read": True},
                     "setup": SETUP},
    "kunde-gw-probe": {"app_id": "mcp-gateway", "tenant": KUNDE, "mcp_sources": {"read": True},
                       "setup": SETUP, "rehearsal": {"of": "kunde-gw"}},
    "kunde-chat": {"app_id": "chat", "tenant": KUNDE, "setup": SETUP},
    "andere-gw": {"app_id": "mcp-gateway", "tenant": ANDERE, "mcp_sources": {"read": True},
                  "setup": SETUP},
})
m.save_registry(reg)

asked = []


def fake_call(key, inst, method, body=None, query="", actor="root", recipe=""):
    asked.append((key, method, query, actor))
    if key == "kunde-gw-alt":
        return None, "die Instanz antwortet nicht (502)"
    return {"v": 1, "kind": "view", "items": [
        {"id": "partner", "title": "Sicht bis read", "keys": [
            {"label": "agent-muster", "owner": "muster-gmbh", "calls": 42,
             "digest": "sha256:KOEDER-DIGEST"},
            {"label": "agent-zwei", "owner": "", "calls": True}]},
        {"id": "alt", "title": "Sicht bis write"}]}, None


m.setup_call = fake_call


def job(role, act_tenant, label="kunde", actor="karin"):
    return m.tenant_recipe_job({"op": "interfaces-gateways", "args": {"tenant": label}},
                               act_tenant, role, actor)


okj, msg, extra = job("tenant_admin", KUNDE)
ok("A1 tenant_admin des Mandanten: der Auftrag liest", okj and extra == {"gateways": 2}, (okj, msg, extra))
ok("A2 nur die Gateways dieses Mandanten, keine Generalprobe, keine App ohne mcp_sources",
   sorted(a[0] for a in asked) == ["kunde-gw", "kunde-gw-alt"]
   and all(a[1:3] == ("GET", "kind=view") for a in asked), asked)
ok("A3 der Satz nennt das Gateway ohne Antwort", "1 ohne Antwort" in msg, msg)
snap = json.load(open(m.INTERFACES_FILE, encoding="utf-8"))
t = snap["tenants"][KUNDE]
gw = {g["instance"]: g for g in t["gateways"]}
ok("A4 Stand: Sichten mit Schlüsselkennung, Besitzer, Zähler; ein Wahrheitswert zählt nicht",
   gw["kunde-gw"]["views"][0] == {"id": "partner", "title": "Sicht bis read", "keys": [
       {"label": "agent-muster", "owner": "muster-gmbh", "calls": 42},
       {"label": "agent-zwei", "owner": "", "calls": 0}]}, gw["kunde-gw"])
ok("A5 ein Gateway vor 0.55.0 nennt keine Schlüssel: None, nicht leer",
   gw["kunde-gw"]["views"][1]["keys"] is None, gw["kunde-gw"]["views"][1])
ok("A6 KÖDER: ein fremdes Feld (Digest) steht nicht im Stand",
   "KOEDER" not in open(m.INTERFACES_FILE, encoding="utf-8").read())
ok("A7 ohne Antwort: Fehler in Worten, keine Sichten",
   gw["kunde-gw-alt"]["error"].startswith("die Instanz antwortet nicht") and gw["kunde-gw-alt"]["views"] == [],
   gw["kunde-gw-alt"])
ok("A8 der Stand nennt Zeit und Auftraggeber",
   t["by"] == "karin" and t["read_at"].endswith("Z"), t)
ok("A9 die Datei ist für das Portal lesbar und ohne Geheimnis (0644)",
   os.name == "nt" or oct(os.stat(m.INTERFACES_FILE).st_mode & 0o777) == "0o644")

asked.clear()
okj, msg, _e = job("tenant_admin", ANDERE)
ok("A10 KÖDER der Admin eines anderen Mandanten liest diese Gateways nicht",
   not okj and not asked, (okj, msg))
okj, msg, _e = job("server_admin", "", actor="root")
ok("A11 server_admin darf", okj, msg)
okj, msg, _e = job("user", KUNDE, actor="uwe")
ok("A12 ein einfacher Benutzer nicht", not okj, msg)
okj, msg, _e = job("tenant_admin", ANDERE, label="andere", actor="anna")
snap = json.load(open(m.INTERFACES_FILE, encoding="utf-8"))
ok("A13 zwei Mandanten, zwei Stände nebeneinander; der andere liest nur seins",
   okj and set(snap["tenants"]) == {KUNDE, ANDERE}
   and [g["instance"] for g in snap["tenants"][ANDERE]["gateways"]] == ["andere-gw"], snap)

# ------------------------------------------------------------- B. interfaces_view
sys.path.insert(0, PORTAL)
import interfaces_view as iv                                  # noqa: E402

clients = [
    {"label": "viewer", "reads": ["Site"], "writes": [], "models": False, "events": False,
     "client_keys": [{"id": "k1"}]},
    {"label": "pfleger", "reads": ["Site"], "writes": ["Machine"], "models": False, "events": False,
     "client_keys": [{"id": "k2"}, {"id": "k3"}]},
    {"label": "ereignis", "reads": [], "writes": [], "models": False, "events": True, "client_keys": []},
    {"label": "muster", "reads": ["Konto"], "writes": [], "models": False, "events": False,
     "client_keys": [{"id": "k9"}]},
]
usage = {"client:viewer": {"total": 10, "faces": {"rest": {"calls": 4, "refused": 1},
                                                  "mcp": {"calls": 6, "refused": 0}}, "limited": 2},
         "client:muster": {"total": 99, "faces": {"rest": {"calls": 99, "refused": 0}}}}
shares = [{"client": "client:muster"}, {"client": "client:alt", "ended": "2026-12-01T00:00:00Z"}]
hooks = [{"client": "client:pfleger", "state": "ok"}, {"client": "client:viewer", "state": "stopped"}]
tw = iv.twin_offering(clients, usage, shares, hooks, [], {"base": "https://k/twin/v1"})
ok("B1 Zwilling: Clients ohne die Freigaben, Schreibende, nur Ereignisse, gültige Schlüssel",
   (tw["clients"], tw["writing"], tw["events_only"], tw["valid_keys"]) == (3, 1, 1, 3), tw)
ok("B2 Freigaben zählen nur, solange sie laufen; Webhooks mit angehaltenen",
   tw["shares"] == 1 and (tw["hooks"], tw["hooks_stopped"]) == (2, 1), tw)
ok("B3 Nutzung der eigenen Clients: Summe, MCP, abgewiesen, an der Grenze",
   (tw["calls"], tw["mcp_calls"], tw["refused"], tw["limited"]) == (10, 6, 1, 2), tw)
ok("B4 ohne Client und ohne Freigabe: idle",
   iv.twin_offering([], {}, [], [], [], None)["state"] == "idle")

gv = {"gates": [{"name": "sap", "url": "https://k/gate/sap", "light": "yellow", "why": "heute 1 abgelehnt",
                 "accesses": [{"state": "valid"}, {"state": "soon"}, {"state": "revoked"}],
                 "pending": [{"id": "c1"}], "last_use": "2026-12-08 10:00", "counts": None}]}
g = iv.gate_rows(gv)[0]
ok("B5 Tore: gültig zählt valid und soon, nicht widerrufen; wartende Kopplung",
   (g["valid"], g["accesses"], g["pending"], g["light"]) == (2, 3, 1, "yellow"), g)

rows, read_at = iv.gateway_rows(snap, KUNDE, ["kunde-gw", "kunde-neu"])
ok("B6 Gateways: gelesenes mit Sichten und Summe, neues „noch nicht gelesen“, verschwundenes fehlt",
   [r["instance"] for r in rows] == ["kunde-gw", "kunde-neu"]
   and rows[0]["read"] and rows[0]["views"][0]["calls"] == 42 and rows[0]["views"][1]["subs"] is None
   and not rows[1]["read"] and read_at.endswith("Z"), rows)
rows, read_at = iv.gateway_rows({}, KUNDE, ["kunde-gw"])
ok("B7 ohne Stand: nichts gelesen, keine Zeit", not rows[0]["read"] and read_at == "", (rows, read_at))

insts = {
    "kunde-wegweiser": {"app_id": "wegweiser", "tenant": KUNDE,
                        "routes": [{"path": "/", "roles": ["public"]}, {"path": "/admin", "roles": ["admin"]}]},
    "kunde-nodered": {"app_id": "node-red", "tenant": KUNDE,
                      "routes": [{"path": "/api", "roles": ["user"]}, {"path": "/ui", "roles": ["user"]},
                                 {"path": "/", "roles": ["admin"]}],
                      "public_optional": ["/api", "/ui"],
                      "public_opened": {"/api": {"by": "karin", "since": "2026-12-08T09:00:00Z"},
                                        "/weg": {"by": "x"}}},
    "kunde-nodered-zu": {"app_id": "node-red", "tenant": KUNDE, "login_required": {"since": "x"},
                         "routes": [{"path": "/api", "roles": ["user"]}], "public_optional": ["/api"],
                         "public_opened": {"/api": {"by": "karin"}}},
    "kunde-probe": {"app_id": "wegweiser", "tenant": KUNDE, "rehearsal": {"of": "kunde-wegweiser"},
                    "routes": [{"path": "/", "roles": ["public"]}]},
    "andere-wegweiser": {"app_id": "wegweiser", "tenant": ANDERE,
                         "routes": [{"path": "/", "roles": ["public"]}]},
}
pub = iv.public_rows(insts, KUNDE, lambda ref: ref)
ok("B8 ohne Anmeldung: Route des Pakets und geöffnete Route mit wer und seit",
   [(r["instance"], r["path"], r["why"]) for r in pub]
   == [("kunde-nodered", "/api", "opened"), ("kunde-wegweiser", "/", "package")]
   and pub[0]["by"] == "karin" and pub[0]["since"] == "2026-12-08 09:00", pub)
ok("B9 KÖDER: keine Öffnung, die nicht wirkt (Anmeldung überall, Pfad nicht erlaubt), "
   "keine Generalprobe, kein anderer Mandant",
   not any(r["instance"] in ("kunde-nodered-zu", "kunde-probe", "andere-wegweiser") or r["path"] == "/weg"
           for r in pub), pub)

DOC = {"openapi": "3.1.0", "info": {"title": "OAAP twin", "version": "v1", "description": "d"},
       "paths": {
           "/objects": {"get": {"summary": "List objects", "parameters": [
               {"name": "type", "in": "query", "required": True, "schema": {"type": "string"},
                "description": "a type key"},
               {"name": "fields", "in": "query", "schema": {"type": "array", "items": {"type": "string"}}}],
               "responses": {"200": {}, "400": {}}}},
           "/objects/{oid}/status": {"post": {"summary": "Set status", "requestBody": {"content": {
               "application/json": {"schema": {"type": "object", "required": ["to"], "properties": {
                   "to": {"type": "string", "enum": ["open", "done"]}, "note": {"type": "string"}}}}}},
               "responses": {"200": {}}}},
           "/batch": {"post": {"requestBody": {"content": {"application/json": {
               "schema": {"$ref": "#/components/schemas/Batch"}}}}}}}}
ops = iv.openapi_ops(DOC)
ok("B10 OpenAPI lesbar: Methode, Pfad, Parameter mit Pflicht und Art, Antworten",
   [(o["method"], o["path"]) for o in ops] == [("POST", "/batch"), ("GET", "/objects"),
                                               ("POST", "/objects/{oid}/status")]
   and ops[1]["params"][0] == {"name": "type", "in": "query", "required": True, "type": "string",
                               "description": "a type key"}
   and ops[1]["params"][1]["type"] == "Liste von string" and ops[1]["responses"] == ["200", "400"], ops)
ok("B11 Felder des Inhalts mit Pflicht und Auswahl; ein $ref wird genannt, nicht geladen",
   ops[2]["body"][0] == {"name": "to", "required": True, "type": "open | done", "description": ""}
   and ops[0]["body"][0]["name"] == "Batch", ops)
ok("B12 kein Dokument: keine Operation", iv.openapi_ops(None) == [])

# ------------------------------------------------------------------ C. templates
SRC = io.open(os.path.join(PORTAL, "app.py"), encoding="utf-8").read()
TREE = ast.parse(SRC)


def template(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == name for t in node.targets):
            return resolve(TREE, node.value)
    raise AssertionError(name)


ENV = Environment(autoescape=True)
html = ENV.from_string(template("INTERFACES_BODY")).render(
    label="kunde", twin=dict(tw, connect={"base": "https://k/twin/v1", "mcp": "https://k/twin/v1/mcp"}),
    gates=iv.gate_rows(gv), gateways=iv.gateway_rows(snap, KUNDE, ["kunde-gw", "kunde-gw-alt", "kunde-neu"])[0],
    gw_read_at="2026-12-09T10:00:00Z", public=pub, job=None)
ok("C1 die Seite zeigt alle vier Angebote mit Abos und Nutzung",
   all(w in html for w in ("Zwilling", "Tore", "MCP-Gateway", "Ohne Anmeldung", "agent-muster",
                           "muster-gmbh", "https://k/twin/v1/mcp", "10 Aufrufe, davon MCP 6",
                           "3 Client(s), 1 davon schreiben", "3 gültige(r) Schlüssel",
                           "noch nicht gelesen", "nennt dieses Gateway erst ab 0.55.0",
                           "Keine Antwort: die Instanz antwortet nicht", "geöffnet von karin",
                           "vom Paket")), html[:2000])
ok("C1b keine Methode eines Wörterbuchs auf der Seite (Jinja liest x.keys/x.items als Methode)",
   "built-in method" not in html, html[html.find("built-in"):][:200])
ok("C2 Formulare und Verweise der Seite: englische Pfade (§9.1)",
   'action="/interfaces/gateways"' in html and 'href="/interfaces/twin/openapi"' in html)
html2 = ENV.from_string(template("OPENAPI_BODY")).render(
    label="kunde", clients=["viewer", "pfleger"], client="viewer", doc=DOC, error=None,
    base="https://k/twin/v1", types=[{"key": "Site", "access": ["read"]}], ops=ops)
ok("C3 die OpenAPI-Seite: Typen des Clients, Operationen, Download, kein fremdes Skript",
   "Typen von client:viewer" in html2 and "lesen" in html2 and "POST /objects/{oid}/status" in html2
   and "openapi.json?client=viewer" in html2 and "<script" not in html2 and "cdn" not in html2.lower(),
   html2[:1500])
routes = [ln.strip() for ln in SRC.splitlines() if ln.startswith('@app.') and '"/interfaces' in ln]
ok("C4 die Routen, alle unter /interfaces (RFC-0147 §11: sieben für Apps)",
   routes == ['@app.get("/interfaces")', '@app.post("/interfaces/gateways")',
              '@app.get("/interfaces/twin/openapi")', '@app.get("/interfaces/twin/openapi.json")',
              '@app.get("/interfaces/gate/<name>/openapi")',
              '@app.get("/interfaces/gate/<name>/openapi.json")',
              '@app.get("/interfaces/app/<name>")', '@app.post("/interfaces/app/<name>/clients")',
              '@app.post("/interfaces/app/<name>/clients/<label>/remove")',
              '@app.post("/interfaces/app/<name>/clients/<label>/rate")',
              '@app.post("/interfaces/app/<name>/clients/<label>/key")',
              '@app.get("/interfaces/app/<name>/<api>/openapi")',
              '@app.get("/interfaces/app/<name>/<api>/openapi.json")'], routes)
dockerfile = open(os.path.join(PORTAL, "Dockerfile"), encoding="utf-8").read()
ok("C5 die Module kommen ins Abbild des Portals", "portal/interfaces_view.py" in dockerfile
   and "COPY gates.py ." in dockerfile and "COPY gate_openapi.py ." in dockerfile)
ident_df = open(os.path.join(SERVICES, "identity", "Dockerfile"), encoding="utf-8").read()
ok("C6 ... und ins Abbild von identity", "COPY gate_openapi.py ." in ident_df)

# ------------------------------------------------------------------ D. OpenAPI eines Tors
import gates                                                  # noqa: E402
import gate_openapi as go                                     # noqa: E402

FIELDS = gates.check_fields([
    {"name": "ref", "type": "text", "max": 60, "required": True, "to": "ref"},
    {"name": "title", "type": "text", "required": True, "to": "title", "description": "Kurztext"},
    {"name": "menge", "type": "number", "required": False, "to": "tech"},
    {"name": "termin", "type": "date", "required": False, "to": "tech"},
    {"name": "eilig", "type": "yesno", "required": False, "to": "tech"},
    {"name": "art", "type": "choice", "choices": ["A", "B"], "required": True, "to": "tech"},
])
GATE = {"name": "bestellung", "tenant": KUNDE, "user": "bestellung", "fields": FIELDS}
D = go.openapi(GATE, "https://kunde.example.org")
post = D["paths"]["/gate/bestellung"]["post"]
sch = post["requestBody"]["content"]["application/json"]["schema"]
props = sch["properties"]
ok("D1 Pfade: Ping, Lieferung, Stand je ref, Vorlage; Server = Ort",
   set(D["paths"]) == {"/gate/bestellung", "/gate/bestellung/{ref}", "/gate/bestellung/template"}
   and set(D["paths"]["/gate/bestellung"]) == {"get", "post"}
   and D["servers"] == [{"url": "https://kunde.example.org"}] and D["openapi"] == "3.1.0", D["paths"].keys())
ok("D2 jedes Feld mit seiner Art, Pflicht genau wie in der Liste, nichts sonst",
   list(props) == ["ref", "title", "menge", "termin", "eilig", "art"]
   and sch["required"] == ["ref", "title", "art"] and sch["additionalProperties"] is False
   and props["ref"]["maxLength"] == 60 and props["ref"]["pattern"] == gates.REF_RE.pattern
   and props["art"]["enum"] == ["A", "B"] and props["termin"]["format"] == "date"
   and props["menge"]["type"] == ["number", "string"] and props["eilig"]["type"] == ["boolean", "string"],
   json.dumps(props)[:800])
sample = post["requestBody"]["content"]["application/json"]["example"]
ok("D3 das Beispiel der Beschreibung besteht die Prüfung des Tors (eine Liste, zwei Leser)",
   gates.validate(FIELDS, sample)[1] == [], (sample, gates.validate(FIELDS, sample)))
ok("D4 die Antworten der Lieferung, wie vorgaenge sie gibt",
   set(post["responses"]) == {"200", "201", "400", "401", "415", "422", "429", "503"}
   and post["parameters"][0]["name"] == "answer", post["responses"].keys())
ok("D5 Anmeldung: Basic mit dem Benutzer des Tors oder Bearer; kein Schlüssel im Dokument",
   D["security"] == [{"basic": []}, {"bearer": []}]
   and "bestellung" in D["components"]["securitySchemes"]["basic"]["description"]
   and "oaap_" not in json.dumps(D).lower(), D["security"])
D2 = go.openapi(dict(GATE, fields=FIELDS[:-1]), "")
ok("D6 eine andere Feldliste gibt eine andere Version; ohne Ort keine servers",
   D2["info"]["version"] != D["info"]["version"] and D2["servers"] == []
   and go.openapi(GATE, "")["info"]["version"] == D["info"]["version"], (D["info"], D2["info"]))
ok("D7 origin_of nimmt nur einen Ursprung",
   go.origin_of("https://kunde.example.org/gate/bestellung") == "https://kunde.example.org"
   and go.origin_of("https://k.example.org:8443/gate/x") == "https://k.example.org:8443"
   and go.origin_of("") == "" and go.origin_of("javascript:alert(1)/gate/x") == ""
   and go.origin_of("https://a b/gate/x") == "", "")
ok("D8 die Formen der Vorlage: die drei alten und openapi",
   go.FORMS == ("sample", "placeholders", "fields", "openapi"))
gops = iv.openapi_ops(D)
html3 = ENV.from_string(template("GATE_OPENAPI_BODY")).render(
    label="kunde", name="bestellung", url="https://kunde.example.org/gate/bestellung", doc=D, ops=gops)
ok("D9 die Seite des Tors: Operationen, Felder, Download, Abruf mit Schlüssel, kein fremdes Skript",
   "POST /gate/bestellung" in html3 and "GET /gate/bestellung/{ref}" in html3
   and "A | B" in html3 and "gate-bestellung-openapi.json" in html3
   and "/gate/bestellung/template?form=openapi" in html3 and "<script" not in html3
   and "built-in method" not in html3, html3[:1500])
ok("D10 Schnittstellen und Tore verweisen auf die Beschreibung des Tors",
   'href="/interfaces/gate/{{ g.name }}/openapi"' in template("INTERFACES_BODY")
   and 'href="/interfaces/gate/{{ g.name }}/openapi"' in template("GATES_BODY"))
ok("D11 die Seite des Tors fragt den Bereich wie alle Seiten hier (_integration_scope) und nimmt "
   "nur ein Tor dieses Mandanten",
   all(SRC.split(f"def {fn}(")[1].split("\n@app.")[0].count("_integration_scope()") == 1
       for fn in ("interfaces_gate_openapi", "interfaces_gate_openapi_json"))
   and 'gate.get("tenant") != tid' in SRC.split("def _interfaces_gate(")[1][:600])
_gp = SRC.split("def interfaces_gate_openapi(")[1].split("@app.")[0]
ok("D12 ein unbekanntes Tor: page(..., status=404), kein Tupel um page() (gemessen 500, 09.12.)",
   "status=404" in _gp and "), 404" not in _gp, _gp[:400])


# ------------------------------------------------------------------ E. Apps (RFC-0147 §11)
APIS = [{"name": "docs", "title": "Hilfe lesen", "path": "/api/v1", "openapi": "api/openapi.json",
         "writes": False}]
ainsts = {
    "kunde-help": {"app_id": "help", "tenant": KUNDE, "apis": APIS, "mcp": {"path": "/mcp"}},
    "kunde-help-probe": {"app_id": "help", "tenant": KUNDE, "apis": APIS, "rehearsal": {"of": "x"}},
    "kunde-chat": {"app_id": "chat", "tenant": KUNDE, "mcp": {"path": "/mcp"}},
    "andere-help": {"app_id": "help", "tenant": ANDERE, "apis": APIS},
}
CL = [{"principal": "api:kunde-help.partner-a", "label": "partner-a", "instance": "kunde-help",
       "paths": [{"name": "docs", "path": "/api/v1"}], "rate": 120,
       "keys": [{"id": "abcd0001", "expires": "2027-03-01T00:00:00Z"}],
       "usage": {"docs": {"passed": 12, "refused": 0, "limited": 1},
                 "-": {"passed": 0, "refused": 3, "limited": 0}},
       "last_refusal": {"at": "2026-12-09T11:00:00Z", "text": "Pfad außerhalb des Abos (read)"}}]
arows = iv.app_rows(ainsts, KUNDE, lambda ref: ref, CL)
ok("E1 Apps: nur Instanzen mit apis, dieses Mandanten, keine Generalprobe",
   [r["instance"] for r in arows] == ["kunde-help"], arows)
ok("E2 Abos, Schlüssel und Nutzung je App zusammengezählt",
   arows[0]["clients"] == 1 and arows[0]["keys"] == 1 and arows[0]["passed"] == 12
   and arows[0]["refused"] == 3 and arows[0]["limited"] == 1 and arows[0]["mcp"] == "/mcp", arows)
html5 = ENV.from_string(template("INTERFACES_BODY")).render(
    label="kunde", twin=tw, gates=[], gateways=[], gw_read_at="", public=[], job=None, apps=arows)
ok("E3 Schnittstellen zeigt die App mit Verweis, Eingängen und Nutzung",
   'href="/interfaces/app/kunde-help"' in html5 and "/api/v1" in html5 and "12 durchgelassen" in html5
   and "gebremst 1" in html5 and "built-in method" not in html5, html5[html5.find("Apps"):][:900])
html6 = ENV.from_string(template("APP_OFFER_BODY")).render(
    label="kunde", name="kunde-help", app="help", base="https://help.kunde.example",
    apis=[dict(APIS[0], has_doc=True)], mcp="/mcp", clients=CL, msg="", bad=False)
ok("E4 die Seite der App: Eingänge, Abo mit Schlüssel, Nutzung, letzte Abweisung, Grenze",
   "https://help.kunde.example/api/v1" in html6 and "abcd0001" in html6 and "partner-a" in html6
   and "zuletzt abgewiesen 2026-12-09 11:00" in html6 and 'value="120"' in html6
   and 'href="/interfaces/app/kunde-help/docs/openapi"' in html6
   and "built-in method" not in html6, html6[:2500])
ok("E5 Einrichten: Schlüssel nur als Variable, MCP-Eintrag, kein fremdes Skript",
   "$OAAP_APP_KEY" in html6 and "claude mcp add --transport http kunde-help https://help.kunde.example/mcp"
   in html6 and "<script" not in html6)
ok("E6 Formulare der App-Seite: englische Pfade (§9.1)",
   'action="/interfaces/app/kunde-help/clients"' in html6
   and 'action="/interfaces/app/kunde-help/clients/partner-a/key"' in html6)
import app_apis  # noqa: E402
ADOC = app_apis.with_servers({"openapi": "3.1.0", "info": {"title": "OAAP-Hilfe", "version": "0.10.0"},
                              "paths": {"/search": {"get": {"summary": "Volltextsuche"}}}},
                             "https://help.kunde.example/api/v1")
html7 = ENV.from_string(template("APP_OPENAPI_BODY")).render(
    label="kunde", name="kunde-help", api=APIS[0], app="help", base="https://help.kunde.example",
    doc=ADOC, ops=iv.openapi_ops(ADOC))
ok("E7 die Beschreibung der App: Operationen, Download, servers von der Instanz",
   "GET /search" in html7 and "kunde-help-docs-openapi.json" in html7
   and ADOC["servers"] == [{"url": "https://help.kunde.example/api/v1"}] and "<script" not in html7,
   html7[:1500])
_ao = SRC.split("def _app_offer(")[1][:500]
ok("E8 nur eine Instanz dieses Mandanten mit apis, keine Generalprobe",
   'resolve_tenant(inst.get("tenant")) != tid' in _ao and 'inst.get("rehearsal")' in _ao
   and 'not inst.get("apis")' in _ao, _ao)
ok("E9 jede App-Seite fragt den Bereich (_integration_scope); Schreibendes prüft die Herkunft",
   all(SRC.split(f"def {fn}(")[1].split("\n@app.")[0].split("\ndef ")[0].count("_integration_scope()") == 1
       for fn in ("interfaces_app", "interfaces_app_client_new", "interfaces_app_openapi",
                  "interfaces_app_openapi_json"))
   and SRC.split("def _app_client_post(")[1][:400].count("_same_origin()") == 1
   and SRC.split("def interfaces_app_client_new(")[1][:400].count("_same_origin()") == 1)

print(f"\n{'OK' if not fails else f'{fails} FEHLER'}")
sys.exit(1 if fails else 0)
