#!/usr/bin/env python3
"""Was ein Modellierungswerkzeug im Browser an der Tür /twin/v1 braucht
(oaap.data.twin 0.32 §2.43-§2.45).

Festgehalten wird:

- Annotationen an Beziehungen vom modellierenden Client: als Eintrag oder als
  vorhandener Schlüssel; periodisch 400, unbekannt 404; wachsen nur am eigenen
  Beziehungstyp (über extend_tenant_type), ein anderer Client 403; weniger
  ändert nichts; Werte an der Kante geprüft; das Modell nennt Annotationen,
  inversen Titel und tragende Gruppen -- und lässt die Gruppen-Einträge wie sie
  sind (die Replik einer Freigabe liest sie);
- Stapel als Probelauf: jede Operation versucht, jede Abweisung mit Nummer,
  nichts bleibt (kein Objekt, kein Ereignis, keine Kennung); eine gelaufene
  Kennung antwortet replayed;
- if_match / if_none_match je Operation: veraltet 412 mit Nummer und Version
  ohne Schreiben, Zahl und "Zahl" und Liste und *, kaputt 400; im Probelauf
  eine Zeile mit 412; die Header-Wege antworten wie vorher;
- MCP twin_batch reicht dry_run durch;
- CORS: Vorabfrage 204 für eine Herkunft, die ein Client nennt, sonst 403;
  die Antwort trägt die Freigabe nur für die Herkünfte des aufrufenden
  Clients; der Eingang /twin/v1/inbound bleibt außen vor; appctl prüft und
  schreibt die Herkünfte, beide Muster sind dieselben Worte.

Aufruf: TS_DSN=... python3 test/test_twin_modelling_browser.py   (im Linux-Runner)
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-mb-"))

fails = 0
FAILED = []


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    if not cond:
        FAILED.append(label.split(" ")[0])
    print(f"{'PASS' if cond else 'FAIL'}  {label}"
          + ("" if cond or detail == "" else f"  -- {str(detail)[:900]}"))


DSN = os.environ.get("TS_DSN", "")
if not DSN:
    print("SKIP  TS_DSN fehlt -- braucht eine echte PostgreSQL (bash test/runner/run.sh)")
    sys.exit(2)
try:
    import flask  # noqa: F401
    import psycopg2
    import psycopg2.extras
except ImportError as exc:
    print(f"SKIP  {exc}")
    sys.exit(2)

import appctl as a                  # noqa: E402
import app as twin                  # noqa: E402
import twin_read as tr              # noqa: E402
import v1_mcp                       # noqa: E402

tr.FEED_LAG_S = 0

DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_m1")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_m1"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_m1"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_m1')
                   THEN CREATE ROLE "twin_m1" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


BDT = "https://bdt.example.org"
DEV = "http://localhost:5173"
APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
twin.TENANTS_FILE = os.path.join(APPS, "tenants.json")
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump({"clients": {
        "con": {"tenant": "m1", "reads": [], "models": True, "origins": [BDT, DEV, "*"]},
        "other": {"tenant": "m1", "reads": [], "models": True,
                  "writes": ["t.acme.Bpump"]}}}, f)
with open(twin.TENANTS_FILE, "w") as f:
    json.dump({"tenants": {"m1": {"label": "acme"}}}, f)
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {}}, f)


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
c = twin.app.test_client()


def call(method, path, who="con", data=None, headers=None):
    h = {"X-OAAP-User": f"client:{who}"} if who else {}
    h.update(headers or {})
    rv = c.open(path, method=method, headers=h, json=data)
    try:
        b = rv.get_json()
    except Exception:
        b = None
    return rv.status_code, (b if b is not None else rv.get_data(as_text=True)), rv.headers


def err(b):
    return b.get("error", "") if isinstance(b, dict) else str(b)


def defn(key):
    r = q("SELECT definition FROM oaap_model.type_definitions WHERE key = %s", key)
    return json.loads(r[0]["definition"]) if r else {}


def events():
    return q("SELECT count(*) AS n FROM twin_m1.events")[0]["n"]


def by_key(key, who="con"):
    return call("GET", f"/twin/v1/objects/by-key/{key}", who)


# ======================================================== annotations (§2.43)
TYPES = {"object_type": {"key": "Bpump", "title": "Pumpe"},
         "groups": [{"key": "acme.core", "title": "Kern",
                     "attributes": [{"key": "acmeNote", "value_type": "text"},
                                    {"key": "acmeKpi", "value_type": "decimal",
                                     "periodic": True}],
                     "relations": [{"key": "acmeFeeds", "title": "speist", "to": "Bpump",
                                    "title_inverse": "wird gespeist von",
                                    "annotations": [{"key": "acmeDepKind",
                                                     "value_type": "enum",
                                                     "values": ["FS", "SS"]},
                                                    "acmeNote"]}]}]}
st, b, _h = call("POST", "/twin/v1/types", data=TYPES)
ok("A1 Beziehung mit Annotationen (Eintrag + vorhandener Schluessel) 201",
   st == 201 and defn("acmeFeeds").get("annotations") == ["acmeDepKind", "acmeNote"]
   and defn("acmeDepKind").get("value_type") == "enum", (st, b, defn("acmeFeeds")))
ok("A1b ... die neue Annotation haengt an keiner Gruppe",
   "acmeDepKind" not in (defn("acme.core").get("attributes") or []), defn("acme.core"))

bad = json.loads(json.dumps(TYPES))
bad["groups"][0]["relations"][0]["key"] = "acmeFeedsP"
bad["groups"][0]["relations"][0]["annotations"] = ["acmeKpi"]
st, b, _h = call("POST", "/twin/v1/types", data=bad)
ok("A2 periodische Annotation 400, nichts registriert",
   st == 400 and "periodic" in err(b) and not defn("acmeFeedsP"), (st, b))
bad["groups"][0]["relations"][0]["annotations"] = ["acmeGibtsNicht"]
st, b, _h = call("POST", "/twin/v1/types", data=bad)
ok("A3 unbekannte Annotation 404 mit Namen", st == 404 and "acmeGibtsNicht" in err(b), (st, b))
bad["groups"][0]["relations"][0]["annotations"] = "acmeNote"
st, b, _h = call("POST", "/twin/v1/types", data=bad)
ok("A3b annotations ist eine Liste, sonst 400", st == 400, (st, b))

# values on the edge
call("PUT", "/twin/v1/objects/by-key/P1", data={"type": "t.acme.Bpump", "title": "Pumpe 1",
                                                 "groups": {"acme.core": {"attributes": {"acmeNote": "alt"}}}})
st, b, _h = call("PUT", "/twin/v1/objects/by-key/P2", data={
    "type": "t.acme.Bpump", "title": "Pumpe 2", "groups": {"acme.core": {
        "attributes": {}, "relations": [{"key": "acmeFeeds", "target_key": "P1",
                                         "annotations": {"acmeDepKind": "FS"}}]}}})
ok("A4 Kante mit deklarierter Annotation geschrieben", st == 201, (st, b))
st, b, _h = call("PUT", "/twin/v1/objects/by-key/P3", data={
    "type": "t.acme.Bpump", "title": "Pumpe 3", "groups": {"acme.core": {
        "attributes": {}, "relations": [{"key": "acmeFeeds", "target_key": "P1",
                                         "annotations": {"acmeLag": 3}}]}}})
ok("A4b nicht deklarierte Annotation 400 mit Namen", st == 400 and "acmeLag" in err(b), (st, b))
st, b, _h = call("PUT", "/twin/v1/objects/by-key/P3", data={
    "type": "t.acme.Bpump", "title": "Pumpe 3", "groups": {"acme.core": {
        "attributes": {}, "relations": [{"key": "acmeFeeds", "target_key": "P1",
                                         "annotations": {"acmeDepKind": "XX"}}]}}})
ok("A4c Wert ausserhalb der Werteliste 400", st == 400, (st, b))

grow = json.loads(json.dumps(TYPES))
grow["groups"][0]["relations"][0]["annotations"].append(
    {"key": "acmeLag", "value_type": "int", "unit": "d"})
st, b, _h = call("POST", "/twin/v1/types", data=grow)
ok("A5 eigener Beziehungstyp waechst (extend_tenant_type nimmt Beziehungstypen)",
   st == 201 and "acmeFeeds (+acmeLag)" in (b.get("created") or [])
   and defn("acmeFeeds").get("annotations") == ["acmeDepKind", "acmeNote", "acmeLag"]
   and defn("acmeFeeds").get("from") == "t.acme.Bpump", (st, b, defn("acmeFeeds")))
st, b, _h = call("PUT", "/twin/v1/objects/by-key/P3", data={
    "type": "t.acme.Bpump", "title": "Pumpe 3", "groups": {"acme.core": {
        "attributes": {}, "relations": [{"key": "acmeFeeds", "target_key": "P1",
                                         "annotations": {"acmeLag": 3}}]}}})
ok("A5b ... danach traegt die Kante den neuen Wert", st == 201, (st, b))
st, b, _h = call("POST", "/twin/v1/types", data=TYPES)
ok("A6 weniger Annotationen aendert nichts",
   st == 200 and len(defn("acmeFeeds").get("annotations")) == 3, (st, b))

side = {"on": "t.acme.Bpump", "groups": [{"key": "other.side", "title": "Seite",
        "relations": [{"key": "acmeFeeds", "to": "t.acme.Bpump",
                       "annotations": [{"key": "otherFlag", "value_type": "bool"}]}]}]}
st, b, _h = call("POST", "/twin/v1/types", who="other", data=side)
ok("A7 ein anderer Client ergaenzt keine Annotation: 403 mit Urheber, nichts registriert",
   st == 403 and "client:con" in err(b) and "otherFlag" in err(b)
   and not defn("otherFlag") and not defn("other.side"), (st, b))
side["groups"][0]["relations"][0]["annotations"] = ["acmeNote"]
st, b, _h = call("POST", "/twin/v1/types", who="other", data=side)
ok("A7b ... mit schon deklarierten Annotationen darf er den Typ wiederverwenden",
   st == 201 and defn("other.side").get("relations") == ["acmeFeeds"], (st, b))

st, b, _h = call("GET", "/twin/v1/model")
rel = (b.get("relations") or {}).get("acmeFeeds") or {}
ok("A8 Modell: Annotationen mit Typ, inverser Titel, tragende Gruppen",
   st == 200 and [x["key"] for x in rel.get("annotations") or []]
   == ["acmeDepKind", "acmeNote", "acmeLag"]
   and (rel.get("annotations") or [{}])[0].get("values") == ["FS", "SS"]
   and rel.get("title_inverse") == "wird gespeist von"
   and sorted(rel.get("groups") or []) == ["acme.core", "other.side"], rel)
ok("A8b ... der Gruppen-Eintrag bleibt ohne 'relations' (Replik einer Freigabe)",
   "relations" not in ((b.get("groups") or {}).get("acme.core") or {}), b.get("groups"))

# ======================================================== dry run (§2.44)
n0 = events()
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "d1", "dry_run": True, "operations": [
    {"op": "upsert", "key": "P9", "type": "t.acme.Bpump", "title": "Neu",
     "groups": {"acme.core": {"attributes": {"acmeNote": "x"}}}},
    {"op": "group", "key": "NOPE", "group": "acme.core", "attributes": {}},
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "geaendert"}},
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "geaendert"}}]})
res = b.get("results") or [] if isinstance(b, dict) else []
ok("D1 Probelauf: 200, alle Operationen versucht, Abweisung mit Nummer",
   st == 200 and b.get("dry_run") is True and b.get("ok") is False and len(res) == 4
   and res[0].get("created") is True and res[1].get("refused") is True
   and [r["operation"] for r in b.get("refused")] == [2]
   and b["refused"][0].get("code") == 404, (st, b))
ok("D1b ... geaendert vs. unveraendert sichtbar (written >0, dann 0)",
   len(res) == 4 and res[2].get("written", 0) > 0 and res[3].get("written") == 0, res)
st2, _b2, _h2 = by_key("P9")
st3, b3, _h3 = by_key("P1")
ok("D2 ... nichts bleibt: kein Objekt, kein Wert, kein Ereignis",
   st2 == 404 and "geaendert" not in json.dumps(b3) and events() == n0, (st2, events(), n0))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "d1", "operations": [
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "echt"}}]})
ok("D3 ... die Kennung ist frei: derselbe Stapel laeuft danach echt",
   st == 200 and b.get("replayed") is False, (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "d1", "dry_run": True, "operations": [
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "x"}}]})
ok("D4 Probelauf mit gelaufener Kennung antwortet replayed", st == 200 and b.get("replayed") is True,
   (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "d5", "dry_run": "ja", "operations": [
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {}}]})
ok("D5 dry_run ist true oder false, sonst 400", st == 400, (st, b))

# ======================================================== versions per operation (§2.44)
st, b, h = by_key("P1")
ver = int(h["ETag"].strip('"'))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v1", "operations": [
    {"op": "group", "key": "P2", "group": "acme.core", "attributes": {"acmeNote": "zwei"}},
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "neu"},
     "if_match": ver - 1}]})
st2, b2, _h2 = by_key("P2")
ok("V1 veraltetes if_match: ganzer Stapel 412 mit Nummer und Version, nichts geschrieben",
   st == 412 and b.get("operation") == 2 and b.get("version") == ver
   and "operation 2" in err(b) and "zwei" not in json.dumps(b2), (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v2", "operations": [
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "neu"},
     "if_match": f'"{ver}"'}]})
ok("V2 if_match als \"Zahl\" haelt", st == 200, (st, b))
st, b, h = by_key("P1")
ver = int(h["ETag"].strip('"'))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v3", "operations": [
    {"op": "status", "key": "P1", "to": "x", "if_match": [ver - 5, ver]}]})
ok("V3 if_match als Liste: die Pruefung haelt, die Operation selbst entscheidet",
   st != 412, (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v4", "operations": [
    {"op": "retire", "key": "P1", "if_match": "abc"}]})
ok("V4 kaputtes if_match 400", st == 400 and "if_match" in err(b), (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v5", "operations": [
    {"op": "upsert", "key": "P1", "type": "t.acme.Bpump", "title": "Pumpe 1",
     "if_none_match": "*", "groups": {"acme.core": {"attributes": {}}}}]})
ok("V5 if_none_match * an vorhandenem Schluessel 412", st == 412 and b.get("operation") == 1,
   (st, b))
st, b, _h = call("POST", "/twin/v1/batch", data={"id": "v6", "dry_run": True, "operations": [
    {"op": "group", "key": "P1", "group": "acme.core", "attributes": {"acmeNote": "y"},
     "if_match": 1},
    {"op": "upsert", "key": "P8", "type": "t.acme.Bpump", "title": "Acht", "if_none_match": "*",
     "groups": {"acme.core": {"attributes": {}}}}]})
ok("V6 Probelauf: veraltet ist eine Zeile mit 412 und Version, der Rest laeuft",
   st == 200 and b.get("refused", [{}])[0].get("code") == 412
   and b["refused"][0].get("version") == ver and b["results"][1].get("created") is True, (st, b))
st, b, _h = call("PUT", "/twin/v1/objects/by-key/P1", data={"type": "t.acme.Bpump",
                 "title": "Pumpe 1", "groups": {}}, headers={"If-None-Match": "*"})
st2, b2, _h2 = call("PUT", "/twin/v1/objects/by-key/P1", data={"type": "t.acme.Bpump",
                    "title": "Pumpe 1", "groups": {}}, headers={"If-Match": '"1"'})
oid = by_key("P1")[1].get("id")
st3, b3, _h3 = call("PUT", f"/twin/v1/objects/{oid}/groups/acme.core",
                    data={"attributes": {"acmeNote": "z"}}, headers={"If-Match": '"1"'})
ok("V7 die Header-Wege antworten wie vorher (If-None-Match, If-Match: 412 mit Version)",
   st == 412 and st2 == 412 and st3 == 412 and b3.get("version") == ver
   and "operation" not in b3, (st, st2, st3, b3))

method, path, body = v1_mcp.write_for("twin_batch", {"id": "m1", "dry_run": True,
                                                     "operations": [{"op": "group"}]}, None)
ok("V8 MCP twin_batch reicht dry_run durch", path == "/twin/v1/batch"
   and body.get("dry_run") is True, (method, path, body))

# ======================================================== browsers (§2.45)
rv = c.open("/twin/v1/objects", method="OPTIONS", headers={
    "Origin": BDT, "Access-Control-Request-Method": "GET",
    "Access-Control-Request-Headers": "authorization"})
ok("C1 Vorabfrage einer genannten Herkunft: 204 mit Freigabe, ohne Schluessel",
   rv.status_code == 204 and rv.headers.get("Access-Control-Allow-Origin") == BDT
   and "If-Match" in rv.headers.get("Access-Control-Allow-Headers", "")
   and "PUT" in rv.headers.get("Access-Control-Allow-Methods", "")
   and rv.headers.get("Access-Control-Allow-Credentials") is None, dict(rv.headers))
rv = c.open("/twin/v1/objects", method="OPTIONS", headers={"Origin": "https://evil.example"})
ok("C2 fremde Herkunft: 403 ohne Freigabe", rv.status_code == 403
   and "Access-Control-Allow-Origin" not in rv.headers, dict(rv.headers))
rv = c.open("/twin/v1/objects", method="OPTIONS", headers={"Origin": "*"})
ok("C2b der Stern im Eintrag gilt nie", rv.status_code == 403, rv.status_code)
st, b, h = call("GET", "/twin/v1/objects/by-key/P1", headers={"Origin": DEV})
ok("C3 Antwort an den Client der Herkunft: Freigabe, ETag lesbar, Vary",
   st == 200 and h.get("Access-Control-Allow-Origin") == DEV
   and "ETag" in h.get("Access-Control-Expose-Headers", "") and "Origin" in h.get("Vary", ""),
   dict(h))
st, b, h = call("GET", "/twin/v1/types", who="other", headers={"Origin": BDT})
ok("C4 ein anderer Client mit dieser Herkunft: keine Freigabe",
   st == 200 and "Access-Control-Allow-Origin" not in h, dict(h))
st, b, h = call("GET", "/twin/v1/types", headers={"Origin": BDT})
st2, b2, h2 = call("GET", "/twin/v1/objects/by-key/NOPE", headers={"Origin": BDT})
ok("C5 auch eine Abweisung des Zwillings traegt die Freigabe (die Seite liest den Satz)",
   h.get("Access-Control-Allow-Origin") == BDT and st2 == 404
   and h2.get("Access-Control-Allow-Origin") == BDT, (dict(h2), b2))
rv = c.open("/twin/v1/inbound/con/x", method="OPTIONS", headers={"Origin": BDT})
ok("C6 der Eingang /twin/v1/inbound bleibt ohne CORS",
   "Access-Control-Allow-Origin" not in rv.headers, (rv.status_code, dict(rv.headers)))

# appctl writes what the twin reads
a.APPS_DIR = APPS
a.TWIN_CLIENTS_FILE = twin.CLIENTS_FILE
a.audit_tenant = lambda *x, **k: None
okw, msg = a.twin_client_origins("other", "m1", "https://Tool.Example.org/ , http://127.0.0.1:8080")
recs = json.load(open(twin.CLIENTS_FILE))["clients"]
ok("C7 appctl: Herkuenfte klein, ohne Schraegstrich, als Liste",
   okw and recs["other"].get("origins") == ["https://tool.example.org", "http://127.0.0.1:8080"],
   (okw, msg, recs["other"]))
bad_ones = ["https://x.org/pfad", "http://example.org", "*", "https://*.example.org",
            "ftp://x.org"]
ok("C8 appctl: Pfad, http ausser localhost, Stern, Joker, ftp abgewiesen",
   all(not a.twin_client_origins("other", "m1", o)[0] for o in bad_ones),
   [a.twin_client_origins("other", "m1", o) for o in bad_ones])
ok("C8b ... zu viele (11) abgewiesen",
   not a.twin_client_origins("other", "m1", [f"https://h{i}.org" for i in range(11)])[0])
ok("C8c ... fremder Mandant: kein Client", not a.twin_client_origins("other", "m2", BDT)[0])
okw, msg = a.twin_client_origins("other", "m1", "")
ok("C9 leer nimmt die Herkuenfte weg",
   okw and "origins" not in json.load(open(twin.CLIENTS_FILE))["clients"]["other"], msg)
ok("C10 zwei Orte, ein Muster: appctl und Zwilling",
   a.TWIN_ORIGIN_RE.pattern == twin.ORIGIN_RE.pattern)

# the erase CLI after a done erasure (found measuring 0.1.505: 0.1.504 called
# it "no answer" because only the preview carries 'object')
import contextlib  # noqa: E402
import io  # noqa: E402
import types as _types  # noqa: E402

a.has_profile = lambda p: True
a._store_running = lambda: True
a.resolve_tenant_arg = lambda t: "m1"
a._twin_erase_call = lambda req: {"type": "t.acme.Bpump", "objects": 1, "rows": 8,
                                  "whole": True, "series": 0, "shares": 0, "note_paths": []}
buf = io.StringIO()
try:
    with contextlib.redirect_stdout(buf):
        a.twin_erase_cli(_types.SimpleNamespace(
            action="erase", arg1="urn:oaap:obj:acf8316d-d2bc-4caa-b8de-942698a46bba",
            tenant="acme", confirm="Pumpe 1", reason="Test", whole=True), "root")
    erased = buf.getvalue()
except SystemExit:
    erased = "die: " + buf.getvalue()
ok("E1 erase-CLI: eine erledigte Loeschung meldet 'Erased', nicht 'keine Antwort'",
   erased.startswith("Erased: 1 object(s)"), erased)

print()
print("all checks passed" if not fails else f"{fails} check(s) FAILED: {' '.join(FAILED)}")
sys.exit(1 if fails else 0)
