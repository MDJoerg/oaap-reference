#!/usr/bin/env python3
"""Was ein Connector an der Tür /twin/v1 braucht (oaap.data.twin 0.31 §2.40-§2.42).

Festgehalten wird:

- Liste über mehrere Typen und über alle lesbaren Typen; ein fremder Typ 400;
- Wörter `q` im Titel und in Text-/Auswahlwerten, nie in persönlichen
  Attributen; `qin=title` nur im Titel;
- `any` (eins muss gelten) neben `where` (alle müssen gelten);
- Status: Filter, unbekannter Wert 400, der Status steht in jeder Zeile;
- Ordnung title, -title, created, -created: mit Blätter-Marke vollständig und
  ohne Doppelte; eine Marke einer anderen Ordnung 400; `count`;
- Version: ETag beim Lesen, `version` in der Liste, keine bei `at`;
  If-Match hält, veraltet 412 ohne Schreiben, `*`, kaputt 400;
  If-None-Match: * legt nur an; die Schreibung einer Person bewegt die Version;
- semantische IDs an Gruppe, Attribut, Beziehung: geprüft, im Modell gelesen,
  an eigener Gruppe nachgetragen, nie geändert.

Aufruf: TS_DSN=... python3 test/test_twin_connector.py   (im Linux-Runner)
"""
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-conn-"))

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

tr.FEED_LAG_S = 0

DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_c1")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_c1"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_c1"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_c1')
                   THEN CREATE ROLE "twin_c1" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
twin.TENANTS_FILE = os.path.join(APPS, "tenants.json")
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump({"clients": {"con": {"tenant": "c1", "reads": [], "models": True},
                           "other": {"tenant": "c1", "reads": [], "models": True}}}, f)
with open(twin.TENANTS_FILE, "w") as f:
    json.dump({"tenants": {"c1": {"label": "acme"}}}, f)
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {}}, f)


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
c = twin.app.test_client()
twin.INTERNAL_KEY = "k"
PERSON = {"X-OAAP-Person-User": "jo", "X-OAAP-Person-Tenant": "c1",
          "X-OAAP-Person-Roles": "tenant_admin", twin.INTERNAL_HEADER: "k"}


def call(method, path, who="con", data=None, headers=None):
    h = {"X-OAAP-User": f"client:{who}"}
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


# ======================================================== semantic ids (§2.42)
NP = "https://admin-shell.io/zvei/nameplate/2/0/Nameplate"
PUMP = {"object_type": {"key": "Pump", "title": "Pumpe",
                        "status": {"values": ["planned", "active", "retired"],
                                   "transitions": [{"from": "planned", "to": "active"},
                                                   {"from": "active", "to": "retired"}]}},
        "groups": [{"key": "acme.plate", "title": "Typenschild", "semantic_id": NP,
                    "attributes": [
                        {"key": "acmeMaker", "value_type": "text",
                         "semantic_id": "0173-1#02-AAO677#002"},
                        {"key": "acmeColour", "value_type": "enum",
                         "values": ["red", "blue"]},
                        {"key": "acmeOwnerMail", "value_type": "text", "personal": True},
                        {"key": "acmePower", "value_type": "decimal", "unit": "kW"}],
                    "relations": [{"key": "acmeFeeds", "to": "Pump",
                                   "semantic_id": "oaap-aas:Plant/1/0/Feeds"}]}]}
VALVE = {"object_type": {"key": "Valve", "title": "Ventil"},
         "groups": [{"key": "acme.valve", "attributes": [
             {"key": "acmeMaker", "value_type": "text",
              "semantic_id": "0173-1#02-AAO677#002"}]}]}
PT, VT = "t.acme.Pump", "t.acme.Valve"

bad = json.loads(json.dumps(PUMP))
bad["groups"][0]["attributes"][0]["semantic_id"] = "kein Bezeichner"
n0 = len(q("SELECT key FROM oaap_model.type_definitions"))
st, b, _h = call("POST", "/twin/v1/types", data=bad)
ok("S1 KÖDER eine semantische ID, die keine ist: 400 mit Satz, nichts registriert",
   st == 400 and "semantic_id" in err(b)
   and len(q("SELECT key FROM oaap_model.type_definitions")) == n0, (st, b))
st, b, _h = call("POST", "/twin/v1/types", data=PUMP)
ok("S2 Gruppe, Attribut und Beziehung tragen ihre semantische ID",
   st == 201 and defn("acme.plate").get("semantic_id") == NP
   and defn("acmeMaker").get("semantic_id") == "0173-1#02-AAO677#002"
   and defn("acmeFeeds").get("semantic_id") == "oaap-aas:Plant/1/0/Feeds", (st, b))
st, b, _h = call("POST", "/twin/v1/types", data=VALVE)
ok("S3 dasselbe Attribut mit derselben ID wird wiederverwendet", st == 201
   and "acmeMaker" in b.get("reused", []), (st, b))
v2 = json.loads(json.dumps(VALVE))
v2["groups"][0]["attributes"][0]["semantic_id"] = "0173-1#02-AAO999#001"
st, b, _h = call("POST", "/twin/v1/types", data=v2)
ok("S4 KÖDER dasselbe Attribut mit anderer ID: 409", st == 409 and "acmeMaker" in err(b),
   (st, b))
v3 = {"on": VT, "groups": [{"key": "acme.valve", "attributes": [
    {"key": "acmePower", "value_type": "decimal", "unit": "kW",
     "semantic_id": "0173-1#02-AAA111#001"}]}]}
st, b, _h = call("POST", "/twin/v1/types", data=v3)
ok("S5 KÖDER eine ID an einem Attribut, das ohne registriert ist: 409",
   st == 409 and "without a semantic_id" in err(b), (st, b))
st, b, _h = call("POST", "/twin/v1/types", data={"on": VT, "groups": [
    {"key": "acme.valve", "semantic_id": "oaap-aas:Valve/1/0"}]})
ok("S6 eigene Gruppe ohne ID: die ID wird nachgetragen",
   st == 201 and defn("acme.valve").get("semantic_id") == "oaap-aas:Valve/1/0", (st, b))
st, b, _h = call("POST", "/twin/v1/types", data={"on": VT, "groups": [
    {"key": "acme.valve", "semantic_id": "oaap-aas:Valve/2/0"}]})
ok("S7 KÖDER eine andere ID an der Gruppe: 409, die alte bleibt",
   st == 409 and defn("acme.valve").get("semantic_id") == "oaap-aas:Valve/1/0", (st, b))
st, b, _h = call("POST", "/twin/v1/types", data={"object_type": {
    "key": "Valve", "semantic_id": "https://example.org/ids/Valve"}})
ok("S8 eigener Objekttyp ohne ID: nachgetragen",
   st == 201 and defn(VT).get("semantic_id") == "https://example.org/ids/Valve", (st, b))
st, b, _h = call("POST", "/twin/v1/types", who="other", data={"on": VT, "groups": [
    {"key": "acme.other"}]})
st2, b2, _h = call("POST", "/twin/v1/types", who="other", data={"object_type": {
    "key": "Valve", "semantic_id": "https://example.org/x"}})
ok("S9 KÖDER ein anderer Client trägt am fremden Typ nichts nach (403)",
   st2 == 403 and not defn(VT).get("semantic_id", "").endswith("/x"), (st2, b2))
st, b, _h = call("GET", "/twin/v1/model")
plate = (b.get("groups") or {}).get("acme.plate", {}) if isinstance(b, dict) else {}
maker = [x for x in plate.get("attributes", []) if x["key"] == "acmeMaker"]
feeds = (b.get("relations") or {}).get("acmeFeeds", {}) if isinstance(b, dict) else {}
ok("S10 das Modell liest semantic_id und semantic_iri an Gruppe, Attribut, Beziehung",
   st == 200 and plate.get("semantic_iri") == NP and maker
   and maker[0].get("semantic_iri") == "0173-1#02-AAO677#002"
   and feeds.get("semantic_id") == "oaap-aas:Plant/1/0/Feeds"
   and feeds.get("semantic_iri", "").endswith("/Plant/1/0/Feeds")
   and feeds["semantic_iri"].startswith("http"), (st, plate, feeds))

# ============================================================== objects
def put(key, title, attrs, typ=PT, group="acme.plate", headers=None, rels=None):
    g = {"attributes": attrs}
    if rels:
        g["relations"] = rels
    return call("PUT", f"/twin/v1/objects/by-key/{key}",
                data={"type": typ, "title": title, "groups": {group: g}}, headers=headers)


ids = {}
for k, t, attrs in (("P1", "Kühlpumpe Nord", {"acmeMaker": "Grundfos", "acmeColour": "red",
                                              "acmePower": 5.5,
                                              "acmeOwnerMail": "meier@example.org"}),
                    ("P2", "Kühlpumpe Süd", {"acmeMaker": "KSB", "acmeColour": "blue",
                                             "acmePower": 7}),
                    ("P3", "Zulaufpumpe", {"acmeMaker": "Grundfos", "acmeColour": "blue",
                                           "acmePower": 2}),
                    ("P4", "Abwasserpumpe", {"acmeMaker": "Wilo", "acmePower": 11})):
    st, b, _h = put(k, t, attrs)
    ids[k] = b.get("id")
    time.sleep(0.02)
st, b, _h = put("V1", "Ventil Nord", {"acmeMaker": "Grundfos"}, typ=VT, group="acme.valve")
ids["V1"] = b.get("id")
ok("O1 vier Pumpen und ein Ventil angelegt", all(ids.values()) and len(ids) == 5, ids)
st, b, _h = call("POST", f"/twin/v1/objects/{ids['P2']}/status", data={"to": "active"})


def titles(b):
    return [o["title"] for o in b.get("objects", [])] if isinstance(b, dict) else b


# ============================================================= lists (§2.40)
st, b, _h = call("GET", f"/twin/v1/objects?type={PT},{VT}&fields=")
ok("L1 zwei Typen in einem Aufruf", st == 200 and len(b["objects"]) == 5, (st, b))
st, b, _h = call("GET", "/twin/v1/objects?fields=")
ok("L2 ohne type: alle lesbaren Typen", st == 200 and len(b["objects"]) == 5, (st, b))
st, b, _h = call("GET", "/twin/v1/objects?type=Site")
ok("L3 KÖDER ein Typ, den es nicht liest: 400 mit Satz", st == 400 and "Site" in err(b),
   (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=kühlpumpe")
ok("L4 q im Titel, ohne Rücksicht auf Groß/klein",
   st == 200 and sorted(titles(b)) == ["Kühlpumpe Nord", "Kühlpumpe Süd"], (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=grundfos")
ok("L5 q in einem Textwert (Hersteller), über beide Typen",
   st == 200 and sorted(titles(b)) == ["Kühlpumpe Nord", "Ventil Nord", "Zulaufpumpe"], (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=nord+grundfos")
ok("L6 jedes Wort muss vorkommen (Titel und Wert gemischt)",
   st == 200 and sorted(titles(b)) == ["Kühlpumpe Nord", "Ventil Nord"], (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=meier")
ok("L7 KÖDER ein persönliches Attribut wird nie durchsucht", st == 200 and titles(b) == [],
   (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=grundfos&qin=title")
ok("L8 qin=title: nur Titel", st == 200 and titles(b) == [], (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=blue")
ok("L9 q in einem Auswahlwert", st == 200
   and sorted(titles(b)) == ["Kühlpumpe Süd", "Zulaufpumpe"], (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&any=acme.plate.acmeMaker=KSB"
                         "&any=acme.plate.acmeMaker=Wilo")
ok("L10 any: eins von beiden", st == 200
   and sorted(titles(b)) == ["Abwasserpumpe", "Kühlpumpe Süd"], (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&any=acme.plate.acmeMaker=KSB"
                         "&any=acme.plate.acmeMaker=Wilo&where=acme.plate.acmePower>8")
ok("L11 where und any zusammen", st == 200 and titles(b) == ["Abwasserpumpe"], (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&status=active")
ok("L12 Status-Filter", st == 200 and titles(b) == ["Kühlpumpe Süd"], (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&status=planned")
ok("L13 der Anfangsstatus zählt für Objekte ohne Wechsel",
   st == 200 and len(b["objects"]) == 3 and "Kühlpumpe Süd" not in titles(b), (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&status=kaputt")
ok("L14 KÖDER ein Status, den kein Typ erklärt: 400 mit den erklärten Werten",
   st == 400 and "planned" in err(b), (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT},{VT}&fields=")
rows = {o["title"]: o for o in b["objects"]}
ok("L15 jede Zeile eines Typs mit Status trägt ihn, ein Typ ohne nicht",
   rows["Kühlpumpe Süd"].get("status", {}).get("value") == "active"
   and rows["Zulaufpumpe"].get("status", {}).get("value") == "planned"
   and "status" not in rows["Ventil Nord"], rows)
ok("L16 jede Zeile einer aktuellen Liste trägt ihre Version",
   all(isinstance(o.get("version"), int) and o["version"] > 0 for o in b["objects"]), b)
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&fields=&at=2999-01-01")
ok("L17 mit at keine Version", st == 200 and all("version" not in o for o in b["objects"]),
   b)


def walk(order, limit=2):
    got, cur, pages = [], None, 0
    while pages < 10:
        url = f"/twin/v1/objects?fields=&order={order}&limit={limit}" + (
            f"&cursor={cur}" if cur else "")
        st, b, _h = call("GET", url)
        if st != 200:
            return st, b
        got += titles(b)
        cur = b["next"]
        pages += 1
        if not cur:
            break
    return 200, got


all_titles = sorted(["Kühlpumpe Nord", "Kühlpumpe Süd", "Zulaufpumpe", "Abwasserpumpe",
                     "Ventil Nord"])
created_order = ["Kühlpumpe Nord", "Kühlpumpe Süd", "Zulaufpumpe", "Abwasserpumpe",
                 "Ventil Nord"]
for order, want in (("title", all_titles), ("-title", all_titles[::-1]),
                    ("created", created_order), ("-created", created_order[::-1])):
    st, got = walk(order)
    ok(f"L18 order={order}: seitenweise vollständig, ohne Doppelte, in Ordnung",
       st == 200 and got == want, (st, got))
st, b, _h = call("GET", "/twin/v1/objects?fields=&order=created&limit=2")
st2, b2, _h = call("GET", f"/twin/v1/objects?fields=&order=title&cursor={b.get('next')}")
ok("L19 KÖDER eine Marke einer anderen Ordnung: 400", st2 == 400 and "order" in err(b2),
   (st2, b2))
st, b, _h = call("GET", "/twin/v1/objects?fields=&order=sideways")
ok("L20 KÖDER eine unbekannte Ordnung: 400", st == 400, (st, b))
st, b, _h = call("GET", "/twin/v1/objects?q=pumpe&count=true&limit=1&fields=")
ok("L21 count zählt alle Treffer, nicht die Seite",
   st == 200 and b.get("count") == 4 and b.get("count_exact") is True
   and len(b["objects"]) == 1 and b["next"], (st, b))
st, b, _h = call("GET", "/twin/v1/objects?count=true&limit=2&fields=")
ok("L22 count ohne Filter", st == 200 and b.get("count") == 5, (st, b))
st, b, _h = call("GET", f"/twin/v1/objects?type={PT}&limit=2")
cur1 = b.get("next")
old_cursor = tr.encode_cursor(b["objects"][1]["title"], b["objects"][1]["id"].rsplit(":", 1)[-1])
st2, b2, _h = call("GET", f"/twin/v1/objects?type={PT}&cursor={old_cursor}")
ok("L23 die Marke von 0.11 ([Titel, id]) gilt weiter für die Ordnung nach Titel",
   st2 == 200 and len(b2["objects"]) == 2 and cur1, (st2, b2))

# ============================================================ versions (§2.41)
P1 = ids["P1"]
st, b, h = call("GET", f"/twin/v1/objects/{P1}")
etag = h.get("ETag")
ok("V1 Lesen antwortet ETag und version, gleich",
   st == 200 and etag == f'"{b.get("version")}"' and b["version"] > 0, (st, etag, b))
st, b, h = call("GET", "/twin/v1/objects/by-key/P1")
ok("V2 auch über den eigenen Schlüssel", st == 200 and h.get("ETag") == etag, (st, h.get("ETag")))
st, b, h = call("GET", f"/twin/v1/objects/{P1}?at=2999-01-01")
ok("V3 mit at kein ETag", st == 200 and not h.get("ETag") and "version" not in b, (h, b))
st, b, h = call("PUT", f"/twin/v1/objects/{P1}/groups/acme.plate",
                data={"attributes": {"acmePower": 6}}, headers={"If-Match": etag})
etag2 = h.get("ETag")
ok("V4 If-Match mit der gelesenen Version: geschrieben, neue Version",
   st == 200 and b.get("written") == 1 and etag2 and etag2 != etag
   and b.get("version") == int(etag2.strip('"')), (st, b, etag2))
before = q("SELECT count(*) AS n FROM twin_c1.attributes")[0]["n"]
st, b, h = call("PUT", f"/twin/v1/objects/{P1}/groups/acme.plate",
                data={"attributes": {"acmePower": 9}}, headers={"If-Match": etag})
ok("V5 KÖDER If-Match mit der alten Version: 412, nichts geschrieben, aktuelle Version genannt",
   st == 412 and b.get("version") == int(etag2.strip('"')) and h.get("ETag") == etag2
   and q("SELECT count(*) AS n FROM twin_c1.attributes")[0]["n"] == before, (st, b))
st, b, h = call("PUT", f"/twin/v1/objects/{P1}/groups/acme.plate",
                data={"attributes": {"acmePower": 6}}, headers={"If-Match": "*"})
ok("V6 If-Match: * verlangt nur, dass es das Objekt gibt (200, nichts geändert)",
   st == 200 and b.get("written") == 0, (st, b))
st, b, h = call("PUT", f"/twin/v1/objects/{P1}/groups/acme.plate",
                data={"attributes": {"acmePower": 6}}, headers={"If-Match": "W/x"})
ok("V7 KÖDER ein kaputtes ETag: 400", st == 400, (st, b))
st, b, h = put("P1", "Kühlpumpe Nord", {"acmePower": 6}, headers={"If-None-Match": "*"})
ok("V8 KÖDER If-None-Match: * auf einen vorhandenen Schlüssel: 412", st == 412
   and b.get("version"), (st, b))
st, b, h = put("P9", "Neue Pumpe", {"acmePower": 1}, headers={"If-None-Match": "*"})
ok("V9 If-None-Match: * auf einen neuen Schlüssel: 201 mit ETag", st == 201 and h.get("ETag"),
   (st, b))
st, b, h = put("P8", "Gibt es nicht", {"acmePower": 1}, headers={"If-Match": '"1"'})
ok("V10 KÖDER If-Match auf einen Schlüssel ohne Objekt: 412, nichts angelegt",
   st == 412 and not q("SELECT 1 FROM twin_c1.source_keys WHERE source_key = 'P8'"), (st, b))
st, b, h = put("P1", "Kühlpumpe Nord", {"acmePower": 7}, headers={"If-Match": etag2})
etag3 = h.get("ETag")
ok("V11 Upsert mit If-Match", st == 200 and etag3 and etag3 != etag2, (st, b))
st, b, h = call("POST", f"/twin/v1/objects/{P1}/status", data={"to": "active"},
                headers={"If-Match": etag2})
ok("V12 KÖDER Status mit alter Version: 412, Status unverändert",
   st == 412 and not q("SELECT 1 FROM twin_c1.statuses s JOIN twin_c1.objects o "
                       "ON o.id = s.object_id WHERE o.title = 'Kühlpumpe Nord'"), (st, b))
st, b, h = call("POST", f"/twin/v1/objects/{P1}/status", data={"to": "active"},
                headers={"If-Match": etag3})
etag4 = h.get("ETag")
ok("V13 Status mit aktueller Version: geschrieben, neue Version", st == 200
   and b.get("written") is True and etag4 != etag3, (st, b))
rv = c.post("/internal/twin/types", headers=PERSON, json={
    "on": PT, "group_key": "acme.notes", "attributes": [{"key": "acmeNote",
                                                          "value_type": "text"}]})
rv2 = c.put(f"/internal/twin/objects/{P1}/groups/acme.notes", headers=PERSON,
            json={"attributes": {"acmeNote": "läuft heiß"}})
st, b, h = call("POST", f"/twin/v1/objects/{P1}/retire", data={"reason": "x"},
                headers={"If-Match": etag4})
ok("V14 die Schreibung einer Person bewegt die Version: Stilllegen mit der alten 412",
   rv2.status_code == 204 and st == 412, (rv.status_code, rv2.status_code, st, b))
st0, b0, h0 = call("GET", f"/twin/v1/objects/{P1}")
st, b, h = call("POST", f"/twin/v1/objects/{P1}/retire", data={"reason": "x"},
                headers={"If-Match": h0.get("ETag")})
ok("V15 Stilllegen mit der frischen Version", st == 200 and b.get("written") is True, (st, b))
st, b, h = call("GET", "/twin/v1/openapi.json")
params = [p["name"] for p in b["paths"]["/objects"]["get"]["parameters"]]
put_params = [p["name"] for p in b["paths"]["/objects/by-key/{key}"]["put"]["parameters"]]
ok("V16 die OpenAPI beschreibt q, any, status, order, count und If-Match/If-None-Match",
   {"q", "qin", "any", "status", "order", "count"} <= set(params)
   and {"If-Match", "If-None-Match"} <= set(put_params), (params, put_params))

print(f"\n{'ALLE GRÜN' if not fails else f'{fails} ROT: ' + ', '.join(FAILED)}")
sys.exit(1 if fails else 0)
