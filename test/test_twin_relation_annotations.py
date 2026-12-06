#!/usr/bin/env python3
"""Attribute an Beziehungen (RFC-0125 §8, D6; oaap.data.twin 0.24) -- gegen eine
echte PostgreSQL, geschrieben mit der Rolle des Mandanten.

Festgehalten wird:

- das Manifest: `annotations` an einem Beziehungstyp ist eine Liste von
  Attributschlüsseln, alles andere wird abgewiesen;
- eine App schreibt eine Zuständigkeit mit Rolle; sie kommt beim Lesen zurück
  (Objektseite des Zwillings und `/twin/v1`);
- eine nicht deklarierte Annotation wird mit ihrem Namen abgewiesen (vorher
  still verworfen, RFC-0123 S3); ein falscher Wert wird abgewiesen;
- dieselbe Rolle noch einmal schreibt nichts; eine andere Rolle beendet die
  alte Zeile und beginnt eine neue (Verlauf je Zeile);
- eine Beziehung ohne Annotation bleibt wie bisher;
- die Spalte kommt per Schema-Migration auch in ein altes Schema.

Aufruf: TS_DSN=... python3 test/test_twin_relation_annotations.py   (im Linux-Runner)
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-ann-"))

fails = 0
FAILED = []


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    if not cond:
        FAILED.append(f"{label}  -- {str(detail)[:300]}")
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

# ------------------------------------------------------------- the manifest
print("=== das Manifest ===")
base = {"data_model": {"relation_types": [
    {"key": "responsibleFor", "from": "Person", "to": "StockNode",
     "annotations": ["responsibilityRole"]}]}}
ok("annotations als Liste von Schlüsseln: gültig",
   not a.validate_data_model_sections(base), a.validate_data_model_sections(base))
for bad in ("responsibilityRole", ["ok", "nicht gültig"], [3]):
    m = json.loads(json.dumps(base))
    m["data_model"]["relation_types"][0]["annotations"] = bad
    ok(f"annotations {bad!r}: abgewiesen",
       any("annotations" in e for e in a.validate_data_model_sections(m)))

# ------------------------------------------------------------- the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_ra")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_ra"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_ra"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_ra')
                   THEN CREATE ROLE "twin_ra" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)
    cur.execute('GRANT USAGE ON SCHEMA oaap_model TO "twin_ra"')
    cur.execute('GRANT SELECT ON ALL TABLES IN SCHEMA oaap_model TO "twin_ra"')
    cur.execute('GRANT USAGE ON SCHEMA "twin_ra" TO "twin_ra"')


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


def typ(key, kind, d):
    q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
      "VALUES (%s, %s, 'app:bestand', 'bestand', '0.1.0', %s)", key, kind, json.dumps(d))
    if kind == "object_types":
        # as an install does: only the object types are activated for the
        # tenant, never the app's group types one by one (found 0.1.479)
        q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('ra', %s)", key)


typ("StockNode", "object_types", {"key": "StockNode", "title": "Bestandsposition",
                                  "status": {"values": ["ordered", "handed_over", "cancelled"],
                                             "initial": "ordered",
                                             "transitions": [
                                                 {"from": "ordered", "to": "handed_over",
                                                  "by": ["owner"]},
                                                 {"from": "ordered", "to": "cancelled",
                                                  "by": ["owner"]}]}})
typ("StockPerson", "object_types", {"key": "StockPerson", "title": "Ansprechpartner"})
typ("responsibilityRole", "attribute_types",
    {"key": "responsibilityRole", "value_type": "enum",
     "values": ["account_admin", "responsible"]})
typ("stockName", "attribute_types", {"key": "stockName", "value_type": "text"})
typ("responsibleFor", "relation_types",
    {"key": "responsibleFor", "from": "StockPerson", "to": "StockNode",
     "valid": True, "annotations": ["responsibilityRole"]})
typ("stockPartOf", "relation_types", {"key": "stockPartOf", "from": "StockNode", "to": "StockNode"})
typ("bestand.node", "group_types", {"key": "bestand.node", "on": "StockNode",
                                    "attributes": ["stockName"], "relations": ["stockPartOf"]})
typ("bestand.person", "group_types", {"key": "bestand.person", "on": "StockPerson",
                                      "attributes": ["stockName"],
                                      "relations": ["responsibleFor"]})
for t in ("StockNode", "StockPerson"):
    q("INSERT INTO oaap_model.bindings (instance, type_key, direction, role) "
      "VALUES ('bestand', %s, 'contributes', 'owner')", t)

APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
twin.TENANTS_FILE = os.path.join(APPS, "tenants.json")
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {"bestand": {"tenant": "ra", "app_id": "bestand"}}}, f)
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump({"clients": {}}, f)
with open(twin.TENANTS_FILE, "w") as f:
    json.dump({"tenants": {"ra": {"label": "ra"}}}, f)


def get_conn(tid):
    c_ = psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                          cursor_factory=psycopg2.extras.RealDictCursor)
    with c_.cursor() as cur:
        cur.execute(f'SET ROLE "twin_{tid}"')
    c_.commit()
    return c_


twin.get_conn = get_conn
c = twin.app.test_client()
twin.INTERNAL_KEY = "k"
APP = {"X-OAAP-User": "instance:bestand"}
PERSON = {"X-OAAP-Person-User": "jo", "X-OAAP-Person-Tenant": "ra",
          "X-OAAP-Person-Roles": "tenant_admin", twin.INTERNAL_HEADER: "k"}


def make(typ_, title, group, payload=None):
    rv = c.post("/twin/objects", headers=APP, json={
        "type": typ_, "title": title, "group": dict({"key": group}, **(payload or {}))})
    return rv


print("\n=== schreiben und lesen ===")
rv = make("StockNode", "Kunde Muster", "bestand.node", {"attributes": {"stockName": "Muster"}})
ok("Konto angelegt", rv.status_code == 201, rv.get_data(as_text=True)[:200])
acc = rv.get_json()["id"]
rv = make("StockNode", "Standort DE01", "bestand.node",
          {"relations": [{"key": "stockPartOf", "target": acc}]})
site = rv.get_json()["id"]
ok("Standort mit einfacher Beziehung angelegt", rv.status_code == 201)
rv = make("StockPerson", "Erika Beispiel", "bestand.person", {"relations": [
    {"key": "responsibleFor", "target": acc, "annotations": {"responsibilityRole": "account_admin"}}]})
ok("Ansprechpartner mit Zuständigkeit und Rolle angelegt", rv.status_code == 201,
   rv.get_data(as_text=True)[:300])
person = rv.get_json()["id"]
pid = person.rsplit(":", 1)[-1]
rows = q("SELECT rel_key, annotations, superseded_by FROM twin_ra.relations "
         "WHERE object_id = %s", pid)
ok("die Zeile trägt die Rolle", len(rows) == 1
   and rows[0]["annotations"] == {"responsibilityRole": "account_admin"}, rows)

rv = c.get(f"/internal/twin/objects/{pid}", headers=PERSON)
rels = (((rv.get_json() or {}).get("groups") or {}).get("bestand.person") or {}).get("relations") or []
ok("Objektseite: die Beziehung mit annotations", rels and rels[0].get("annotations")
   == {"responsibilityRole": "account_admin"}, rv.get_data(as_text=True)[:400])
rv = c.get(f"/twin/v1/objects/{pid}", headers=APP)
body = rv.get_json() or {}
rels = ((body.get("groups") or {}).get("bestand.person") or {}).get("relations") or []
ok("/twin/v1: die Beziehung mit annotations", rels and rels[0].get("annotations")
   == {"responsibilityRole": "account_admin"}, json.dumps(body)[:500])
sid = site.rsplit(":", 1)[-1]
rv = c.get(f"/twin/v1/objects/{sid}", headers=APP)
rels = (((rv.get_json() or {}).get("groups") or {}).get("bestand.node") or {}).get("relations") or []
ok("eine Beziehung ohne Annotation bleibt ohne den Schlüssel",
   rels and "annotations" not in rels[0], rels)

print("\n=== Abweisungen ===")
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json={"relations": [
    {"key": "responsibleFor", "target": site, "annotations": {"farbe": "blau"}}]})
ok("nicht deklarierte Annotation: 400 mit ihrem Namen", rv.status_code == 400
   and "'farbe'" in rv.get_data(as_text=True) and "responsibilityRole" in rv.get_data(as_text=True),
   rv.get_data(as_text=True)[:300])
rv = c.put(f"/twin/objects/{sid}/groups/bestand.node", headers=APP, json={"relations": [
    {"key": "stockPartOf", "target": acc, "annotations": {"responsibilityRole": "responsible"}}]})
ok("Annotation an einem Typ ohne Deklaration: 400 („declares none“)", rv.status_code == 400
   and "declares none" in rv.get_data(as_text=True), rv.get_data(as_text=True)[:300])
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json={"relations": [
    {"key": "responsibleFor", "target": site, "annotations": {"responsibilityRole": "chef"}}]})
ok("falscher Wert: 400", rv.status_code == 400, rv.get_data(as_text=True)[:300])
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json={"relations": [
    {"key": "responsibleFor", "target": site, "annotations": ["responsible"]}]})
ok("annotations als Liste: 400", rv.status_code == 400)
ok("nach den Abweisungen nichts geschrieben",
   len(q("SELECT 1 FROM twin_ra.relations WHERE object_id = %s", pid)) == 1)

print("\n=== Verlauf ===")
same = {"relations": [{"key": "responsibleFor", "target": acc,
                       "annotations": {"responsibilityRole": "account_admin"}}]}
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json=same)
ok("dieselbe Rolle noch einmal: nichts geschrieben", rv.status_code in (200, 204)
   and len(q("SELECT 1 FROM twin_ra.relations WHERE object_id = %s", pid)) == 1,
   rv.get_data(as_text=True)[:200])
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json={"relations": [
    {"key": "responsibleFor", "target": acc, "annotations": {"responsibilityRole": "responsible"}}]})
rows = q("SELECT annotations, superseded_by FROM twin_ra.relations WHERE object_id = %s "
         "ORDER BY id", pid)
ok("andere Rolle: alte Zeile abgelöst, neue Zeile mit der neuen Rolle",
   len(rows) == 2 and rows[0]["superseded_by"] is not None
   and rows[1]["annotations"] == {"responsibilityRole": "responsible"}
   and rows[1]["superseded_by"] is None, rows)
rv = c.put(f"/twin/objects/{pid}/groups/bestand.person", headers=APP, json={"relations": [
    {"key": "responsibleFor", "target": site,
     "annotations": {"responsibilityRole": "responsible"}}]})
ok("zweite Zuständigkeit (anderer Knoten) daneben", rv.status_code in (200, 204)
   and len(q("SELECT 1 FROM twin_ra.current_relations WHERE object_id = %s", pid)) == 2)

print("\n=== eine App schreibt über /twin/v1 (0.24) ===")
ops = [
    {"op": "upsert", "key": "W-000001/0010", "type": "StockNode", "title": "Gebäude A",
     "groups": {"bestand.node": {"attributes": {"stockName": "A"},
                                 "relations": [{"key": "stockPartOf", "target": site}]}}},
    {"op": "upsert", "key": "W-000001/0020", "type": "StockNode", "title": "Etage 1",
     "groups": {"bestand.node": {"relations": [{"key": "stockPartOf",
                                                 "target_key": "W-000001/0010"}]}}},
    {"op": "status", "key": "W-000001/0010", "to": "handed_over", "reason": "Datenartikel"},
    {"op": "status", "key": "W-000001/0020", "to": "handed_over", "reason": "Datenartikel"},
    {"op": "upsert", "key": "P-erika", "type": "StockPerson", "title": "Erika Beispiel",
     "groups": {"bestand.person": {"relations": [
         {"key": "responsibleFor", "target_key": "W-000001/0010",
          "annotations": {"responsibilityRole": "responsible"}}]}}},
]
rv = c.post("/twin/v1/batch", headers=APP, json={"id": "W-000001", "operations": ops})
res = rv.get_json() or {}
ok("App: Sammelschreiben mit eigenem Schlüssel, Status und Rolle", rv.status_code == 200
   and not res.get("replayed") and len(res.get("results") or []) == 5,
   rv.get_data(as_text=True)[:400])
n_obj = q("SELECT count(*) AS n FROM twin_ra.objects")[0]["n"]
rv = c.post("/twin/v1/batch", headers=APP, json={"id": "W-000001", "operations": ops})
ok("dieselbe Kennung noch einmal: replayed, nichts doppelt",
   (rv.get_json() or {}).get("replayed") is True
   and q("SELECT count(*) AS n FROM twin_ra.objects")[0]["n"] == n_obj)
rv = c.get("/twin/v1/objects/by-key/W-000001/0010", headers=APP)
b = rv.get_json() or {}
ok("App: Lesen über den eigenen Schlüssel", rv.status_code == 200 and b.get("title") == "Gebäude A",
   rv.get_data(as_text=True)[:300])
oid = (b.get("id") or "").rsplit(":", 1)[-1]
rv = c.get(f"/twin/v1/objects/{oid}/status", headers=APP)
ok("der Status steht auf handed_over", "handed_over" in rv.get_data(as_text=True),
   rv.get_data(as_text=True)[:300])
rows = q("SELECT r.annotations FROM twin_ra.current_relations r JOIN twin_ra.source_keys k "
         "ON k.object_id = r.object_id WHERE k.source_key = 'P-erika'")
ok("die Rolle kam über das Sammelschreiben an",
   rows and rows[0]["annotations"] == {"responsibilityRole": "responsible"}, rows)
bad = [{"op": "upsert", "key": "W-000002/0010", "type": "StockNode", "title": "X",
        "groups": {"bestand.node": {}}},
       {"op": "status", "key": "W-000002/0010", "to": "dismantled"}]
rv = c.post("/twin/v1/batch", headers=APP, json={"id": "W-000002", "operations": bad})
ok("ein unerlaubter Übergang kippt das ganze Sammelschreiben", rv.status_code >= 400
   and "nothing of this batch" in rv.get_data(as_text=True)
   and not q("SELECT 1 FROM twin_ra.source_keys WHERE source_key = 'W-000002/0010'"),
   rv.get_data(as_text=True)[:300])
rv = c.post("/twin/v1/types", headers=APP, json={"key": "X"})
ok("App: Typen anlegen bleibt 403", rv.status_code == 403
   and "not types or webhooks" in rv.get_data(as_text=True), rv.get_data(as_text=True)[:200])
rv = c.post("/twin/v1/webhooks", headers=APP, json={"url": "https://x.example/h"})
ok("App: Webhooks bleiben 403", rv.status_code == 403)
rv = c.post("/twin/v1/batch", headers=APP, json={"id": "W-000003", "operations": [
    {"op": "upsert", "key": "fremd", "type": "Fremdtyp", "title": "x", "groups": {"a.b": {}}}]})
ok("App: ein Typ ohne Bindung wird abgewiesen", rv.status_code == 403,
   rv.get_data(as_text=True)[:200])

print("\n=== Migration eines alten Schemas ===")
q("DROP VIEW twin_ra.current_relations")
q("ALTER TABLE twin_ra.relations DROP COLUMN annotations")
q("CREATE VIEW twin_ra.current_relations AS SELECT * FROM twin_ra.relations "
  "WHERE superseded_by IS NULL")
for sql in DDL:
    if "ADD COLUMN IF NOT EXISTS annotations" in sql:
        q(sql)
cols = [r["column_name"] for r in q(
    "SELECT column_name FROM information_schema.columns WHERE table_schema = 'twin_ra' "
    "AND table_name = 'current_relations'")]
ok("nach dem DDL hat auch die Sicht die Spalte", "annotations" in cols, cols)
ok("das DDL setzt die Spalte vor die Sicht",
   any(sql.index("ADD COLUMN IF NOT EXISTS annotations")
       < sql.index("VIEW \"twin_ra\".current_relations")
       for sql in DDL if "ADD COLUMN IF NOT EXISTS annotations" in sql))

admin.close()
for f in FAILED:
    print("ROT:", f)
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehlschläge")
sys.exit(1 if fails else 0)
