#!/usr/bin/env python3
"""Ergänzende Typänderung als Rolle des Mandanten (0.1.486, RFC-0120 D8/D9).

Bis 0.1.485 liefen die Typ-Tests als Superuser. Die echte Rolle
`twin_<mandant>` darf im gemeinsamen Typregister nur einfügen; eine
ergänzende Änderung (eine Gruppe bekommt ein Attribut, ein Objekttyp einen
Statuswert) scheiterte deshalb auf jedem Knoten. Jetzt geht sie über die
Funktion oaap_model.extend_tenant_type, die Mandant und Zusatz in der
Datenbank prüft.

Dieser Test meldet sich WIRKLICH als twin_t1 an (Login-Rolle mit Passwort),
die Rechte kommen aus dem echten _twin_ensure_schema.

Aufruf: bash test/runner/run.sh test_twin_type_extend.py
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-type-extend-"))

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
    import psycopg2
    import psycopg2.extras
except ImportError as exc:
    print(f"SKIP  {exc}")
    sys.exit(2)

import appctl as a                  # noqa: E402
import twin_sync as tsy             # noqa: E402

PW = {"twin_t1": "pw-t1", "twin_t2": "pw-t2"}

admin = psycopg2.connect(DSN)
admin.autocommit = True


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


q("DROP SCHEMA IF EXISTS oaap_model CASCADE")
for sch in PW:
    q(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    q(f"""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{sch}')
          THEN CREATE ROLE "{sch}" LOGIN; END IF; END $$""")
    q(f"ALTER ROLE \"{sch}\" LOGIN PASSWORD '{PW[sch]}'")
    q(f'CREATE SCHEMA "{sch}" AUTHORIZATION "{sch}"')

# The REAL grants: run _twin_ensure_schema with its psql pointed at this
# database, the schema already there, the secret already known.
real_psql, real_schemas, real_load = a._store_psql, a.store_schemas, a._twin_secrets_load


def fake_psql(sql, *x, **k):
    with admin.cursor() as cur:
        cur.execute(sql)                # no parameters: '%' in RAISE stays literal
    return type("R", (), {"stdout": "", "returncode": 0})()


a._store_psql = fake_psql
a.store_schemas = lambda: [{"schema": s} for s in PW]
a._twin_secrets_load = lambda: {s: {"role": s, "password": PW[s]} for s in PW}
try:
    for t in ("t1", "t2"):
        a._twin_ensure_schema(t)
finally:
    a._store_psql, a.store_schemas, a._twin_secrets_load = real_psql, real_schemas, real_load


def login(role):
    c = psycopg2.connect(DSN, user=role, password=PW[role],
                         options=f"-c search_path={role}",
                         cursor_factory=psycopg2.extras.RealDictCursor)
    return c


def defn(key):
    r = q("SELECT definition FROM oaap_model.type_definitions WHERE key = %s", key)
    return json.loads(r[0]["definition"]) if r else None


def create(conn, body, tenant="t1", label="werk", who="client:ea"):
    try:
        res = tsy.create_types(conn, tenant, label, who, body, lambda t: True)
        conn.commit()
        return res, None
    except Exception as exc:          # noqa: BLE001
        conn.rollback()
        return None, exc


t1 = login("twin_t1")
with t1.cursor() as cur:
    cur.execute("SELECT session_user AS u")
    ok("A0 der Test ist wirklich als twin_t1 angemeldet",
       cur.fetchone()["u"] == "twin_t1")
t1.rollback()

DECL = {"values": ["planned", "active"],
        "transitions": [{"from": "planned", "to": "active"}]}
MACHINE = {"object_type": {"key": "Machine", "title": "Maschine", "status": DECL},
           "groups": [{"key": "ea.machine",
                       "attributes": [{"key": "serial", "value_type": "text"}]}]}
res, exc = create(t1, MACHINE)
ok("A1 neuer Typ mit Gruppe als Mandantenrolle (nur INSERT)",
   exc is None and "t.werk.Machine" in res["created"] and "ea.machine" in res["created"],
   exc or res)

# -- the case that failed on every node until 0.1.485
MORE = {"on": "t.werk.Machine",
        "groups": [{"key": "ea.machine",
                    "attributes": [{"key": "serial", "value_type": "text"},
                                   {"key": "builtIn", "value_type": "int"}]}]}
res, exc = create(t1, MORE)
d = defn("ea.machine") or {}
ok("A2 Gruppe bekommt ein Attribut dazu (war: permission denied)",
   exc is None and any(c.startswith("ea.machine (+") for c in res["created"])
   and d.get("attributes") == ["serial", "builtIn"], exc or (res, d))

GROW = {"object_type": {"key": "Machine", "status": {
    "values": ["planned", "active", "retired"],
    "transitions": [{"from": "planned", "to": "active"},
                    {"from": "active", "to": "retired"}]}}}
res, exc = create(t1, GROW)
d = defn("t.werk.Machine") or {}
ok("A3 Objekttyp bekommt einen Statuswert dazu",
   exc is None and "t.werk.Machine (status)" in res["created"]
   and "retired" in (d.get("status") or {}).get("values", []), exc or (res, d))

res, exc = create(t1, MORE)
ok("A4 derselbe Aufruf noch einmal ändert nichts",
   exc is None and "ea.machine" in res["unchanged"], exc or res)

# -- Gegenproben: the door is narrow
with t1.cursor() as cur:
    try:
        cur.execute("UPDATE oaap_model.type_definitions SET definition = definition "
                    "WHERE key = 'ea.machine'")
        broad = True
    except psycopg2.Error as e:
        broad = e.pgcode != "42501"
t1.rollback()
ok("G1 kein breites UPDATE-Recht auf das Typregister", not broad)


def extend(conn, tenant, key, d):
    with conn.cursor() as cur:
        try:
            cur.execute("SELECT oaap_model.extend_tenant_type(%s, %s, %s)",
                        (tenant, key, json.dumps(d)))
            conn.commit()
            return None
        except psycopg2.Error as e:
            conn.rollback()
            return e.pgcode or "?"


t2 = login("twin_t2")
res, exc = create(t2, {"object_type": {"key": "Pump"},
                       "groups": [{"key": "anders.pump",
                                   "attributes": [{"key": "flow", "value_type": "int"}]}]},
                  tenant="t2", label="anders", who="client:fremd")
ok("G0 zweiter Mandant legt eigenen Typ an", exc is None, exc)
pump = defn("anders.pump")
code = extend(t1, "t2", "anders.pump", dict(pump, attributes=["flow", "serial"]))
ok("G2 twin_t1 darf keinen Typ von t2 ändern (fremder Mandant genannt)",
   code == "42501" and defn("anders.pump") == pump, code)
code = extend(t1, "t1", "anders.pump", dict(pump, attributes=["flow", "serial"]))
ok("G3 ... auch nicht mit dem eigenen Mandanten als Namen",
   code == "42501" and defn("anders.pump") == pump, code)

q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
  "VALUES ('Site', 'object_types', 'app:esg', 'esg', '1.0.0', %s)",
  json.dumps({"key": "Site", "title": "Standort"}))
q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('t1', 'Site')")
code = extend(t1, "t1", "Site", {"key": "Site", "title": "Meins"})
ok("G4 ein Typ eines Pakets (app:esg) bleibt unberührt, auch wenn aktiviert",
   code == "42501" and defn("Site")["title"] == "Standort", code)

g = defn("ea.machine")
code = extend(t1, "t1", "ea.machine", dict(g, attributes=["serial"]))
ok("G5 ein Attribut wegnehmen ist kein Zusatz",
   code == "42501" and defn("ea.machine")["attributes"] == ["serial", "builtIn"], code)
code = extend(t1, "t1", "ea.machine", dict(g, on="t.werk.Other"))
ok("G6 'on' umhängen ist kein Zusatz", code == "42501", code)
code = extend(t1, "t1", "ea.machine", dict(g, created_by="client:someone"))
ok("G7 created_by umschreiben ist kein Zusatz", code == "42501", code)
q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
  "VALUES ('serialNo', 'attribute_types', 'tenant:t1', 't1', '1.0.0', %s)",
  json.dumps({"key": "serialNo", "value_type": "text"}))
q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('t1', 'serialNo')")
code = extend(t1, "t1", "serialNo", {"key": "serialNo", "value_type": "int"})
ok("G8 Attributtypen ändert die Tür nicht (nur Objekt- und Gruppentypen)",
   code == "42501", code)
with t1.cursor() as cur:
    cur.execute("SELECT has_function_privilege('twin_t1', "
                "'oaap_model.extend_tenant_type(text, text, text)', 'EXECUTE') AS t1x, "
                "has_function_privilege('public', "
                "'oaap_model.extend_tenant_type(text, text, text)', 'EXECUTE') AS pub")
    r = cur.fetchone()
t1.rollback()
ok("G9 EXECUTE nur für die Rollen der Zwillinge, nicht für PUBLIC",
   r["t1x"] and not r["pub"], r)

t1.close()
t2.close()
print(f"\n{'OK' if not fails else f'{fails} FAILED: ' + ', '.join(FAILED)}")
sys.exit(1 if fails else 0)
