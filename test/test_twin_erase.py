#!/usr/bin/env python3
"""Löschen im Zwilling (RFC-0090 §6, D6 angenommen 2026-12-06;
oaap.data.twin 0.20 §2.31) -- gegen eine echte PostgreSQL, als die echte
Mandantenrolle (ein Superuser verbirgt fehlende Rechte).

Festgehalten wird:

- die Vorschau zählt, nennt keine Werte, sagt wer darf (tenant_admin, für
  Objekte der Plattform nur server_admin, eine Kopie erst nach dem Ende);
- ohne den genau getippten Titel oder mit einem zu kurzen Grund: nichts;
- Hülle bleibt: Gruppen, Werte samt Geschichte, Ereignisse, Schnappschüsse,
  Statuswechsel, alte Titel, Kopien im Ereignisspeicher weg -- Objekt, Titel,
  Schlüssel und die Beziehung eines anderen Objekts darauf bleiben;
- ganz: auch Objekt, Schlüssel, Zusammenführungen und die Beziehungen anderer
  darauf; ein zusammengeführtes Objekt geht mit;
- die Spur: wann, wer, Typ, Zahlen, Grund -- nie Titel, Schlüssel, Wert;
- object.erased im Strom mit Typ, obwohl das Objekt weg ist; die Kopie im
  Ereignisspeicher als oaap.twin.object.erased.v1;
- das Relais leert die gespeicherten Themen (leere retained-Nachricht), ein
  Schnappschuss nach der Löschung wird nicht mehr geschrieben;
- die Zeitreihen des Objekts gehen mit, das Protokoll nennt nur Zahlen;
- Kommandozeile: Vorschau ohne --confirm, Löschung mit, die Spur.

Aufruf: TS_DSN=... python3 test/test_twin_erase.py   (im Linux-Runner)
"""
import datetime
import io
import json
import os
import sys
import tempfile
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-erase-"))
os.environ["INTERNAL_API_KEY"] = "erase-test-key"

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
import bus_model as bm              # noqa: E402
import relay                        # noqa: E402
import timeseries as ts             # noqa: E402
import twin_erase as te             # noqa: E402
import twin_read as tr              # noqa: E402

tr.FEED_LAG_S = 0

DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_er")
a._store_psql = real
ok("Tabellen: erasures, erasure_clear, events.type_key",
   any("erasures (" in s for s in DDL) and any("erasure_clear (" in s for s in DDL)
   and any("events ADD COLUMN IF NOT EXISTS type_key" in s for s in DDL))
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_er", "ts_er"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_er"')
    for role in ("twin_er", "ts_er"):
        cur.execute(f"""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}')
                       THEN CREATE ROLE "{role}" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)
    # as appctl leaves it: the schema's role owns nothing, holds ALL on its tables
    cur.execute('GRANT USAGE ON SCHEMA "twin_er" TO "twin_er"; '
                'GRANT USAGE ON SCHEMA oaap_model TO "twin_er"; '
                'GRANT SELECT ON ALL TABLES IN SCHEMA oaap_model TO "twin_er"')
    cur.execute('CREATE SCHEMA "ts_er" AUTHORIZATION "ts_er"')


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


def get_conn(tid):
    c = psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                         cursor_factory=psycopg2.extras.RealDictCursor)
    with c.cursor() as cur:
        cur.execute(f'SET ROLE "twin_{tid}"')
    c.commit()
    return c


def get_ts(tid):
    c = psycopg2.connect(DSN)
    with c.cursor() as cur:
        cur.execute(f'SET ROLE "ts_{tid}"')
    c.commit()
    return ts.PostgresDriver(c, f"ts_{tid}")


twin.get_conn = get_conn
twin.get_ts = get_ts
drv = get_ts("er")
drv.ensure_schema()
drv.conn.close()

for k, kind, d in (("Kunde", "object_types", {"key": "Kunde", "title": "Kunde"}),
                   ("Knoten", "object_types", {"key": "Knoten", "title": "Knoten"}),
                   ("name", "attribute_types", {"key": "name", "value_type": "text", "personal": True}),
                   ("kd.stamm", "group_types", {"key": "kd.stamm", "on": "Kunde",
                                                "attributes": ["name"], "relations": ["kennt"]}),
                   ("kennt", "relation_types", {"key": "kennt"})):
    q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
      "VALUES (%s, %s, 'app:crm', 'crm', '1.0.0', %s)", k, kind, json.dumps(d))
    q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('er', %s)", k)

G = "kd.stamm"
IDS = {}
T0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)


def obj(label, title, values, owner="app:crm", type_key="Kunde"):
    i = str(uuid.uuid4())
    IDS[label] = i
    q("INSERT INTO twin_er.objects (id, type_key, title, owner_origin, recorded_at, recorded_by) "
      "VALUES (%s, %s, %s, %s, %s, 'crm')", i, type_key, title, owner, T0)
    q("INSERT INTO twin_er.source_keys (object_id, origin, source_key, recorded_by) "
      "VALUES (%s, %s, %s, 'crm')", i, owner, "K-" + label)
    q("INSERT INTO twin_er.groups (object_id, group_key, origin, created_by) "
      "VALUES (%s, %s, %s, 'crm')", i, G, owner)
    prev = None
    for v in values:                       # a history: every value superseded by the next
        new = q("INSERT INTO twin_er.attributes (object_id, group_key, attr_key, value, recorded_by) "
                "VALUES (%s, %s, 'name', %s, 'crm') RETURNING id", i, G, json.dumps(v))[0]["id"]
        if prev:
            q("UPDATE twin_er.attributes SET superseded_by = %s WHERE id = %s", new, prev)
        prev = new
    e = q("INSERT INTO twin_er.events (recorded_at, kind, object_id, group_key, origin) "
          "VALUES (now() - interval '1 hour', 'group.written', %s, %s, %s) RETURNING id",
          i, G, owner)[0]["id"]
    q("INSERT INTO twin_er.states (event_id, object_id, group_key, payload) VALUES (%s, %s, %s, %s)",
      e, i, G, json.dumps({"name": {"value": values[-1]}}))
    q("INSERT INTO twin_er.bus_events (id, type, source_instance, source_app, subject, data) "
      "VALUES (%s, 'oaap.twin.object.changed.v1', 'platform:twin', 'platform', %s, '{}')",
      str(uuid.uuid4()), f"urn:oaap:obj:{i}")
    return i


obj("P", "Erika Beispiel", ["Erika Musterfrau", "Erika Beispiel"])
obj("Q", "Firma Nachbar", ["Nachbar GmbH"])
obj("D", "Erika B. (Dublette)", ["E. Beispiel"])
obj("F", "Knoten eins", ["n1"], owner="platform:fleet", type_key="Knoten")
q("INSERT INTO twin_er.relations (object_id, group_key, rel_key, target_id, recorded_by) "
  "VALUES (%s, %s, 'kennt', %s, 'crm')", IDS["Q"], G, IDS["P"])
q("INSERT INTO twin_er.relations (object_id, group_key, rel_key, target_id, recorded_by) "
  "VALUES (%s, %s, 'kennt', %s, 'crm')", IDS["P"], G, IDS["Q"])
q("INSERT INTO twin_er.renames (object_id, old_title, new_title, recorded_by) "
  "VALUES (%s, 'Erika Musterfrau', 'Erika Beispiel', 'crm')", IDS["P"])
q("INSERT INTO twin_er.statuses (object_id, to_status, origin, recorded_by) "
  "VALUES (%s, 'aktiv', 'app:crm', 'crm')", IDS["P"])
q("INSERT INTO twin_er.aliases (alias_id, canonical_id, merged_by) VALUES (%s, %s, 'jo')",
  IDS["D"], IDS["P"])
d = get_ts("er")
s1, _ = d.ensure_series(IDS["P"], "besuche", "number")
NOW_S = time.time()
d.ensure_partitions(NOW_S)
d.write(s1["id"], [(NOW_S - 300, 3.0)], NOW_S)
d.conn.close()

client = twin.app.test_client()
H = {"X-OAAP-Internal-Key": "erase-test-key", "X-OAAP-Person-User": "jo",
     "X-OAAP-Person-Tenant": "er", "X-OAAP-Person-Roles": "tenant_admin"}
SECRETS = ("Erika Beispiel", "Erika Musterfrau", "E. Beispiel", "Erika B.", "K-P", "K-D")

# ------------------------------------------------------------- preview and who may
rv = client.get(f"/internal/twin/objects/{IDS['P']}/erase", headers=H)
pv = rv.get_json() or {}
ok("Vorschau: Titel, Zählung samt Geschichte und Dublette, eine Zeitreihe, erlaubt",
   rv.status_code == 200 and pv["title"] == "Erika Beispiel" and pv["rows"]["attributes"] == 3
   and pv["merged"] == 1 and pv["series"] == 1 and pv["pointing"] == 1 and pv["allowed"], pv)
ok("Vorschau: keine Werte", "Musterfrau" not in rv.get_data(as_text=True), rv.get_data(as_text=True)[:300])
rv = client.get(f"/internal/twin/objects/{IDS['D']}/erase", headers=H)
ok("Vorschau über die Dublette: das kanonische Objekt", (rv.get_json() or {}).get("title")
   == "Erika Beispiel", rv.get_json())
rv = client.get(f"/internal/twin/objects/{IDS['P']}/erase",
                headers=dict(H, **{"X-OAAP-Person-Roles": "admin,keyuser"}))
ok("Vorschau als admin: nicht erlaubt (D6: tenant_admin)",
   rv.status_code == 200 and not rv.get_json()["allowed"] and "tenant_admin" in rv.get_json()["why"])
rv = client.post(f"/internal/twin/objects/{IDS['P']}/erase",
                 headers=dict(H, **{"X-OAAP-Person-Roles": "admin"}),
                 json={"confirm": "Erika Beispiel", "reason": "weil ich es will"})
ok("Löschen als admin: 403", rv.status_code == 403, rv.status_code)
rv = client.post(f"/internal/twin/objects/{IDS['F']}/erase", headers=H,
                 json={"confirm": "Knoten eins", "reason": "Knoten gibt es nicht mehr"})
ok("Objekt der Plattform als tenant_admin: 403, server_admin nennt", rv.status_code == 403
   and "server_admin" in rv.get_data(as_text=True), rv.get_data(as_text=True))
ok("may: Kopie einer laufenden Freigabe 409, einer beendeten erlaubt",
   te.may({"tenant_admin"}, "share:x", None)[1] == 409
   and te.may({"tenant_admin"}, "share:x", "2026-12-06T10:00:00Z") is None)
rv = client.post(f"/internal/twin/objects/{IDS['P']}/erase", headers=H,
                 json={"confirm": "Erika", "reason": "Auskunft und Löschung"})
ok("falscher Titel: 409, nichts gelöscht", rv.status_code == 409
   and q("SELECT 1 FROM twin_er.attributes WHERE object_id = %s", IDS["P"]), rv.get_data(as_text=True))
rv = client.post(f"/internal/twin/objects/{IDS['P']}/erase", headers=H,
                 json={"confirm": "Erika Beispiel", "reason": "kurz"})
ok("zu kurzer Grund: 400", rv.status_code == 400, rv.get_data(as_text=True))

# ------------------------------------------------------------- hull kept
rv = client.post(f"/internal/twin/objects/{IDS['P']}/erase", headers=H,
                 json={"confirm": " Erika  Beispiel ", "reason": "Auskunft und Löschung, Art. 17"})
r1 = rv.get_json() or {}
ok("Löschung, Hülle bleibt: 200, zwei Objekte (mit Dublette), eine Zeitreihe",
   rv.status_code == 200 and r1["objects"] == 2 and not r1["whole"] and r1["series"] == 1,
   rv.get_data(as_text=True)[:300])
left = {t: q(f"SELECT count(*) AS n FROM twin_er.{t} WHERE object_id = ANY(%s::uuid[])",
             [IDS["P"], IDS["D"]])[0]["n"]
        for t in ("attributes", "relations", "groups", "states", "statuses", "renames")}
ok("Hülle: Werte samt Geschichte, Gruppen, Schnappschüsse, Status, alte Titel weg",
   not any(left.values()), left)
ok("Hülle: nur noch object.erased als Ereignis",
   [r["kind"] for r in q("SELECT kind FROM twin_er.events WHERE object_id = ANY(%s::uuid[])",
                         [IDS["P"], IDS["D"]])] == ["object.erased"])
ok("Hülle: Kopien im Ereignisspeicher weg",
   not q("SELECT 1 FROM twin_er.bus_events WHERE subject IN (%s, %s)",
         f"urn:oaap:obj:{IDS['P']}", f"urn:oaap:obj:{IDS['D']}"))
ok("Hülle: Objekt, Titel, Schlüssel, Dublette und die Beziehung des Nachbarn bleiben",
   q("SELECT 1 FROM twin_er.objects WHERE id = %s AND title = 'Erika Beispiel'", IDS["P"])
   and q("SELECT 1 FROM twin_er.source_keys WHERE object_id = %s", IDS["P"])
   and q("SELECT 1 FROM twin_er.aliases WHERE alias_id = %s", IDS["D"])
   and q("SELECT 1 FROM twin_er.relations WHERE object_id = %s AND target_id = %s", IDS["Q"], IDS["P"]))
ok("Hülle: der Nachbar bleibt ganz", q("SELECT 1 FROM twin_er.attributes WHERE object_id = %s", IDS["Q"]))
ok("Zeitreihe: Reihe und Punkte weg, das Protokoll nennt nur Zahlen",
   not q("SELECT 1 FROM ts_er.series WHERE object_id = %s", IDS["P"])
   and q("SELECT detail FROM ts_er.audit WHERE action = 'object.erased'")[0]["detail"]
   == {"series": 1, "raw_points": 1}, q("SELECT * FROM ts_er.audit"))

# ------------------------------------------------------------- the feed and the event store
ch, _n, _m = tr.changes(get_conn("er"), {"Kunde"}, 0, 100)
er_ev = [c for c in ch if c["kind"] == "object.erased"]
ok("Strom: object.erased mit Typ, sonst nichts mehr von ihr",
   len(er_ev) == 1 and er_ev[0]["type"] == "Kunde" and er_ev[0]["object"].endswith(IDS["P"])
   and not [c for c in ch if c["object"].endswith(IDS["P"]) and c["kind"] != "object.erased"], ch)
ce = bm.twin_change_event(er_ev[0], "er")
ok("CloudEvent: oaap.twin.object.erased.v1, nur Typ und Herkunft",
   ce and ce["type"] == "oaap.twin.object.erased.v1" and set(ce["data"]) <= {"type", "origin"}, ce)
ok("Ereignistyp: oaap.twin.object.erased.v1 bekannt", "oaap.twin.object.erased.v1" in bm.PLATFORM_TYPES)

# ------------------------------------------------------------- whole
rv = client.post(f"/internal/twin/objects/{IDS['P']}/erase", headers=H,
                 json={"confirm": "Erika Beispiel", "reason": "jetzt auch die Hülle", "whole": True})
r2 = rv.get_json() or {}
ok("ganz: 200", rv.status_code == 200 and r2["whole"], rv.get_data(as_text=True)[:300])
ok("ganz: Objekte, Schlüssel, Zusammenführung, die Beziehung des Nachbarn weg",
   not q("SELECT 1 FROM twin_er.objects WHERE id = ANY(%s::uuid[])", [IDS["P"], IDS["D"]])
   and not q("SELECT 1 FROM twin_er.source_keys WHERE object_id = ANY(%s::uuid[])", [IDS["P"], IDS["D"]])
   and not q("SELECT 1 FROM twin_er.aliases")
   and not q("SELECT 1 FROM twin_er.relations WHERE target_id = %s", IDS["P"]))
rv = client.get(f"/internal/twin/objects/{IDS['D']}", headers=H)
ok("ganz: die Dublette antwortet nicht mehr", rv.status_code == 404, rv.status_code)
dump = json.dumps({t: q(f"SELECT * FROM twin_er.{t}") for t in (
    "objects", "source_keys", "attributes", "relations", "events", "states", "renames",
    "statuses", "bus_events", "erasures", "erasure_clear")}, default=str, ensure_ascii=False)
ok("nirgends im Zwilling mehr: Name, alter Name, Titel, Schlüssel",
   not any(sx in dump for sx in SECRETS), [sx for sx in SECRETS if sx in dump])
trc = client.get("/internal/twin/erasures", headers=H).get_json()["erasures"]
ok("Spur: zwei Einträge, Typ, Zahlen, Grund, wer -- sonst nichts",
   len(trc) == 2 and trc[0]["whole"] and not trc[1]["whole"] and trc[1]["series"] == 1
   and trc[0]["by"] == "jo" and set(trc[0]) == {"at", "by", "type", "objects", "rows", "series",
                                                 "whole", "reason"}, trc)
rv = client.get("/internal/twin/erasures", headers=dict(H, **{"X-OAAP-Person-Roles": "user"}))
ok("Spur: nur für tenant_admin", rv.status_code == 403, rv.status_code)

# ------------------------------------------------------------- the relay empties the topics
cl = q("SELECT * FROM twin_er.erasure_clear ORDER BY event_id")
ok("Relais-Auftrag: zwei Löschungen, mit der Gruppe", len(cl) == 2 and cl[0]["groups"] == [G], cl)


class Info:
    rc, mid = 0, 1

    def wait_for_publish(self, timeout=None):
        pass

    def is_published(self):
        return True


class Client:
    def __init__(self):
        self.sent = []

    def publish(self, topic, payload, qos=1, retain=False):
        self.sent.append((topic, payload, retain))
        return Info()


rc = Client()
conn = get_conn("er")
prob, _full = relay.relay_tenant(conn, "er", rc, {}, None)
empty = {t for t, p, r in rc.sent if p == b"" and r}
base = f"oaap/er/Kunde/{IDS['P']}"
ok("Relais: leert Objekt-, Status- und Gruppenthema, retained",
   prob is None and {base, base + "/status", base + "/" + G} <= empty, (prob, rc.sent))
ok("Relais: zu object.erased selbst kein gespeichertes Thema mit Inhalt",
   not [t for t, p, r in rc.sent if t.startswith(base) and p], rc.sent)
ok("Relais: Auftrag erledigt", not q("SELECT 1 FROM twin_er.erasure_clear"))

# a snapshot read before the erasure must not land after it
eid = q("INSERT INTO twin_er.events (kind, object_id, group_key, origin) VALUES "
        "('group.written', %s, %s, 'app:crm') RETURNING id", IDS["Q"], G)[0]["id"]
real_publish_batch = relay.publish_batch


def erase_between(client_, acks, items, timeout=0):
    n = real_publish_batch(client_, acks, items, timeout=1)
    c2 = get_conn("er")
    with c2:
        te.erase(c2, IDS["Q"], "jo", "tenant:jo", "zwischen Lesen und Schreiben", "Firma Nachbar")
    c2.close()
    return n


relay.publish_batch = erase_between
try:
    relay.relay_tenant(conn, "er", Client(), {}, None)
finally:
    relay.publish_batch = real_publish_batch
ok("Relais: kein Schnappschuss eines Objekts, das zwischendurch gelöscht wurde",
   not q("SELECT 1 FROM twin_er.states WHERE event_id = %s", eid))
conn.close()

# ------------------------------------------------------------- the operator's command
q("UPDATE twin_er.objects SET owner_origin = 'platform:fleet' WHERE id = %s", IDS["F"])


class M:
    get_conn = staticmethod(get_conn)
    get_ts = staticmethod(get_ts)


sys.modules["app"] = M
out = io.StringIO()
te.main(io.StringIO(json.dumps({"tenant": "er", "object": IDS["F"], "who": "jo"})), out)
pv = json.loads(out.getvalue())
ok("Kommandozeile ohne --confirm: die Vorschau", pv.get("title") == "Knoten eins"
   and pv.get("platform"), pv)
out = io.StringIO()
rc_ = te.main(io.StringIO(json.dumps({"tenant": "er", "object": IDS["F"], "who": "jo",
                                      "confirm": "Knoten eins", "reason": "Knoten abgebaut",
                                      "whole": True})), out)
res = json.loads(out.getvalue())
ok("Kommandozeile: der Betreiber löscht auch ein Objekt der Plattform",
   rc_ == 0 and res.get("whole") and not q("SELECT 1 FROM twin_er.objects WHERE id = %s", IDS["F"]),
   res)
out = io.StringIO()
te.main(io.StringIO(json.dumps({"tenant": "er", "trace": True})), out)
ok("Kommandozeile: die Spur mit operator:jo",
   json.loads(out.getvalue())["erasures"][0]["by"] == "operator:jo", out.getvalue()[:300])
sys.modules["app"] = twin

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
for f_ in FAILED:
    print("  -", f_)
sys.exit(1 if fails else 0)
