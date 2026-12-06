#!/usr/bin/env python3
"""Eine eingehende Freigabe: die Seite des Partners (RFC-0145 Stufe 2,
oaap.data.twin 0.18 §2.30) -- gegen eine echte PostgreSQL.

Anbieter `sh` (Bestand wie in test_twin_share.py: Kunde Muster mit Standorten
und Räumen, daneben der Köder Kunde Köder mit denselben Typen, eine Dublette,
ein personenbezogenes Feld, eine zweite Gruppe), Partner `pa`. Der Abholer
(`twin_share_in`, im Dienst `hooks`) liest die echte Tür `/twin/v1` des
Anbieters -- der Abruf ist nachgebaut, die Antworten kommen aus dem Zwilling.

Festgehalten wird:

- das Modell der Freigabe: nur ihre Gruppe, kein personenbezogenes Feld;
- die Erstladung: genau der Teilbaum als Kopie unter `share:muster`, mit den
  Beziehungen, Typen des Partners `t.pa.Muster…`, kein Köder, kein Feld
  `contact`; ein zweites Lesen schreibt nichts;
- eine Änderung beim Anbieter kommt an, eine am Köder nicht;
- Austritt (`share.left`) markiert, die Beziehung endet in der Kopie;
  Wiedereintritt nimmt die Marke weg;
- die Kopie ist schreibgeschützt (Gruppe, Status, Zusammenführen);
- die Klingel: angemeldet beim Anbieter, eine passende Signatur lässt lesen,
  eine falsche nicht;
- Widerruf: 401 beim nächsten Lesen -> abgelehnt, nichts weiter gelesen; auf
  Wunsch erneut;
- keine Antwort nennt den Schlüssel;
- die Kopplungsart twin-share (Ticket) und die Tabellen.

Aufruf: TS_DSN=... python3 test/test_twin_share_in.py   (im Linux-Runner)
"""
import datetime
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
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-share-in-"))
os.environ["INTERNAL_API_KEY"] = "share-in-test-key"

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
import coupling                     # noqa: E402
import hooks                        # noqa: E402
import twin_share_in as tsin        # noqa: E402
import twin_status as tst           # noqa: E402
import twin_write as tw             # noqa: E402

# ------------------------------------------------------------ the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_sh")
a._twin_ensure_tables("twin_pa")
a._store_psql = real
ok("Tabellen: share_in und share_in_left in jedem Zwilling",
   any("share_in (" in s for s in DDL) and any("share_in_left (" in s for s in DDL))
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_sh", "twin_pa"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_sh"')
    cur.execute('CREATE SCHEMA "twin_pa"')
    for role in ("twin_sh", "twin_pa"):
        cur.execute(f"""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}')
                       THEN CREATE ROLE "{role}" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


def typ(key, kind, d):
    q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
      "VALUES (%s, %s, 'app:bestand', 'bestand', '1.0.0', %s)", key, kind, json.dumps(d))
    q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('sh', %s)", key)


# the provider's model as an app writes it: one group on every type, a
# relation without from/to -- the replica's keys are per type and pair
for k in ("Account", "Site", "Room", "Article"):
    typ(k, "object_types", {"key": k, "title": k})
typ("art", "attribute_types", {"key": "art", "value_type": "text"})
typ("contact", "attribute_types", {"key": "contact", "value_type": "text", "personal": True})
typ("price", "attribute_types", {"key": "price", "value_type": "decimal"})
typ("stock.loc", "group_types", {"key": "stock.loc", "attributes": ["art", "contact"],
                                 "relations": ["hasPart"]})
typ("stock.price", "group_types", {"key": "stock.price", "attributes": ["price"]})
typ("hasPart", "relation_types", {"key": "hasPart"})

NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
T0 = NOW - datetime.timedelta(days=30)
TODAY = NOW.date()
IDS = {}
G = "stock.loc"


def ev(kind, label, ago=60, group=G):
    q("INSERT INTO twin_sh.events (recorded_at, kind, object_id, group_key, origin) "
      "VALUES (%s, %s, %s, %s, 'app:bestand')",
      datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=ago),
      kind, IDS[label], group)


def obj(label, type_key, title, art=None, contact=None):
    i = str(uuid.uuid4())
    IDS[label] = i
    q("INSERT INTO twin_sh.objects (id, type_key, title, owner_origin, recorded_at, recorded_by) "
      "VALUES (%s, %s, %s, 'app:bestand', %s, 'bestand')", i, type_key, title, T0)
    for g in (G, "stock.price"):
        q("INSERT INTO twin_sh.groups (object_id, group_key, origin, created_at, created_by) "
          "VALUES (%s, %s, 'app:bestand', %s, 'bestand')", i, g, T0)
    for g, k, v in ((G, "art", art or type_key), (G, "contact", contact), ("stock.price", "price", 9.5)):
        if v is not None:
            q("INSERT INTO twin_sh.attributes (object_id, group_key, attr_key, value, recorded_at, "
              "recorded_by) VALUES (%s, %s, %s, %s, %s, 'bestand')", i, g, k, json.dumps(v), T0)
    ev("object.created", label, ago=3600)
    return i


def rel(src, key, dst, valid_from=None, valid_to=None):
    rows = q("INSERT INTO twin_sh.relations (object_id, group_key, rel_key, target_id, valid_from, "
             "valid_to, recorded_at, recorded_by) VALUES (%s, %s, %s, %s, %s, %s, %s, 'bestand') "
             "RETURNING id", IDS[src], G, key, IDS[dst], valid_from, valid_to, T0)
    return rows[0]["id"]


def set_art(label, value, ago=30):
    cur_ = q("SELECT id FROM twin_sh.attributes WHERE object_id = %s AND group_key = %s AND "
             "attr_key = 'art' AND superseded_by IS NULL", IDS[label], G)
    new = q("INSERT INTO twin_sh.attributes (object_id, group_key, attr_key, value, recorded_by) "
            "VALUES (%s, %s, 'art', %s, 'bestand') RETURNING id", IDS[label], G,
            json.dumps(value))[0]["id"]
    if cur_:
        q("UPDATE twin_sh.attributes SET superseded_by = %s WHERE id = %s", new, cur_[0]["id"])
    ev("group.written", label, ago=ago)


obj("A", "Account", "Kunde Muster", contact="Frau Muster")
obj("A1", "Site", "Standort Nord")
obj("A2", "Site", "Standort Süd")
obj("A1r1", "Room", "Raum N1")
obj("A1r2", "Room", "Raum N2")
obj("A2r1", "Room", "Raum S1")
obj("B", "Account", "Kunde Köder", contact="Herr Köder")
obj("B1", "Site", "Köder-Standort")
obj("B1r1", "Room", "Köder-Raum")
obj("DUP", "Site", "Standort Nord (Dublette)")
obj("DUPr", "Room", "Raum aus der Dublette")
rel("A", "hasPart", "A1")
REL_A_A2 = rel("A", "hasPart", "A2")
rel("A1", "hasPart", "A1r1")
rel("A1", "hasPart", "A1r2")
rel("A2", "hasPart", "A2r1")
rel("B", "hasPart", "B1")
rel("B1", "hasPart", "B1r1")
rel("DUP", "hasPart", "DUPr")
q("INSERT INTO twin_sh.aliases (alias_id, canonical_id, merged_at, merged_by) "
  "VALUES (%s, %s, %s, 'jo')", IDS["DUP"], IDS["A1"], T0)
SCOPE = {IDS[k] for k in ("A", "A1", "A2", "A1r1", "A1r2", "A2r1", "DUPr")}
BAIT_TITLES = ("Kunde Köder", "Köder-Standort", "Köder-Raum", "Herr Köder")

# ------------------------------------------------------------- the provider's twin
APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {}}, f)
READS = ["Account", "Site", "Room"]
CLIENTS = {"clients": {
    "muster": {"tenant": "sh", "reads": READS,
               "share": {"root": IDS["A"], "relations": ["hasPart"], "groups": [G]}},
    "alles": {"tenant": "sh", "reads": READS},
    # stage 3 (D3): one personal attribute by name with a reason
    "persoenlich": {"tenant": "sh", "reads": READS,
                    "share": {"root": IDS["A"], "relations": ["hasPart"], "groups": [G],
                              "personal": {"contact": "Ansprechpartner des Kunden, Vertrag §3"}}}}}
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(CLIENTS, f)


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
client = twin.app.test_client()

# ------------------------------------------------------------- the model
rv = client.get("/twin/v1/model", headers={"X-OAAP-User": "client:muster"})
m = rv.get_json() or {}
ok("model der Freigabe: die drei Typen", rv.status_code == 200
   and [t["key"] for t in m.get("types", [])] == ["Account", "Room", "Site"], m)
ok("model der Freigabe: nur ihre Gruppe, ohne das personenbezogene Feld",
   set(m.get("groups", {})) == {G}
   and [x["key"] for x in m["groups"][G]["attributes"]] == ["art"], m.get("groups"))
ok("model: die Beziehung hasPart", "hasPart" in m.get("relations", {}), m.get("relations"))
rv = client.get("/twin/v1/model", headers={"X-OAAP-User": "client:alles"})
m2 = rv.get_json() or {}
ok("model ohne Freigabe: beide Gruppen, contact als personal markiert",
   set(m2.get("groups", {})) == {G, "stock.price"}
   and any(x["key"] == "contact" and x.get("personal") for x in m2["groups"][G]["attributes"]),
   m2.get("groups"))

# ------------------------------------------------------------- the partner
ADDRESS = "https://s0.anbieter.example"
KEY = {"valid": "oaapk_test_" + uuid.uuid4().hex}
CALLS = []


def fetch(method, url, key, body=None, ca=None):
    """The provider's door as the network would answer: the bearer key
    decides, the twin answers as the share's client."""
    CALLS.append((method, url.split("?")[0]))
    assert url.startswith(ADDRESS + "/twin/v1/"), url
    who = {KEY["valid"]: "client:muster", KEY.get("pers"): "client:persoenlich"}.get(key)
    if who is None:
        return 401, {"error": "the key is not valid"}
    path = url[len(ADDRESS):]
    h = {"X-OAAP-User": who}
    if method == "DELETE":
        rv_ = client.delete(path, headers=h)
    else:
        rv_ = client.post(path, json=body, headers=h) if method == "POST" else client.get(path, headers=h)
    try:
        return rv_.status_code, rv_.get_json()
    except Exception:          # noqa: BLE001
        return rv_.status_code, None


# the partner's replica is written as the partner's own role with the grants
# appctl gives it (its schema, SELECT on the registry, INSERT -- never UPDATE --
# on type_definitions/activations): a superuser would hide a missing grant
with admin.cursor() as cur:
    cur.execute('ALTER SCHEMA "twin_pa" OWNER TO "twin_pa"')
    cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'twin_pa'")
    for (tb,) in cur.fetchall():
        cur.execute(f'ALTER TABLE "twin_pa"."{tb}" OWNER TO "twin_pa"')
    cur.execute("SELECT sequencename FROM pg_sequences WHERE schemaname = 'twin_pa'")
    for (sq,) in cur.fetchall():
        cur.execute(f'ALTER SEQUENCE "twin_pa"."{sq}" OWNER TO "twin_pa"')
    cur.execute('GRANT USAGE ON SCHEMA oaap_model TO "twin_pa"; '
                'GRANT SELECT ON ALL TABLES IN SCHEMA oaap_model TO "twin_pa"; '
                'GRANT INSERT ON oaap_model.type_definitions, oaap_model.activations '
                'TO "twin_pa"')
pa = get_conn("pa")
with pa.cursor() as cur:
    cur.execute('SET ROLE "twin_pa"')
pa.commit()
with pa:
    rec = tsin.add(pa, "muster", ADDRESS, "client:muster",
                   {"root_title": "Kunde Muster", "types": READS}, KEY["valid"], {},
                   "https://pa.partner.example/twin/v1/inbound/share/pa", "ta")
IID = rec["id"]
ok("eingehende Freigabe angelegt, ohne Schlüssel in der Antwort",
   rec["state"] == "new" and KEY["valid"] not in json.dumps(rec), rec)
with pa:
    try:
        tsin.add(pa, "muster", ADDRESS, "client:muster", {}, KEY["valid"], {}, "", "ta")
        dup = ""
    except ValueError as e:
        dup = str(e)
ok("derselbe Name zweimal: abgewiesen", "gibt es schon" in dup, dup)
with pa:
    try:
        tsin.add(pa, "x", ADDRESS, "client:muster", {}, KEY["valid"], {}, "", "ta")
        bad = ""
    except ValueError as e:
        bad = str(e)
ok("ein Name aus einem Zeichen: abgewiesen", "2 bis 20" in bad, bad)


def run():
    with pa:
        return dict(tsin.run(pa, "pa", "pa", fetch, poll_s=900))


def replica():
    """{provider id: (type, title, {attr: value})} of the replica now."""
    rows = q("SELECT s.source_key, o.type_key, o.title, o.id FROM twin_pa.source_keys s "
             "JOIN twin_pa.objects o ON o.id = s.object_id WHERE s.origin = 'share:muster'")
    out = {}
    for r in rows:
        at = q("SELECT attr_key, value FROM twin_pa.current_attributes WHERE object_id = %s",
               r["id"])
        out[r["source_key"]] = (r["type_key"], r["title"], {x["attr_key"]: x["value"] for x in at})
    return out


def edges():
    rows = q("SELECT so.source_key AS s, r.rel_key, st.source_key AS t FROM twin_pa.current_relations r "
             "JOIN twin_pa.source_keys so ON so.object_id = r.object_id AND so.origin = 'share:muster' "
             "JOIN twin_pa.source_keys st ON st.object_id = r.target_id AND st.origin = 'share:muster' "
             "WHERE r.valid_to IS NULL OR r.valid_to > current_date")
    return {(r["s"], r["rel_key"], r["t"]) for r in rows}


def mark_due():
    q("UPDATE twin_pa.share_in SET next_at = now() WHERE id = %s", IID)


def state():
    return q("SELECT * FROM twin_pa.share_in WHERE id = %s", IID)[0]


t0 = time.time()
word = run().get(IID)
took = time.time() - t0
rep = replica()
ok("Erstladung: geladen", word == "loaded 7", (word, state()["last_error"]))
ok("Erstladung: genau der Teilbaum", set(rep) == SCOPE, sorted(set(rep) ^ SCOPE))
ok("Erstladung: kein Köder", not any(t in json.dumps(rep, ensure_ascii=False) for t in BAIT_TITLES),
   rep)
ok("Erstladung: kein personenbezogenes Feld, keine fremde Gruppe",
   all(set(v[2]) <= {"art"} for v in rep.values()) and rep[IDS["A1"]][2].get("art") == "Site", rep)
ok("Erstladung: Typen des Partners t.pa.Muster…",
   {v[0] for v in rep.values()} == {"t.pa.MusterAccount", "t.pa.MusterSite", "t.pa.MusterRoom"},
   {v[0] for v in rep.values()})
def signature(label):
    """The replica of one share, its names made neutral: objects, groups,
    attributes, relations, events -- to compare the bulk first load with
    the door's object by object."""
    o = "share:" + label
    cap = label.capitalize()

    def n(x):
        return str(x).replace(cap, "L").replace(label, "l")
    ob = sorted((r["source_key"], n(r["type_key"]), r["title"]) for r in q(
        "SELECT s.source_key, o.type_key, o.title FROM twin_pa.objects o JOIN twin_pa.source_keys s "
        "ON s.object_id = o.id AND s.origin = %s", o))
    pid = {str(r["object_id"]): r["source_key"] for r in q(
        "SELECT object_id, source_key FROM twin_pa.source_keys WHERE origin = %s", o)}
    gr = sorted((pid[str(r["object_id"])], n(r["group_key"]), r["created_by"] == o) for r in q(
        "SELECT object_id, group_key, created_by FROM twin_pa.groups WHERE origin = %s", o))
    at = sorted((pid[str(r["object_id"])], n(r["group_key"]), r["attr_key"], json.dumps(r["value"]))
                for r in q("SELECT a.* FROM twin_pa.current_attributes a JOIN twin_pa.source_keys s "
                           "ON s.object_id = a.object_id AND s.origin = %s", o))
    re_ = sorted((pid[str(r["object_id"])], n(r["group_key"]), n(r["rel_key"]),
                  pid.get(str(r["target_id"])), r["valid_from"], r["valid_to"])
                 for r in q("SELECT r.* FROM twin_pa.current_relations r JOIN twin_pa.source_keys s "
                            "ON s.object_id = r.object_id AND s.origin = %s", o))
    ev = sorted((r["kind"], n(r["group_key"])) for r in q(
        "SELECT kind, group_key FROM twin_pa.events WHERE origin = %s", o))
    return {"objects": ob, "groups": gr, "attributes": at, "relations": re_, "events": ev}


with pa:
    tuer = tsin.add(pa, "tuer", ADDRESS, "client:muster", {}, KEY["valid"], {}, "", "ta")
    pa.cursor().execute("UPDATE share_in SET state = 'test' WHERE id = %s", (tuer["id"],))
tsin.BULK = False
try:
    with pa:
        with pa.cursor() as cur_:
            cur_.execute("SELECT * FROM share_in WHERE id = %s", (tuer["id"],))
            inc_t = cur_.fetchone()
        tsin.load(pa, "pa", "pa", inc_t, fetch)
finally:
    tsin.BULK = True
s_bulk, s_door = signature("muster"), signature("tuer")
ok("Erstladung in Sammelschritten = dieselben Zeilen und Ereignisse wie Objekt für Objekt",
   s_bulk == s_door and s_bulk["objects"] and s_bulk["relations"] and s_bulk["events"],
   {k: (len(s_bulk[k]), len(s_door[k]),
        sorted(set(map(str, s_bulk[k])) ^ set(map(str, s_door[k])))[:4]) for k in s_bulk})

E = edges()
want = {(IDS["A"], "spamusterAccountHasPartSite", IDS["A1"]),
        (IDS["A"], "spamusterAccountHasPartSite", IDS["A2"]),
        (IDS["A1"], "spamusterSiteHasPartRoom", IDS["A1r1"]),
        (IDS["A1"], "spamusterSiteHasPartRoom", IDS["A1r2"]),
        (IDS["A1"], "spamusterSiteHasPartRoom", IDS["DUPr"]),
        (IDS["A2"], "spamusterSiteHasPartRoom", IDS["A2r1"])}
ok("Erstladung: die Beziehungen je Typenpaar (auch der Raum der Dublette hängt an Nord)",
   E == want, sorted(E ^ want))
g = {r["key"] for r in q("SELECT key FROM oaap_model.type_definitions WHERE origin = 'tenant:pa' "
                         "AND kind = 'group_types' AND key LIKE 'spamuster.%%'")}
ok("Erstladung: Gruppen je Typ (eine Gruppe des Anbieters auf drei Typen)",
   g == {"spamuster.account.stock.loc", "spamuster.site.stock.loc", "spamuster.room.stock.loc"}, g)
ok("Erstladung: Marke und Zustand", state()["state"] == "live" and state()["cursor"]
   and state()["objects"] == 7, dict(state(), key="…", bell_secret="…"))
print(f"      (Erstladung von 7 Objekten: {took:.2f} s)")

n_rows = q("SELECT count(*) AS n FROM twin_pa.attributes")[0]["n"] + \
    q("SELECT count(*) AS n FROM twin_pa.relations")[0]["n"]
mark_due()
word = run().get(IID)
n_rows2 = q("SELECT count(*) AS n FROM twin_pa.attributes")[0]["n"] + \
    q("SELECT count(*) AS n FROM twin_pa.relations")[0]["n"]
ok("ohne Änderung: nichts gelesen, nichts geschrieben", word == "nothing" and n_rows == n_rows2,
   (word, n_rows, n_rows2))
ok("ohne Klingel und vor 15 Minuten: nicht fällig", run().get(IID) is None)

# ------------------------------------------------------------- the doorbell
hook = q("SELECT * FROM twin_sh.webhooks WHERE principal = 'client:muster'")
ok("Klingel beim Anbieter angemeldet (ein Webhook der Freigabe auf die Klingel des Partners)",
   len(hook) == 1 and hook[0]["url"] == f"https://pa.partner.example/twin/v1/inbound/share/pa/{IID}"
   and state()["bell_secret"] == hook[0]["secret"], hook)
body = b'{"hook":1,"events":[]}'
with pa:
    wrong = tsin.ring(pa, IID, hooks.sign("falsch", int(time.time()), body), body, hooks.verify)
ok("Klingel mit falscher Signatur: nichts", wrong is False and state()["rung_at"] is None)
with pa:
    right = tsin.ring(pa, IID, hooks.sign(state()["bell_secret"], int(time.time()), body), body,
                      hooks.verify)
ok("Klingel mit passender Signatur: fällig", right is True and run().get(IID) == "nothing")
rv = client.post("/twin/v1/inbound/share/kein-mandant/1", data=b"{}")
ok("Klingel-Route: ein falscher Mandant ist 404", rv.status_code == 404, rv.status_code)

# ------------------------------------------------------------- a change, the bait
set_art("A1r1", "Lager")
set_art("B1", "Köder geändert")
mark_due()
word = run().get(IID)
rep = replica()
ok("eine Änderung beim Anbieter kommt an", word.startswith("read")
   and rep[IDS["A1r1"]][2].get("art") == "Lager", (word, rep.get(IDS["A1r1"])))
ok("die Änderung am Köder nicht", not any(t in json.dumps(rep, ensure_ascii=False)
                                          for t in BAIT_TITLES + ("Köder geändert",)), rep)

# ------------------------------------------------------------- leaving, entering
q("UPDATE twin_sh.relations SET valid_to = %s WHERE id = %s", TODAY, REL_A_A2)
ev("group.written", "A", ago=20)
mark_due()
word = run().get(IID)
left = {r["provider_id"] for r in q("SELECT provider_id::text FROM twin_pa.share_in_left "
                                    "WHERE share_in = %s", IID)}
E = edges()
ok("Austritt: Süd und sein Raum markiert", left == {IDS["A2"], IDS["A2r1"]}, (word, left))
ok("Austritt: die Beziehung Kunde -> Süd endet in der Kopie, die Objekte bleiben",
   (IDS["A"], "spamusterAccountHasPartSite", IDS["A2"]) not in E and IDS["A2"] in replica(), E)
ok("Austritt: gezählt", state()["objects"] == 5 and state()["left_count"] == 2,
   (state()["objects"], state()["left_count"]))
back = q("INSERT INTO twin_sh.relations (object_id, group_key, rel_key, target_id, valid_from, "
         "recorded_at, recorded_by) VALUES (%s, %s, 'hasPart', %s, %s, now(), 'bestand') "
         "RETURNING id", IDS["A"], G, IDS["A2"], TODAY)[0]["id"]
q("UPDATE twin_sh.relations SET superseded_by = %s WHERE id = %s", back, REL_A_A2)
ev("group.written", "A", ago=10)
mark_due()
word = run().get(IID)
left = q("SELECT provider_id FROM twin_pa.share_in_left WHERE share_in = %s", IID)
ok("Wiedereintritt: Marke weg, Beziehung wieder da",
   not left and (IDS["A"], "spamusterAccountHasPartSite", IDS["A2"]) in edges()
   and state()["objects"] == 7, (word, left))

# ------------------------------------------------------------- read-only
oid = q("SELECT object_id FROM twin_pa.source_keys WHERE origin = 'share:muster' AND source_key = %s",
        IDS["A1"])[0]["object_id"]
oid = str(oid)
gkey = "spamuster.site.stock.loc"
for who in ("person:jo", "client:fremd", "app:bestand"):
    with pa:
        try:
            tw.write_group(pa, oid, gkey, who, who, {"attributes": {"art": "x"}})
            why = ""
        except tw.Refused as e:
            why = str(e)
    ok(f"Kopie schreibgeschützt: {who} schreibt keine Gruppe", "read-only copy" in why, why)
with pa:
    try:
        tw.write_group(pa, oid, "fremd.gruppe", "person:jo", "jo", {"attributes": {}})
        why = ""
    except tw.Refused as e:
        why = str(e)
ok("Kopie schreibgeschützt: auch keine neue Gruppe", "read-only copy" in why, why)
with pa:
    try:
        tst.change(pa, oid, "t.pa.MusterSite", "share:muster", "aus", None, "person:jo", "jo",
                   ["persons"])
        why = ""
    except tw.Refused as e:
        why = str(e)
ok("Kopie schreibgeschützt: kein Status", "read-only copy" in why, why)
ok("Kopie: der Abholer selbst darf", tw.replica_owner("share:muster", "share:muster") == "")
own = str(uuid.uuid4())
q("INSERT INTO twin_pa.objects (id, type_key, title, owner_origin, recorded_by) "
  "VALUES (%s, 't.pa.Eigen', 'eigenes Objekt', 'person:jo', 'jo')", own)
rv = client.post("/internal/twin/merge", json={"keep": own, "drop": oid}, headers={
    "X-OAAP-Internal-Key": "share-in-test-key", "X-OAAP-Person-User": "ta",
    "X-OAAP-Person-Tenant": "pa", "X-OAAP-Person-Roles": "tenant_admin"})
ok("Kopie schreibgeschützt: nicht zusammenführbar", rv.status_code == 409
   and "read-only copy" in rv.get_data(as_text=True), (rv.status_code, rv.get_data(as_text=True)[:200]))

# ------------------------------------------------------------- revocation
KEY["valid"] = "oaapk_neu_" + uuid.uuid4().hex          # the provider revoked the old key
set_art("A1r2", "nach dem Widerruf", ago=8)
mark_due()
word = run().get(IID)
ok("Widerruf: das nächste Lesen wird abgelehnt", word == "refused" and state()["state"] == "refused"
   and "lehnt das Lesen ab" in (state()["last_error"] or ""), (word, state()["last_error"]))
ok("Ende (D6): der erste Widerruf stempelt ended_at", state()["ended_at"] is not None, state())
ENDED = state()["ended_at"]
with pa:
    rpl = tsin.replica_of(pa, "share:muster")
ok("Ende: jedes Kopie-Objekt nennt die Freigabe und das Ende",
   rpl and rpl["share"] == "muster" and rpl["ended_at"] and rpl["address"] == ADDRESS, rpl)
with pa:
    ok("kein Kopie-Objekt: replica_of None", tsin.replica_of(pa, "person:jo") is None)
ok("Ende: die Kopie bleibt", len(replica()) == len(SCOPE), len(replica()))
ok("Widerruf: nichts von danach in der Kopie",
   replica()[IDS["A1r2"]][2].get("art") != "nach dem Widerruf")
mark_due()
ok("abgelehnt: nicht mehr fällig", run().get(IID) is None)
with pa:
    tsin.again(pa, IID)
ok("erneut lesen: wieder fällig (und wieder abgelehnt, solange der Schlüssel nicht gilt)",
   run().get(IID) == "refused")
ok("Ende: ein zweites Ablehnen behält das erste Datum", state()["ended_at"] == ENDED,
   (state()["ended_at"], ENDED))

# ------------------------------------------------------------- reading the export again
def rows_of(label):
    o = "share:" + label
    return {t: q(f"SELECT count(*) AS n FROM twin_pa.{t} x JOIN twin_pa.source_keys s ON "
                 f"s.object_id = x.object_id AND s.origin = %s", o)[0]["n"]
            for t in ("attributes", "relations", "events", "groups")}


def load_again(label):
    with pa:
        with pa.cursor() as cur_:
            cur_.execute("UPDATE share_in SET key = %s WHERE label = %s", (KEY["valid"], label))
            cur_.execute("SELECT * FROM share_in WHERE label = %s", (label,))
            inc_ = cur_.fetchone()
        tsin.load(pa, "pa", "pa", inc_, fetch)


load_again("tuer")                    # catch up with what the provider changed meanwhile
before = rows_of("tuer")
DOOR_CALLS = []
real_wn, real_wr = tsin.write_node, tsin.write_relations
tsin.write_node = lambda *a, **k: DOOR_CALLS.append("node") or real_wn(*a, **k)
tsin.write_relations = lambda *a, **k: DOOR_CALLS.append("rel") or real_wr(*a, **k)
try:
    load_again("tuer")
finally:
    tsin.write_node, tsin.write_relations = real_wn, real_wr
ok("Export neu gelesen, nichts geändert: keine neue Zeile, kein Gang durch die Tür",
   rows_of("tuer") == before and not DOOR_CALLS, (before, rows_of("tuer"), DOOR_CALLS))
set_art("A1r1", "Lager neu", ago=5)
load_again("tuer")
after = rows_of("tuer")
lager = q("SELECT a.value FROM twin_pa.current_attributes a JOIN twin_pa.source_keys s ON "
          "s.object_id = a.object_id AND s.origin = 'share:tuer' AND s.source_key = %s "
          "WHERE a.attr_key = 'art'", IDS["A1r1"])
ok("Export neu gelesen, ein Wert geändert: genau diese Zeile und ein Ereignis",
   after["attributes"] == before["attributes"] + 1 and after["events"] == before["events"] + 1
   and after["relations"] == before["relations"] and lager and lager[0]["value"] == "Lager neu",
   (before, after, lager))

# ------------------------------------------------------------- registry only grows by INSERT
import copy  # noqa: E402
grown = copy.deepcopy(m)
gk0 = next(iter(grown["groups"]))
grown["groups"][gk0]["attributes"] = list(grown["groups"][gk0]["attributes"]) + [
    {"key": "neuesFeld", "title": "Neu", "value_type": "text"}]
try:
    with pa:
        tsin.apply_model(pa, "pa", "pa", "muster", grown, {(t["key"], gk0) for t in grown["types"]})
    ok("gewachsene Gruppe: ein Satz statt UPDATE", False, "kein Fehler")
except RuntimeError as e:
    ok("gewachsene Gruppe: ein Satz statt UPDATE (die Rolle darf nur einfügen)",
       "erweitert" in str(e) and "neuesFeld" in str(e), str(e))
except psycopg2.Error as e:
    pa.rollback()
    ok("gewachsene Gruppe: ein Satz statt UPDATE", False, str(e)[:200])


class _Boom:
    def __call__(self, *a, **k):
        raise psycopg2.errors.InsufficientPrivilege("permission denied (Probe)")


real_load = tsin.load
tsin.load = _Boom()
with pa:
    pa.cursor().execute("UPDATE share_in SET cursor = NULL, state = 'live', next_at = NULL, "
                        "key = %s WHERE id = %s", (KEY["valid"], IID))
try:
    word = run().get(IID)
    ok("Datenbankfehler beim Laden: 'failed' und der Satz in last_error, kein Absturz",
       word == "failed" and "Probe" in (state().get("last_error") or ""), (word, state()))
except psycopg2.Error as e:
    ok("Datenbankfehler beim Laden: kein Absturz", False, str(e)[:200])
finally:
    tsin.load = real_load

# ------------------------------------------------------------- the tenant admin's view
H = {"X-OAAP-Internal-Key": "share-in-test-key", "X-OAAP-Person-User": "ta",
     "X-OAAP-Person-Tenant": "pa", "X-OAAP-Person-Roles": "tenant_admin"}
rv = client.get("/internal/twin/incoming", headers=H)
txt = rv.get_data(as_text=True)
ok("Übersicht: die eingehende Freigabe ohne Schlüssel und Klingel-Geheimnis",
   rv.status_code == 200 and '"muster"' in txt and "oaapk_" not in txt
   and "whsec_" not in txt, txt[:300])
rv = client.get("/internal/twin/incoming", headers=dict(H, **{"X-OAAP-Person-Roles": "user"}))
ok("Übersicht: nur für tenant_admin", rv.status_code == 403, rv.status_code)
rv = client.post("/internal/twin/incoming", headers=H, json={
    "label": "zweite", "address": ADDRESS, "principal": "client:x", "summary": {},
    "key": "oaapk_y", "bell_base": "https://pa.partner.example/twin/v1/inbound/share/pa"})
ok("Übernahme durch das Portal: 201, ohne Schlüssel in der Antwort",
   rv.status_code == 201 and "oaapk_y" not in rv.get_data(as_text=True)
   and rv.get_json()["incoming"]["label"] == "zweite", rv.get_data(as_text=True)[:300])

# ------------------------------------------------------------- the ticket
tk = coupling.share_ticket({"address": ADDRESS, "label": "Freigabe client:muster",
                            "principal": "client:muster", "redeem": ADDRESS + "/platform/couple/redeem",
                            "until": "2026-12-07T10:00:00Z", "key_days": 365,
                            "share": {"root_title": "Kunde Muster", "types": READS}}, "c1_" + "x" * 43)
back_ = coupling.decode(coupling.encode(tk))
ok("Ticket twin-share: Art, Zwilling, was geteilt wird, kein Browser-Link",
   back_["kind"] == "twin-share" and back_["twin"] == ADDRESS + "/twin/v1"
   and back_["share"]["root_title"] == "Kunde Muster" and "links" not in back_, back_)
ok("Kopplungsarten: twin-share bekannt", "twin-share" in coupling.KINDS
   and "twin-share" in coupling.KEY_KINDS)
print(f"      (Aufrufe beim Anbieter: {len(CALLS)})")

# ------------------------------------------------------------- stage 3: personal fields, the end
WHY = "Ansprechpartner des Kunden, Vertrag §3"
KEY["pers"] = "oaapk_pers_" + uuid.uuid4().hex
with pa:
    rec = tsin.add(pa, "pers", ADDRESS, "client:persoenlich", {"root_title": "Kunde Muster"},
                   KEY["pers"], {}, "", "ta")
PID = rec["id"]
with pa:
    word = dict(tsin.run(pa, "pa", "pa", fetch, poll_s=900)).get(PID)
pst = q("SELECT * FROM twin_pa.share_in WHERE id = %s", PID)[0]
ok("Feld mit Grund: geladen", str(word).startswith("loaded"), (word, pst["last_error"]))
ok("Feld mit Grund: share_in.personal aus dem Modell", pst["personal"] == {"contact": WHY},
   pst["personal"])
prow = q("SELECT o.id, o.title, a.value FROM twin_pa.source_keys s JOIN twin_pa.objects o "
         "ON o.id = s.object_id LEFT JOIN twin_pa.current_attributes a ON a.object_id = o.id "
         "AND a.attr_key = 'contact' WHERE s.origin = 'share:pers'")
vals = {r["title"]: r["value"] for r in prow}
ok("Feld mit Grund: Frau Muster ist in der Kopie", vals.get("Kunde Muster") == "Frau Muster", vals)
ok("Feld mit Grund: kein Köder, auch nicht sein Ansprechpartner",
   not any(t in json.dumps(vals, ensure_ascii=False) for t in BAIT_TITLES), vals)
ok("ohne Nennung: die Kopie 'muster' hat kein contact",
   not q("SELECT 1 FROM twin_pa.current_attributes a JOIN twin_pa.source_keys s ON "
         "s.object_id = a.object_id AND s.origin = 'share:muster' WHERE a.attr_key = 'contact'"))
oid_a = next(r["id"] for r in prow if r["title"] == "Kunde Muster")
HO = dict(H, **{"X-OAAP-Person-Roles": "user"})
rv = client.get(f"/internal/twin/objects/{oid_a}", headers=HO)
ob = rv.get_json() or {}
ok("Objektseite: die Kopie nennt Freigabe und Feld mit Grund, kein Ende",
   rv.status_code == 200 and (ob.get("replica") or {}).get("personal") == {"contact": WHY}
   and ob["replica"]["share"] == "pers" and ob["replica"]["ended_at"] is None,
   (rv.status_code, ob.get("replica")))
own_id = q("SELECT id FROM twin_pa.objects WHERE owner_origin = 'person:jo' LIMIT 1")[0]["id"]
rv = client.get(f"/internal/twin/objects/{own_id}", headers=HO)
ok("Objektseite: ein eigenes Objekt hat kein replica", "replica" not in (rv.get_json() or {}),
   rv.get_json())
rv = client.get("/internal/twin/incoming", headers=H)
inc_pers = next((i for i in (rv.get_json() or {}).get("incoming", []) if i["label"] == "pers"), {})
ok("Übersicht: Feld mit Grund, ended_at leer", inc_pers.get("personal") == {"contact": WHY}
   and inc_pers.get("ended_at") is None and "oaapk_" not in rv.get_data(as_text=True), inc_pers)

good = KEY["pers"]
KEY["pers"] = "oaapk_widerrufen_" + uuid.uuid4().hex
q("UPDATE twin_pa.share_in SET next_at = now() WHERE id = %s", PID)
with pa:
    word = dict(tsin.run(pa, "pa", "pa", fetch, poll_s=900)).get(PID)
rv = client.get(f"/internal/twin/objects/{oid_a}", headers=HO)
ob = rv.get_json() or {}
ok("Ende der Freigabe: abgelehnt, die Objektseite sagt beendet mit Datum",
   word == "refused" and (ob.get("replica") or {}).get("ended_at"), (word, ob.get("replica")))
ok("Ende der Freigabe: die Kopie bleibt mit ihrem Feld",
   q("SELECT a.value FROM twin_pa.current_attributes a WHERE a.object_id = %s "
     "AND a.attr_key = 'contact'", oid_a)[0]["value"] == "Frau Muster")
KEY["pers"] = good                      # the provider let it read again
with pa:
    tsin.again(pa, PID)
with pa:
    word = dict(tsin.run(pa, "pa", "pa", fetch, poll_s=900)).get(PID)
pst = q("SELECT * FROM twin_pa.share_in WHERE id = %s", PID)[0]
ok("wieder gelesen: das Ende ist weg", pst["state"] == "live" and pst["ended_at"] is None,
   (word, pst["state"], pst["ended_at"]))

# a share refused before 0.1.469 has no ended_at and is never read again:
# the schema's care dates it from its last read, once (0.1.470)
q("INSERT INTO twin_pa.share_in (label, address, principal, key, state, read_at, created_by) "
  "VALUES ('alt', %s, 'client:alt', 'oaapk_alt', 'refused', now() - interval '3 days', 'ta')", ADDRESS)
DDL2 = []
a._store_psql = lambda sql, *x, **k: DDL2.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._twin_ensure_tables("twin_pa")             # the care that runs at every update
a._store_psql = real
with admin.cursor() as cur:
    for sql in DDL2:
        cur.execute(sql)
alt = q("SELECT ended_at, read_at FROM twin_pa.share_in WHERE label = 'alt'")[0]
live = q("SELECT ended_at FROM twin_pa.share_in WHERE id = %s", PID)[0]
ok("Nachtrag: eine früher abgelehnte Freigabe bekommt ihr Ende aus read_at, eine laufende nicht",
   alt["ended_at"] == alt["read_at"] and live["ended_at"] is None, (alt, live))

# ------------------------------------------------------------- stage 3: an erasure reaches the copy
import twin_read as tr              # noqa: E402
tr.FEED_LAG_S = 0                   # the test does not wait for late commits
HS = {"X-OAAP-Internal-Key": "share-in-test-key", "X-OAAP-Person-User": "jo",
      "X-OAAP-Person-Tenant": "sh", "X-OAAP-Person-Roles": "tenant_admin"}


def pers_titles():
    return {r["title"] for r in q("SELECT o.title FROM twin_pa.source_keys s JOIN twin_pa.objects o "
                                  "ON o.id = s.object_id WHERE s.origin = 'share:pers'")}


def read_pers():
    q("UPDATE twin_pa.share_in SET next_at = now() WHERE id = %s", PID)
    with pa:
        return dict(tsin.run(pa, "pa", "pa", fetch, poll_s=900)).get(PID)


ok("vor der Löschung: Raum N2 und Kunde Muster in der Kopie",
   {"Raum N2", "Kunde Muster"} <= pers_titles(), pers_titles())
rv = client.get(f"/internal/twin/objects/{IDS['A1r2']}/erase", headers=HS)
pv = rv.get_json() or {}
ok("Vorschau beim Anbieter: Titel, Zählung, die Freigaben, erlaubt",
   rv.status_code == 200 and pv.get("title") == "Raum N2" and pv["allowed"]
   and pv["rows"]["attributes"] >= 1 and "client:persoenlich" in pv["shares"], pv)
rv = client.post(f"/internal/twin/objects/{IDS['A1r2']}/erase", headers=HS,
                 json={"confirm": "Raum N2", "reason": "Raum aufgegeben, Daten weg"})
er = rv.get_json() or {}
ok("Löschung beim Anbieter (Hülle bleibt): zwei laufende Freigaben benachrichtigt",
   rv.status_code == 200 and er.get("whole") is False and er.get("shares") == 2
   and er.get("shares_live") == 2 and er.get("shares_ended") == 0, rv.get_data(as_text=True)[:300])
word = read_pers()
ok("beim Partner: Raum N2 ist aus der Kopie weg, der Rest bleibt",
   "Raum N2" not in pers_titles() and {"Kunde Muster", "Raum N1"} <= pers_titles(),
   (word, pers_titles()))
tr_pa = q("SELECT erased_by, type_key, whole, reason FROM twin_pa.erasures")
ok("beim Partner: die eigene Spur, ganz gelöscht, mit dem Grund",
   len(tr_pa) == 1 and tr_pa[0]["erased_by"] == "share:pers" and tr_pa[0]["whole"]
   and "Freigabe pers" in tr_pa[0]["reason"], tr_pa)
ok("beim Partner: ein eigenes object.erased mit Typ (für wer die Kopie weiterliest)",
   q("SELECT 1 FROM twin_pa.events WHERE kind = 'object.erased' AND type_key LIKE 't.pa.%%'"))

# the bait erased: no share hears of it
rv = client.post(f"/internal/twin/objects/{IDS['B1r1']}/erase", headers=HS,
                 json={"confirm": "Köder-Raum", "reason": "Köder geht, nicht geteilt"})
ok("Köder gelöscht: keine Freigabe benachrichtigt", (rv.get_json() or {}).get("shares") == 0,
   rv.get_data(as_text=True)[:200])
feed_txt = json.dumps(client.get("/twin/v1/changes?since=0&limit=1000",
                                 headers={"X-OAAP-User": "client:persoenlich"}).get_json())
ok("Strom der Freigabe: object.erased für Raum N2, nichts vom Köder",
   IDS["A1r2"] in feed_txt and "object.erased" in feed_txt and IDS["B1r1"] not in feed_txt,
   feed_txt[:300])

# the personal field: the customer erased whole -- Frau Muster gone at the partner.
# The share 'muster' has ended at the provider (client removed): it is named
# as ended, its partner does not hear of it (RFC-0145 §12.9)
ended_clients = json.loads(json.dumps(CLIENTS))
del ended_clients["clients"]["muster"]
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(ended_clients, f)
pv = client.get(f"/internal/twin/objects/{IDS['A']}/erase", headers=HS).get_json() or {}
ok("Vorschau: laufende und beendete Freigaben getrennt",
   pv.get("shares_live") == ["client:persoenlich"] and pv.get("shares_ended") == ["client:muster"], pv)
rv = client.post(f"/internal/twin/objects/{IDS['A']}/erase", headers=HS,
                 json={"confirm": "Kunde Muster", "reason": "Auskunft und Löschung, Art. 17",
                       "whole": True})
ok("Kunde ganz gelöscht beim Anbieter: eine laufende, eine beendete Freigabe",
   rv.status_code == 200 and (rv.get_json() or {}).get("whole")
   and rv.get_json().get("shares_live") == 1 and rv.get_json().get("shares_ended") == 1,
   rv.get_data(as_text=True)[:200])
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(CLIENTS, f)
word = read_pers()
ok("beim Partner: Kunde Muster ist weg, Frau Muster nirgends in der Kopie",
   "Kunde Muster" not in pers_titles() and not q(
       "SELECT 1 FROM twin_pa.attributes a JOIN twin_pa.source_keys s ON s.object_id = a.object_id "
       "AND s.origin = 'share:pers' WHERE a.value::text LIKE '%%Frau Muster%%'"), (word, pers_titles()))
ok("beim Anbieter: Kunde Muster, Frau Muster und der Titel nirgends mehr",
   not q("SELECT 1 FROM twin_sh.objects WHERE id = %s", IDS["A"])
   and not q("SELECT 1 FROM twin_sh.attributes WHERE value::text LIKE '%%Frau Muster%%'")
   and not q("SELECT 1 FROM twin_sh.relations WHERE target_id = %s OR object_id = %s",
             IDS["A"], IDS["A"]))
ok("beim Anbieter: die Spur nennt weder Titel noch Wert",
   not any(t in json.dumps(q("SELECT * FROM twin_sh.erasures"), default=str, ensure_ascii=False)
           for t in ("Raum N2", "Kunde Muster", "Frau Muster", "Köder-Raum")))

# ------------------------------------------------------------- §13: the note after the end
# 'muster' ended at the partner long ago (revocation above): its replica still
# holds Raum N2 and Kunde Muster, both erased at the provider since. Its
# webhook (the bell) kept URL and secret; each erasure queued a note.
FAKE = str(uuid.uuid4())                     # the partner's tenant id on the bell route
_gc = twin.get_conn


def gc(tid):
    if tid == FAKE:
        c = get_conn("pa")
        with c.cursor() as cur_:
            cur_.execute('SET ROLE "twin_pa"')
        return c
    return _gc(tid)


twin.get_conn = gc
SENT = []


def send_bell(url, body, headers):
    """The network to the partner: its real bell route."""
    SENT.append(json.loads(body))
    iid = url.rstrip("/").rsplit("/", 1)[1]
    rv_ = client.post(f"/twin/v1/inbound/share/{FAKE}/{iid}", data=body,
                      headers={"X-OAAP-Signature": headers["X-OAAP-Signature"],
                               "Content-Type": "application/json"})
    return rv_.status_code, rv_.get_data(as_text=True)


def deliver(clients):
    with get_conn("sh") as c:
        return hooks.deliver_notes(c, "sh", clients["clients"], False, send=send_bell)


def notes_of(state=None):
    return q("SELECT * FROM twin_sh.erasure_notes" + (" WHERE state = %s" if state else "")
             + " ORDER BY id", *([state] if state else []))


HOOK = q("SELECT * FROM twin_sh.webhooks WHERE principal = 'client:muster'")[0]
pend = notes_of("pending")
ok("Löschnachricht: je Löschung eine Zeile für den Webhook der Freigabe, keine für den Köder",
   sorted(str(n["object_id"]) for n in pend) == sorted([IDS["A1r2"], IDS["A"]])
   and all(n["hook_id"] == HOOK["id"] for n in pend), pend)
ok("vorher: die beendete Kopie hält Raum N2 und Kunde Muster",
   {IDS["A1r2"], IDS["A"]} <= set(replica()), sorted(replica()))

# while the share is live (client present) nothing is sent; the feed carries it
SENT.clear()
deliver(CLIENTS)
ok("laufende Freigabe: keine Nachricht, solange die Klingel das Ereignis nicht hinter sich hat",
   not SENT and len(notes_of("pending")) == 2, (SENT, notes_of()))
q("INSERT INTO twin_sh.erasure_notes (event_id, hook_id, principal, object_id) "
  "VALUES (1, %s, 'client:muster', %s)", HOOK["id"], IDS["A1"])
q("UPDATE twin_sh.webhooks SET cursor = 1 WHERE id = %s", HOOK["id"])
deliver(CLIENTS)
q("UPDATE twin_sh.webhooks SET cursor = %s WHERE id = %s", HOOK["cursor"], HOOK["id"])
fd = notes_of("feed")
ok("laufende Freigabe: hat die Klingel das Ereignis hinter sich, ist die Nachricht erledigt "
   "(über den Strom), ohne Kennung", not SENT and len(fd) == 1 and fd[0]["object_id"] is None
   and len(notes_of("pending")) == 2, (SENT, notes_of()))

# the client removed: the hooks service stops the webhook and dates its end
ENDED_CLIENTS = json.loads(json.dumps(CLIENTS))
del ENDED_CLIENTS["clients"]["muster"]
with get_conn("sh") as c:
    hooks.run_tenant(c, "sh", ENDED_CLIENTS["clients"], False)
h2 = q("SELECT * FROM twin_sh.webhooks WHERE id = %s", HOOK["id"])[0]
ok("Client entfernt: der Webhook steht still, mit Ende, URL und Geheimnis bleiben",
   h2["stopped_at"] and h2["ended_at"] and h2["secret"] == HOOK["secret"] and h2["url"] == HOOK["url"],
   h2)
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(ENDED_CLIENTS, f)
pv = client.get(f"/internal/twin/objects/{IDS['A1r1']}/erase", headers=HS).get_json() or {}
ok("Vorschau: die beendete Freigabe bekommt eine Löschnachricht",
   pv.get("shares_ended") == ["client:muster"] and pv.get("shares_noted") == ["client:muster"], pv)

# the forged ones first: nothing erased
before = set(replica())


def bell(iid, note, secret, ts=None):
    raw = json.dumps(note).encode()
    with pa:
        return tsin.bell(pa, iid, hooks.sign(secret, int(ts or time.time()), raw), raw, hooks.verify)


NOTE = {"kind": "share.erased", "share": "muster", "ids": [IDS["A1r2"], IDS["A"]]}
st, doc = bell(IID, NOTE, "falsch")
ok("Köder: falsches Geheimnis -> 401, nichts gelöscht", st == 401 and set(replica()) == before,
   (st, doc))
st, doc = bell(IID, NOTE, HOOK["secret"], ts=time.time() - 1000)
ok("Köder: veraltete Zeit -> 401, nichts gelöscht", st == 401 and set(replica()) == before,
   (st, doc))
q("UPDATE twin_pa.share_in SET bell_secret = 'pers-geheim' WHERE id = %s", PID)
pers_before = pers_titles()
st, doc = bell(PID, dict(NOTE, share="persoenlich", ids=[IDS["A1r1"]]), "pers-geheim")
q("UPDATE twin_pa.share_in SET bell_secret = NULL WHERE id = %s", PID)
ok("Köder: Nachricht an eine laufende Freigabe -> 409, ihre Kopie bleibt",
   st == 409 and pers_titles() == pers_before, (st, doc))
st, doc = bell(IID, dict(NOTE, ids=["kein-uuid"]), HOOK["secret"])
ok("Köder: keine Kennung -> 400", st == 400, (st, doc))
st, doc = bell(IID, {"kind": "share.erased", "ids": [str(own_id)]}, HOOK["secret"])
ok("Köder: die Kennung eines eigenen Objekts des Partners -> unbekannt, es bleibt",
   st == 200 and doc == {"erased": 0, "unknown": 1}
   and q("SELECT 1 FROM twin_pa.objects WHERE id = %s", own_id), (st, doc))

# the real note, through the hooks service and the bell route
SENT.clear()
words = deliver(ENDED_CLIENTS)
sent = notes_of("sent")
ok("Nachricht gesendet: eine, nur Art, Freigabe, Kennungen, Zeit",
   len(SENT) == 1 and set(SENT[0]) == {"kind", "share", "ids", "at"}
   and sorted(SENT[0]["ids"]) == sorted([IDS["A1r2"], IDS["A"]]), (SENT, words))
ok("beim Anbieter: gesendet, Antwort mit Zahlen, die Kennungen verworfen",
   len(sent) == 2 and all(n["object_id"] is None and n["answer"] == {"erased": 2, "unknown": 0}
                          for n in sent), sent)
ok("beim Partner: Raum N2 und Kunde Muster aus der beendeten Kopie weg, der Rest bleibt",
   not {IDS["A1r2"], IDS["A"]} & set(replica()) and IDS["A1r1"] in replica(), sorted(replica()))
tr_m = q("SELECT erased_by, whole, reason FROM twin_pa.erasures WHERE erased_by = 'share:muster'")
ok("beim Partner: die eigene Spur, ganz, 'nach Ende der Freigabe'",
   len(tr_m) == 2 and all(t["whole"] and "nach Ende der Freigabe" in t["reason"] for t in tr_m), tr_m)
st, doc = bell(IID, NOTE, HOOK["secret"])
ok("dieselbe Nachricht noch einmal: löscht nichts", st == 200 and doc == {"erased": 0, "unknown": 2},
   (st, doc))
pers_before = pers_titles()
st, doc = bell(IID, dict(NOTE, ids=[IDS["A1r1"]]), HOOK["secret"])
ok("eine Kennung, die beide Kopien halten: nur die der beendeten Freigabe geht",
   st == 200 and doc["erased"] == 1 and IDS["A1r1"] not in replica()
   and "Raum N1" in pers_titles() and pers_titles() == pers_before, (st, doc))

# the page's data, closing the path
HS_ = dict(HS)
d = client.get("/internal/twin/erasures", headers=HS_).get_json() or {}
ok("Spur: Nachrichten je Löschung und Freigabe, ohne Kennung",
   any(n["share"] == "client:muster" and n["state"] == "sent" and n["erased"] == 2
       for n in d.get("notes", []))
   and IDS["A1r2"] not in json.dumps(d), d.get("notes"))
ok("Spur: der Weg zur beendeten Freigabe, offen",
   [(w["share"], w["live"], w["closed_at"]) for w in d.get("paths", [])] == [("client:muster", False, None)],
   d.get("paths"))
rv = client.post(f"/internal/twin/erasure-paths/{HOOK['id']}/close", headers=HS_,
                 json={"confirm": "falsch"})
ok("Weg schließen: falscher Name 409", rv.status_code == 409, rv.status_code)
rv = client.post(f"/internal/twin/erasure-paths/{HOOK['id']}/close",
                 headers=dict(HS_, **{"X-OAAP-Person-Roles": "user"}), json={"confirm": "muster"})
ok("Weg schließen: nur tenant_admin", rv.status_code == 403, rv.status_code)
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(CLIENTS, f)
rv = client.post(f"/internal/twin/erasure-paths/{HOOK['id']}/close", headers=HS_,
                 json={"confirm": "muster"})
ok("Weg schließen: bei laufender Freigabe 409", rv.status_code == 409, rv.get_data(as_text=True))
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(ENDED_CLIENTS, f)
q("INSERT INTO twin_sh.erasure_notes (event_id, hook_id, principal, object_id) "
  "VALUES (2, %s, 'client:muster', %s)", HOOK["id"], IDS["A2"])
rv = client.post(f"/internal/twin/erasure-paths/{HOOK['id']}/close", headers=HS_,
                 json={"confirm": "muster"})
h3 = q("SELECT * FROM twin_sh.webhooks WHERE id = %s", HOOK["id"])[0]
ok("Weg schließen: geschlossen, wartende Nachrichten mit, ohne Kennung",
   rv.status_code == 200 and h3["notes_closed_at"] and "tenant:jo" in h3["notes_closed_why"]
   and not notes_of("pending") and notes_of("closed")[-1]["object_id"] is None,
   (rv.get_data(as_text=True), h3["notes_closed_why"]))
pv = client.get(f"/internal/twin/objects/{IDS['A2r1']}/erase", headers=HS).get_json() or {}
ok("nach dem Schließen: die beendete Freigabe bekommt keine Nachricht mehr",
   pv.get("shares_ended") == ["client:muster"] and pv.get("shares_noted") == [], pv)

# 410: the partner removed its incoming share -> the path closes
q("UPDATE twin_sh.webhooks SET notes_closed_at = NULL, notes_closed_why = NULL, url = %s "
  "WHERE id = %s", HOOK["url"].rsplit("/", 1)[0] + "/99999", HOOK["id"])
q("INSERT INTO twin_sh.erasure_notes (event_id, hook_id, principal, object_id) "
  "VALUES (3, %s, 'client:muster', %s)", HOOK["id"], IDS["A2"])
deliver(ENDED_CLIENTS)
h4 = q("SELECT * FROM twin_sh.webhooks WHERE id = %s", HOOK["id"])[0]
ok("410 vom Partner: Nachricht 'gone', der Weg schließt sich",
   notes_of()[-1]["state"] == "gone" and h4["notes_closed_at"] and "410" in h4["notes_closed_why"],
   (notes_of()[-1], h4["notes_closed_why"]))
# ------------------------------------------------------------- §13.4: the partner removes an incoming share
HP = {"X-OAAP-Internal-Key": "share-in-test-key", "X-OAAP-Person-User": "pa-chef",
      "X-OAAP-Person-Tenant": FAKE, "X-OAAP-Person-Roles": "tenant_admin"}


def copies(label):
    return {r["source_key"] for r in q("SELECT source_key FROM twin_pa.source_keys "
                                       "WHERE origin = %s", "share:" + label)}


unindexed = q("""SELECT conrelid::regclass::text AS t, pg_get_constraintdef(c.oid) AS d FROM pg_constraint c
  WHERE contype = 'f' AND connamespace = 'twin_pa'::regnamespace AND NOT EXISTS (
    SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid
    AND (i.indkey::int2[])[0:array_length(c.conkey, 1) - 1] = c.conkey)""")
ok("jeder Fremdschlüssel hat einen Index auf der verweisenden Seite (sonst sucht jedes "
   "gelöschte Objekt ganze Tabellen ab)", not unindexed, unindexed)
ok("was auf ein Objekt zeigt, ist indiziert (relations/activities nach target_id)",
   {r["i"] for r in q("SELECT indexrelid::regclass::text AS i FROM pg_index WHERE indrelid IN "
                      "('twin_pa.relations'::regclass, 'twin_pa.activities'::regclass)")}
   >= {"twin_pa.relations_target", "twin_pa.activities_target"})
m_before, p_before, t_before = copies("muster"), copies("pers"), copies("tuer")
rv = client.post(f"/internal/twin/incoming/{IID}/remove", headers=HP, json={"confirm": "musterx"})
ok("Entfernen: falscher Name 409, nichts gelöscht", rv.status_code == 409
   and copies("muster") == m_before, (rv.status_code, rv.get_data(as_text=True)))
rv = client.post(f"/internal/twin/incoming/{IID}/remove",
                 headers=dict(HP, **{"X-OAAP-Person-Roles": "admin"}), json={"confirm": "muster"})
ok("Entfernen: nur tenant_admin (Löschen, RFC-0090 D6)", rv.status_code == 403
   and copies("muster") == m_before, rv.status_code)
holder = get_conn("pa")
with holder.cursor() as cur:
    cur.execute("SELECT pg_advisory_lock(hashtext(%s))", (f"share_in:{IID}",))
rv = client.post(f"/internal/twin/incoming/{IID}/remove", headers=HP, json={"confirm": "muster"})
holder.close()
ok("Entfernen: während eines Lesens 409, nichts gelöscht", rv.status_code == 409
   and copies("muster") == m_before, (rv.status_code, rv.get_data(as_text=True)))
ev_before = q("SELECT count(*) AS n FROM twin_pa.events WHERE kind = 'object.erased'")[0]["n"]
er_before = q("SELECT count(*) AS n FROM twin_pa.erasures")[0]["n"]
CALLS.clear()
rv = client.post(f"/internal/twin/incoming/{IID}/remove", headers=HP, json={"confirm": " muster "})
doc = rv.get_json() or {}
ok("Entfernen der beendeten Freigabe: 200, alle Objekte der Kopie gelöscht, keine Klingel abzumelden",
   rv.status_code == 200 and doc.get("erased") == len(m_before) and len(m_before) > 0
   and doc.get("bell") is None and not CALLS, (rv.status_code, doc, CALLS))
ok("Entfernen: die Kopie ist leer, Zeile und Austrittsmarken weg",
   not copies("muster") and not q("SELECT 1 FROM twin_pa.share_in WHERE id = %s", IID)
   and not q("SELECT 1 FROM twin_pa.share_in_left WHERE share_in = %s", IID)
   and not q("SELECT 1 FROM twin_pa.objects WHERE owner_origin = 'share:muster'"))
ok("Köder: die andere Kopie und das eigene Objekt bleiben",
   copies("pers") == p_before and q("SELECT 1 FROM twin_pa.objects WHERE id = %s", own_id))
tr_r = q("SELECT * FROM twin_pa.erasures ORDER BY id DESC LIMIT 1")[0]
ev_n = q("SELECT count(*) AS n FROM twin_pa.events WHERE kind = 'object.erased'")[0]["n"]
ok("Spur: genau eine Zeile, von der Person, ganz, mit Grund und Zahl, ohne Titel",
   q("SELECT count(*) AS n FROM twin_pa.erasures")[0]["n"] == er_before + 1
   and tr_r["erased_by"] == "pa-chef" and tr_r["whole"] and tr_r["objects"] == len(m_before)
   and tr_r["reason"] == "eingehende Freigabe entfernt (Freigabe muster)"
   and not any(t in json.dumps(tr_r, default=str) for t in ("Kunde Muster", "Raum")), tr_r)
ok("je Objekt ein object.erased (wer die Kopie weiterliest, erfährt es)",
   ev_n - ev_before == len(m_before), (ev_before, ev_n))
st, doc = bell(IID, NOTE, HOOK["secret"])
ok("Klingel der entfernten Freigabe: eine Löschnachricht bekommt 410", st == 410, (st, doc))
raw = b'{"hook": 1, "events": []}'
with pa:
    st, doc = tsin.bell(pa, IID, hooks.sign(HOOK["secret"], int(time.time()), raw), raw,
                        hooks.verify)
ok("Klingel der entfernten Freigabe: auch ein Klingeln bekommt 410", st == 410, (st, doc))

# the provider: a ring answered 410 stops the webhook at once and closes its path
q("UPDATE twin_sh.webhooks SET url = %s, stopped_at = NULL, ended_at = NULL, failures = 0, "
  "notes_closed_at = NULL, notes_closed_why = NULL, cursor = 0, next_try_at = NULL WHERE id = %s",
  HOOK["url"], HOOK["id"])
q("INSERT INTO twin_sh.erasure_notes (event_id, hook_id, principal, object_id) "
  "VALUES (4, %s, 'client:muster', %s)", HOOK["id"], IDS["A2"])
hk = q("SELECT * FROM twin_sh.webhooks WHERE id = %s", HOOK["id"])[0]
with get_conn("sh") as c:
    word = hooks.deliver_one(c, hk, CLIENTS["clients"]["muster"], "sh", False, send=send_bell)
h5 = q("SELECT * FROM twin_sh.webhooks WHERE id = %s", HOOK["id"])[0]
ok("Anbieter: Klingeln mit 410 beantwortet -> Webhook steht still, beendet, Weg zu, Nachrichten 'gone'",
   word == "gone" and h5["stopped_at"] and h5["ended_at"] and h5["notes_closed_at"]
   and "410" in h5["notes_closed_why"] and int(h5["failures"] or 0) == 0
   and notes_of()[-1]["state"] == "gone" and notes_of()[-1]["object_id"] is None,
   (word, h5["last_error"], notes_of()[-1]))

# a live share: its bell is unregistered at the provider first
st, hdoc = fetch("POST", ADDRESS + "/twin/v1/webhooks", KEY["pers"],
                 body={"url": f"https://pa.partner.example/twin/v1/inbound/share/{FAKE}/{PID}",
                       "kinds": []})
ok("vorher: die laufende Freigabe pers hat eine Klingel beim Anbieter", st in (200, 201)
   and hdoc.get("id"), (st, hdoc))
q("UPDATE twin_pa.share_in SET bell_hook = %s, bell_secret = %s WHERE id = %s",
  hdoc["id"], hdoc["secret"], PID)
real_get_json = hooks.get_json
hooks.get_json = fetch
CALLS.clear()
rv = client.post(f"/internal/twin/incoming/{PID}/remove", headers=HP, json={"confirm": "pers"})
hooks.get_json = real_get_json
doc = rv.get_json() or {}
hp_ = q("SELECT removed_at FROM twin_sh.webhooks WHERE id = %s", hdoc["id"])[0]
ok("Entfernen einer laufenden Freigabe: Klingel abgemeldet (DELETE beim Anbieter), Kopie gelöscht",
   rv.status_code == 200 and doc.get("bell") == "abgemeldet"
   and ("DELETE", f"{ADDRESS}/twin/v1/webhooks/{hdoc['id']}") in CALLS
   and hp_["removed_at"] is not None and not copies("pers") and doc.get("erased") == len(p_before),
   (rv.status_code, doc, CALLS))
ok("danach: das eigene Objekt bleibt, die Freigabe pers ist weg, andere bleiben",
   q("SELECT 1 FROM twin_pa.objects WHERE id = %s", own_id)
   and not q("SELECT 1 FROM twin_pa.share_in WHERE id = %s", PID)
   and copies("tuer") == t_before and q("SELECT 1 FROM twin_pa.share_in"))
with pa:
    again_ = tsin.add(pa, "muster", ADDRESS, "client:muster", {}, KEY["valid"], {},
                      "https://pa.partner.example/twin/v1/inbound/share/pa", "ta")
ok("derselbe Name nach dem Entfernen: wieder einlösbar", again_["state"] == "new", again_)
rv = client.post(f"/internal/twin/incoming/{again_['id']}/remove", headers=HP,
                 json={"confirm": "muster"})
ok("eine leere Freigabe entfernen: 200, 0 Objekte, keine Spurzeile",
   rv.status_code == 200 and (rv.get_json() or {}).get("erased") == 0
   and q("SELECT count(*) AS n FROM twin_pa.erasures")[0]["n"] == er_before + 2,
   rv.get_data(as_text=True))

twin.get_conn = _gc
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(CLIENTS, f)

# a share's webhook stopped before 0.1.473 has no ended_at: the care dates it (0.1.474)
q("INSERT INTO twin_sh.webhooks (principal, url, secret, stopped_at, last_error) VALUES "
  "('client:alt', 'https://x.example/b', 's', now() - interval '2 days', 'the client was removed'), "
  "('client:kaputt', 'https://x.example/c', 's', now() - interval '1 day', 'HTTP 500')")
DDL3 = []
a._store_psql = lambda sql, *x, **k: DDL3.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._twin_ensure_tables("twin_sh")
a._store_psql = real
with admin.cursor() as cur:
    for sql in DDL3:
        cur.execute(sql)
old_ = {r["principal"]: r for r in q("SELECT principal, ended_at, stopped_at FROM twin_sh.webhooks "
                                     "WHERE principal IN ('client:alt', 'client:kaputt')")}
ok("Nachtrag: ein vor 0.1.473 gestoppter Webhook eines entfernten Clients bekommt sein Ende, "
   "einer mit anderem Fehler nicht",
   old_["client:alt"]["ended_at"] == old_["client:alt"]["stopped_at"]
   and old_["client:kaputt"]["ended_at"] is None, old_)

pa.close()
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
for f_ in FAILED:
    print("  -", f_)
sys.exit(1 if fails else 0)
