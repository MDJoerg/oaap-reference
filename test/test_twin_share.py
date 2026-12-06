#!/usr/bin/env python3
"""Eine Freigabe für einen Partner: ein Client, der nur einen Teilbaum liest
(RFC-0145 Stufe 1, oaap.data.twin 0.17 §2.28) -- gegen eine echte PostgreSQL.

Ein Bestand: Kunde Muster -> 2 Standorte -> 3 Räume; daneben der Köder, Kunde
Köder -> Standort -> Raum, mit denselben Typen. Dazu: eine Beziehung, die
nicht freigegeben ist (Standort A2 servedBy Köder-Standort), ein Objekt eines
anderen Typs auf dem Weg (ein Artikel, unter dem wieder ein Raum hängt), eine
Dublette, die in Standort A1 zusammengeführt ist und einen eigenen Raum hat,
eine zweite Gruppe (Preis) und ein personenbezogenes Feld.

Festgehalten wird:

- der Köder taucht auf keinem Leseweg auf: objects, objects/<id> (+status,
  periods), graph, paths, export (json und graphml), series, changes, Webhook;
- ein Client ohne Freigabe sieht ihn weiterhin (die Probe, dass er da ist);
- nur die freigegebenen Gruppen, kein personenbezogenes Feld;
- fällt ein Teil aus dem Teilbaum: `share.left` für ihn und alles darunter,
  an seiner Stelle im Strom, bei einem zweiten Lesen wieder; kommt er zurück:
  `share.entered`; andere Clients sehen davon nichts;
- ohne neues Ereignis der Typen wird der Teilbaum nicht neu gegangen;
- `at` in der Vergangenheit geht den Baum für diesen Tag;
- eine beendete Freigabe liest nichts;
- appctl: was eine Freigabe sein darf und was nicht; die interne Übersicht.

Aufruf: TS_DSN=... python3 test/test_twin_share.py   (im Linux-Runner)
"""
import datetime
import json
import os
import re
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-share-"))
os.environ["INTERNAL_API_KEY"] = "share-test-key"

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
import hooks                        # noqa: E402
import twin_share as tsh            # noqa: E402

# ------------------------------------------------------------ the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_sh")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_sh"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_sh"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_sh')
                   THEN CREATE ROLE "twin_sh" LOGIN; END IF; END $$""")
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


for k in ("Account", "Site", "Room", "Article"):
    typ(k, "object_types", {"key": k, "title": k})
typ("art", "attribute_types", {"key": "art", "value_type": "text"})
typ("contact", "attribute_types", {"key": "contact", "value_type": "text", "personal": True})
typ("price", "attribute_types", {"key": "price", "value_type": "decimal"})
typ("stock.loc", "group_types", {"key": "stock.loc", "attributes": ["art", "contact"]})
typ("stock.price", "group_types", {"key": "stock.price", "attributes": ["price"]})
typ("hasPart", "relation_types", {"key": "hasPart"})

NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
T0 = NOW - datetime.timedelta(days=30)
TODAY = NOW.date()
YESTERDAY = TODAY - datetime.timedelta(days=1)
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


obj("A", "Account", "Kunde Muster", contact="Frau Muster")
obj("A1", "Site", "Standort Nord")
obj("A2", "Site", "Standort Süd")
obj("A1r1", "Room", "Raum N1")
obj("A1r2", "Room", "Raum N2")
obj("A2r1", "Room", "Raum S1")
obj("B", "Account", "Kunde Köder", contact="Herr Köder")
obj("B1", "Site", "Köder-Standort")
obj("B1r1", "Room", "Köder-Raum")
obj("X", "Article", "Artikel 4711")
obj("XR", "Room", "Raum unter dem Artikel")
obj("DUP", "Site", "Standort Nord (Dublette)")
obj("DUPr", "Room", "Raum aus der Dublette")
rel("A", "hasPart", "A1")
REL_A_A2 = rel("A", "hasPart", "A2")
rel("A1", "hasPart", "A1r1")
rel("A1", "hasPart", "A1r2")
rel("A2", "hasPart", "A2r1")
rel("B", "hasPart", "B1")
rel("B1", "hasPart", "B1r1")
rel("A2", "servedBy", "B1")          # not a shared relation
rel("A1", "hasPart", "X")            # a type the share does not read ends the way down
rel("X", "hasPart", "XR")
rel("DUP", "hasPart", "DUPr")
# RFC-0145 §14: a stock written child -> parent (bestand's 'stockPartOf')
obj("P", "Account", "Dienstleister-Wurzel")
obj("C", "Account", "Kunde Rückwärts")
obj("C1", "Site", "Standort R")
obj("C1r", "Room", "Raum R1")
rel("C", "stockPartOf", "P")         # upwards: must never be followed from C
rel("C1", "stockPartOf", "C")
rel("C1r", "stockPartOf", "C1")
rel("B1", "stockPartOf", "B")        # the bait has the same shape
q("INSERT INTO twin_sh.aliases (alias_id, canonical_id, merged_at, merged_by) "
  "VALUES (%s, %s, %s, 'jo')", IDS["DUP"], IDS["A1"], T0)
BAIT = {IDS["B"], IDS["B1"], IDS["B1r1"]}
BAIT_TITLES = ("Kunde Köder", "Köder-Standort", "Köder-Raum", "Herr Köder")
SCOPE = {IDS[k] for k in ("A", "A1", "A2", "A1r1", "A1r2", "A2r1", "DUPr")}

# ------------------------------------------------------------- the service
APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {}}, f)
READS = ["Account", "Site", "Room"]
SHARE = {"root": "urn:oaap:obj:" + IDS["A"], "relations": ["hasPart"], "groups": [G]}
CLIENTS = {"clients": {
    "muster": {"tenant": "sh", "reads": READS, "share": SHARE},
    "zweite": {"tenant": "sh", "reads": READS, "share": {"root": IDS["A1"], "relations": ["hasPart"]}},
    "alles": {"tenant": "sh", "reads": READS},
    "dublette": {"tenant": "sh", "reads": READS, "share": {"root": IDS["DUP"], "relations": ["hasPart"]}},
    "vorbei": {"tenant": "sh", "reads": READS, "share": dict(SHARE, ended="2026-12-01")},
    # stage 3 (D3): a personal attribute by name with a reason; the old list form
    "persoenlich": {"tenant": "sh", "reads": READS, "share": dict(
        SHARE, personal={"contact": "Ansprechpartner des Kunden, Vertrag §3"})},
    "altliste": {"tenant": "sh", "reads": READS, "share": dict(SHARE, personal=["contact"])},
    # §14: '^key' follows the relation backwards; a mixed share never climbs
    "rueckwaerts": {"tenant": "sh", "reads": READS,
                    "share": {"root": IDS["C"], "relations": ["^stockPartOf"]}},
    "gemischt": {"tenant": "sh", "reads": READS,
                 "share": {"root": IDS["C1"], "relations": ["hasPart", "^stockPartOf"]}},
    "vorwaerts": {"tenant": "sh", "reads": READS,
                  "share": {"root": IDS["C"], "relations": ["stockPartOf"]}}}}
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump(CLIENTS, f)


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
client = twin.app.test_client()


def get(path, who="client:muster", **params):
    rv = client.get(path, query_string=params, headers={"X-OAAP-User": who})
    try:
        body = rv.get_json()
    except Exception:
        body = None
    return rv.status_code, body if body is not None else rv.get_data(as_text=True)


def no_bait(label, body):
    text = json.dumps(body, ensure_ascii=False) if not isinstance(body, str) else body
    hit = [b for b in BAIT if b in text] + [t for t in BAIT_TITLES if t in text]
    ok(f"Köder nicht genannt: {label}", not hit, hit)


def ids_of(nodes):
    return {n["id"].rsplit(":", 1)[-1] for n in nodes}


# --------------------------------------------------- the control: it is there
st, b = get("/twin/v1/export", who="client:alles")
ok("Probe: ein Client ohne Freigabe sieht den Köder", st == 200 and BAIT <= ids_of(b["nodes"]),
   (st, b if st != 200 else ""))

# ------------------------------------------------------------- every path
st, b = get("/twin/v1/export")
ok("export: genau der Teilbaum (mit dem Raum der Dublette, ohne Artikel und was darunter hängt)",
   st == 200 and ids_of(b["nodes"]) == SCOPE, (st, b if st != 200 else
                                                sorted(ids_of(b["nodes"]) ^ SCOPE)))
no_bait("export", b)
ok("export: Kanten nur im Teilbaum, servedBy zum Köder fehlt",
   all(e["source"].rsplit(":", 1)[-1] in SCOPE and e["target"].rsplit(":", 1)[-1] in SCOPE
       for e in b["edges"]) and not any(e["key"] == "servedBy" for e in b["edges"]), b["edges"])
groups = {k.split("+")[0] for n in b["nodes"] for k in n["groups"]}   # a merged duplicate shows as stock.loc+<id>
attrs = {k for n in b["nodes"] for g in n["groups"].values() for k in g["attributes"]}
ok("export: nur die freigegebene Gruppe", groups == {G}, groups)
ok("export: kein personenbezogenes Feld", "contact" not in attrs and "art" in attrs, attrs)
st, gm = get("/twin/v1/export", format="graphml")
no_bait("export graphml", gm)
ok("export graphml: lesbar", st == 200 and ET.fromstring(gm) is not None, st)

st, b = get("/twin/v1/objects", type="Site")
ok("objects?type=Site: nur Nord und Süd", st == 200 and ids_of(b["objects"]) == {IDS["A1"], IDS["A2"]},
   b)
no_bait("objects", b)
st, b = get("/twin/v1/objects", type="Account")
ok("objects?type=Account: nur Kunde Muster", st == 200 and ids_of(b["objects"]) == {IDS["A"]}, b)

for lab in ("B", "B1", "B1r1"):
    for suffix in ("", "/status", "/periods", "/graph"):
        st, b = get(f"/twin/v1/objects/{IDS[lab]}{suffix}")
        ok(f"objects/<Köder {lab}>{suffix}: 404", st == 404, (st, b))
st, b = get(f"/twin/v1/objects/{IDS['DUP']}")
ok("objects/<Dublette>: antwortet als Standort Nord (merged_from)",
   st == 200 and b["id"].endswith(IDS["A1"]) and b.get("merged_from", "").endswith(IDS["DUP"]), b)
st, b = get(f"/twin/v1/objects/{IDS['A']}")
ok("objects/<Kunde Muster>: nur stock.loc, ohne contact",
   st == 200 and set(b["groups"]) == {G} and "contact" not in b["groups"][G]["attributes"], b)
no_bait("objects/<Kunde Muster>", b)

st, b = get(f"/twin/v1/objects/{IDS['A2']}/graph", depth=3, direction="both")
ok("graph von Süd: 200", st == 200, (st, b))
no_bait("graph", b)
st, b = get(f"/twin/v1/objects/{IDS['A1r1']}/graph", depth=5)
no_bait("graph über die Wurzel hinweg", b)
st, b = get("/twin/v1/paths", **{"from": IDS["A2"], "to": IDS["B1"]})
ok("paths Süd -> Köder-Standort: 404", st == 404, (st, b))
st, b = get("/twin/v1/paths", **{"from": IDS["A1r1"], "to": IDS["A2r1"]})
ok("paths zwischen zwei Räumen des Teilbaums: gefunden", st == 200 and b["paths"], (st, b))
no_bait("paths", b)

st, b = get("/twin/v1/series", object=IDS["B1"])
ok("series?object=<Köder>: 404 (vor jeder Frage an die Zeitreihen)", st == 404, (st, b))
st, b = get("/twin/v1/series", object=IDS["A1"])
ok("series?object=<Nord>: nicht 404", st != 404, (st, b))

st, b = get("/twin/v1/objects", who="client:dublette", type="Room")
ok("Wurzel ist eine Dublette: der Teilbaum ihres Objekts (Standort Nord mit allen Räumen)",
   st == 200 and ids_of(b["objects"]) == {IDS["A1r1"], IDS["A1r2"], IDS["DUPr"]}, b)

st, b = get("/twin/v1/objects", who="client:vorbei", type="Site")
ok("beendete Freigabe: liest nichts", st == 200 and b["objects"] == [], b)

RSCOPE = {IDS["C"], IDS["C1"], IDS["C1r"]}
st, b = get("/twin/v1/export", who="client:rueckwaerts")
ok("§14 ^stockPartOf: der Bestand unter der Wurzel, nicht die Wurzel darüber",
   st == 200 and ids_of(b["nodes"]) == RSCOPE, (st, b if st != 200 else ids_of(b["nodes"])))
no_bait("§14 rückwärts export", b)
ok("§14 rückwärts: Kanten nur im Teilbaum (C -> P fehlt)",
   all(e["target"].rsplit(":", 1)[-1] in RSCOPE for e in b["edges"])
   and len(b["edges"]) == 2, b["edges"])
st, b = get("/twin/v1/export", who="client:rueckwaerts", at=(NOW - datetime.timedelta(hours=1)).isoformat())
ok("§14 rückwärts mit at in der Vergangenheit (walk_past): derselbe Teilbaum",
   st == 200 and ids_of(b["nodes"]) == RSCOPE, (st, b if st != 200 else ids_of(b["nodes"])))
st, b = get("/twin/v1/export", who="client:gemischt")
ok("§14 gemischt ab Standort R: Raum ja, Kunde darüber nein (stockPartOf abwärts zählt nicht für ^)",
   st == 200 and ids_of(b["nodes"]) == {IDS["C1"], IDS["C1r"]},
   (st, b if st != 200 else ids_of(b["nodes"])))
st, b = get("/twin/v1/export", who="client:vorwaerts")
ok("§14 stockPartOf ohne ^ ab dem Kunden klettert nach oben -- P ist ein Account, darum drin; "
   "der Bestand darunter nicht", st == 200 and ids_of(b["nodes"]) == {IDS["C"], IDS["P"]},
   (st, b if st != 200 else ids_of(b["nodes"])))

# ------------------------------------------------------------- the feed
st, b = get("/twin/v1/changes", since="0", limit="1000")
ok("changes ab 0: nur Objekte des Teilbaums", st == 200 and b["changes"] and
   {c["object"].rsplit(":", 1)[-1] for c in b["changes"]} <= SCOPE, (st, b))
no_bait("changes", b)
ok("changes ab 0: noch kein share.*", not any(c["kind"].startswith("share.") for c in b["changes"]))
st, b = get("/twin/v1/changes", since="now")
CUR = b["next"]
ok("changes?since=now: Cursor", st == 200 and isinstance(CUR, int), b)

WALKS = []
real_walk = tsh.walk
tsh.walk = lambda *x, **k: WALKS.append(1) or real_walk(*x, **k)
ev("group.written", "B1", ago=30)   # the bait changes -- a type of the share, so one walk
get("/twin/v1/changes", since=str(CUR))
n1 = len(WALKS)
get("/twin/v1/changes", since=str(CUR))
get("/twin/v1/objects", type="Room")
ok("ohne neues Ereignis kein neuer Gang", len(WALKS) == n1, (n1, len(WALKS)))
ev("group.written", "X", ago=29)     # an Article -- not a type of the share
get("/twin/v1/objects", type="Room")
ok("Ereignis eines fremden Typs: kein neuer Gang", len(WALKS) == n1, (n1, len(WALKS)))
st, b = get("/twin/v1/changes", since=str(CUR))
no_bait("changes nach einer Änderung am Köder", b)
ok("die Änderung am Köder erscheint nicht", b["changes"] == [], b)
CUR = b["next"]

# Süd leaves: the relation ends today, the account's group is written
q("UPDATE twin_sh.relations SET valid_to = %s WHERE id = %s", TODAY, REL_A_A2)
ev("group.written", "A", ago=20)
st, b = get("/twin/v1/changes", since=str(CUR))
left = [c for c in b["changes"] if c["kind"] == "share.left"]
ok("share.left für Süd und den Raum darunter",
   {c["object"].rsplit(":", 1)[-1] for c in left} == {IDS["A2"], IDS["A2r1"]}, b["changes"])
ok("share.left: an der Stelle des Ereignisses, mit eigener seq, nach dem Ereignis selbst",
   all(isinstance(c["seq"], int) and c["id"] >= b["changes"][0]["id"] for c in left)
   and b["changes"][0]["kind"] == "group.written", b["changes"])
st, b2 = get("/twin/v1/changes", since=str(CUR))
ok("ein zweites Lesen ab demselben Cursor bringt sie wieder (mindestens einmal)",
   [c.get("seq") for c in b2["changes"] if c["kind"] == "share.left"] == [c["seq"] for c in left],
   b2["changes"])
CUR2 = b["next"]
st, b = get("/twin/v1/objects", type="Site")
ok("Süd ist aus dem Teilbaum", ids_of(b["objects"]) == {IDS["A1"]}, b)
st, b = get("/twin/v1/export", at=str(YESTERDAY))
ok("export für gestern: Süd war noch dabei", st == 200 and IDS["A2"] in ids_of(b["nodes"]),
   (st, b if st != 200 else ""))
no_bait("export für gestern", b)

st, b = get("/twin/v1/changes", who="client:alles", since="0", limit="1000")
ok("ein Client ohne Freigabe sieht kein share.*",
   not any(c["kind"].startswith("share.") for c in b["changes"]), b)
st, b = get("/twin/v1/changes", who="client:zweite", since="0", limit="1000")
ok("eine zweite Freigabe sieht die Einträge der ersten nicht",
   not any(c["kind"].startswith("share.") for c in b["changes"]), b)

# Süd comes back -- as the twin writes it: a new row valid from today that
# supersedes the ended one (so the current version alone forgets yesterday)
back = q("INSERT INTO twin_sh.relations (object_id, group_key, rel_key, target_id, valid_from, "
         "recorded_at, recorded_by) VALUES (%s, %s, 'hasPart', %s, %s, now(), 'bestand') "
         "RETURNING id", IDS["A"], G, IDS["A2"], TODAY)[0]["id"]
q("UPDATE twin_sh.relations SET superseded_by = %s WHERE id = %s", back, REL_A_A2)
ev("group.written", "A", ago=10)
st, b = get("/twin/v1/changes", since=str(CUR2))
ent = [c for c in b["changes"] if c["kind"] == "share.entered"]
ok("share.entered für Süd und den Raum darunter",
   {c["object"].rsplit(":", 1)[-1] for c in ent} == {IDS["A2"], IDS["A2r1"]}, b["changes"])
no_bait("changes beim Wiedereintritt", b)
st, b = get("/twin/v1/export", at=str(YESTERDAY))
ok("export für gestern nach dem Wiedereintritt: Süd war gestern dabei (die Beziehung, wie sie damals "
   "aufgezeichnet war)", st == 200 and IDS["A2"] in ids_of(b["nodes"]) and IDS["A2r1"] in ids_of(b["nodes"]),
   (st, b if st != 200 else sorted(SCOPE - ids_of(b["nodes"]))))
st, b2 = get("/twin/v1/export", who="client:alles", at=str(YESTERDAY))
ok("... dieselbe Kante wie ohne Freigabe", st == 200 and any(
    e["source"].endswith(IDS["A"]) and e["target"].endswith(IDS["A2"]) for e in b2["edges"]), b2)

# ------------------------------------------------------------- the doorbell
q("INSERT INTO twin_sh.webhooks (principal, url, secret, cursor) "
  "VALUES ('client:muster', 'https://partner.example/bell', 's', 0)")
SENT = []
conn = get_conn("sh")
with conn:
    hook = hooks.due_hooks(conn)[0]
    word = hooks.deliver_one(conn, hook, CLIENTS["clients"]["muster"], "sh", False,
                             send=lambda url, body, h, method="POST": SENT.append(body) or (200, ""))
conn.close()
sent = json.loads(SENT[0]) if SENT else {}
ok("Webhook der Freigabe: zugestellt", word.startswith("sent"), word)
no_bait("Webhook", sent)
ok("Webhook: trägt share.left/share.entered mit",
   {"share.left", "share.entered"} <= {e["kind"] for e in sent.get("events", [])}, sent)

# ------------------------------------------------------------- personal fields (stage 3)
WHY = "Ansprechpartner des Kunden, Vertrag §3"
st, b = get("/twin/v1/model")
ok("model ohne genannte Felder: personal leer, contact fehlt",
   st == 200 and b.get("personal") == {} and "contact" not in
   [x["key"] for x in b["groups"][G]["attributes"]], (st, b))
st, b = get("/twin/v1/model", who="client:persoenlich")
ok("model mit contact=Grund: contact mit personal und der Grund",
   st == 200 and b.get("personal") == {"contact": WHY} and any(
       x["key"] == "contact" and x.get("personal") for x in b["groups"][G]["attributes"]), (st, b))
st, b = get("/twin/v1/export", who="client:persoenlich")
vals = {n["title"]: g["attributes"].get("contact") for n in b["nodes"] for g in n["groups"].values()}
ok("export mit contact=Grund: Frau Muster geht mit", vals.get("Kunde Muster") == "Frau Muster", vals)
no_bait("export mit personenbezogenem Feld", b)
st, b = get("/twin/v1/model", who="client:altliste")
ok("alte Liste ohne Grund: contact geht, Grund leer", st == 200 and b.get("personal") == {"contact": ""},
   (st, b))
st, b = get("/twin/v1/model", who="client:alles")
ok("model ohne Freigabe: kein Feld personal", st == 200 and "personal" not in b, (st, b))

r = a.twin_share_personal("contact = Ansprechpartner des Kunden, Vertrag §3; mobile=Rückruf bei Störung")
ok("appctl: Felder mit Grund", r == {"contact": WHY, "mobile": "Rückruf bei Störung"}, r)
ok("appctl: ein Feld ohne Grund wird abgewiesen", "reason" in a.twin_share_personal("contact"),
   a.twin_share_personal("contact"))
ok("appctl: ein zu kurzer Grund wird abgewiesen", "8 to 200" in a.twin_share_personal("contact=ja"))
ok("appctl: ein falscher Schlüssel wird abgewiesen", "key=reason" in a.twin_share_personal("con tact=Grund genug"))
ok("appctl: leer heißt keine", a.twin_share_personal("  ") == {})
r = a.twin_share_record(IDS["A"], "hasPart", "", "contact=" + WHY)
ok("appctl: der Eintrag trägt die Felder mit Grund", isinstance(r, dict) and r.get("personal") == {"contact": WHY}, r)
r = a.twin_share_record(IDS["A"], "hasPart", "", "contact")
ok("appctl: ein Fehler im Feld macht den Eintrag zum Satz", isinstance(r, str), r)

# ------------------------------------------------------------- appctl
r = a.twin_share_record("urn:oaap:obj:" + IDS["A"], "hasPart, contains", "stock.loc")
ok("appctl: eine Freigabe wird ein Eintrag",
   r == {"root": IDS["A"], "relations": ["contains", "hasPart"], "groups": ["stock.loc"]}, r)
ok("appctl: ohne Wurzel keine Freigabe", a.twin_share_record("", "hasPart") is None)
ok("appctl: Wurzel muss eine Kennung sein",
   "object id" in a.twin_share_record("Kunde Muster", "hasPart"))
ok("appctl: ohne Beziehungen keine Freigabe", "relations" in a.twin_share_record(IDS["A"], ""))
active = set(READS)
ok("appctl: eine Freigabe schreibt nicht",
   "reads only" in a.twin_client_problem("p1", "sh", "Site", active, writes="Site",
                                         share={"root": IDS["A"], "relations": ["hasPart"]}))
ok("appctl: eine Freigabe modelliert nicht",
   "reads only" in a.twin_client_problem("p1", "sh", "Site", active, models=True,
                                         share={"root": IDS["A"], "relations": ["hasPart"]}))
ok("appctl: eine Freigabe nennt Typen",
   "reads only" in a.twin_client_problem("p1", "sh", "", active, events=False,
                                         share={"root": IDS["A"], "relations": ["hasPart"]})
   or "name the types" in a.twin_client_problem("p1", "sh", "", active,
                                                share={"root": IDS["A"], "relations": ["hasPart"]}))
a.load_twin_clients = lambda: {}
ok("appctl: eine richtige Freigabe geht durch",
   a.twin_client_problem("p1", "sh", "Site,Room", active,
                         share={"root": IDS["A"], "relations": ["hasPart"]}) == "")

# ------------------------------------------------------------- the overview
rv = client.get("/internal/twin/shares", headers={
    "X-OAAP-Internal-Key": "share-test-key", "X-OAAP-Person-User": "ta",
    "X-OAAP-Person-Tenant": "sh", "X-OAAP-Person-Roles": "tenant_admin"})
sh = {s["client"]: s for s in (rv.get_json() or {}).get("shares", [])}
ok("Übersicht: die Freigaben mit Wurzel und Größe",
   rv.status_code == 200 and sh.get("client:muster", {}).get("size") == len(SCOPE)
   and sh["client:muster"]["root_title"] == "Kunde Muster" and "client:alles" not in sh,
   (rv.status_code, rv.get_data(as_text=True)[:400]))
rv = client.get("/internal/twin/shares", headers={
    "X-OAAP-Internal-Key": "share-test-key", "X-OAAP-Person-User": "u",
    "X-OAAP-Person-Tenant": "sh", "X-OAAP-Person-Roles": "user"})
ok("Übersicht: nur für tenant_admin", rv.status_code == 403, rv.status_code)
ok("Übersicht: die Felder mit Grund",
   sh.get("client:persoenlich", {}).get("reasons") == {"contact": WHY}
   and sh["client:persoenlich"].get("personal") == ["contact"], sh.get("client:persoenlich"))

# ------------------------------------------------------------- the image
# 0.1.461 first went to oaap-test without twin_share.py in the image: twin and
# hooks restarted on ModuleNotFoundError. The Dockerfile names every file, so
# every module of the service must be named there.
TWIN_DIR = os.path.join(HERE, "..", "platform", "services", "twin")
dock = open(os.path.join(TWIN_DIR, "Dockerfile"), encoding="utf-8").read()
copied = set(re.findall(r"[A-Za-z0-9_]+\.py", " ".join(
    line for line in dock.splitlines() if not line.lstrip().startswith("#"))))
missing = sorted(f for f in os.listdir(TWIN_DIR) if f.endswith(".py") and f not in copied)
ok("Dockerfile des Zwillings kopiert jedes Modul (twin_share.py eingeschlossen)", not missing, missing)

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
for f_ in FAILED:
    print("  -", f_)
sys.exit(1 if fails else 0)
