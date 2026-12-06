#!/usr/bin/env python3
"""Der Baum im Zwilling, gebündelt gelesen (RFC-0123 D26, oaap.data.twin
0.16.7 §2.10) -- gegen eine echte PostgreSQL.

Ein Bestand wie in RFC-0123 S5: ein Kunde, 4 Standorte, je 4 Gebäude, je 4
Etagen, je 4 Räume (341 Objekte), dazu eine Zusammenführung, ein
stillgelegtes Objekt, eine beendete und eine erst später gültige Beziehung,
und ein Kreis.

Festgehalten wird:

- derselbe Baum wie mit dem alten Weg (ein `_load_object` je Knoten), Knoten
  für Knoten, für Tiefe 1 bis 4 und mit `at`;
- eine Ebene kostet eine feste Zahl an Abfragen, nicht eine je Knoten;
- ein zugeklappter Knoten sagt, wie viele Kinder er hat (`more`), `expand`
  öffnet genau ihn, ein Objekt erscheint nur einmal;
- die Obergrenze: `truncated`, und der angeschnittene Knoten sagt, was fehlt;
- die Route: Tiefe, `expand` mit Unsinn darin, 404, nur mit Plattformschlüssel;
- das Portal: die Seite zeigt „aufklappen (n)“ und „zuklappen“ mit den
  richtigen Links und den Hinweis bei der Obergrenze.

Aufruf: TS_DSN=... python3 test/test_twin_tree.py   (im Linux-Runner)
"""
import datetime
import json
import os
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-tree-"))
os.environ["INTERNAL_API_KEY"] = "tree-test-key"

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
    import jinja2
    import psycopg2
    import psycopg2.extras
except ImportError as exc:
    print(f"SKIP  {exc}")
    sys.exit(2)

import appctl as a                  # noqa: E402
import app as twin                  # noqa: E402
import twin_tree as tt              # noqa: E402

# ------------------------------------------------------------ the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_tr")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_tr"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_tr"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_tr')
                   THEN CREATE ROLE "twin_tr" LOGIN; END IF; END $$""")
    for sql in DDL:
        cur.execute(sql)


def q(sql, *args):
    with admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        except psycopg2.ProgrammingError:
            return None


NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
T0 = NOW - datetime.timedelta(days=30)
TODAY = NOW.date()
IDS = {}
G = "stock.loc"


def obj(label, type_key, title, group=G):
    i = str(uuid.uuid4())
    IDS[label] = i
    q("INSERT INTO twin_tr.objects (id, type_key, title, owner_origin, recorded_at, recorded_by) "
      "VALUES (%s, %s, %s, 'app:bestand', %s, 'bestand')", i, type_key, title, T0)
    if group:
        q("INSERT INTO twin_tr.groups (object_id, group_key, origin, created_at, created_by) "
          "VALUES (%s, %s, 'app:bestand', %s, 'bestand')", i, group, T0)
    return i


def rel(src, key, dst, valid_from=None, valid_to=None, group=G):
    q("INSERT INTO twin_tr.relations (object_id, group_key, rel_key, target_id, valid_from, "
      "valid_to, recorded_at, recorded_by) VALUES (%s, %s, %s, %s, %s, %s, %s, 'bestand')",
      IDS[src], group, key, IDS[dst], valid_from, valid_to, T0)


LEVELS = [("Site", "Standort"), ("Building", "Gebäude"), ("Floor", "Etage"), ("Room", "Raum")]
obj("A", "Account", "Kunde Muster")
parents = ["A"]
for type_key, word in LEVELS:
    nxt = []
    for p in parents:
        for n in range(1, 5):
            lab = f"{p}.{n}"
            obj(lab, type_key, f"{word} {lab[2:]}")
            rel(p, "hasPart", lab)
            nxt.append(lab)
    parents = nxt
ROOMS = len(parents)
# a duplicate of building A.1.1, merged into it: its own child counts there
obj("DUP", "Building", "Gebäude 1.1 (Dublette)")
obj("DUPKID", "Floor", "Etage aus der Dublette")
rel("DUP", "hasPart", "DUPKID")
q("INSERT INTO twin_tr.aliases (alias_id, canonical_id, merged_at, merged_by) "
  "VALUES (%s, %s, %s, 'jo')", IDS["DUP"], IDS["A.1.1"], T0)
# a relation pointing at the duplicate resolves to the building itself -- no second node
rel("A.2", "sameAs", "DUP")
# a retired floor: gone now, still there for a day before its retirement
obj("OLD", "Floor", "Etage stillgelegt")
rel("A.1.2", "hasPart", "OLD")
q("INSERT INTO twin_tr.retirements (object_id, origin, reason, retired_by, retired_at) "
  "VALUES (%s, 'app:bestand', 'abgerissen', 'jo', %s)", IDS["OLD"], NOW - datetime.timedelta(days=2))
# an ended relation and one that starts tomorrow
obj("GONE", "Floor", "Etage abgegeben")
rel("A.1.3", "hasPart", "GONE", valid_to=TODAY - datetime.timedelta(days=5))
obj("SOON", "Floor", "Etage ab morgen")
rel("A.1.3", "hasPart", "SOON", valid_from=TODAY + datetime.timedelta(days=1))
# a circle back to the root
rel("A.3.3.3.3", "servedBy", "A")


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


class Counting:
    """A connection that counts the statements run on it."""

    def __init__(self, conn):
        self.conn, self.n = conn, 0

    def cursor(self, *x, **k):
        cur = self.conn.cursor(*x, **k)
        outer = self

        class C:
            def __enter__(self):
                return self

            def __exit__(self, *e):
                cur.close()

            def execute(self, *x, **k):
                outer.n += 1
                return cur.execute(*x, **k)

            def __getattr__(self, name):
                return getattr(cur, name)
        return C()


# ------------------------------------------- the old way, kept for the comparison
def old_tree(conn, obj_id, at, depth):
    root = twin._load_object(conn, obj_id, at)
    if root is None:
        return None
    root_node = {"id": root["canonical_id"], "children": []}
    nodes = {root["canonical_id"]: root_node}
    frontier, visited = [root["canonical_id"]], {root["canonical_id"]}
    for _ in range(depth):
        nxt = []
        for cid in frontier:
            loaded = twin._load_object(conn, cid, at)
            if loaded is None:
                continue
            for g in loaded["groups"].values():
                for r in g["relations"]:
                    t = r["target"].split(":")[-1]
                    if t in visited:
                        continue
                    trow = twin._load_object(conn, t, at)
                    if trow is None:
                        continue
                    node = {"id": trow["canonical_id"], "via": r["key"], "children": []}
                    nodes[cid]["children"].append(node)
                    visited.add(t)
                    nodes[trow["canonical_id"]] = node
                    nxt.append(trow["canonical_id"])
        frontier = nxt
    return root_node


def edges(node, out=None, parent=None):
    out = set() if out is None else out
    nid = node["id"].split(":")[-1]
    if parent:
        out.add((parent, node.get("via"), nid))
    for c in node["children"]:
        edges(c, out, nid)
    return out


def find(node, oid):
    if node["id"].split(":")[-1] == oid:
        return node
    for c in node["children"]:
        f = find(c, oid)
        if f:
            return f
    return None


def count(node):
    return 1 + sum(count(c) for c in node["children"])


conn = get_conn("tr")
print("=== derselbe Baum wie der alte Weg ===")
for at in (None, TODAY - datetime.timedelta(days=3), TODAY + datetime.timedelta(days=2)):
    for depth in (1, 2, 3, 4):
        new = tt.tree(conn, IDS["A"], at, depth)
        old = old_tree(conn, IDS["A"], at, depth)
        ok(f"Tiefe {depth}, at={at}: gleiche Kanten ({count(new)} Objekte)",
           edges(new) == edges(old), sorted(edges(new) ^ edges(old))[:5])

full = tt.tree(conn, IDS["A"], None, 4)
ok("Tiefe 4 ohne Stichtag: 341 Objekte und das Kind der Dublette, die stillgelegte Etage nicht; "
   "ohne Stichtag zählt jede Beziehung, auch die beendete und die künftige (wie auf der Objektseite)",
   full["nodes"] == 344 and count(full) == 344 and find(full, IDS["OLD"]) is None
   and find(full, IDS["GONE"]) and find(full, IDS["SOON"]) and not find(full, IDS["DUP"]), full["nodes"])
today = tt.tree(conn, IDS["A"], TODAY, 4)
ok("Tiefe 4 am heutigen Tag: ohne die beendete und die künftige Beziehung (342)",
   today["nodes"] == 342 and not find(today, IDS["GONE"]) and not find(today, IDS["SOON"]), today["nodes"])
ok("das Kind der Dublette hängt am Gebäude, in das sie zusammengeführt wurde",
   find(find(full, IDS["A.1.1"]), IDS["DUPKID"]) is not None)
ok("der Kreis zurück zur Wurzel erzeugt keinen zweiten Knoten",
   sum(1 for e in edges(full) if e[2] == IDS["A"]) == 0)
ok("Kinder nach Beziehung, dann Titel geordnet",
   [c["title"] for c in full["children"]] == ["Standort 1", "Standort 2", "Standort 3", "Standort 4"],
   [c["title"] for c in full["children"]])
past = tt.tree(conn, IDS["A"], TODAY - datetime.timedelta(days=3), 3)
ok("drei Tage zurück: die stillgelegte Etage war noch da, die beendete Beziehung auch",
   find(past, IDS["OLD"]) is not None and find(past, IDS["GONE"]) is None)
ok("in zwei Tagen gilt die künftige Beziehung",
   find(tt.tree(conn, IDS["A"], TODAY + datetime.timedelta(days=2), 3), IDS["SOON"]) is not None)
ok("Wurzel als Dublette: antwortet als ihr Objekt",
   tt.tree(conn, IDS["DUP"], None, 0)["id"].endswith(IDS["A.1.1"]))
ok("stillgelegte Wurzel: kein Baum", tt.tree(conn, IDS["OLD"], None, 2) is None)
ok("unbekannte Wurzel: kein Baum", tt.tree(conn, str(uuid.uuid4()), None, 2) is None)

print("\n=== eine Ebene kostet eine feste Zahl an Abfragen ===")
costs = {}
for depth in (1, 2, 3, 4):
    c = Counting(conn)
    tt.tree(c, IDS["A"], None, depth)
    costs[depth] = c.n
c_old = Counting(conn)
old_tree(c_old, IDS["A"], None, 3)
ok(f"je Ebene gleich viele Abfragen ({costs}), unabhängig von der Breite",
   costs[2] - costs[1] == costs[3] - costs[2] == costs[4] - costs[3] <= 5, costs)
ok(f"Tiefe 4 (341 Objekte) mit {costs[4]} Abfragen; der alte Weg brauchte für Tiefe 3 {c_old.n}",
   costs[4] <= 30 and c_old.n > 1000, (costs, c_old.n))

print("\n=== zugeklappt, aufklappen ===")
one = tt.tree(conn, IDS["A"], None, 1)
ok("Tiefe 1: die Standorte sind zu und sagen, wie viele Kinder sie haben",
   [c.get("more") for c in one["children"]] == [4, 5, 4, 4] and not one["children"][0]["children"],
   [c.get("more") for c in one["children"]])
ok("die Wurzel ist offen und hat kein 'more'", "more" not in one)
ex = tt.tree(conn, IDS["A"], None, 1, [IDS["A.2"]])
s2 = find(ex, IDS["A.2"])
ok("expand öffnet genau Standort 2: vier Gebäude über hasPart, dazu über sameAs das Gebäude, "
   "in das die Dublette zusammengeführt wurde (es ist noch nicht im Baum)",
   [c["title"] for c in s2["children"]] == ["Gebäude 2.1", "Gebäude 2.2", "Gebäude 2.3", "Gebäude 2.4",
                                            "Gebäude 1.1"]
   and s2["children"][4]["via"] == "sameAs" and "more" not in s2,
   [c["title"] for c in s2["children"]])
ok("seine Gebäude sind wieder zu; Gebäude 1.1 zählt die Etage aus der Dublette mit",
   [c.get("more") for c in s2["children"]] == [4, 4, 4, 4, 5] and not find(ex, IDS["A.1"])["children"],
   [c.get("more") for c in s2["children"]])
deep = tt.tree(conn, IDS["A"], None, 1, [IDS["A.3"], IDS["A.3.3"], IDS["A.3.3.3"], IDS["A.3.3.3.3"]])
ok("ein Pfad bis zum Raum aufgeklappt; der Kreis zurück zur Wurzel zählt nicht als Kind",
   find(deep, IDS["A.3.3.3.3"]) is not None and "more" not in find(deep, IDS["A.3.3.3.3"]))
ok("expand ohne Pfad dorthin öffnet nichts (der Raum liegt unter zugeklappten Knoten)",
   tt.tree(conn, IDS["A"], None, 1, [IDS["A.4.4.4"]])["nodes"] == 5)
many = [str(uuid.uuid4()) for _ in range(60)] + [IDS["A.1"]]
ok("höchstens 50 aufgeklappt: der 61. wird nicht beachtet",
   not find(tt.tree(conn, IDS["A"], None, 1, many), IDS["A.1"])["children"])

print("\n=== die Obergrenze ===")
keep = tt.TREE_NODES_MAX
tt.TREE_NODES_MAX = 30
cut = tt.tree(conn, IDS["A"], None, 4)
tt.TREE_NODES_MAX = keep
cut_more = sum(n.get("more", 0) for n in [find(cut, IDS[k]) for k in IDS]
               if n is not None)
ok("bei 30 Objekten Schluss, die Wurzel sagt truncated",
   cut.get("truncated") is True and cut["nodes"] == 30 and count(cut) == 30, cut.get("nodes"))
ok(f"was fehlt, steht als 'more' an den Knoten ({cut_more} Kinder)", cut_more > 0)
ok("ohne Grenze kein truncated", "truncated" not in full)

print("\n=== die Route ===")
twin.get_conn = get_conn
twin.INTERNAL_KEY = "tree-test-key"
client = twin.app.test_client()
HDR = {twin.INTERNAL_HEADER: "tree-test-key", "X-OAAP-Person-User": "jo",
       "X-OAAP-Person-Tenant": "tr", "X-OAAP-Person-Roles": "user"}


def route(oid, headers=HDR, **params):
    rv = client.get(f"/internal/twin/objects/{oid}/tree", query_string=params, headers=headers)
    return rv.status_code, rv.get_json(silent=True) or rv.get_data(as_text=True)


st, b = route("urn:oaap:obj:" + IDS["A"])
ok("ohne Tiefe: 2, also Standorte und Gebäude offen, Etagen zu",
   st == 200 and b["nodes"] == 21 and find(b, IDS["A.1.1"]).get("more") == 5, (st, b if st != 200 else b["nodes"]))
st, b = route(IDS["A"], depth="1", expand=f"x,{IDS['A.2']}, urn:oaap:obj:{IDS['A.4']},;DROP")
ok("expand mit Unsinn darin: die zwei gültigen werden geöffnet",
   st == 200 and len(find(b, IDS["A.2"])["children"]) == 5 and len(find(b, IDS["A.4"])["children"]) == 4
   and not find(b, IDS["A.1"])["children"], st)
st, b = route(IDS["A"], depth="9")
ok("Tiefe über 5 wird 5", st == 200 and b["nodes"] == 344, b.get("nodes") if st == 200 else st)
st, _b = route(str(uuid.uuid4()))
ok("unbekanntes Objekt: 404", st == 404)
st, _b = route("kaputt")
ok("kaputte Kennung: 400", st == 400)
st, _b = route(IDS["A"], headers={k: v for k, v in HDR.items() if k != twin.INTERNAL_HEADER})
ok("ohne Plattformschlüssel: 401", st == 401)

print("\n=== das Portal: aufklappen und zuklappen ===")
PORTAL = os.path.join(HERE, "..", "platform", "services", "portal")
sys.path.insert(0, PORTAL)
import twin_view  # noqa: E402
src = open(os.path.join(PORTAL, "app.py"), encoding="utf-8").read()
start = src.index('TWIN_TREE_BODY = """') + len('TWIN_TREE_BODY = """')
body = src[start:src.index('"""', start)]
env = jinja2.Environment(autoescape=True)
oid = IDS["A"]
st, data = route(oid, depth="1", expand=IDS["A.2"])
expand = twin_view.tree_expand(IDS["A.2"])
html = env.from_string(body).render(
    tree=data, bare=lambda u: u.split(":")[-1], at="", depth="1", expand=expand, error=None,
    tree_url=lambda ids: twin_view.tree_url(oid, "", "1", ids))
link_s1 = f"/zwilling/object/{oid}/tree?depth=1&amp;expand={IDS['A.2']},{IDS['A.1']}"
link_close = f"/zwilling/object/{oid}/tree?depth=1"
ok("Standort 1 hat „aufklappen (4)“ mit beiden Kennungen im Link",
   "▸ aufklappen (4)" in html and link_s1 in html, link_s1)
ok("Standort 2 hat „zuklappen“, der Link öffnet nichts mehr",
   "▾ zuklappen" in html and f'href="{link_close}"' in html, link_close)
ok("die Seite nennt die Zahl der Objekte und behält expand im Formular",
   f"{data['nodes']} Objekte auf dieser Seite" in html and f'name="expand" value="{IDS["A.2"]}"' in html)
cut_html = env.from_string(body).render(
    tree=cut, bare=lambda u: u.split(":")[-1], at="", depth="4", expand=[], error=None,
    tree_url=lambda ids: twin_view.tree_url(oid, "", "4", ids))
ok("bei der Obergrenze ein Satz dazu", "nur die ersten 2 000 Objekte" in cut_html)
ok("tree_expand: nur Kennungen, klein, jede einmal, höchstens 50",
   twin_view.tree_expand(f"{IDS['A'].upper()},{IDS['A']},<x>") == [IDS["A"]]
   and len(twin_view.tree_expand(",".join(str(uuid.uuid4()) for _ in range(80)))) == 50)
ok("die Route des Portals reicht expand weiter",
   '("expand", ",".join(expand))' in src and "twin_view.tree_expand(request.args.get(\"expand\"" in src)

conn.close()
admin.close()
for f in FAILED:
    print("ROT:", f)
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehlschläge")
sys.exit(1 if fails else 0)
