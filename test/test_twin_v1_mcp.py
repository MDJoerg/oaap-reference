#!/usr/bin/env python3
"""Der MCP-Eingang der Tür /twin/v1 und die Nutzung je Client (RFC-0147 Stufen 1-2)
gegen eine echte PostgreSQL.

Ein kleiner Zwilling: zwei Hallen, drei Anlagen, ein Objekt eines Typs, den
der Client nicht lesen darf. Ein Integrations-Client liest ihn einmal über
REST und einmal über MCP.

Festgehalten wird:

- MCP antwortet wie die Route: Typen, Liste mit Filter, Objekt, Nachbarschaft,
  Pfade, Änderungen -- dieselben Daten wie über REST;
- ein Objekt eines fremden Typs ist über MCP so unsichtbar wie über REST (der
  Satz der Route kommt als Fehler des Werkzeugs zurück), auch nicht als Ende
  einer Kante;
- der Mandant kommt aus der Eintragung des Clients: ein Client eines anderen
  Mandanten sieht nichts;
- ohne Client kein Eingang; am externen Namen nur ein Client;
- falsche Argumente: ein Satz, kein Aufruf der Route;
- alle Werkzeuge lesen, Beschreibungen fest und ohne Typnamen (D4);
- Nutzung: je Tag, Client, Eingang, Operation und Ergebnisklasse; ein
  MCP-Aufruf zählt einmal (der innere REST-Aufruf nicht noch einmal), eine
  REST-Route zählt mit ihrer Regel, nie mit einer Objektkennung; die letzte
  Abweisung steht in Worten da; die Seite der Mandanten-Admins liest es, ein
  einfacher Benutzer nicht;
- die OpenAPI nennt den MCP-Eingang;
- Stufe 2: ein schreibender Client bekommt die fünf schreibenden Werkzeuge,
  ein lesender sieht sie nicht und darf sie nicht rufen; jedes schreibt über
  die Route mit ihren Prüfungen und Sätzen, ein Objekt auch über den eigenen
  Schlüssel; ein Stapel ganz oder gar nicht;
- die Grenze je Client und Minute: REST und MCP teilen sie, ein Werkzeug
  zählt einmal, darüber 429 mit Satz und Retry-After, gezählt in der Nutzung;
  ein Speicher, der nicht antwortet, lässt den Aufruf durch.

Aufruf: TS_DSN=... python3 test/test_twin_v1_mcp.py   (im Linux-Runner)
"""
import json
import os
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-v1-mcp-"))

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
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
import client_usage as cu           # noqa: E402
import v1_mcp                       # noqa: E402

# ------------------------------------------------------------ the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_t1")
a._twin_ensure_tables("twin_t2")
a._store_psql = real
ok("0 das Schema kennt client_usage, client_refusals und client_rate",
   any("client_usage" in s for s in DDL) and any("client_refusals" in s for s in DDL)
   and any("UNLOGGED TABLE IF NOT EXISTS \"twin_t1\".client_rate" in s for s in DDL))
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_t1", "twin_t2"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    for sch in ("twin_t1", "twin_t2"):
        cur.execute(f'CREATE SCHEMA "{sch}"')
        cur.execute(f"""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{sch}')
                        THEN CREATE ROLE "{sch}" LOGIN; END IF; END $$""")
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
      "VALUES (%s, %s, 'app:plant', 'plant', '1.0.0', %s)", key, kind, json.dumps(d))


typ("Site", "object_types", {"key": "Site", "title": "Halle"})
typ("Machine", "object_types", {"key": "Machine", "title": "Anlage"})
typ("Secret", "object_types", {"key": "Secret", "title": "Geheim"})
typ("power", "attribute_types", {"key": "power", "value_type": "decimal"})
typ("plant.core", "group_types", {"key": "plant.core", "on": "Machine", "attributes": ["power"]})
typ("isPartOf", "relation_types", {"key": "isPartOf"})
typ("co2e", "attribute_types", {"key": "co2e", "value_type": "decimal", "periodic": True})
typ("plant.env", "group_types", {"key": "plant.env", "on": "Machine", "attributes": ["co2e"]})
for t in ("Site", "Machine", "Secret", "power", "plant.core", "co2e", "plant.env"):
    q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('t1', %s)", t)
for t in ("Site", "Machine"):
    q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('t2', %s)", t)
IDS = {}


def obj(label, type_key, title, group="plant.core"):
    i = str(uuid.uuid4())
    IDS[label] = i
    q("INSERT INTO twin_t1.objects (id, type_key, title, owner_origin, recorded_by) "
      "VALUES (%s, %s, %s, 'app:plant', 'plant')", i, type_key, title)
    q("INSERT INTO twin_t1.groups (object_id, group_key, origin, created_by) "
      "VALUES (%s, %s, 'app:plant', 'plant')", i, group)
    q("INSERT INTO twin_t1.events (recorded_at, kind, object_id, group_key, origin) "
      "VALUES (now() - interval '1 hour', 'object.created', %s, %s, 'app:plant')", i, group)
    return i


def attr(label, key, value):
    q("INSERT INTO twin_t1.attributes (object_id, group_key, attr_key, value, recorded_by) "
      "VALUES (%s, 'plant.core', %s, %s, 'plant')", IDS[label], key, json.dumps(value))


def rel(src, key, dst, group="plant.core"):
    q("INSERT INTO twin_t1.relations (object_id, group_key, rel_key, target_id, recorded_by) "
      "VALUES (%s, %s, %s, %s, 'plant')", IDS[src], group, key, IDS[dst])


obj("S1", "Site", "Halle Nord", group="plant.site")
obj("S2", "Site", "Halle Süd", group="plant.site")
obj("M1", "Machine", "Anlage A")
obj("M2", "Machine", "Anlage B")
obj("M3", "Machine", "Anlage C")
obj("H1", "Secret", "Geheim")
attr("M1", "power", 20)
attr("M2", "power", 5)
attr("M3", "power", 30)
rel("M1", "isPartOf", "S1")
rel("M2", "isPartOf", "S1")
rel("M3", "isPartOf", "S2")
rel("M1", "uses", "H1")
rel("S1", "feeds", "S2", group="plant.site")

# ------------------------------------------------------------- the service
APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.READERS_FILE = os.path.join(APPS, "twin-readers.json")
with open(twin.REGISTRY_FILE, "w") as f:
    json.dump({"instances": {"plant": {"tenant": "t1", "app_id": "plant"}}}, f)
with open(twin.CLIENTS_FILE, "w") as f:
    json.dump({"clients": {"viewer": {"tenant": "t1", "reads": ["Site", "Machine"]},
                           "fremd": {"tenant": "t2", "reads": ["Site", "Machine"]},
                           "pfleger": {"tenant": "t1", "reads": ["Site", "Machine"],
                                       "writes": ["Machine"]},
                           "eilig": {"tenant": "t1", "reads": ["Site"], "rate": 3},
                           "komisch": {"tenant": "t1", "reads": ["Site"], "rate": True},
                           "modeller": {"tenant": "t1", "reads": [], "models": True}}}, f)


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
twin.INTERNAL_KEY = "k-test"
client = twin.app.test_client()
RID = [0]


def rest(path, who="client:viewer", **params):
    rv = client.get(path, query_string=params, headers={"X-OAAP-User": who})
    return rv.status_code, rv.get_json(silent=True)


def rpc(method, params=None, who="client:viewer", extra=None, raw=None):
    RID[0] += 1
    body = raw if raw is not None else {"jsonrpc": "2.0", "id": RID[0], "method": method,
                                         "params": params or {}}
    h = {"X-OAAP-User": who} if who else {}
    h.update(extra or {})
    rv = client.post("/twin/v1/mcp", data=json.dumps(body), headers=h,
                     content_type="application/json")
    return rv.status_code, rv.get_json(silent=True)


def tool(name, who="client:viewer", **args):
    st, b = rpc("tools/call", {"name": name, "arguments": args}, who=who)
    r = (b or {}).get("result") or {}
    text = (r.get("content") or [{}])[0].get("text", "")
    data = r.get("structuredContent")
    return r.get("isError"), data, text


def urn(label):
    return "urn:oaap:obj:" + IDS[label]


# ------------------------------------------------------------- protocol
st, b = rpc("initialize", {"protocolVersion": "2025-06-18"})
ok("1 initialize: Version ausgehandelt, Werkzeuge, Anweisung auf Englisch",
   st == 200 and b["result"]["protocolVersion"] == "2025-06-18"
   and "tools" in b["result"]["capabilities"]
   and b["result"]["instructions"].startswith("The digital twin"), b)
st, b = rpc("tools/list")
tools = b["result"]["tools"]
names = [t["name"] for t in tools]
ok("2 tools/list: neun Werkzeuge, alle lesend",
   names == ["twin_types", "twin_list", "twin_object", "twin_status", "twin_graph",
             "twin_paths", "twin_periods", "twin_series", "twin_changes"]
   and all(t["annotations"]["readOnlyHint"] is True for t in tools), names)
ok("3 feste Beschreibungen: kein Typname des Mandanten darin (D4)",
   not any(w in json.dumps(tools) for w in ("Machine", "Site", "Halle")))
st, b = rpc("notifications/initialized", raw={"jsonrpc": "2.0",
                                              "method": "notifications/initialized"})
ok("4 eine Benachrichtigung: 202 ohne Rumpf", st == 202 and b is None, (st, b))
st, b = rpc("tools/call", {"name": "twin_delete_everything"})
ok("5 unbekanntes Werkzeug: -32602", b["error"]["code"] == -32602, b)

# ------------------------------------------------------------- same answers as REST
_e, d, _t = tool("twin_types")
st, r = rest("/twin/v1/types")
ok("6 twin_types = GET /twin/v1/types (Site, Machine, kein Secret)",
   d == r and sorted(t["key"] for t in d["types"]) == ["Machine", "Site"], (d, r))
_e, d, _t = tool("twin_list", type="Machine", where=["plant.core.power>=20"],
                 fields=["plant.core"])
st, r = rest("/twin/v1/objects", type="Machine", where="plant.core.power>=20",
             fields="plant.core", limit=50)
ok("7 twin_list mit Filter = REST (Anlage A und C, mit Gruppe)",
   d is not None and [o["title"] for o in d["objects"]] == ["Anlage A", "Anlage C"]
   and d["objects"] == r["objects"], (d, r))
_e, d, _t = tool("twin_list", type="Machine", limit=2)
_e2, d2, _t2 = tool("twin_list", type="Machine", limit=2, cursor=d["next"])
ok("8 Blättern über MCP: zwei Seiten, vollständig",
   [o["title"] for o in d["objects"] + d2["objects"]] == ["Anlage A", "Anlage B", "Anlage C"],
   (d, d2))
_e, d, _t = tool("twin_object", id=urn("M1"))
ok("9 twin_object liest ein Objekt mit Gruppe und Beziehung",
   d and d["title"] == "Anlage A" and d["groups"]["plant.core"]["attributes"]["power"] == 20, d)
err, d, text = tool("twin_object", id=urn("H1"))
st, r = rest(f"/twin/v1/objects/{IDS['H1']}")
ok("10 Objekt eines fremden Typs: Fehler mit dem Satz der Route, wie REST 404",
   err is True and text.startswith("HTTP 404:") and r["error"] in text and st == 404, (text, r))
_e, d, _t = tool("twin_graph", id=urn("M1"), depth=2)
ok("11 twin_graph: Halle und Nachbarn, das geheime Objekt nie, auch nicht als Kante",
   d and IDS["S1"] in json.dumps(d) and IDS["H1"] not in json.dumps(d), d)
_e, d, _t = tool("twin_paths", **{"from": urn("M1"), "to": urn("M3")})
ok("12 twin_paths: M1 -> S1 -> S2 -> M3", d and d["paths"] and d["paths"][0]["length"] == 3, d)
_e, d, _t = tool("twin_changes", since="0")
ok("13 twin_changes: Änderungen der eigenen Typen, das geheime Objekt fehlt",
   d and len(d["changes"]) == 5 and IDS["H1"] not in json.dumps(d), d)

# ------------------------------------------------------------- who
err, d, text = tool("twin_object", who="client:fremd", id=urn("M1"))
ok("14 Client eines anderen Mandanten: das Objekt gibt es für ihn nicht",
   err is True and "404" in text, text)
st, b = rpc("tools/list", who=None)
ok("15 ohne Client kein Eingang (403 mit Satz)", st == 403 and b.get("error"), (st, b))
st, b = rpc("tools/list", who="instance:plant", extra={twin.TWIN_DOOR_HEADER: "external"})
ok("16 am externen Namen nur ein Client: eine Instanz 403", st == 403, (st, b))
st, b = rpc("tools/list", who="client:viewer", extra={twin.TWIN_DOOR_HEADER: "external"})
ok("17 am externen Namen: der Client kommt herein", st == 200 and b["result"]["tools"], b)
rv = client.get("/twin/v1/mcp", headers={"X-OAAP-User": "client:viewer"})
ok("18 GET auf den Eingang: 405, nur POST", rv.status_code == 405, rv.status_code)

# ------------------------------------------------------------- arguments
err, d, text = tool("twin_object")
ok("19 twin_object ohne id und key: Satz", err is True and "either 'id' or 'key'" in text, text)
err, d, text = tool("twin_list", type="Machine", limit=500)
ok("20 Seite über 100: Satz, keine Route", err is True and "1 to 100" in text, text)
err, d, text = tool("twin_object", id="../../internal/twin/types")
ok("21 eine Kennung, die ein Pfad sein will: Satz", err is True and "uuid" in text, text)

# ------------------------------------------------------------- usage
cu.flush(twin.get_conn)
q("DELETE FROM twin_t1.client_usage")
q("DELETE FROM twin_t1.client_refusals")
q("DELETE FROM twin_t2.client_usage")
with cu._lock:
    cu._counts.clear()
    cu._refusals.clear()
tool("twin_types")
tool("twin_object", id=urn("M1"))
tool("twin_object", id=urn("H1"))
rest(f"/twin/v1/objects/{IDS['M2']}")
rest("/twin/v1/objects", type="Secret")
cu.flush(twin.get_conn)
rows = q("SELECT principal, face, operation, result, calls FROM twin_t1.client_usage "
         "ORDER BY face, operation, result")
got = {(r["face"], r["operation"], r["result"]): r["calls"] for r in rows}
ok("22 MCP zählt je Werkzeug und Ergebnis, einmal je Aufruf",
   got.get(("mcp", "twin_types", "2xx")) == 1 and got.get(("mcp", "twin_object", "2xx")) == 1
   and got.get(("mcp", "twin_object", "4xx")) == 1, got)
ok("23 der innere REST-Aufruf eines Werkzeugs zählt nicht noch einmal",
   not any(k[0] == "rest" and "types" in k[1] for k in got), got)
ok("24 REST zählt mit der Regel der Route, nie mit einer Kennung",
   got.get(("rest", "GET /twin/v1/objects/<oid>", "2xx")) == 1
   and got.get(("rest", "GET /twin/v1/objects", "4xx")) == 1
   and not any(IDS["M2"] in k[1] for k in got), got)
ok("25 alles unter dem Client, nichts beim anderen Mandanten",
   {r["principal"] for r in rows} == {"client:viewer"}
   and not q("SELECT 1 FROM twin_t2.client_usage"), rows)
last = q("SELECT face, operation, status, sentence FROM twin_t1.client_refusals")
ok("26 die letzte Abweisung in Worten (REST, Typ nicht lesbar)",
   len(last) == 1 and last[0]["face"] == "rest" and "may not read type 'Secret'" in last[0]["sentence"],
   last)


def usage(roles):
    rv = client.get("/internal/twin/usage", headers={
        twin.INTERNAL_HEADER: "k-test", "X-OAAP-Person-User": "jo",
        "X-OAAP-Person-Tenant": "t1", "X-OAAP-Person-Roles": roles})
    return rv.status_code, rv.get_json(silent=True)


st, b = usage("tenant_admin")
u = (b or {}).get("usage") or [{}]
ok("27 Seite der Mandanten-Admins: Summe je Eingang und letzte Abweisung",
   st == 200 and u[0].get("client") == "client:viewer" and u[0]["total"] == 5
   and u[0]["faces"]["mcp"] == {"calls": 3, "refused": 1}
   and u[0]["faces"]["rest"] == {"calls": 2, "refused": 1}
   and "Secret" in u[0]["last_refusal"]["sentence"], b)
st, b = usage("user")
ok("28 ein einfacher Benutzer liest die Nutzung nicht", st == 403, (st, b))
rv = client.get("/internal/twin/usage", headers={"X-OAAP-Person-User": "jo",
                                                 "X-OAAP-Person-Tenant": "t1",
                                                 "X-OAAP-Person-Roles": "tenant_admin"})
ok("29 ohne Plattformschlüssel keine Nutzung", rv.status_code == 401, rv.status_code)

# ------------------------------------------------------------- OpenAPI, pure parts
st, r = rest("/twin/v1/openapi.json")
ok("30 die OpenAPI nennt den MCP-Eingang mit seinen Werkzeugen",
   "/mcp" in r["paths"] and "twin_list" in r["paths"]["/mcp"]["post"]["description"], r["paths"].get("/mcp"))
path, query = v1_mcp.request_for("twin_object", {"key": "a/b c"})
ok("31 ein eigener Schlüssel wird für den Pfad kodiert", path == "/twin/v1/objects/by-key/a%2Fb%20c", path)

# ------------------------------------------------------------- stage 2: writing
P = "client:pfleger"
st, b = rpc("tools/list", who=P)
wt = b["result"]["tools"]
ok("32 ein schreibender Client: neun lesende und fünf schreibende Werkzeuge, nicht lesend markiert",
   [t["name"] for t in wt[9:]] == ["twin_upsert", "twin_set_group", "twin_add_period",
                                   "twin_set_status", "twin_batch"]
   and all(t["annotations"]["readOnlyHint"] is False for t in wt[9:])
   and all(t["annotations"]["readOnlyHint"] is True for t in wt[:9]), [t["name"] for t in wt])
st, b = rpc("initialize", {}, who=P)
ins = b["result"]["instructions"]
ok("33 die Anweisung nennt Mandant, Typen und was schreibt",
   "It writes: Machine" in ins and "reads: Machine, Site" in ins and "twin_upsert" in ins, ins)
st, b = rpc("initialize", {})
ok("34 ein lesender Client: die Anweisung sagt „reads only“",
   "reads only" in b["result"]["instructions"], b["result"]["instructions"])
GROUPS = {"plant.core": {"attributes": {"power": 7}}}
err, d, text = tool("twin_upsert", key="m-x", type="Machine", title="X", groups=GROUPS)
ok("35 ein lesender Client ruft ein schreibendes Werkzeug: Satz, nichts geschrieben",
   err is True and "reads only" in text and not q("SELECT 1 FROM twin_t1.objects WHERE title = 'X'"),
   text)
err, d, text = tool("twin_upsert", who=P, key="m-9", type="Machine", title="Anlage Z", groups=GROUPS)
ok("36 twin_upsert legt ein Objekt an", err is False and d and d.get("created") is True, text)
NEW = (d or {}).get("id", "")
err, d, text = tool("twin_upsert", who=P, key="m-9", type="Machine", title="Anlage Z", groups=GROUPS)
ok("37 derselbe Aufruf noch einmal: nichts neu", err is False and d and d.get("created") is False, text)
err, d, text = tool("twin_set_group", who=P, key="m-9", group="plant.core", attributes={"power": 9})
_e, o, _t = tool("twin_object", who=P, key="m-9")
ok("38 twin_set_group über den eigenen Schlüssel; gelesen steht 9",
   err is False and o and o["groups"]["plant.core"]["attributes"]["power"] == 9, (text, o))
err, d, text = tool("twin_add_period", who=P, id=NEW, group="plant.env", attribute="co2e",
                    value=12.5, valid_from="2025-01-01", valid_to="2025-12-31", unit="t")
_e, pr, _t = tool("twin_periods", who=P, id=NEW)
ok("39 twin_add_period schreibt einen Wert mit Zeitraum, twin_periods liest ihn",
   err is False and d and d.get("written") is True and "12.5" in json.dumps(pr), (text, pr))
err, d, text = tool("twin_set_status", who=P, id=NEW, to="active")
ok("40 twin_set_status ohne erklärten Status: der Satz der Route", err is True
   and text.startswith("HTTP 4"), text)
err, d, text = tool("twin_set_group", who=P, id=urn("S1"), group="plant.site", attributes={})
ok("41 ein Typ, den er nicht schreibt: HTTP 403 mit dem Satz der Route",
   err is True and text.startswith("HTTP 403") and "may not write type 'Site'" in text, text)
err, d, text = tool("twin_set_group", who=P, key="gibt-es-nicht", group="plant.core")
ok("42 ein unbekannter eigener Schlüssel: HTTP 404", err is True and "HTTP 404" in text, text)
err, d, text = tool("twin_set_group", who=P, id=NEW, key="m-9", group="plant.core")
ok("43 id und key zugleich: Satz", err is True and "either 'id' or 'key'" in text, text)
err, d, text = tool("twin_set_group", who=P, id=NEW, group="../x")
ok("44 eine Gruppe, die ein Pfad sein will: Satz", err is True and "'group'" in text, text)
OPS = [{"op": "upsert", "key": "m-10", "type": "Machine", "title": "Anlage Y",
        "groups": {"plant.core": {"attributes": {"power": 3}}}},
       {"op": "group", "key": "m-9", "group": "plant.core", "attributes": {"power": 11}}]
err, d, text = tool("twin_batch", who=P, id="b-1", operations=OPS)
err2, d2, _t2 = tool("twin_batch", who=P, id="b-1", operations=OPS)
ok("45 twin_batch schreibt alles; dieselbe id noch einmal schreibt nichts",
   err is False and d and d["replayed"] is False and len(d["results"]) == 2
   and d2 and d2["replayed"] is True, (text, d2))
err, d, text = tool("twin_batch", who=P, id="b-2", operations=[
    {"op": "upsert", "key": "m-11", "type": "Machine", "title": "W", "groups": GROUPS},
    {"op": "group", "key": "nope", "group": "plant.core"}])
ok("46 ein Stapel mit einem Fehler: nichts geschrieben",
   err is True and "nothing of this batch" in text
   and not q("SELECT 1 FROM twin_t1.objects WHERE title = 'W'"), text)
st, r = rest("/twin/v1/objects/by-key/m-10", who=P)
ok("47 was MCP schrieb, liest REST", st == 200 and r["title"] == "Anlage Y", r)
cu.flush(twin.get_conn)
got = {(r["face"], r["operation"], r["result"]): r["calls"] for r in q(
    "SELECT face, operation, result, calls FROM twin_t1.client_usage WHERE principal = %s", P)}
ok("48 Schreiben zählt je Werkzeug; die inneren Aufrufe zählen nicht als REST",
   got.get(("mcp", "twin_upsert", "2xx")) == 2 and got.get(("mcp", "twin_batch", "2xx")) == 2
   and got.get(("rest", "GET /twin/v1/objects/by-key/<path:key>", "2xx")) == 1
   and not any(k[0] == "rest" and "PUT" in k[1] for k in got), got)

# ------------------------------------------------------------- stage 2: the limit
import time  # noqa: E402
if time.time() % 60 > 55:          # all of the next calls inside one minute
    time.sleep(61 - time.time() % 60)
q("DELETE FROM twin_t1.client_rate")
tool("twin_set_group", who=P, key="m-9", group="plant.core", attributes={"power": 12})
n = q("SELECT calls FROM twin_t1.client_rate WHERE principal = %s", P)
ok("49 ein Werkzeug zählt einmal gegen die Grenze, auch mit zwei inneren Aufrufen",
   n and n[0]["calls"] == 1, n)
E = "client:eilig"
codes = [rest("/twin/v1/types", who=E)[0] for _ in range(2)]
st1, _b1 = rpc("tools/list", who=E)
rv = client.post("/twin/v1/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                 headers={"X-OAAP-User": E}, content_type="application/json")
ok("50 Grenze 3 je Minute: zwei REST und ein MCP gehen durch, der vierte (MCP) 429 mit Satz "
   "und Retry-After",
   codes == [200, 200] and st1 == 200 and rv.status_code == 429
   and 1 <= int(rv.headers.get("Retry-After", "0")) <= 60
   and "limit of this client" in (rv.get_json() or {}).get("error", ""),
   (codes, st1, rv.status_code, rv.get_data(as_text=True)))
st, b = rest("/twin/v1/types", who=E)
ok("51 REST teilt die Grenze: danach auch 429", st == 429, (st, b))
cu.flush(twin.get_conn)
st, b = usage("tenant_admin")
e = next((u for u in (b or {}).get("usage") or [] if u["client"] == E), {})
ok("52 die Nutzung zählt die Abweisungen an der Grenze, die letzte in Worten",
   e.get("limited") == 2 and "limit of this client" in e.get("last_refusal", {}).get("sentence", ""), e)
ok("53 eine Grenze, die keine Zahl ist, gilt als Standard (120)",
   twin.resolve_client("komisch")["rate"] == cu.RATE_DEFAULT
   and twin.resolve_client("eilig")["rate"] == 3)


def down(_t):
    raise RuntimeError("store down")


ok("54 ein Speicher, der nicht antwortet: der Aufruf geht durch",
   cu.over_limit("t1", E, 1, connect=down) == 0)
st, b = rest("/twin/v1/types", who="client:viewer")
ok("55 andere Clients berührt die Grenze eines Clients nicht", st == 200, st)
wm, wp, wb = v1_mcp.write_for("twin_set_status", {"to": "done"}, "urn:oaap:obj:" + IDS["M1"])
ok("56 write_for: Methode, Pfad der Route und Rumpf",
   (wm, wp, wb) == ("POST", f"/twin/v1/objects/urn:oaap:obj:{IDS['M1']}/status", {"to": "done"}),
   (wm, wp, wb))

q("INSERT INTO oaap_model.type_definitions (key, kind, origin, package, version, definition) "
  "VALUES ('t.t1.Werk', 'object_types', 'tenant:t1', 't1', '1.0.0', %s)",
  json.dumps({"key": "t.t1.Werk", "title": "Werk", "created_by": "client:modeller"}))
q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('t1', 't.t1.Werk')")
st, b = rpc("tools/list", who="client:modeller")
st2, b2 = rpc("initialize", {}, who="client:modeller")
ok("57 ein modellierender Client schreibt die Typen, die er anlegte, ohne `writes`: "
   "er bekommt die schreibenden Werkzeuge (gefunden auf oaap-test, client:sascha)",
   len(b["result"]["tools"]) == 14 and "It writes: t.t1.Werk" in b2["result"]["instructions"],
   (len(b["result"]["tools"]), b2["result"]["instructions"]))


# ------------------------------------------------ RFC-0147 §7: the page Schnittstellen
def door_doc(roles="tenant_admin", client_label=None, tenant="t1"):
    rv = client.get("/internal/twin/openapi",
                    query_string={"client": client_label} if client_label else None,
                    headers={twin.INTERNAL_HEADER: "k-test", "X-OAAP-Person-User": "jo",
                             "X-OAAP-Person-Tenant": tenant, "X-OAAP-Person-Roles": roles})
    return rv.status_code, rv.get_json(silent=True)


st, b = door_doc()
ok("58 ohne Client: die Pfade der Tür, keine Typen",
   st == 200 and "/mcp" in b["paths"] and b["x-oaap-types"] == [],
   (st, (b or {}).get("x-oaap-types")))
st, b = door_doc(client_label="viewer")
st2, b2 = rest("/twin/v1/openapi.json")
ok("59 mit Client: genau das Dokument, das der Client selbst bekommt",
   st == 200 and b == b2 and {t["key"] for t in b["x-oaap-types"]} == {"Site", "Machine"},
   (st, b and b["x-oaap-types"]))
st, b = door_doc(client_label="fremd")
ok("60 KÖDER der Client eines anderen Mandanten: 404", st == 404, (st, b))
st, b = door_doc(roles="user", client_label="viewer")
ok("61 ein einfacher Benutzer liest die Beschreibung je Client nicht", st == 403, st)

print(f"\n{'OK' if not fails else f'{fails} FEHLER'}")
sys.exit(1 if fails else 0)
