#!/usr/bin/env python3
"""Eine App legt eine Freigabe an (RFC-0145 §14.2, D14-D18; oaap.data.twin
0.25 §2.33) -- gegen eine echte PostgreSQL, identity als Attrappe.

Ein Bestand wie bei `bestand`: Konto A <- Standort <- Gebäude (stockPartOf
vom Kind zum Eltern), ein Ansprechpartner mit E-Mail; daneben der Köder,
Konto B mit derselben Form; ein Objekt einer anderen App und eines anderen
Typs.

Festgehalten wird:

- ohne Schalter des Mandanten, ohne `shares` im Manifest, für ein fremdes
  oder falsches Objekt: kein Ticket, keine Zeile;
- mit Schalter: 201, das Ticket von identity, identity bekommt die Form aus
  dem Manifest (Beziehungen, Typen, Gruppen, persönliche Felder mit Grund),
  den Rückweg und die Herkunft -- nicht, was die App sonst schickt;
- ein zweites Mal für dieselbe Wurzel: 409; antwortet identity nicht: keine
  Zeile;
- der Client der Freigabe liest genau den Teilbaum, den Köder nie, die
  E-Mail mit; die App sieht ihre Freigaben ohne Schlüssel;
- beenden: nur die eigene, identity widerruft, danach liest der Client nichts;
  der Dienst hooks sieht sie nicht mehr; der tenant_admin sieht sie im Portal
  und kann sie beenden;
- appctl: was ein `shares` im Manifest sein darf, der Satz bei der Installation.

Aufruf: TS_DSN=... python3 test/test_twin_app_share.py   (im Linux-Runner)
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
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-app-share-"))
os.environ["INTERNAL_API_KEY"] = "app-share-test-key"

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
import twin_app_share as tas        # noqa: E402

# ------------------------------------------------------------ the database
DDL = []
real = a._store_psql
a._store_psql = lambda sql, *x, **k: DDL.append(sql) or type("R", (), {"stdout": "", "returncode": 0})()
a._model_ensure_schema()
a._twin_ensure_tables("twin_ap")
a._store_psql = real
admin = psycopg2.connect(DSN)
admin.autocommit = True
with admin.cursor() as cur:
    for sch in ("oaap_model", "twin_ap"):
        cur.execute(f'DROP SCHEMA IF EXISTS "{sch}" CASCADE')
    cur.execute('CREATE SCHEMA "twin_ap"')
    cur.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'twin_ap')
                   THEN CREATE ROLE "twin_ap" LOGIN; END IF; END $$""")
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
    q("INSERT INTO oaap_model.activations (tenant_id, type_key) VALUES ('ap', %s)", key)


typ("StockNode", "object_types", {"key": "StockNode"})
typ("Other", "object_types", {"key": "Other"})
typ("stockKey", "attribute_types", {"key": "stockKey", "value_type": "text"})
typ("stockEmail", "attribute_types", {"key": "stockEmail", "value_type": "text", "personal": True})
typ("bestand.node", "group_types", {"key": "bestand.node", "attributes": ["stockKey"]})
typ("bestand.contact", "group_types", {"key": "bestand.contact", "attributes": ["stockEmail"]})
IDS = {}


def obj(label, title, owner="app:bestand", type_key="StockNode", email=None):
    i = str(uuid.uuid4())
    IDS[label] = i
    q("INSERT INTO twin_ap.objects (id, type_key, title, owner_origin, recorded_by) "
      "VALUES (%s, %s, %s, %s, 'bestand')", i, type_key, title, owner)
    q("INSERT INTO twin_ap.groups (object_id, group_key, origin, created_by) "
      "VALUES (%s, 'bestand.node', %s, 'bestand')", i, owner)
    q("INSERT INTO twin_ap.attributes (object_id, group_key, attr_key, value, recorded_by) "
      "VALUES (%s, 'bestand.node', 'stockKey', %s, 'bestand')", i, json.dumps(label))
    if email:
        q("INSERT INTO twin_ap.groups (object_id, group_key, origin, created_by) "
          "VALUES (%s, 'bestand.contact', %s, 'bestand')", i, owner)
        q("INSERT INTO twin_ap.attributes (object_id, group_key, attr_key, value, recorded_by) "
          "VALUES (%s, 'bestand.contact', 'stockEmail', %s, 'bestand')", i, json.dumps(email))
    q("INSERT INTO twin_ap.events (kind, object_id, group_key, origin) "
      "VALUES ('object.created', %s, 'bestand.node', %s)", i, owner)


def rel(src, dst, key="stockPartOf"):
    q("INSERT INTO twin_ap.relations (object_id, group_key, rel_key, target_id, recorded_by) "
      "VALUES (%s, 'bestand.node', %s, %s, 'bestand')", IDS[src], key, IDS[dst])


obj("A", "Kunde A")
obj("A1", "Standort A1")
obj("A1g", "Gebäude A1")
obj("Ac", "Erika", email="erika@example.org")
rel("A1", "A")
rel("A1g", "A1")
rel("Ac", "A")
obj("B", "Kunde Köder")
obj("B1", "Köder-Standort")
rel("B1", "B")
obj("F", "fremd", owner="app:andere")
obj("O", "anderer Typ", type_key="Other")
SCOPE = {IDS[k] for k in ("A", "A1", "A1g", "Ac")}
BAIT = {IDS["B"], IDS["B1"]}

# ------------------------------------------------------------- the service
APPS = os.path.join(os.environ["OAAP_DATA_DIR"], "platform-apps")
os.makedirs(APPS, exist_ok=True)
twin.REGISTRY_FILE = os.path.join(APPS, "registry.json")
twin.CLIENTS_FILE = os.path.join(APPS, "twin-clients.json")
twin.TENANTS_FILE = os.path.join(APPS, "tenants.json")
SHAPE = {"from": "StockNode", "relations": ["^stockPartOf"], "reads": ["StockNode"],
         "groups": ["bestand.node", "bestand.contact"],
         "personal": {"stockEmail": "Ansprechpartner des Kunden, für Rückfragen"},
         "link": "/konto?id={ref}"}
json.dump({"instances": {
    "ap-bestand": {"tenant": "ap", "app_id": "bestand", "shares": SHAPE},
    "ap-ohne": {"tenant": "ap", "app_id": "bestand"}}}, open(twin.REGISTRY_FILE, "w"))
json.dump({"clients": {}}, open(twin.CLIENTS_FILE, "w"))


def switch(on):
    json.dump({"tenants": {"ap": {"label": "ap", "app_shares": on}}}, open(twin.TENANTS_FILE, "w"))


def get_conn(tid):
    return psycopg2.connect(DSN, options=f"-c search_path=twin_{tid}",
                            cursor_factory=psycopg2.extras.RealDictCursor)


twin.get_conn = get_conn
CALLS = []
ANSWER = {"status": 201}


def fake_identity(path, body, timeout=20):
    CALLS.append((path, body))
    if path == "/internal/app-shares/end":
        return 200, {"ok": True, "revoked": 1}
    if ANSWER["status"] != 201:
        return ANSWER["status"], {"error": "identity sagt nein"}
    return 201, {"ticket": "TICKET-" + body["principal"], "coupling": "c1",
                 "until": "2026-12-08T10:00:00+00:00"}


twin._identity_post = fake_identity
client = twin.app.test_client()


def lay(who="instance:ap-bestand", **body):
    b = {"root": IDS["A"], "ref": "a1", "site": "https://ap-bestand.node.example"}
    b.update(body)
    rv = client.post("/twin/v1/shares", json=b, headers={"X-OAAP-User": who})
    return rv.status_code, rv.get_json() or {}


def rows():
    return q("SELECT * FROM twin_ap.app_shares ORDER BY created_at")


# --------------------------------------------------------------- refusals
switch(False)
st, j = lay()
ok("Schalter aus: 403 mit Satz, keine Zeile, identity nicht gefragt (D14)",
   st == 403 and "switches it on" in j.get("error", "") and rows() == [] and CALLS == [], (st, j))
switch(True)
st, j = lay(who="instance:ap-ohne")
ok("ohne `shares` im Manifest: 403 (D14)", st == 403 and "no `shares`" in j.get("error", ""), (st, j))
st, j = lay(root=IDS["F"])
ok("Wurzel gehört einer anderen App: 403 (D17)", st == 403 and "this app owns" in j.get("error", ""),
   (st, j))
st, j = lay(root=IDS["O"])
ok("Wurzel anderen Typs: 403 (D17)", st == 403, (st, j))
st, j = lay(root=str(uuid.uuid4()))
ok("Wurzel gibt es nicht: 404", st == 404, (st, j))
st, j = lay(who="client:irgendwer")
ok("ein Client legt hier keine Freigabe an: 403", st == 403, (st, j))
st, j = lay(ref="a b")
ok("ref mit Leerzeichen: 400", st == 400, (st, j))
ok("... nach allen Absagen: keine Zeile, identity nie gefragt", rows() == [] and CALLS == [])

# --------------------------------------------------------------- laying
st, j = lay(relations=["hasPart"], groups=["x.y"], personal={"stockKey": "gib alles"})
ok("mit Schalter: 201, das Ticket von identity, die Kennung client:app-ap-bestand-<hex>",
   st == 201 and j.get("ticket", "").startswith("TICKET-client:app-ap-bestand-")
   and j["id"].startswith("client:app-ap-bestand-"), (st, j))
P = j.get("id", "")
path, body = CALLS[-1] if CALLS else ("", {})
sm = body.get("share") or {}
ok("identity bekommt die Form aus dem Manifest, nicht was die App sonst schickt (D17, D18)",
   path == "/internal/app-shares" and sm.get("relations") == ["^stockPartOf"]
   and sm.get("types") == ["StockNode"] and sm.get("groups") == ["bestand.node", "bestand.contact"]
   and sm.get("personal") == {"stockEmail": "Ansprechpartner des Kunden, für Rückfragen"}
   and sm.get("by") == "ap-bestand" and sm.get("root_title") == "Kunde A", body)
ok("... mit dem Rückweg zum Bestellen", sm.get("link") == "https://ap-bestand.node.example/konto?id=a1"
   and j.get("link") == sm.get("link"), sm)
r = rows()
ok("eine Zeile mit Form, Wurzel, ref und Kopplung", len(r) == 1 and r[0]["principal"] == P
   and str(r[0]["root"]) == IDS["A"] and r[0]["ref"] == "a1" and r[0]["coupling"] == "c1"
   and r[0]["shape"]["relations"] == ["^stockPartOf"], r)
st, j = lay()
ok("zweite für dieselbe Wurzel: 409", st == 409 and "live share" in j.get("error", ""), (st, j))
ANSWER["status"] = 403
st, j = lay(root=IDS["A1"])
ANSWER["status"] = 201
ok("identity lehnt ab: Absage weitergereicht, keine Zeile (zurückgerollt)",
   st == 403 and "identity sagt nein" in j.get("error", "") and len(rows()) == 1, (st, j))
st, j = lay(site="http://evil.example")
ok("... (die Wurzel ist ja belegt)", st == 409)

# --------------------------------------------------------------- reading
H = {"X-OAAP-User": P}
rv = client.get("/twin/v1/export", headers=H)
b = rv.get_json() or {}
got = {n["id"].rsplit(":", 1)[-1] for n in b.get("nodes") or []}
ok("der Client der Freigabe liest genau das Konto mit allem darunter", rv.status_code == 200
   and got == SCOPE, (rv.status_code, got ^ SCOPE if rv.status_code == 200 else b))
ok("... den Köder nie", not (got & BAIT) and "Köder" not in json.dumps(b, ensure_ascii=False))
mails = [g["attributes"].get("stockEmail") for n in b.get("nodes") or []
         for g in n.get("groups", {}).values() if "stockEmail" in g.get("attributes", {})]
ok("... die E-Mail des Ansprechpartners geht mit (im Manifest mit Grund genannt, D18)",
   mails == ["erika@example.org"], mails)
rv = client.get("/twin/v1/shares", headers={"X-OAAP-User": "instance:ap-bestand"})
ls = (rv.get_json() or {}).get("shares") or []
ok("die App sieht ihre Freigabe, ohne Schlüssel und ohne Ticket",
   rv.status_code == 200 and len(ls) == 1 and ls[0]["id"] == P and ls[0]["ref"] == "a1"
   and "TICKET" not in json.dumps(ls), ls)
rv = client.get("/twin/v1/shares", headers={"X-OAAP-User": "instance:ap-ohne"})
ok("eine andere Instanz sieht sie nicht", (rv.get_json() or {}).get("shares") == [], rv.get_json())
with get_conn("ap") as c:
    live = tas.records(c, "ap", live=True)
ok("der Dienst hooks findet sie als Client", P[len("client:"):] in live, list(live))
rv = client.get("/internal/twin/shares", headers={
    "X-OAAP-Internal-Key": "app-share-test-key", "X-OAAP-Person-User": "karin",
    "X-OAAP-Person-Tenant": "ap", "X-OAAP-Person-Roles": "tenant_admin,user"})
sh = (rv.get_json() or {}).get("shares") or []
ok("Portal: die Freigabe mit Herkunft bestand und ref", rv.status_code == 200 and len(sh) == 1
   and sh[0]["by"] == "ap-bestand" and sh[0]["ref"] == "a1" and sh[0]["size"] == 4, sh)

# --------------------------------------------------------------- ending
rv = client.post(f"/twin/v1/shares/{P}/end", headers={"X-OAAP-User": "instance:ap-ohne"})
ok("eine andere Instanz beendet sie nicht: 404", rv.status_code == 404, rv.get_json())
n0 = len(CALLS)
rv = client.post(f"/twin/v1/shares/{P}/end", headers={"X-OAAP-User": "instance:ap-bestand"})
ok("die App beendet sie: identity widerruft", rv.status_code == 200
   and (rv.get_json() or {}).get("keys_revoked") is True
   and CALLS[n0:] == [("/internal/app-shares/end", {"principal": P, "by": "instance:ap-bestand"})],
   (rv.get_json(), CALLS[n0:]))
rv = client.get("/twin/v1/export", headers=H)
ok("danach liest der Client nichts mehr (403)", rv.status_code == 403, rv.status_code)
with get_conn("ap") as c:
    live = tas.records(c, "ap", live=True)
ok("... und hooks sieht ihn nicht mehr (für §13 ist er entfernt)", P[len("client:"):] not in live)
st, j = lay()
ok("nach dem Ende: eine neue für dieselbe Wurzel geht", st == 201, (st, j))
P2 = j.get("id", "")
rv = client.post("/internal/twin/app-shares/end", json={"principal": P2}, headers={
    "X-OAAP-Internal-Key": "app-share-test-key", "X-OAAP-Person-User": "uwe",
    "X-OAAP-Person-Tenant": "ap", "X-OAAP-Person-Roles": "user"})
ok("Portal: ein user beendet keine Freigabe (403)", rv.status_code == 403)
rv = client.post("/internal/twin/app-shares/end", json={"principal": P2}, headers={
    "X-OAAP-Internal-Key": "app-share-test-key", "X-OAAP-Person-User": "karin",
    "X-OAAP-Person-Tenant": "ap", "X-OAAP-Person-Roles": "tenant_admin,user"})
ok("Portal: der tenant_admin beendet sie", rv.status_code == 200
   and q("SELECT ended_by FROM twin_ap.app_shares WHERE principal = %s", P2)[0]["ended_by"] == "karin")

# --------------------------------------------------------------- appctl
MAN = {"contributes": [{"type": "StockNode"}], "shares": dict(SHAPE)}
ok("appctl: die Form von bestand ist gültig", a.shares_errors(MAN) == [], a.shares_errors(MAN))
for change, why in (({"from": "StockArticle"}, "from nicht beigetragen"),
                    ({"relations": ["bad key"]}, "Beziehung kein Schlüssel"),
                    ({"reads": ["Other"]}, "from nicht unter reads"),
                    ({"personal": {"stockEmail": "kurz"}}, "Grund zu kurz"),
                    ({"link": "https://anderswo"}, "Rückweg keine App-Pfad"),
                    ({"extra": 1}, "unbekannter Schlüssel")):
    bad = {"contributes": MAN["contributes"], "shares": dict(SHAPE, **change)}
    ok(f"appctl: abgewiesen -- {why}", a.shares_errors(bad) != [] and a.shares_of(bad) is None,
       a.shares_errors(bad))
sent = a.shares_sentence(a.shares_of(MAN))
ok("appctl: der Satz bei der Installation nennt Form, Feld mit Grund und den Schalter",
   "from a StockNode it owns along ^stockPartOf" in sent and "stockEmail (Ansprechpartner" in sent
   and "tenant admin switches it on" in sent, sent)
ok("appctl: die Twin-Tabelle app_shares steht in der Schema-DDL",
   any("app_shares" in d for d in DDL))

print("")
print("ALL PASS" if not fails else f"{fails} FAILURES")
sys.exit(1 if fails else 0)
