"""0.1.493: an integration client makes its tenant's twin (I-92 spike P4, B1).

Before, `oaap data twin add-client` (and the portal's job) gave a client to a
tenant with no app carrying a data model; the tenant had no twin schema, and
every call of the client answered 409 "this tenant has no twin yet".

    py -3 test/test_twin_client_ensures_twin.py
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-client-twin-")
sys.path.insert(0, PLATFORM)

import appctl as ac  # noqa: E402

fails = 0


def ok(what, cond, info=""):
    global fails
    print(("PASS  " if cond else "FAIL  ") + what + ("" if cond else f"   {str(info)[:400]}"))
    if not cond:
        fails += 1


TID = "1fd164b5-628e-4a88-a7ec-617215e0ed58"
world = {"schemas": set(), "secrets": {}, "ensured": [], "store": True, "order": []}


def ensure(tid):
    world["ensured"].append(tid)
    world["order"].append("twin")
    world["schemas"].add(f"twin_{tid}")
    world["secrets"][f"twin_{tid}"] = {"role": f"twin_{tid}", "password": "x"}


def identity(code, env):
    world["order"].append("key")
    return json.dumps({"secret": "oaapk_test", "id": "k1", "expires": "2027-01-07T00:00:00Z"})


ac.has_profile = lambda p: p == "store" and world["store"]
ac._store_running = lambda: world["store"]
ac._twin_schema_exists = lambda s: s in world["schemas"]
ac._twin_secrets_load = lambda: dict(world["secrets"])
ac._twin_ensure_schema = ensure
ac._identity_exec = identity
ac.model_types = lambda tid: []
ac.twin_client_problem = lambda *a, **k: ""
saved = {}
ac.load_twin_clients = lambda: dict(saved)
ac.save_twin_clients = lambda c: saved.update(c)
ac.audit_tenant = lambda *a, **k: None

print("=== add-client gibt einem Mandanten ohne App seinen Zwilling ===")
key, _ = ac.twin_client_add("sascha", TID, "", models=True)
ok("Zwilling angelegt", world["ensured"] == [TID], world["ensured"])
ok("vor dem Schlüssel (sonst ein Schlüssel ins Leere)", world["order"] == ["twin", "key"], world["order"])
ok("Schlüssel ausgestellt, Client eingetragen", key == "oaapk_test" and saved["sascha"]["models"] is True)

print("\n=== vorhandener Zwilling bleibt unberührt ===")
world["order"].clear()
ac.twin_client_add("zweiter", TID, "", models=True)
ok("kein zweites Anlegen", world["ensured"] == [TID], world["ensured"])

print("\n=== Schema da, Geheimnis fehlt (nacktes `store create twin`) ===")
world["secrets"].clear()
ok("wird repariert", ac.twin_client_ensure_twin(TID) is True and world["ensured"] == [TID, TID])

print("\n=== ohne laufenden Store nichts anlegen ===")
world.update(schemas=set(), secrets={}, store=False)
ok("kein Versuch", ac.twin_client_ensure_twin(TID) is False and len(world["ensured"]) == 2)

print("\n=== beide Türen laufen über twin_client_add ===")
src = open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read()
ok("Portal-Auftrag ruft twin_client_add", "twin_client_add(name, tid," in src)
ok("CLI ruft twin_client_add", "key, expires = twin_client_add(label, tid," in src)

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
