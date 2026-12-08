#!/usr/bin/env python3
"""Einen Mandanten entfernen -- nur wenn nichts mehr darin ist (I-27).

`oaap tenant remove <kuerzel>` nimmt einen LEEREN Mandanten zurueck, so wie
`tenant create` ihn angelegt hat. Ein Mandant mit Inhalt wird nicht angefasst;
die Meldung nennt, was im Weg steht. Geprueft wird durch main(), derselbe Weg
wie an der Maschine, mit dem echten Mandantenspeicher.

Braucht kein Docker und keinen Knoten.

Aufruf: python3 test/test_tenant_remove.py
"""
import argparse
import contextlib
import io
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-tenant-remove-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as m                                             # noqa: E402

m.reload_gateway = lambda: None
m.zone_probe = lambda label: ""
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:500]}")


def make(label):
    with contextlib.redirect_stdout(io.StringIO()):
        m.cmd_tenant(argparse.Namespace(
            action="create", name=label, target=None, title="Kunde",
            account="", account_name="", grace_days=30, yes=True, count=50))
    return m.tenant_by_label(label)[0]


def write_users(users):
    d = os.path.join(DATA, "data", "identity")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "users.json"), "w", encoding="utf-8") as f:
        json.dump(users, f)


def remove(label, yes=False):
    old_argv = sys.argv
    sys.argv = ["oaap-app", "tenant", "remove", label] + (["--yes"] if yes else [])
    buf, code = io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            m.os.geteuid = lambda: 0
            m.main()
    except SystemExit as e:
        code = e.code or 0
    finally:
        sys.argv = old_argv
    return buf.getvalue(), code


default_id = m.ensure_default_tenant()
write_users([])
empty = make("leer")
full = make("voll")
m.audit_tenant("tenant.create", empty, "leer")

print("=== ein leerer Mandant ===")
out, code = remove("leer")
ok("ohne --yes passiert nichts", code != 0 and "leer" in
   [t["label"] for t in m.load_tenants().values()], out)
ok("... und die Folgen stehen davor", "empty" in out and "--yes" in out, out)
out, code = remove("leer", yes=True)
ok("mit --yes ist er weg", code == 0 and not m.tenant_by_label("leer")[0], out)
ok("der Eintrag im Protokoll bleibt und nennt das Entfernen",
   any(e.get("action") == "tenant.remove" and e.get("subject") == "leer"
       for e in m.read_tenant_log(None, 500)))
ok("die Eintraege davor blieben", any(e.get("subject") == "leer"
   and e.get("action") == "tenant.create" for e in m.read_tenant_log(None, 500)))
out, code = remove("leer", yes=True)
ok("ein zweites Mal: es gibt ihn nicht mehr", code != 0 and "no tenant" in out, out)

print("\n=== was im Weg steht ===")
reg = m.load_registry()
reg["instances"]["voll-demo"] = {"app_id": "demo", "tenant": full,
                                 "name": "demo", "id": "voll-demo-00",
                                 "version": "1.0", "channel": "production"}
m.save_registry(reg)
out, code = remove("voll", yes=True)
ok("eine Instanz haelt ihn fest", code != 0 and "demo" in out, out)
ok("... und er ist noch da", bool(m.tenant_by_label("voll")[0]))
reg["instances"].pop("voll-demo")
m.save_registry(reg)

write_users([{"username": "anna", "tenant": full, "roles": [], "groups": []}])
out, code = remove("voll", yes=True)
ok("ein Konto haelt ihn fest", code != 0 and "1 user" in out, out)
write_users([])

os.makedirs(os.path.join(m.COHORT_DIR, full, "kurs"), exist_ok=True)
out, code = remove("voll", yes=True)
ok("eine Kohorte haelt ihn fest", code != 0 and "cohort" in out, out)
import shutil                                                   # noqa: E402
shutil.rmtree(os.path.join(m.COHORT_DIR, full))

reg = m.load_registry()
reg.setdefault("retained", {})[m.retained_key(full, "alt")] = {"id": "x"}
m.save_registry(reg)
out, code = remove("voll", yes=True)
ok("zurueckgelassene Daten halten ihn fest", code != 0 and "left behind" in out, out)
reg["retained"].clear()
m.save_registry(reg)

os.makedirs(os.path.join(m.files_tenant_dir(full), "ab"), exist_ok=True)
with open(os.path.join(m.files_tenant_dir(full), "ab", "abcdef"), "wb") as f:
    f.write(b"x")
out, code = remove("voll", yes=True)
ok("eine abgelegte Datei haelt ihn fest", code != 0 and "stored file" in out, out)

print("\n=== der Standard-Mandant ===")
out, code = remove("default", yes=True)
ok("gehoert dem Knoten selbst", code != 0 and "default tenant" in out, out)
ok("... und ist noch da", bool(m.default_tenant_id()))

print("\n=== ein nicht lesbarer Kontenspeicher zaehlt nicht als leer ===")
shutil.rmtree(m.files_tenant_dir(full))
os.makedirs(os.path.join(DATA, "data", "identity"), exist_ok=True)
with open(os.path.join(DATA, "data", "identity", "users.json"), "w") as f:
    f.write("{kaputt")
out, code = remove("voll", yes=True)
ok("Konten nicht lesbar -> nicht entfernt", code != 0 and "could not be read" in out, out)
write_users([])
out, code = remove("voll", yes=True)
ok("nach Aufraeumen geht es", code == 0 and not m.tenant_by_label("voll")[0], out)

print("\n=== B6: das Konto eines entfernten Clients haelt nicht fest (0.1.494) ===")
calls = []
m._identity_exec = lambda code, env: calls.append((code, env)) or '{"removed": []}'
c6 = make("clients")
write_users([{"username": "client:sascha", "tenant": c6, "kind": "machine",
              "active": False, "roles": ["user"], "groups": []}])
out, code = remove("clients", yes=False)
ok("ein inaktives Konto ohne Eintrag ist kein Inhalt", code != 0 and "empty" in out
   and "client:sascha" in out and "user account" not in out, out)
m.load_twin_clients = lambda: {"sascha": {"tenant": c6}}
out, code = remove("clients", yes=True)
ok("... mit Eintrag aber schon", code != 0 and "1 user" in out, out)
m.load_twin_clients = lambda: {}
write_users([{"username": "client:sascha", "tenant": c6, "kind": "machine",
              "active": True, "roles": ["user"], "groups": []}])
out, code = remove("clients", yes=True)
ok("... ein aktives auch", code != 0 and "1 user" in out, out)
write_users([{"username": "client:sascha", "tenant": c6, "kind": "machine",
              "active": False, "roles": ["user"], "groups": []},
             {"username": "remote:nachbar", "tenant": c6, "kind": "machine",
              "active": False, "roles": ["user"], "groups": []}])
out, code = remove("clients", yes=True)
ok("mit --yes geht der Mandant", code == 0 and not m.tenant_by_label("clients")[0], out)
ok("... und identity nimmt beide Konten zurueck", len(calls) == 1 and
   sorted(json.loads(calls[0][1]["OAAP_R_NAMES"])) == ["client:sascha", "remote:nachbar"]
   and "users.remove" in calls[0][0] and "not in live" in calls[0][0], calls)
write_users([])

print("\n=== B7: der Zwilling eines Mandanten (0.1.494) ===")
t7 = make("zwilling")
schema = f"twin_{t7}"
db = {"rows": {"objects": 0, "relay_watermark": 1, "relations": 0, "events": 0}, "types": {},
      "sql": [], "up": True, "schema": True}


class R:
    def __init__(self, out):
        self.stdout = out


def psql(sql, database="postgres"):
    db["sql"].append(sql)
    if "information_schema.tables" in sql:
        return R("\n".join(sorted(db["rows"])))
    if "UNION ALL" in sql:
        return R("\n".join(f"{t}|{n}" for t, n in sorted(db["rows"].items())))
    if "to_regclass" in sql:
        return R("t")
    if "LEFT JOIN oaap_model.activations" in sql:
        return R("\n".join(f"t.zwilling.{k}|{n}" for k, n in sorted(db["types"].items())))
    if "pg_roles" in sql:
        return R("1")
    return R("")


m.has_profile = lambda p: p == "store"
m._store_running = lambda: db["up"]
m._twin_schema_exists = lambda s: db["schema"] and s == schema
m._store_psql = psql
sec = {schema: {"role": schema, "password": "x"}}
m._twin_secrets_load = lambda: dict(sec)
m._twin_secrets_save = lambda x: (sec.clear(), sec.update(x))

db["rows"]["objects"] = 80
db["rows"]["relations"] = 12
out, code = remove("zwilling", yes=True)
ok("ein Zwilling mit Zeilen haelt fest und nennt sie", code != 0
   and "92 row(s)" in out and "objects 80" in out, out)
ok("... und nichts wurde geloescht", not any("DROP" in q for q in db["sql"]), db["sql"])
ok("Ereignisse type.* zaehlen nicht (sie halten das Modell fest, nicht Daten)",
   any("events\" WHERE kind NOT LIKE 'type.%'" in q for q in db["sql"]), db["sql"])
db["rows"].update(objects=0, relations=0)
db["types"] = {"Probe": 0, "Geteilt": 1}
out, code = remove("zwilling", yes=True)
ok("ein eigener Typ, den ein anderer Mandant nutzt, haelt fest", code != 0
   and "t.zwilling.Geteilt" in out and "another tenant" in out, out)
db["types"] = {"Probe": 0}
db["up"] = False
out, code = remove("zwilling", yes=True)
ok("Speicher steht -> nicht entfernt", code != 0 and "not running" in out, out)
db["up"] = True
db["sql"].clear()
out, code = remove("zwilling", yes=False)
ok("ein leerer Zwilling haelt nicht fest und steht in den Folgen", code != 0
   and "empty twin" in out and schema in out, out)
ok("... und eigene Typen ohne Daten stehen namentlich davor",
   "t.zwilling.Probe" in out and "without data" in out, out)
out, code = remove("zwilling", yes=True)
ok("mit --yes geht der Mandant", code == 0 and not m.tenant_by_label("zwilling")[0], out)
ok("... und Schema, Rolle, Freischaltungen und Zugang mit ihm",
   any(q.startswith(f'DROP SCHEMA "{schema}"') for q in db["sql"])
   and any(q.startswith(f'DROP ROLE IF EXISTS "{schema}"') for q in db["sql"])
   and any("DELETE FROM oaap_model.activations" in q and t7 in q
           and "DELETE FROM oaap_model.type_definitions" in q for q in db["sql"])
   and schema not in sec, (db["sql"], sec))

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
