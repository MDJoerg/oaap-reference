#!/usr/bin/env python3
"""Rechte je Instanz im Portal (runtime 2.47, oaap.core.portal 2.31, RFC-0146 §12.1).

Festgehalten werden die Regeln, nicht der Knopf:

- der echte Worker nimmt den Auftrag `rights`: der tenant_admin des
  Mandanten der Instanz und der server_admin vergeben und entziehen; ein
  Benutzer wird abgewiesen und das steht als abgewiesen im Protokoll; der
  tenant_admin eines anderen Mandanten erreicht die Instanz nicht;
- dieselben Prüfungen wie an der Kommandozeile (unbekannter Typ, fremder
  Namensraum, fehlender Titel) kommen mit ihrem Satz zurück, nichts wird
  gespeichert;
- das Protokoll nennt den Menschen, nicht „portal“;
- die Karte: nur für eine Instanz, deren Paket Rechte je Instanz zulässt
  (oder die noch welche trägt); Formulare nur für die Arten, die das Paket
  zulässt; Entziehen je Zeile; eine Generalprobe ohne Formulare;
- die Portal-Route gibt den Auftrag an den Worker und prüft vorher die
  Instanz-Verwaltung (Quelltext).

Braucht kein Docker und keinen Knoten. Aufruf: python3 test/test_instance_rights_portal.py
"""
import ast
import contextlib
import inspect
import io
import json
import os
import sys
import tempfile
import types

from template_src import resolve  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-rights-portal-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as m                                            # noqa: E402
from jinja2 import Environment                                # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
m.reload_gateway = lambda: None
applied = []


def _apply(name, reg=None, quiet=False):
    # the real one saves the record (bindings, keys, container are not here)
    m.save_registry(reg)
    applied.append(name)
    return ["applied"]


m.instance_rights_apply = _apply
m.model_type_index = lambda: [{"key": "StockArticle"}, {"key": "StockNode"}]
m.model_show = lambda k: ({"kind": "group_types", "definition": {"on": "StockArticle"}}
                          if k == "sortiment.article" else None)
os.makedirs(m.APPS_DIR, exist_ok=True)
DEFAULT = m.ensure_default_tenant()
KUNDE, _ = m.tenant_create("kunde")
ANDERE, _ = m.tenant_create("andere")


def write_users(users):
    d = os.path.join(DATA, "data", "identity")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "users.json"), "w", encoding="utf-8") as f:
        json.dump(users, f)


def user(name, roles, tenant=""):
    return {"username": name, "roles": roles, "tenant": tenant, "groups": [], "active": True}


write_users([user("root", ["server_admin"]), user("karin", ["tenant_admin"], KUNDE),
             user("uwe", ["user"], KUNDE), user("anna", ["tenant_admin"], ANDERE)])

reg = m.load_registry()
reg["instances"]["kunde-flows"] = {"app_id": "node-red", "tenant": KUNDE, "version": "0.2.1",
                                   "instance_rights": ["events", "twin"]}
reg["instances"]["kunde-shop"] = {"app_id": "shop", "tenant": KUNDE, "version": "1.0.0"}
m.save_registry(reg)

QUEUE = os.path.join(m.SPOOL_DIR, "queue")
_rid = [0]


def queue(by, instance, **args):
    _rid[0] += 1
    rid = f"r{_rid[0]}"
    os.makedirs(QUEUE, exist_ok=True)
    body = {"id": rid, "instance": instance, "action": "rights", "by": by, **args}
    with open(os.path.join(QUEUE, f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump(body, f)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        m.cmd_process_deploys(None)
    with open(os.path.join(m.SPOOL_DIR, "results", f"{rid}.json"), encoding="utf-8") as f:
        return json.load(f)


def granted(name="kunde-flows"):
    return m.load_registry()["instances"][name].get("granted") or {}


def log(tid):
    return [e for e in m.read_tenant_log(tid) if e["action"] == "instance.rights"]


print("=== wer vergibt ===")
r = queue("uwe", "kunde-flows", op="grant", kind="read", what="StockArticle")
ok("ein Benutzer vergibt nichts", not r["ok"] and not granted().get("reads"), r)
ok("... das steht als abgewiesen im Protokoll, mit Namen",
   any(e["result"] == "denied" and e["who"] == "uwe" for e in log(KUNDE)), log(KUNDE))
r = queue("anna", "kunde-flows", op="grant", kind="read", what="StockArticle")
ok("der tenant_admin eines anderen Mandanten erreicht die Instanz nicht",
   not r["ok"] and not granted().get("reads"), r)
r = queue("karin", "kunde-flows", op="grant", kind="read", what="StockArticle")
ok("der tenant_admin des Mandanten vergibt", r["ok"] and granted().get("reads") == ["StockArticle"], r)
ok("... angewandt (Bindung, Schlüssel, Container)", applied == ["kunde-flows"], applied)
ok("... das Protokoll nennt den Menschen und seine Rolle",
   any(e["result"] == "ok" and e["who"] == "karin" and e.get("role") == "tenant_admin"
       for e in log(KUNDE)), log(KUNDE))
r = queue("karin", "kunde-flows", op="grant", kind="read", what="StockArticle")
ok("noch einmal: unverändert, nicht noch einmal angewandt",
   r["ok"] and "nothing to change" in r["message"] and applied == ["kunde-flows"], r)

print("")
print("=== dieselben Prüfungen wie die Kommandozeile ===")
r = queue("karin", "kunde-flows", op="grant", kind="read", what="Gibtsnicht")
ok("ein unbekannter Typ: Satz, nichts gespeichert",
   not r["ok"] and "no registered type" in r["message"] and granted()["reads"] == ["StockArticle"], r)
r = queue("karin", "kunde-flows", op="grant", kind="publish",
          what="app.nodered.andere.alarm.v1", title="Alarm")
ok("ein fremder Namensraum: Satz", not r["ok"] and "own namespace" in r["message"], r)
r = queue("karin", "kunde-flows", op="grant", kind="publish", what="app.nodered.kundeflows.alarm.v1")
ok("Senden ohne Titel: Satz", not r["ok"] and "title" in r["message"], r)
r = queue("karin", "kunde-flows", op="grant", kind="publish", what="app.nodered.kundeflows.alarm.v1",
          title="Alarm", audience="addressed")
ok("Senden mit Titel und Empfängerkreis", r["ok"] and granted()["publishes"]
   == [{"type": "app.nodered.kundeflows.alarm.v1", "title": "Alarm", "audience": "addressed"}], r)
r = queue("karin", "kunde-shop", op="grant", kind="read", what="StockArticle")
ok("ein Paket ohne instance_rights: abgewiesen", not r["ok"] and "does not let" in r["message"], r)
r = queue("karin", "kunde-flows", op="frobnicate", kind="read", what="StockArticle")
ok("eine unbekannte Aktion: abgewiesen", not r["ok"], r)
r = queue("karin", "kunde-flows", op="grant", kind="write", what="StockArticle",
          group="sortiment.article")
ok("D11: schreiben mit Gruppe über den Worker", r["ok"] and granted().get("groups")
   == {"StockArticle": "sortiment.article"}, r)
ok("... das Protokoll nennt die Gruppe",
   any(e.get("detail", "").endswith("group sortiment.article") for e in log(KUNDE)), log(KUNDE))
r = queue("karin", "kunde-flows", op="grant", kind="write", what="StockArticle", group="falsch.g")
ok("... eine unbekannte Gruppe: Satz", not r["ok"] and "group type" in r["message"], r)
r = queue("root", "kunde-flows", op="revoke", kind="read", what="StockArticle")
ok("der server_admin entzieht", r["ok"] and granted()["reads"] == [], r)

print("")
print("=== die Karte ===")
APP_PY = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
src = io.open(APP_PY, encoding="utf-8").read()
tree = ast.parse(src)
ns = {"caller_scope": lambda: ("tenant_admin", KUNDE), "resolve_tenant": lambda t: t,
      "_twin_types_or_error": lambda: ([{"kind": "object_types", "key": "StockArticle",
                                          "title": "Artikel"},
                                         {"kind": "group_types", "key": "G", "title": "G"},
                                         {"kind": "group_types", "key": "sortiment.article",
                                          "title": "Artikel", "definition": {"on": "StockArticle"}}],
                                        None),
      "twin_view": types.SimpleNamespace(object_types=lambda ts: [t for t in ts
                                                                   if t["kind"] == "object_types"])}
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name == "_rights_view":
        exec(compile(ast.Module([node], []), APP_PY, "exec"), ns)
view = ns["_rights_view"]
ok("ohne instance_rights und ohne Rechte: keine Karte", view("kunde-shop", {"app_id": "shop"}) is None)
v = view("kunde-flows", {"app_id": "node-red", "tenant": KUNDE, "instance_rights": ["twin", "events"],
                         "granted": {"reads": ["StockArticle"], "writes": ["StockArticle"],
                                     "groups": {"StockArticle": "sortiment.article"},
                                     "publishes": [{"type": "app.nodered.kundeflows.a.v1",
                                                    "title": "A", "audience": "addressed"}]}})
ok("D11: die Gruppen der Objekttypen werden angeboten", v["groups"] == ["sortiment.article"], v)
ok("D11: die Schreibzeile nennt die Gruppe", v["rows"][1]["note"] == "mit der Gruppe sortiment.article", v)
ok("Zeilen je Recht, Namensraum der Instanz", [r["kind"] for r in v["rows"]] == ["read", "write", "publish"]
   and v["prefix"] == "app.nodered.kundeflows.", v)
ok("die Typen des eigenen Mandanten, nur Objekttypen", v["types"] == ["StockArticle"], v)
ns["caller_scope"] = lambda: ("server_admin", DEFAULT)
v2 = view("kunde-flows", {"app_id": "node-red", "tenant": KUNDE, "instance_rights": ["twin"]})
ok("ein server_admin aus einem anderen Mandanten bekommt keine fremde Typenliste", v2["types"] == [], v2)
v3 = view("kunde-x", {"app_id": "x", "granted": {"reads": ["StockNode"]}})
ok("Rechte ohne Erlaubnis im Paket: Karte, Zeile sagt „wirkt nicht“",
   v3 and v3["rows"][0]["applied"] is False and not v3["twin"], v3)

start = src.index('{% if i.rights %}\n<div class="card" id="rechte">')
end = src.index("{% endif %}\n</section>", start) + len("{% endif %}")
TPL = Environment(autoescape=True).from_string(src[start:end])
html = TPL.render(i={"key": "kunde-flows", "rehearsal": None, "rights": v})
ok("Formulare für Zwilling und Ereignisse, Entziehen je Zeile",
   html.count('action="/instances/kunde-flows/rights"') == 3 + 3 and "Entziehen" in html
   and 'name="group"' in html and '<option value="sortiment.article">' in html
   and 'value="app.nodered.kundeflows."' in html and '<option value="StockArticle">' in html, html)
ok("„nur Adressierte“ steht in der Zeile", "nur Adressierte" in html)
v4 = dict(v, events=False)
html = TPL.render(i={"key": "kunde-flows", "rehearsal": None, "rights": v4})
ok("nur die Arten, die das Paket zulässt", "Ereignis senden</h3>" not in html and "Zwilling</h3>" in html)
html = TPL.render(i={"key": "kunde-flows-test", "rehearsal": {"of": "kunde-flows"}, "rights": v})
ok("eine Generalprobe: keine Formulare", "<form" not in html and "Generalprobe" in html, html)
ok("ohne Karte nichts", TPL.render(i={"key": "x", "rights": None}).strip() == "")

print("")
print("=== die Route (Quelltext) ===")
fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "instance_rights")
fsrc = ast.get_source_segment(src, fn)
ok("prüft die Instanz-Verwaltung zuerst", fsrc.index("require_instance_admin") < fsrc.index("_queue_and_wait"))
ok("gibt den Auftrag `rights` an den Worker", '"action": "rights"' in fsrc)
ok("die Gruppe nur beim Schreiben", '"group"' in fsrc and 'if kind == "write"' in fsrc)
ok("der Worker-Zweig ruft dieselbe Funktion wie die Kommandozeile",
   "instance_rights_change(" in inspect.getsource(m.cmd_process_deploys))

print("")
print("FAILED" if fails else "ALL PASS", f"({fails} failures)")
sys.exit(1 if fails else 0)
