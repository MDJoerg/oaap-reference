#!/usr/bin/env python3
"""Ohne Anmeldung und Ziele im Portal (RFC-0146 §14, D18-D21).

- der echte Worker nimmt die Aufträge `public` und `targets`: der
  tenant_admin des Mandanten der Instanz und der server_admin öffnen und
  schließen; ein Benutzer wird abgewiesen und das steht als abgewiesen im
  Protokoll; der tenant_admin eines anderen Mandanten erreicht die Instanz
  nicht; ohne Haken (confirm) öffnet nichts;
- das Protokoll nennt den Menschen, nicht „portal“;
- die Karten rendern wirklich (F16: `i.targets.items` war in Jinja die
  Methode dict.items -- Seite 500 auf oaap-test);
- die Portal-Routen prüfen die Instanz-Verwaltung vor dem Auftrag.

Braucht kein Docker und keinen Knoten. Aufruf: python3 test/test_public_route_portal.py
"""
import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-public-portal-")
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
m.refresh_destinations = lambda: None
os.makedirs(m.APPS_DIR, exist_ok=True)
os.makedirs(m.CADDY_APPS_DIR, exist_ok=True)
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

ROUTES = [{"path": "/editor", "roles": ["admin", "keyuser"]},
          {"path": "/dashboard", "roles": ["admin", "keyuser", "user"], "may_be_public": True},
          {"path": "/", "roles": ["admin", "keyuser", "user"]}]
reg = m.load_registry()
reg["instances"]["kunde-halle"] = {
    "app_id": "node-red", "tenant": KUNDE, "version": "0.4.0", "channel": "production",
    "port": 8101, "container": "oaap-app-kunde-halle", "svc_port": 1880,
    "services": [{"service": "", "container": "oaap-app-kunde-halle", "port": 1880}],
    "routes": ROUTES, "public_optional": ["/dashboard"], "visibility": {},
    "setup": {"path": "/oaap/setup"}, "instance_rights": ["twin", "events"]}
m.save_registry(reg)

QUEUE = os.path.join(m.SPOOL_DIR, "queue")
_rid = [0]


def queue(by, action, instance="kunde-halle", **args):
    _rid[0] += 1
    rid = f"r{_rid[0]}"
    os.makedirs(QUEUE, exist_ok=True)
    body = {"id": rid, "instance": instance, "action": action, "by": by, **args}
    with open(os.path.join(QUEUE, f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump(body, f)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        m.cmd_process_deploys(None)
    with open(os.path.join(m.SPOOL_DIR, "results", f"{rid}.json"), encoding="utf-8") as f:
        return json.load(f)


def opened():
    return m.load_registry()["instances"]["kunde-halle"].get("public_opened") or {}


def log():
    try:
        with open(m.TENANT_LOG, encoding="utf-8") as f:
            return [json.loads(ln) for ln in f if ln.strip()]
    except OSError:
        return []


print("=== der Worker: public ===")
r = queue("uwe", "public", op="open", path="/dashboard", confirm=True)
ok("ein Benutzer öffnet nichts", not r["ok"] and not opened(), r)
ok("... und steht als abgewiesen im Protokoll",
   any(e.get("action") == "instance.public-route" and e.get("result") == "denied"
       and e.get("who") == "uwe" for e in log()), log())
r = queue("anna", "public", op="open", path="/dashboard", confirm=True)
ok("der tenant_admin eines anderen Mandanten erreicht die Instanz nicht", not r["ok"] and not opened(), r)
r = queue("karin", "public", op="open", path="/dashboard")
ok("ohne Haken öffnet nichts", not r["ok"] and "confirm" in r.get("message", "") and not opened(), r)
r = queue("karin", "public", op="open", path="/dashboard", confirm=True)
ok("der tenant_admin öffnet mit Haken", r["ok"] and "/dashboard" in opened(), r)
ok("das Protokoll nennt den Menschen",
   any(e.get("action") == "instance.public-route" and e.get("result") == "ok"
       and e.get("who") == "karin" for e in log()), log())
r = queue("karin", "public", op="open", path="/editor", confirm=True)
ok("der Editor bleibt zu", not r["ok"] and "/editor" not in opened(), r)
r = queue("root", "public", op="close", path="/dashboard")
ok("der server_admin schließt", r["ok"] and not opened(), r)

print("\n=== der Worker: targets ===")
m.setup_call = lambda key, inst, method, body=None, query="", actor="root", recipe="": (
    {"v": 1, "kind": "targets", "items": [{"scheme": "mqtt", "host": "10.0.0.5", "port": 1883,
                                           "types": ["mqtt-broker"], "nodes": 1}],
     "runtime": []}, "")
r = queue("uwe", "targets")
ok("ein Benutzer liest nicht", not r["ok"], r)
r = queue("karin", "targets")
ok("der tenant_admin liest", r["ok"] and "1 target" in r.get("message", ""), r)
rec = m.load_registry()["instances"]["kunde-halle"]

print("\n=== die Karten ===")
APP_PY = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
src = io.open(APP_PY, encoding="utf-8").read()
tree = ast.parse(src)
ns = {}
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in ("_public_view", "_targets_view"):
        exec(compile(ast.Module([node], []), APP_PY, "exec"), ns)
ok("ohne public_optional keine Karte", ns["_public_view"]({"routes": ROUTES}) is None)
pv = ns["_public_view"](dict(rec, public_opened={"/dashboard": {"since": "2026-12-08", "by": "karin"}}))
ok("geöffnet und wirksam", pv["rows"][0]["opened"] and pv["rows"][0]["effective"], pv)
pv2 = ns["_public_view"](dict(rec, public_opened={"/dashboard": {"since": "x", "by": "y"}},
                              login_required={"since": "x"}))
ok("Anmeldepflicht: geöffnet, aber nicht wirksam", pv2["rows"][0]["opened"] and not pv2["rows"][0]["effective"])
tv = ns["_targets_view"](rec)
ok("die Ziele als Zeilen", tv["rows"] == [{"label": "mqtt 10.0.0.5:1883", "types": "mqtt-broker", "nodes": 1}], tv)
ok("keine Ziele-Karte für eine App ohne Tür und Lesung", ns["_targets_view"]({"routes": ROUTES}) is None)

start = src.index('{% if i.public %}')
end = src.index('{% if i.has_public_route %}', start)
PUB = Environment(autoescape=True).from_string(src[start:end])
html = PUB.render(i={"key": "kunde-halle", "rehearsal": None, "public": pv})
ok("öffentlich mit Schließen-Knopf", "<strong>öffentlich</strong>" in html
   and 'value="close"' in html and "Wieder hinter die Anmeldung" in html, html)
html = PUB.render(i={"key": "kunde-halle", "rehearsal": None, "public": ns["_public_view"](rec)})
ok("zu: Öffnen nur mit Pflicht-Haken", 'name="confirm" value="yes" required' in html and 'value="open"' in html, html)
html = PUB.render(i={"key": "kunde-halle-probe", "rehearsal": {"of": "kunde-halle"}, "public": pv})
ok("Generalprobe: kein Formular", "<form" not in html and "Generalprobe" in html, html)

start = src.index('{% if i.targets %}')
end = src.index("{% endif %}\n</section>", start) + len("{% endif %}")
TG = Environment(autoescape=True).from_string(src[start:end])
html = TG.render(i={"key": "kunde-halle", "targets": tv})
ok("F16: die Ziele-Karte rendert die Zeile", "<code>mqtt 10.0.0.5:1883</code>" in html
   and "Neu lesen" in html, html)
html = TG.render(i={"key": "kunde-halle", "targets": ns["_targets_view"](
    {"setup": {"path": "/s"}, "instance_rights": ["twin"]})})
ok("noch nicht gelesen", "Noch\n     nicht gelesen" in html or "nicht gelesen" in html, html)

print("\n=== die Routen (Quelltext) ===")
for fname, action in (("instance_public", '"action": "public"'), ("instance_targets", '"action": "targets"')):
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fname)
    fsrc = ast.get_source_segment(src, fn)
    ok(f"{fname}: prüft die Instanz-Verwaltung zuerst",
       fsrc.index("require_instance_admin") < fsrc.index("_queue_and_wait"))
    ok(f"{fname}: gibt den Auftrag an den Worker", action in fsrc)

print("")
print("FAILED" if fails else "ALL PASS", f"({fails} failures)")
sys.exit(1 if fails else 0)
