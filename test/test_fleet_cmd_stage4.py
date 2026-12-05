#!/usr/bin/env python3
"""Kommandos Stufe 4: das Serviceportal für Mandanten-Besitzer
(RFC-0089 §2.7, D5, D7-D10).

A  die Regeln: Rolle tenant_admin mitsigniert, nur im Bereich des
   Mandanten, nur Mandantenverben, nur was der Knoten für genau diesen
   Mandanten freigegeben hat; der Server-Admin der Zentrale ist nicht an
   die Liste gebunden; ein Knoten der Stufe 3 lehnt die neue Art ab;
B  der Knoten: Liste je Mandant schreiben, lesen, melden (nur offene
   Mandanten), der Sender wendet sie an;
C  der Wirt: Rolle im Protokoll des Mandanten und in der Unit;
D  die Zentrale: Verknüpfung Mandant hier -> Mandant dort, Senden nur über
   eine Verknüpfung, Bereich fest aus der Verknüpfung, Absender sagt
   „tenant_admin <mandant>“, Protokoll auch beim eigenen Mandanten;
E  die Seite: Karte „Service“ nur mit eigenen Verknüpfungen und eigenen
   Zeilen; Server-Admin sieht Verknüpfungen und Freigaben.

Braucht kein Docker und keinen Knoten. Aufruf: python3 test/test_fleet_cmd_stage4.py
"""
import ast
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-cmd4-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as a                                             # noqa: E402
import fleet_cmd as fc                                         # noqa: E402
import metrics_sender as ms                                    # noqa: E402

try:
    from jinja2 import Environment
except ImportError:                                            # pragma: no cover
    print("jinja2 fehlt -- pip install jinja2")
    sys.exit(1)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


def raises(fn, *x, **k):
    try:
        fn(*x, **k)
    except SystemExit:
        return a.LAST_DIE or "die"
    except Exception as exc:  # noqa: BLE001
        return str(exc)
    return ""


NOW = 1_765_000_000
SECRET = fc.new_secret()
NODE = "oaap-test"
ACC = list(fc.VERBS)
OPEN = {"vuebung": ["instance.restart"]}

print("=== A: Regeln ===")
c = fc.make(NODE, "instance.restart", {"instance": "vuebung-wiki"}, "anna (tenant_admin kunde, hub h)",
            SECRET, NOW, scope="tenant:vuebung", role="tenant_admin")
TOPIC = fc.cmd_topic("hub", NODE, c["id"])
ok("make: Rolle steht im Kommando", c.get("role") == "tenant_admin")
ok("judge: freigegeben -> angenommen",
   fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, ACC, OPEN) == ("accepted", ""))
forged = dict(c)
forged.pop("role")
ok("die Rolle ist mitsigniert (weglassen bricht die Signatur)",
   fc.judge(forged, TOPIC, NODE, SECRET, NOW, {}, ACC, OPEN)[1] == "Signatur stimmt nicht")
ok("nicht für diesen Mandanten freigegeben -> abgelehnt",
   fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, ACC, {"other": ["instance.restart"]})
   == ("refused", "instance.restart ist für diesen Mandanten hier nicht freigegeben"))
ok("ohne Liste -> abgelehnt", fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, ACC, None)[0] == "refused")
ok("freigegeben, aber oben nicht angenommen -> abgelehnt",
   fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, ["ping"], OPEN)[0] == "refused")
ok("make: Besitzer ohne Mandantenbereich abgelehnt",
   "Geltungsbereich" in raises(fc.make, NODE, "instance.restart", {"instance": "x"}, "a", SECRET,
                               NOW, role="tenant_admin"))
ok("make: Besitzer mit Knotenverb abgelehnt",
   "ganzen Knoten" in raises(fc.make, NODE, "reboot.cancel", {"reason": "x"}, "a", SECRET, NOW,
                             scope="node", role="tenant_admin")
   or "Geltungsbereich" in raises(fc.make, NODE, "reboot.cancel", {"reason": "x"}, "a", SECRET,
                                  NOW, scope="node", role="tenant_admin"))
nod = dict(c, scope="node")
nod["sig"] = fc.signature(nod, SECRET)
ok("judge: signiert, Besitzer, Bereich node -> abgelehnt (Knoten traut der Zentrale nicht)",
   fc.judge(nod, TOPIC, NODE, SECRET, NOW, {}, ACC, OPEN)[0] == "refused")
odd = dict(c, role="root")
odd["sig"] = fc.signature(odd, SECRET)
ok("judge: unbekannte Rolle -> abgelehnt", fc.judge(odd, TOPIC, NODE, SECRET, NOW, {}, ACC, OPEN)
   == ("refused", "Rolle unbekannt"))
adm = fc.make(NODE, "instance.wake", {"instance": "vuebung-wiki"}, "j", SECRET, NOW,
              scope="tenant:vuebung")
ok("Server-Admin der Zentrale: kein Feld role (Knoten der Stufe 3 nehmen es weiter an)",
   "role" not in adm)
ok("Server-Admin: nicht an die Liste je Mandant gebunden",
   fc.judge(adm, fc.cmd_topic("hub", NODE, adm["id"]), NODE, SECRET, NOW, {}, ACC, {})
   == ("accepted", ""))
old_fields = tuple(f for f in fc.FIELDS if f != "role")
ok("ein Knoten der Stufe 3 lehnt die neue Art ab (unbekannte Felder)", set(c) - set(old_fields) == {"role"})

print("\n=== B: der Knoten ===")
CFG_DIR = os.path.join(DATA, "sender")
os.makedirs(CFG_DIR, exist_ok=True)
ms.enable_command(CFG_DIR, NOW)
ms.set_accept(CFG_DIR, "instance.restart", True)
ok("frisch eingeschaltet: keine Freigaben", ms.load_command(CFG_DIR)["tenants"] == {})
ok("freigeben", ms.set_tenant_accept(CFG_DIR, "vuebung", "instance.restart", True) == ["instance.restart"])
ms.set_tenant_accept(CFG_DIR, "vuebung", "backup.tenant", True)
ok("Reihenfolge der Liste", ms.load_command(CFG_DIR)["tenants"]["vuebung"]
   == ["backup.tenant", "instance.restart"])
ms.set_accept(CFG_DIR, "backup.run", True)
ok("set_accept lässt die Freigaben stehen", ms.load_command(CFG_DIR)["tenants"]["vuebung"]
   == ["backup.tenant", "instance.restart"])
ok("Knotenverb nicht freigebbar", "tenant verb" in raises(ms.set_tenant_accept, CFG_DIR, "vuebung",
                                                         "reboot.plan", True))
ok("Kürzel geprüft", "label" in raises(ms.set_tenant_accept, CFG_DIR, "../x", "instance.wake", True))
ms.set_tenant_accept(CFG_DIR, "vuebung", "backup.tenant", False)
ms.set_tenant_accept(CFG_DIR, "zz", "instance.wake", True)
ms.set_tenant_accept(CFG_DIR, "zz", "instance.wake", False)
ok("sperren; leerer Mandant verschwindet", ms.load_command(CFG_DIR)["tenants"]
   == {"vuebung": ["instance.restart"]}, ms.load_command(CFG_DIR)["tenants"])


class FakeClient:
    def __init__(self):
        self.published = []

    def publish(self, topic_name, payload, retain=True):
        self.published.append((topic_name, json.loads(payload.decode("utf-8"))))


cl = FakeClient()
st = {}
ms._publish_classes(cl, {"node": NODE, "root": "oaap-node"}, os.path.join(DATA, "m"), st, NOW,
                    "0.1", ACC, ms.load_command(CFG_DIR)["tenants"])
alive = next(p for t, p in cl.published if t.endswith("/alive"))
ok("alive meldet die Freigaben (nur offene Mandanten)",
   alive.get("command_tenants") == {"vuebung": ["instance.restart"]}, alive)
cl = FakeClient()
ms._publish_classes(cl, {"node": NODE, "root": "oaap-node"}, os.path.join(DATA, "m"), {}, NOW,
                    "0.1", ACC, {})
alive = next(p for t, p in cl.published if t.endswith("/alive"))
ok("ohne Freigaben: kein Feld", "command_tenants" not in alive, alive)

have = ms.load_command(CFG_DIR)
RAN = []
ACTS = {"instance.restart": lambda args, cmd, now: RAN.append(cmd["id"]) or ("ok", None),
        "scope": lambda cmd: ""}
CFG = {"node": NODE, "root": "oaap-node"}
c_ok = fc.make(NODE, "instance.restart", {"instance": "vuebung-wiki"}, "anna", have["secret"], NOW,
               scope="tenant:vuebung", role="tenant_admin")
c_no = fc.make(NODE, "instance.restart", {"instance": "other-shop"}, "anna", have["secret"], NOW,
               scope="tenant:other", role="tenant_admin")
cl = FakeClient()
ms.handle_commands(cl, CFG, CFG_DIR, have, [(fc.cmd_topic("hub", NODE, c_ok["id"]),
                                             json.dumps(c_ok).encode()),
                                            (fc.cmd_topic("hub", NODE, c_no["id"]),
                                             json.dumps(c_no).encode())], NOW, "0.1", actions=ACTS)
st_ = {p["id"]: p["state"] for _t, p in cl.published}
ok("der Sender wendet die Liste an: freigegeben läuft, anderer Mandant abgelehnt",
   st_ == {c_ok["id"]: "done", c_no["id"]: "refused"} and RAN == [c_ok["id"]], cl.published)

print("\n=== C: der Wirt ===")
ok("Rolle aus dem Kommando", a._fleet_cmd_role({"role": "tenant_admin"}) == "tenant_admin"
   and a._fleet_cmd_role({}) == "server_admin" and a._fleet_cmd_role({"role": "x"}) == "server_admin")
TA = []
a.audit_tenant = lambda *x, **k: TA.append((x, k))
a._fleet_cmd_tenant_audit("t-v", {"role": "tenant_admin", "verb": "backup.tenant", "id": "c-1",
                                  "by": "anna (tenant_admin kunde, hub h)", "args": {}}, "x")
ok("Protokoll des Mandanten: Rolle tenant_admin, Person", TA[-1][1]["role"] == "tenant_admin"
   and "anna" in TA[-1][1]["who"], TA)
real_run, real_which = a.subprocess.run, a.shutil.which
a.shutil.which = lambda x: "/usr/bin/" + x
a.subprocess.run = lambda argv, *x, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")
a.load_registry = lambda: {"instances": {"vuebung-wiki": {"tenant": "t-v"}}}
a.deployment_in_flight = lambda *x: False
a.audit_fleet = lambda rec: None
try:
    OCMD = {"id": "c-20261205-0000aaaa", "verb": "instance.restart", "role": "tenant_admin",
            "by": "anna (tenant_admin kunde, hub h)", "args": {"instance": "vuebung-wiki"},
            "scope": "tenant:vuebung"}
    a._fleet_cmd_instance({"instance": "vuebung-wiki"}, OCMD, NOW)
    job = json.load(open(os.path.join(a.FLEET_CMD_RUNS, OCMD["id"] + ".job"), encoding="utf-8"))
    ok("Auftragsdatei trägt die Rolle", job.get("role") == "tenant_admin", job)
    DONE = []
    a.restart_instance = lambda name, inst, **k: DONE.append(k) or "restarted"
    a.fleet_command_run(OCMD["id"])
    ok("die Unit handelt in der Rolle des Besitzers (Protokoll sagt tenant_admin)",
       DONE and DONE[0]["role"] == "tenant_admin" and "anna" in DONE[0]["who"], DONE)
finally:
    a.subprocess.run, a.shutil.which = real_run, real_which

print("\n=== D: die Zentrale ===")
TENANTS = {"t-k": {"label": "kunde"}, "t-x": {"label": "fremd"}}
a.load_tenants = lambda: TENANTS
a._write_json_private(a.FLEET_CMD_KEYS, {NODE: {"secret": SECRET, "added": "x"}})
AUD = []
a.audit_fleet = lambda rec: AUD.append(rec)
ok("verknüpfen: unbekannter Mandant hier abgelehnt",
   "no tenant" in raises(a.fleet_command_link, "nix", NODE, "vuebung", True, "j"))
ok("verknüpfen: Knoten ohne Schlüssel abgelehnt",
   "no command key" in raises(a.fleet_command_link, "kunde", "anderer", "vuebung", True, "j"))
links = a.fleet_command_link("kunde", NODE, "Vuebung", True, "j")
ok("verknüpft (Kürzel klein), im Flottenprotokoll",
   links and links[0]["for"] == "t-k" and links[0]["tenant"] == "vuebung"
   and AUD[-1]["event"] == "command.link", (links, AUD))
a.fleet_command_link("kunde", NODE, "vuebung", True, "j")
ok("zweimal verknüpfen: eine Zeile", len(a.fleet_command_links("t-k")) == 1)
ok("lösen, was nicht verknüpft ist: abgelehnt",
   "not linked" in raises(a.fleet_command_link, "fremd", NODE, "vuebung", False, "j"))

SENT = []
real_send = a.fleet_command_send
a.fleet_command_send = lambda node, verb, ttl, **k: (SENT.append((node, verb, k))
                                                     or ({"id": "c-2"}, "h"))
a.fleet_command_view_write = lambda *x, **k: None
okk, msg = a.fleet_command_job({"op": "service", "args": {"node": NODE, "tenant": "vuebung",
                                                           "verb": "instance.restart",
                                                           "instance": "vuebung-wiki"}},
                               "tenant_admin", "anna", "t-k")
ok("Besitzer sendet über die Verknüpfung: Bereich fest, Rolle über owner_for",
   okk and SENT[-1][2]["scope"] == "tenant:vuebung" and SENT[-1][2]["owner_for"] == "t-k"
   and SENT[-1][2]["args"] == {"instance": "vuebung-wiki"}, (msg, SENT))
n0 = len(SENT)
okk, msg = a.fleet_command_job({"op": "service", "args": {"node": NODE, "tenant": "vuebung",
                                                           "verb": "instance.restart",
                                                           "instance": "x"}},
                               "tenant_admin", "bert", "t-x")
ok("anderer Mandant hier ohne Verknüpfung: nichts gesendet",
   not okk and "nicht verknüpft" in msg and len(SENT) == n0, msg)
okk, msg = a.fleet_command_job({"op": "service", "args": {"node": NODE, "tenant": "other",
                                                           "verb": "instance.restart",
                                                           "instance": "x"}},
                               "tenant_admin", "anna", "t-k")
ok("eigener Mandant, aber anderer Mandant dort: nichts gesendet", not okk and len(SENT) == n0)
okk, msg = a.fleet_command_job({"op": "service", "args": {"node": NODE, "tenant": "vuebung",
                                                           "verb": "reboot.cancel"}},
                               "tenant_admin", "anna", "t-k")
ok("Knotenverb vom Besitzer: nichts gesendet", not okk and len(SENT) == n0, msg)
okk, msg = a.fleet_command_job({"op": "service", "args": {"node": NODE, "tenant": "vuebung",
                                                           "verb": "backup.tenant"}},
                               "tenant_admin", "anna", "t-k")
ok("Mandant sichern: Kürzel aus der Verknüpfung", okk and SENT[-1][2]["args"] == {"tenant": "vuebung"},
   SENT[-1])
for op in ("send", "link", "tenant-accept"):
    okk, msg = a.fleet_command_job({"op": op, "args": {"node": NODE, "verb": "ping", "for": "kunde",
                                                       "tenant": "vuebung"}},
                                   "tenant_admin", "anna", "t-k")
    ok(f"Besitzer darf nicht „{op}“", not okk and "Server-Admins" in msg, msg)
a.fleet_command_send = real_send

# the real sender: who, role, for -- without a broker
a.fleet_node_name = lambda: "h"
a._fleet_cmd_entry = lambda node: "h"
a._read_platform_env = lambda k: "key"
a.container_ip = lambda *x: "10.0.0.2"
PUB = []


class Cl:
    def __init__(self, *x, **k):
        pass

    def connect(self, key):
        pass

    def publish(self, topic, payload, retain=False):
        PUB.append(json.loads(payload.decode("utf-8")))

    def close(self):
        pass


a.metrics_sender.Client = Cl
a.ACTING_FOR = "anna"
TA.clear()
cmd, _e = a.fleet_command_send(NODE, "instance.wake", 900, NOW, args={"instance": "vuebung-wiki"},
                               scope="tenant:vuebung", owner_for="t-k")
ok("gesendet: role tenant_admin, Absender nennt den Mandanten hier",
   PUB[-1]["role"] == "tenant_admin" and PUB[-1]["by"] == "anna (tenant_admin kunde, hub h)", PUB[-1])
sent = a._read_json_file(a.FLEET_CMD_SENT)[-1]
ok("Liste der Zentrale: für welchen Mandanten", sent.get("for") == "t-k" and "sig" not in sent, sent)
ok("Protokoll des eigenen Mandanten auf der Zentrale", TA and TA[-1][0][:2] == ("fleet.command", "t-k")
   and TA[-1][1]["role"] == "tenant_admin", TA)
cmd, _e = a.fleet_command_send(NODE, "ping", 900, NOW)
ok("Server-Admin: weiter ohne role", "role" not in PUB[-1] and "server_admin" in PUB[-1]["by"])
a.ACTING_FOR = None
rows = a.fleet_command_rows()
ok("Zeilen tragen for und role", rows[-2].get("for") == "t-k" and rows[-2].get("role") == "tenant_admin",
   rows[-2])

FLEET_PY = os.path.join(HERE, "..", "platform", "services", "twin", "fleet.py")
ftree = ast.parse(io.open(FLEET_PY, encoding="utf-8").read())
fns = {"state": {"nodes": {}}}
exec(compile(ast.Module(body=[n for n in ftree.body if isinstance(n, ast.FunctionDef)
                              and n.name == "_alive"], type_ignores=[]), FLEET_PY, "exec"), fns)
fns["_alive"]("oaap-test", "oaap-test", "", {"t": "x", "seq": 1, "commands": ["ping"],
                                              "command_tenants": {"vuebung": ["instance.restart"]}},
              NOW)
ok("Flottendienst der Zentrale behält command_tenants (Befund der Messung)",
   fns["state"]["nodes"]["oaap-test"]["alive"].get("command_tenants")
   == {"vuebung": ["instance.restart"]}, fns["state"])

print("\n=== E: die Seite ===")
APP_PY = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
src = io.open(APP_PY, encoding="utf-8").read()
tree = ast.parse(src)


def const(name):
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, "id", "") == name for t in n.targets))
    return eval(compile(ast.Expression(node.value), APP_PY, "eval"), {})


fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_cmd_service_view")
ns = {"CMD_TENANT_VERBS": const("CMD_TENANT_VERBS")}
exec(compile(ast.Module(body=[fn], type_ignores=[]), APP_PY, "exec"), ns)
VIEW = {"hub": {"nodes": [{"name": NODE, "accepts": ["ping", "instance.restart", "instance.wake"],
                           "tenants": {"vuebung": ["instance.restart", "instance.standby"],
                                       "other": ["instance.wake"]}}],
                "links": [{"for": "t-k", "node": NODE, "tenant": "vuebung"},
                          {"for": "t-x", "node": NODE, "tenant": "other"}],
                "rows": [{"for": "t-k", "id": "c-a", "verb": "instance.restart"},
                         {"for": "t-x", "id": "c-b", "verb": "instance.wake"},
                         {"id": "c-c", "verb": "ping"}]}}
sv = ns["_cmd_service_view"](VIEW, "t-k")
ok("Karte: nur die eigene Verknüpfung", [(x["node"], x["tenant"]) for x in sv["links"]]
   == [(NODE, "vuebung")], sv)
ok("Karte: nur, was dort frei UND angenommen ist", sv["links"][0]["verbs"] == ["instance.restart"], sv)
ok("Karte: nur die eigenen Zeilen", [r["id"] for r in sv["rows"]] == ["c-a"], sv)
ok("ohne Verknüpfung: keine Karte", ns["_cmd_service_view"](VIEW, "t-z") is None
   and ns["_cmd_service_view"](VIEW, "") is None)
TEXT = const("CMD_VERB_TEXT")
base = {"cmd_text": TEXT, "cmd_help": const("CMD_VERB_HELP"), "cmd_state": const("CMD_STATE_TEXT"),
        "cmd_verbs": list(TEXT), "cmd_tenant_verbs": list(const("CMD_TENANT_VERBS"))}
html = Environment(autoescape=True).from_string(const("FLEET_SVC_BODY")).render(svc=sv, **base)
ok("Karte „Service“: Instanzbefehl mit op service, kein Haken, kein Feld scope",
   "Service auf anderen Knoten" in html and 'value="service"' in html and "scope" not in html
   and "Instanz neu starten" in html and "Instanz aufwecken" not in html, html[:1200])
sv["links"][0]["verbs"] = []
html = Environment(autoescape=True).from_string(const("FLEET_SVC_BODY")).render(svc=sv, **base)
ok("nichts frei: ein Satz statt eines Formulars", "noch nichts freigegeben" in html
   and "<form" not in html)
cv = {"me": "h", "node": {"on": True, "since": "x", "accept": ["instance.restart"],
                          "tenants": {"vuebung": ["instance.restart", "backup.tenant"]}, "log": []},
      "hub": {"nodes": VIEW["hub"]["nodes"], "rows": [],
              "links": [{"for": "t-k", "for_label": "kunde", "node": NODE, "tenant": "vuebung"}]}}
html = Environment(autoescape=True).from_string(const("FLEET_CMD_BODY")).render(
    is_server_admin=True, cv=cv, cmd_hub_tenants=["kunde"], **base)
ok("Server-Admin: Verknüpfung mit „dort frei“ und lösen", "Mandanten-Besitzer auf dieser Zentrale" in html
   and 'value="unlink"' in html and "Instanz schlafen legen" in html, html[-3000:])
ok("Server-Admin am Knoten: Freigaben, Warnung wenn oben nicht angenommen",
   "Für Mandanten-Besitzer freigegeben" in html and "(oben nicht angenommen)" in html
   and 'value="tenant-accept"' in html)
ok("Route: Besitzer nur op service, Bereich nicht aus dem Formular",
   'role == "tenant_admin" and op == "service"' in src
   and 'request.form.get("scoped")' in src.split("def fleet_command_act")[1].split("if op == \"send\"")[1])
ok("Seite ruft den Kontext mit Rolle und Mandant", "**_cmd_page_ctx(role, mine)" in src)

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
