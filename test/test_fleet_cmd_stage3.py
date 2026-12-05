#!/usr/bin/env python3
"""Kommandos Stufe 3: Mandanten- und Instanzverben mit Geltungsbereich
(RFC-0089 §2.3, §2.7 Vorstufe).

A  die Regeln: neue Verben, "node" oder "tenant:<kürzel>", ein Knotenverb
   nie im Bereich eines Mandanten, backup.tenant nur für den eigenen;
   der Bereich ist mitsigniert;
B  der Sender fragt den Wirt nach dem Bereich: außerhalb = abgelehnt, die
   Aktion läuft nicht;
C  der Wirt: Instanz eines fremden Mandanten und unbekannte Instanz sagen
   denselben Satz;
D  backup.tenant: nur mit eigenem Archiv, dieselbe Unit wie der Timer,
   Ergebnis aus dem Datensatz des Mandanten, im Protokoll des Mandanten;
E  Instanzverben: eigene Unit, „angenommen“, Ergebnis aus der Datei der
   Unit; Aufwecken ohne Antwort = fehlgeschlagen; Unit ohne Ergebnis;
F  Befehlszeile und Karte: Angaben, Bereich, Formular, Liste.

Braucht kein Docker und keinen Knoten. Aufruf: python3 test/test_fleet_cmd_stage3.py
"""
import ast
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-cmd3-test-")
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

print("=== A: Regeln ===")
ok("alle neun Verben gebaut", set(fc.BUILT) == set(fc.VERBS) and len(fc.VERBS) == 9)
c = fc.make(NODE, "instance.restart", {"instance": "vuebung-wiki"}, "j", SECRET, NOW,
            scope="tenant:vuebung")
ok("make: Instanzverb im Bereich eines Mandanten", c["scope"] == "tenant:vuebung"
   and c["args"] == {"instance": "vuebung-wiki"})
ok("make: Knotenverb im Bereich eines Mandanten abgelehnt",
   "ganzen Knoten" in raises(fc.make, NODE, "backup.run", {}, "j", SECRET, NOW, scope="tenant:x"))
ok("make: backup.tenant für einen anderen Mandanten abgelehnt",
   "außerhalb" in raises(fc.make, NODE, "backup.tenant", {"tenant": "a"}, "j", SECRET, NOW,
                         scope="tenant:b"))
ok("make: Bereich in falscher Form abgelehnt",
   "Geltungsbereich" in raises(fc.make, NODE, "instance.wake", {"instance": "x"}, "j", SECRET,
                               NOW, scope="tenant:A B"))
ok("make: Kürzel und Instanzname geprüft",
   "Kürzel" in raises(fc.make, NODE, "backup.tenant", {"tenant": "../x"}, "j", SECRET, NOW)
   and "Instanz" in raises(fc.make, NODE, "instance.wake", {"instance": "a b"}, "j", SECRET, NOW))
TOPIC = fc.cmd_topic("hub", NODE, c["id"])
ACC = list(fc.VERBS)
ok("judge: angenommen", fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, ACC) == ("accepted", ""))
forged = dict(c, scope="node")
ok("der Bereich ist mitsigniert (weiter machen bricht die Signatur)",
   fc.judge(forged, TOPIC, NODE, SECRET, NOW, {}, ACC)[1] == "Signatur stimmt nicht")
bad = dict(c, verb="reboot.cancel", args={"reason": ""}, scope="tenant:vuebung")
bad["sig"] = fc.signature(bad, SECRET)
ok("judge: signiertes Knotenverb mit Mandantenbereich abgelehnt (Knoten traut der Zentrale nicht)",
   fc.judge(bad, TOPIC, NODE, SECRET, NOW, {}, ACC)[0] == "refused")
bt = dict(c, verb="backup.tenant", args={"tenant": "other"})
bt["sig"] = fc.signature(bt, SECRET)
ok("judge: backup.tenant außerhalb des Bereichs abgelehnt",
   fc.judge(bt, TOPIC, NODE, SECRET, NOW, {}, ACC) == ("refused", "Mandant außerhalb des Geltungsbereichs"))
ok("judge: Verb nicht angenommen (Voreinstellung)",
   fc.judge(c, TOPIC, NODE, SECRET, NOW, {}, list(fc.DEFAULT_ACCEPT))[0] == "refused")
ok("scope_tenant", fc.scope_tenant("tenant:abc") == "abc" and fc.scope_tenant("node") == "")

print("\n=== B: der Sender fragt den Wirt ===")


class FakeClient:
    def __init__(self):
        self.published = []

    def publish(self, topic_name, payload, retain=True):
        self.published.append((topic_name, json.loads(payload.decode("utf-8"))))


CFG_DIR = os.path.join(DATA, "sender")
os.makedirs(CFG_DIR, exist_ok=True)
CFG = {"node": NODE, "root": "oaap-node"}
HAVE = {"secret": SECRET, "accept": ACC}
RAN = []
ACTS = {"instance.restart": lambda args, cmd, now: RAN.append(cmd["id"]) or ("ok", None),
        "scope": lambda cmd: "Instanz außerhalb des Geltungsbereichs"}
cl = FakeClient()
n = ms.handle_commands(cl, CFG, CFG_DIR, HAVE, [(TOPIC, json.dumps(c).encode())], NOW, "0.1",
                       actions=ACTS)
ok("außerhalb des Bereichs: abgelehnt mit dem Satz des Wirts, die Aktion läuft nicht",
   n == 1 and cl.published[0][1]["state"] == "refused"
   and "außerhalb" in cl.published[0][1]["text"] and not RAN, cl.published)
log = ms.command_log(CFG_DIR, 1)[-1]
ok("im Protokoll des Knotens als abgelehnt", log["verdict"] == "refused" and log["answer"] == "refused", log)
c2 = fc.make(NODE, "instance.restart", {"instance": "vuebung-wiki"}, "j", SECRET, NOW,
             scope="tenant:vuebung")
ACTS["scope"] = lambda cmd: ""
cl = FakeClient()
ms.handle_commands(cl, CFG, CFG_DIR, HAVE, [(fc.cmd_topic("hub", NODE, c2["id"]),
                                             json.dumps(c2).encode())], NOW, "0.1", actions=ACTS)
ok("im Bereich: ausgeführt, erledigt", RAN == [c2["id"]] and cl.published[0][1]["state"] == "done",
   cl.published)


def boom(cmd):
    raise OSError("registry kaputt")


ACTS["scope"] = boom
c3 = fc.make(NODE, "instance.restart", {"instance": "x"}, "j", SECRET, NOW, scope="tenant:v")
cl = FakeClient()
ms.handle_commands(cl, CFG, CFG_DIR, HAVE, [(fc.cmd_topic("hub", NODE, c3["id"]),
                                             json.dumps(c3).encode())], NOW, "0.1", actions=ACTS)
ok("Bereich nicht prüfbar: abgelehnt, nie ausgeführt",
   cl.published[0][1]["state"] == "refused" and len(RAN) == 1, cl.published)

print("\n=== C: der Wirt prüft den Bereich ===")
TENANTS = {"t-v": {"label": "vuebung"}, "t-o": {"label": "other"}}
REG = {"instances": {"vuebung-wiki": {"tenant": "t-v"}, "other-shop": {"tenant": "t-o"}}}
a.load_tenants = lambda: TENANTS
a.load_registry = lambda: REG
ok("node-Bereich: nichts zu prüfen", a._fleet_cmd_scope({"scope": "node", "args": {"instance": "other-shop"}}) == "")
ok("eigene Instanz: im Bereich",
   a._fleet_cmd_scope({"scope": "tenant:vuebung", "args": {"instance": "vuebung-wiki"}}) == "")
w1 = a._fleet_cmd_scope({"scope": "tenant:vuebung", "args": {"instance": "other-shop"}})
w2 = a._fleet_cmd_scope({"scope": "tenant:vuebung", "args": {"instance": "gibt-es-nicht"}})
ok("fremde und unbekannte Instanz: derselbe Satz (der Bereich erfährt nichts über andere)",
   w1 == w2 == "Instanz außerhalb des Geltungsbereichs", (w1, w2))
ok("unbekannter Mandant", "gibt es auf diesem Knoten nicht" in
   a._fleet_cmd_scope({"scope": "tenant:nix", "args": {"instance": "x"}}))

print("\n=== D: backup.tenant ===")
AUDIT, TA, SYSTEMCTL = [], [], []
a.audit_fleet = lambda rec: AUDIT.append(rec)
a.audit_tenant = lambda *x, **k: TA.append((x, k))
a._systemctl = lambda *x, **k: (SYSTEMCTL.append(x)
                                or types.SimpleNamespace(returncode=0, stdout="", stderr=""))
CLASS = {"t-v": "node"}
a.tenant_backup_class = lambda tid, *x, **k: CLASS.get(tid, "node")
LAST = {}
a.tenant_backup_last = lambda tid: dict(LAST.get(tid) or {})
CMD = {"id": "c-20261205-0000abcd", "verb": "backup.tenant", "by": "joerg (server_admin, hub oaapi01)",
       "args": {"tenant": "vuebung"}}
ok("Klasse node: fehlgeschlagen, verweist auf die Knotensicherung",
   "backup.run" in raises(a._fleet_cmd_backup_tenant, {"tenant": "vuebung"}, CMD, NOW) and not SYSTEMCTL)
ok("unbekannter Mandant: fehlgeschlagen",
   "nicht" in raises(a._fleet_cmd_backup_tenant, {"tenant": "nix"}, CMD, NOW))
CLASS["t-v"] = "own"
LAST["t-v"] = {"state": "ok", "started": "2026-12-05T02:00:00+00:00"}
res = a._fleet_cmd_backup_tenant({"tenant": "vuebung"}, CMD, NOW)
ok("eigenes Archiv: die Unit des Timers, ohne zu warten",
   SYSTEMCTL == [("start", "--no-block", "oaap-tenant-backup@t-v.service")], SYSTEMCTL)
ok("später (Later), vier Stunden", isinstance(res, ms.Later) and res.within == 4 * 3600
   and res.wait["kind"] == "tenant-backup" and res.wait["tid"] == "t-v", vars(res))
ok("im Protokoll des Mandanten, mit Person und Kommando",
   TA and TA[-1][0][:2] == ("fleet.command", "t-v") and TA[-1][1]["who"] == CMD["by"]
   and CMD["id"] in TA[-1][1]["detail"], TA)
ok("die Sicherung von heute Nacht ist NICHT das Ergebnis",
   a._fleet_cmd_follow("backup.tenant", res.wait, NOW) is None)
started = a._iso_now()
LAST["t-v"] = {"state": "running", "started": started}
ok("läuft: kein Ergebnis", a._fleet_cmd_follow("backup.tenant", res.wait, NOW) is None)
LAST["t-v"] = {"state": "ok", "started": started, "bytes": 420_000_000, "total_seconds": 31}
r = a._fleet_cmd_follow("backup.tenant", res.wait, NOW)
ok("fertig: erledigt mit Größe und Dauer", r and r[0] == "done" and "0.42 GB" in r[1]
   and "31 s" in r[1], r)
LAST["t-v"] = {"state": "failed", "started": started, "message": "kein Platz"}
r = a._fleet_cmd_follow("backup.tenant", res.wait, NOW)
ok("fehlgeschlagen: mit dem Grund", r and r[0] == "failed" and "kein Platz" in r[1], r)
SYSTEMCTL.clear()
LAST["t-v"] = {"state": "running", "started": started}
res = a._fleet_cmd_backup_tenant({"tenant": "vuebung"}, CMD, NOW)
ok("läuft schon: kein zweiter Start", not SYSTEMCTL and "läuft schon" in res.text, SYSTEMCTL)

print("\n=== E: Instanzverben ===")
RUNS = []
real_run, real_which, real_popen = a.subprocess.run, a.shutil.which, a.subprocess.Popen
a.shutil.which = lambda x: "/usr/bin/" + x
UNIT_ACTIVE = {"v": "active"}


def fake_run(argv, *x, **k):
    RUNS.append(argv)
    if argv[:2] == ["systemctl", "is-active"]:
        return types.SimpleNamespace(returncode=0, stdout=UNIT_ACTIVE["v"] + "\n", stderr="")
    return types.SimpleNamespace(returncode=0, stdout="", stderr="")


a.subprocess.run = fake_run
INFLIGHT = set()
a.deployment_in_flight = lambda name, *x: name in INFLIGHT
ICMD = {"id": "c-20261205-0000beef", "verb": "instance.restart", "by": "joerg (server_admin, hub oaapi01)",
        "args": {"instance": "vuebung-wiki"}, "scope": "tenant:vuebung"}
try:
    ok("unbekannte Instanz: fehlgeschlagen",
       "nicht" in raises(a._fleet_cmd_instance, {"instance": "nix"}, dict(ICMD), NOW))
    INFLIGHT.add("vuebung-wiki")
    ok("Bereitstellung läuft: fehlgeschlagen, keine Unit",
       "Bereitstellung" in raises(a._fleet_cmd_instance, {"instance": "vuebung-wiki"}, ICMD, NOW)
       and not RUNS)
    INFLIGHT.clear()
    res = a._fleet_cmd_instance({"instance": "vuebung-wiki"}, ICMD, NOW)
    sr = RUNS[-1]
    ok("eigene Unit je Kommando, Läufer = 'fleet command run <id>'",
       sr[0] == "systemd-run" and f"--unit=oaap-fleet-command-{ICMD['id']}" in sr
       and sr[-4:] == ["fleet", "command", "run", ICMD["id"]], sr)
    ok("die Person steht nicht in der Befehlszeile (nur in der Auftragsdatei, 0600)",
       not any(ICMD["by"] in str(x) or "server_admin, hub" in str(x) for x in sr))
    job = json.load(open(os.path.join(a.FLEET_CMD_RUNS, ICMD["id"] + ".job"), encoding="utf-8"))
    ok("Auftragsdatei: Verb, Instanz, Person", job == {"id": ICMD["id"], "verb": "instance.restart",
                                                      "instance": "vuebung-wiki", "by": ICMD["by"],
                                                      "role": "server_admin"}, job)
    ok("später (Later), Frist 30 Minuten", isinstance(res, ms.Later) and res.within == 1800
       and res.wait["kind"] == "unit", vars(res))
    ok("läuft noch: kein Ergebnis", a._fleet_cmd_follow("instance.restart", res.wait, NOW + 5) is None)
    DONE = []
    a.restart_instance = lambda name, inst, **k: DONE.append(k) or "restarted, running since 2026-12-05 10:00 UTC"
    a.fleet_command_run(ICMD["id"])
    ok("der Läufer handelt als server_admin im Namen der Person und des Kommandos",
       DONE and DONE[0]["role"] == "server_admin" and ICMD["by"] in DONE[0]["who"]
       and ICMD["id"] in DONE[0]["who"], DONE)
    r = a._fleet_cmd_follow("instance.restart", res.wait, NOW + 30)
    ok("Ergebnis aus der Datei der Unit: erledigt", r and r[0] == "done" and "vuebung-wiki: restarted" in r[1], r)
    ok("danach aufgeräumt", not os.path.exists(os.path.join(a.FLEET_CMD_RUNS, ICMD["id"] + ".json"))
       and not os.path.exists(os.path.join(a.FLEET_CMD_RUNS, ICMD["id"] + ".job")))

    WCMD = dict(ICMD, id="c-20261205-0000cafe", verb="instance.wake")
    res = a._fleet_cmd_instance({"instance": "vuebung-wiki"}, WCMD, NOW)
    a.wake_instance = lambda name, inst, **k: "was started but did not answer within 180 s — see its logs"
    TA.clear()
    a.fleet_command_run(WCMD["id"])
    r = a._fleet_cmd_follow("instance.wake", res.wait, NOW + 200)
    ok("Aufwecken ohne Antwort der App: fehlgeschlagen", r and r[0] == "failed", r)
    ok("… und als abgelehnt im Protokoll des Mandanten", TA and TA[-1][0][:2] == ("instance.wake", "t-v")
       and TA[-1][1]["result"] == "denied", TA)

    SCMD = dict(ICMD, id="c-20261205-0000d00d", verb="instance.standby")
    res = a._fleet_cmd_instance({"instance": "vuebung-wiki"}, SCMD, NOW)

    def refused(name, inst, **k):
        raise a.DiagnoseRefused("this instance is being woken just now")
    a.standby_instance = refused
    a.fleet_command_run(SCMD["id"])
    r = a._fleet_cmd_follow("instance.standby", res.wait, NOW + 10)
    ok("verweigert: fehlgeschlagen mit dem Satz der Funktion", r and r[0] == "failed"
       and "being woken" in r[1], r)

    XCMD = dict(ICMD, id="c-20261205-0000f00d")
    res = a._fleet_cmd_instance({"instance": "vuebung-wiki"}, XCMD, NOW)
    UNIT_ACTIVE["v"] = "inactive"
    ok("Unit weg, kurz nach dem Start: noch warten", a._fleet_cmd_follow("x", res.wait, NOW + 30) is None)
    r = a._fleet_cmd_follow("x", res.wait, NOW + 120)
    ok("Unit weg ohne Ergebnis: fehlgeschlagen statt eine halbe Stunde warten",
       r and r[0] == "failed" and "ohne Ergebnis" in r[1], r)
    acts = a.fleet_cmd_actions()
    ok("der Sender bekommt alle Verben und die Bereichsprüfung",
       all(v in acts for v in fc.TENANT_VERBS) and acts["scope"] is a._fleet_cmd_scope)
finally:
    a.subprocess.run, a.shutil.which = real_run, real_which

print("\n=== F: Befehlszeile und Karte ===")
ok("backup.tenant: Kürzel klein", a.fleet_command_args("backup.tenant", tenant=" VUEBUNG ")
   == {"tenant": "vuebung"})
ok("Instanzverb: nur die Instanz", a.fleet_command_args("instance.wake", instance="x")
   == {"instance": "x"})
ok("--tenant an einem Instanzverb: abgelehnt",
   "takes no --tenant" in raises(a.fleet_command_args, "instance.wake", tenant="v", instance="x"))
SENT = []
a.fleet_command_send = lambda node, verb, ttl, **k: (SENT.append((node, verb, k))
                                                     or ({"id": "c-1"}, "oaapi01"))
a.fleet_node_name = lambda: "oaapi01"
a.fleet_command_view_write = lambda *x, **k: None
okk, msg = a.fleet_command_job({"op": "send", "args": {"node": NODE, "verb": "instance.restart",
                                                        "instance": "vuebung-wiki",
                                                        "scope": "vuebung"}}, "server_admin", "j")
ok("Karte: Bereich wird tenant:<kürzel>", okk and SENT[-1][2]["scope"] == "tenant:vuebung"
   and SENT[-1][2]["args"] == {"instance": "vuebung-wiki"}, (msg, SENT))
okk, msg = a.fleet_command_job({"op": "send", "args": {"node": NODE, "verb": "backup.tenant",
                                                        "tenant": "vuebung"}}, "server_admin", "j")
ok("Karte: ohne Haken Bereich node", okk and SENT[-1][2]["scope"] == "node", SENT[-1])

APP_PY = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
src = io.open(APP_PY, encoding="utf-8").read()
tree = ast.parse(src)


def const(name):
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, "id", "") == name for t in n.targets))
    return eval(compile(ast.Expression(node.value), APP_PY, "eval"), {})


TEXT = const("CMD_VERB_TEXT")
ok("die Seite kennt jedes Verb der Liste", set(TEXT) == set(fc.VERBS)
   and set(const("CMD_VERB_HELP")) == set(fc.VERBS))
ok("Seite und Regeln nennen dieselben Mandantenverben", tuple(const("CMD_TENANT_VERBS")) == fc.TENANT_VERBS)
BODY = Environment(autoescape=True).from_string(const("FLEET_CMD_BODY"))
view = {"me": "oaapi01", "node": {"on": False},
        "hub": {"nodes": [{"name": NODE, "via": "oaapi01", "seen": "x", "accepts": list(fc.VERBS)}],
                "rows": [{"issued": "t", "node": NODE, "verb": "instance.wake", "state": "accepted",
                          "text": "", "args": {"instance": "vuebung-wiki"},
                          "scope": "tenant:vuebung"}]}}
ctx = {"is_server_admin": True, "cv": view, "cmd_text": TEXT, "cmd_help": const("CMD_VERB_HELP"),
       "cmd_state": const("CMD_STATE_TEXT"), "cmd_verbs": list(TEXT),
       "cmd_tenant_verbs": list(const("CMD_TENANT_VERBS"))}
html = BODY.render(**ctx)
ok("nimmt Mandantenverben an: Formular „Mandant oder Instanz“ mit Haken",
   "Mandant oder Instanz" in html and 'name="scoped"' in html and 'name="instance"' in html, html[:1500])
ok("Liste nennt Ziel und Bereich", "<strong>vuebung-wiki</strong>" in html and "(nur vuebung)" in html)
view["hub"]["nodes"][0]["accepts"] = ["ping"]
html = BODY.render(**ctx)
ok("nimmt keine an: kein Formular", "Mandant oder Instanz" not in html.split("Was dieser Knoten")[0])
ok("Route: „nur innerhalb“ ohne Mandant abgelehnt", "„nur innerhalb“ braucht den Mandanten." in src)
import situation                                               # noqa: E402
ok("Lagebild nennt die Zeile im Mandantenprotokoll", situation.ACTION_WORDS.get("fleet.command"))

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
