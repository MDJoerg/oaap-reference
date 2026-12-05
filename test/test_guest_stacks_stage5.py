#!/usr/bin/env python3
"""Gast-Stacks Stufe 5 (RFC-0122 §9, oaap.apps.stacks §12) -- ohne echten Knoten.

Festgehalten wird:
A. Modus hook: ein Dienst des Stacks und ein Befehl, eine Zeile, nie über
   eine Shell (shlex); fremde Dienste und leere Befehle abgelehnt.
B. Die Auswahl am Wirt: hook braucht Dienst und Befehl, ein festgelegter
   Hook bleibt, wenn keiner neu genannt wird; ein anderer Modus lässt ihn
   fallen. Ins Protokoll des Mandanten.
C. Die Kopie: der Befehl läuft im laufenden Container des Dienstes, seine
   Ausgabe kommt als hook/<dienst>.out (0600) ins Archiv, der Stack wird
   nicht angehalten. Fehlschlag, Zeitablauf, kein Container: keine Datei,
   eine Notiz, Protokoll „failed“; der Fehlertext des Befehls nie.
D. Rücksicherung: die Ausgabe kommt nur mit, wenn der Hook gelang.
E. Private Netze: der Zugang reicht in GENAU ein Netz des Stacks (das des
   Dienstes, sonst das einzige); Schlüssel stack.<projekt>.
F. Der Zaun ohne Gateway im Netz: keine Regel mit leerer Adresse.
G. Port-Weiterleitung in einen Stack: Netz und Container im Datensatz,
   Connect tritt bei und verlässt das Netz erst, wenn keine Weiterleitung
   es mehr braucht; Abgeben eines Stacks schließt seine Zugänge.
H. WireGuard: abgelehnt, solange ein fremder Container im Netz hängt.
I. Chat-Werkzeug gast_stacks: nur lesend; server_admin liest Abbilder und
   Sicherung, tenant_admin Zustand und Freigaben (D13), sonst niemand.
J. Seite und Portal.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-s5-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as a                                             # noqa: E402
import stacks as s                                             # noqa: E402
import lage_door as ld                                         # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


def refused(fn, *x, **k):
    try:
        fn(*x, **k)
    except (s.StackRefused, a.AccessRefused, ld.Refused, ValueError) as e:
        return str(e)
    return ""


portal_src = open(os.path.join(HERE, "..", "platform", "services", "portal", "app.py"),
                  encoding="utf-8").read()


def C(name, project, svc, running=True, nets=None, vols=()):
    return {"Name": "/" + name, "Image": "sha256:" + svc,
            "Config": {"Image": f"{svc}:1", "Labels": {
                s.PROJECT_LABEL: project, s.SERVICE_LABEL: svc}},
            "State": {"Status": "running" if running else "exited", "Running": running},
            "NetworkSettings": {"Networks": {n: {} for n in
                                             (nets or [f"{project}_default"])}},
            "HostConfig": {"PortBindings": {}},
            "Mounts": [{"Type": "volume", "Name": v} for v in vols]}


CONTS = [C("gast-db-1", "gast", "db", vols=["gast_db"]),
         C("gast-web-1", "gast", "web", nets=["gast_default", "gast_front"]),
         C("gast-job-1", "gast", "job", running=False)]
FOUND, _ = s.discover(CONTS)
FS = FOUND["gast"]

print("=== A. Modus hook prüfen ===")
h = s.check_hook(FS, "db", "pg_dump -U app 'meine db'")
ok("Dienst und Befehl, geteilt wie von einer Shell, aber ohne Shell",
   h == {"service": "db", "command": ["pg_dump", "-U", "app", "meine db"],
         "text": "pg_dump -U app 'meine db'"}, h)
ok("Dienst fehlt", "--hook-service" in refused(s.check_hook, FS, "", "pg_dump"))
ok("fremder Dienst", "gehört nicht" in refused(s.check_hook, FS, "bauer", "pg_dump"))
ok("leerer Befehl", "--hook" in refused(s.check_hook, FS, "db", "  "))
ok("zwei Zeilen", "eine Zeile" in refused(s.check_hook, FS, "db", "pg_dump\nrm -rf /"))
ok("zu lang", "eine Zeile" in refused(s.check_hook, FS, "db", "x" * (s.HOOK_CMD_MAX + 1)))
ok("offenes Anführungszeichen", "nicht lesbar" in refused(s.check_hook, FS, "db", "echo 'x"))
ok("Stack nicht da", "nicht da" in refused(s.check_hook, None, "db", "pg_dump"))
ok("hook ist ein Modus, ein ausgedachter nicht",
   s.check_backup_set(FS, [], [], "hook")[2] == "hook"
   and "Modus" in refused(s.check_backup_set, FS, [], [], "dump"))

print("\n=== B. Die Auswahl am Wirt ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_profiles(["stacks", "remote-access"])
a.save_tenants({"t-k": {"label": "kunde"}})
a.save_registry({"instances": {}})
a.docker_inspect_all = lambda: CONTS
TA = []
a.audit_tenant = lambda *x, **k: TA.append((x, k))
a.write_stacks_view = lambda: None
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast",
                        "adapter": "docker", "exposures": []}})
ok("hook ohne Befehl abgelehnt",
   "--hook" in refused(a.stack_backup_set, "gast", ["gast_db"], [], "hook",
                       hook_service="db"))
b = a.stack_backup_set("gast", ["gast_db"], [], "hook", who="anna", hook_service="db",
                       hook_command="pg_dump -U app app")
ok("hook festgelegt, Volume dabei", b["mode"] == "hook" and b["volumes"] == ["gast_db"]
   and b["hook"]["command"] == ["pg_dump", "-U", "app", "app"], b)
ok("... ins Protokoll des Mandanten, mit dem Befehl",
   TA[-1][0][:2] == ("stack.backup-set", "t-k")
   and "hook in db: pg_dump -U app app" in TA[-1][1].get("detail", ""), TA[-1:])
b = a.stack_backup_set("gast", None, None, "hook", who="anna")
ok("ohne neue Angabe bleibt der Hook", b.get("hook", {}).get("service") == "db"
   and b["hook"]["command"] == ["pg_dump", "-U", "app", "app"], b)
b = a.stack_backup_set("gast", None, None, "hook", who="anna",
                       hook_command="sh -c 'pg_dumpall | gzip'")
ok("nur der Befehl neu: der Dienst bleibt", b["hook"]["service"] == "db"
   and b["hook"]["command"] == ["sh", "-c", "pg_dumpall | gzip"], b)
ok("tenant_admin darf keinen Hook festlegen (§10.2)",
   "server_admin" in refused(a.stack_backup_set, "gast", None, None, "hook",
                             role="tenant_admin", hook_service="db", hook_command="id"))
b = a.stack_backup_set("gast", None, None, "stop", who="anna")
ok("Modus stop lässt den Hook fallen", "hook" not in b, b)
a.stack_backup_set("gast", ["gast_db"], [], "hook", who="anna", hook_service="db",
                   hook_command="pg_dump -U app app")

print("\n=== C. Die Kopie ===")
a._volume_mountpoint = lambda v: "/var/lib/docker/volumes/gast_db/_data"
a._image_digest = lambda i: ""
a._du_bytes = lambda p: 1000
a.load_portainer = lambda: {}
RUNS = []
EXEC = {"code": 0, "out": b"-- PostgreSQL dump\nCREATE TABLE t();\n", "timeout": False}
_real_run = subprocess.run


def fake_run(cmd, *x, **k):
    RUNS.append(list(cmd))
    if cmd[:2] == ["docker", "exec"]:
        if EXEC["timeout"]:
            raise subprocess.TimeoutExpired(cmd, k.get("timeout"))
        k["stdout"].write(EXEC["out"])
        return subprocess.CompletedProcess(cmd, EXEC["code"], None,
                                           b"FATAL: password=geheim-4711")
    if cmd[:1] == ["docker"]:
        return subprocess.CompletedProcess(cmd, 1, "", "")
    return _real_run(cmd, *x, **k)


a.subprocess.run = fake_run
stage = tempfile.mkdtemp(prefix="stage-")
sc = a.StackCopy(stage, ["t-k"])
e = sc.entries["gast"]
hk = e.get("hook") or {}
ex = [r for r in RUNS if r[:2] == ["docker", "exec"]]
ok("der Befehl im laufenden Container des Dienstes, ohne Shell",
   ex == [["docker", "exec", "-i", "gast-db-1", "pg_dump", "-U", "app", "app"]], ex)
hp = os.path.join(stage, s.archive_dir("t-k", "gast"), "hook", "db.out")
ok("die Ausgabe liegt als hook/db.out im Archiv",
   os.path.isfile(hp) and open(hp, "rb").read() == EXEC["out"]
   and hk.get("ok") is True and hk.get("file") == "hook/db.out"
   and hk.get("bytes") == len(EXEC["out"]), hk)
if os.name != "nt":
    ok("... nur für root lesbar (0600)", (os.stat(hp).st_mode & 0o777) == 0o600)
ok("der Stack wird nicht angehalten (keine Reihenfolge für stop)", sc.order == {}, sc.order)
ok("Protokoll stack.hook mit Befehl und Zeit", any(
    x[0][:2] == ("stack.hook", "t-k") and x[1].get("result") == "ok"
    and "pg_dump -U app app in gast-db-1" in x[1].get("detail", "") for x in TA), TA[-2:])
ok("im Manifest: hook gelungen", sc.manifest()["gast"].get("hook") is True, sc.manifest())
with open(os.path.join(stage, s.archive_dir("t-k", "gast"), "stack.json"),
          encoding="utf-8") as f:
    ok("stack.json nennt den Hook", json.load(f).get("hook", {}).get("ok") is True)

EXEC.update(code=1)
TA.clear()
stage2 = tempfile.mkdtemp(prefix="stage-")
sc2 = a.StackCopy(stage2, ["t-k"])
hk2 = sc2.entries["gast"]["hook"]
ok("Fehlschlag: keine halbe Datei, eine Notiz, Exit-Code genannt",
   not os.path.exists(os.path.join(stage2, s.archive_dir("t-k", "gast"), "hook", "db.out"))
   and hk2["ok"] is False and hk2["why"] == "Exit-Code 1"
   and any("hook NOT in this archive" in n for n in sc2.notes), (hk2, sc2.notes))
ok("... der Fehlertext des Befehls nirgends (kann Geheimnisse tragen)",
   "geheim-4711" not in json.dumps([hk2, sc2.notes, [x[1] for x in TA]]))
ok("... Protokoll failed", any(x[0][0] == "stack.hook" and x[1].get("result") == "failed"
                               for x in TA), TA)
EXEC.update(code=0, timeout=True)
sc3 = a.StackCopy(tempfile.mkdtemp(prefix="stage-"), ["t-k"])
ok("Zeitablauf: abgebrochen genannt", "abgebrochen" in sc3.entries["gast"]["hook"]["why"],
   sc3.entries["gast"]["hook"])
EXEC.update(timeout=False)
a.docker_inspect_all = lambda: [C("gast-db-1", "gast", "db", running=False, vols=["gast_db"])]
RUNS.clear()
sc4 = a.StackCopy(tempfile.mkdtemp(prefix="stage-"), ["t-k"])
ok("kein laufender Container: nichts ausgeführt, gesagt",
   not [r for r in RUNS if r[:2] == ["docker", "exec"]]
   and "kein laufender Container" in sc4.entries["gast"]["hook"]["why"])
a.docker_inspect_all = lambda: CONTS
a.subprocess.run = _real_run

print("\n=== D. Rücksicherung ===")
ENTRY = {"project": "gast", "tenant": "t-k", "volumes": {}, "paths": {},
         "definition": {"source": None, "files": []},
         "hook": {"service": "db", "command": ["pg_dump"], "ok": True, "bytes": 9,
                  "file": "hook/db.out"}}
a.stack_archive_entry = lambda arch, project: ENTRY
a._archive_bytes = lambda arch, rel: (1, 9)
a._stack_containers = lambda project, containers=None: []
arch = os.path.join(DATA, "x.tar.gz")
open(arch, "w").close()
plan = a.stack_restore_plan("gast", arch)
ok("gelungener Hook kommt mit", plan["hook"].get("file") == "hook/db.out", plan["hook"])
ENTRY["hook"] = {"service": "db", "command": ["pg_dump"], "ok": False}
ok("misslungener nicht", a.stack_restore_plan("gast", arch)["hook"] == {})

print("\n=== E. Private Netze: welches Netz ===")
ok("Schlüssel stack.<projekt>, Instanzen haben keinen Punkt",
   s.access_key("gast") == "stack.gast" and s.access_project("stack.gast") == "gast"
   and s.access_project("gast") == "" and s.access_project("stack.Böse/..") == "")
ok("mit Dienst: dessen eigenes Netz", s.access_network(FS, "db") == "gast_default")
ok("ohne Dienst bei mehreren Netzen: abgelehnt, mit den Namen",
   "gast_default, gast_front" in refused(s.access_network, FS, ""))
one, _ = s.discover([C("solo-db-1", "solo", "db")])
ok("ohne Dienst beim einzigen Netz: dieses", s.access_network(one["solo"]) == "solo_default")
bridged, _ = s.discover([C("br-db-1", "br", "db", nets=["bridge"])])
ok("Dockers gemeinsames Netz nie", "kein eigenes Netz" in refused(s.access_network,
                                                                  bridged["br"]))
ok("fremder Dienst abgelehnt", "gehört nicht" in refused(s.access_network, FS, "x"))
ok("fremde Mitglieder: nicht Stack, nicht Gateway/Connect",
   s.foreign_members(["gast-db-1", "oaap-gateway-1", "npm-app-1"], ["gast-db-1"],
                     ["oaap-gateway-1"]) == ["npm-app-1"])

print("\n=== F. Der Zaun ohne Gateway ===")
r3 = a._wg_fence_rules("10.200.0.2", "172.30.0.0/16", "172.30.0.5")
r2 = a._wg_fence_rules("10.200.0.2", "172.30.0.0/16", "")
ok("mit Gateway: drei Regeln, die erste schließt es aus",
   len(r3) == 3 and r3[0][3] == "172.30.0.5/32")
ok("ohne Gateway: zwei, keine mit leerer Adresse", len(r2) == 2
   and not any("/32" == x for rule in r2 for x in rule), r2)

print("\n=== G. Port-Weiterleitung in einen Stack ===")
a.found_stacks = lambda: (FOUND, [])
a.container_ip = lambda c, net: ""
JOINS, LEAVES = [], []
a.connect_join_network = lambda net: JOINS.append(net) or True
a.connect_leave_network = lambda net: LEAVES.append(net)
TA.clear()
rec = a.access_open("stack.gast", "forward", "lars", hours=8,
                    target={"service": "db", "port": "5432"}, who="anna", role="root")
t_ = rec["target"]
ok("Datensatz: Container, Port und Netz des Stacks, Mandant des Stacks",
   t_ == {"service": "db", "port": 5432, "container": "gast-db-1", "net": "gast_default"}
   and rec["tenant"] == "t-k" and rec["instance"] == "stack.gast", rec)
ok("Connect tritt dem Netz des Stacks bei", JOINS == ["gast_default"], JOINS)
ok("Protokoll access.opened beim Mandanten", any(
    x[0][:2] == ("access.opened", "t-k") for x in TA), TA)
rec2 = a.access_open("stack.gast", "forward", "lars", hours=1,
                     target={"service": "db", "port": "5432"}, who="anna", role="root")
a.access_close(rec["id"], who="anna")
ok("Connect bleibt, solange eine zweite Weiterleitung das Netz braucht", LEAVES == [], LEAVES)
a.access_close(rec2["id"], who="anna")
ok("... und geht mit der letzten", LEAVES == ["gast_default"], LEAVES)
ok("ohne Port abgelehnt", "port" in refused(a.access_open, "stack.gast", "forward", "lars",
                                           target={"service": "db"}))
ok("nicht übernommener Stack abgelehnt",
   "not adopted" in refused(a.access_open, "stack.bauer", "forward", "lars",
                            target={"service": "db", "port": 1}))
a.save_profiles(["remote-access"])
ok("ohne Profil stacks abgelehnt",
   "stacks" in refused(a.access_open, "stack.gast", "forward", "lars",
                       target={"service": "db", "port": 1}))
a.save_profiles(["stacks", "remote-access"])
ok("Instanz unbekannt: wie bisher", "unknown instance" in refused(
    a.access_open, "wiki", "forward", "lars", target={"service": "", "port": 1}))

print("--- Abgeben schließt die Zugänge")
rec3 = a.access_open("stack.gast", "forward", "lars", hours=8,
                     target={"service": "db", "port": "5432"}, who="anna", role="root")
a.write_stacks_caddy = lambda: None
a.reload_gateway = lambda: None
a._gateway_leave = lambda net, st: None
a.stack_retire("gast", who="anna")
ok("nach dem Abgeben kein Zugang mehr in sein Netz",
   rec3["id"] not in a.load_access() and LEAVES[-1] == "gast_default", a.load_access())
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast",
                        "adapter": "docker", "exposures": []}})

print("\n=== H. WireGuard in ein Stack-Netz ===")
a.network_members = lambda net: ["gast-db-1", "oaap-gateway-1", "npm-app-1"]
a._stack_containers = lambda project, containers=None: [c for c in CONTS
                                                         if "gast" in c["Name"]]
a.wg_genkey = lambda: ("PRIV", "PEERPUB")
PEERS, FENCE = [], []
a.wg_add_peer = lambda *x: PEERS.append(x)
a.firewall_fence_add = lambda *x: FENCE.append(x)
UPS = []
a.wg_instance_up = lambda *x: UPS.append(x) or ("PUB", {"instance_subnet": "172.30.0.0/16",
                                                        "external_port": 51821})
ok("fremder Container im Netz: abgelehnt, mit Namen, nichts aufgebaut",
   "npm-app-1" in refused(a.access_open, "stack.gast", "wireguard", "lars",
                          target={"endpoint": "1.2.3.4", "service": "db"}) and not UPS)
a.network_members = lambda net: ["gast-db-1"]
NPM_STOPPED = C("npm-app-1", "npm", "app", running=False, nets=["gast_default", "npm_default"])
a.docker_inspect_all = lambda: CONTS + [NPM_STOPPED]
ok("auch ein ANGEHALTENER fremder Container im Netz lehnt ab (network inspect sieht ihn "
   "nicht; gemessen 0.1.453)",
   "npm-app-1" in refused(a.access_open, "stack.gast", "wireguard", "lars",
                          target={"endpoint": "1.2.3.4", "service": "db"}) and not UPS)
a.docker_inspect_all = lambda: CONTS
UPS.clear()
FENCE.clear()
wrec = a.access_open("stack.gast", "wireguard", "lars", hours=1,
                     target={"endpoint": "1.2.3.4", "service": "db"}, who="anna", role="root")
ok("nur der Stack im Netz: Tunnel auf, ohne Gateway, Netz im Datensatz",
   UPS and UPS[0][:3] == ("stack.gast", "gast_default", "")
   and wrec["target"]["net"] == "gast_default" and FENCE and FENCE[0][2] == ""
   and "AllowedIPs = 172.30.0.0/16" in wrec["conf"], (UPS, FENCE, wrec.get("target")))
ok(".conf nicht gespeichert", "conf" not in a.load_access()[wrec["id"]])

print("\n=== I. Chat-Werkzeug gast_stacks ===")
tool = next(t for t in ld.TOOLS if t["name"] == "gast_stacks")
ok("nur lesend, nichts nach außen", tool["annotations"]["readOnlyHint"] is True
   and tool["annotations"]["destructiveHint"] is False
   and tool["annotations"]["openWorldHint"] is False)
ROWS = [{"project": "gast", "title": "Gast", "tenant_label": "kunde", "state": "partial",
         "troubles": {"job": "läuft nicht"},
         "exposures": [{"name": "gast", "access": "tenant"}],
         "hosts": {"gast": ["gast.kunde.example"]},
         "images": {"services": [{"service": "db", "image": "postgres:16", "behind": True,
                                  "open": 3}]},
         "backup": {"mode": "hook", "volumes": ["gast_db"], "paths": [],
                    "hook": {"service": "db", "command": ["pg_dump"]}}}]
sa = ld.stacks_of("server_admin", ROWS, "https://kunde.example", {"partial": "teilweise"})
g = sa["gast_stacks"][0]
ok("server_admin: Zustand, Störung, Freigabe mit Adresse",
   g["zustand"] == "teilweise" and g["stoerungen"] == ["job: läuft nicht"]
   and g["freigaben"][0]["adressen"] == ["https://gast.kunde.example/"], g)
ok("... und Abbilder mit offenen Korrekturen, Sicherung mit Hook-Dienst",
   g["abbilder"][0]["offene_korrekturen"] == 3 and g["abbilder"][0]["neuer_stand"] is True
   and g["sicherung"]["hook_dienst"] == "db" and g["wo"] == "https://kunde.example/stacks", g)
ok("... das Kennzeichen und der Hinweis auf fremde Inhalte",
   "nicht von der Plattform" in sa["kennzeichen"] and "fremde" in sa["fremde_inhalte"])
ta = ld.stacks_of("tenant_admin", ROWS, "https://kunde.example")["gast_stacks"][0]
ok("tenant_admin: Zustand und Freigaben, nie die Korrekturen (D13)",
   "abbilder" not in ta and "sicherung" not in ta and ta["freigaben"], ta)
ok("niemand sonst", "Administrator" in refused(ld.stacks_of, "", ROWS, ""))


class R:
    base = "https://kunde.example"
    state_de = {}

    def __init__(self, role, rows, why=None):
        self.r = (role, rows, why)

    def stacks(self):
        return self.r


def call(who, reader):
    return ld.answer({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "gast_stacks", "arguments": {}}}, who, reader)


out = call({"user": "anna", "roles": {"server_admin"}}, R("server_admin", ROWS))
ok("durch die Tür: eine Antwort ohne Fehler",
   out["result"]["isError"] is False
   and json.loads(out["result"]["content"][0]["text"])["gast_stacks"][0]["stack"] == "gast")
out = call({"user": "instance:gw", "roles": set()}, R("server_admin", ROWS))
ok("die Maschine bekommt kein Ergebnis", out["result"]["isError"] is True)
out = call({"user": "lars", "roles": {"user"}}, R("", [], "Gast-Stacks liest der Administrator"))
ok("eine Weigerung des Lesers kommt als Satz", out["result"]["isError"] is True
   and "Administrator" in out["result"]["content"][0]["text"])
ok("keine Stacks: gesagt", "keine" in ld.stacks_of("server_admin", [], "")["nichts"])

print("\n=== J. Befehlszeile, Seite und Portal ===")
# 0.1.452 on oaap-test: a second --endpoint broke the WHOLE command line
# (argparse refuses a duplicate option while building the parser)
try:
    P = a.build_parser()
    ns = P.parse_args(["stacks", "access", "gast", "open", "--shape", "wireguard",
                       "--endpoint", "1.2.3.4", "--service", "db"])
    ns2 = P.parse_args(["stacks", "backup", "gast", "--mode", "hook", "--hook-service",
                        "db", "--hook", "pg_dump -U app app"])
    ns3 = P.parse_args(["stacks", "portainer", "register", "https://127.0.0.1:9443",
                        "--endpoint", "2"])
    parsed = (ns.shape, ns.endpoint, ns.service, ns2.mode, ns2.hook_service, ns2.hook,
              ns3.endpoint)
except Exception as e:  # noqa: BLE001
    parsed = repr(e)
ok("der ganze Parser baut; access, hook und portainer register lesen ihre Optionen",
   parsed == ("wireguard", "1.2.3.4", "db", "hook", "db", "pg_dump -U app app", "2"), parsed)
ok("Formular: Modus hook, Dienst, Befehl", 'value="hook"' in portal_src
   and 'name="hook_service"' in portal_src and 'name="hook"' in portal_src)
ok("das Portal reicht Dienst und Befehl weiter", 'args["hook_service"]' in portal_src
   and 'args["hook"]' in portal_src)
ok("Leser der Tür: nur der Mandant der Tür, gebundene Personen nicht",
   "def stacks(self):" in portal_src and "== tid]" in portal_src
   and "if keys is not None:" in portal_src)
ok("Version der Quelle lage angehoben", a.LAGE_MCP_VERSION == ld.VERSION == "0.2")

print("\n=== K. Fernzugang von der Seite (Portal → stacks_job) ===")
a.found_stacks = lambda: (FOUND, [])
a.save_access({})
a.save_profiles(["stacks", "remote-access"])
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast",
                        "adapter": "docker", "exposures": []}})
JOINS.clear()
LEAVES.clear()
okk, msg = a.stacks_job({"op": "access_open", "args": {
    "project": "gast", "service": "db", "port": "5432", "hours": "8"}}, "anna", "tenant_admin")
ok("nur der server_admin", not okk and "server_admin" in msg, msg)
okk, msg = a.stacks_job({"op": "access_open", "args": {
    "project": "gast", "service": "db", "port": "5432", "hours": "8",
    "shape": "wireguard", "endpoint": "1.2.3.4"}}, "anna", "server_admin")
rows = [r for r in a.load_access().values() if r["instance"] == "stack.gast"]
ok("öffnet eine Weiterleitung für die Person selbst, auch wenn wireguard verlangt wird",
   okk and len(rows) == 1 and rows[0]["shape"] == "forward"
   and rows[0]["holder"] == "anna" and rows[0]["target"]["container"] == "gast-db-1"
   and JOINS == ["gast_default"], (msg, rows))
ok("die Antwort nennt Id und den Weg mit oaap-expose.py",
   okk and rows and rows[0]["id"] in msg and "oaap-expose.py forward" in msg, msg)
okk2, msg2 = a.stacks_job({"op": "access_open", "args": {
    "project": "gast", "service": "db", "port": "5432", "hours": "5"}}, "anna", "server_admin")
ok("eine Dauer, die es nicht gibt, abgewiesen (Wirt prüft)", not okk2 and "hours" in msg2, msg2)
okk2, msg2 = a.stacks_job({"op": "access_open", "args": {
    "project": "gast", "service": "keiner", "port": "1", "hours": "1"}}, "anna", "server_admin")
ok("ein fremder Dienst abgewiesen", not okk2 and "keiner" in msg2, msg2)
acc = a.load_access()
acc["fremd01"] = {"id": "fremd01", "instance": "wiki", "tenant": "t-k", "shape": "forward",
                  "target": {}, "holder": "x", "opened": "2026-12-05T00:00:00+00:00",
                  "expires": "2999-01-01T00:00:00+00:00", "hours": 8, "state": "open"}
a.save_access(acc)
okk2, msg2 = a.stacks_job({"op": "access_close", "args": {"project": "gast", "ref": "fremd01"}},
                          "anna", "server_admin")
ok("Schließen nur für Zugänge DIESES Stacks", not okk2 and "fremd01" in a.load_access(), msg2)
okk2, msg2 = a.stacks_job({"op": "access_close", "args": {"project": "gast",
                                                          "ref": rows[0]["id"]}},
                          "anna", "server_admin") if rows else (False, "")
ok("Schließen: Zugang weg, Connect verlässt das Netz",
   okk2 and rows[0]["id"] not in a.load_access() and LEAVES == ["gast_default"], msg2)
ok("Seite: Liste, Weiterleitung öffnen, Schließen, WireGuard an der Maschine",
   'value="access_open"' in portal_src and 'value="access_close"' in portal_src
   and '"access_open",' in portal_src and "def _stack_accesses" in portal_src
   and "stacks access {{ a.project }} open --shape wireguard" in portal_src)
ok("das Portal reicht holder, hours und ref weiter, keine Form",
   '"roles", "holder", "hours", "ref")' in portal_src)
ok("Instanzseite sagt nicht mehr, WireGuard sei nicht gebaut",
   "WireGuard ist noch\n     nicht gebaut" not in portal_src
   and "noch nicht gebaut</option>" not in portal_src)

print("\n=== L. Warnung: service: in einer App mit einem Dienst ===")
one = {"services": {"portainer": {}},
       "storage": [{"name": "data", "mount": "/data", "service": "portainer"},
                   {"name": "conf", "mount": "/conf"}],
       "endpoints": [{"name": "edge", "service": "portainer"}]}
w = a.manifest_warnings(one)
ok("Speicher und Endpunkt mit service: gewarnt, ohne service: nicht",
   len(w) == 2 and "storage data" in w[0] and "anonymous volume" in w[0]
   and "endpoint edge" in w[1] and not any("conf" in x for x in w), w)
ok("zwei Dienste: keine Warnung", a.manifest_warnings(
    {"services": {"a": {}, "b": {}}, "storage": [{"name": "d", "service": "a"}]}) == [])
ok("ohne service: keine Warnung", a.manifest_warnings(
    {"services": {"a": {}}, "storage": [{"name": "d", "mount": "/d"}]}) == [])
appctl_src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("die Prüfung gibt sie aus, die Prüfung beim Hochladen zeigt sie als Hinweis",
   'for w in manifest_warnings(m):' in appctl_src
   and appctl_src.count("+ manifest_warnings(m)") == 2)

print()
print("ALLE GRÜN" if not fails else f"{fails} ROT")
sys.exit(1 if fails else 0)
