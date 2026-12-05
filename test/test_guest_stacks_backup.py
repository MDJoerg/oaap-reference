#!/usr/bin/env python3
"""Gast-Stacks Stufe 2, die Sicherung (RFC-0122 §6, oaap.apps.stacks §9) --
ohne echten Knoten; wo GNU tar da ist (Linux), auch das Archiv selbst.

Festgehalten wird:
A. Was angekreuzt werden darf: nur Volumes und Pfade des Stacks selbst;
   `/`, /etc, Dockers Verzeichnis, der Socket, OAAPs Datenverzeichnis
   und jeder Pfad, der sie enthält, nie; Modus stop, live oder (Stufe 5) hook.
B. Ein neues Volume wird nicht von selbst angekreuzt, sondern gemeldet;
   ein angekreuztes, das fehlt, auch.
C. Die Kopie: nur Stacks der Mandanten des Archivs; nur angekreuzte
   Volumes; die Definition immer, Variablen mit Werten nur in der
   Datei (0600), nie im Manifest; Bild und Digest je Dienst; Modus stop
   hält genau die laufenden Container an, abhängige zuerst, und startet
   genau diese wieder -- auch nach einer gescheiterten Kopie; wer nicht
   wiederkommt, steht im Protokoll.
D. Rücksicherung: nie über einen laufenden Stack, nie über Daten.
E. Wirt und Portal: nur server_admin; Archiv-Auspacken lässt Stacks liegen.
F. (Linux) Das Archiv: ein Stack, der /data einbindet, nimmt der
   Plattform ihr data/ nicht weg; zurück kommt alles an seinen Platz.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-backup-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as a                                             # noqa: E402
import stacks as s                                             # noqa: E402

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
    except s.StackRefused as e:
        return str(e)
    return ""


src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()

print("=== A. Was angekreuzt werden darf ===")
for p_, want in (("/", True), ("/etc", True), ("/etc/nginx", True), ("/var", True),
                 ("/var/lib/docker/volumes/x/_data", True), ("/var/lib/oaap/tenants", True),
                 ("/var/lib", True), ("/var/run/docker.sock", True), ("relativ/pfad", True),
                 ("/srv/a,b", True), ("/srv/gast/daten", False), ("/data", False),
                 ("/opt/stack/../stack/conf", False)):
    why = s.path_refused(p_, "/var/lib/oaap")
    ok(f"Pfad {p_}: {'abgelehnt' if want else 'erlaubt'}", bool(why) == want, why)
FS = {"services": {}, "volumes": ["gast_db", "gast_logs"], "binds": ["/srv/gast/daten", "/etc/x"]}
ok("nur Volumes des Stacks", "gehört nicht" in refused(s.check_backup_set, FS, ["fremd_v"], [],
                                                       "stop"))
ok("nur Pfade, die der Stack einbindet",
   "bindet dieser Stack nicht" in refused(s.check_backup_set, FS, [], ["/srv/anderes"], "stop"))
ok("ein eingebundener, aber verbotener Pfad bleibt verboten",
   "/etc" in refused(s.check_backup_set, FS, [], ["/etc/x"], "stop"))
ok("Modus nur stop, live oder hook (Stufe 5)", "Modus" in refused(s.check_backup_set, FS, [], [], "dump"))
ok("ohne den Stack keine Auswahl", "nicht da" in refused(s.check_backup_set, None, [], [], "stop"))
ok("gültig: sortiert, ohne Doppelte",
   s.check_backup_set(FS, ["gast_db", "gast_db"], ["/srv/gast/daten/"], "live")
   == (["gast_db"], ["/srv/gast/daten"], "live"))

print("\n=== B. Neu und fehlend ===")
rec = {"backup": {"volumes": ["gast_db"], "paths": [], "seen": ["gast_db", "gast_logs"]}}
FS2 = {"volumes": ["gast_cache", "gast_db", "gast_logs"], "binds": []}
nw = s.backup_news(rec, FS2)
ok("ein nach der Entscheidung aufgetauchtes Volume wird gemeldet, nicht angekreuzt (D11)",
   nw["new"] == ["gast_cache"] and nw["decided"], nw)
nw = s.backup_news(rec, {"volumes": ["gast_logs"], "binds": []})
ok("ein angekreuztes, das Docker nicht mehr meldet, auch", nw["missing"] == ["gast_db"], nw)
ok("noch nie entschieden: nichts als 'neu' gemeldet, die Seite sagt 'nicht gewählt'",
   s.backup_news({}, FS2)["decided"] is False)

print("\n--- Reihenfolge")
order = s.start_order({"web": {"containers": ["g-web-1"], "depends": ["db", "cache"]},
                       "db": {"containers": ["g-db-1"]},
                       "cache": {"containers": ["g-cache-1"], "depends": ["db"]},
                       "x": {"containers": ["g-x-1"], "depends": ["y"]},
                       "y": {"containers": ["g-y-1"], "depends": ["x"]}})
ok("Start: Abhängigkeiten zuerst; ein Kreis hält die Liste nicht an",
   order.index("g-db-1") < order.index("g-cache-1") < order.index("g-web-1")
   and len(order) == 5, order)
ok("depends_on-Etikett gelesen", s.parse_depends("db:service_healthy:false,cache:x:true")
   == ["db", "cache"])

print("\n=== C. Die Kopie ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_profiles(["stacks"])
a.save_tenants({"t-k": {"label": "kunde"}, "t-b": {"label": "bauer"}})
a.save_registry({"instances": {}})


def C(name, project, svc, running=True, depends="", vols=(), binds=()):
    return {"Name": "/" + name, "Image": "sha256:" + svc,
            "Config": {"Image": f"{svc}:1", "Labels": {
                s.PROJECT_LABEL: project, s.SERVICE_LABEL: svc,
                **({s.DEPENDS_LABEL: depends} if depends else {})}},
            "State": {"Status": "running" if running else "exited", "Running": running},
            "NetworkSettings": {"Networks": {f"{project}_default": {}}},
            "HostConfig": {"PortBindings": {}},
            "Mounts": [{"Type": "volume", "Name": v} for v in vols]
            + [{"Type": "bind", "Source": b} for b in binds]}


CONTS = [C("gast-db-1", "gast", "db", vols=["gast_db"]),
         C("gast-web-1", "gast", "web", depends="db:service_started:false",
           vols=["gast_logs"], binds=["/srv/gast/daten"]),
         C("gast-job-1", "gast", "job", running=False),
         C("bauer-app-1", "bauer", "app", vols=["bauer_data"])]
a.docker_inspect_all = lambda: CONTS
MP = {"gast_db": "/var/lib/docker/volumes/gast_db/_data",
      "gast_logs": "/var/lib/docker/volumes/gast_logs/_data",
      "bauer_data": "/var/lib/docker/volumes/bauer_data/_data"}
a._volume_mountpoint = lambda v: MP.get(v, "")
a._image_digest = lambda i: "repo@sha256:" + i[-2:]
a._du_bytes = lambda p: 1000
_exists = os.path.exists
a.os.path.exists = lambda p: p == "/srv/gast/daten" or _exists(p)
TA = []
a.audit_tenant = lambda *x, **k: TA.append((x, k))
a.write_stacks_view = lambda: None
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast", "adapter": "portainer",
                        "exposures": []},
               "bauer": {"project": "bauer", "tenant": "t-b", "title": "B", "adapter": "docker",
                         "exposures": []}})

print("--- Auswahl am Wirt")
ok("tenant_admin darf die Sicherung nicht wählen (§10.2)",
   "server_admin" in refused(a.stack_backup_set, "gast", ["gast_db"], [], "stop",
                             role="tenant_admin"))
b = a.stack_backup_set("gast", ["gast_db"], ["/srv/gast/daten"], None, who="anna")
ok("server_admin kreuzt an; Vorgabe stop (D10); 'gesehen' merkt das Angebot",
   b["mode"] == "stop" and b["volumes"] == ["gast_db"]
   and b["seen"] == ["/srv/gast/daten", "gast_db", "gast_logs"], b)
ok("... ins Protokoll des Mandanten", TA[-1][0][:2] == ("stack.backup-set", "t-k"), TA[-1:])
ok("das Volume eines anderen Stacks lässt sich nicht ankreuzen",
   "gehört nicht" in refused(a.stack_backup_set, "gast", ["bauer_data"], None, None))

print("--- das Archiv eines Mandanten")
API = [{"Id": 3, "Name": "gast", "EndpointId": 1, "Status": 1,
        "Env": [{"name": "DB_PASSWORD", "value": "geheim-4711"}]}]
a.load_portainer = lambda: {"token": "ptr_X", "instance": "p", "endpoint": 1}
a._portainer_base = lambda key, inst=None: "http://172.16.0.9:9000"
PC = []


def pcall(base, path, method="GET", body=None, token="", jwt="", timeout=5):
    PC.append((method, path))
    if path == "/api/stacks":
        return API
    if path == "/api/stacks/3/file":
        return {"StackFileContent": "services:\n  db:\n    image: postgres:16\n"}
    raise AssertionError(path)


a._portainer_call = pcall
stage = tempfile.mkdtemp(prefix="stage-")
sc = a.StackCopy(stage, ["t-k"])
ok("nur Stacks der Mandanten dieses Archivs (§10.9)", sorted(sc.entries) == ["gast"], sc.entries)
targs = " ".join(sc.tar_args)
ok("angekreuztes Volume und Pfad im tar, unter tenants/<id>/stacks/<projekt>/",
   "tenants/t-k/stacks/gast/volumes/gast_db" in targs and "./var/lib/docker/volumes/gast_db/_data"
   in targs and "tenants/t-k/stacks/gast/paths/0" in targs, targs)
ok("nicht angekreuztes Volume nicht (§12.7)", "gast_logs" not in targs and "bauer" not in targs)
ent = json.load(open(os.path.join(stage, "tenants/t-k/stacks/gast/stack.json"), encoding="utf-8"))
ok("Bild und Digest je Dienst im Eintrag (§6.2)",
   ent["services"]["db"]["digest"].startswith("repo@sha256:")
   and ent["services"]["web"]["image"] == "web:1", ent["services"])
envf = os.path.join(stage, "tenants/t-k/stacks/gast/definition/stack.env")
ok("Definition immer dabei: Compose-Datei und Variablen MIT Wert, nur in der Datei",
   "geheim-4711" in open(envf, encoding="utf-8").read()
   and os.path.isfile(os.path.join(stage, "tenants/t-k/stacks/gast/definition/compose.yaml")))
ok("... die Datei 0600 (wie instance.env)",
   (os.stat(envf).st_mode & 0o077) == 0 if os.name != "nt" else True)
ok("... der Wert NICHT im Eintrag und nicht im Manifest",
   "geheim-4711" not in json.dumps(ent) and "geheim-4711" not in json.dumps(sc.manifest()))
ok("... an Portainer nur gelesen (GET)", {m for m, _p in PC} == {"GET"}, PC)
ok("Modus stop: nur die LAUFENDEN Container, Abhängigkeit zuerst",
   sc.order["gast"] == ["gast-db-1", "gast-web-1"], sc.order)
ok("das Archiv nimmt das Verzeichnis 'tenants' aus der Bühne", sc.stage_members() == ["tenants"])

print("--- anhalten, kopieren, starten")
CALLS = []
_run = a.subprocess.run


class R:
    def __init__(self, out=""):
        self.returncode, self.stdout, self.stderr = 0, out, ""


def fake_run(cmd, *x, **k):
    CALLS.append(list(cmd))
    if cmd[:3] == ["docker", "inspect", "-f"]:
        return R("false" if cmd[-1] == "gast-web-1" else "true")
    return R()


a.subprocess.run = fake_run
try:
    sc.stop()
    sc.start()
finally:
    a.subprocess.run = _run
stops = [c[-1] for c in CALLS if c[:2] == ["docker", "stop"]]
starts = [c[-1] for c in CALLS if c[:2] == ["docker", "start"]]
ok("anhalten: abhängige zuerst; starten: in Reihenfolge, genau dieselben",
   stops == ["gast-web-1", "gast-db-1"] and starts == ["gast-db-1", "gast-web-1"], CALLS)
last = TA[-1]
ok("wer nicht wiederkommt, steht im Protokoll des Mandanten, mit Zeiten (§10.6)",
   last[0][:2] == ("stack.backup", "t-k") and last[1]["result"] == "failed"
   and "NOT BACK: gast-web-1" in last[1]["detail"] and "stopped 2" in last[1]["detail"], last)
print("--- eigenes tar zuerst, die Plattform hängt sich an")
RUNS = []


def fail_run(cmd, *x, **k):
    RUNS.append(list(cmd))
    raise a.subprocess.CalledProcessError(2, cmd)


CALLS.clear()
_arun = a.run
a.run = fail_run
a.subprocess.run = fake_run
try:
    sc.copy_into("/tmp/x.part.tar")
    got = "kein Fehler"
except a.subprocess.CalledProcessError:
    got = "Fehler"
finally:
    a.run, a.subprocess.run = _arun, _run
ok("gescheiterte Kopie: der Fehler geht weiter, die angehaltenen Container laufen wieder (§12.8)",
   got == "Fehler" and [c[-1] for c in CALLS if c[:2] == ["docker", "start"]]
   == ["gast-db-1", "gast-web-1"] and RUNS and RUNS[0][4] == "/tmp/x.part.tar", (got, CALLS))
for fn in ("def _tenant_archive", "def _node_archive"):
    body = src[src.index(fn):]
    body = body[:body.index("\ndef ", 10)]
    i_copy = body.index("appended = scopy.copy_into(tmp_tar)")
    i_stop = body.index('"docker", "stop"', i_copy)
    ok(f"{fn[4:]}: Stacks in eigenem tar VOR dem Anhalten der Apps, die Plattform mit -r "
       "angehängt -- ein Stack steht nur für seine eigene Kopie still",
       i_copy < i_stop and '"-rpf" if appended else "-cpf"' in body
       and "scopy.tar_args" not in body and "scopy.stop()" not in body, fn)

print("--- live, fehlend, weg")
a.save_stacks({**a.load_stacks(), "gast": {**a.load_stacks()["gast"],
                                           "backup": {"mode": "live", "volumes": ["gast_db",
                                                                                  "gast_alt"],
                                                      "paths": [], "seen": []}}})
sc2 = a.StackCopy(tempfile.mkdtemp(prefix="stage-"), ["t-k"])
ok("Modus live: nichts wird angehalten", sc2.order == {}, sc2.order)
ok("ein angekreuztes Volume, das fehlt, steht als fehlend im Manifest und in den Hinweisen",
   sc2.manifest()["gast"]["missing"] == ["gast_alt"]
   and any("gast_alt" in n for n in sc2.notes), sc2.notes)
a.docker_inspect_all = lambda: [c for c in CONTS if not c["Name"].startswith("/gast")]
sc3 = a.StackCopy(tempfile.mkdtemp(prefix="stage-"), ["t-k"])
ok("ein Stack ohne Container (Portainer hat ihn angehalten): Volumes werden trotzdem kopiert",
   "gast_db" in " ".join(sc3.tar_args) and sc3.entries["gast"].get("gone"), sc3.notes)
a.docker_inspect_all = lambda: CONTS
a.save_profiles([])
ok("ohne Profil 'stacks': nichts", a.StackCopy(tempfile.mkdtemp(), ["t-k"]).entries == {})
a.save_profiles(["stacks"])

print("\n=== D. Rücksicherung ===")
ENTRY = {"project": "gast", "tenant": "t-k", "volumes": {"gast_db": {"in": "volumes/gast_db"}},
         "paths": {"paths/0": "/srv/gast/daten"}, "definition": {"source": "portainer",
                                                               "files": ["compose.yaml"]}}
_sae = a.stack_archive_entry
a.stack_archive_entry = lambda arch, project: ENTRY
a._archive_bytes = lambda arch, rel: (3, 100)
arch = os.path.join(DATA, "x.tar.gz")
open(arch, "w").close()
ok("nie über einen laufenden Stack",
   "läuft hier" in refused(a.stack_restore_plan, "gast", arch))
a._stack_containers = lambda project, containers=None: []
full = tempfile.mkdtemp()
open(os.path.join(full, "f"), "w").close()
a._volume_mountpoint = lambda v: full
ok("nie über ein Volume mit Daten", "schon mit Daten" in refused(a.stack_restore_plan, "gast", arch))
a._volume_mountpoint = lambda v: ""
a.os.path.exists = _exists
_isdir, _isfile = os.path.isdir, os.path.isfile
a.os.path.isfile = lambda p: p == "/srv/gast/daten" or _isfile(p)
ok("nie über einen Pfad, den es schon gibt",
   "schon" in refused(a.stack_restore_plan, "gast", arch))
a.os.path.isfile = _isfile
plan = a.stack_restore_plan("gast", arch)
ok("Plan: Volume und Pfad, Definition daneben (nicht ausgerollt, D14)",
   [v["name"] for v in plan["volumes"]] == ["gast_db"] and plan["paths"][0]["path"]
   == "/srv/gast/daten" and plan["dest"].endswith(os.path.join("restore", "gast")), plan)
ENTRY["paths"] = {"paths/0": "/etc/cron.d"}
ok("ein verbotener Pfad im Archiv wird auch beim Zurückholen abgelehnt",
   "/etc" in refused(a.stack_restore_plan, "gast", arch))
a.stack_archive_entry = _sae
ok("ein Projektname mit Platzhaltern wird nicht an tar gegeben",
   "gültig" in refused(_sae, arch, "*"))

print("\n=== E. Wirt, Portal, Auspacken ===")
ok("Wirt: tenant_admin wird für 'backup' abgewiesen",
   a.stacks_job({"op": "backup", "args": {"project": "gast", "volumes": ["gast_db"]}},
                "lisa", "tenant_admin")[0] is False)
a.docker_inspect_all = lambda: CONTS
a._volume_mountpoint = lambda v: MP.get(v, "")
good, msg = a.stacks_job({"op": "backup", "args": {"project": "gast", "volumes": ["gast_db"],
                                                   "paths": [], "mode": "stop"}},
                         "anna", "server_admin")
ok("Wirt: server_admin wählt von der Seite", good and "1 Volume" in msg, msg)
good, msg = a.stacks_job({"op": "backup", "args": {"project": "gast", "paths": ["/etc/x"]}},
                         "anna", "server_admin")
ok("... mit denselben Prüfungen wie die Kommandozeile", not good and "/etc" in msg, msg)
inst = open(os.path.join(HERE, "..", "install.sh"), encoding="utf-8").read()
ok("Knoten-Rücksicherung packt Stacks nicht ins Datenverzeichnis (verankert, ohne / im *)",
   "--anchored --no-wildcards-match-slash --exclude='tenants/*/stacks'" in inst)
ok("tenant adopt auch nicht", '"--anchored", "--no-wildcards-match-slash",\n'
   '             "--exclude=tenants/*/stacks"' in src)
portal = open(os.path.join(HERE, "..", "platform", "services", "portal", "app.py"),
              encoding="utf-8").read()
ok("Portal: Aktion 'backup' mit Häkchen je Volume und Pfad, verbotene gesperrt",
   '"backup")' in portal and 'name="volumes"' in portal and "{% if p.refused %}disabled" in portal)

print("\n=== F. Das Archiv selbst (GNU tar) ===")
gnu = shutil.which("tar") and "GNU" in subprocess.run(["tar", "--version"], capture_output=True,
                                                      text=True).stdout
if os.name != "posix" or not gnu:
    print("SKIP  kein GNU tar unter POSIX -- läuft im Linux-Container")
else:
    root = tempfile.mkdtemp(prefix="oaap-tar-")
    vol = os.path.join(root, "volumes", "gast_db", "_data")
    os.makedirs(os.path.join(vol, "pg"))
    open(os.path.join(vol, "pg", "rows"), "w").write("5000")
    os.chmod(vol, 0o700)
    data_bind = os.path.join(root, "data")           # a stack binding <root>/data ...
    os.makedirs(data_bind)
    open(os.path.join(data_bind, "upload"), "w").write("u")
    plat = os.path.join(root, "plat")                # ... and the platform's own data/
    os.makedirs(os.path.join(plat, "data", "identity"))
    open(os.path.join(plat, "data", "identity", "users"), "w").write("x")
    out = os.path.join(root, "a.tar")
    rel = s.archive_dir("t-k", "gast")
    subprocess.run(["tar", "-cpf", out, "-C", plat, "data",
                    "--transform", s.tar_rewrite(vol, f"{rel}/volumes/gast_db"),
                    "-C", "/", "./" + vol.strip("/"),
                    "--transform", s.tar_rewrite(data_bind, f"{rel}/paths/0"),
                    "-C", "/", "./" + data_bind.strip("/")], check=True)
    names = subprocess.run(["tar", "-tf", out], capture_output=True, text=True).stdout.split()
    ok("im Archiv: Volume und Pfad unter dem Stack, data/identity der Plattform unberührt",
       f"{rel}/volumes/gast_db/pg/rows" in names and f"{rel}/paths/0/upload" in names
       and "data/identity/users" in names and not any(n.startswith("./") for n in names), names)
    back = os.path.join(root, "neu", "_data")
    os.makedirs(back)
    subprocess.run(["gzip", "-k", out], check=True)
    subprocess.run(["tar", "-xzpf", out + ".gz", "-C", "/", "--transform",
                    s.tar_rewrite(f"{rel}/volumes/gast_db", back.strip("/"), dot=False),
                    f"{rel}/volumes/gast_db"], check=True)
    ok("zurück: an seinem neuen Platz, mit den Rechten des Volumes",
       open(os.path.join(back, "pg", "rows")).read() == "5000"
       and (os.stat(back).st_mode & 0o777) == 0o700)

print("")
print("ALLE GRÜN" if not fails else f"{fails} FEHLGESCHLAGEN")
sys.exit(1 if fails else 0)
