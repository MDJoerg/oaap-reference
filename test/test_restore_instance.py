#!/usr/bin/env python3
"""Eine Instanz aus einem Archiv zurueck (RFC-0110 Befund B1).

Der Satz, der hier verteidigt wird: zurueck kommt GENAU diese Instanz in
ihr eigenes Verzeichnis; die Daten von jetzt bleiben daneben liegen; die
Nachbarin bleibt unberuehrt; was nicht passt (andere Instanz gleichen
Namens, neuere App-Version, kein Platz, keine Daten im Archiv), wird
abgelehnt, bevor etwas angehalten wird.

Braucht GNU tar und du (Linux): auf oaap-test oder im Test-Container.
Docker-Aufrufe sind ersetzt.

Run: python3 test/test_restore_instance.py
"""
import collections
import contextlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-restore-test-")
OUT = tempfile.mkdtemp(prefix="oaap-restore-out-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as m  # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:500]}")


_real_run = m.run
docker = []


def fake_run(cmd, **kw):
    if cmd and cmd[0] == "docker":
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return _real_run(cmd, **kw)


_real_sub = subprocess.run


def fake_sub(cmd, *a, **kw):
    if cmd and cmd[0] == "docker":
        docker.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return _real_sub(cmd, *a, **kw)


m.run = fake_run
m.subprocess.run = fake_sub
m.reload_gateway = lambda: None
restarted = []
m.restart_instance = lambda name, inst, own_rid="", who="root", role="root": \
    (restarted.append(name), "restarted")[1]


def capture(fn, *a):
    buf = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            fn(*a)
    except SystemExit as e:
        code = e.code or 0
    return buf.getvalue(), code


A = collections.namedtuple("A", "action target from_ yes drop_previous to")


def restore(name, frm="", yes=False, drop=False):
    return capture(m.cmd_backup, A("restore-instance", name, frm, yes, drop, ""))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- Aufbau
write(os.path.join(DATA, "app", ".env"), "OAAP_VERSION=9.9.9\nSESSION_SECRET=s\nSETUP_TOKEN=t\n")
write(os.path.join(DATA, "data", "identity", "users.json"),
      json.dumps([{"username": "joerg", "roles": ["server_admin"]}]))
tid = m.ensure_default_tenant()
reg = {"instances": {}, "retained": {}}
for name, iid in (("wiki", "aaaa11112222"), ("nachbar", "bbbb33334444")):
    reg["instances"][name] = {
        "app_id": "bookstack", "app_name": "Wiki", "version": "0.2.1", "channel": "production",
        "container": f"oaap-app-{name}", "image": f"oaap-app-{name}:1", "port": 8100, "svc_port": 8080, "routes": [],
        "id": iid, "tenant": tid, "source": {"kind": "git", "url": "https://example.invalid/x"}}
m.save_registry(reg)
WIKI = m.instance_dir("wiki", reg["instances"]["wiki"])
NACHBAR = m.instance_dir("nachbar", reg["instances"]["nachbar"])
for d, who in ((WIKI, "wiki"), (NACHBAR, "nachbar")):
    write(os.path.join(d, "instance.env"), f"OAAP_APP_SECRET=geheim-{who}\n")
    write(os.path.join(d, "storage", "seite.txt"), f"Stand der Sicherung ({who})\n")

out, code = capture(m.cmd_backup, A("create", None, "", False, False, OUT))
ok("Knotenarchiv geschrieben", code == 0, out[-300:])
ARCH = os.path.join(OUT, next(f for f in os.listdir(OUT) if f.endswith(".tar.gz")))

# nach der Sicherung: beide aendern sich, das Wiki bekommt eine neue Datei
write(os.path.join(WIKI, "storage", "seite.txt"), "spaeter geaendert\n")
write(os.path.join(WIKI, "storage", "neu.txt"), "spaeter dazugekommen\n")
write(os.path.join(NACHBAR, "storage", "seite.txt"), "Nachbar spaeter\n")

print("=== Plan ohne --yes: nichts geschieht ===")
out, code = restore("wiki", ARCH)
ok("Plan nennt Art, Ziel und die Kopie daneben",
   code == 0 and "node archive" in out and m.RESTORE_ASIDE in out and "Nothing done" in out, out)
ok("... und aendert nichts", read(os.path.join(WIKI, "storage", "seite.txt")) == "spaeter geaendert\n"
   and not docker)

print("\n=== ohne --from: die Kandidaten ===")
m.BACKUP_DIR_DEFAULT = OUT
out, code = restore("wiki")
ok("listet das Archiv", code == 0 and ARCH in out, out)

print("\n=== zurueck mit --yes ===")
out, code = restore("wiki", ARCH, yes=True)
ok("laeuft durch", code == 0 and "Restored" in out, out)
ok("die Seite hat den Stand der Sicherung", read(os.path.join(WIKI, "storage", "seite.txt"))
   == "Stand der Sicherung (wiki)\n")
ok("die spaeter dazugekommene Datei ist weg", not os.path.exists(os.path.join(WIKI, "storage", "neu.txt")))
ok("die Daten von vorher liegen daneben",
   read(os.path.join(WIKI + m.RESTORE_ASIDE, "storage", "neu.txt")) == "spaeter dazugekommen\n")
ok("die Nachbarin ist unberuehrt", read(os.path.join(NACHBAR, "storage", "seite.txt")) == "Nachbar spaeter\n")
ok("angehalten wurde nur das Wiki, neu gemacht auch",
   any(c[:2] == ["docker", "stop"] and "oaap-app-wiki" in c for c in docker)
   and not any("oaap-app-nachbar" in c for c in docker if c[:2] == ["docker", "stop"])
   and restarted == ["wiki"], (docker, restarted))
log = m.read_tenant_log(tid, limit=50)
ok("ein Eintrag im Mandantenprotokoll", any(e.get("action") == "instance.restored" for e in log), log[-2:])

print("\n=== zweite Ruecksicherung ersetzt die eine Kopie ===")
write(os.path.join(WIKI, "storage", "zweite.txt"), "x\n")
out, code = restore("wiki", ARCH, yes=True)
ok("eine Kopie, die neueste", code == 0 and os.path.exists(os.path.join(WIKI + m.RESTORE_ASIDE, "storage",
                                                                          "zweite.txt"))
   and not os.path.exists(os.path.join(WIKI + m.RESTORE_ASIDE, "storage", "neu.txt")), out)
out, code = restore("wiki", drop=True)
ok("--drop-previous loescht die Kopie", code == 0 and not os.path.exists(WIKI + m.RESTORE_ASIDE), out)

print("\n=== abgelehnt, bevor etwas angehalten wird ===")
docker.clear()
r2 = m.load_registry()
r2["instances"]["wiki"]["version"] = "0.2.0"
m.save_registry(r2)
out, code = restore("wiki", ARCH, yes=True)
ok("Daten einer neueren App-Version: abgelehnt", code != 0 and "newer" in out and not docker, out)
r2["instances"]["wiki"]["version"] = "0.3.0"
m.save_registry(r2)
out, code = restore("wiki", ARCH)
ok("aeltere Daten: erlaubt, der Plan sagt die Migration", code == 0 and "migrates" in out, out)
r2["instances"]["wiki"]["version"] = "0.2.1"
m.save_registry(r2)
out, code = restore("fehlt", ARCH)
ok("unbekannte Instanz: abgelehnt", code != 0 and "no instance" in out, out)
other = os.path.join(OUT, "anders.tar.gz")
with tarfile.open(other, "w:gz") as t:
    raw = json.dumps({"instances": {"wiki": dict(r2["instances"]["wiki"], id="ffff00001111")}}).encode()
    info = tarfile.TarInfo("tenant-registry.json")
    info.size = len(raw)
    t.addfile(info, io.BytesIO(raw))
out, code = restore("wiki", other, yes=True)
ok("gleicher Name, andere Instanz: abgelehnt", code != 0 and "another instance" in out and not docker, out)
_du = m.shutil.disk_usage
m.shutil.disk_usage = lambda p: collections.namedtuple("U", "total used free")(100 << 30, 90 << 30, 10 << 30)
out, code = restore("wiki", ARCH, yes=True)
ok("Platte wuerde ueber 90 %: abgelehnt", code != 0 and "not enough room" in out and not docker, out)
m.shutil.disk_usage = lambda p: collections.namedtuple("U", "total used free")(100 << 30, 99 << 30, 1 << 29)
out, code = restore("wiki", ARCH, yes=True)
ok("weniger als 1 GB frei: abgelehnt", code != 0 and "not enough room" in out and not docker, out)
m.shutil.disk_usage = _du
r2["instances"]["wiki"]["channel"] = "test"
m.save_registry(r2)
empty = os.path.join(OUT, "leer.tar.gz")
with tarfile.open(empty, "w:gz") as t:
    raw = json.dumps({"instances": {"wiki": r2["instances"]["wiki"]}}).encode()
    info = tarfile.TarInfo("apps/registry.json")
    info.size = len(raw)
    t.addfile(info, io.BytesIO(raw))
out, code = restore("wiki", empty, yes=True)
ok("Archiv ohne Daten der Instanz: abgelehnt", code != 0 and "no data" in out and not docker, out)

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
