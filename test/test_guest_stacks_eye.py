#!/usr/bin/env python3
"""Gast-Stacks Stufe 3, die Beobachtung (RFC-0122 §7, oaap.apps.stacks §10)
-- ohne echten Knoten.

Festgehalten wird:
A. Was eine Störung ist: ein Dienst läuft nicht, startet immer wieder neu
   (Docker sagt es, oder 3 Neustarts in 15 Minuten) oder meldet sich per
   Health-Check krank. Ein Auftrag, der mit 0 endet und nicht neu
   starten soll, ist keine Störung. Ein übernommener Stack ohne Container
   ist eine.
B. Gemeldet wird erst nach 3 Minuten (ein Neu-Ausrollen ist kein Ausfall),
   nie während die eigene Sicherung (Modus stop) den Stack angehalten hat
   -- eine Sperre, die älter als 2 Stunden ist, zählt nicht mehr.
C. Die Meldung `stack.down`: Knoten (server_admin, D13), eine je Stack,
   der Text nennt Dienste, Exit-Code, Mandant und die Marke. Ein Stack,
   der nicht mehr übernommen ist, bekommt kein „Behoben“.
D. Alter und Korrekturen: nur übernommene Stacks kommen in die Lesung der
   Abbilder (§10.4); ihr Abbild ist fremd (eigene Basis), ihr Block steht
   für sich -- keine Instanz, kein advisory.image.
E. Der Zwilling: Stack, Container, Abbild, Volume mit gehört-zu, führt aus,
   bindet ein; ein Abbild betrifft seine Container; keine Zahl offener
   Korrekturen im Zwilling des Mandanten (D13); `/` im Abbildnamen wird
   zum Doppelgänger, sonst fiele das Abbild aus dem Zwilling.
F. Der Wochenbericht: der des Knotens mit Zustand, neuem Stand und offenen
   Korrekturen; der eines Mandanten nur Zustand und Marke (D13); fremde
   Namen als Text.
G. Der Wirt: die Beobachtung auf echten Daten des Wirts (Profil, stacks.json,
   Zustand in stacks-eye.json), Seite und Kachel.
"""
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-eye-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as a                                             # noqa: E402
import assets_model as am                                      # noqa: E402
import assets_twin as at                                       # noqa: E402
import images                                                  # noqa: E402
import notify                                                  # noqa: E402
import report                                                  # noqa: E402
import stacks as s                                             # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
portal_src = open(os.path.join(HERE, "..", "platform", "services", "portal", "app.py"),
                  encoding="utf-8").read()

print("=== A. Was eine Störung ist ===")
T = s.service_trouble
ok("läuft: keine Störung", T({"state": "running"}) == "")
ok("läuft, Health-Check krank: unhealthy", T({"state": "running", "health": "unhealthy"})
   == "unhealthy")
ok("läuft, Health-Check startet noch: keine Störung",
   T({"state": "running", "health": "starting"}) == "")
ok("Docker sagt restarting: restarting", T({"state": "restarting"}) == "restarting")
ok("3 Neustarts im Fenster: restarting, auch wenn er gerade läuft",
   T({"state": "running"}, grew=3) == "restarting")
ok("2 Neustarts: noch keine Schleife", T({"state": "running"}, grew=2) == "")
ok("Auftrag mit Exit 0 ohne Neustart-Regel nach kurzem Lauf: keine Störung",
   T({"state": "exited", "exit": 0, "policy": "no", "ran": 4}) == "")
ok("... auch unter on-failure", T({"state": "exited", "exit": 0, "policy": "on-failure",
                                   "ran": 30}) == "")
ok("Dienst ohne Regel, der Stunden lief und mit 0 endete (Neustart, docker stop): läuft nicht",
   T({"state": "exited", "exit": 0, "policy": "no", "ran": 7200}) == "down")
ok("Laufzeit unbekannt: lieber gemeldet als verschwiegen",
   T({"state": "exited", "exit": 0, "policy": "no"}) == "down")
ok("Laufzeit aus Dockers Zeiten (Nanosekunden, 'nie' = 0001)",
   s.ran_seconds({"StartedAt": "2026-12-05T10:00:00.123456789Z",
                  "FinishedAt": "2026-12-05T10:00:07.9Z"}) == 7
   and s.ran_seconds({"StartedAt": "2026-12-05T10:00:00Z",
                      "FinishedAt": "0001-01-01T00:00:00Z"}) is None
   and s.ran_seconds({}) is None)
ok("Exit 0 unter always: läuft nicht (jemand hat ihn angehalten)",
   T({"state": "exited", "exit": 0, "policy": "always"}) == "down")
ok("Exit 0 unter unless-stopped: läuft nicht",
   T({"state": "exited", "exit": 0, "policy": "unless-stopped"}) == "down")
ok("Exit 1: läuft nicht", T({"state": "exited", "exit": 1, "policy": "no"}) == "down")
for st in ("created", "dead", "paused", "?"):
    ok(f"Zustand {st}: läuft nicht", T({"state": st}) == "down")
ok("ohne Container: gone", s.stack_troubles(None) == {"": "gone"}
   and s.stack_troubles({"services": {}}) == {"": "gone"})

print("\n=== A2. Neustarts zählen ===")
FS = {"g": {"services": {"db": {"container": "g-db-1", "restarts": 5}}}}
h, g = s.restart_history({"g-db-1": [[1000, 1], [1500, 3]]}, FS, 1600)
ok("Wachstum im Fenster: 5 - 1 = 4", g == {"g-db-1": 4}, g)
h, g = s.restart_history({"g-db-1": [[100, 1]]}, FS, 1600)
ok("Punkte älter als 15 Minuten fallen weg", g == {"g-db-1": 0} and h["g-db-1"] == [[1600, 5]],
   (h, g))
FS0 = {"g": {"services": {"db": {"container": "g-db-1", "restarts": 0}}}}
h, g = s.restart_history({"g-db-1": [[1500, 7]]}, FS0, 1600)
ok("neu erstellter Container (Zähler fällt): kein Wachstum", g == {"g-db-1": 0}, g)
h, _g = s.restart_history({}, {"g": {"services": {"db": {"container": "c", "restarts": 1}}}},
                          10)
for i in range(60):
    h, _g = s.restart_history(h, {"g": {"services": {"db": {"container": "c", "restarts": 1}}}},
                              11 + i)
ok("die Geschichte bleibt kurz (höchstens 30 Punkte)", len(h["c"]) <= 30, len(h["c"]))
ok("ein verschwundener Container wird vergessen",
   s.restart_history({"alt": [[1, 1]]}, FS0, 2)[0].keys() == {"g-db-1"})

print("\n=== B. Erst nach 3 Minuten, nicht während der eigenen Sicherung ===")
since, held = s.held({}, {"db": "down"}, 1000)
ok("neu gesehen: noch nicht gemeldet", held == {} and since == {"db": 1000})
since, held = s.held(since, {"db": "down"}, 1000 + s.GRACE - 1)
ok("2:59 später: noch nicht", held == {})
since, held = s.held(since, {"db": "restarting"}, 1000 + s.GRACE)
ok("3:00 später: gemeldet (das Wort darf wechseln, die Zeit läuft weiter)",
   held == {"db": "restarting"}, held)
since, held = s.held(since, {}, 1300)
ok("wieder gut: vergessen", since == {} and held == {})
since, held = s.held(since, {"db": "down"}, 1301)
ok("... und neu ab null", held == {} and since == {"db": 1301})
ok("Sperre der Sicherung gilt", s.on_hold({"g": 1000}, "g", 1000 + 60))
ok("Sperre älter als 2 Stunden: eine abgestürzte Kopie, zählt nicht",
   not s.on_hold({"g": 1000}, "g", 1000 + s.HOLD_MAX + 1))
ok("Sperre eines anderen Stacks gilt hier nicht", not s.on_hold({"x": 1000}, "g", 1001))
ok("Sperre aus der Zukunft (Uhr verstellt) gilt nicht", not s.on_hold({"g": 5000}, "g", 1000))

print("\n=== C. Die Meldung stack.down ===")
c = notify.CATALOGUE.get("stack.down") or {}
ok("im Katalog: Gesundheit, Knoten, ein Zustand mit Anfang und Ende",
   c.get("category") == "health" and c.get("scope") == "node" and c.get("matter") is True, c)
ok("Betreff nennt den Stack", "{kurz}" in c.get("subject", ""))
txt = s.trouble_text("gastdb", "Gast-DB <b>x</b>", "kunde",
                     {"db": "down", "web": "restarting"},
                     {"db": {"exit": 137}, "web": {}})
ok("Text: Mandant, Dienste, Exit-Code, Marke",
   "kunde" in txt and "db: läuft nicht (Exit-Code 137)" in txt
   and "web: startet immer wieder neu" in txt and s.MARK in txt, txt)
ok("Text: der Titel steht als Text da (Klartext-Mail, nichts gedeutet)", "<b>x</b>" in txt)
ok("Text: OAAP startet nichts von selbst", "startet nichts" in txt)
ok("ohne Container: ein eigener Satz", "nicht mehr da" in s.trouble_text(
    "g", "", "k", {"": "gone"}, {}))
ok("kein 'Behoben' für einen Stack, der nicht mehr übernommen ist",
   'rec.get("type") == "stack.down"' in src
   and 'key.split("/", 1)[-1] not in load_stacks()' in src)

print("\n=== D. Alter und Korrekturen ===")
FOUND = {"gastdb": {"services": {
    "db": {"container": "gastdb-db-1", "image": "postgres:16-alpine", "mounts": ["gastdb_pg"]},
    "web": {"container": "gastdb-web-1", "image": "ghcr.io/acme/web:2",
            "mounts": ["gastdb_logs", "gastdb_pg"]}}},
    "fremd": {"services": {"x": {"container": "fremd-x-1", "image": "busybox"}}}}
rows = s.eye_rows({"gastdb": {}}, FOUND)
ok("nur übernommene Stacks werden gelesen (§10.4)",
   {r["stack"] for r in rows} == {"gastdb"} and len(rows) == 2, rows)
ok("ein Gast-Abbild ist fremd: seine eigene Basis",
   all(r["foreign"] and r["base_ref"] == r["image"] and r["instance"] == "" for r in rows))

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
DIG = {"postgres:16-alpine": ("sha256:" + "a" * 64, "sha256:" + "b" * 64),
       "ghcr.io/acme/web:2": ("sha256:" + "c" * 64, "sha256:" + "c" * 64)}


def fake(cmd, timeout=60):
    if cmd[:3] == ["docker", "inspect", "-f"]:
        return "sha256:id-" + cmd[-1]
    if cmd[:3] == ["docker", "image", "inspect"]:
        ref = next((k for k in DIG if cmd[-1].endswith(k.split(":")[0][-3:])), None)
        return ""
    if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
        return "Digest: " + DIG[cmd[-1]][1] + "\n"
    if "dpkg-query" in cmd:
        return ""
    return ""


_inspect = images.inspect_image


def fake_inspect(ref, run=None):
    for k, (local, _up) in DIG.items():
        if ref == "sha256:id-gastdb-db-1" and k.startswith("postgres"):
            return {"Id": ref, "RepoDigests": ["postgres@" + local]}
        if ref == "sha256:id-gastdb-web-1" and k.startswith("ghcr"):
            return {"Id": ref, "RepoDigests": ["ghcr.io/acme/web@" + local]}
    return {}


images.inspect_image = fake_inspect
apps = tempfile.mkdtemp(prefix="oaap-eye-apps-")
st = images.refresh(apps, {}, now=NOW, run=fake, include_core=False, extra=rows)
summ = images.summary(st, now=NOW)
images.inspect_image = _inspect
blk = (summ or {}).get("stacks", {}).get("gastdb") or {}
by = {x["service"]: x for x in blk.get("services") or []}
ok("eigener Block je Stack, keine Instanz, kein Kern",
   set(summ["stacks"]) == {"gastdb"} and summ["instances"] == {} and summ["core"] == {}, summ)
ok("upstream weiter: 'neuer Stand verfügbar' (behind)", by["db"]["behind"] is True, by.get("db"))
ok("upstream gleich: nicht behind", by["web"]["behind"] is False, by.get("web"))
ok("die Liste der Abbilder mit neuerem Stand", blk.get("newer") == ["postgres:16-alpine"], blk)
ok("ohne Debian-Paketverzeichnis: Korrekturen unbekannt, nie 0",
   by["db"]["open"] is None and blk.get("open") is None)
ok("der Digest, der läuft, steht im Block", by["web"]["digest"] == DIG["ghcr.io/acme/web:2"][0])
ok("kein advisory.image: die Bedingung liest nur 'instances'",
   'imgs = ((facts.get("images") or {}).get("instances") or {})' in src)
ok("die Zeile behält ihren Stack im Zustand", all(r.get("stack") == "gastdb" for r in st["rows"]))

print("\n=== E. Der Zwilling ===")
REC = {"title": "Gast-DB", "tenant": "t-k", "backup": {"volumes": ["gastdb_pg"]}}
info = {"postgres:16-alpine": {"digest": DIG["postgres:16-alpine"][0], "behind": True},
        "ghcr.io/acme/web:2": {"digest": DIG["ghcr.io/acme/web:2"][0], "behind": False}}
FG = {"services": {k: {**v, "state": "running"} for k, v in FOUND["gastdb"]["services"].items()}}
ans = s.stack_assets("gastdb", REC, FG, info, {})
items = at.read_tenant_answer(ans)
ok("die Antwort ist eine gültige Tür-Antwort", items is not None and len(items) == 7, ans)
kinds = sorted(i["kind"] for i in items)
ok("Stack, 2 Container, 2 Abbilder, 2 Volumes",
   kinds == ["container", "container", "image", "image", "stack", "volume", "volume"], kinds)
it = {(i["kind"], i["name"]): i for i in items}
web = it[("container", "gastdb-web-1")]
img_web = s.asset_name("ghcr.io/acme/web:2")
ok("'/' im Abbildnamen wird zum Doppelgänger, das Abbild bleibt im Zwilling",
   ("image", img_web) in it and "/" not in img_web, sorted(it))
ok("Container: gehört zum Stack, führt aus, bindet ein",
   web["rel"].get("inStack") == [("stack", "gastdb")]
   and web["rel"].get("runs") == [("image", img_web)]
   and web["rel"].get("mounts") == [("volume", "gastdb_logs"), ("volume", "gastdb_pg")], web)
ok("Container nennt seinen Dienst", web["values"].get("service") == "web")
ok("Abbild: Digest und 'neuer Stand verfügbar'",
   it[("image", "postgres:16-alpine")]["values"].get("newer") is True
   and it[("image", "postgres:16-alpine")]["values"].get("digest") == info[
       "postgres:16-alpine"]["digest"])
ok("Volume: in der Sicherung ja/nein",
   it[("volume", "gastdb_pg")]["values"].get("inBackup") is True
   and it[("volume", "gastdb_logs")]["values"].get("inBackup") is False)
ok("Stack: grün, Zustand ok, Titel", it[("stack", "gastdb")]["values"].get("light") == "green"
   and it[("stack", "gastdb")]["values"].get("state") == "ok")
ok("keine Zahl offener Korrekturen im Zwilling des Mandanten (D13)",
   "open" not in json.dumps(ans) and "advis" not in json.dumps(ans))
bad = s.stack_assets("gastdb", REC, FG, info, {"db": "down"})
bi = {(i["kind"], i["name"]): i for i in at.read_tenant_answer(bad)}
ok("Störung: Stack rot, der Container down",
   bi[("stack", "gastdb")]["values"]["light"] == "red"
   and bi[("container", "gastdb-db-1")]["values"]["state"] == "down"
   and bi[("container", "gastdb-web-1")]["values"]["state"] == "ok")
ok("ein Digest, der keiner ist, kommt nicht in den Zwilling",
   "digest" not in at._values("image", {"name": "x", "digest": "nicht<script>"}))
ok("Modell 0.3.0", am.VERSION == "0.3.0")
dm = am.data_model()
keys = {x["key"] for x in dm["attribute_types"]}
rels = {x["key"] for x in dm["relation_types"]}
grp = next(g for g in dm["group_types"] if g["key"] == "oaap.assetitem")
ok("neue Merkmale und Beziehungen registriert, auch in der Gruppe",
   {"assetsService", "assetsDigest", "assetsNewer", "assetsInBackup"} <= keys
   and {"assetsInStack", "assetsRuns", "assetsMounts"} <= rels
   and {"assetsInStack", "assetsRuns", "assetsMounts"} <= set(grp["relations"])
   and {"assetsDigest", "assetsNewer"} <= set(grp["attributes"]), grp)
objs = {"I": {"kind": "image", "name": "pg"}, "C": {"kind": "container", "name": "db"},
        "S": {"kind": "stack", "name": "g"}}
aff = at.affected([("C", "runs", "I"), ("C", "inStack", "S")], objs, "I")
ok("ein Abbild betrifft seine Container", [x["id"] for x in aff] == ["C"], aff)
ok("... der Stack hängt nicht über gehört-zu am Abbild",
   at.affected([("C", "inStack", "S")], objs, "S") == [])
ok("Stacks bekommen eine Zeitreihe ihres Zustands", "stack" in am.SERIES_KINDS)
ok("Seite Assets kennt die neuen Arten",
   '"stack": ("Gast-Stacks", "Gast-Stack")' in portal_src and '"runs": "führt aus"' in portal_src)

print("\n=== F. Der Wochenbericht ===")
NODE = {"node": True, "mark": s.MARK, "rows": [
    {"project": "gastdb", "title": "Gast_DB *fett*", "tenant": "kunde", "state": "running",
     "troubles": {"web": "startet immer wieder neu"}, "newer": ["postgres:16-alpine"],
     "open": None, "read": True},
    {"project": "wiki", "title": "Wiki", "tenant": "kunde", "state": "running", "troubles": {},
     "newer": [], "open": 4, "read": True}]}
md = "\n".join(report.stacks_section(NODE))
ok("Knoten: Spalten Zustand, neuer Stand, offene Korrekturen",
   "Neuer Stand verfügbar" in md and "Sicherheitskorrekturen offen" in md and "| 4 |" in md, md)
ok("Knoten: Störung beim Zustand", "web: startet immer wieder neu" in md)
ok("Knoten: unlesbar heißt unlesbar, nicht 0", "nicht lesbar" in md)
ok("fremde Namen als Text (keine Hervorhebung)", "\\*fett\\*" in md and "Gast\\_DB" in md, md)
TEN = {"node": False, "mark": s.MARK, "rows": [dict(NODE["rows"][1], newer=[], open=None)]}
mt = "\n".join(report.stacks_section(TEN))
ok("Mandant: nur Zustand und Marke (D13)",
   "Sicherheitskorrekturen" not in mt and "Neuer Stand" not in mt and s.MARK in mt, mt)
full = report.build([], ["2026-12-01"], "T", scope_is_node=True, stacks=NODE)
ok("der Bericht trägt den Abschnitt", "## Gast-Stacks" in full)
ok("ohne Gast-Stacks kein Abschnitt",
   "Gast-Stacks" not in report.build([], ["2026-12-01"], "T", scope_is_node=True))

print("\n=== G0. Docker fragen ===")
_run = a.subprocess.run


class _R:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ""


def _fake_run(answers):
    def run(cmd, *x, **k):
        return answers[cmd[1]]
    return run


a.subprocess.run = _fake_run({"ps": _R(0, "aaa\nbbb\n"),
                              "inspect": _R(1, json.dumps([{"Name": "/aaa"}]))})
ok("ein Container verschwand zwischen ps und inspect (Exit 1): die übrigen zählen",
   a.docker_inspect_all() == [{"Name": "/aaa"}]
   and a.docker_inspect_all(strict=True) == [{"Name": "/aaa"}])
a.subprocess.run = _fake_run({"ps": _R(1, ""), "inspect": _R(0, "[]")})
ok("Docker antwortet nicht: [] -- streng: None (keine Antwort, nicht 'kein Container')",
   a.docker_inspect_all() == [] and a.docker_inspect_all(strict=True) is None)
a.subprocess.run = _fake_run({"ps": _R(0, "aaa\n"), "inspect": _R(1, "")})
ok("inspect ohne Liste: keine Antwort", a.docker_inspect_all(strict=True) is None)
a.subprocess.run = _fake_run({"ps": _R(0, ""), "inspect": _R(0, "[]")})
ok("wirklich kein Container: []", a.docker_inspect_all(strict=True) == [])
a.subprocess.run = _run

print("\n=== G. Der Wirt ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_profiles(["stacks"])
a.save_tenants({"t-k": {"label": "kunde"}, "t-b": {"label": "bauer"}})
a.save_registry({"instances": {}})


def C(name, project, svc, status="running", exit_=0, policy="always", health="", restarts=0,
      vols=()):
    return {"Name": "/" + name, "Image": "sha256:" + svc, "RestartCount": restarts,
            "Config": {"Image": f"{svc}:1", "Labels": {s.PROJECT_LABEL: project,
                                                       s.SERVICE_LABEL: svc}},
            "State": {"Status": status, "Running": status == "running", "ExitCode": exit_,
                      "StartedAt": "2026-12-05T10:00:00.5Z",
                      "FinishedAt": ("2026-12-05T10:00:03Z" if svc == "mig" else
                                     "2026-12-05T13:00:00Z" if status != "running" else
                                     "0001-01-01T00:00:00Z"),
                      **({"Health": {"Status": health}} if health else {})},
            "NetworkSettings": {"Networks": {f"{project}_default": {}}},
            "HostConfig": {"PortBindings": {}, "RestartPolicy": {"Name": policy}},
            "Mounts": [{"Type": "volume", "Name": v} for v in vols]}


CONTS = [C("gast-db-1", "gast", "db", vols=["gast_db"]),
         C("gast-web-1", "gast", "web", status="exited", exit_=1),
         C("gast-mig-1", "gast", "mig", status="exited", exit_=0, policy="no"),
         C("frei-x-1", "frei", "x", status="exited", exit_=2)]
a.docker_inspect_all = lambda strict=False: CONTS
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast", "exposures": []}})
fs, _ = a.found_stacks()
ok("Docker-Bericht trägt Exit-Code, Neustarts, Regel, Volumes je Dienst",
   fs["gast"]["services"]["web"]["exit"] == 1
   and fs["gast"]["services"]["db"]["policy"] == "always"
   and fs["gast"]["services"]["db"]["mounts"] == ["gast_db"], fs["gast"]["services"]["db"])
ok("erste Minute: noch keine Meldung", a.stacks_conditions(now=10_000) == {})
eye = json.load(open(a.STACK_EYE_FILE, encoding="utf-8"))
ok("der Zustand merkt, seit wann (nur übernommene)",
   set(eye["since"]) == {"gast"} and set(eye["since"]["gast"]) == {"web"}, eye.get("since"))
ok("der fertige Auftrag (mig) ist keine Störung", "mig" not in eye["stacks"]["gast"]["troubles"])
cond = a.stacks_conditions(now=10_000 + s.GRACE)
ok("nach 3 Minuten: stack.down/gast, und nur dieser", list(cond) == ["stack.down/gast"], cond)
ok("... für den Knoten (server_admin), Text mit Mandant und Exit-Code",
   cond["stack.down/gast"]["type"] == "stack.down"
   and "kunde" in cond["stack.down/gast"]["text"]
   and "Exit-Code 1" in cond["stack.down/gast"]["text"], cond)
ok("ein gefundener, nicht übernommener Stack meldet nichts (§10.4)",
   not any("frei" in k for k in cond))
_dia = a.docker_inspect_all
a.docker_inspect_all = lambda strict=False: None if strict else []
ok("Docker antwortet nicht: die offene Lage bleibt (kein 'Behoben', kein 'nicht mehr da')",
   list(a.stacks_conditions(now=10_000 + s.GRACE + 60)) == ["stack.down/gast"])
a.docker_inspect_all = _dia
a.stack_hold(["gast"], True, now=10_000 + 500)
ok("während die eigene Sicherung hält: still", a.stacks_conditions(now=10_000 + 600) == {})
a.stack_hold(["gast"], False)
ok("nach der Sicherung: die Zeit beginnt neu (3 Minuten Ruhe)",
   a.stacks_conditions(now=10_000 + 660) == {})
ok("... und dann wieder gemeldet",
   list(a.stacks_conditions(now=10_000 + 660 + s.GRACE)) == ["stack.down/gast"])
ok("die Sicherung setzt und löst die Sperre",
   "stack_hold(list(self.order), True)" in src and "stack_hold(list(self.stopped), False)" in src)
CONTS[1] = C("gast-web-1", "gast", "web")
ok("läuft wieder: keine Bedingung -- der Zustand schließt", a.stacks_conditions(now=20_000) == {})
CONTS[0] = C("gast-db-1", "gast", "db", restarts=1)
a.stacks_conditions(now=20_060)
CONTS[0] = C("gast-db-1", "gast", "db", restarts=4)
a.stacks_conditions(now=20_120)
e2 = json.load(open(a.STACK_EYE_FILE, encoding="utf-8"))
ok("Neustart-Schleife (1 -> 4 in 2 Minuten) wird gesehen",
   e2["stacks"]["gast"]["troubles"].get("db") == "restarting", e2["stacks"])
CONTS[0] = C("gast-db-1", "gast", "db", health="unhealthy", restarts=4)
a.stacks_conditions(now=20_200)
e3 = json.load(open(a.STACK_EYE_FILE, encoding="utf-8"))
ok("die Schleife hält ihre Zeit, das Wort darf wechseln",
   e3["since"]["gast"]["db"] == e2["since"]["gast"]["db"], (e2["since"], e3["since"]))
rowsw = a.stacks_image_rows()
ok("die Lesung der Abbilder bekommt nur die übernommenen Stacks",
   {r["stack"] for r in rowsw} == {"gast"} and "frei" not in json.dumps(rowsw))
ok("die Lesung der Abbilder nimmt sie mit", "extra=stacks_image_rows()" in src)

a.assets_on = lambda tid, settings=None: tid == "t-k"
plan = a.stacks_assets_plan({})
ok("der Zwilling: nur im Mandanten des Stacks, als eigener Eintrag",
   list(plan) == ["t-k"] and list(plan["t-k"]) == ["stack:gast"]
   and plan["t-k"]["stack:gast"]["ask"] is False, plan)
ok("... mit den Störungen der letzten Lesung",
   any(x["kind"] == "stack" and x["light"] == "red"
       for x in plan["t-k"]["stack:gast"]["answer"]["assets"]))
a.assets_on = lambda tid, settings=None: False
ok("Mandant hat den Zwilling aus (RFC-0088 D2): nichts", a.stacks_assets_plan({}) == {})
ok("der Plan nimmt die Stacks auf", "stacks_assets_plan(settings).items()" in src)

_si = a.stacks_images
a.stacks_images = lambda summary=None: {"gast": {"open": 4, "newer": ["db:1"], "services": []}}
part = a.stacks_report_part(a.default_tenant_id())
ok("Bericht des Knotens: alle Stacks, mit neuem Stand und offenen Korrekturen",
   part["node"] and [r["project"] for r in part["rows"]] == ["gast"]
   and part["rows"][0]["open"] == 4 and part["rows"][0]["newer"] == ["db:1"], part)
tp = a.stacks_report_part("t-k")
ok("Bericht des Mandanten: seine Stacks, ohne Korrekturen",
   tp and not tp["node"] and tp["rows"][0]["open"] is None and tp["rows"][0]["newer"] == [], tp)
ok("Bericht eines Mandanten ohne Stack: kein Abschnitt", a.stacks_report_part("t-b") is None)
a.stacks_images = _si
ok("der Bericht bekommt den Abschnitt", "stacks=_safe_stacks_report(scope)" in src)

v = a.stacks_view()
ok("die Ansicht trägt Störungen und Abbilder je Stack",
   "troubles" in v["adopted"][0] and "images" in v["adopted"][0], v["adopted"][0].keys())
ok("Seite /stacks zeigt Störung, neuen Stand, offene Korrekturen",
   "neuer Stand verfügbar" in portal_src and "Sicherheitskorrektur(en) offen" in portal_src)
ok("Kachel des Mandanten: 'gestört', nie Korrekturen (D13)",
   '"trouble": "gestört"' in portal_src
   and "trouble = {a.get(\"project\"): bool(a.get(\"troubles\")) for a in adopted_v}" in portal_src)

a.save_stacks({})
ok("ohne übernommenen Stack: kein Zustand mehr", a.stacks_conditions(now=30_000) == {}
   and not os.path.exists(a.STACK_EYE_FILE))
a.save_profiles([])
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast", "exposures": []}})
ok("ohne Profil: nichts gelesen (§10.1)", a.stacks_conditions(now=30_100) == {}
   and a.stacks_image_rows() == [] and a.stacks_assets_plan({}) == {}
   and a.stacks_report_part(a.default_tenant_id()) is None)

print()
print("ALLE GRÜN" if not fails else f"{fails} FEHLER")
sys.exit(1 if fails else 0)
