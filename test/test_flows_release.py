#!/usr/bin/env python3
"""Flows Test -> Produktion (RFC-0146 §13, D13-D17, reference 0.1.491).

Festgehalten werden die Regeln, ohne Docker und ohne Knoten: die
Einrichtungstüren von Node-RED und Forgejo sind nachgebaut.

- `flows connect`: nur eine Testinstanz, nur ein Forgejo desselben
  Mandanten; die Plattform verbindet beide per App-Link (D17), trägt den
  öffentlichen Schlüssel der Testinstanz als schreibenden, den der
  Produktion als lesenden ein und gibt beiden dieselbe interne SSH-Adresse.
- Promotion (D14): nur ein deployter, committeter und gepushter Stand geht;
  sonst lehnt sie ab, BEVOR etwas installiert ist. Danach bekommt die
  Produktion genau diesen Commit; eine neu entstandene Produktion bekommt
  erst Link, Leseschlüssel und Adresse.
- `flows release --previous` geht auf den vorigen Commit.
- Über die Türen geht nie ein Geheimnis, nur öffentliche Schlüssel.

Aufruf: python3 test/test_flows_release.py
"""
import contextlib
import io
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-flows-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as m  # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
links = []
m.setup_link_network = lambda reg, a, b: links.append(tuple(sorted((a, b)))) or ""
m.time.sleep = lambda s: None
os.makedirs(m.APPS_DIR, exist_ok=True)
m.ensure_default_tenant()
INV, _ = m.tenant_create("inv1")
OTHER, _ = m.tenant_create("andere")

H = "a" * 40
H2 = "b" * 40


class Door:
    """Was die Türen von Node-RED (git, release) und Forgejo (repo) antworten."""

    def __init__(self):
        self.nr = {}      # key -> state
        self.repos = {}
        self.calls = []

    def nr_state(self, key):
        return self.nr.setdefault(key, {"public_key": f"ssh-ed25519 {'K' * 60}{key}", "remote": "",
                                        "project": "", "head": "", "clean": False, "promotable": False,
                                        "release": None})

    def __call__(self, key, inst, method, body=None, query="", actor="root", recipe=""):
        self.calls.append((key, method, body, query))
        if inst.get("app_id") == "forgejo":
            out = []
            for it in body["items"]:
                assert it["kind"] == "repo"
                r = self.repos.setdefault(it["id"], {})
                r.update({k: it[k] for k in ("writer", "reader") if k in it})
                out.append({"kind": "repo", "id": it["id"], "result": "made", "note": "ok"})
            return {"v": 1, "results": out}, ""
        st = self.nr_state(key)
        if method == "GET":
            return dict(st, v=1, kind="git", id="remote"), ""
        out = []
        for it in body["items"]:
            if it["kind"] == "git":
                st["remote"] = it["url"]
                out.append({"kind": "git", "id": "remote", "result": "made", "note": ""})
            elif it["kind"] == "release":
                st["release"] = {"commit": it["id"]}
                out.append({"kind": "release", "id": it["id"], "result": "made", "note": "loaded"})
        return {"v": 1, "results": out}, ""


door = Door()
m.setup_call = door


def add(key, app, tenant, channel="production", name=None, **kw):
    reg = m.load_registry()
    reg["instances"][key] = dict({"app_id": app, "version": "0.3.0", "channel": channel,
                                  "tenant": tenant, "name": name or key.split("-", 1)[1],
                                  "container": f"oaap-app-{key}" + ("-web" if app == "forgejo" else ""),
                                  "setup": {"path": "/oaap/setup"}, "id": m.new_instance_id()}, **kw)
    m.save_registry(reg)


add("inv1-halle-test", "node-red", INV, "test")
add("inv1-git", "forgejo", INV)
add("andere-git", "forgejo", OTHER)
add("inv1-flows", "node-red", INV)


def refused(fn, *a, **kw):
    try:
        fn(*a, **kw)
        return ""
    except m.FlowsRefused as e:
        return str(e)


print("connect")
ok("ein fremder Forgejo wird abgewiesen", "another tenant" in refused(m.flows_connect, "inv1-halle-test", "andere-git"))
ok("eine Produktionsinstanz schreibt kein Repository (D15)", "not a test instance" in refused(m.flows_connect, "inv1-flows", "inv1-git"))
ok("kein Forgejo, kein Repository", "not a Forgejo" in refused(m.flows_connect, "inv1-halle-test", "inv1-flows"))
said = m.flows_connect("inv1-halle-test", "inv1-git", who="ev23-ta")
ok("Repository <mandant>/<name ohne -test>", "inv1/halle" in door.repos, door.repos)
ok("schreibender Schlüssel = der der Testinstanz", door.repos["inv1/halle"]["writer"].endswith("inv1-halle-test"))
ok("noch keine Produktion: kein lesender", "reader" not in door.repos["inv1/halle"])
ok("App-Link Testinstanz <-> Forgejo (D17)", ("inv1-git", "inv1-halle-test") in links, links)
ok("die Adresse ist die interne SSH-Adresse des Forgejo-Containers",
   door.nr["inv1-halle-test"]["remote"] == "ssh://git@oaap-app-inv1-git-web/inv1/halle.git", door.nr["inv1-halle-test"])
reg = m.load_registry()
ok("der Eintrag merkt sich Forgejo und Repository",
   reg["instances"]["inv1-halle-test"]["flows"] == {"forgejo": "inv1-git", "repo": "inv1/halle"})
ok("und der Link steht im Register", "inv1-git" in reg["instances"]["inv1-halle-test"]["links"])
secrets = [c for c in door.calls if c[2] and any(k in str(c[2]).lower() for k in ("token", "secret", "password", "private"))]
ok("über die Türen geht kein Geheimnis", not secrets, secrets)

print("")
print("Promotion (D14)")
st = door.nr_state("inv1-halle-test")
ok("ohne Projekt: abgelehnt", "no active Node-RED project" in refused(m.flows_promotable, "inv1-halle-test"))
st.update({"project": "halle", "head": H, "clean": False})
ok("deployt, nicht committet: abgelehnt", "not committed" in refused(m.flows_promotable, "inv1-halle-test"))
st.update({"clean": False, "running_is_head": False})
ok("läuft anders als der Commit: abgelehnt mit eigenem Satz (F15)", "runs other flows" in refused(m.flows_promotable, "inv1-halle-test"))
st.update({"running_is_head": True})
st.update({"clean": True, "promotable": False, "push_error": ""})
ok("committet, nicht gepusht: abgelehnt", "not pushed" in refused(m.flows_promotable, "inv1-halle-test"))
st.update({"promotable": True, "pushed": True})
ok("deployt, committet, gepusht: dieser Commit", m.flows_promotable("inv1-halle-test") == H)
ok("eine Instanz ohne Flows in Git: nichts mitzunehmen", m.flows_promotable("inv1-flows") == "")

# promote_artifact fragt vor der Installation
installed = []
m.promotion_review = lambda reg, s, t: ("/pkg.zip", {"app": {"id": "node-red", "version": "0.3.0"}}, [])


def _install(key, *a, **kw):
    installed.append(key)
    if key not in m.load_registry()["instances"]:
        add(key, "node-red", INV, "production", name=kw["permit"]["name"])
    return "0.3.0", "f" * 40


m.install_artifact = _install
st.update({"clean": False})
try:
    m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
    why = ""
except m.PromotionRefused as e:
    why = str(e)
ok("nicht committet: die Promotion lehnt ab, bevor etwas installiert ist", "not committed" in why and not installed, (why, installed))
st.update({"clean": True})
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    v, sha, notes, key = m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
ok("installiert als inv1-halle", key == "inv1-halle" and installed == ["inv1-halle"], (key, installed))
ok("die neue Produktion ist mit Forgejo verbunden", ("inv1-git", "inv1-halle") in links, links)
ok("ihr Schlüssel steht als lesender im Repository", door.repos["inv1/halle"]["reader"].endswith("inv1-halle"))
ok("der schreibende bleibt der der Testinstanz", door.repos["inv1/halle"]["writer"].endswith("inv1-halle-test"))
ok("sie bekommt dieselbe Adresse", door.nr["inv1-halle"]["remote"] == door.nr["inv1-halle-test"]["remote"])
ok("und genau den Commit", door.nr["inv1-halle"]["release"] == {"commit": H}, door.nr["inv1-halle"])
rec = m.load_registry()["instances"]["inv1-halle"]["flows"]
ok("das Register nennt den Commit und wer", rec["commit"] == H and rec["by"] == "ev23-ta", rec)
ok("die Ausgabe sagt es", "runs commit aaaaaaaaaaaa" in buf.getvalue(), buf.getvalue())

print("")
print("nächste Freigabe und zurück")
st.update({"head": H2})
with contextlib.redirect_stdout(io.StringIO()):
    m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
rec = m.load_registry()["instances"]["inv1-halle"]["flows"]
ok("zweiter Commit, der erste als voriger", rec["commit"] == H2 and rec["previous"] == H, rec)
n = len([c for c in door.calls if c[0] == "inv1-git"])
m.flows_release("inv1-halle", H, who="ev23-ta")
rec = m.load_registry()["instances"]["inv1-halle"]["flows"]
ok("zurück auf den vorigen", rec["commit"] == H and rec["previous"] == H2 and door.nr["inv1-halle"]["release"] == {"commit": H}, rec)
ok("eine verbundene Produktion fragt Forgejo nicht noch einmal", len([c for c in door.calls if c[0] == "inv1-git"]) == n)

print("")
print("Fehler nach der Installation")
door.nr["inv1-halle"]["release"] = None
orig = door.__call__


def _fail(key, inst, method, body=None, query="", actor="root", recipe=""):
    if key == "inv1-halle" and method == "POST" and body["items"][0]["kind"] == "release":
        return {"v": 1, "results": [{"kind": "release", "id": body["items"][0]["id"], "result": "refused",
                                     "note": "fetch failed: Connection refused"}]}, ""
    return door(key, inst, method, body, query, actor, recipe)


m.setup_call = _fail
try:
    m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
    why = ""
except m.PromotionRefused as e:
    why = str(e)
ok("gleiche Version: nur Flows, ein Fehler ist eine Ablehnung mit Satz", "fetch failed" in why, why)
reg = m.load_registry()
reg["instances"]["inv1-halle"]["version"] = "0.2.1"
m.save_registry(reg)
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
ok("neues Paket: es bleibt installiert, die Ausgabe sagt, wie es weitergeht",
   "WARNING" in buf.getvalue() and "oaap app flows release inv1-halle" in buf.getvalue(), buf.getvalue())
m.setup_call = door

print("")
print("nur Flows (F14): gleiche Paketversion")
reg = m.load_registry()
reg["instances"]["inv1-halle"]["version"] = "0.3.0"   # das letzte Paket ist installiert
m.save_registry(reg)
ok("die Produktion läuft 0.3.0 wie das getestete Paket", reg["instances"]["inv1-halle"]["version"] == "0.3.0")
H3 = "c" * 40
st.update({"head": H3})
n_inst = len(installed)
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    v, sha, notes, key = m.promote_artifact("inv1-halle-test", "halle", who="ev23-ta")
ok("nichts wird installiert", len(installed) == n_inst, installed)
ok("die Produktion bekommt den Commit", door.nr["inv1-halle"]["release"] == {"commit": H3})
ok("der Aufrufer erfährt: nur Flows", m.LAST_PROMOTION_FLOWS_ONLY and sha == H3 and notes == [], (sha, notes))
ok("die Ausgabe sagt es", "Flows only" in buf.getvalue(), buf.getvalue())
del reg["instances"]["inv1-halle-test"]["flows"]
m.save_registry(reg)
try:
    m.promotion_review(m.load_registry(), "inv1-halle-test", "halle")
    why = ""
except m.PromotionRefused as e:
    why = str(e)
m.promotion_review = lambda reg, s, t: ("/pkg.zip", {"app": {"id": "node-red", "version": "0.3.0"}}, [])
src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("die Versionsregel gibt nur mit Flows in Git nach (Quelltext)",
   'if new == running and (src.get("flows") or {}).get("repo"):' in src)

print("")
print("Quelltext: eine Installation behält flows")
src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("_install_from_dir übernimmt flows aus dem alten Eintrag (nicht in einer Probe)",
   'reg["instances"][name]["flows"] = dict(inst["flows"])' in src)

print("")
print("FAILED: %d" % fails if fails else "ALL PASSED")
sys.exit(1 if fails else 0)
