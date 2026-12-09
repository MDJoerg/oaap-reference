#!/usr/bin/env python3
"""Eine Route ohne Anmeldung, je Instanz (RFC-0146 §14, Manifest 0.29).

Das Paket markiert eine Route `may_be_public`; der Mandanten-Admin oder der
Betreiber öffnet sie je Instanz mit zweiter Bestätigung (D18-D20):

    Manifest   may_be_public nur bool, nie auf / oder einer öffentlichen Route
    Erlaubt    public_optional_of: nicht in einer App mit Docker-Socket
    Öffnen     ohne Bestätigung abgelehnt; mit: die Route fragt /verify nicht mehr
    Satz       die gespeicherten Routen bleiben, wie das Paket sie sagt
    Eng        Editor, / und /platform/* bleiben unverändert
    Vorrang    Anmeldepflicht und Generalprobe schlagen das Öffnen
    Bremse     die geöffnete Route wird gedrosselt wie eine erklärte
    Lage       die Liste öffentlicher Routen nennt sie
    Schließen  zurück zur Site von vorher
    Update     ein Update behält das Öffnen, solange das Paket es erlaubt
    Ziele      nur Schema, Host, Port; was die Tür sonst sagt, fällt weg

Aufruf: python3 test/test_public_route_switch.py
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-public-switch-test-")
os.environ["OAAP_DATA_DIR"] = DATA
PLATFORM = os.path.join(HERE, "..", "platform")
sys.path.insert(0, PLATFORM)

import appctl as m                                            # noqa: E402

m.reload_gateway = lambda: None
m.refresh_destinations = lambda: None
os.makedirs(m.CADDY_APPS_DIR, exist_ok=True)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:600]}")


ROUTES = [{"path": "/editor", "roles": ["admin", "keyuser"]},
          {"path": "/dashboard", "roles": ["admin", "keyuser", "user"], "may_be_public": True},
          {"path": "/", "roles": ["admin", "keyuser", "user"]}]


def record(**over):
    base = {
        "app_id": "node-red", "app_name": "Node-RED", "version": "0.4.0",
        "channel": "production", "port": 8101, "container": "oaap-app-halle",
        "image": "oaap-inst/halle:0.4.0", "svc_port": 1880,
        "services": [{"service": "", "container": "oaap-app-halle",
                      "image": "oaap-inst/halle:0.4.0", "build": "", "port": 1880}],
        "routes": [dict(r) for r in ROUTES], "public_optional": ["/dashboard"],
        "storage": [], "config": [], "roles": ["admin", "keyuser", "user"], "visibility": {},
        "source": {"kind": "artifact", "version": "0.4.0",
                   "stored": "0.4.0-a.zip", "sha256": "a" * 64, "path": ""},
    }
    base.update(over)
    return base


tid = m.ensure_default_tenant()
reg = m.load_registry()
reg["instances"]["halle"] = record(tenant=tid, id="aaaaaaaaaaaa", name="halle")
reg["instances"]["halle-probe"] = record(
    tenant=tid, id="dddddddddddd", name="halle-probe", port=8104, container="oaap-app-halle-probe",
    rehearsal={"of": "halle", "code_from": "halle", "archive": "x",
               "archive_created": "2026-11-01T00:00:00Z", "created": "2026-11-18T00:00:00Z",
               "expires": "2099-01-01T00:00:00Z", "extensions": 0},
    public_opened={"/dashboard": {"since": "x", "by": "y"}})
m.save_registry(reg)


def site(name="halle"):
    m.write_app_caddy(name, m.load_registry()["instances"][name])
    with open(os.path.join(m.CADDY_APPS_DIR, f"{name}.caddy"), encoding="utf-8") as f:
        return f.read()


def block(text, head):
    out, inside = [], False
    for ln in text.splitlines():
        if ln.startswith(head):
            inside = True
            continue
        if inside:
            if ln == "\t}":
                break
            out.append(ln)
    return "\n".join(out)


def manifest(routes, **extra):
    base = {"oaap_manifest": "0.29", "app": {"id": "node-red", "name": "N", "version": "0.4.0", "type": "wrapped"},
            "services": {"nr": {"build": "nr", "port": 1880}}, "routes": routes,
            "health": {"path": "/editor/auth/login"}}
    base.update(extra)
    return base


def refused(mf):
    try:
        m.validate_manifest(mf)
        return ""
    except SystemExit:
        return m.LAST_DIE or "refused"


print("Manifest")
ok("0.29 mit may_be_public auf /dashboard ist gültig", refused(manifest([dict(r) for r in ROUTES])) == "")
ok("may_be_public muss bool sein",
   "true or false" in refused(manifest([{"path": "/d", "roles": ["user"], "may_be_public": "yes"}])))
ok("nie auf der Sammelroute /",
   "catch-all" in refused(manifest([{"path": "/", "roles": ["user"], "may_be_public": True}])))
ok("nie auf einer Route, die schon öffentlich ist",
   "public already" in refused(manifest([{"path": "/d", "roles": ["public"], "may_be_public": True},
                                         {"path": "/", "roles": ["user"]}])))
ok("public_optional_of nennt /dashboard", m.public_optional_of(manifest(ROUTES)) == ["/dashboard"])
m_sock = manifest(ROUTES)
m.manifest_wants_socket = (lambda orig: (lambda mf: mf is m_sock or orig(mf)))(m.manifest_wants_socket)
ok("... in einer App mit Docker-Socket nichts", m.public_optional_of(m_sock) == [])

print("\nVorher")
before = site()
dash = block(before, "\thandle @route_dashboard {")
ok("/dashboard fragt /verify mit Rollen", "uri /verify?roles=admin,keyuser,user" in dash, dash)

print("\nÖffnen")
try:
    m.public_switch("halle", "/dashboard", True, confirm=False, who="tester")
    ok("ohne zweite Bestätigung abgelehnt", False)
except m.PublicRouteRefused as e:
    ok("ohne zweite Bestätigung abgelehnt", "confirm" in str(e), e)
try:
    m.public_switch("halle", "/editor", True, confirm=True)
    ok("der Editor lässt sich nicht öffnen", False)
except m.PublicRouteRefused as e:
    ok("der Editor lässt sich nicht öffnen", "/dashboard" in str(e), e)
msg = m.public_switch("halle", "", True, confirm=True, who="tester")
ok("ohne Pfad gilt die eine erlaubte Route", "/dashboard" in msg and "without login" in msg, msg)
rec = m.load_registry()["instances"]["halle"]
ok("der Satz hält die Entscheidung mit wer", rec["public_opened"]["/dashboard"]["by"] == "tester", rec)
ok("die gespeicherten Routen bleiben die des Pakets", rec["routes"] == ROUTES, rec["routes"])
after = site()
dash = block(after, "\thandle @route_dashboard {")
ok("/dashboard fragt /verify nicht mehr, nur die Bremse",
   "/verify" not in dash and "/throttle" in dash, dash)
ok("/editor bleibt unverändert",
   block(after, "\thandle @route_editor {") == block(before, "\thandle @route_editor {"))
ok("/ bleibt unverändert", block(after, "\thandle {") == block(before, "\thandle {"))
ok("/platform/* bleibt unverändert",
   block(after, "\thandle /platform/* {") == block(before, "\thandle /platform/* {"))
ok("noch einmal öffnen: nichts Neues", "already" in m.public_switch("halle", "/dashboard", True, confirm=True))

with open(m.TENANT_LOG, encoding="utf-8") as f:
    LOG = [json.loads(ln) for ln in f if ln.strip()]
hit = [e for e in LOG if e.get("action") == "instance.public-route"]
ok("im Mandantenlog: OHNE Anmeldung", hit and "OHNE Anmeldung" in hit[-1]["detail"], hit)

print("\nLage und Bremse")
ok("die Liste nennt die geöffnete Route",
   m.public_route_paths(m.open_routes(rec["routes"], m.opened_paths_of(rec))) == ["/dashboard"])
ok("das Lagebild der Instanz zählt sie", "f[\"public\"] = [{\"instance\": n, \"paths\": public_route_paths(open_routes("
   in open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read())

print("\nVorrang")
m.login_required_set("halle", m.load_registry()["instances"]["halle"], True, who="tester")
strict = block(site(), "\thandle @route_dashboard {")
ok("Anmeldepflicht schlägt das Öffnen", "uri /verify?" in strict, strict)
m.login_required_set("halle", m.load_registry()["instances"]["halle"], False, who="tester")
probe = block(site("halle-probe"), "\thandle @route_dashboard {")
ok("eine Generalprobe öffnet nie, auch mit Eintrag im Satz", "uri /verify?" in probe, probe)
ok("opened_paths_of ist für die Probe leer",
   m.opened_paths_of(m.load_registry()["instances"]["halle-probe"]) == frozenset())
try:
    m.public_switch("halle-probe", "/dashboard", True, confirm=True)
    ok("Schalten an einer Generalprobe abgelehnt", False)
except m.PublicRouteRefused as e:
    ok("Schalten an einer Generalprobe abgelehnt", "rehearsal" in str(e), e)

print("\nPaket erlaubt es nicht mehr")
reg = m.load_registry()
reg["instances"]["halle"]["public_optional"] = []
m.save_registry(reg)
gone = block(site(), "\thandle @route_dashboard {")
ok("ohne Erlaubnis im Satz wirkt das Öffnen nicht", "uri /verify?" in gone, gone)
reg = m.load_registry()
reg["instances"]["halle"]["public_optional"] = ["/dashboard"]
m.save_registry(reg)

print("\nSchließen")
msg = m.public_switch("halle", "/dashboard", False, who="tester")
ok("zurück hinter die Anmeldung", "login again" in msg, msg)
ok("die Site ist wieder die von vorher", site() == before)
ok("der Satz hält nichts mehr", "public_opened" not in m.load_registry()["instances"]["halle"])

print("\nZiele")
calls = []


def fake_setup(key, inst, method, body=None, query="", actor="root", recipe=""):
    calls.append((key, method, query))
    return {"v": 1, "kind": "targets", "id": "flows", "items": [
        {"id": "mqtts broker.example.org:8883", "scheme": "mqtts", "host": "broker.example.org",
         "port": 8883, "types": ["mqtt-broker"], "nodes": 1, "path": "/geheim?token=x"},
        {"scheme": "https", "host": "bad host/with path", "port": 1},
        {"scheme": "http", "host": "api.example.org", "port": 99999, "types": ["http request"], "nodes": 2}],
        "runtime": [{"type": "http request", "nodes": 1}]}, ""


m.setup_call = fake_setup
rec = m.targets_read("halle", who="tester")
ok("die Tür wird mit kind=targets&id=flows gefragt", calls[-1] == ("halle", "GET", "kind=targets&id=flows"), calls)
ok("nur Schema, Host, Port, Typen, Knoten -- kein Pfad",
   rec["items"][0] == {"scheme": "mqtts", "host": "broker.example.org", "port": 8883,
                       "types": ["mqtt-broker"], "nodes": 1}, rec["items"])
ok("ein Host mit Pfad fällt weg, ein falscher Port wird leer",
   [t["host"] for t in rec["items"]] == ["broker.example.org", "api.example.org"]
   and rec["items"][1]["port"] is None, rec["items"])
ok("zur Laufzeit gesetzte Ziele bleiben als Typ", rec["runtime"] == [{"type": "http request", "nodes": 1}])
ok("der Satz hält die Ziele mit Zeit", m.load_registry()["instances"]["halle"]["targets"]["at"])
m.setup_call = lambda *a, **k: ({"v": 1, "kind": "targets", "state": "absent", "note": "unknown kind"}
                                if False else {"v": 1, "kind": "x"}, "")
try:
    m.targets_read("halle")
    ok("eine App ohne Ziele wird abgelehnt", False)
except m.PublicRouteRefused as e:
    ok("eine App ohne Ziele wird abgelehnt", "names no targets" in str(e), e)

print("\nWas den Schalter trägt")
SRC = open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read()
ok("ein Update behält das Öffnen, solange erlaubt", 'reg["instances"][name]["public_opened"] = keep' in SRC)
ok("... und die gelesenen Ziele", 'reg["instances"][name]["targets"] = dict(inst["targets"])' in SRC)
ok("die Installation gibt das Öffnen ausdrücklich an die Site", "opened=frozenset() if rehearsal or not inst" in SRC)
ok("die CLI kennt 'oaap app public' und 'oaap app targets'",
   'sub.add_parser("public"' in SRC and 'sub.add_parser("targets"' in SRC)
ok("der Host-Worker führt beide Portal-Aktionen aus", 'elif action in ("public", "targets"):' in SRC)
ok("Namen werden aufgelöst", '"rehearsal", "public", "targets")' in SRC)
PORTAL = open(os.path.join(PLATFORM, "services", "portal", "app.py"), encoding="utf-8").read()
ok("das Portal hat Schalter und Lesen",
   '@app.post("/instances/<name>/public")' in PORTAL and '@app.post("/instances/<name>/targets")' in PORTAL)
ok("... mit dem Haken als zweiter Bestätigung", 'request.form.get("confirm") != "yes"' in PORTAL)

print(f"\n{'ALLE PASS' if not fails else str(fails) + ' FAIL'}")
sys.exit(1 if fails else 0)
