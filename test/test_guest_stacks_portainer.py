#!/usr/bin/env python3
"""Gast-Stacks, Rest von Stufe 1 (RFC-0122 §8, oaap.apps.stacks 0.2): das
Paket `portainer` mit Docker-Socket, der lesende Adapter `portainer`, und
Übernehmen/Freigeben von der Portalseite -- ohne echten Knoten.

Festgehalten wird:
A. Docker-Socket (Laufzeit 2.46, Manifest 0.26): nur ein echtes true; ohne
   Profil `stacks` nie, auch nicht bestätigt; ohne --confirm-docker-socket
   nie; nie für eine Probe; jede Route einer solchen App nur für den
   server_admin, nie public; ältere Knoten lehnen das Paket ab
   (must_understand); das Profil bleibt, solange eine Instanz den Socket
   hält.
B. Adapter: aus Portainers Stack-Liste nur Namen der Variablen, nie
   Werte; fremde Umgebungen ausgelassen; ohne Verbindung nichts; ein
   Fehler Portainers wird Zustand, nicht Absturz; die Ansicht nennt je
   Stack, was Portainer weiß; Übernehmen merkt sich den Adapter.
C. Portalseite: nur server_admin (am Portal UND am Wirt, aus dem Eintrag
   der handelnden Person), dieselben Prüfungen wie die Kommandozeile.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import types
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-portainer-test-")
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


def M(svc_extra=None, routes=None):
    svc = {"build": "portainer", "port": 9000, "docker_socket": True}
    svc.update(svc_extra or {})
    return {"oaap_manifest": "0.26", "must_understand": ["docker_socket"],
            "app": {"id": "portainer", "name": "P", "version": "0.1.0", "type": "wrapped"},
            "services": {"portainer": svc},
            "routes": routes or [{"path": "/", "roles": ["admin"]}]}


print("=== A. Docker-Socket ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_profiles([])
src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
try:
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        a.validate_manifest({**M({"docker_socket": "yes"}), "health": {"path": "/"}})
    got = ""
except SystemExit:
    got = a.LAST_DIE
ok("Manifest: docker_socket nur als true/false (ein 'yes' ist ein Tippfehler)",
   "docker_socket: true or false" in got, got)
try:
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        a.validate_manifest({**M(), "health": {"path": "/"}})
    got = ""
except SystemExit:
    got = a.LAST_DIE
ok("... ein echtes true mit must_understand ist gültig", got == "", got)
ok("must_understand kennt docker_socket (ältere Knoten lehnen das Paket ab)",
   "docker_socket" in a.MANIFEST_FEATURES and a.MANIFEST_MINOR >= 26)
why = a.socket_refusal(M(), None, False, True)
ok("ohne Profil 'stacks': abgelehnt, AUCH bestätigt (§10.1)",
   "profile 'stacks'" in why, why)
a.save_profiles(["stacks"])
why = a.socket_refusal(M(), None, False, False)
ok("mit Profil, ohne Bestätigung: abgelehnt, nennt --confirm-docker-socket",
   "--confirm-docker-socket" in why and "root" in why, why)
ok("mit Profil und Bestätigung: frei", a.socket_refusal(M(), None, False, True) == "")
ok("eine Probe wird nicht gefragt (bekommt den Socket nie)",
   a.socket_refusal(M(), None, True, False) == "")
held = {"services": [{"service": "", "container": "c", "docker_socket": True}]}
ok("ein Neuausrollen, das den Socket schon hält, fragt nicht erneut",
   a.socket_refusal(M(), held, False, False) == "")
ok("eine App ohne Socket: nie gefragt",
   a.socket_refusal(M({"docker_socket": False}), None, False, False) == "")

ok("docker run: genau der Socket, nur bei echtem true",
   a.socket_args({"docker_socket": True}) == ["-v", "/var/run/docker.sock:/var/run/docker.sock"])
ok("... ein 'yes' oder 1 im Eintrag öffnet nichts",
   a.socket_args({"docker_socket": "yes"}) == [] and a.socket_args({"docker_socket": 1}) == [])
ok("... nie für eine Probe", a.socket_args({"docker_socket": True}, rehearsal=True) == [])
a.save_profiles([])
ok("... nie ohne Profil (auch wenn der Eintrag es sagt)",
   a.socket_args({"docker_socket": True}) == [])
a.save_profiles(["stacks"])

r = a.socket_routes([{"path": "/", "roles": ["admin", "user"]},
                     {"path": "/pub", "roles": ["public"]}])
ok("jede Route nur für den server_admin, auch eine 'public' (§5.3)",
   all(x["roles"] == ["server_admin"] for x in r) and len(r) == 2, r)
mm = {**M(), "health": {"path": "/"}}
with contextlib.redirect_stdout(io.StringIO()):
    a.validate_manifest(mm)
ok("die Manifestprüfung (die Tür jedes Wegs hinein) schreibt die Routen um -- "
   "Hüllenvergleich, Site, Eintrag und Kachel lesen dieselben (gemessen 05.12.)",
   mm["routes"] == [{"path": "/", "roles": ["server_admin"]}], mm["routes"])
ok("Neuerstellen: der Socket kommt aus demselben Eintrag wie tun",
   "tun = tun + socket_args(s, rehearsal=" in src)

a.save_tenants({"t-def": {"label": "default"}, "t-k": {"label": "kunde"}})
a.save_registry({"instances": {"default-portainer": {
    "tenant": "t-def", "name": "portainer", "container": "oaap-app-default-portainer",
    "services": [{"service": "", "container": "oaap-app-default-portainer",
                  "docker_socket": True}]}}})
try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        a.cmd_node(types.SimpleNamespace(action="remove-profile", profile="stacks"))
    got = ""
except SystemExit:
    got = a.LAST_DIE
ok("Profil 'stacks' nicht entfernbar, solange eine Instanz den Socket hält",
   "Docker socket" in got and "stacks" in a.load_profiles(), got)

pkg = os.path.join(HERE, "..", "..", "oaap-apps", "apps", "portainer", "oaap-app.yaml")
if os.path.exists(pkg):
    import yaml
    pm = yaml.safe_load(open(pkg, encoding="utf-8"))
    ok("das Paket portainer: Socket, must_understand, kein public",
       pm["services"]["portainer"].get("docker_socket") is True
       and "docker_socket" in pm.get("must_understand", [])
       and not any("public" in rt["roles"] for rt in pm["routes"]), pm)
else:
    print("SKIP  Paket portainer (oaap-apps nicht daneben)")

print("\n=== B. Adapter portainer ===")
API = [{"Id": 3, "Name": "Gast", "EndpointId": 1, "Status": 1,
        "Env": [{"name": "DB_PASSWORD", "value": "geheim-123"}, {"name": "TZ", "value": "x"}],
        "GitConfig": {"URL": "https://git.example/g.git", "ReferenceName": "refs/heads/main",
                      "ConfigFilePath": "compose.yaml", "ConfigHash": "abc123def456"}},
       {"Id": 4, "Name": "anderswo", "EndpointId": 2, "Status": 1, "Env": []},
       {"Id": 5, "Name": "fremd", "EndpointId": 1, "Status": 2}]
sm = s.portainer_summary(API, 1)
ok("Stack-Name klein = Compose-Projekt; fremde Umgebung ausgelassen",
   sorted(sm) == ["fremd", "gast"], sm)
ok("Variablen: nur Namen", sm["gast"]["env"] == ["DB_PASSWORD", "TZ"], sm["gast"])
ok("... kein Wert irgendwo im Ergebnis", "geheim-123" not in json.dumps(sm))
ok("Git und Commit, Zustand", sm["gast"]["git"]["commit"] == "abc123def456"
   and sm["fremd"]["status"] == "inactive" and sm["fremd"]["git"] is None, sm)

ok("ohne Verbindung: nichts, kein Aufruf", a.portainer_stacks() == ({}, {}))
a.save_portainer({"instance": "default-portainer", "endpoint": 1, "version": "2.45.4",
                  "token": "ptr_SECRET", "token_id": 7})
ok("die Datei mit dem Token liest nur root (0600)",
   (os.stat(a.PORTAINER_FILE).st_mode & 0o077) == 0 if os.name != "nt" else True)
CALLS = []
a._portainer_base = lambda key, inst=None: "http://172.16.0.9:9000"


def fake_call(base, path, method="GET", body=None, token="", jwt="", timeout=5):
    CALLS.append((path, method, token))
    if path == "/api/stacks":
        return API
    raise AssertionError(path)


a._portainer_call = fake_call
pv, st = a.portainer_stacks()
ok("verbunden: Stacks dieses Knotens, Zustand ohne Fehler",
   sorted(pv) == ["fremd", "gast"] and st.get("connected") and not st.get("error"), st)
ok("... nur gelesen (GET), mit dem Token im Kopf",
   CALLS == [("/api/stacks", "GET", "ptr_SECRET")], CALLS)


def broken(*x, **k):
    raise urllib.error.HTTPError("u", 401, "no", {}, None)


a._portainer_call = broken
pv, st = a.portainer_stacks()
ok("Portainer weist ab: Zustand mit Fehler, kein Absturz",
   pv == {} and "401" in st.get("error", ""), st)
a._portainer_call = fake_call

CONTAINERS = [{"Name": "/gast-web-1", "Config": {"Labels": {
    s.PROJECT_LABEL: "gast", s.SERVICE_LABEL: "web"}, "Image": "nginx:1"},
    "State": {"Status": "running"}, "NetworkSettings": {"Networks": {"gast_default": {}}},
    "HostConfig": {"PortBindings": {}}, "Mounts": []}]
a.docker_inspect_all = lambda: CONTAINERS
MEMBERS = {}
a.connect_gateway = lambda net: MEMBERS.setdefault(net, set()).add(a.GATEWAY_CONTAINER)
a.network_members = lambda net: sorted(MEMBERS.get(net, set()))
a.reload_gateway = lambda: None
TA = []
a.audit_tenant = lambda *x, **k: TA.append((x, k))
with open(a.EXTERNAL_FILE, "w", encoding="utf-8") as f:
    json.dump({"host": "node.example", "edge": ""}, f)
v = a.stacks_view()
ok("Ansicht: der gefundene Stack nennt, was Portainer weiß; der Adapter steht oben",
   v["found"][0]["portainer"]["id"] == 3 and v["portainer"]["version"] == "2.45.4", v)
ok("... und kein Token in der Ansicht für das Portal", "ptr_SECRET" not in json.dumps(v))

print("\n--- connect: neu verbinden (gemessen 05.12.: frische Datenbank, gleiche Token-Nummer)")
CC = []


def connect_call(base, path, method="GET", body=None, token="", jwt="", timeout=5):
    CC.append((method, path))
    if path == "/api/system/status":
        return {"Version": "2.45.4"}
    if path == "/api/auth":
        return {"jwt": "J"}
    if path == "/api/users/me":
        return {"Id": 1}
    if path == "/api/settings":
        return {"EnableTelemetry": method == "GET"}
    if path == "/api/endpoints":
        return [{"Id": 1, "Name": "primary", "URL": "unix:///var/run/docker.sock"}]
    if path == "/api/users/1/tokens" and method == "POST":
        return {"rawAPIKey": "ptr_NEW", "apiKey": {"id": 7}}
    if path.startswith("/api/users/1/tokens/") and method == "DELETE":
        return {}
    if path == "/api/stacks":
        return API
    raise AssertionError(path)


a._portainer_call = connect_call
a._portainer_password = lambda key, inst: "pw"
with contextlib.redirect_stdout(io.StringIO()):
    lines = a.portainer_connect("default-portainer", who="anna")
i_del = CC.index(("DELETE", "/api/users/1/tokens/7")) if ("DELETE", "/api/users/1/tokens/7") in CC else 99
i_new = CC.index(("POST", "/api/users/1/tokens"))
ok("das alte Token wird VOR dem neuen gelöscht -- nie das gerade gemachte",
   i_del < i_new and a.load_portainer()["token"] == "ptr_NEW", CC)
WRITES = [(m, p) for m, p in CC if m in ("POST", "PUT", "DELETE")]
ok("... sonst schreibt connect nichts in Portainer außer dem Telemetrie-Schalter",
   set(p for _m, p in WRITES) <= {"/api/auth", "/api/settings", "/api/users/1/tokens",
                                  "/api/users/1/tokens/7"}
   and ("PUT", "/api/settings") in WRITES, WRITES)
ok("... und kein Kennwort, kein Token in dem, was connect sagt",
   "ptr_NEW" not in " ".join(lines) and " pw " not in f" {' '.join(lines)} ", lines)
a._portainer_call = fake_call

print("\n=== C. Portalseite ===")
ok("Wirt: ein tenant_admin wird abgewiesen, auch wenn die Anfrage anderes sagt",
   a.stacks_job({"op": "adopt", "args": {"project": "gast", "tenant": "kunde"}},
                "lisa", "tenant_admin")[0] is False and a.load_stacks() == {})
good, msg = a.stacks_job({"op": "adopt", "args": {"project": "gast", "tenant": "kunde",
                                                  "title": "Gast"}}, "anna", "server_admin")
ok("Wirt: server_admin übernimmt von der Seite", good and "kunde" in msg, msg)
ok("... der Adapter wird gemerkt (Portainer kennt den Stack)",
   a.load_stacks()["gast"]["adapter"] == "portainer", a.load_stacks())
good, msg = a.stacks_job({"op": "expose", "args": {"project": "gast", "name": "gastweb",
                                                   "service": "web", "port": "80",
                                                   "access": "public"}},
                         "anna", "server_admin")
ok("Wirt: public ohne zweite Bestätigung auch von der Seite abgewiesen",
   not good and "Bestätigung" in msg, msg)
good, msg = a.stacks_job({"op": "expose", "args": {"project": "gast", "name": "gastweb",
                                                   "service": "web", "port": "80"}},
                         "anna", "server_admin")
ok("Wirt: Freigabe von der Seite, Protokoll mit der Person",
   good and TA[-1][0][:2] == ("stack.exposed", "t-k") and TA[-1][1]["who"] == "anna",
   (msg, TA[-1:]))
good, msg = a.stacks_job({"op": "retire", "args": {"project": "gast"}}, "anna", "server_admin")
ok("Wirt: nicht mehr übernehmen von der Seite", good and a.load_stacks() == {}, msg)
ok("die Warteschlange kennt die Aktion 'stacks' mit der Rolle aus dem Eintrag",
   'ok, msg = stacks_job(req, actor, act_role)' in src)

try:
    import flask  # noqa: F401
    have_flask = True
except ImportError:
    have_flask = False
if not have_flask:
    print("SKIP  Portal (flask fehlt lokal) -- läuft im Linux-Container")
else:
    os.environ.setdefault("OAAP_PORTAL_TEST", "1")
    sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
    import app as p                                           # noqa: E402
    Q = []
    p._queue_and_wait = lambda name, payload, wait: Q.append(payload) or {"ok": True,
                                                                          "message": "ja"}
    with p.app.test_request_context("/stacks/act", method="POST",
                                    data={"op": "adopt", "project": "gast"}):
        p.caller_roles = lambda: {"tenant_admin"}
        r = p.stacks_act()
        ok("Portal: tenant_admin darf nicht posten", isinstance(r, tuple) and r[1] == 403
           and Q == [])
    with p.app.test_request_context("/stacks/act", method="POST",
                                    data={"op": "retire", "project": "gast"}):
        p.caller_roles = lambda: {"server_admin"}
        r = p.stacks_act()
        ok("Portal: 'nicht mehr übernehmen' nur mit „wirklich“",
           Q == [] and "wirklich" in r.headers.get("Location", ""), r.headers)
    with p.app.test_request_context("/stacks/act", method="POST",
                                    data={"op": "expose", "project": "gast", "name": "w",
                                          "service": "web", "port": "80",
                                          "confirm_public": "1"}):
        r = p.stacks_act()
        ok("Portal: geht als Aktion 'stacks' an den Wirt, Bestätigung als Wahrheitswert",
           Q and Q[-1]["action"] == "stacks" and Q[-1]["args"]["confirm_public"] is True, Q)
    p.STACKS_VIEW_FILE = a.STACKS_VIEW_FILE
    p.node_profiles = lambda: ["stacks"]
    p.load_tenants = a.load_tenants
    with open(a.STACKS_VIEW_FILE, "w", encoding="utf-8") as f:
        json.dump({"at": "jetzt", "portainer": {"connected": True, "instance": "portainer",
                                                "version": "2.45.4"},
                   "adopted": [{"project": "gast", "title": "<i>Gast</i>", "tenant_label": "kunde",
                                "state": "running", "exposures": [], "hosts": {},
                                "services": {"web": {}}, "portainer": {"id": 3, "env": ["X"],
                                                                       "git": None}}],
                   "found": [{"project": "neu", "state": "running", "services": {"db": {"image": "pg"}},
                              "volumes": [], "open": [], "portainer": {"id": 5}}],
                   "singles": []}, f)
    with p.app.test_request_context("/stacks"):
        p.caller_roles = lambda: {"server_admin"}
        p.page = lambda body, title, nav, **kw: p.render_template_string(body, **kw)
        html = p.stacks_page()
        ok("Seite: Adapterzeile, Übernehmen mit Mandantenwahl, Freigeben mit Diensten",
           "Portainer 2.45.4" in html and 'value="adopt"' in html and "<option>kunde</option>" in html
           and 'value="expose"' in html and "<option>web</option>" in html
           and 'value="retire"' in html, html[:1500])
        ok("... Fremdinhalt bleibt Text", "&lt;i&gt;Gast&lt;/i&gt;" in html)

print("")
print("ALLE GRÜN" if not fails else f"{fails} FEHLGESCHLAGEN")
sys.exit(1 if fails else 0)
