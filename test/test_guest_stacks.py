#!/usr/bin/env python3
"""Gast-Stacks Stufe 1 (RFC-0122, oaap.apps.stacks): finden, übernehmen,
freigeben -- gegen ein nachgebautes Docker, ohne echten Knoten.

Festgehalten wird:
A. Finden (stacks.discover): fremde Compose-Projekte ja; eigene NIE --
   Projekt `oaap`, Label `oaap.instance`, Containername aus der Registry;
   ein fremder Container mit dem Präfix `oaap-app-` bleibt FREMD (§1.5 M5).
   Offene Ports, Volumes, Socket, einzelne Container.
B. Freigabe-Regeln (stacks.check_exposure): nur Dienste des Stacks, nie
   Socket/Portainer, public nur mit zweiter Bestätigung, Rollen geprüft.
C. Der Wirt (appctl): ohne Profil nichts gelesen, nur server_admin,
   ein Mandant je Stack, ein Namensraum je Mandant (Instanz <-> Stack in
   beide Richtungen), Gateway tritt dem Netz bei und verlässt es wieder,
   die Site geht an den CONTAINERnamen, ohne Identitätsköpfe, 503 bei
   Ausfall, Protokoll des Mandanten, Heilung bei neuem Netz,
   Profil nicht entfernbar solange übernommen, Label am App-Container.
D. Portal: Kachel mit Hinweis nur für den eigenen Mandanten, Seite nur
   für server_admin, Fremdinhalt als Text.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-test-")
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
    except SystemExit as e:
        return a.LAST_DIE if e.code == 1 else str(e)
    return ""


def C(name, project=None, service=None, labels=None, state="running", image="nginx:1",
      nets=("x_default",), ports=None, mounts=()):
    lab = dict(labels or {})
    if project:
        lab[s.PROJECT_LABEL] = project
        lab[s.SERVICE_LABEL] = service or name
    return {"Name": "/" + name, "Config": {"Labels": lab, "Image": image},
            "State": {"Status": state},
            "NetworkSettings": {"Networks": {n: {} for n in nets}},
            "HostConfig": {"PortBindings": ports or {}}, "Mounts": list(mounts)}


print("=== A. Finden ===")
CONTAINERS = [
    C("oaap-gateway-1", "oaap", "gateway"),
    C("oaap-app-wiki", labels={s.OWN_LABEL: "wiki"}),
    C("oaap-app-alt"),                                   # registry name, no label (old)
    C("oaap-app-fremd", "fremd", "web", nets=("fremd_default",)),   # foreign, own prefix!
    C("gast-db-1", "gast", "db", image="postgres:16", nets=("gast_default",),
      mounts=[{"Type": "volume", "Name": "gast_pg"}]),
    C("gast-web-1", "gast", "web", nets=("gast_default",),
      ports={"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]},
      mounts=[{"Type": "bind", "Source": "/srv/gast/html"}]),
    C("gast-admin-1", "gast", "admin", image="portainer/portainer-ce:lts",
      nets=("gast_default",), mounts=[{"Type": "bind", "Source": "/var/run/docker.sock"}]),
    C("einzeln"),
]
found, singles = s.discover(CONTAINERS, {"oaap-app-alt"})
ok("ein fremdes Projekt wird gefunden, mit seinen Diensten",
   sorted(found.get("gast", {}).get("services", {})) == ["admin", "db", "web"], found)
ok("OAAPs eigene nie: Projekt oaap, Label oaap.instance, Name aus der Registry",
   "oaap" not in found and all("oaap-app-wiki" != n for n in singles)
   and "oaap-app-alt" not in singles, (found.keys(), singles))
ok("aber ein fremder Container mit dem Präfix oaap-app- bleibt fremd (§1.5 M5)",
   "fremd" in found, found.keys())
ok("offener Port am Gateway vorbei wird gemeldet", found["gast"]["open"] == ["web: 8080->80/tcp"],
   found["gast"]["open"])
ok("Volumes und absolute Pfade, der Socket nicht als Pfad",
   found["gast"]["volumes"] == ["gast_pg"] and found["gast"]["binds"] == ["/srv/gast/html"],
   found["gast"])
ok("einzelne Container ohne Projekt: gelistet, nicht als Stack", singles == ["einzeln"], singles)
ok("Zustand: läuft / teilweise / weg", s.stack_state(found["gast"]) == "running"
   and s.stack_state(None) == "gone")

print("\n=== B. Freigabe-Regeln ===")
g = found["gast"]
ok("Dienst außerhalb des Stacks: abgelehnt",
   "kein Dienst" in refused(s.check_exposure, g, "nope", 80, "tenant"))
ok("Dienst mit Socket bzw. Portainer: nie",
   "Socket" in refused(s.check_exposure, g, "admin", 9000, "tenant"))
ok("public ohne zweite Bestätigung: abgelehnt",
   "zweite Bestätigung" in refused(s.check_exposure, g, "web", 80, "public"))
ok("public mit Bestätigung geht", s.check_exposure(g, "web", 80, "public", (), True)[2] == "public")
ok("roles ohne bekannte Rolle: abgelehnt",
   "Rollen" in refused(s.check_exposure, g, "web", 80, "roles", ["chef"]))
ok("Port außerhalb 1..65535: abgelehnt", "Port" in refused(s.check_exposure, g, "web", 0, "tenant"))
ok("Name mit Großbuchstaben/Punkt: abgelehnt", refused(s.check_name, "Gast.App") != "")
ok("Zugang tenant = jede Rolle einer Person des Mandanten",
   s.route_roles({"access": "tenant"}) == ["user", "keyuser", "admin"]
   and s.route_roles({"access": "public"}) == ["public"])

print("\n=== C. Der Wirt ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_tenants({"t-def": {"label": "default"}, "t-k": {"label": "kunde"},
                "t-b": {"label": "bauer"}})
a.save_registry({"instances": {"kunde-wiki": {"tenant": "t-k", "name": "wiki",
                                              "container": "oaap-app-alt"}}})
with open(a.EXTERNAL_FILE, "w", encoding="utf-8") as f:
    json.dump({"host": "node.example", "edge": ""}, f)
DOCKER = {"containers": CONTAINERS, "members": {}, "calls": []}


def fake_run(cmd, *x, **k):
    DOCKER["calls"].append(list(cmd))
    out = ""
    if cmd[:3] == ["docker", "ps", "-aq"]:
        out = "\n".join(c["Name"].lstrip("/") for c in DOCKER["containers"])
    elif cmd[:2] == ["docker", "inspect"]:
        out = json.dumps(DOCKER["containers"])
    elif cmd[:3] == ["docker", "network", "connect"]:
        DOCKER["members"].setdefault(cmd[-2], set()).add(cmd[-1])
    elif cmd[:3] == ["docker", "network", "disconnect"]:
        DOCKER["members"].get(cmd[3], set()).discard(cmd[4])
    return types.SimpleNamespace(returncode=0, stdout=out, stderr="")


a.subprocess.run = fake_run
a.run = lambda cmd, **k: fake_run(cmd)
a.network_members = lambda net: sorted(DOCKER["members"].get(net, set()))
RELOADS = []
a.reload_gateway = lambda: RELOADS.append(1)
TA = []
real_audit = a.audit_tenant
a.audit_tenant = lambda *x, **k: TA.append((x, k))

ok("ohne Profil: nichts gelesen, kein docker-Aufruf",
   a.found_stacks() == ({}, []) and not any(c[:2] == ["docker", "inspect"]
                                            for c in DOCKER["calls"]))
ok("ohne Profil: übernehmen abgelehnt",
   "Profil 'stacks'" in refused(a.stack_adopt, "gast", "kunde"))
a.save_profiles(["stacks"])
ok("nur der server_admin übernimmt",
   "server_admin" in refused(a.stack_adopt, "gast", "kunde", role="tenant_admin"))
ok("unbekannter Mandant: abgelehnt", "Mandant" in refused(a.stack_adopt, "gast", "gibtsnicht"))
ok("ein nicht gefundenes Projekt: abgelehnt", refused(a.stack_adopt, "nix", "kunde") != "")
rec = a.stack_adopt("gast", "kunde", "Gast-Wiki", "ein Test", who="anna", role="server_admin")
ok("übernommen für genau einen Mandanten, ohne Freigabe",
   rec["tenant"] == "t-k" and rec["exposures"] == [], rec)
ok("... und im Protokoll DIESES Mandanten", TA and TA[-1][0][:2] == ("stack.adopted", "t-k"), TA)
ok("zweimal übernehmen: abgelehnt", "schon" in refused(a.stack_adopt, "gast", "bauer"))

ok("Namensraum: ein Instanzname des Mandanten ist für eine Freigabe vergeben",
   refused(a.stack_expose, "gast", "wiki", "web", 80) == a.name_taken_msg("wiki"))
e = a.stack_expose("gast", "gastweb", "web", "80", who="anna", role="server_admin")
ok("Freigabe gespeichert: Containername und Netz des Stacks (§1.5 M6)",
   e["container"] == "gast-web-1" and e["network"] == "gast_default", e)
ok("... das Gateway ist dem Netz des Stacks beigetreten",
   a.GATEWAY_CONTAINER in DOCKER["members"].get("gast_default", set()), DOCKER["members"])
ok("Namensraum andersherum: eine neue Instanz 'gastweb' im selben Mandanten ist vergeben",
   a.instance_name_taken(None, "t-k", "gastweb"))
ok("... in einem anderen Mandanten nicht", not a.instance_name_taken(None, "t-b", "gastweb"))
site = open(os.path.join(a.CADDY_APPS_DIR, a.STACKS_SITE), encoding="utf-8").read()
ok("Site unter dem Namen des Mandanten: gastweb.kunde.node.example",
   "https://gastweb.kunde.node.example {" in site, site[:400])
ok("... zum Containernamen, nie zu einem nackten Dienstnamen",
   "reverse_proxy gast-web-1:80 {" in site and "reverse_proxy web:" not in site, site)
ok("... mit Anmeldung und Mandantengrenze", "forward_auth identity:8000" in site
   and "&tenant=t-k" in site, site)
ok("... ohne Identitätsköpfe zum Dienst (nur auf Wunsch)",
   "header_up -X-OAAP-User" in site, site)
ok("... und 503 statt Hängen, wenn der Dienst weg ist", "503" in site and "handle_errors" in site)
ok("Protokoll: Freigabe mit Ziel und Zugang",
   TA[-1][0][:2] == ("stack.exposed", "t-k") and "web:80" in TA[-1][1]["detail"], TA[-1])
ok("public ohne Bestätigung auch am Wirt abgelehnt",
   "zweite Bestätigung" in refused(a.stack_expose, "gast", "offen", "web", 80, "public"))
a.stack_expose("gast", "offen", "web", 80, "public", confirm_public=True, who="anna",
               role="server_admin")
site = open(os.path.join(a.CADDY_APPS_DIR, a.STACKS_SITE), encoding="utf-8").read()
blk = site.split("https://offen.kunde.node.example {")[1].split("\n}\n")[0]
catch = blk.split("\n\thandle {")[-1]
ok("public: der Weg zum Dienst ohne forward_auth, Identitätsköpfe des Clients entfernt",
   "forward_auth" not in catch and "request_header -X-OAAP-User" in catch
   and "reverse_proxy gast-web-1:80" in catch, catch[:600])
ok("... und im Protokoll als OHNE ANMELDUNG", "WITHOUT LOGIN" in TA[-1][1]["detail"])
ok("eine Freigabe auf Portainer/Socket: nie",
   "Socket" in refused(a.stack_expose, "gast", "adm", "admin", 9000))
ok("Profil nicht entfernbar, solange ein Stack übernommen ist",
   "retire" in refused(a.cmd_node, types.SimpleNamespace(action="remove-profile",
                                                         profile="stacks")))
v = a.stacks_view()
ok("Ansicht: übernommen mit Zustand und Name, 'fremd' unter gefunden",
   v["adopted"][0]["state"] == "running"
   and v["adopted"][0]["hosts"]["gastweb"] == ["gastweb.kunde.node.example"]
   and [f["project"] for f in v["found"]] == ["fremd"], v)

print("\n--- Heilung: Stack neu gestartet, neues Netz (§1.5 M8)")
for c in DOCKER["containers"]:
    if c["Name"].startswith("/gast-"):
        c["NetworkSettings"]["Networks"] = {"gast_new": {}}
joined = a.stacks_heal()
ok("das Gateway tritt dem NEUEN Netz bei, der Eintrag folgt",
   ("gast", "gastweb", "gast_new") in joined
   and a.load_stacks()["gast"]["exposures"][0]["network"] == "gast_new", joined)
ok("ohne Änderung tut die nächste Minute nichts", a.stacks_heal() == [])

print("\n--- Zurücknehmen")
a.stack_unexpose("gast", "offen", who="anna", role="server_admin")
ok("eine Freigabe weg, die andere bleibt; Netz bleibt (noch gebraucht)",
   [x["name"] for x in a.load_stacks()["gast"]["exposures"]] == ["gastweb"]
   and a.GATEWAY_CONTAINER in DOCKER["members"]["gast_new"])
a.stack_retire("gast", who="anna", role="server_admin")
ok("ausgemustert: kein Eintrag, Gateway hat das Netz verlassen, Site weg",
   a.load_stacks() == {} and a.GATEWAY_CONTAINER not in DOCKER["members"]["gast_new"]
   and not os.path.exists(os.path.join(a.CADDY_APPS_DIR, a.STACKS_SITE)), DOCKER["members"])
ok("... und nichts am Stack selbst angefasst (kein stop/rm/label)",
   not any(c[:2] in (["docker", "stop"], ["docker", "rm"], ["docker", "label"])
           for c in DOCKER["calls"]), [c for c in DOCKER["calls"] if c[1] not in ("ps", "inspect")])
ok("Protokoll: ausgemustert", TA[-1][0][:2] == ("stack.retired", "t-k"))
a.write_stacks_view()
with contextlib.redirect_stdout(io.StringIO()):
    a.cmd_node(types.SimpleNamespace(action="remove-profile", profile="stacks"))
ok("Profil entfernt: auch die Ansicht für das Portal ist weg (auf oaap-test gemessen)",
   not os.path.exists(a.STACKS_VIEW_FILE))
a.save_profiles(["stacks"])

print("\n--- Label am App-Container (§1.5 M5)")
src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("docker run eines App-Containers trägt --label oaap.instance=<name>",
   '"--label", f"{stacks.OWN_LABEL}={name}"' in src)

print("\n=== D. Portal ===")
ok("das Portal-Image bringt stacks.py mit (sonst Neustartschleife, CS 132)",
   "COPY stacks.py ." in open(os.path.join(HERE, "..", "platform", "services", "portal",
                                           "Dockerfile"), encoding="utf-8").read())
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
    p.STACKS_FILE = a.STACKS_FILE
    p.STACKS_VIEW_FILE = a.STACKS_VIEW_FILE
    p.node_profiles = lambda: ["stacks"]
    p.load_tenants = a.load_tenants
    p.resolve_tenant = a.resolve_tenant
    a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "<b>Gast</b>",
                            "exposures": [{"name": "gastweb", "service": "web", "port": 80,
                                           "access": "tenant"},
                                          {"name": "chef", "service": "web", "port": 80,
                                           "access": "roles", "roles": ["admin"]}]}})
    t = p.guest_stack_tiles({"user"}, "t-k", "t-k", False, "node.example")
    ok("Kachel für den eigenen Mandanten, mit Hinweis und Adresse",
       [x["instance"] for x in t] == ["gastweb"] and t[0]["description"] == s.MARK
       and t[0]["url"] == "https://gastweb.kunde.node.example/", t)
    ok("... die Rollen-Freigabe nur mit der Rolle",
       len(p.guest_stack_tiles({"admin"}, "t-k", "t-k", False, "node.example")) == 2)
    ok("anderer Mandant: keine Spur",
       p.guest_stack_tiles({"admin"}, "t-b", "t-b", False, "node.example") == [])
    with p.app.test_request_context("/stacks"):
        p.caller_roles = lambda: {"tenant_admin"}
        r = p.stacks_page()
        ok("Seite Gast-Stacks: tenant_admin abgewiesen", isinstance(r, tuple) and r[1] == 403)

print("")
print("ALLE GRÜN" if not fails else f"{fails} FEHLGESCHLAGEN")
sys.exit(1 if fails else 0)
