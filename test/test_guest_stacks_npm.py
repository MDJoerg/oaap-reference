#!/usr/bin/env python3
"""Gast-Stacks Stufe 4, was schon da ist (RFC-0122 §8, oaap.apps.stacks §11)
-- ohne echten Knoten.

Festgehalten wird:
A. Nginx Proxy Manager wird aus seinen eigenen Daten gelesen (SQLite, sonst
   seine nginx-Dateien), nie über seine Anmeldung; gelöschte Einträge fallen
   weg, ausgeschaltete bleiben sichtbar.
B. Das Ziel eines Eintrags in Dockers Worten: Containername, Adresse im
   Docker-Netz, ein offener Port dieses Rechners, ein Dienstname nur, wenn
   er eindeutig ist (§1.5 M6). Ein anderer Rechner ist kein Gast-Stack.
C. Je Eintrag ein Vorschlag: übernommen, bereit (mit dem Befehl), Stack erst
   übernehmen, nicht übernehmbar, in NPM aus; Hinweise auf Zugriffsliste
   und eigene nginx-Zeilen.
D. Der Wechsel der Ports beginnt nur, wenn allein NPM sie hält und jeder
   Eintrag übernommen oder bewusst zurückgelassen ist.
E. Eigene Namen einer Freigabe: dieselben Sperren wie für den Namen einer
   Instanz, in beide Richtungen.
F. Ein vorhandenes Portainer: http nur zu diesem Rechner, Token Pflicht, die
   Umgebung dieses Knotens an Dockers eigener Kennung.
G. Wechsel und Weg zurück: erst aufzeichnen, NPM ohne Neustart-Regel
   anhalten, Gateway auf 80/443; antwortet es nicht, zurück von selbst.
H. Compose, Seite.
"""
import json
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-stacks-npm-test-")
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
    except (s.StackRefused, ValueError) as e:
        return str(e)
    return ""


src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
portal_src = open(os.path.join(HERE, "..", "platform", "services", "portal", "app.py"),
                  encoding="utf-8").read()
compose = open(os.path.join(HERE, "..", "platform", "docker-compose.yml"),
               encoding="utf-8").read()

print("=== A. NPM lesen ===")
ROWS = [{"id": 1, "domain_names": '["Wiki.Example.org", "www.wiki.example.org"]',
         "forward_scheme": "http", "forward_host": "gast-web-1", "forward_port": 80,
         "enabled": 1, "is_deleted": 0, "access_list_id": 0, "certificate_id": 3,
         "advanced_config": ""},
        {"id": 2, "domain_names": '["alt.example.org"]', "forward_host": "x",
         "forward_port": 1, "enabled": 1, "is_deleted": 1},
        {"id": 3, "domain_names": '["aus.example.org"]', "forward_host": "gast-web-1",
         "forward_port": 80, "enabled": 0, "is_deleted": 0}]
H = s.npm_hosts_from_rows(ROWS)
ok("gelöschter Eintrag fällt weg, ausgeschalteter bleibt", [h["id"] for h in H] == [1, 3]
   and H[1]["enabled"] is False)
ok("Namen klein, Ziel und Port gelesen", H[0]["domains"] == ["wiki.example.org",
                                                             "www.wiki.example.org"]
   and H[0]["host"] == "gast-web-1" and H[0]["port"] == 80 and H[0]["certificate"])
CONF = {"7.conf": """# ------------------------------------------------------------
# cloud.example.org
# ------------------------------------------------------------
server {
  set $forward_scheme http;
  set $server         "10.0.0.5";
  set $port           8080;
  listen 80;
  server_name cloud.example.org files.example.org;
  auth_basic "x";
}
""", "8.conf.err": "server { set $server \"y\"; set $port 1; server_name z.example.org; }",
        "default.conf": "server { server_name _; }"}
HC = s.npm_hosts_from_conf(CONF)
ok("nginx-Dateien: nur <nr>.conf, Ziel, Port, Namen, Zugriffsliste erkannt",
   len(HC) == 1 and HC[0]["id"] == 7 and HC[0]["host"] == "10.0.0.5"
   and HC[0]["port"] == 8080 and HC[0]["domains"] == ["cloud.example.org", "files.example.org"]
   and HC[0]["access_list"])


def C(name, project="", svc="", nets=None, binds=None, image="nginx:1", own=False):
    lab = {}
    if project:
        lab[s.PROJECT_LABEL] = project
        lab[s.SERVICE_LABEL] = svc
    if own:
        lab[s.OWN_LABEL] = name
    return {"Name": "/" + name, "Image": "sha256:" + name,
            "Config": {"Image": image, "Labels": lab},
            "State": {"Status": "running", "Running": True},
            "NetworkSettings": {"Networks": nets or {}},
            "HostConfig": {"PortBindings": binds or {}, "RestartPolicy": {"Name": "always"}},
            "Mounts": []}


NPM = C("npm-app-1", "npm", "app", nets={"npm_default": {"IPAddress": "172.30.0.2"},
                                          "shared": {"IPAddress": "172.31.0.2"}},
        binds={"80/tcp": [{"HostIp": "", "HostPort": "80"}],
               "443/tcp": [{"HostIp": "", "HostPort": "443"}]},
        image="jc21/nginx-proxy-manager:latest")
NPM["Mounts"] = [{"Type": "bind", "Source": os.path.join(DATA, "npmdata"),
                  "Destination": "/data"}]
CONTS = [NPM,
         C("gast-web-1", "gast", "web", nets={"gast_default": {"IPAddress": "172.20.0.3"},
                                             "shared": {"IPAddress": "172.31.0.3"}}),
         C("gast-db-1", "gast", "db", nets={"gast_default": {"IPAddress": "172.20.0.4"}}),
         C("b-web-1", "b", "web", nets={"shared": {"IPAddress": "172.31.0.9"}}),
         C("pub-app-1", "pub", "app", nets={"pub_default": {"IPAddress": "172.21.0.2"}},
           binds={"3000/tcp": [{"HostIp": "", "HostPort": "8123"}]}),
         C("einzeln", nets={"bridge": {"IPAddress": "172.17.0.5"}}),
         C("oaap-app-x", nets={"oaap-x": {"IPAddress": "172.22.0.2"}},
           binds={"80/tcp": [{"HostIp": "", "HostPort": "8101"}]}, own=True)]

print("\n=== B. Wohin ein Eintrag führt ===")


def T(host, port=80):
    return s.npm_target({"host": host, "port": port}, CONTS, (), ["npm_default", "shared"],
                        ["10.10.10.96"])


t = T("gast-web-1")
ok("Containername: Stack, Dienst, Port", t["kind"] == "stack" and t["project"] == "gast"
   and t["service"] == "web" and t["port"] == 80 and t["via"] == "Containername")
ok("Adresse im Docker-Netz", T("172.20.0.4", 5432)["service"] == "db")
t = T("127.0.0.1", 8123)
ok("offener Port dieses Rechners: der Port INNEN im Container", t["kind"] == "stack"
   and t["project"] == "pub" and t["port"] == 3000)
ok("... auch über die LAN-Adresse des Rechners", T("10.10.10.96", 8123)["project"] == "pub")
ok("Port eines OAAP-Containers: nicht übernehmbar, und so gesagt",
   "OAAP selbst" in T("127.0.0.1", 8101).get("why", ""))
ok("Dienstname 'web' in zwei Stacks im gemeinsamen Netz: mehrdeutig (M6)",
   T("web")["kind"] == "none" and "mehrdeutig" in T("web")["why"])
ok("Dienstname 'db' teilt kein Netz mit NPM: kein Treffer", T("db")["kind"] == "none")
ok("ein anderer Rechner: kein Gast-Stack", T("192.168.1.50", 8123)["kind"] == "none"
   and "anderer Rechner" in T("nas.lan")["why"])
ok("einzelner Container: nicht übernehmbar", "einzelner Container" in T("einzeln")["why"])
ok("NPM selbst ist nie ein Ziel", T("npm-app-1")["kind"] == "none")
ok("ein OAAP-Container ist nie ein Ziel", T("oaap-app-x")["kind"] == "none")

print("\n=== C. Vorschläge ===")
HOSTS = [{"id": 1, "domains": ["wiki.example.org", "www.wiki.example.org"], "host": "gast-web-1",
          "port": 80, "enabled": True, "access_list": True, "advanced": True,
          "scheme": "http"},
         {"id": 2, "domains": ["app.example.org"], "host": "127.0.0.1", "port": 8123,
          "enabled": True, "scheme": "https"},
         {"id": 3, "domains": ["nas.example.org"], "host": "192.168.1.50", "port": 5000,
          "enabled": True},
         {"id": 4, "domains": ["aus.example.org"], "host": "gast-web-1", "port": 80,
          "enabled": False}]
TG = {h["id"]: T(h["host"], h["port"]) for h in HOSTS}
P = {p["id"]: p for p in s.npm_proposals(HOSTS, TG, {"gast": {"exposures": []}})}
ok("übernommener Stack ohne Freigabe: bereit, mit dem Befehl samt allen Namen",
   P[1]["state"] == "ready" and "--service web --port 80" in P[1]["command"]
   and "--address wiki.example.org --address www.wiki.example.org" in P[1]["command"]
   and "--name wiki " in P[1]["command"])
ok("Hinweise: Zugriffsliste und eigene nginx-Zeilen werden nicht übernommen",
   any("Zugriffsliste" in n for n in P[1]["notes"])
   and any("nginx-Zeilen" in n for n in P[1]["notes"]))
ok("Stack nicht übernommen: erst übernehmen", P[2]["state"] == "adopt"
   and P[2]["command"].startswith("sudo oaap stacks adopt pub")
   and any("https" in n for n in P[2]["notes"]))
ok("anderer Rechner: nicht übernehmbar, kein Befehl", P[3]["state"] == "foreign"
   and not P[3]["command"])
ok("in NPM aus: aus", P[4]["state"] == "off")
P2 = {p["id"]: p for p in s.npm_proposals(
    HOSTS, TG, {"gast": {"exposures": [{"name": "wiki",
                                        "addresses": ["wiki.example.org"]}]}})}
ok("ein Name fehlt noch: weiter bereit, nur der fehlende im Befehl",
   P2[1]["state"] == "ready" and "www.wiki.example.org" in P2[1]["command"]
   and "--address wiki.example.org " not in P2[1]["command"] + " ")
P3 = {p["id"]: p for p in s.npm_proposals(
    HOSTS, TG, {"gast": {"exposures": [{"name": "wiki", "addresses": [
        "wiki.example.org", "www.wiki.example.org"]}]}})}
ok("alle Namen als eigene Adressen: übernommen", P3[1]["state"] == "taken")

print("\n=== D. Wann der Wechsel beginnen darf ===")
holders = s.port_holders(CONTS)
ok("wer 80/443 hält, aus Dockers Bericht", holders == {80: ["npm-app-1"], 443: ["npm-app-1"]})
R = s.switch_refusal
ok("ohne NPM: nein", "kein Nginx Proxy Manager" in R([], holders, set(), ("8080", "8443"),
                                                     []))
ok("Gateway hält 80/443 schon: nein",
   "schon" in R(["npm-app-1"], holders, set(), ("80", "443"), []))
ok("ein anderer Container hält 443: nein",
   "nicht Nginx" in R(["npm-app-1"], {80: ["npm-app-1"], 443: ["npm-app-1", "x"]}, set(),
                      ("8080", "8443"), []))
ok("ein Prozess außerhalb von Docker: nein",
   "außerhalb" in R(["npm-app-1"], holders, {"apache2"}, ("8080", "8443"), []))
pl = list(P3.values())
why = R(["npm-app-1"], holders, set(), ("8080", "8443"), pl)
ok("offene Einträge (Stack erst übernehmen, anderer Rechner) halten den Wechsel an",
   "#2" in why and "#3" in why and "#1" not in why and "#4" not in why
   and "antwortet nach dem Wechsel nicht mehr" in why)
ok("bewusst zurückgelassen (--leave 2,3): ja",
   R(["npm-app-1"], holders, set(), ("8080", "8443"), pl, leave=["2", "3"]) == "")

print("\n=== E. Eigene Namen einer Freigabe ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
a.save_profiles(["stacks"])
a.save_tenants({"t-k": {"label": "kunde"},
                "t-b": {"label": "bauer", "domain": {"name": "bauer.example", "state": "active"}}})
a.save_registry({"instances": {"blog": {"app_name": "w", "tenant": "t-k",
                                        "address": "inst.example.org"}}})
a.load_external = lambda: "node.example.net"
a.load_external_conf = lambda: ("node.example.net", "")
a.docker_inspect_all = lambda strict=False: CONTS
a.connect_gateway = lambda net: None
a.reload_gateway = lambda *x, **k: None
a.save_stacks({"gast": {"project": "gast", "tenant": "t-k", "title": "Gast", "exposures": []}})
ok("Form: ein voller Name", "kein vollständiger Name" in refused(s.check_address, "wiki")
   and s.check_address("Wiki.Example.org.") == "wiki.example.org")
ok("Namen unter dem Knoten vergibt OAAP selbst",
   "vergibt OAAP selbst" in refused(a.check_stack_address, "x.node.example.net", "t-k"))
ok("Domain eines anderen Mandanten: nein",
   "anderen" in refused(a.check_stack_address, "w.bauer.example", "t-k"))
ok("... die eigene Domain des Mandanten: ja",
   a.check_stack_address("w.bauer.example", "t-b") == "w.bauer.example")
ok("Name einer Instanz: nein",
   "Instanz 'blog'" in refused(a.check_stack_address, "inst.example.org", "t-k"))
e = a.stack_expose("gast", "wiki", "web", 80, addresses=["Wiki.Example.org",
                                                         "wiki.example.org"])
ok("Freigabe mit eigenem Namen: einmal, klein", e.get("addresses") == ["wiki.example.org"])
ok("derselbe Name für eine zweite Freigabe: nein",
   "schon der Freigabe" in refused(a.stack_expose, "gast", "wiki2", "web", 80,
                                   addresses=["wiki.example.org"]))
inst = {"tenant": "t-k", "routes": [{"path": "/"}], "svc_port": 80}
ok("... und eine Instanz nimmt ihn auch nicht (beide Richtungen)",
   "guest stack 'gast'" in refused(a.check_instance_address, a.load_registry(), "neu", inst,
                                   "wiki.example.org"))
a.write_stacks_caddy()
site = open(os.path.join(a.CADDY_APPS_DIR, a.STACKS_SITE), encoding="utf-8").read()
ok("das Gateway antwortet unter dem eigenen Namen", "https://wiki.example.org {" in site
   and "http://wiki.example.org {" in site)
ok("Ansicht nennt den eigenen Namen", "wiki.example.org"
   in a.stacks_view()["adopted"][0]["hosts"]["wiki"])

print("\n=== A2. NPM vom Wirt lesen (Kopie der Datenbank) ===")
d = os.path.join(DATA, "npmdata")
os.makedirs(d, exist_ok=True)
con = sqlite3.connect(os.path.join(d, "database.sqlite"))
con.execute("CREATE TABLE proxy_host (id INTEGER, domain_names TEXT, forward_scheme TEXT, "
            "forward_host TEXT, forward_port INTEGER, enabled INTEGER, is_deleted INTEGER, "
            "access_list_id INTEGER, certificate_id INTEGER, advanced_config TEXT, "
            "allow_websocket_upgrade INTEGER)")
con.execute("INSERT INTO proxy_host VALUES (1, '[\"wiki.example.org\"]', 'http', 'gast-web-1', "
            "80, 1, 0, 0, 0, '', 1)")
con.execute("INSERT INTO proxy_host VALUES (5, '[\"nas.example.org\"]', 'http', "
            "'192.168.1.50', 5000, 1, 0, 0, 0, '', 0)")
con.commit()
con.close()
if os.name == "nt":   # a Windows path is no absolute host path for Docker
    a._npm_dir = lambda c: d
r = a.npm_read(CONTS)
ok("aus der Datenbank gelesen", r["source"] == "sqlite" and [h["id"] for h in r["hosts"]]
   == [1, 5] and r["containers"] == ["npm-app-1"], r)
ok("die Datenbank selbst blieb unberührt (nur gelesen, nur eine Kopie geöffnet)",
   "mode=ro" in src and "shutil.copy2(db + ext" in src)
v = a.npm_view(containers=CONTS)
ok("Ansicht: #1 übernommen (Name schon eigener Name), #5 nicht übernehmbar",
   {p["id"]: p["state"] for p in v["proposals"]} == {1: "taken", 5: "foreign"}, v)
ok("Ansicht ohne NPM: leer", a.npm_view(containers=CONTS[1:]) == {})

print("\n=== F. Ein vorhandenes Portainer ===")
ok("http zu einem anderen Rechner: nein (das Token ginge offen durchs Netz)",
   "http nur zu diesem Rechner" in refused(a.portainer_register, "http://10.0.0.9:9000", "t"))
ok("ohne Token: nein", "kein Zugangs-Token" in refused(a.portainer_register,
                                                     "http://127.0.0.1:9000", " "))
calls = []


def fake_call(base, path, method="GET", body=None, token="", jwt="", timeout=5):
    calls.append((base, path, method, token))
    if path == "/api/system/status":
        return {"Version": "2.33.6"}
    if path == "/api/endpoints":
        return [{"Id": 1, "Name": "fern", "URL": "tcp://x"},
                {"Id": 3, "Name": "hier", "URL": "unix:///var/run/docker.sock"}]
    if path == "/api/stacks":
        return []
    if path.endswith("/docker/info"):
        return {"ID": "DOCKER-HIER" if "/3/" in path else "DOCKER-FERN"}
    raise AssertionError(path)


_pc, _ld = a._portainer_call, a._local_docker_id
a._portainer_call = fake_call
a._local_docker_id = lambda: "DOCKER-HIER"
lines = a.portainer_register("http://127.0.0.1:9000/", "tok-123")
conf = a.load_portainer()
ok("Umgebung an Dockers eigener Kennung gefunden, Token gespeichert",
   conf.get("endpoint") == 3 and conf.get("token") == "tok-123"
   and conf.get("url") == "http://127.0.0.1:9000" and conf.get("source") == "existing")
ok("nur lesend: kein Aufruf außer GET", all(c[2] == "GET" for c in calls))
ok("das Token steht in keiner Ausgabe", not any("tok-123" in ln for ln in lines))
ok("Adresse kommt aus der Anmeldung, nicht aus einer Instanz",
   a._portainer_conf_base(conf) == "http://127.0.0.1:9000")
a._local_docker_id = lambda: "ANDERS"
ok("keine Umgebung ist dieser Knoten: nein, mit den Namen",
   "fern" in refused(a.portainer_register, "http://127.0.0.1:9000", "tok"))
ok("... außer mit --endpoint", a.portainer_register("http://127.0.0.1:9000", "tok",
                                                     endpoint="1") and
   a.load_portainer()["endpoint"] == 1)
a._portainer_call, a._local_docker_id = _pc, _ld
ok("ein anderes Zertifikat als bei der Anmeldung: abgelehnt (Code)",
   "fp != pin" in src and "PortainerPinError" in src)
os.remove(a.PORTAINER_FILE)

print("\n=== G. Wechsel und Weg zurück ===")
docker_cmds = []
ports_set = []
answers = {"gw": False}


class _R:
    def __init__(self, out=""):
        self.returncode, self.stdout, self.stderr = 0, out, ""


_run = a.subprocess.run


def fake_run(cmd, *x, **k):
    if cmd[0] == "docker":
        docker_cmds.append(" ".join(cmd[1:]))
        if cmd[1] == "inspect":
            return _R("true" if "Running" in " ".join(cmd) else "unless-stopped")
        return _R()
    if cmd[0] == "ss":
        return _R("LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:((\"docker-proxy\",pid=1,fd=4))\n")
    return _run(cmd, *x, **k)


a.subprocess.run = fake_run
a.set_gateway_ports = lambda h, t: ports_set.append((str(h), str(t)))
a._gateway_answers = lambda port, host="", tries=20: answers["gw"]
a._npm_answers = lambda port=80, tries=20: True
a._set_platform_env("OAAP_HTTP_PORT", "8080")
a._set_platform_env("OAAP_HTTPS_PORT", "8443")
ok("ein offener Eintrag hält den Wechsel an", "#5" in refused(a.npm_switch))
ok("... und es ist nichts geschehen", docker_cmds == [] and ports_set == []
   and not os.path.exists(a.NPM_SWITCH_FILE))
msg = refused(a.npm_switch, ["5"])
ok("Gateway antwortet nicht: der Weg zurück läuft von selbst", "von selbst" in msg
   and ports_set == [("80", "443"), ("8080", "8443")], (msg, ports_set))
i_upd = next(i for i, c in enumerate(docker_cmds) if c.startswith("update --restart=no"))
i_stop = next(i for i, c in enumerate(docker_cmds) if c.startswith("stop"))
ok("NPM erst ohne Neustart-Regel, dann angehalten", i_upd < i_stop)
ok("... und zurück: alte Regel, wieder gestartet",
   "update --restart=unless-stopped npm-app-1" in docker_cmds
   and "start npm-app-1" in docker_cmds)
sw = json.load(open(a.NPM_SWITCH_FILE, encoding="utf-8"))
ok("Aufzeichnung: zurück, mit Grund", sw["state"] == "back" and "automatic" in sw["back_why"])
docker_cmds.clear()
ports_set.clear()
answers["gw"] = True
lines = a.npm_switch(["5"])
sw = json.load(open(a.NPM_SWITCH_FILE, encoding="utf-8"))
ok("Gateway antwortet: gewechselt, alte Ports und Regeln aufgezeichnet",
   sw["state"] == "switched" and sw["gateway"] == {"http": "8080", "https": "8443"}
   and sw["npm"][0]["policy"] == "unless-stopped" and sw["left"] == [5]
   and ports_set == [("80", "443")], sw)
out = a.npm_back()
sw = json.load(open(a.NPM_SWITCH_FILE, encoding="utf-8"))
ok("zurück von Hand: Gateway auf 8080/8443, NPM gestartet",
   ports_set[-1] == ("8080", "8443") and "start npm-app-1" in docker_cmds
   and sw["state"] == "back")
ok("zweimal zurück: nichts zurückzunehmen", "nichts" in refused(a.npm_back))
a.subprocess.run = _run
ok("der Wechsel steht im Prüfprotokoll", src.count('"stack.npm-switch"') >= 3)
_sw = src[src.index("def npm_switch("):src.index("def npm_back(")]
ok("die Zeit ohne Antwort zählt ab dem Anhalten von NPM (gemessen: sonst 3 s zu wenig)",
   _sw.index("t0 = time.time()") < _sw.index('["docker", "stop", n]'))

print("\n=== H. Compose, Seite ===")
ok("Compose: 443 nur ohne OAAP_HTTPS_PORT", '"${OAAP_HTTPS_PORT:-443}:443"' in compose)
ok("443 als Vorgabe wird keine Zeile in .env (Knoten, die nie umzogen, bleiben gleich)",
   'None if str(https) == "443"' in src)
ok("Seite zeigt NPM mit Vorschlägen und den Wechsel an der Maschine",
   "<h2>Nginx Proxy Manager</h2>" in portal_src and "sudo oaap stacks npm switch" in portal_src)
ok("Seite zeigt ein vorhandenes Portainer mit seiner Adresse",
   "vorhanden, unter <code>{{ ps.url }}</code>" in portal_src)

print()
print("ALLE GRÜN" if not fails else f"{fails} FEHLER")
sys.exit(1 if fails else 0)
