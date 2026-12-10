#!/usr/bin/env python3
"""Der Anmeldedienst wartet nie auf sich selbst (0.1.506).

Der Befund (oaapx01, 10.12.2026): identity holt die Beschreibung eines
Realms (`.well-known`) über die öffentliche Adresse des Anmeldedienstes.
Dort steht vor Keycloak die Drossel -- und die beantwortet identity selbst
(`forward_auth identity:8000 /throttle`). Mit zwei synchronen Arbeitern
reichten zwei gleichzeitige Anmeldestarts (ein Scanner genügt), und beide
Arbeiter warteten auf einen dritten, den es nicht gab: 8 Sekunden lang
nichts, „Der Anmeldedienst ist nicht verfügbar“, und in der Zeit hing die
Anmeldeprüfung jeder App des Knotens. 24 % der eigenen Abfragen.

Festgehalten wird, AUSGEFÜHRT statt gelesen:

- das Dockerfile startet gunicorn mit Threads (gthread), sonst nichts
  Neues: dieselbe Bindung, dieselbe Zahl Arbeiter;
- das Image wärmt die Beschreibungen vor (ENV im Dockerfile);
- unter echtem gunicorn mit genau diesen Parametern und dieser Umgebung:
  ein erfundener Anbieter, der vor jeder Antwort erst identity /throttle
  fragt (wie das Gateway); jeder Arbeiter holt die Beschreibung von
  selbst; danach 16 gleichzeitige Anmeldestarts -- alle zügig 303 an den
  Anbieter, keiner fragt dabei selbst zurück;
- nach Ablauf der Frist: wieder 16 auf einmal, alle zügig; die abgelaufene
  Beschreibung trägt, erneuert wird dahinter;
- Gegenprobe: dieselbe Schleife mit dem alten Start (2 Arbeiter, keine
  Threads, kein Vorwärmen) bleibt hängen -- der Test sieht den Fehler.

Braucht kein Docker, aber gunicorn (im Linux-Runner vorhanden).
Aufruf: bash test/runner/run.sh test_identity_self_call.py
"""
import concurrent.futures
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.abspath(os.path.join(HERE, "..", "platform", "services"))
DOCKERFILE = os.path.join(SERVICES, "identity", "Dockerfile")

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}"
          + ("" if cond or detail == "" else f"  -- {str(detail)[:600]}"))


# ---------------------------------------------------------------------------
print("Der Start im Dockerfile")

with open(DOCKERFILE, encoding="utf-8") as f:
    src = f.read()
m = re.search(r'^CMD\s+(\[.*\])\s*$', src, re.M)
cmd = json.loads(m.group(1)) if m else []
ok("CMD ist eine JSON-Liste mit gunicorn", cmd[:1] == ["gunicorn"], cmd)


def opt(name):
    return cmd[cmd.index(name) + 1] if name in cmd else None


ok("Bindung unverändert 0.0.0.0:8000", opt("--bind") == "0.0.0.0:8000", cmd)
ok("zwei Arbeiter wie bisher", opt("--workers") == "2", cmd)
threads = int(opt("--threads") or 1)
ok("jeder Arbeiter hat Threads (mindestens 4)", threads >= 4, cmd)
ok("die App ist app:app", cmd[-1:] == ["app:app"], cmd)
IMAGE_ENV = dict(re.findall(r'^ENV\s+(\w+)=(\S+)\s*$', src, re.M))
ok("das Image wärmt die Beschreibungen der Anbieter vor",
   IMAGE_ENV.get("OAAP_IDENTITY_WARM_DISCOVERY") == "1", IMAGE_ENV)
SERVER_ARGS = [a for a in cmd[1:-1]]
i = SERVER_ARGS.index("--bind")
del SERVER_ARGS[i:i + 2]                       # the test binds its own port

if shutil.which("gunicorn") is None:
    print("SKIP  gunicorn fehlt -- im Linux-Runner laufen lassen")
    sys.exit(0 if not fails else 1)


# ---------------------------------------------------------------------------
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


ID_PORT = free_port()
SELF_CALLS = {"n": 0, "slow": 0, "wk": 0}
TTL = 6


class Provider(BaseHTTPRequestHandler):
    """Keycloak hinter dem Gateway: erst die Drossel bei identity, dann
    die Antwort -- genau die Schleife des Knotens."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        t0 = time.time()
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{ID_PORT}/throttle?scope=auth&limit=10000"
                f"&window=60&route=/", timeout=30).read()
        except urllib.error.HTTPError:
            pass
        SELF_CALLS["n"] += 1
        if time.time() - t0 > 2:
            SELF_CALLS["slow"] += 1
        if "well-known" in self.path:
            SELF_CALLS["wk"] += 1
        if self.path.startswith("/.well-known/openid-configuration"):
            raw = json.dumps({
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/auth",
                "token_endpoint": ISSUER + "/token",
                "end_session_endpoint": ISSUER + "/logout",
                "token_endpoint_auth_methods_supported":
                    ["client_secret_basic", "client_secret_post"],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            raw = b"{}"
            self.send_response(404)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass                  # identity gave up on a call (the counter-check)


prov = QuietServer(("127.0.0.1", 0), Provider)
ISSUER = f"http://127.0.0.1:{prov.server_port}"
threading.Thread(target=prov.serve_forever, daemon=True).start()

WORK = tempfile.mkdtemp(prefix="oaap-id-self-")
ID_DATA = os.path.join(WORK, "data")
os.makedirs(ID_DATA)
HOST = "oaap.example.org"
DEFAULT, HBVP = "T-DEFAULT", "T-HBVP"
with open(os.path.join(WORK, "secrets.json"), "w", encoding="utf-8") as f:
    json.dump({"providers": {HBVP: {"client_secret": "s3cret-for-test"}}}, f)

# The same wiring test_tenant_idp.py does on a test client, here in a module
# gunicorn imports -- so the server model is gunicorn's, the code identity's.
with open(os.path.join(WORK, "wired.py"), "w", encoding="utf-8") as f:
    f.write(f'''
import importlib.util, os, sys
sys.path.insert(0, {SERVICES!r})
spec = importlib.util.spec_from_file_location(
    "identity_app", os.path.join({SERVICES!r}, "identity", "app.py"))
ident = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ident)
TENANTS = {{
    {DEFAULT!r}: {{"label": "default", "former_labels": []}},
    {HBVP!r}: {{"label": "hbvp", "former_labels": [],
               "idp": {{"kind": "oidc", "issuer": {ISSUER!r},
                       "client_id": "oaap-node"}},
               "idp_policy": {{"first_login": "role", "default_role": "user"}}}},
}}
ident.known_tenants = lambda: TENANTS
ident._external_host = lambda: {HOST!r}
ident.default_tenant_id = lambda: {DEFAULT!r}
ident.AUDIT_LOG = os.path.join({ID_DATA!r}, "tenant-log.jsonl")
ident.IDP_SECRETS_FILE = os.path.join({WORK!r}, "secrets.json")
app = ident.app
''')


def run_server(args, image_env):
    env = dict(os.environ, **image_env, OAAP_IDENTITY_DATA_DIR=ID_DATA,
               OAAP_OIDC_DISCOVERY_TTL=str(TTL),
               OAAP_DATA_DIR=WORK, SESSION_SECRET="test-session-secret",
               SETUP_TOKEN="test-setup-token",
               INTERNAL_API_KEY="test-internal-key",
               OAAP_IDENTITY_BUS_LOOP="0")
    proc = subprocess.Popen(
        ["gunicorn", "--bind", f"127.0.0.1:{ID_PORT}", "--chdir", WORK,
         *args, "wired:app"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{ID_PORT}/throttle",
                                   timeout=1).read()
            return proc
        except Exception:                      # noqa: BLE001
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    out = proc.stdout.read().decode("utf-8", "replace") if proc.poll() is not None else ""
    proc.kill()
    raise SystemExit(f"FAIL  gunicorn startet nicht: {out[-800:]}")


def one_start(_):
    req = urllib.request.Request(
        f"http://127.0.0.1:{ID_PORT}/auth/oidc/start",
        headers={"Host": f"hbvp.{HOST}"})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    t0 = time.time()
    try:
        r = urllib.request.build_opener(NoRedirect).open(req, timeout=20)
        code, loc = r.status, r.headers.get("Location", "")
    except urllib.error.HTTPError as e:
        code, loc = e.code, e.headers.get("Location", "")
    except Exception as e:                     # noqa: BLE001
        code, loc = 0, repr(e)
    return code, loc, time.time() - t0


def burst(n):
    with concurrent.futures.ThreadPoolExecutor(n) as pool:
        return list(pool.map(one_start, range(n)))


def judge(label, res):
    worst = max(r[2] for r in res)
    ok(f"{label}: alle {len(res)} leiten mit 303 an den Autorisierungs-Endpunkt",
       all(r[0] == 303 and r[1].startswith(ISSUER + "/auth?") for r in res),
       [(r[0], r[1][:60], round(r[2], 2)) for r in res])
    ok(f"{label}: keiner wartet annähernd 8 Sekunden (längster {worst:.2f} s)",
       worst < 3, [round(r[2], 2) for r in res])


# ---------------------------------------------------------------------------
print("\nDer neue Start: Arbeiter wärmen vor, dann 16 Anmeldestarts auf einmal")

proc = run_server(SERVER_ARGS, IMAGE_ENV)
try:
    for _ in range(50):
        if SELF_CALLS["wk"] >= 2:
            break
        time.sleep(0.2)
    ok("jeder der beiden Arbeiter hat die Beschreibung von selbst geholt",
       SELF_CALLS["wk"] >= 2, SELF_CALLS)
    ok("die Drossel hat dabei sofort geantwortet", SELF_CALLS["slow"] == 0,
       SELF_CALLS)
    before = SELF_CALLS["wk"]
    judge("warm", burst(16))
    ok("kein Anmeldestart hat dafür selbst zurückgefragt",
       SELF_CALLS["wk"] == before, SELF_CALLS)
    time.sleep(TTL + 1)
    judge("abgelaufen", burst(16))
    time.sleep(1.5)
    ok("die abgelaufene Beschreibung wurde dahinter erneuert, je Arbeiter einmal",
       before < SELF_CALLS["wk"] <= before + 2, SELF_CALLS)
    ok("die Drossel hat nie gewartet", SELF_CALLS["slow"] == 0, SELF_CALLS)
finally:
    proc.terminate()
    proc.wait(10)

print("\nGegenprobe: der alte Start (2 synchrone Arbeiter, kein Vorwärmen)")
proc = run_server(["--workers", "2"], {})
try:
    old = burst(8)
finally:
    proc.terminate()
    proc.wait(10)
stuck = [r for r in old if r[0] != 303 or r[2] >= 7]
ok(f"der alte Start bleibt hängen ({len(stuck)} von 8 langsam oder 502)",
   len(stuck) >= 2, old)

prov.shutdown()
shutil.rmtree(WORK, ignore_errors=True)
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehlschläge")
sys.exit(1 if fails else 0)
