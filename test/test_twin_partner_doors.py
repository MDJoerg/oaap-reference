#!/usr/bin/env python3
"""Ein Kontakt mit der Rolle `partner` erreicht keine Tür des Zwillings
(RFC-0123 D21, als erfüllt festgehalten durch RFC-0145 §9) -- ohne Datenbank.

Festgehalten wird, Tür für Tür:

- das Portal: `require_twin`, `require_twin_write`, `require_twin_admin` und
  `require_twin_erase` weisen `partner` ab, `user` kommt durch `require_twin`;
- der Zwilling selbst (zweiter Zaun, 0.1.478): JEDE Route unter
  `/internal/twin/*`, die eine Person trägt, antwortet `partner` und einer
  Person ganz ohne Rolle 403, bevor sie die Datenbank fragt -- Lesen wie
  Schreiben; `user` kommt am Zaun vorbei;
- die MCP-Tür des Zwillings: `partner` ist kein Leser;
- `/twin/v1` ist nur für Schlüssel: ohne Schlüssel 401, auch mit den
  Kopfzeilen einer Person.

Aufruf: python3 test/test_twin_partner_doors.py   (auch im Linux-Runner)
"""
import ast
import inspect
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TWIN = os.path.join(HERE, "..", "platform", "services", "twin")
PORTAL = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
sys.path.insert(0, TWIN)
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
os.environ.setdefault("OAAP_DATA_DIR", tempfile.mkdtemp(prefix="oaap-twin-partner-"))
os.environ["INTERNAL_API_KEY"] = "partner-test-key"

fails = 0
FAILED = []


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    if not cond:
        FAILED.append(f"{label}  -- {str(detail)[:300]}")
    print(f"{'PASS' if cond else 'FAIL'}  {label}"
          + ("" if cond or detail == "" else f"  -- {str(detail)[:900]}"))


try:
    import flask  # noqa: F401
except ImportError as exc:
    print(f"SKIP  {exc}")
    sys.exit(2)

# ------------------------------------------------------------- the portal
print("=== das Portal: die Rollentore des Zwillings ===")
src = open(PORTAL, encoding="utf-8").read()
tree = ast.parse(src)
GATES = ("require_twin", "require_twin_write", "require_twin_admin", "require_twin_erase")
found = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in GATES}
ok("alle vier Tore gefunden", set(found) == set(GATES), sorted(found))
ROLES = set()
ns = {"caller_roles": lambda: set(ROLES)}
for name, node in found.items():
    exec(compile(ast.Module(body=[node], type_ignores=[]), PORTAL, "exec"), ns)


def gate(name, roles):
    ROLES.clear()
    ROLES.update(roles)
    try:
        return ns[name]()
    except Exception as exc:  # an erase gate that needs more context
        return ("Ausnahme", repr(exc))


for name in GATES:
    if name not in ns:
        continue
    r = gate(name, {"partner"})
    ok(f"{name}: partner abgewiesen", r is not None and r[-1] == 403, r)
ok("require_twin: user kommt durch", gate("require_twin", {"user"}) is None)
ok("require_twin: partner mit user kommt durch (das Tor zählt Rollen, nicht Marken)",
   gate("require_twin", {"partner", "user"}) is None)

# ------------------------------------------------------------- the twin
print("\n=== der Zwilling: zweiter Zaun an jeder Personenroute ===")
import app as twin       # noqa: E402
import mcp_door          # noqa: E402

asked_db = []
twin.get_conn = lambda *a, **k: asked_db.append(a) or (_ for _ in ()).throw(
    AssertionError("Datenbank gefragt"))
client = twin.app.test_client()
BASE = {twin.INTERNAL_HEADER: twin.INTERNAL_KEY,
        "X-OAAP-Person-User": "kontakt", "X-OAAP-Person-Tenant": "s0"}

routes = []
for rule in twin.app.url_map.iter_rules():
    if not rule.rule.startswith("/internal/twin/"):
        continue
    view = twin.app.view_functions[rule.endpoint]
    try:
        body = inspect.getsource(view)
    except OSError:
        body = ""
    if "require_person()" not in body or "WITHOUT require_person()" in body:
        continue  # outbox: the operator's counts, no person (its docstring says so)
    for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
        url = rule.rule
        for arg in rule.arguments:
            conv = type(rule._converters[arg]).__name__
            url = url.replace(f"<int:{arg}>", "1").replace(f"<{arg}>",
                              "00000000-0000-4000-8000-000000000001")
        routes.append((method, url, conv if rule.arguments else ""))
ok("Personenrouten gefunden (mindestens 25)", len(routes) >= 25, len(routes))

bad_partner, bad_none, user_blocked = [], [], []
for method, url, _ in routes:
    call = getattr(client, method.lower())
    r = call(url, headers=dict(BASE, **{"X-OAAP-Person-Roles": "partner"}), json={})
    if r.status_code != 403:
        bad_partner.append((method, url, r.status_code))
    r = call(url, headers=dict(BASE, **{"X-OAAP-Person-Roles": ""}), json={})
    if r.status_code != 403:
        bad_none.append((method, url, r.status_code))
ok("jede Personenroute weist partner mit 403 ab", not bad_partner, bad_partner)
ok("jede Personenroute weist eine Person ohne Rolle mit 403 ab", not bad_none, bad_none)
ok("für partner und ohne Rolle wurde nie die Datenbank gefragt", not asked_db, len(asked_db))
twin.app.config["PROPAGATE_EXCEPTIONS"] = False
for method, url, _ in routes:
    r = getattr(client, method.lower())(
        url, headers=dict(BASE, **{"X-OAAP-Person-Roles": "user"}), json={})
    if r.status_code == 403 and "Mandantenrolle" in r.get_data(as_text=True):
        user_blocked.append((method, url))
ok("user bleibt an keinem Zaun hängen (die engeren Rollen prüft die Route)",
   not user_blocked, user_blocked)
r = client.get("/internal/twin/objects", headers=dict(BASE, **{"X-OAAP-Person-Roles": "partner"}))
ok("der Satz nennt die nötigen Rollen",
   "Mandantenrolle" in r.get_data(as_text=True), r.get_data(as_text=True)[:200])
ok("PERSON_READERS ohne partner", "partner" not in twin.PERSON_READERS
   and {"user", "keyuser", "admin", "tenant_admin"} <= twin.PERSON_READERS)

# ------------------------------------------------------------- MCP door
print("\n=== die MCP-Tür des Zwillings ===")
ok("partner ist kein Leser", "partner" not in mcp_door.READERS)
ok("person_refusal: partner bekommt einen Satz",
   bool(mcp_door.person_refusal({"user": "kontakt", "roles": {"partner"}})))
ok("person_refusal: user darf", mcp_door.person_refusal({"user": "u", "roles": {"user"}}) == "")

# ------------------------------------------------------------- /twin/v1
print("\n=== /twin/v1 nur mit Schlüssel ===")
v1 = [r.rule for r in twin.app.url_map.iter_rules()
      if r.rule.startswith("/twin/v1/") and "GET" in (r.methods or ()) and not r.arguments]
ok("Leserouten unter /twin/v1 gefunden", len(v1) >= 3, v1)
bad = []
for url in v1:
    r = client.get(url, headers={"X-OAAP-User": "kontakt", "X-OAAP-Roles": "partner",
                                 "X-OAAP-Person-User": "kontakt",
                                 "X-OAAP-Person-Tenant": "s0",
                                 "X-OAAP-Person-Roles": "tenant_admin"})
    if r.status_code not in (401, 403):
        bad.append((url, r.status_code))
ok("ohne Schlüssel keine Antwort aus /twin/v1, auch mit Personenkopfzeilen", not bad, bad)

for f in FAILED:
    print("ROT:", f)
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehlschläge")
sys.exit(1 if fails else 0)
