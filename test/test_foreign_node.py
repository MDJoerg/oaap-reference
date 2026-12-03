#!/usr/bin/env python3
"""Andere Knoten in derselben App (RFC-0142 Stufe 2b, §4a).

Was diese Datei verteidigt:

    Eine Kopplung aus der App eines anderen Knotens merkt sich dessen
    Herkunft (https, sonst nichts) -- und bekommt keinen Passkey und
    keinen Push von hier (D11).
    /m/api antwortet CORS nur der gekoppelten Herkunft: der Preflight
    fragt identity, die Antwort trägt die Herkunft aus /verify, die das
    Gateway nur an der Tür /m/api kopiert und vorher streicht.
    Die Türen /auth/device/* antworten jeder https-Herkunft, aber nie mit
    Cookies (kein Allow-Credentials).
    Die App am eigenen Knoten meldet ihre fremden Kopplungen; *Geräte*
    erinnert daran.

Aufruf: python3 test/test_foreign_node.py (braucht flask und cryptography
wie der Identity-Dienst; fehlen sie: SKIP).
"""
import base64
import importlib
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.join(HERE, "..", "platform", "services")
IDENTITY_DIR = os.path.join(SERVICES, "identity")
sys.path.insert(0, SERVICES)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:400]}")


try:
    import flask  # noqa: F401
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError as e:
    print("SKIP  flask/cryptography fehlen:", e)
    sys.exit(2)

import devices  # noqa: E402


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def phone_key():
    k = ec.generate_private_key(ec.SECP256R1())
    return b64u(k.public_key().public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint))


NOW = 1_800_000_000
HOME = "https://oaap-test.example"          # where the app was installed
HOST = "oaapx01.example"                    # the other node, this identity

print("=== devices.py: Herkunft, Erinnerung, kein Push ===")
for text, want in (("https://oaap-test.example", "https://oaap-test.example"),
                   ("https://OAAP-Test.Example:8443", "https://oaap-test.example:8443"),
                   ("http://oaap-test.example", ""), ("https://oaap-test.example/m/", ""),
                   ("https://user@oaap-test.example", ""), ("null", ""), ("", ""),
                   ("https://a b.example", ""), ("javascript:alert(1)", "")):
    ok(f"Herkunft {text!r} -> {want!r}", devices.origin_of(text) == want, devices.origin_of(text))

st = devices.empty()
code = devices.new_code(st, "joerg", HOST, "joerg", NOW)
entry, _ = devices.redeem(st, code, HOST, NOW)
dev, _tok = devices.new_device(st, entry, "Android", phone_key(), "t-default", NOW, home=HOME)
code = devices.new_code(st, "joerg", HOST, "joerg", NOW)
entry, _ = devices.redeem(st, code, HOST, NOW)
dev_h, _ = devices.new_device(st, entry, "Android", phone_key(), "t-default", NOW)
ok("die Herkunft steht an der Kopplung, öffentlich sichtbar",
   dev["home"] == HOME and devices.public(dev)["home"] == HOME and devices.public(dev_h)["home"] == "")
ok("gekoppelte Herkünfte: nur die fremde", devices.home_origins(st) == {HOME})
sub = {"endpoint": "https://fcm.googleapis.com/fcm/send/x",
       "keys": {"p256dh": b64u(b"\x04" + bytes(64)), "auth": b64u(bytes(16))}}
why = devices.set_push(st, dev, sub, None, ["instance.down"], NOW)
ok("D11: kein Push-Abo für eine fremde Kopplung", why and not dev.get("push"), why)
ok("... am eigenen Knoten schon", devices.set_push(st, dev_h, sub, None, ["instance.down"], NOW) == "")
devices.revoke(st, dev["id"], "joerg", NOW)
ok("getrennt: die Herkunft zählt nicht mehr", devices.home_origins(st) == set())
ch = devices.set_foreign(dev_h, [{"host": "oaapx02.example", "user": "joerg"},
                                 {"host": "oaapx02.example", "user": "joerg"},
                                 {"host": "bad host", "user": "x"}, "x", {"host": HOST, "user": "own"},
                                 {"host": "OAAPX02.EXAMPLE", "user": "y"}], NOW)
ok("Erinnerung: gesäubert, doppelt nur einmal",
   ch and dev_h["foreign"] == [{"host": "oaapx02.example", "user": "joerg"},
                               {"host": "oaapx02.example", "user": "y"}], dev_h.get("foreign"))
ok("Erinnerung: unverändert -> nichts geschrieben",
   devices.set_foreign(dev_h, [{"host": "oaapx02.example", "user": "y"},
                               {"host": "oaapx02.example", "user": "joerg"}], NOW + 1) is False)
devices.set_foreign(dev_h, [{"host": f"n{i}.example", "user": ""} for i in range(50)], NOW)
ok("Erinnerung: höchstens zwanzig", len(dev_h["foreign"]) == devices.FOREIGN_MAX)

# ------------------------------------------------------------------ identity
print("=== identity: Koppeln aus der App eines anderen Knotens ===")
DATA = tempfile.mkdtemp(prefix="oaap-foreign-test-")
os.environ["SESSION_SECRET"] = "test-session-secret"
os.environ["SETUP_TOKEN"] = "test-setup-token"
os.environ["INTERNAL_API_KEY"] = "test-internal-key"
os.environ["OAAP_IDENTITY_DATA_DIR"] = DATA
os.environ["OAAP_IDENTITY_BUS_LOOP"] = "0"
sys.path.insert(0, IDENTITY_DIR)
sys.modules.pop("app", None)
m = importlib.import_module("app")
m.USERS_FILE = os.path.join(DATA, "users.json")
m.KEYS_FILE = os.path.join(DATA, "api-keys.json")
m.THROTTLE_FILE = os.path.join(DATA, "login-throttle.json")
m.AUDIT_LOG = os.path.join(DATA, "audit.jsonl")
m.TENANTS_FILE = os.path.join(DATA, "tenants.json")
m.DEVICES_FILE = os.path.join(DATA, "devices.json")
m.DEVICES_LOCK_FILE = os.path.join(DATA, "devices.lock")
m.VAPID_FILE = os.path.join(DATA, "vapid.json")
with open(m.TENANTS_FILE, "w", encoding="utf-8") as f:
    json.dump({"tenants": {"t-default": {"label": "default"}}}, f)
with open(m.USERS_FILE, "w", encoding="utf-8") as f:
    json.dump([{"username": "joerg", "display_name": "Joerg", "password_hash": "", "kind": "human",
                "roles": ["server_admin", "admin", "user"], "groups": [], "tenant": "t-default",
                "active": True, "session_epoch": 0}], f)
c = m.app.test_client()
IK = {"X-OAAP-Internal-Key": "test-internal-key"}
B = "https://" + HOST


def pair(origin=None):
    r = c.post("/internal/devices/code", json={"actor": "joerg", "host": HOST}, headers=IK)
    hdr = {"Origin": origin} if origin else {}
    r = c.post("/auth/device/pair", json={"code": r.get_json()["code"], "name": "Android",
                                          "key": phone_key()}, headers=hdr, base_url=B)
    return r.status_code, r.get_json(), r


st_, j, r = pair(HOME)
ok("aus der App von oaap-test: gekoppelt, Herkunft vermerkt, kein Passkey",
   st_ == 200 and j["home"] == HOME and j["passkey"] is None
   and m.load_devices()["devices"][-1]["home"] == HOME, j)
ok("... und die Antwort darf jene App lesen",
   r.headers.get("Access-Control-Allow-Origin") == HOME
   and "Access-Control-Allow-Credentials" not in r.headers, dict(r.headers))
tok_f, dev_f = j["token"], j["device"]
st_, j, r = pair(B)
ok("vom eigenen Knoten (gleiche Herkunft): keine fremde Kopplung, Passkey wie bisher",
   st_ == 200 and j["home"] == "" and j["passkey"] and "Access-Control-Allow-Origin" not in r.headers, j)
tok_h, dev_h = j["token"], j["device"]
st_, j, r = pair()
ok("ohne Origin: wie bisher", st_ == 200 and j["home"] == "")
st_, j, r = pair("http://oaap-test.example")
ok("aus einer App ohne https: abgelehnt", st_ == 400 and "https" in j["error"], j)
st_, j, r = pair("https://oaap-test.example/m/")
ok("eine Herkunft mit Pfad: abgelehnt", st_ == 400, j)
r = c.post("/internal/devices/code", json={"actor": "joerg", "host": HOST}, headers=IK)
r = c.post("/auth/device/pair", json={"code": r.get_json()["code"], "name": "x", "key": phone_key()},
           headers={"Origin": HOME}, base_url=HOME)
ok("der Code gilt weiter nur an seiner Adresse, auch aus fremder App", r.status_code == 403)

print("=== identity: /verify und der Preflight ===")


def verify(token):
    return c.get("/verify?device=1", headers={"Authorization": "Bearer " + token}, base_url=B)


r = verify(tok_f)
ok("/verify mit der fremden Kopplung: die Person und die Herkunft ihrer App",
   r.status_code == 204 and r.headers["X-OAAP-User"] == "joerg"
   and r.headers.get(m.DEVICE_ORIGIN_HEADER) == HOME, dict(r.headers))
r = verify(tok_h)
ok("/verify mit der eigenen Kopplung: keine Herkunft", r.status_code == 204
   and m.DEVICE_ORIGIN_HEADER not in r.headers)


def preflight(origin, path=m.DEVICE_PREFLIGHT):
    return c.open(path, method="OPTIONS", base_url=B,
                  headers={"Origin": origin, "Access-Control-Request-Method": "GET",
                           "Access-Control-Request-Headers": "authorization"})


r = preflight(HOME)
ok("Preflight der gekoppelten Herkunft: erlaubt, Authorization als Kopfzeile",
   r.status_code == 204 and r.headers.get("Access-Control-Allow-Origin") == HOME
   and "Authorization" in r.headers.get("Access-Control-Allow-Headers", "")
   and "Access-Control-Allow-Credentials" not in r.headers, dict(r.headers))
r = preflight("https://evil.example")
ok("Preflight einer fremden, nie gekoppelten Herkunft: nichts",
   "Access-Control-Allow-Origin" not in r.headers)
r = preflight(B)
ok("Preflight der eigenen Herkunft: nichts nötig", "Access-Control-Allow-Origin" not in r.headers)
r = preflight(HOME, "/auth/device/renew")
ok("die Türen /auth/device/*: CORS für die App, ohne Cookies",
   r.headers.get("Access-Control-Allow-Origin") == HOME
   and "Access-Control-Allow-Credentials" not in r.headers, dict(r.headers))
r = c.post("/auth/device/renew", json={"device": "000000000000", "ts": 1, "sig": "x"},
           headers={"Origin": "https://other.example"}, base_url=B)
ok("eine Ablehnung dort ist lesbar (die App sagt warum)", r.status_code == 401
   and r.headers.get("Access-Control-Allow-Origin") == "https://other.example")
r = c.get("/auth/whoami", headers={"Origin": HOME}, base_url=B)
ok("andere Wege von identity: keine CORS-Antwort", "Access-Control-Allow-Origin" not in r.headers)

print("=== identity: kein Push, Erinnerung ===")
r = c.post("/auth/device/push", json={"sub": sub}, base_url=B,
           headers={"Authorization": "Bearer " + tok_f, "Origin": HOME})
ok("Push einschalten über die fremde Kopplung: abgelehnt (D11)", r.status_code == 400
   and "E-Mail" in r.get_json()["error"], r.get_json())
r = c.post("/auth/device/foreign", json={"foreign": [{"host": "oaapx02.example", "user": "joerg"}]},
           headers={"Authorization": "Bearer " + tok_h}, base_url=B)
ok("die App am eigenen Knoten meldet ihre fremden Kopplungen", r.status_code == 200
   and r.get_json()["foreign"] == [{"host": "oaapx02.example", "user": "joerg"}], r.get_json())
lst = c.get("/internal/devices", query_string={"actor": "joerg"}, headers=IK).get_json()["devices"]
mine = [d for d in lst if d["id"] == dev_h]
ok("... die Liste für *Geräte* zeigt sie", mine and mine[0]["foreign"][0]["host"] == "oaapx02.example",
   mine)
r = c.post("/auth/device/foreign", json={"foreign": []}, base_url=B,
           headers={"Authorization": "Bearer " + tok_f, "Origin": HOME})
ok("eine fremde Kopplung meldet nichts", r.status_code == 400)
r = c.post("/auth/device/foreign", json={"foreign": "x"},
           headers={"Authorization": "Bearer " + tok_h}, base_url=B)
ok("foreign muss eine Liste sein", r.status_code == 400)
r = c.post("/auth/device/forget", headers={"Authorization": "Bearer " + tok_f, "Origin": HOME},
           base_url=B)
ok("Abmelden in der fremden App: getrennt, Antwort lesbar", r.status_code == 200
   and r.headers.get("Access-Control-Allow-Origin") == HOME and verify(tok_f).status_code == 401)
r = preflight(HOME)
ok("danach: der Preflight dieser Herkunft bekommt nichts mehr",
   "Access-Control-Allow-Origin" not in r.headers)

# ------------------------------------------------------------------ gateway
print("=== Gateway: die Tür /m/api ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
try:
    import appctl  # noqa: E402
except Exception as e:  # noqa: BLE001
    appctl = None
    print("SKIP  appctl:", e)
if appctl is not None:
    ok("ein Name für die Kopfzeile, hier wie in identity",
       appctl.DEVICE_ORIGIN_HEADER == m.DEVICE_ORIGIN_HEADER
       and appctl.DEVICE_PREFLIGHT == m.DEVICE_PREFLIGHT)
    body = "\n".join(appctl._portal_site_body())
    base = open(os.path.join(HERE, "..", "platform", "Caddyfile"), encoding="utf-8").read()
    for label, text in (("erzeugte Site", body), ("Caddyfile :80", base)):
        blk = re.search(r"handle /m/api/\* \{(.*?)\n\t\}", text, re.S)
        b = blk.group(1) if blk else ""
        strike = f"request_header -{appctl.DEVICE_ORIGIN_HEADER}"
        ok(f"{label}: die Kopfzeile des Clients gestrichen, vor jedem inneren Weg",
           strike in b and b.index(strike) < b.index("handle @m_api_preflight")
           and b.index(strike) < b.index("forward_auth"), b[:300])
        pre = re.search(r"handle @m_api_preflight \{(.*?)\n\t\t\}", b, re.S)
        ok(f"{label}: der Preflight (OPTIONS) geht an identity, ohne Kopfzeilen des Clients",
           "@m_api_preflight method OPTIONS" in b and pre
           and f"rewrite * {appctl.DEVICE_PREFLIGHT}" in pre.group(1)
           and "reverse_proxy identity:8000" in pre.group(1)
           and all(f"request_header -{h}" in pre.group(1) for h in appctl.IDENTITY_HEADERS),
           pre.group(1) if pre else b)
        ok(f"{label}: der Aufruf kopiert die Herkunft aus /verify, und nur hier",
           ("copy_headers " + " ".join(appctl.IDENTITY_HEADERS) + " " + appctl.DEVICE_ORIGIN_HEADER) in b
           and text.count(appctl.DEVICE_ORIGIN_HEADER) == 2, text.count(appctl.DEVICE_ORIGIN_HEADER))
    ok("die erzeugte Site gilt nicht als veraltet", not appctl._site_identity_stale(body))
    ok("eine fremde copy_headers-Zeile gilt weiter als veraltet",
       appctl._site_identity_stale(body + "\n\t\tcopy_headers X-OAAP-User X-Evil"))

# ------------------------------------------------------------------ portal
print("=== Portal: /m/api für die fremde App, Geräte, die App ===")
sys.path.insert(0, os.path.join(SERVICES, "portal"))
sys.modules.pop("app", None)
try:
    portal = importlib.import_module("app")
    import mobile_view as mv  # noqa: E402
except ImportError as e:
    portal = None
    print("SKIP  Portal:", e)
if portal is not None:
    portal.identity_users = lambda: [{"username": "joerg", "tenant": "",
                                      "roles": ["server_admin", "user"]}]
    pc = portal.app.test_client()
    H = {"X-OAAP-User": "joerg", "X-OAAP-Roles": "server_admin,user", "Host": HOST}
    r = pc.get("/m/api/lage", headers=dict(H, Origin=HOME, **{"X-OAAP-Device-Origin": HOME}))
    ok("/m/api/lage mit der Herkunft aus /verify: die App darf lesen",
       r.status_code == 200 and r.headers.get("Access-Control-Allow-Origin") == HOME and "Origin" in r.headers.get("Vary", ""),
       dict(r.headers))
    r = pc.get("/m/api/lage", headers=dict(H, Origin=HOME))
    ok("... ohne sie: keine CORS-Antwort", "Access-Control-Allow-Origin" not in r.headers)
    r = pc.get("/geraete", headers=dict(H, Origin=HOME, **{"X-OAAP-Device-Origin": HOME}))
    ok("andere Seiten des Portals: nie", r.status_code == 200
       and "Access-Control-Allow-Origin" not in r.headers, r.status_code)
    body = {"target": "https://example.org", "channel": "x"}
    r = pc.post("/m/api/kurzlink", json=body, headers=dict(H, Origin=HOME))
    ok("Kurzlink von fremder Herkunft ohne Kopplung: 403",
       r.status_code == 403 and "Herkunft" in r.get_json()["error"])
    r = pc.post("/m/api/kurzlink", json=body,
                headers=dict(H, Origin=HOME, **{"X-OAAP-Device-Origin": HOME,
                                               "Sec-Fetch-Site": "cross-site"}))
    ok("... mit der gekoppelten Herkunft: an der Herkunft vorbei (weiter wie am Knoten)",
       r.status_code == 409 and "Herkunft" not in r.get_json()["error"],
       (r.status_code, r.get_json()))
    r = pc.post("/m/api/kurzlink", json=body,
                headers=dict(H, Origin="https://evil.example",
                             **{"X-OAAP-Device-Origin": HOME, "Sec-Fetch-Site": "cross-site"}))
    ok("... eine andere Herkunft mit fremder Kopplung: 403", r.status_code == 403)

    class R:
        def __init__(self, code, j):
            self.status_code, self._j = code, j

        def json(self):
            return self._j
    portal.INTERNAL.get = lambda url, params=None, timeout=None: R(200, {"devices": [
        {"id": "a1b2c3d4e5f6", "user": "joerg", "tenant": "", "host": HOST, "name": "Android · Chrome",
         "created": "2026-12-03T10:00:00Z", "last_seen": "2026-12-03T11:00:00Z", "passkey": False,
         "push": False, "home": HOME, "foreign": [], "revoked": False, "revoked_by": "",
         "revoked_at": ""},
        {"id": "b1b2c3d4e5f6", "user": "joerg", "tenant": "", "host": HOST, "name": "iPhone",
         "created": "2026-12-03T10:00:00Z", "last_seen": "2026-12-03T11:00:00Z", "passkey": True,
         "push": True, "home": "", "foreign": [{"host": "oaapx02.example", "user": "joerg"}],
         "revoked": False, "revoked_by": "", "revoked_at": ""}]})
    portal.identity_users = lambda: [{"username": "joerg", "tenant": ""}]
    html = pc.get("/geraete", headers=H).get_data(as_text=True)
    ok("Geräte: „in der App von …“ und „auch gekoppelt mit …“",
       "in der App von <code>oaap-test.example</code>" in html
       and "auch gekoppelt mit: <code>oaapx02.example</code> (joerg)" in html, html[-2500:])
    ok("Geräte: wie man einen anderen Knoten koppelt",
       "Anderen Knoten koppeln" in portal.DEVICES_BODY)

    page = mv.page("OAAP Lage", "Lage")
    ok("App: jeder Aufruf einer Identität geht an ihre Adresse",
       "fetch(at(p,path)" in page and "fetch(at(p,'/auth/device/renew')" in page
       and "base+'/auth/device/pair'" in page)
    ok("App: „Anderen Knoten koppeln“ mit Adresse oder Link, Code", "Anderen Knoten koppeln" in page
       and "searchParams.get('pair')" in page)
    ok("App: kein Push und kein Fingerabdruck für eine fremde Identität",
       "x.push&&!x.base" in page and "if(p.base){box.appendChild" in page
       and "!p.base&&!p.passkey" in page)
    ok("App: meldet fremde Kopplungen an den eigenen Knoten", "'/auth/device/foreign'" in page)
    ok("App: „Im Portal öffnen“ am Knoten der Identität", "l.href=at(cur()," in page)

print()
print(f"{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
