#!/usr/bin/env python3
"""Aktionen am Handy (RFC-0142 Stufe 3, erster Teil, §6).

Was diese Datei verteidigt:

    Nur die Schalter, die nicht warten können und sich zurücknehmen
    lassen, gibt es am Handy (mobile_actions.ACTIONS); alles aus D6
    „nie am Handy“ lässt sich weder erfragen noch bestätigen noch senden.
    Vor jeder Aktion fragt identity den Passkey -- eine Frage für genau
    diese Aktion (Instanz, Aktion, Felder), zwei Minuten, ein Versuch,
    mit Fingerabdruck oder Gesicht (UV). /verify prüft die Antwort und
    nennt das bestätigte Digest in einer Kopfzeile, die das Gateway nur
    an der Tür /m/api kopiert und vorher streicht.
    Das Portal rechnet das Digest aus dem, was ankam, und schickt nur
    bei Gleichheit -- denselben Spool-Auftrag wie der Knopf im Portal,
    mit `via: mobile`. Der Knoten urteilt wie immer und schreibt
    `via: mobile` in jede Audit-Zeile dieses Auftrags.

Aufruf: python3 test/test_mobile_actions.py (braucht flask und
cryptography wie der Identity-Dienst; fehlen sie: SKIP).
"""
import base64
import hashlib
import importlib
import json
import os
import re
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.join(HERE, "..", "platform", "services")
IDENTITY_DIR = os.path.join(SERVICES, "identity")
NODE_DATA = tempfile.mkdtemp(prefix="oaap-mobact-node-")
os.environ["OAAP_DATA_DIR"] = NODE_DATA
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
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError as e:
    print("SKIP  flask/cryptography fehlen:", e)
    sys.exit(2)

import devices  # noqa: E402
import mobile_actions as ma  # noqa: E402


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def point(k):
    return k.public_key().public_bytes(serialization.Encoding.X962,
                                       serialization.PublicFormat.UncompressedPoint)


NOW = 1_800_000_000
HOST = "oaap-test.example"

print("=== mobile_actions: welche Aktionen, welche Felder ===")
p, why = ma.clean("maintenance", {"on": True, "message": "  Gleich zurück.  ", "evil": 1})
ok("Wartung an: Felder gesäubert, Fremdes fällt weg",
   p == {"on": True, "message": "Gleich zurück."} and not why, (p, why))
p, why = ma.clean("maintenance", {"on": False, "message": "x"})
ok("Wartung aus: der Satz für Besucher fällt weg", p == {"on": False, "message": ""}, p)
ok("„on“ muss wahr oder falsch sein, nicht „ja“", ma.clean("maintenance", {"on": "yes"})[0] is None)
ok("ein Satz höchstens 500 Zeichen",
   len(ma.clean("maintenance", {"on": True, "message": "x" * 900})[0]["message"]) == 500)
ok("KI-Abrufer: nur bekannte Stufen", ma.clean("ai-fetchers", {"level": "some"})[0] is None
   and ma.clean("ai-fetchers", {"level": "", "reason": "r"})[0] == {"level": "", "reason": ""})
ok("Seiten-Check nur „Jetzt prüfen“ (schalten gehört an einen Bildschirm)",
   ma.clean("site-check", {"op": "run"})[0] == {"op": "run"}
   and ma.clean("site-check", {"on": True})[0] is None)
ok("Neu starten, Aufwecken: keine Felder", ma.clean("restart", {"x": 1})[0] == {}
   and ma.clean("wake", None)[0] == {})
NEVER = ("remove", "install", "instance-people", "rename", "config", "backup", "restore",
         "domains", "secrets", "host-updates", "site-watch", "shortlinks", "rebuild",
         "standby", "redeploy", "reboot", "care", "catalog-put", "bulk")
ok("D6 und alles, was erst später kommt: unbekannt, also nicht erfragbar",
   all(ma.clean(a, {})[0] is None for a in NEVER), [a for a in NEVER if ma.clean(a, {})[0] is not None])
ok("Instanzname: nur Zeichen eines Schlüssels", ma.clean_name("verein-web") == "verein-web"
   and ma.clean_name("../x") == "" and ma.clean_name("a b") == "" and ma.clean_name("") == "")
d1 = ma.digest("shop", "maintenance", {"on": True, "message": "a"})
ok("Digest: gleich für gleiche Eingabe, anders für jede Abweichung",
   d1 == ma.digest("shop", "maintenance", {"message": "a", "on": True})
   and len({d1, ma.digest("shop2", "maintenance", {"on": True, "message": "a"}),
            ma.digest("shop", "maintenance", {"on": False, "message": "a"}),
            ma.digest("shop", "maintenance", {"on": True, "message": "b"}),
            ma.digest("shop", "login-required", {"on": True, "message": "a"})}) == 5)
ok("Titel für Handy und Antwort", ma.title("maintenance", {"on": True}) == "Wartung an"
   and ma.title("maintenance", {"on": False}) == "Wartung aus"
   and ma.title("ai-fetchers", {"level": "all"}) == "Alle KI-Abrufer sperren")
import bindings  # noqa: E402
FIRST = ("maintenance", "login-required", "restart", "wake", "ai-fetchers", "site-check")
ok("die Schalter des ersten Teils darf ein Betreuer (der Knoten urteilt wie immer)",
   all(bindings.action(a, ma.clean(a, {"on": True, "op": "run", "level": ""})[0])
       in bindings.ACTIONS["caretaker"] for a in FIRST))
ok("Test → Produktion und Zurück: ein Verantwortlicher, kein Betreuer",
   all(a in bindings.ACTIONS["owner"] and a not in bindings.ACTIONS["caretaker"]
       for a in ("promote", "rollback")))
ok("... das vorige Abbild (Neubau) in keiner Bindung: nur Verwalter",
   all("rebuild" not in v for v in bindings.ACTIONS.values()))

print("=== mobile_actions: Versionen mit von → nach ===")
PR = {"from": "web-test", "version": "1.3", "now": "1.2"}
p, why = ma.clean("promote", dict(PR, target="other", confirmed=True))
ok("Test → Produktion: Quelle und beide Versionen, sonst nichts (kein Ziel, kein Häkchen)",
   p == PR and not why, (p, why))
ok("... ohne Quelle keine Frage", ma.clean("promote", {"version": "1"})[0] is None
   and ma.clean("promote", {"from": "../x"})[0] is None)
ok("Zurück: nur ein Paketname", ma.clean("rollback", {"artifact": "1.1-abc.zip"})[0]
   == {"artifact": "1.1-abc.zip", "version": "", "now": ""}
   and ma.clean("rollback", {"artifact": "../../etc/x.zip"})[0] is None
   and ma.clean("rollback", {"artifact": "x.tar"})[0] is None)
ok("vorige Abbild: keine Felder", ma.clean("rebuild-back", {"op": "start"})[0] == {})
ok("der Titel zeigt von → nach (auch in der Frage des Passkeys)",
   ma.title("promote", PR) == "Test → Produktion: 1.3 statt 1.2 (aus web-test)"
   and ma.title("rollback", {"artifact": "a.zip", "version": "1.1", "now": "1.2"})
   == "Zurück auf 1.1 statt 1.2" and ma.title("rebuild-back", {}) == "Zurück auf das vorige Abbild")
ok("das Digest bindet die Versionen: eine andere Version ist eine andere Bestätigung",
   ma.digest("web", "promote", PR) != ma.digest("web", "promote", dict(PR, version="1.4"))
   and ma.digest("web", "promote", PR) != ma.digest("web", "promote", dict(PR, now="1.1")))

print("=== devices.py: die Antwort des Passkeys ===")
PK = ec.generate_private_key(ec.SECP256R1())
CRED = b"cred-0123456789"


def new_dev():
    return {"id": "abcdef012345", "user": "joerg", "host": HOST,
            "passkey": {"id": b64u(CRED), "key": b64u(point(PK)), "sign_count": 0}}


def answer(ch, host=HOST, origin=None, flags=0x05, count=0, typ="webauthn.get", key=PK,
           cid=CRED, rp=None):
    cdata = json.dumps({"type": typ, "challenge": ch,
                        "origin": origin or "https://" + host}).encode()
    auth = hashlib.sha256((rp or host).encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")
    sig = key.sign(auth + hashlib.sha256(cdata).digest(), ec.ECDSA(hashes.SHA256()))
    return {"id": b64u(cid), "clientDataJSON": b64u(cdata), "authenticatorData": b64u(auth),
            "signature": b64u(sig)}


dev = new_dev()
ch = devices.confirm_challenge(dev, d1, NOW)
got, why = devices.verify_assertion(dev, answer(ch), HOST, NOW + 5)
ok("richtige Antwort: das Digest der Frage", got == d1 and not why, why)
got, why = devices.verify_assertion(dev, answer(ch), HOST, NOW + 6)
ok("dieselbe Antwort noch einmal: verbraucht", not got and "abgelaufen" in why, why)


def case(label, mk, now_off=5, setup=None):
    d = new_dev()
    if setup:
        setup(d)
    c = devices.confirm_challenge(d, d1, NOW)
    g, w = devices.verify_assertion(d, mk(c), HOST, NOW + now_off)
    ok(label, not g and w and d.get("confirm") is None, (g, w))


case("nach zwei Minuten: abgelaufen", lambda c: answer(c), now_off=devices.CONFIRM_TTL + 1)
case("andere Herkunft", lambda c: answer(c, origin="https://evil.example"))
case("Passkey einer anderen Adresse (rpId)", lambda c: answer(c, rp="evil.example"))
case("ohne Fingerabdruck/Gesicht (UV fehlt)", lambda c: answer(c, flags=0x01))
case("ohne Anwesenheit (UP fehlt)", lambda c: answer(c, flags=0x04))
case("ein Registrierungsvorgang statt einer Bestätigung", lambda c: answer(c, typ="webauthn.create"))
case("andere Frage", lambda c: answer("x" + c[1:]))
case("ein anderer Schlüssel unterschreibt", lambda c: answer(c, key=ec.generate_private_key(ec.SECP256R1())))
case("ein anderer Passkey", lambda c: answer(c, cid=b"other"))
case("unlesbar", lambda c: {"clientDataJSON": "!!", "authenticatorData": "", "signature": ""})
case("kein Passkey an der Kopplung", lambda c: answer(c), setup=lambda d: d.pop("passkey"))
case("Zähler wächst nicht (kopierter Schlüssel)", lambda c: answer(c, count=7),
     setup=lambda d: d["passkey"].update(sign_count=9))
d = new_dev()
d["passkey"]["sign_count"] = 3
c = devices.confirm_challenge(d, d1, NOW)
g, w = devices.verify_assertion(d, answer(c, count=4), HOST, NOW)
ok("Zähler wächst: angenommen und gemerkt", g == d1 and d["passkey"]["sign_count"] == 4, w)

# ------------------------------------------------------------------ identity
print("=== identity: Frage und Prüfung in /verify ===")
DATA = tempfile.mkdtemp(prefix="oaap-mobact-id-")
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
    key = ec.generate_private_key(ec.SECP256R1())
    r = c.post("/auth/device/pair", json={"code": r.get_json()["code"], "name": "Android",
                                          "key": b64u(point(key))},
               headers={"Origin": origin} if origin else {}, base_url=B)
    return r.get_json()


j = pair()
tok, did = j["token"], j["device"]
A = {"Authorization": "Bearer " + tok}
ACT = {"instance": "shop", "action": "maintenance", "params": {"on": True, "message": "Gleich."}}
r = c.post("/auth/device/confirm", json=ACT, headers=A, base_url=B)
ok("ohne hinterlegten Fingerabdruck: keine Frage, mit Satz", r.status_code == 409
   and "Fingerabdruck" in r.get_json()["error"], r.get_json())
with m.devices_rw() as st:
    devices.find(st, did)["passkey"] = {"id": b64u(CRED), "key": b64u(point(PK)), "sign_count": 0}
r = c.post("/auth/device/confirm", json=ACT, headers=A, base_url=B)
q = r.get_json()
ok("mit Fingerabdruck: Frage, Passkey-Kennung, Adresse, Titel",
   r.status_code == 200 and q["ok"] and q["credential"] == b64u(CRED) and q["rp"] == HOST
   and q["title"] == "Wartung an", q)
want = ma.digest("shop", "maintenance", {"on": True, "message": "Gleich."})
ok("die Frage gehört zu genau dieser Aktion",
   devices.find(m.load_devices(), did)["confirm"]["digest"] == want)
r = c.post("/auth/device/confirm", json={"instance": "shop", "action": "remove", "params": {}},
           headers=A, base_url=B)
ok("D6: „remove“ lässt sich nicht einmal erfragen", r.status_code == 400, r.get_json())
r = c.post("/auth/device/confirm", json=dict(ACT, instance="../etc"), headers=A, base_url=B)
ok("kaputter Instanzname: 400", r.status_code == 400)
r = c.post("/auth/device/confirm", json=ACT, base_url=B)
ok("ohne Token: 401", r.status_code == 401)
r = c.post("/auth/device/confirm", json=ACT, headers=A, base_url=B)
q = r.get_json()


def proof(ans):
    return b64u(json.dumps(ans).encode())


def verify(extra=None):
    return c.get("/verify?device=1", headers=dict(A, **(extra or {})), base_url=B)


r = verify()
ok("/verify ohne Antwort: wie bisher, keine Bestätigung",
   r.status_code == 204 and m.DEVICE_CONFIRMED_HEADER not in r.headers)
r = verify({m.DEVICE_PROOF_HEADER: proof(answer(q["challenge"]))})
ok("/verify mit der Antwort: die Person und das bestätigte Digest",
   r.status_code == 204 and r.headers["X-OAAP-User"] == "joerg"
   and r.headers.get(m.DEVICE_CONFIRMED_HEADER) == want, (r.status_code, dict(r.headers)))
r = verify({m.DEVICE_PROOF_HEADER: proof(answer(q["challenge"]))})
ok("dieselbe Antwort ein zweites Mal: 403, die Aktion kommt nicht durch",
   r.status_code == 403 and "abgelaufen" in r.get_json()["error"], r.get_data(as_text=True))
r = c.post("/auth/device/confirm", json=ACT, headers=A, base_url=B)
q = r.get_json()
r = verify({m.DEVICE_PROOF_HEADER: proof(answer(q["challenge"], flags=0x01))})
ok("ohne Fingerabdruck geprüft: 403, im Audit vermerkt", r.status_code == 403
   and any('"device.confirm"' in ln and '"denied"' in ln
           for ln in open(m.AUDIT_LOG, encoding="utf-8")), r.get_data(as_text=True))
r = verify({m.DEVICE_PROOF_HEADER: "x" * (m.PROOF_MAX + 1)})
ok("übergroße Antwort: 403", r.status_code == 403)
r = c.get("/verify", headers={m.DEVICE_PROOF_HEADER: proof(answer("x"))}, base_url=B)
ok("ohne Gerätesitzung zählt die Kopfzeile nichts (keine Bestätigung)",
   m.DEVICE_CONFIRMED_HEADER not in r.headers)
jf = pair("https://oaapx01.example")
r = c.post("/auth/device/confirm", json=ACT, base_url=B,
           headers={"Authorization": "Bearer " + jf["token"], "Origin": "https://oaapx01.example"})
ok("Kopplung aus der App eines anderen Knotens: keine Aktionen (kein Passkey hier)",
   r.status_code == 409 and "eigenen App" in r.get_json()["error"], r.get_json())

# ------------------------------------------------------------------ gateway
print("=== Gateway: die Tür /m/api ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
import appctl  # noqa: E402

ok("ein Name für die Kopfzeile, in identity und am Gateway",
   appctl.DEVICE_CONFIRMED_HEADER == m.DEVICE_CONFIRMED_HEADER)
body = "\n".join(appctl._portal_site_body())
base = open(os.path.join(HERE, "..", "platform", "Caddyfile"), encoding="utf-8").read()
for label, text in (("erzeugte Site", body), ("Caddyfile :80", base)):
    blk = re.search(r"handle /m/api/\* \{(.*?)\n\t\}", text, re.S)
    b = blk.group(1) if blk else ""
    strike = f"request_header -{appctl.DEVICE_CONFIRMED_HEADER}"
    ok(f"{label}: die Kopfzeile des Clients gestrichen, vor forward_auth",
       strike in b and b.index(strike) < b.index("forward_auth"), b[:300])
    ok(f"{label}: kopiert aus /verify, und nur an dieser Tür",
       re.search(r"copy_headers [^\n]*" + appctl.DEVICE_CONFIRMED_HEADER, b)
       and text.count(appctl.DEVICE_CONFIRMED_HEADER) == 2, text.count(appctl.DEVICE_CONFIRMED_HEADER))
    ok(f"{label}: die Antwort des Handys (Proof) wird nicht gestrichen -- identity braucht sie",
       m.DEVICE_PROOF_HEADER not in text)
ok("die erzeugte Site gilt nicht als veraltet", not appctl._site_identity_stale(body))
ok("eine Site von 0.1.418 (ohne die neue Kopfzeile) gilt als veraltet",
   appctl._site_identity_stale(body.replace(" " + appctl.DEVICE_CONFIRMED_HEADER, "")))

# ------------------------------------------------------------------ worker
print("=== Knoten: der Auftrag vom Handy, `via: mobile` im Audit ===")
appctl.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
for fn in ("_republish_sites", "write_instance_modes", "state_view_write", "rehearsal_view_write"):
    setattr(appctl, fn, lambda *a, **kw: None)
os.makedirs(appctl.APPS_DIR, exist_ok=True)
tid = appctl.ensure_default_tenant()
with open(appctl.REGISTRY, "w", encoding="utf-8") as f:
    json.dump({"instances": {"shop": {"tenant": tid}}}, f)
NODE_USERS = [{"username": "joerg", "tenant": tid, "roles": ["server_admin"], "active": True}]
appctl._read_identity_users = lambda: NODE_USERS


def spool(rid, req):
    q = os.path.join(appctl.SPOOL_DIR, "queue")
    os.makedirs(q, exist_ok=True)
    with open(os.path.join(q, rid + ".json"), "w", encoding="utf-8") as f:
        json.dump(dict({"id": rid, "instance": "shop"}, **req), f)


def log_lines():
    try:
        return [json.loads(ln) for ln in open(appctl.TENANT_LOG, encoding="utf-8") if ln.strip()]
    except OSError:
        return []


spool("r1", {"action": "maintenance", "on": True, "message": "Gleich.", "by": "joerg",
             "via": "mobile"})
try:
    appctl.cmd_process_deploys(None)
    ran = True
except Exception as e:  # noqa: BLE001
    ran = False
    print("      Worker:", type(e).__name__, e)
res = {}
try:
    res = json.load(open(os.path.join(appctl.SPOOL_DIR, "results", "r1.json"), encoding="utf-8"))
except OSError:
    pass
mt = [e for e in log_lines() if e["action"] == "instance.maintenance"]
ok("Wartung an vom Handy: ausgeführt, die Audit-Zeile sagt via: mobile",
   ran and res.get("ok") and mt and mt[-1].get("via") == "mobile" and mt[-1]["who"] == "joerg"
   and mt[-1]["role"] == "server_admin" and mt[-1]["detail"] == "on", (res, mt))
ok("... die Instanz ist in Wartung", (appctl.load_registry()["instances"]["shop"]
                                      .get("maintenance") or {}).get("message") == "Gleich.")
ok("nach dem Auftrag trägt keine Zeile mehr via", appctl.AUDIT_VIA == "")
spool("r2", {"action": "maintenance", "on": False, "by": "joerg"})
appctl.cmd_process_deploys(None)
mt = [e for e in log_lines() if e["action"] == "instance.maintenance"]
ok("Wartung aus aus dem Portal: keine via-Angabe", mt[-1]["detail"] == "off" and "via" not in mt[-1],
   mt[-1])
n = len(log_lines())
spool("r3", {"action": "maintenance", "on": True, "via": "mobile"})
appctl.cmd_process_deploys(None)
res = json.load(open(os.path.join(appctl.SPOOL_DIR, "results", "r3.json"), encoding="utf-8"))
ok("via: mobile ohne Person: abgelehnt wie jeder Auftrag ohne Person",
   not res["ok"] and "signed-in" in res["message"]
   and not appctl.load_registry()["instances"]["shop"].get("maintenance"), res)
ok("... und nirgends ein via: mobile ohne Person", all(e.get("via") != "mobile" or e.get("who") == "joerg"
                                                      for e in log_lines()[n:]), log_lines()[n:])

print("=== Knoten: zurück aufs vorige Abbild vom Handy ===")
reg = appctl.load_registry()
reg["instances"]["shop"].pop("maintenance", None)
reg["instances"]["shop"].update({"rebuild": {"state": "done"}, "image": "oaap-inst/shop:1",
                                 "container": "oaap-shop"})
appctl.save_registry(reg)
appctl.images.inspect_image = lambda ref: {"Id": "sha256:x"}
appctl._docker_ok = lambda cmd, timeout=900: (True, "")
appctl._rebuild_recreate_and_wait = lambda name: True
appctl._care_images = lambda *a, **kw: None
appctl._care_fresh = lambda *a, **kw: {}
spool("r4", {"action": "rebuild", "op": "back", "by": "joerg", "via": "mobile"})
appctl.cmd_process_deploys(None)
res = json.load(open(os.path.join(appctl.SPOOL_DIR, "results", "r4.json"), encoding="utf-8"))
rb = [e for e in log_lines() if e["action"] == "instance.rebuild"]
ok("voriges Abbild vom Handy: ausgeführt, die Audit-Zeile sagt via: mobile",
   res.get("ok") and rb and rb[-1].get("via") == "mobile" and rb[-1]["who"] == "joerg"
   and "previous image" in rb[-1]["detail"], (res, rb))

# ------------------------------------------------------------------ portal
print("=== Portal: /m/api/aktion ===")
sys.path.insert(0, os.path.join(SERVICES, "portal"))
sys.modules.pop("app", None)
try:
    portal = importlib.import_module("app")
    import mobile_view as mv  # noqa: E402
except ImportError as e:
    portal = None
    print("SKIP  Portal:", e)
if portal is not None:
    ok("ein Name für die Kopfzeile, im Portal wie am Gateway",
       portal.MOBILE_CONFIRMED_HEADER == appctl.DEVICE_CONFIRMED_HEADER)
    INSTS = {"shop": {"tenant": "t-default", "maintenance": {"since": "x"}},
             "club-web": {"tenant": "t-club"}}
    portal.load_instances = lambda: INSTS
    portal.identity_users = lambda: [{"username": "joerg", "tenant": "t-default"},
                                     {"username": "vera", "tenant": "t-club"}]
    portal._deploy_now = lambda name: False
    portal.visible_instances = lambda: [k for k, v in INSTS.items()
                                        if v.get("tenant") == "t-club"]
    SENT = []
    ANSWER = {"res": {"ok": True, "message": "is in maintenance"}}

    def fake_queue(name, payload, wait):
        SENT.append((name, payload))
        return ANSWER["res"]
    portal._queue_and_wait = fake_queue
    pc = portal.app.test_client()
    H = {"X-OAAP-User": "joerg", "X-OAAP-Roles": "server_admin,user", "Host": HOST}

    def post(act, confirmed=None, h=None):
        hh = dict(h or H)
        if confirmed is not None:
            hh[portal.MOBILE_CONFIRMED_HEADER] = confirmed
        return pc.post("/m/api/aktion", json=act, headers=hh)

    r = post(ACT)
    ok("ohne bestätigtes Digest: 403, nichts gesendet", r.status_code == 403
       and "Fingerabdruck" in r.get_json()["error"] and not SENT, r.get_json())
    r = post(dict(ACT, params={"on": True, "message": "Anders."}), want)
    ok("anderer Satz als bestätigt: 403, nichts gesendet", r.status_code == 403 and not SENT)
    r = post(dict(ACT, instance="club-web"), want)
    ok("andere Instanz als bestätigt: 403", r.status_code == 403 and not SENT)
    r = post(dict(ACT, action="login-required"), want)
    ok("andere Aktion als bestätigt: 403", r.status_code == 403 and not SENT)
    r = post(ACT, want)
    ok("bestätigt: derselbe Spool-Auftrag wie der Knopf, mit via: mobile",
       r.status_code == 200 and r.get_json()["ok"] and "Wartung an" in r.get_json()["message"]
       and SENT == [("shop", {"action": "maintenance", "on": True, "message": "Gleich.",
                              "via": "mobile"})], (r.get_json(), SENT))
    r = post({"instance": "shop", "action": "remove", "params": {}}, want)
    ok("D6: „remove“ kommt nicht durch, auch nicht mit einem Digest", r.status_code == 400
       and len(SENT) == 1)
    r = post(ACT, want, dict(H, Origin="https://evil.example", **{"Sec-Fetch-Site": "cross-site"}))
    ok("fremde Herkunft: 403 (auch eine fremde Kopplung handelt hier nicht)",
       r.status_code == 403 and len(SENT) == 1)
    act_c = dict(ACT, instance="club-web")
    dc = ma.digest("club-web", "maintenance", {"on": True, "message": "Gleich."})
    VH = {"X-OAAP-User": "vera", "X-OAAP-Roles": "tenant_admin", "Host": HOST}
    r = post(ACT, want, VH)
    ok("tenant_admin, fremde Instanz: abgewiesen, nichts gesendet",
       r.status_code in (403, 404) and len(SENT) == 1, r.status_code)
    r = post(act_c, dc, VH)
    ok("tenant_admin, eigene Instanz: gesendet", r.status_code == 200 and SENT[-1][0] == "club-web")
    ANSWER["res"] = None
    r = post(ACT, want)
    ok("Knoten antwortet nicht rechtzeitig: 202, „läuft noch“", r.status_code == 202
       and r.get_json()["pending"] and "läuft noch" in r.get_json()["message"])
    ANSWER["res"] = {"ok": False, "message": "a rehearsal already asks for a login"}
    r = post(ACT, want)
    ok("Absage des Knotens kommt als Satz an", r.status_code == 409
       and "rehearsal" in r.get_json()["error"])
    portal._deploy_now = lambda name: True
    n = len(SENT)
    ok("während eines Deployments: 409, nichts gesendet", post(ACT, want).status_code == 409
       and len(SENT) == n)
    sw = portal._mobile_switches({"instances": {"shop": {}, "club-web": {}, "gone": {}}})
    ok("Schalter jetzt (aus dem Register, nicht aus der fünf Minuten alten Lage)",
       sw["shop"]["maintenance"] is True and sw["club-web"]["maintenance"] is False
       and sw["gone"] == {"maintenance": False, "login": False, "ai": "", "asleep": False,
                          "promote": None, "back": None, "image_back": False}, sw)
    ok("die Antwort von /m/api/lage trägt sie", mv.api_answer({}, "node", "u", "r",
                                                             switches=sw)["switches"] == sw)

    page = mv.page("OAAP Lage", "Lage")
    ok("App: zuerst die Frage, dann der Fingerabdruck im zweiten Tipp",
       "'/auth/device/confirm'" in page and "navigator.credentials.get" in page
       and "userVerification:'required'" in page and "Mit Fingerabdruck bestätigen" in page)
    ok("App: die Antwort reist mit der Aktion", "'X-OAAP-Device-Proof':proof" in page
       and "'/m/api/aktion'" in page and m.DEVICE_PROOF_HEADER == "X-OAAP-Device-Proof")
    ok("App: keine Aktionen ohne Kopplung, für fremde Konten, ohne Fingerabdruck",
       "if(!p)return say(" in page and "if(p.base)return say(" in page
       and "if(!p.passkey)return say(" in page)
    ok("App: Wartung an fragt nach dem Satz für Besucher", "Satz für Besucher" in page)
    ok("App: während einer Bestätigung lädt die Minute nichts neu", "||!!pend" in page)
    ok("App: Test → Produktion, Zurück und voriges Abbild nur, wo es einen Weg gibt",
       "if(pr)b2('promote'" in page and "go('promote'" in page and "if(bk)b2('rollback'" in page
       and "go('rollback'" in page and "if(s.image_back)b2('rebuild'" in page)

    print("=== Portal: Versionen vom Handy (zweiter Teil) ===")
    portal._deploy_now = lambda name: False
    portal.load_tenants = lambda: {"t-default": {}, "t-club": {}}
    ART = os.path.join(NODE_DATA, "artifacts.json")
    with open(ART, "w", encoding="utf-8") as f:
        json.dump({"instances": {"pkg": [{"file": "1.2-bbbbbbbbbbbb.zip"},
                                         {"file": "1.1-aaaaaaaaaaaa.zip"},
                                         {"file": "1.0-999999999999.zip"}]}}, f)
    portal.ARTIFACT_INDEX = ART
    INSTS.clear()
    INSTS.update({
        "web-test": {"tenant": "t-default", "channel": "test", "version": "1.3",
                     "source": {"kind": "artifact"}},
        "web": {"tenant": "t-default", "channel": "production", "version": "1.2", "name": "web",
                "source": {"kind": "artifact", "promoted_from": "web-test"}},
        "same": {"tenant": "t-default", "channel": "production", "version": "1.3",
                 "source": {"kind": "artifact", "promoted_from": "web-test"}},
        "club-web": {"tenant": "t-club", "channel": "production", "version": "1.0",
                     "source": {"kind": "artifact", "promoted_from": "web-test"}},
        "ghost": {"tenant": "t-gone", "channel": "production", "version": "1.0",
                  "source": {"kind": "artifact", "promoted_from": "ghost-test"}},
        "ghost-test": {"tenant": "t-gone2", "channel": "test", "version": "2.0",
                       "source": {"kind": "artifact"}},
        "pkg": {"tenant": "t-default", "channel": "production", "version": "1.2",
                "source": {"kind": "artifact", "stored": "1.2-bbbbbbbbbbbb.zip"}},
        "gitty": {"tenant": "t-default", "channel": "production", "version": "3.0",
                  "source": {"kind": "git"}, "rebuild": {"state": "done"}},
    })
    sw = portal._mobile_switches({"instances": {k: {} for k in INSTS}})
    ok("Test → Produktion angeboten: aus der Test-Instanz, aus der die Produktion stammt",
       sw["web"]["promote"] == {"from": "web-test", "from_name": "web-test", "version": "1.3",
                                "now": "1.2"}, sw["web"]["promote"])
    ok("... nicht, wenn beide dieselbe Version laufen", sw["same"]["promote"] is None)
    ok("... nicht über die Mandantengrenze", sw["club-web"]["promote"] is None)
    ok("... nicht bei unbekannten Mandanten (None ist nicht „derselbe“)",
       sw["ghost"]["promote"] is None)
    ok("... nicht auf der Test-Instanz selbst (das Ziel ist die Produktion)",
       sw["web-test"]["promote"] is None)
    ok("Zurück: das neueste behaltene Paket, das nicht läuft, mit von → nach",
       sw["pkg"]["back"] == {"artifact": "1.1-aaaaaaaaaaaa.zip", "version": "1.1", "now": "1.2"},
       sw["pkg"]["back"])
    ok("... kein Zurück ohne behaltenes Paket (F1: Git, Store)",
       sw["gitty"]["back"] is None and sw["web"]["back"] is None)
    ok("voriges Abbild nur gleich nach einem Neubau", sw["gitty"]["image_back"] is True
       and sw["pkg"]["image_back"] is False)

    def go(inst, action, params, h=None, confirm=None):
        payload, _w = ma.clean(action, params)
        return post({"instance": inst, "action": action, "params": params},
                    confirm or ma.digest(inst, action, payload), h)
    ANSWER["res"] = {"ok": True, "message": "promoted 1.3 from 'web-test'"}
    del SENT[:]
    r = go("web", "promote", PR)
    ok("Test → Produktion bestätigt: der Auftrag des Portals, Ziel mit Namen, ohne Häkchen, via",
       r.status_code == 200 and SENT == [("web", {"action": "promote", "from": "web-test",
                                                  "confirmed": False, "via": "mobile"})]
       and "1.3 statt 1.2" in r.get_json()["message"], (r.get_json(), SENT))
    INSTS["web-test"]["version"] = "1.4"
    r = go("web", "promote", PR)
    ok("Test-Instanz inzwischen weiter: 409, nichts gesendet (niemand sah 1.4)",
       r.status_code == 409 and len(SENT) == 1 and "geändert" in r.get_json()["error"])
    INSTS["web-test"]["version"] = "1.3"
    r = go("web", "promote", {**PR, "from": "same"})
    ok("eine andere Quelle als die, aus der die Produktion stammt: 409", r.status_code == 409
       and len(SENT) == 1)
    r = go("club-web", "promote", {"from": "web-test", "version": "1.3", "now": "1.0"})
    ok("über die Mandantengrenze: 409, nichts gesendet", r.status_code == 409 and len(SENT) == 1)
    r = go("web", "promote", PR, VH)
    ok("tenant_admin eines anderen Mandanten: abgewiesen, ohne Versionen zu verraten",
       r.status_code in (403, 404) and len(SENT) == 1 and "1.3" not in r.get_data(as_text=True))
    ANSWER["res"] = {"ok": False, "message": "this promotion would widen what the production "
                     "instance may reach (egress) — read it and confirm it explicitly"}
    r = go("web", "promote", PR)
    ok("Erweiterung der Hülle: am Handy nie bestätigt, der Satz schickt ins Portal",
       r.status_code == 409 and "im Portal" in r.get_json()["error"])
    ANSWER["res"] = {"ok": True, "message": "rolled back"}
    del SENT[:]
    BK = {"artifact": "1.1-aaaaaaaaaaaa.zip", "version": "1.1", "now": "1.2"}
    r = go("pkg", "rollback", BK)
    ok("Zurück bestätigt: der Auftrag des Portals mit dem Paket, via",
       r.status_code == 200 and SENT == [("pkg", {"action": "rollback",
                                                  "artifact": "1.1-aaaaaaaaaaaa.zip",
                                                  "via": "mobile"})], SENT)
    r = go("pkg", "rollback", {"artifact": "1.0-999999999999.zip", "version": "1.0", "now": "1.2"})
    ok("ein älteres Paket als das vorige: 409 (das wählt man am Bildschirm)",
       r.status_code == 409 and len(SENT) == 1)
    r = go("web", "rollback", BK)
    ok("Zurück ohne behaltenes Paket: 409", r.status_code == 409 and len(SENT) == 1)
    r = go("gitty", "rebuild-back", {})
    ok("voriges Abbild bestätigt: der Auftrag der Karte „Abbild“, via",
       r.status_code == 200 and SENT[-1] == ("gitty", {"action": "rebuild", "op": "back",
                                                       "via": "mobile"}), SENT)
    r = go("pkg", "rebuild-back", {})
    ok("... ohne Neubau davor: 409", r.status_code == 409 and len(SENT) == 2)
    r = go("pkg", "rollback", BK, confirm=ma.digest("pkg", "rollback", dict(BK, version="1.0")))
    ok("Zurück mit dem Digest einer anderen Version: 403", r.status_code == 403 and len(SENT) == 2)

for svc in ("identity", "portal"):
    df = open(os.path.join(SERVICES, svc, "Dockerfile"), encoding="utf-8").read()
    ok(f"das Abbild von {svc} enthält mobile_actions.py (eine Regel für beide)",
       "COPY mobile_actions.py ." in df)

print()
print(f"{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
