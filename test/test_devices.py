#!/usr/bin/env python3
"""Ein Handy, an eine Person gekoppelt (RFC-0142 Stufe 2, §4 und §4a).

Was diese Datei verteidigt:

    Ein Code koppelt einmal, zehn Minuten lang, nur an seiner Adresse.
    Die Gerätesitzung öffnet /m/api und sonst nichts -- auch nicht mit
    einem Cookie daneben.
    Erneuert wird nur mit der Unterschrift des Geräteschlüssels, jeder
    Zeitstempel einmal.
    Getrennt, deaktiviert oder umgezogen: die Sitzung endet sofort.
    Zwei Konten auf einem Handy sind zwei Sitzungen; jede Anfrage kommt
    als genau das Konto an, dessen Token sie trägt.
    Ein Passkey zählt nur mit der eigenen Herausforderung, Adresse und
    Herkunft.

Aufruf: python3 test/test_devices.py (braucht flask und cryptography
wie der Identity-Dienst; fehlen sie: SKIP).
"""
import base64
import hashlib
import importlib
import json
import os
import re
import sys
import tempfile
import time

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
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
except ImportError as e:
    print("SKIP  flask/cryptography fehlen:", e)
    sys.exit(2)

import devices  # noqa: E402


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Phone:
    """What the app does with WebCrypto: a P-256 key, raw export, r||s."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def public(self):
        return b64u(self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))

    def sign(self, msg):
        r, s = decode_dss_signature(self.key.sign(msg, ec.ECDSA(hashes.SHA256())))
        return b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


# ------------------------------------------------------------------ a tiny CBOR writer
def cbor(v):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    if isinstance(v, bool):
        return bytes([0xF5 if v else 0xF4])
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(v)


def attestation(host, challenge, origin=None, flags=0x45, alg=-7, rp=None, kind="webauthn.create"):
    """A WebAuthn registration as a phone answers it (attestation 'none')."""
    key = ec.generate_private_key(ec.SECP256R1())
    pt = key.public_key().public_bytes(serialization.Encoding.X962,
                                       serialization.PublicFormat.UncompressedPoint)
    cose = cbor({1: 2, 3: alg, -1: 1, -2: pt[1:33], -3: pt[33:]})
    cred = os.urandom(16)
    auth = (hashlib.sha256((rp or host).encode()).digest() + bytes([flags]) + (5).to_bytes(4, "big")
            + bytes(16) + len(cred).to_bytes(2, "big") + cred + cose)
    att = cbor({"fmt": "none", "attStmt": {}, "authData": auth})
    cdata = json.dumps({"type": kind, "challenge": challenge,
                        "origin": origin or "https://" + host}).encode()
    return b64u(cdata), b64u(att), b64u(cred)


NOW = 1_800_000_000

print("=== devices.py: Codes ===")
st = devices.empty()
code = devices.new_code(st, "joerg", "oaap-test.example", "joerg", NOW)
ok("Code: acht Zeichen ohne Verwechsler", re.fullmatch(r"[A-HJKMNP-Z2-9]{8}", code), code)
ok("gespeichert nur als Hash", code not in json.dumps(st))
e, why = devices.redeem(st, code, "anders.example", NOW + 1)
ok("an einer anderen Adresse: abgelehnt", e is None and "anderen Adresse" in why, why)
st = devices.empty()
code = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
e, why = devices.redeem(st, code, "h.example", NOW + devices.CODE_TTL + 1)
ok("nach zehn Minuten: abgelaufen", e is None and "abgelaufen" in why, why)
st = devices.empty()
code = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
typed = code[:4].lower() + " - " + code[4:]
e, why = devices.redeem(st, typed, "h.example", NOW + 5)
ok("getippt mit Leerzeichen, Strich, klein: gilt", e is not None and e["user"] == "joerg", why)
e2, why2 = devices.redeem(st, code, "h.example", NOW + 6)
ok("ein zweites Mal: abgelehnt", e2 is None and "benutzt" in why2, why2)
code2 = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
code3 = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
ok("ein neuer Code ersetzt den offenen derselben Person", devices.redeem(st, code2, "h.example", NOW)[0]
   is None and devices.redeem(st, code3, "h.example", NOW)[0] is not None)

print("=== devices.py: Gerät, Sitzung, Erneuerung ===")
st = devices.empty()
phone = Phone()
code = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
entry, _ = devices.redeem(st, code, "h.example", NOW)
try:
    devices.new_device(st, entry, "x", b64u(b"\x04" + bytes(10)), "", NOW)
    ok("ein kaputter Geräteschlüssel wird abgelehnt", False)
except ValueError:
    ok("ein kaputter Geräteschlüssel wird abgelehnt", True)
dev, token = devices.new_device(st, entry, "  Android ·  Firefox ", phone.public(), "t-a", NOW)
ok("Token: oaapd_<gerät>_…", token.startswith("oaapd_" + dev["id"] + "_"), token[:24])
ok("Name bereinigt", dev["name"] == "Android · Firefox", dev["name"])
ok("das Token steht nirgends im Klartext", token.split("_", 2)[2] not in json.dumps(st))
ok("Token gilt", devices.by_token(st, token, NOW + 10)[0] is dev)
ok("nach acht Stunden nicht mehr", devices.by_token(st, token, NOW + devices.SESSION_TTL + 1)[0] is None)
ok("ein anderes Geheimnis: nicht", devices.by_token(st, token[:-3] + "AAA", NOW)[0] is None)
ts = NOW + 100
d2, tok2, why = devices.renew(st, dev["id"], ts, phone.sign(devices.renew_message(dev["id"], ts)), NOW + 100)
ok("Erneuern mit der Unterschrift des Geräts: neues Token", d2 is dev and tok2 and tok2 != token, why)
ok("das alte Token gilt danach nicht mehr", devices.by_token(st, token, NOW + 101)[0] is None)
_, t3, why = devices.renew(st, dev["id"], ts, phone.sign(devices.renew_message(dev["id"], ts)), NOW + 101)
ok("derselbe Zeitstempel zweimal: abgelehnt", t3 is None and "schon benutzt" in why, why)
_, t3, why = devices.renew(st, dev["id"], NOW + 900, phone.sign(devices.renew_message(dev["id"], NOW + 900)),
                           NOW + 102)
ok("Uhr mehr als fünf Minuten daneben: abgelehnt", t3 is None and "Uhr" in why, why)
other = Phone()
_, t3, why = devices.renew(st, dev["id"], NOW + 120, other.sign(devices.renew_message(dev["id"], NOW + 120)),
                           NOW + 120)
ok("ein fremder Schlüssel: abgelehnt", t3 is None and "Unterschrift" in why, why)
_, t3, why = devices.renew(st, dev["id"], NOW + 130, phone.sign(devices.renew_message("ffffffffffff", NOW + 130)),
                           NOW + 130)
ok("Unterschrift für ein anderes Gerät: abgelehnt", t3 is None, why)
devices.revoke(st, dev["id"], "joerg", NOW + 200)
ok("getrennt: das Token gilt nicht", devices.by_token(st, tok2, NOW + 201)[0] is None)
_, t3, why = devices.renew(st, dev["id"], NOW + 210, phone.sign(devices.renew_message(dev["id"], NOW + 210)),
                           NOW + 210)
ok("getrennt: Erneuern geht nicht", t3 is None and "nicht (mehr)" in why, why)
pub = devices.public(dev)
ok("öffentliche Fassung: kein Hash, kein Schlüssel",
   not {"session", "key", "challenge", "ts_last"} & set(pub) and pub["revoked"], pub)
devices.prune(st, NOW + 200 + devices.KEEP_REVOKED + 1)
ok("getrennte Geräte verschwinden nach 30 Tagen", not st["devices"])

print("=== devices.py: Passkey ===")
st = devices.empty()
code = devices.new_code(st, "joerg", "h.example", "joerg", NOW)
dev, _ = devices.new_device(st, devices.redeem(st, code, "h.example", NOW)[0], "p", Phone().public(), "", NOW)
ch = devices.passkey_challenge(dev, NOW)
cd, att, cred = attestation("h.example", ch, origin="https://evil.example")
ok("andere Herkunft: abgelehnt", "anderen Adresse" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", "falsch")
ok("andere Herausforderung: abgelehnt", "anderen Anfrage" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", ch, rp="evil.example")
ok("Passkey einer anderen Adresse (RP-ID): abgelehnt",
   "anderen Adresse" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", ch, alg=-257)
ok("RS256 statt ES256: abgelehnt", "ES256" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", ch, flags=0x40)
ok("ohne Anwesenheit (UP): abgelehnt", "Anwesenheit" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", ch, kind="webauthn.get")
ok("ein Anmelde- statt Registriervorgang: abgelehnt",
   "Falscher" in devices.register_passkey(dev, cd, att, "h.example", NOW))
cd, att, cred = attestation("h.example", ch)
ok("nach zehn Minuten: abgelaufen",
   "abgelaufen" in devices.register_passkey(dev, cd, att, "h.example", NOW + devices.CHALLENGE_TTL + 1))
why = devices.register_passkey(dev, cd, att, "h.example", NOW + 5)
ok("richtig: der Passkey wird gemerkt", why == "" and dev["passkey"]["id"] == cred
   and dev["passkey"]["uv"] and dev["passkey"]["sign_count"] == 5, why)
ok("die Herausforderung gilt nur einmal", "abgelaufen" in devices.register_passkey(dev, cd, att, "h.example", NOW + 6))
ok("öffentlich: nur ob einer da ist", devices.public(dev)["passkey"] is True)

# ------------------------------------------------------------------ identity
print("=== identity: Koppeln, /verify, Trennen ===")
DATA = tempfile.mkdtemp(prefix="oaap-devices-test-")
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
with open(m.TENANTS_FILE, "w", encoding="utf-8") as f:
    json.dump({"tenants": {"t-default": {"label": "default"}, "t-bec": {"label": "bec"},
                           "t-cls": {"label": "cls"}}}, f)


def user(name, roles, tenant, kind="human", active=True):
    return {"username": name, "display_name": name.title(), "password_hash": "", "kind": kind,
            "roles": roles, "groups": [], "tenant": tenant, "active": active, "session_epoch": 0}


def put_users(users):
    with open(m.USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f)


USERS = [user("joerg", ["server_admin", "admin", "user"], "t-default"),
         user("vera", ["tenant_admin", "user"], "t-bec"),
         user("bert", ["user"], "t-bec"),
         user("cleo", ["tenant_admin", "user"], "t-cls"),
         user("robot", ["user"], "t-bec", kind="machine")]
put_users(USERS)
c = m.app.test_client()
IK = {"X-OAAP-Internal-Key": "test-internal-key"}
HOST = "oaap-test.example"


def code_for(actor, host=HOST):
    r = c.post("/internal/devices/code", json={"actor": actor, "host": host}, headers=IK)
    return r.status_code, r.get_json()


def pair(actor, phone, name="Android · Firefox", host=HOST):
    _, j = code_for(actor, host)
    r = c.post("/auth/device/pair", json={"code": j["code"], "name": name, "key": phone.public()},
               base_url="https://" + host)
    return r.status_code, r.get_json()


def verify(token, device="1", cookie=None):
    path = "/verify" + ("?device=" + device if device else "")
    return c.get(path, headers={"Authorization": "Bearer " + token}, base_url="https://" + HOST)


st_, j = code_for("robot")
ok("eine Maschine koppelt kein Handy", st_ == 403, j)
st_, j = code_for("joerg")
ok("Code für die eigene Person, zehn Minuten", st_ == 200 and len(j["code"]) == 8 and j["ttl"] == 600, j)
r = c.post("/internal/devices/code", json={"actor": "joerg", "host": HOST})
ok("ohne den Plattformschlüssel: kein Code", r.status_code == 401)

pj = Phone()
st_, j = pair("joerg", pj)
ok("Koppeln: Gerät, Token, Person, Passkey-Anfrage",
   st_ == 200 and j["ok"] and j["token"].startswith("oaapd_") and j["who"]["user"] == "joerg"
   and j["passkey"]["rp"] == HOST and j["passkey"]["challenge"], j)
tok_j, dev_j = j["token"], j["device"]
r = verify(tok_j)
ok("/verify?device=1 mit dem Token: die Person mit ihren Rollen, auch server_admin",
   r.status_code == 204 and r.headers["X-OAAP-User"] == "joerg"
   and "server_admin" in r.headers["X-OAAP-Roles"], (r.status_code, dict(r.headers)))
r = verify(tok_j, device=None)
ok("/verify ohne device=1 (jede andere Seite): 403", r.status_code == 403, r.status_code)
r = verify(tok_j, device="0")
ok("/verify?device=0: 403", r.status_code == 403)
r = c.get("/verify?instance=shop", headers={"Authorization": "Bearer " + tok_j})
ok("an einer App: 403, nie die App", r.status_code == 403)
r = c.get("/auth/whoami", headers={"Authorization": "Bearer " + tok_j})
ok("whoami mit dem Token: nicht angemeldet", r.status_code in (401, 403) or
   "joerg" not in r.get_data(as_text=True), r.status_code)
r = c.post("/auth/device/pair", json={"code": "AAAAAAAA", "name": "x", "key": pj.public()},
           base_url="https://" + HOST)
ok("ein falscher Code: 403", r.status_code == 403)
st_, j2 = code_for("joerg")
r = c.post("/auth/device/pair", json={"code": j2["code"], "name": "x", "key": pj.public()},
           base_url="https://anders.example")
ok("Code an einer anderen Adresse eingelöst: 403", r.status_code == 403
   and "anderen Adresse" in r.get_json()["error"], r.get_json())

print("=== identity: zwei Konten auf einem Handy (§4a) ===")
pv = Phone()   # the same phone, a second key for the second pairing
st_, jv = pair("vera", pv)
tok_v = jv["token"]
rj, rv = verify(tok_j), verify(tok_v)
ok("zwei Token, zwei Personen", rj.headers["X-OAAP-User"] == "joerg" and rv.headers["X-OAAP-User"] == "vera"
   and "server_admin" not in rv.headers["X-OAAP-Roles"], (dict(rj.headers), dict(rv.headers)))
ok("Veras Mandant im Gerät", jv["who"]["tenant"] == "t-bec" and jv["who"]["tenant_label"] == "bec", jv["who"])

print("=== identity: Erneuern ===")
ts = int(time.time())
r = c.post("/auth/device/renew", json={"device": dev_j, "ts": ts,
                                       "sig": pj.sign(devices.renew_message(dev_j, ts))},
           base_url="https://" + HOST)
jr = r.get_json()
ok("Erneuern: neues Token", r.status_code == 200 and jr["ok"] and jr["token"] != tok_j, jr)
ok("das alte gilt nicht mehr", verify(tok_j).status_code == 401)
tok_j = jr["token"]
ok("das neue gilt", verify(tok_j).status_code == 204)
r = c.post("/auth/device/renew", json={"device": dev_j, "ts": ts + 1,
                                       "sig": pv.sign(devices.renew_message(dev_j, ts + 1))},
           base_url="https://" + HOST)
ok("Veras Schlüssel erneuert Jörgs Gerät nicht", r.status_code == 401)

print("=== identity: Passkey über die Tür ===")
r = c.post("/auth/device/passkey", json={}, headers={"Authorization": "Bearer " + tok_j},
           base_url="https://" + HOST)
ch = r.get_json()["challenge"]
cd, att, _cred = attestation(HOST, ch)
r = c.post("/auth/device/passkey", json={"clientDataJSON": cd, "attestationObject": att},
           headers={"Authorization": "Bearer " + tok_j}, base_url="https://" + HOST)
ok("Passkey registriert", r.status_code == 200 and r.get_json()["ok"], r.get_json())
r = c.post("/auth/device/passkey", json={}, base_url="https://" + HOST)
ok("ohne Token: 401", r.status_code == 401)

print("=== identity: Liste und Trennen ===")
lj = c.get("/internal/devices", query_string={"actor": "joerg"}, headers=IK).get_json()
lv = c.get("/internal/devices", query_string={"actor": "vera"}, headers=IK).get_json()
lb = c.get("/internal/devices", query_string={"actor": "bert"}, headers=IK).get_json()
lc = c.get("/internal/devices", query_string={"actor": "cleo"}, headers=IK).get_json()
ok("server_admin sieht alle Geräte des Knotens", len(lj["devices"]) == 2, lj)
ok("tenant_admin sieht die seines Mandanten", [d["user"] for d in lv["devices"]] == ["vera"], lv)
ok("ein anderer Mandant sieht keines", lc["devices"] == [], lc)
ok("eine Person ohne Verwaltung sieht nur die eigenen", lb["devices"] == [], lb)
ok("die Liste trägt kein Geheimnis", "hash" not in json.dumps(lj) and '"key"' not in json.dumps(lj))
ok("Passkey ja/nein steht in der Liste",
   next(d for d in lj["devices"] if d["user"] == "joerg")["passkey"] is True)
dev_v = jv["device"]
r = c.post(f"/internal/devices/{dev_v}/revoke", json={"actor": "cleo"}, headers=IK)
ok("ein anderer Mandant trennt nicht", r.status_code == 403)
r = c.post(f"/internal/devices/{dev_v}/revoke", json={"actor": "bert"}, headers=IK)
ok("ein Kollege ohne Verwaltung trennt nicht", r.status_code == 403)
r = c.post(f"/internal/devices/{dev_v}/revoke", json={"actor": "vera"}, headers=IK)
ok("die Person selbst trennt", r.status_code == 200)
ok("getrennt: das Token gilt sofort nicht mehr", verify(tok_v).status_code == 401)
ok("Jörgs Gerät bleibt", verify(tok_j).status_code == 204)
audit = open(m.AUDIT_LOG, encoding="utf-8").read()
ok("Protokoll: koppeln und trennen", '"device.pair"' in audit and '"device.revoke"' in audit)
ok("im Protokoll kein Token", tok_j.split("_", 2)[2] not in audit)

print("=== identity: deaktiviert, umgezogen, abgemeldet ===")
st_, jb = pair("bert", Phone())
tok_b = jb["token"]
ok("bert gekoppelt", verify(tok_b).status_code == 204)
put_users([u if u["username"] != "bert" else dict(u, tenant="t-cls") for u in USERS])
ok("umgezogen in einen anderen Mandanten: 401", verify(tok_b).status_code == 401)
put_users([u if u["username"] != "bert" else dict(u, active=False) for u in USERS])
ok("deaktiviert: 401", verify(tok_b).status_code == 401)
put_users(USERS)
ok("wieder aktiv, alter Mandant: gilt wieder (das Gerät wurde nicht getrennt)",
   verify(tok_b).status_code == 204)
r = c.post("/auth/device/forget", headers={"Authorization": "Bearer " + tok_b},
           base_url="https://" + HOST)
ok("Abmelden auf dem Handy: getrennt", r.status_code == 200 and verify(tok_b).status_code == 401)

# ------------------------------------------------------------------ gateway
print("=== Gateway: die zwei Türen des Handys ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
try:
    import appctl  # noqa: E402
except Exception as e:  # noqa: BLE001
    appctl = None
    print("SKIP  appctl:", e)
if appctl is not None:
    body = "\n".join(appctl._portal_site_body())
    base = open(os.path.join(HERE, "..", "platform", "Caddyfile"), encoding="utf-8").read()
    for label, text in (("erzeugte Site", body), ("Caddyfile :80", base)):
        api_block = re.search(r"handle /m/api/\* \{(.*?)\n\t\}", text, re.S)
        ok(f"{label}: /m/api fragt identity mit device=1",
           api_block and "uri /verify?device=1" in api_block.group(1)
           and appctl._COPY_IDENTITY in api_block.group(1), text[-1500:])
        shell = re.search(r"@m_shell_anon \{(.*?)\}\s*handle @m_shell_anon \{(.*?)\n\t\}", text, re.S)
        ok(f"{label}: Hülle ohne Cookie öffentlich, Kopfzeilen gestrichen",
           shell and "not header_regexp Cookie" in shell.group(1) and "oaap_session=" in shell.group(1)
           and "/m/api" not in shell.group(1)
           and all(f"request_header -{h}" in shell.group(2) for h in appctl.IDENTITY_HEADERS),
           shell.group(0) if shell else "")
        ok(f"{label}: beide Türen vor dem allgemeinen Weg",
           text.index("handle /m/api/*") < text.rindex("\thandle {"))
    ok("die erzeugte Site gilt nicht als veraltet", not appctl._site_identity_stale(body))
    ok("Cookie-Name wie bei identity", appctl.SESSION_COOKIE == m.app.config["SESSION_COOKIE_NAME"])

# ------------------------------------------------------------------ portal
print("=== Portal: Geräte und /m/ ===")
sys.path.insert(0, os.path.join(SERVICES, "portal"))
sys.modules.pop("app", None)
try:
    portal = importlib.import_module("app")
    import mobile_view as mv  # noqa: E402
except ImportError as e:
    portal = None
    print("SKIP  Portal:", e)
if portal is not None:
    calls = []

    class R:
        def __init__(self, code, j):
            self.status_code, self._j = code, j

        def json(self):
            return self._j

    def fake_post(url, json=None, timeout=None):
        calls.append((url, json))
        if url.endswith("/internal/devices/code"):
            return R(200, {"ok": True, "code": "K7PM4QXA", "ttl": 600})
        return R(200, {"ok": True})
    portal.INTERNAL.post = fake_post
    portal.INTERNAL.get = lambda url, params=None, timeout=None: R(200, {"devices": [
        {"id": "a1b2c3d4e5f6", "user": "vera", "tenant": "t-bec", "host": HOST, "name": "Android · Chrome",
         "created": "2026-12-03T10:00:00Z", "last_seen": "2026-12-03T11:00:00Z", "passkey": True,
         "revoked": False, "revoked_by": "", "revoked_at": ""}]})
    portal.identity_users = lambda: [{"username": "vera", "tenant": "t-bec"}]
    pc = portal.app.test_client()
    H = {"X-OAAP-User": "vera", "X-OAAP-Roles": "tenant_admin,user", "Host": HOST}
    html = pc.get("/geraete", headers=H).get_data(as_text=True)
    ok("Geräte: Liste mit Knopf Trennen und Handy koppeln",
       "Android · Chrome" in html and "/geraete/a1b2c3d4e5f6/trennen" in html and "Handy koppeln" in html, html[:400])
    r = pc.post("/geraete/koppeln", headers=dict(H, Origin="https://" + HOST))
    html = r.get_data(as_text=True)
    ok("Koppeln: Code und QR, nur für diese Adresse",
       r.status_code == 200 and "K7PM" in html and "4QXA" in html and "<svg" in html
       and calls[-1] == ("http://identity:8000/internal/devices/code", {"actor": "vera", "host": HOST}),
       calls[-1:])
    ok("Koppeln: nicht im Zwischenspeicher", r.headers.get("Cache-Control") == "no-store")
    r = pc.post("/geraete/koppeln", headers=dict(H, Origin="https://evil.example"))
    ok("Koppeln von fremder Herkunft: 403", r.status_code == 403)
    r = pc.post("/geraete/koppeln", headers={"X-OAAP-User": "bert", "X-OAAP-Roles": "user",
                                             "Origin": "https://" + HOST, "Host": HOST})
    ok("ohne Lage keine Kopplung (Stufe 2: server_admin, tenant_admin)",
       r.status_code == 303 and "err=" in r.headers["Location"])
    r = pc.post("/geraete/a1b2c3d4e5f6/trennen", headers=dict(H, Origin="https://" + HOST))
    ok("Trennen geht an identity, im Namen der Person",
       r.status_code == 303 and calls[-1] == ("http://identity:8000/internal/devices/a1b2c3d4e5f6/revoke",
                                               {"actor": "vera"}), calls[-1:])
    r = pc.post("/geraete/../x/trennen", headers=dict(H, Origin="https://" + HOST))
    ok("Trennen: nur Gerätekennungen", r.status_code in (303, 404, 405))
    r = pc.get("/m/", headers={"Host": HOST})
    html = r.get_data(as_text=True)
    ok("/m/ ohne Anmeldung (gekoppeltes Handy): die Hülle, kein Name einer Person",
       r.status_code == 200 and "OAAP Lage" in html and "vera" not in html, html[:200])
    ok("App: Token im Authorization-Kopf, nie als Cookie",
       "'Authorization':'Bearer '" in html and "credentials='omit'" in html)
    ok("App: Geräteschlüssel nicht exportierbar, in IndexedDB",
       "generateKey({name:'ECDSA',namedCurve:'P-256'},false" in html and "indexedDB.open" in html)
    ok("App: Erneuern unterschreibt genau die Nachricht des Servers",
       "'oaap-device-renew|'+p.id+'|'+ts" in html and devices.RENEW_CONTEXT == "oaap-device-renew")
    ok("App: Passkey mit Nutzerprüfung, ES256",
       "userVerification:'required'" in html and "alg:-7" in html)
    ok("App: Umschalter und „Alle“", "renderIds" in html and "renderAll" in html and "'Alle'" in html)
    ok("Service Worker hat eine neue Fassung (nach Stufe 1)", mv.SW_VERSION not in ("m-1", "m-2"))
    a = mv.api_answer(None, "t-bec", "vera", "tenant_admin", node="", colour="#123456", tenant_label="bec")
    ok("API: Ort und Farbe für die Kopfzeile", a["who"]["colour"] == "#123456" and a["who"]["tenant_label"] == "bec")
    import nav_view  # noqa: E402
    g = nav_view.nav_groups({"is_user_admin": True}, "devices")
    ok("Navigation: Geräte unter Menschen & Zugänge",
       any(link["href"] == "/geraete" and link["active"] for grp in g for link in grp["links"]))

print("")
print("FAILED" if fails else "OK", f"({fails} Fehler)" if fails else "")
sys.exit(1 if fails else 0)
