#!/usr/bin/env python3
"""Push aufs gekoppelte Handy (RFC-0142 §5, Stufe 2, zweiter Teil).

Was diese Datei verteidigt:

    Verschlüsselt wird nach RFC 8291 (aes128gcm) -- der Testvektor des
    RFC kommt Byte für Byte heraus; nur der Schlüssel des Handys öffnet
    die Nachricht.
    Der Knoten unterschreibt mit seinem eigenen VAPID-Schlüssel für genau
    den Push-Dienst, an den er schickt.
    Geschickt wird nur an bekannte Push-Dienste, nie an eine Adresse, die
    ein Handy erfindet.
    Jede Person wählt die Arten selbst (D4), nur aus dem, was ihre Rolle
    per Mail bekommt; ein Handy, das 30 Tage nicht da war, ein getrenntes
    Handy, ein deaktiviertes Konto: kein Push.
    Mehrere Konten auf einem Handy teilen ein Abo: ein Push, nicht zwei.
    Die Nachricht trägt nur die Betreffzeile (D5).
    Der Knoten schickt Push neben der Mail, einmal je Meldung, nie
    statt ihr; das Behoben, eine Probe, „nur im Wochenbericht“: kein Push.

Aufruf: python3 test/test_push.py (braucht flask und cryptography wie
der Identity-Dienst; fehlen sie: SKIP).
"""
import base64
import contextlib
import datetime
import importlib
import io
import json
import os
import sys
import tempfile
import time
import types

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
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, hmac as chmac, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                                encode_dss_signature)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as e:
    print("SKIP  flask/cryptography fehlen:", e)
    sys.exit(2)

import devices  # noqa: E402
import notify  # noqa: E402
import webpush  # noqa: E402

b64u, ub64u = webpush.b64u, webpush.ub64u


def _hm(key, data):
    h = chmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def decrypt(body, ua_priv, auth):
    """What the phone does (RFC 8291 §3.4 from the receiving side), written
    apart from webpush.py."""
    salt, rs, idlen = body[:16], int.from_bytes(body[16:20], "big"), body[20]
    as_raw, ct = body[21:21 + idlen], body[21 + idlen:]
    ua_raw = ua_priv.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)
    secret = ua_priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), as_raw))
    ikm = _hm(_hm(auth, secret), b"WebPush: info\x00" + ua_raw + as_raw + b"\x01")
    prk = _hm(salt, ikm)
    cek = _hm(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hm(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    pt = AESGCM(cek).decrypt(nonce, ct, None)
    assert rs == 4096 and pt.endswith(b"\x02"), (rs, pt[-3:])
    return pt[:-1]


class Phone:
    """A browser's push subscription: a P-256 key and a 16-byte secret."""

    def __init__(self, endpoint="https://fcm.googleapis.com/fcm/send/abc123"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.auth = os.urandom(16)
        self.endpoint = endpoint

    def sub(self):
        raw = self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                 serialization.PublicFormat.UncompressedPoint)
        return {"endpoint": self.endpoint, "keys": {"p256dh": b64u(raw), "auth": b64u(self.auth)}}


# ------------------------------------------------------------------ webpush
print("=== webpush: RFC 8291, VAPID, Push-Dienste ===")
# RFC 8291 Appendix A
PLAIN = ub64u("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24")
UA_PUB = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
UA_PRIV = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
AUTH = "BTBZMqHH6r4Tts7J_aSIgg"
SALT = "DGv6ra1nlYgDCS1FRnbzlw"
AS_PRIV = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
AS_PUB = ("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
BODY = ("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6Tlz"
        "AC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
body = webpush.encrypt(PLAIN, UA_PUB, AUTH, salt=SALT, server_private=AS_PRIV)
ok("RFC 8291 Anhang A: dieselben Bytes", b64u(body) == BODY, b64u(body))
ok("öffentlicher Schlüssel aus dem privaten (RFC-Vektor)", webpush.public_of(AS_PRIV) == AS_PUB)
ua = ec.derive_private_key(int.from_bytes(ub64u(UA_PRIV), "big"), ec.SECP256R1())
ok("das Handy öffnet den RFC-Vektor", decrypt(ub64u(BODY), ua, ub64u(AUTH)) == PLAIN)

ph = Phone()
s = ph.sub()
b1 = webpush.encrypt("[bec] Instanz ausgefallen: shop", s["keys"]["p256dh"], s["keys"]["auth"])
b2 = webpush.encrypt("[bec] Instanz ausgefallen: shop", s["keys"]["p256dh"], s["keys"]["auth"])
ok("ein frisches Handy öffnet seine Nachricht",
   decrypt(b1, ph.key, ph.auth) == "[bec] Instanz ausgefallen: shop".encode())
ok("jede Nachricht frisch (Salz, Schlüssel des Knotens)", b1 != b2 and b1[:16] != b2[:16])
other = Phone()
try:
    decrypt(b1, other.key, other.auth)
    ok("ein anderes Handy öffnet sie nicht", False)
except Exception:  # noqa: BLE001
    ok("ein anderes Handy öffnet sie nicht", True)

for url, want in [("https://fcm.googleapis.com/fcm/send/x", ""),
                  ("https://updates.push.services.mozilla.com/wpush/v2/x", ""),
                  ("https://web.push.apple.com/QF5n", ""),
                  ("https://wns2-db5p.notify.windows.com/w/?token=x", ""),
                  ("http://fcm.googleapis.com/fcm/send/x", "https"),
                  ("https://fcm.googleapis.com.evil.example/x", "Unbekannt"),
                  ("https://push.apple.com.evil.example/x", "Unbekannt"),
                  ("https://127.0.0.1/x", "Unbekannt"),
                  ("https://oaap-identity-1:8000/internal/users", "Port"),
                  ("https://fcm.googleapis.com:8443/x", "Port"),
                  ("https://u:p@fcm.googleapis.com/x", "https")]:
    why = webpush.endpoint_refusal(url)
    ok(f"Push-Adresse {url[:48]}: {'ja' if not want else 'nein'}",
       (why == "") if not want else (want in why), why)
bad = dict(s, keys={"p256dh": s["keys"]["p256dh"][:-4], "auth": s["keys"]["auth"]})
ok("Abo mit kaputtem Schlüssel: abgelehnt", "P-256" in webpush.subscription_refusal(bad))
bad = dict(s, keys={"p256dh": s["keys"]["p256dh"], "auth": b64u(b"x" * 8)})
ok("Abo mit kurzem Geheimnis: abgelehnt", "16 Bytes" in webpush.subscription_refusal(bad))
ok("ein richtiges Abo: angenommen", webpush.subscription_refusal(s) == "")

vk = webpush.new_vapid()
ok("VAPID-Schlüssel: 32 Bytes privat, 65 Bytes öffentlich",
   len(ub64u(vk["private"])) == 32 and len(ub64u(vk["public"])) == 65
   and webpush.public_of(vk["private"]) == vk["public"])
NOWT = 1_800_000_000
hdr = webpush.vapid_header(vk["private"], s["endpoint"], "https://oaap-test.example", now=NOWT)
t_part, k_part = hdr[len("vapid t="):].split(", k=")
head, claims, sig = t_part.split(".")
cl = json.loads(ub64u(claims))
ok("VAPID: aud ist der Push-Dienst, sub der Knoten, höchstens 24 h",
   cl["aud"] == "https://fcm.googleapis.com" and cl["sub"] == "https://oaap-test.example"
   and 0 < cl["exp"] - NOWT <= 24 * 3600 and k_part == vk["public"], cl)
pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ub64u(k_part))
raw = ub64u(sig)
try:
    pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
    ok("VAPID: die Unterschrift (ES256, r||s) prüft mit dem öffentlichen Schlüssel", True)
except InvalidSignature:
    ok("VAPID: die Unterschrift (ES256, r||s) prüft mit dem öffentlichen Schlüssel", False)
url, h, bdy = webpush.request_for(s, "x", vk["private"], "https://n.example", urgency="high")
ok("Anfrage: aes128gcm, TTL, Urgency, VAPID",
   url == s["endpoint"] and h["Content-Encoding"] == "aes128gcm" and h["Urgency"] == "high"
   and int(h["TTL"]) > 0 and h["Authorization"].startswith("vapid t="), h)


class Opener:
    def __init__(self, code):
        self.code, self.seen = code, []

    def open(self, req, timeout=None):
        self.seen.append(req)
        if self.code >= 300:
            import urllib.error
            raise urllib.error.HTTPError(req.full_url, self.code, "x", {}, None)
        return contextlib.nullcontext(types.SimpleNamespace(status=self.code))


for code, want in [(201, "sent"), (410, "gone"), (404, "gone"), (500, "failed"), (403, "failed")]:
    op = Opener(code)
    res, said = webpush.send(s, "x", vk["private"], "https://n.example", opener=op)
    ok(f"Push-Dienst antwortet {code}: {want}", res == want and op.seen, (res, said))
op = Opener(201)
res, said = webpush.send({"endpoint": "https://evil.example/x", "keys": s["keys"]}, "x",
                         vk["private"], "https://n.example", opener=op)
ok("unbekannter Push-Dienst: gar nicht erst geschickt", res == "failed" and not op.seen, said)
msg = json.loads(webpush.message("[bec] Platte voll", "disk.full", ["a1b2c3d4e5f6"]))
ok("die Nachricht: Betreff, Kennung, Gerät, /m/ -- sonst nichts",
   set(msg) == {"title", "tag", "devices", "url"} and msg["url"] == "/m/", msg)

# ------------------------------------------------------------------ devices
print("=== devices: Auswahl je Person, Abo je Kopplung ===")
cat = notify.CATALOGUE
ch_srv = devices.push_choices(["server_admin"], cat)
ch_ten = devices.push_choices(["tenant_admin", "user"], cat)
ok("server_admin: jede Art", set(ch_srv) == set(cat))
ok("tenant_admin: nur was ein Mandant hört (tenant, both)",
   ch_ten and all(cat[t]["scope"] in ("tenant", "both") for t in ch_ten)
   and "disk.full" not in ch_ten and "instance.down" in ch_ten, ch_ten)
ok("ein einfacher Benutzer: nichts", devices.push_choices(["user"], cat) == [])
dflt = devices.push_default(ch_ten, cat)
ok("Vorgabe beim Einschalten: kritisch und Gesundheit",
   "backup.failed" in dflt and "instance.down" in dflt and "site.check" not in dflt, dflt)

NOW = 1_800_000_000.0
st = devices.empty()


def mkdev(did, user, last=NOW):
    d = {"id": did, "user": user, "tenant": "", "host": "h.example", "last_seen": last,
         "revoked": False, "push": None}
    st["devices"].append(d)
    return d


pa, pb = Phone("https://fcm.googleapis.com/fcm/send/A"), Phone("https://fcm.googleapis.com/fcm/send/B")
d1 = mkdev("d1", "joerg")
d2 = mkdev("d2", "vera")           # the same phone as d1: a second account
d3 = mkdev("d3", "joerg")          # joerg's other phone
d4 = mkdev("d4", "joerg", last=NOW - devices.PUSH_QUIET - 1)
ok("Abo mit unbekanntem Dienst: abgelehnt",
   "Unbekannt" in devices.set_push(st, d1, {"endpoint": "https://evil.example/x",
                                           "keys": pa.sub()["keys"]}, None, ch_srv, NOW))
ok("ohne Auswahl: noch keine Wahl der Person", devices.push_chosen(st, "joerg") is None)
devices.set_push(st, d1, pa.sub(), ["backup.failed", "instance.down", "erfunden"], ch_srv, NOW)
devices.set_push(st, d2, pa.sub(), ["instance.down", "disk.full"], ch_ten, NOW)
devices.set_push(st, d3, pb.sub(), None, ch_srv, NOW)
devices.set_push(st, d4, Phone("https://fcm.googleapis.com/fcm/send/D").sub(), None, ch_srv, NOW)
ok("die Wahl gilt je Person, auf das Erlaubte gekürzt",
   devices.push_chosen(st, "joerg") == ["backup.failed", "instance.down"]
   and devices.push_chosen(st, "vera") == ["instance.down"], st["prefs"])
tg = devices.push_targets(st, {"joerg", "vera"}, "instance.down", NOW)
eps = sorted(t["sub"]["endpoint"] for t in tg)
ok("zwei Konten auf einem Handy: ein Push für das Abo, beide Geräte genannt",
   eps == [pa.endpoint, pb.endpoint]
   and sorted(next(t for t in tg if t["sub"]["endpoint"] == pa.endpoint)["devices"]) == ["d1", "d2"], tg)
ok("30 Tage nicht gesehen: kein Push", all("d4" not in t["devices"] for t in tg))
tg = devices.push_targets(st, {"joerg", "vera"}, "backup.failed", NOW)
ok("nur wer die Art gewählt hat (vera nicht backup.failed)",
   sorted(d for t in tg for d in t["devices"]) == ["d1", "d3"], tg)
ok("nur die Personen, für die die Meldung ist",
   sorted(d for t in devices.push_targets(st, {"vera"}, "instance.down", NOW)
          for d in t["devices"]) == ["d2"])
ok("öffentlich: nur ob Push an ist", devices.public(d1)["push"] is True
   and "endpoint" not in json.dumps(devices.public(d1)))
devices.revoke(st, "d3", "joerg", NOW)
ok("getrennt: das Abo ist weg", d3["push"] is None
   and all("d3" not in t["devices"] for t in devices.push_targets(st, {"joerg"}, "instance.down", NOW)))
ok("Push-Dienst sagt „weg“: das Abo fällt bei allen Kopplungen", devices.drop_push(st, pa.endpoint) == 2
   and d1["push"] is None and d2["push"] is None)
devices.set_push(st, d1, None, None, ch_srv, NOW)
ok("ausschalten behält die Wahl", devices.push_chosen(st, "joerg") == ["backup.failed", "instance.down"])

# ------------------------------------------------------------------ identity
print("=== identity: /auth/device/push und der Versand ===")
DATA = tempfile.mkdtemp(prefix="oaap-push-test-")
os.environ["SESSION_SECRET"] = "test-session-secret"
os.environ["SETUP_TOKEN"] = "test-setup-token"
os.environ["INTERNAL_API_KEY"] = "test-internal-key"
os.environ["OAAP_IDENTITY_DATA_DIR"] = DATA
os.environ["OAAP_IDENTITY_BUS_LOOP"] = "0"
sys.path.insert(0, IDENTITY_DIR)
sys.modules.pop("app", None)
m = importlib.import_module("app")
for k, v in {"USERS_FILE": "users.json", "KEYS_FILE": "api-keys.json",
             "THROTTLE_FILE": "login-throttle.json", "AUDIT_LOG": "audit.jsonl",
             "TENANTS_FILE": "tenants.json", "DEVICES_FILE": "devices.json",
             "DEVICES_LOCK_FILE": "devices.lock", "VAPID_FILE": "vapid.json"}.items():
    setattr(m, k, os.path.join(DATA, v))
with open(m.TENANTS_FILE, "w", encoding="utf-8") as f:
    json.dump({"tenants": {"t-default": {"label": "default"}, "t-bec": {"label": "bec"}}}, f)


def user(name, roles, tenant, active=True):
    return {"username": name, "display_name": name.title(), "password_hash": "", "kind": "human",
            "roles": roles, "groups": [], "tenant": tenant, "active": active, "session_epoch": 0}


USERS = [user("joerg", ["server_admin", "admin", "user"], "t-default"),
         user("vera", ["tenant_admin", "user"], "t-bec"),
         user("bert", ["user"], "t-bec")]


def put_users():
    with open(m.USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(USERS, f)


put_users()
c = m.app.test_client()
IK = {"X-OAAP-Internal-Key": "test-internal-key"}
HOST = "oaap-test.example"


class DevKey:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def public(self):
        return b64u(self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


def pair(actor):
    j = c.post("/internal/devices/code", json={"actor": actor, "host": HOST}, headers=IK).get_json()
    r = c.post("/auth/device/pair", json={"code": j["code"], "name": "Handy", "key": DevKey().public()},
               base_url="https://" + HOST)
    return r.get_json()


def bearer(tok):
    return {"Authorization": "Bearer " + tok}


pj, pv = pair("joerg"), pair("vera")
r = c.get("/auth/device/push")
ok("ohne Token: 401", r.status_code == 401)
r = c.get("/auth/device/push", headers=bearer(pj["token"]))
j = r.get_json()
ok("GET: der öffentliche Schlüssel des Knotens, aus", r.status_code == 200 and j["ok"]
   and len(ub64u(j["key"])) == 65 and j["on"] is False, j)
ok("der Schlüssel ist gemacht und bleibt (0600-Datei in identity)",
   os.path.exists(m.VAPID_FILE) and c.get("/auth/device/push", headers=bearer(pj["token"]))
   .get_json()["key"] == j["key"])
ok("server_admin: jede Art zur Wahl; Vorgabe kritisch + Gesundheit",
   {t["type"] for t in j["types"]} == set(notify.CATALOGUE)
   and "backup.failed" in j["chosen"] and "site.check" not in j["chosen"], j["chosen"])
jv = c.get("/auth/device/push", headers=bearer(pv["token"])).get_json()
ok("tenant_admin: nur Mandanten-Arten", "disk.full" not in {t["type"] for t in jv["types"]}
   and "instance.down" in {t["type"] for t in jv["types"]})
r = c.post("/auth/device/push", headers=bearer(pj["token"]),
           json={"sub": {"endpoint": "https://evil.example/x", "keys": Phone().sub()["keys"]}})
ok("POST mit fremder Push-Adresse: 400", r.status_code == 400 and "Unbekannt" in r.get_json()["error"])
phone = Phone("https://updates.push.services.mozilla.com/wpush/v2/PHONE1")
r = c.post("/auth/device/push", headers=bearer(pj["token"]), json={"sub": phone.sub()})
j = r.get_json()
ok("POST mit Abo: an, die Vorgabe wird die Wahl",
   r.status_code == 200 and j["on"] and "backup.failed" in j["chosen"], j)
r = c.post("/auth/device/push", headers=bearer(pv["token"]),
           json={"sub": phone.sub(), "types": ["instance.down", "disk.full"]})
ok("das zweite Konto auf demselben Handy: dasselbe Abo, eigene Wahl",
   r.get_json()["chosen"] == ["instance.down"], r.get_json())
audit = open(m.AUDIT_LOG, encoding="utf-8").read()
ok("Protokoll: device.push", "device.push" in audit)

SENT = []
real_send = webpush.send


def fake_send(sub, payload, priv, subject, urgency="normal", ttl=webpush.TTL, opener=None):
    # the real request, opened with the phone's key -- what the vendor carries
    url, headers, body = webpush.request_for(sub, payload, priv, subject, urgency, ttl)
    SENT.append({"url": url, "headers": headers, "plain": json.loads(decrypt(body, phone.key, phone.auth)),
                 "subject": subject, "urgency": urgency})
    return OUTCOME[0]


OUTCOME = [("sent", "push.example 201")]
m.webpush.send = fake_send


def push(messages):
    SENT.clear()
    r = c.post("/internal/devices/push", json={"messages": messages}, headers=IK)
    return r.status_code, r.get_json()


st_, j = push([{"type": "instance.down", "title": "[bec] Instanz ausgefallen: shop",
                "users": ["joerg", "vera"]}])
ok("Versand: ein Push für das gemeinsame Abo beider Konten",
   st_ == 200 and len(SENT) == 1 and j["results"][0]["sent"] == 1 and j["results"][0]["phones"] == 1, (j, SENT))
pl = SENT[0]["plain"] if SENT else {}
ok("die Nachricht: Betreff und beide Geräte, sonst nichts (D5)",
   pl.get("title") == "[bec] Instanz ausgefallen: shop"
   and sorted(pl.get("devices") or []) == sorted([pj["device"], pv["device"]]), pl)
ok("VAPID sub ist die Adresse des Knotens", SENT and SENT[0]["subject"] == "https://" + HOST)
r = c.post("/internal/devices/push", json={"messages": []})
ok("ohne Plattformschlüssel: kein Versand", r.status_code == 401)
st_, j = push([{"type": "backup.failed", "title": "[n] Backup fehlgeschlagen", "users": ["joerg"]}])
ok("kritisch: Urgency high", SENT and SENT[0]["urgency"] == "high", SENT)
st_, j = push([{"type": "site.check", "title": "x", "users": ["joerg", "vera"]}])
ok("nicht gewählte Art: niemand", not SENT and j["results"][0]["phones"] == 0, j)
st_, j = push([{"type": "instance.down", "title": "x", "users": ["bert"]}])
ok("eine Person ohne Handy: niemand", not SENT and j["results"][0]["phones"] == 0)
USERS[1]["active"] = False
put_users()
st_, j = push([{"type": "instance.down", "title": "x", "users": ["vera"]}])
ok("deaktiviertes Konto: kein Push", not SENT, SENT)
USERS[1]["active"] = True
put_users()
OUTCOME[0] = ("gone", "push.example 410")
st_, j = push([{"type": "instance.down", "title": "x", "users": ["joerg"]}])
store = json.load(open(m.DEVICES_FILE, encoding="utf-8"))
ok("410 vom Push-Dienst: das Abo fällt bei beiden Kopplungen",
   j["results"][0]["gone"] == 1 and all(not d.get("push") for d in store["devices"]), j)
OUTCOME[0] = ("sent", "ok")
r = c.post("/auth/device/push", headers=bearer(pj["token"]), json={"sub": phone.sub()})
r = c.post("/auth/device/push", headers=bearer(pj["token"]), json={"sub": None})
ok("ausschalten: aus", r.get_json()["on"] is False)
st_, j = push([{"type": "instance.down", "title": "x", "users": ["joerg"]}])
ok("ausgeschaltet: kein Push", not SENT)
r = c.post("/auth/device/push", headers=bearer(pj["token"]), json={"sub": phone.sub()})
c.post("/auth/device/forget", headers=bearer(pj["token"]))
st_, j = push([{"type": "instance.down", "title": "x", "users": ["joerg"]}])
ok("abgemeldet: kein Push", not SENT)
m.webpush.send = real_send

# ------------------------------------------------------------------ appctl
print("=== Knoten: Push neben der Mail ===")
NDATA = tempfile.mkdtemp(prefix="oaap-push-node-test-")
os.environ["OAAP_DATA_DIR"] = NDATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
import appctl as a  # noqa: E402

a.run = lambda cmd, *x, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
a.reload_gateway = lambda: None
os.makedirs(a.APPS_DIR, exist_ok=True)
NODE = a.ensure_default_tenant()
ten = a.load_tenants()
ten["t-club"] = {"label": "verein", "slug": "verein", "name": "Verein"}
a.save_tenants(ten)
CLUB = "t-club"
d = os.path.join(NDATA, "data", "identity")
os.makedirs(d, exist_ok=True)
NUSERS = [
    {"username": "root", "roles": ["server_admin"], "tenant": "", "active": True, "email": "r@x.org"},
    {"username": "tina", "roles": ["tenant_admin"], "tenant": CLUB, "active": True, "email": "t@x.org"},
    {"username": "tom", "roles": ["tenant_admin"], "tenant": CLUB, "active": False, "email": "o@x.org"},
    {"username": "uli", "roles": ["user"], "tenant": CLUB, "active": True, "email": "u@x.org"},
    {"username": "bot", "roles": ["tenant_admin"], "tenant": CLUB, "active": True, "kind": "machine"},
]
with open(os.path.join(d, "users.json"), "w", encoding="utf-8") as f:
    json.dump(NUSERS, f)
a.notify_mailbox = lambda t: ({"host": "smtp.x.org", "port": 587, "tls": "starttls",
                               "from": "n@x.org"}, "OAAP")
SMTP_OK = [True]
a.notify_smtp = lambda *x, **k: (True, "ok", False) if SMTP_OK[0] else (False, "421", False)
PUSHED = []
real_push_send = a.notify_push_send
a.notify_push_send = lambda msgs: PUSHED.extend(msgs)


def item(ntype, tenant, op="open", instanz="", key=""):
    return {"type": ntype, "tenant": tenant, "op": op, "instanz": instanz, "kurz": "", "key": key}


ok("Knoten-Meldung (backup.failed): die Server-Admins",
   a.notify_push_people(item("backup.failed", NODE)) == ["root"])
ok("Mandanten-Meldung (instance.down): die Mandanten-Admins, aktiv, Menschen",
   a.notify_push_people(item("instance.down", CLUB, instanz="shop")) == ["tina"])
ok("Behoben: kein Push", a.notify_push_people(item("instance.down", CLUB, op="close")) == [])
ok("Probe: kein Push", a.notify_push_people(item("instance.down", CLUB, op="test")) == [])
ok("Erinnerung: Push", a.notify_push_people(item("backup.failed", NODE, op="remind")) == ["root"])
a.notify_route_set(NODE, "instance.down", [notify.NODE_MANDATORY])
ok("hört der Knoten die Mandanten-Art (Verteiler), dann auch seine Admins",
   a.notify_push_people(item("instance.down", CLUB)) == ["tina", "root"])
a.notify_route_set(CLUB, "site.check", [notify.TENANT_MANDATORY], delivery="report")
ok("„nur im Wochenbericht“: kein Push", a.notify_push_people(item("site.check", CLUB)) == [])
msg = a.notify_push_message(item("instance.down", CLUB, instanz="shop", key="down:shop"))
ok("die Nachricht: der Betreff der Art mit Mandant und Instanz, die Leute, die Kennung",
   msg and "Verein" in msg["title"] and "shop" in msg["title"] and msg["users"] == ["tina", "root"]
   and msg["tag"] == "down:shop", msg)


def deliver(ntype, tenant, **kw):
    for n in os.listdir(a.NOTIFY_OUTBOX_DIR) if os.path.isdir(a.NOTIFY_OUTBOX_DIR) else []:
        os.remove(os.path.join(a.NOTIFY_OUTBOX_DIR, n))
    PUSHED.clear()
    a.notify_event(ntype, tenant, **kw)
    with contextlib.redirect_stdout(io.StringIO()):
        a.notify_deliver(datetime.datetime.now(datetime.timezone.utc))


deliver("backup.failed", NODE, op="open", key="backup")
ok("Zustellung: die Mail und ein Push", len(PUSHED) == 1 and PUSHED[0]["users"] == ["root"], PUSHED)
SMTP_OK[0] = False
deliver("backup.failed", NODE, op="open", key="backup")
ok("Mailserver nimmt nicht: der Push geht trotzdem, einmal", len(PUSHED) == 1, PUSHED)
PUSHED.clear()
with contextlib.redirect_stdout(io.StringIO()):
    a.notify_deliver(datetime.datetime.now(datetime.timezone.utc))
ok("der nächste Versuch der Mail: kein zweiter Push",
   not PUSHED and os.listdir(a.NOTIFY_OUTBOX_DIR), (PUSHED, os.listdir(a.NOTIFY_OUTBOX_DIR)))
SMTP_OK[0] = True
deliver("instance.down", CLUB, op="close", instanz="shop")
ok("Behoben: nur die Mail", not PUSHED)

# the hand-over to identity, and its protocol line
a.notify_push_send = real_push_send
a.load_external = lambda: ""
CALLED = []
a._identity_push = lambda msgs: CALLED.append(msgs) or {"results": []}
a.notify_push_send([msg])
ok("ohne externen Namen: kein Push (§5)", not CALLED)
a.load_external = lambda: "oaap-test.example"
a.notify_push_send([msg])
ok("kein Handy mit Push auf dem Knoten: identity wird nicht gefragt", not CALLED)
with open(os.path.join(d, "devices.json"), "w", encoding="utf-8") as f:
    json.dump({"devices": [{"id": "x1", "revoked": True, "push": {"endpoint": "https://fcm.googleapis.com/a"}}]}, f)
a.notify_push_send([msg])
ok("nur ein getrenntes Handy mit Abo: auch nicht", not CALLED)
with open(os.path.join(d, "devices.json"), "w", encoding="utf-8") as f:
    json.dump({"devices": [{"id": "x2", "push": {"endpoint": "https://fcm.googleapis.com/b"}}]}, f)
a.notify_push_send([msg])
ok("ein Handy mit Push: identity bekommt die Nachrichten", len(CALLED) == 1 and CALLED[0] == [msg], CALLED)
before = open(a.NOTIFY_LOG_FILE, encoding="utf-8").read() if os.path.exists(a.NOTIFY_LOG_FILE) else ""
a._identity_push = lambda msgs: {"results": [{"phones": 2, "sent": 2, "gone": 0, "failed": 0,
                                              "said": "fcm 201; mozilla 201"}]}
a.notify_push_send([msg])
a._identity_push = lambda msgs: {"results": [{"phones": 0, "sent": 0, "gone": 0, "failed": 0}]}
a.notify_push_send([msg])
lines = [json.loads(x) for x in open(a.NOTIFY_LOG_FILE, encoding="utf-8").read()[len(before):].splitlines()]
ok("Protokoll: eine Zeile „Handy (Push)“, keine für niemanden",
   len(lines) == 1 and lines[0]["channel"] == "push" and lines[0]["lists"] == [a.PUSH_LIST]
   and lines[0]["result"] == "sent" and lines[0]["to"] == 2, lines)


def boom(msgs):
    raise RuntimeError("container weg")


a._identity_push = boom
ok("identity nicht erreichbar: kein Absturz, „failed“ im Protokoll",
   a.notify_push_send([msg]) == {"failed": 1}
   and json.loads(open(a.NOTIFY_LOG_FILE, encoding="utf-8").read().splitlines()[-1])["result"] == "failed")
import report  # noqa: E402
now_t = time.time()
rows = report.day_mails([{"tenant": "t", "when": datetime.datetime.fromtimestamp(now_t, datetime.timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ"), "type": "x", "result": "sent", "channel": "push"},
                         {"tenant": "t", "when": datetime.datetime.fromtimestamp(now_t, datetime.timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ"), "type": "x", "result": "sent"}],
                        "t", now_t - 60, now_t + 60)
ok("der Wochenbericht zählt einen Push nicht als Mail", len(rows) == 1, rows)

# ------------------------------------------------------------------ the app
print("=== die App: Service Worker und Konten ===")
sys.path.insert(0, os.path.join(SERVICES, "portal"))
import mobile_view as mv  # noqa: E402
sw = mv.SERVICE_WORKER
ok("Service Worker: neue Fassung (m-4)", mv.SW_VERSION == "m-4" and "'m-4'" in sw)
ok("Service Worker zeigt den Push, der Tipp öffnet das Konto",
   "addEventListener('push'" in sw and "showNotification" in sw
   and "notificationclick" in sw and "?id=" in sw)
pg = mv.page("OAAP Lage", "Lage", "n")
ok("Konten: Push einschalten, Arten wählen, über /auth/device/push",
   "Push einschalten" in pg and "/auth/device/push" in pg and "Welche Meldungen" in pg
   and "pushManager.subscribe" in pg and "userVisibleOnly:true" in pg)
ok("die Erlaubnis wird im Tipp erfragt, vor allem anderen",
   pg.index("Notification.requestPermission") < pg.index("const sub=await pushSub(j.key)"))
ok("?id= aus dem Push wählt das Konto", "searchParams.get('id')" in pg)
ok("ein erneuertes Abo geht still an alle Konten mit Push", "pushSync()" in pg)

print()
print("FAILED" if fails else "OK", f"({fails} Fehler)")
sys.exit(1 if fails else 0)
