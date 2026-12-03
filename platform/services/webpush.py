"""Web Push from the node's own key (RFC-0142 §5, stage 2, second part).

Three standards, no library beyond `cryptography`:

* **VAPID** (RFC 8292): the node signs a short JWT (ES256) for the push
  service's origin; the phone subscribed with the node's public key, so
  only this node can send to that subscription.
* **Message encryption** (RFC 8291 + RFC 8188, `aes128gcm`): the payload
  is encrypted for the phone's key (`p256dh`) and secret (`auth`); the
  vendor's push service (Google, Mozilla, Apple) carries it and cannot
  read it.
* **The push service** is a plain HTTPS POST to the subscription's
  endpoint. Only the known vendors' hosts are accepted (`endpoint_refusal`):
  the endpoint comes from a phone, and the node must not POST wherever a
  paired person points it.

Pure except `send` (one HTTP request). The payload stays short (D5): the
subject line, never a detail.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

RECORD_SIZE = 4096
TTL = 6 * 3600              # a phone that is off for longer gets the mail only
JWT_LIFE = 12 * 3600        # RFC 8292: at most 24 hours
PAYLOAD_MAX = 3000          # a push service takes ~4 KB; the subject is far below
TIMEOUT = 10

# The push services of the browsers we know (stage 0 measured Mozilla and
# FCM; Apple's for iOS, WNS for Edge on Windows). A suffix starting with a
# dot matches subdomains only.
PUSH_HOSTS = ("fcm.googleapis.com", "android.googleapis.com",
              "updates.push.services.mozilla.com", ".push.services.mozilla.com",
              ".push.apple.com", ".notify.windows.com")


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def ub64u(text):
    s = str(text or "")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def endpoint_refusal(url):
    """'' when `url` is an https endpoint of a known push service."""
    try:
        u = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return "Die Push-Adresse ist keine Adresse."
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host or u.username or u.password:
        return "Die Push-Adresse muss https sein."
    if u.port not in (None, 443):
        return "Die Push-Adresse nennt einen fremden Port."
    for h in PUSH_HOSTS:
        if (h.startswith(".") and host.endswith(h)) or host == h:
            return ""
    return f"Unbekannter Push-Dienst: {host}"


def subscription_refusal(sub):
    """'' when `sub` is a browser's PushSubscription.toJSON() we can use."""
    if not isinstance(sub, dict):
        return "Das Push-Abo fehlt."
    why = endpoint_refusal(sub.get("endpoint"))
    if why:
        return why
    if len(str(sub.get("endpoint"))) > 1024:
        return "Die Push-Adresse ist zu lang."
    keys = sub.get("keys") or {}
    try:
        p256dh, auth = ub64u(keys.get("p256dh")), ub64u(keys.get("auth"))
    except (ValueError, TypeError):
        return "Die Schlüssel des Push-Abos sind kein base64url."
    if len(p256dh) != 65 or p256dh[0] != 4:
        return "Der Push-Schlüssel des Handys ist kein P-256-Punkt."
    if len(auth) != 16:
        return "Das Push-Geheimnis des Handys muss 16 Bytes lang sein."
    return ""


# ------------------------------------------------------------------ keys

def new_vapid():
    """A fresh VAPID key pair -> {private, public}: the 32-byte private
    scalar and the 65-byte public point, both base64url (gen_values'
    `vapid` form for the private half)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    return {"private": b64u(k.private_numbers().private_value.to_bytes(32, "big")),
            "public": public_of(k)}


def _private(priv_b64):
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.derive_private_key(int.from_bytes(ub64u(priv_b64), "big"), ec.SECP256R1())


def public_of(key):
    from cryptography.hazmat.primitives import serialization
    if isinstance(key, str):
        key = _private(key)
    return b64u(key.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint))


def vapid_header(priv_b64, endpoint, subject, now=None):
    """RFC 8292 §3: `Authorization: vapid t=<jwt>, k=<public key>`."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    u = urllib.parse.urlsplit(endpoint)
    claims = {"aud": f"{u.scheme}://{u.netloc}", "exp": int((now or time.time()) + JWT_LIFE),
              "sub": subject}
    head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    signing = f"{head}.{body}".encode("ascii")
    key = _private(priv_b64)
    r, s = decode_dss_signature(key.sign(signing, ec.ECDSA(hashes.SHA256())))
    sig = b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return f"vapid t={head}.{body}.{sig}, k={public_of(key)}"


# ------------------------------------------------------------------ encryption

def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def encrypt(payload, p256dh_b64, auth_b64, salt=None, server_private=None):
    """RFC 8291 §3.4 with RFC 8188's aes128gcm, one record. `salt` and
    `server_private` (base64url scalar) only for the RFC's test vector;
    normally both are fresh for every message."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    ua_raw = ub64u(p256dh_b64)
    auth = ub64u(auth_b64)
    ua_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_raw)
    as_key = _private(server_private) if server_private else ec.generate_private_key(ec.SECP256R1())
    as_raw = as_key.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)
    salt = ub64u(salt) if isinstance(salt, str) else (salt or os.urandom(16))
    ecdh = as_key.exchange(ec.ECDH(), ua_pub)
    prk_key = _hmac(auth, ecdh)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_raw + as_raw + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    # the last (and only) record ends with the delimiter 0x02, no padding
    ct = AESGCM(cek).encrypt(nonce, data + b"\x02", None)
    return salt + struct.pack("!IB", RECORD_SIZE, len(as_raw)) + as_raw + ct


def message(title, tag="", devices=(), url="/m/"):
    """The payload the app's service worker shows (D5: the subject only)."""
    m = {"title": str(title or "")[:200], "tag": str(tag or "")[:64],
         "devices": [str(d) for d in devices][:8], "url": url}
    raw = json.dumps(m, ensure_ascii=False, separators=(",", ":"))
    return raw[:PAYLOAD_MAX]


# ------------------------------------------------------------------ sending

def request_for(sub, payload, priv_b64, subject, urgency="normal", ttl=TTL, now=None):
    """(url, headers, body) of the POST -- built apart from sending, so a
    test can look at it without a network."""
    keys = sub.get("keys") or {}
    body = encrypt(payload, keys.get("p256dh"), keys.get("auth"))
    headers = {"Authorization": vapid_header(priv_b64, sub["endpoint"], subject, now),
               "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
               "TTL": str(int(ttl)), "Urgency": urgency if urgency in
               ("very-low", "low", "normal", "high") else "normal"}
    return sub["endpoint"], headers, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def send(sub, payload, priv_b64, subject, urgency="normal", ttl=TTL, opener=None):
    """POST one message -> (outcome, said): 'sent', 'gone' (404/410: the
    phone dropped the subscription -- forget it), or 'failed'."""
    why = endpoint_refusal(sub.get("endpoint"))
    if why:
        return "failed", why
    url, headers, body = request_for(sub, payload, priv_b64, subject, urgency, ttl)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    op = opener or urllib.request.build_opener(_NoRedirect)
    try:
        with op.open(req, timeout=TIMEOUT) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except (urllib.error.URLError, OSError, ValueError) as e:
        return "failed", f"{urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', e)}"[:200]
    host = urllib.parse.urlsplit(url).hostname
    if 200 <= code < 300:
        return "sent", f"{host} {code}"
    if code in (404, 410):
        return "gone", f"{host} {code}"
    return "failed", f"{host} {code}"
