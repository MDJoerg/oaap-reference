"""oaap.core.identity -- a phone paired to a person (RFC-0142 §4, §4a, stage 2).

A pairing is one identity on one phone: the portal shows a short code
(10 minutes, once), the installed app redeems it and registers two keys
made on the phone:

* a **device key** -- a WebCrypto ECDSA P-256 key, not extractable, kept
  in the app's own storage. It renews the device session silently
  (D3: 8 hours, „renewed silently with the device key“): the app signs
  `oaap-device-renew|<device>|<unix time>` and gets a fresh token. No
  fingerprint for that -- opening the app must not ask (D12: the lock is
  optional).
* a **passkey** (WebAuthn, platform authenticator, user verification) --
  the second confirmation of an action (§6, stage 3). Optional at
  pairing: a phone without one is paired, its actions are refused later.

The device session is a **bearer token** (`oaapd_<id>_<secret>`), never a
cookie (§4a: one origin, several identities = several tokens). Only a
hash of it is stored; it opens `/m/api` and nothing else -- identity
refuses it on every other route (the gateway's `/verify?device=1`).

**Push** (§5, the second part of stage 2): a pairing may carry the
phone's Web Push subscription; the person chooses per type what reaches
their phones (D4) -- one choice per person, kept beside the devices. The
node sends with its own VAPID key (`webpush.py`).

**Other nodes in the same app** (§4a, stage 2b): an app installed from
one node (its *home*) pairs with another node, too. That pairing records
the app's origin (`home`, from the browser's `Origin` of the pairing
request); the node then answers CORS for that origin only, never pushes
to it (D11) -- a subscription belongs to the home node's key -- and the
home node keeps a reminder of the phone's other pairings (`foreign`).

Pure: the store is a dict the caller loads and saves under its own lock;
time comes in as a number. No Flask here.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets

import webpush

STORE_SCHEMA = "0.1"
# stage 2b: an app's origin, and a node's name in the reminder list
HOST_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
ORIGIN_RE = re.compile(r"https://[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:[0-9]{1,5})?")
FOREIGN_MAX = 20
TOKEN_PREFIX = "oaapd_"
TOKEN_RE = re.compile(r"^oaapd_([0-9a-f]{12})_([A-Za-z0-9_-]{32,})$")
# no 0/O, 1/I/L: read from a screen and typed on a phone
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LEN = 8
CODE_TTL = 600            # §4: 10 minutes
SESSION_TTL = 8 * 3600    # D3: 8 hours
RENEW_SKEW = 300          # the phone's clock may be this far off
CHALLENGE_TTL = 600
KEEP_REVOKED = 30 * 86400  # a separated phone stays listed this long
NAME_MAX = 60
RENEW_CONTEXT = "oaap-device-renew"
PUSH_QUIET = 30 * 86400    # §5: a phone not seen for 30 days gets no push


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def ub64u(text):
    s = str(text or "")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def iso(t):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def empty():
    return {"schema": STORE_SCHEMA, "codes": [], "devices": [], "prefs": {}}


def normal(store):
    """A loaded store with every key present (an old or empty file)."""
    s = store if isinstance(store, dict) else {}
    s.setdefault("schema", STORE_SCHEMA)
    s["codes"] = [c for c in (s.get("codes") or []) if isinstance(c, dict)]
    s["devices"] = [d for d in (s.get("devices") or []) if isinstance(d, dict)]
    s["prefs"] = s.get("prefs") if isinstance(s.get("prefs"), dict) else {}
    return s


def origin_of(text):
    """`https://host[:port]` of an app's origin, or '' when it is not one:
    https only, no path, no user, a plain host name."""
    t = str(text or "").strip()
    m = ORIGIN_RE.fullmatch(t)
    return t.lower() if m else ""


def home_origins(store):
    """The origins of the apps that hold a live pairing here (CORS)."""
    return {d["home"] for d in store["devices"]
            if d.get("home") and not d.get("revoked")}


def set_foreign(dev, items, now):
    """The home node's reminder of the phone's pairings elsewhere:
    [{host, user}] as the app reports them -- a list for the page
    *Geräte*, nothing that opens a door. Returns True when it changed."""
    out = []
    for x in (items or [])[:FOREIGN_MAX]:
        if not isinstance(x, dict):
            continue
        host = str(x.get("host") or "").strip().lower()[:253]
        if not HOST_RE.fullmatch(host) or host == dev.get("host"):
            continue
        item = {"host": host, "user": clean_name(x.get("user"))[:64]}
        if item not in out:
            out.append(item)
    out.sort(key=lambda i: (i["host"], i["user"]))
    if out == (dev.get("foreign") or []):
        return False
    dev["foreign"] = out
    dev["foreign_ts"] = now
    return True


def prune(store, now):
    """Drop expired codes and phones separated long ago."""
    store["codes"] = [c for c in store["codes"]
                      if c.get("expires", 0) > now and not c.get("used")]
    store["devices"] = [d for d in store["devices"]
                        if not d.get("revoked") or now - d.get("revoked_ts", now) < KEEP_REVOKED]
    return store


def clean_name(name):
    return " ".join(str(name or "").split())[:NAME_MAX]


def normal_code(code):
    """What a person typed -> the code's form (spaces, dashes, case)."""
    return "".join(ch for ch in str(code or "").upper() if ch in CODE_ALPHABET)


# ------------------------------------------------------------------ codes

def new_code(store, user, host, by, now):
    """A pairing code for `user` at `host` (the origin the phone will use).
    Returns the code; only its hash is kept. An older open code of the
    same person at the same host is dropped -- one screen, one code."""
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
    store["codes"] = [c for c in store["codes"]
                      if not (c.get("user") == user and c.get("host") == host)]
    store["codes"].append({"hash": _sha(code), "user": user, "host": host, "by": by,
                           "created": now, "expires": now + CODE_TTL})
    return code


def redeem(store, code, host, now):
    """The code's entry, marked used -- or (None, why). A code is bound
    to the host it was made for: a code from oaap-test does not pair at
    a tenant's place."""
    want = _sha(normal_code(code))
    hit = next((c for c in store["codes"]
                if hmac.compare_digest(c.get("hash", ""), want)), None)
    if hit is None or hit.get("used"):
        return None, "Dieser Code ist unbekannt oder schon benutzt."
    if hit.get("expires", 0) <= now:
        return None, "Dieser Code ist abgelaufen — im Portal einen neuen erzeugen."
    if hit.get("host") != host:
        return None, "Dieser Code gehört zu einer anderen Adresse."
    hit["used"] = True
    return hit, ""


# ------------------------------------------------------------------ keys

def load_device_key(raw_b64):
    """The phone's public device key: WebCrypto's `raw` export, the
    65-byte uncompressed P-256 point. Raises ValueError otherwise."""
    from cryptography.hazmat.primitives.asymmetric import ec
    raw = ub64u(raw_b64)
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("Der Geräteschlüssel muss ein P-256-Punkt (65 Bytes) sein.")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def verify_raw_sig(pub, message, sig_b64):
    """WebCrypto signs ECDSA as r||s (64 bytes), not DER."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        sig = ub64u(sig_b64)
    except (ValueError, TypeError):
        return False
    if len(sig) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def renew_message(device_id, ts):
    return f"{RENEW_CONTEXT}|{device_id}|{int(ts)}".encode("ascii")


# ------------------------------------------------------------------ devices

def _token(device):
    secret = secrets.token_urlsafe(32)
    return f"{TOKEN_PREFIX}{device['id']}_{secret}", _sha(secret)


def _new_session(device, now):
    token, h = _token(device)
    device["session"] = {"hash": h, "expires": now + SESSION_TTL}
    return token


def new_device(store, entry, name, key_b64, tenant, now, home=""):
    """Pair: a device record under the code's person, and its first
    token. Returns (device, token) or raises ValueError."""
    load_device_key(key_b64)
    ids = {d.get("id") for d in store["devices"]}
    did = secrets.token_hex(6)
    while did in ids:
        did = secrets.token_hex(6)
    dev = {"id": did, "user": entry["user"], "tenant": tenant or "", "host": entry["host"],
           "home": home or "", "name": clean_name(name) or "Handy", "by": entry.get("by", ""),
           "created": now, "last_seen": now, "key": key_b64, "ts_last": 0,
           "passkey": None, "challenge": None, "revoked": False}
    token = _new_session(dev, now)
    store["devices"].append(dev)
    return dev, token


def find(store, device_id):
    return next((d for d in store["devices"] if d.get("id") == device_id), None)


def by_token(store, token, now):
    """(device, why) for a bearer; `why` is '' when it holds."""
    m = TOKEN_RE.fullmatch(str(token or ""))
    if not m:
        return None, "malformed device token"
    dev = find(store, m.group(1))
    sess = (dev or {}).get("session") or {}
    if (dev is None or dev.get("revoked")
            or not hmac.compare_digest(sess.get("hash", ""), _sha(m.group(2)))):
        return None, "unknown or separated device"
    if sess.get("expires", 0) <= now:
        return None, "the device session expired -- renew it with the device key"
    return dev, ""


def renew(store, device_id, ts, sig_b64, now):
    """A fresh token for a device that signed the renew message with its
    key. Returns (device, token, why). A time stamp is used once: it
    must be newer than the last one and near the server's clock."""
    dev = find(store, str(device_id or ""))
    if dev is None or dev.get("revoked"):
        return None, None, "Dieses Gerät ist nicht (mehr) gekoppelt."
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return None, None, "Zeitstempel fehlt."
    if abs(ts - now) > RENEW_SKEW:
        return None, None, "Die Uhr des Handys geht falsch (mehr als fünf Minuten)."
    if ts <= int(dev.get("ts_last") or 0):
        return None, None, "Diese Erneuerung wurde schon benutzt."
    try:
        pub = load_device_key(dev.get("key", ""))
    except ValueError:
        return None, None, "Der Geräteschlüssel ist beschädigt — neu koppeln."
    if not verify_raw_sig(pub, renew_message(dev["id"], ts), sig_b64):
        return None, None, "Die Unterschrift des Geräts passt nicht."
    dev["ts_last"] = ts
    dev["last_seen"] = now
    return dev, _new_session(dev, now), ""


def revoke(store, device_id, by, now):
    dev = find(store, device_id)
    if dev is None:
        return None
    if not dev.get("revoked"):
        dev.update(revoked=True, revoked_by=by, revoked_ts=now, session=None, challenge=None,
                   push=None)
    return dev


def public(dev):
    """A device without its hashes -- for the portal's page *Geräte*."""
    pk = dev.get("passkey") or {}
    return {"id": dev.get("id", ""), "user": dev.get("user", ""), "tenant": dev.get("tenant", ""),
            "host": dev.get("host", ""), "name": dev.get("name", ""), "by": dev.get("by", ""),
            "created": iso(dev.get("created", 0)), "last_seen": iso(dev.get("last_seen", 0)),
            "passkey": bool(pk.get("id")), "push": bool((dev.get("push") or {}).get("endpoint")),
            "home": dev.get("home", ""), "foreign": list(dev.get("foreign") or []),
            "revoked": bool(dev.get("revoked")),
            "revoked_by": dev.get("revoked_by", ""),
            "revoked_at": iso(dev["revoked_ts"]) if dev.get("revoked_ts") else ""}


# ------------------------------------------------------------------ push (§5)

def push_choices(roles, catalogue):
    """The message types a person with these roles may have on the phone:
    the node's administrator every type, a tenant's administrator the
    types a tenant hears (scope tenant or both) -- what reaches them by
    mail at all, never more."""
    roles = set(roles or [])
    out = []
    for t, c in catalogue.items():
        if "server_admin" in roles or (
                "tenant_admin" in roles and c.get("scope") in ("tenant", "both")):
            out.append(t)
    return out


def push_default(choices, catalogue):
    """The first choice when push is switched on: what is critical and
    what is about health (an instance down, a full disk) -- the person
    widens or narrows it on the phone."""
    return [t for t in choices
            if (catalogue.get(t) or {}).get("category") in ("critical", "health")]


def push_chosen(store, user):
    """The person's chosen types, or None when they never chose."""
    p = (store.get("prefs") or {}).get(user)
    if not isinstance(p, dict) or not isinstance(p.get("push"), list):
        return None
    return [str(t) for t in p["push"]]


def set_push(store, dev, sub, types, choices, now):
    """Switch this pairing's push on (`sub` = the browser's subscription)
    or off (`sub` None); `types` (None = unchanged) is the person's choice,
    cut to `choices`. Returns '' or why not."""
    if sub is None:
        dev["push"] = None
    elif sub is not False:
        if dev.get("home"):
            # D11: the app's subscription belongs to its home node's key
            return "Push kommt nur vom Knoten, von dem die App stammt -- hier bleibt die E-Mail."
        why = webpush.subscription_refusal(sub)
        if why:
            return why
        dev["push"] = {"endpoint": sub["endpoint"], "p256dh": sub["keys"]["p256dh"],
                       "auth": sub["keys"]["auth"], "since": now}
    if types is not None:
        keep = [t for t in choices if t in set(str(x) for x in types)]
        store["prefs"].setdefault(dev["user"], {})["push"] = keep
    return ""


def push_targets(store, wanted, ntype, now):
    """Where a message of `ntype` goes: `wanted` are the people (user
    names) the message is for. -> [{sub, devices, users}], one per
    endpoint (several pairings on one phone share one subscription,
    §4a: one push, not two). A separated phone, one not seen for 30
    days, a person who did not choose the type: nothing."""
    out = {}
    for d in store["devices"]:
        p = d.get("push") or {}
        if not p.get("endpoint") or d.get("revoked") or d.get("user") not in wanted:
            continue
        if now - d.get("last_seen", 0) > PUSH_QUIET:
            continue
        if ntype not in (push_chosen(store, d["user"]) or []):
            continue
        hit = out.setdefault(p["endpoint"], {"sub": {"endpoint": p["endpoint"], "keys": {
            "p256dh": p.get("p256dh", ""), "auth": p.get("auth", "")}}, "devices": [], "users": []})
        hit["devices"].append(d["id"])
        if d["user"] not in hit["users"]:
            hit["users"].append(d["user"])
    return list(out.values())


def drop_push(store, endpoint):
    """The push service said the subscription is gone (404/410)."""
    n = 0
    for d in store["devices"]:
        if (d.get("push") or {}).get("endpoint") == endpoint:
            d["push"] = None
            n += 1
    return n


# ------------------------------------------------------------------ WebAuthn (passkey)
#
# Registration only (stage 2): the phone's passkey is recorded so that
# stage 3 can ask for it before an action. Attestation 'none': we do not
# care which maker built the phone, only that the key is the phone's.

def cbor_decode(data, i=0):
    """Minimal CBOR (RFC 8949) for WebAuthn: ints, byte/text strings,
    arrays, maps, simple true/false/null. Returns (value, next index)."""
    if i >= len(data):
        raise ValueError("CBOR: truncated")
    head = data[i]
    major, info = head >> 5, head & 0x1F
    i += 1
    if info < 24:
        arg = info
    elif info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if i + n > len(data):
            raise ValueError("CBOR: truncated")
        arg = int.from_bytes(data[i:i + n], "big")
        i += n
    else:
        raise ValueError("CBOR: indefinite lengths are not used by WebAuthn")
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if i + arg > len(data):
            raise ValueError("CBOR: truncated")
        raw = bytes(data[i:i + arg])
        return (raw if major == 2 else raw.decode("utf-8")), i + arg
    if major == 4:
        out = []
        for _ in range(arg):
            v, i = cbor_decode(data, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(arg):
            k, i = cbor_decode(data, i)
            v, i = cbor_decode(data, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info), i
    raise ValueError("CBOR: tags are not used by WebAuthn")


def passkey_challenge(dev, now):
    """A fresh registration challenge for this device."""
    ch = b64u(secrets.token_bytes(32))
    dev["challenge"] = {"value": ch, "expires": now + CHALLENGE_TTL}
    return ch


def user_handle(dev):
    """WebAuthn's user.id: stable per device, nothing personal in it."""
    return b64u(hashlib.sha256(("oaap-device|" + dev["id"]).encode()).digest()[:16])


def _cose_es256(cose):
    """COSE EC2 key with alg ES256 -> the 65-byte point, or ValueError."""
    if not isinstance(cose, dict) or cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
        raise ValueError("Nur ES256-Passkeys (P-256) werden angenommen.")
    x, y = cose.get(-2), cose.get(-3)
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
        raise ValueError("Der Passkey-Schlüssel ist unvollständig.")
    return b"\x04" + x + y


def register_passkey(dev, client_data_b64, att_obj_b64, host, now):
    """Check a WebAuthn registration and keep the credential. Returns ''
    or the reason it was refused."""
    ch = dev.get("challenge") or {}
    if not ch.get("value") or ch.get("expires", 0) <= now:
        return "Die Passkey-Anfrage ist abgelaufen — noch einmal versuchen."
    try:
        cdata_raw = ub64u(client_data_b64)
        cdata = json.loads(cdata_raw.decode("utf-8"))
        att, _ = cbor_decode(ub64u(att_obj_b64))
    except (ValueError, TypeError, UnicodeDecodeError):
        return "Die Antwort des Handys ist nicht lesbar."
    if cdata.get("type") != "webauthn.create":
        return "Falscher WebAuthn-Vorgang."
    if not hmac.compare_digest(str(cdata.get("challenge", "")), ch["value"]):
        return "Die Antwort gehört zu einer anderen Anfrage."
    if cdata.get("origin") != "https://" + host:
        return "Die Antwort kommt von einer anderen Adresse."
    auth = att.get("authData") if isinstance(att, dict) else None
    if not isinstance(auth, bytes) or len(auth) < 55:
        return "Die Antwort des Handys enthält keinen Schlüssel."
    if not hmac.compare_digest(auth[:32], hashlib.sha256(host.encode("ascii")).digest()):
        return "Der Passkey gehört zu einer anderen Adresse."
    flags = auth[32]
    if not flags & 0x01:
        return "Das Handy hat keine Anwesenheit bestätigt."
    if not flags & 0x40:
        return "Die Antwort des Handys enthält keinen Schlüssel."
    sign_count = int.from_bytes(auth[33:37], "big")
    cred_len = int.from_bytes(auth[53:55], "big")
    cred_id = auth[55:55 + cred_len]
    if len(cred_id) != cred_len or not cred_len:
        return "Die Antwort des Handys ist unvollständig."
    try:
        cose, _ = cbor_decode(auth, 55 + cred_len)
        point = _cose_es256(cose)
        from cryptography.hazmat.primitives.asymmetric import ec
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError as e:
        return str(e) if str(e).startswith(("Nur", "Der")) else "Der Passkey-Schlüssel ist nicht lesbar."
    dev["passkey"] = {"id": b64u(cred_id), "key": b64u(point), "sign_count": sign_count,
                      "uv": bool(flags & 0x04), "created": now}
    dev["challenge"] = None
    return ""


# ------------------------------------------------- the second confirmation (stage 3)
#
# Before an action (§6) the phone asks the fingerprint or face again: a
# WebAuthn assertion with user verification, over a challenge identity
# made for exactly that action (its digest, `mobile_actions.digest`).
# One challenge, one try, two minutes.

CONFIRM_TTL = 120


def confirm_challenge(dev, digest, now):
    """A fresh question for the passkey, bound to one action."""
    ch = b64u(secrets.token_bytes(32))
    dev["confirm"] = {"value": ch, "digest": str(digest), "expires": now + CONFIRM_TTL}
    return ch


def verify_assertion(dev, data, host, now):
    """Check a WebAuthn assertion against the pending question. Returns
    (digest, '') or ('', why). The question is spent either way."""
    pk = dev.get("passkey") or {}
    ch = dev.get("confirm") or {}
    dev["confirm"] = None
    if not pk.get("key"):
        return "", "Auf diesem Handy ist kein Fingerabdruck hinterlegt."
    if not ch.get("value") or ch.get("expires", 0) <= now:
        return "", "Die Bestätigung ist abgelaufen — noch einmal tippen."
    if not isinstance(data, dict):
        return "", "Die Bestätigung ist nicht lesbar."
    try:
        cdata_raw = ub64u(data.get("clientDataJSON"))
        cdata = json.loads(cdata_raw.decode("utf-8"))
        auth = ub64u(data.get("authenticatorData"))
        sig = ub64u(data.get("signature"))
    except (ValueError, TypeError, UnicodeDecodeError, AttributeError):
        return "", "Die Bestätigung ist nicht lesbar."
    if not isinstance(cdata, dict) or cdata.get("type") != "webauthn.get":
        return "", "Falscher WebAuthn-Vorgang."
    if not hmac.compare_digest(str(cdata.get("challenge", "")), ch["value"]):
        return "", "Die Bestätigung gehört zu einer anderen Anfrage."
    if cdata.get("origin") != "https://" + host:
        return "", "Die Bestätigung kommt von einer anderen Adresse."
    if data.get("id") and data.get("id") != pk.get("id"):
        return "", "Das ist nicht der Fingerabdruck dieser Kopplung."
    if len(auth) < 37 or not hmac.compare_digest(auth[:32],
                                                 hashlib.sha256(host.encode("ascii")).digest()):
        return "", "Die Bestätigung gehört zu einer anderen Adresse."
    flags = auth[32]
    if not flags & 0x01 or not flags & 0x04:
        return "", "Das Handy hat Fingerabdruck oder Gesicht nicht geprüft."
    count = int.from_bytes(auth[33:37], "big")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ub64u(pk["key"]))
        pub.verify(sig, auth + hashlib.sha256(cdata_raw).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        return "", "Die Unterschrift des Handys stimmt nicht."
    # a counter that does not grow: the key may have been copied (most
    # platform passkeys always say 0 -- then there is nothing to compare)
    old = int(pk.get("sign_count") or 0)
    if count and old and count <= old:
        return "", "Der Zähler des Passkeys ist nicht gewachsen — Fingerabdruck neu hinterlegen."
    pk["sign_count"] = count
    pk["used"] = now
    return ch["digest"], ""
