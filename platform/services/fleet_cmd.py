"""Commands from the hub to a node over the fleet path (RFC-0089).

Pure rules: making, signing and judging a command, the answer, the key
text that carries the command secret from the node to the hub. No socket,
no file of the host -- the sender (metrics_sender.run) and appctl hand in
what they read and keep what comes back.

    The hub decides what it asks. The node decides what it does.

The way (RFC-0089 §2.1): the hub publishes on
`oaap-fleet/control/<entry>/cmd/<node>/<id>` (QoS 1, never retained); the
node subscribes `oaap-fleet/control/+/cmd/<node>/#` in a persistent session
and answers on its own branch `<root>/<node>/cmd/<id>` (not retained).

The secret (amendment §7, as built): the NODE makes it and a person carries
it to the hub as a key text (`OAAP-CMD1.`), the way a pairing file is
carried. The entry never sees it, so it can carry commands but never forge
one.
"""
import base64
import calendar
import hashlib
import hmac
import json
import re
import secrets
import time

KEY_PREFIX = "OAAP-CMD1."
# RFC-0089 §2.3 -- the closed list. A verb not here is not a command.
VERBS = {"ping": (), "status.send": (), "backup.run": (),
         "reboot.plan": ("at", "reason"), "reboot.cancel": ("reason",),
         "backup.tenant": ("tenant",), "instance.restart": ("instance",),
         "instance.standby": ("instance",), "instance.wake": ("instance",)}
BUILT = tuple(VERBS)                        # stages 1-3
# Stage 3: the verbs that act inside one tenant. Only they may carry the
# narrower scope "tenant:<label>"; a node verb (backup.run, reboot.*) is
# always "node" -- a tenant's command never reboots the node.
TENANT_VERBS = ("backup.tenant", "instance.restart", "instance.standby", "instance.wake")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")              # = appctl TENANT_LABEL_RE
INSTANCE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
FINAL = ("refused", "done", "failed")       # `accepted` may be followed by one of these
AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")   # reboot.plan: the node's clock
REASON_MAX = 200
DEFAULT_ACCEPT = ("ping", "status.send")    # D3
TTL_DEFAULT = 15 * 60                       # D6
TTL_MAX = 24 * 3600
SKEW = 120                                  # clock tolerance (§2.2)
JOURNAL_KEEP = 7 * 86400                    # ids seen (§2.2)
STATES = ("accepted", "refused", "done", "failed")
ID_RE = re.compile(r"^c-\d{8}-[0-9a-f]{8}$")
NODE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$")   # = metrics_sender
FIELDS = ("id", "verb", "args", "scope", "node", "by", "issued", "expires", "nonce", "sig",
          "role")
# Stage 4: a command a tenant owner issued on the hub carries role
# "tenant_admin" (signed). One the hub's server_admin issued carries no
# role field -- so a node of stage 3 still takes it, and refuses the new
# kind as "unbekannte Felder" (fail closed).
OWNER_ROLE = "tenant_admin"


class Refusal(Exception):
    """A step that is refused; the message is for the operator."""


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))


def parse_iso(s):
    try:
        return calendar.timegm(time.strptime(str(s or ""), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError, OverflowError):
        return None


def parse_ttl(text):
    """'15m', '2h', '90s', '1d' or seconds -> seconds within (0, TTL_MAX]."""
    m = re.match(r"^\s*(\d{1,6})\s*([smhd]?)\s*$", str(text or ""))
    if not m:
        raise Refusal("Ablauf: z. B. 15m, 2h oder 1d.")
    n = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if not 60 <= n <= TTL_MAX:
        raise Refusal("Ablauf: mindestens 1 Minute, höchstens 24 Stunden (D6).")
    return n


# --------------------------------------------------------------- the secret

def new_secret():
    return secrets.token_urlsafe(32)


def key_text(node, secret, now):
    obj = {"v": 1, "type": "cmd-key", "node": node, "secret": secret, "made": iso(now)}
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return KEY_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def read_key_text(text):
    """-> (node, secret). Whitespace and line breaks are ignored."""
    s = "".join((text or "").split())
    if not s.startswith(KEY_PREFIX) or len(s) > 2048:
        raise Refusal("Das ist kein Kommandoschlüssel (er beginnt mit OAAP-CMD1.).")
    body = s[len(KEY_PREFIX):]
    try:
        obj = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refusal("Der Kommandoschlüssel ist beschädigt.") from None
    if not isinstance(obj, dict) or obj.get("v") != 1 or obj.get("type") != "cmd-key":
        raise Refusal("Der Kommandoschlüssel ist beschädigt.")
    node, secret = str(obj.get("node", "")), str(obj.get("secret", ""))
    if not NODE_RE.match(node) or len(secret) < 32:
        raise Refusal("Der Kommandoschlüssel ist beschädigt.")
    return node, secret


# --------------------------------------------------------------- the command

def canonical(cmd):
    return json.dumps({k: v for k, v in cmd.items() if k != "sig"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signature(cmd, secret):
    return "hmac-sha256:" + hmac.new(secret.encode("utf-8"), canonical(cmd),
                                     hashlib.sha256).hexdigest()


def new_id(now):
    return time.strftime("c-%Y%m%d-", time.gmtime(int(now))) + secrets.token_hex(4)


def scope_problem(verb, scope, args):
    """What is wrong with the scope of a command, or ''. "node" fits every
    verb; "tenant:<label>" only a tenant verb, and backup.tenant only for
    that very tenant. Whether an instance belongs to the tenant only the
    node knows (handle_commands asks its host)."""
    scope = str(scope or "")
    if scope == "node":
        return ""
    if not scope.startswith("tenant:") or not LABEL_RE.match(scope[7:]):
        return "Geltungsbereich nicht erlaubt"
    if verb not in TENANT_VERBS:
        return f"{verb} wirkt auf den ganzen Knoten -- nie im Geltungsbereich eines Mandanten"
    if verb == "backup.tenant" and str((args or {}).get("tenant", "")) != scope[7:]:
        return "Mandant außerhalb des Geltungsbereichs"
    return ""


def scope_tenant(scope):
    """The tenant label of a "tenant:<label>" scope, else ''."""
    scope = str(scope or "")
    return scope[7:] if scope.startswith("tenant:") else ""


def owner_problem(verb, scope, role, tenants):
    """Stage 4, the node's second list (§2.7): a tenant owner's command
    only inside its tenant, and only a verb the node's operator opened for
    that very tenant. '' when fine. `tenants` is {label: [verbs]}; the
    hub's server_admin (no role) is not bound by it."""
    if role in (None, ""):
        return ""
    if role != OWNER_ROLE:
        return "Rolle unbekannt"
    label = scope_tenant(scope)
    if not label:
        return "ein Kommando eines Mandanten-Besitzers braucht den Geltungsbereich des Mandanten"
    if verb not in TENANT_VERBS:
        return f"{verb} wirkt auf den ganzen Knoten -- nie im Geltungsbereich eines Mandanten"
    if verb not in ((tenants or {}).get(label) or ()):
        return f"{verb} ist für diesen Mandanten hier nicht freigegeben"
    return ""


def make(node, verb, args, by, secret, now, ttl=TTL_DEFAULT, scope="node", role=""):
    """A signed command. Refuses what the closed list does not have."""
    if not NODE_RE.match(node or ""):
        raise Refusal("Name des Knotens ungültig.")
    if verb not in VERBS:
        raise Refusal(f"Unbekanntes Verb „{verb}“ (bekannt: {', '.join(VERBS)}).")
    args = {k: str(v) for k, v in dict(args or {}).items()}
    if set(args) != set(VERBS[verb]):
        raise Refusal(f"„{verb}“ nimmt genau: {', '.join(VERBS[verb]) or 'keine Angaben'}.")
    bad = args_problem(verb, args)
    if bad:
        raise Refusal(bad)
    bad = scope_problem(verb, scope, args)
    if bad:
        raise Refusal(bad)
    if role:
        # the hub does not know the node's list; it checks the rest
        bad = owner_problem(verb, scope, role, {scope_tenant(scope): TENANT_VERBS})
        if bad:
            raise Refusal(bad)
    if not 60 <= int(ttl) <= TTL_MAX:
        raise Refusal("Ablauf: mindestens 1 Minute, höchstens 24 Stunden (D6).")
    cmd = {"id": new_id(now), "verb": verb, "args": args, "scope": scope, "node": node,
           "by": str(by or "?")[:120], "issued": iso(now), "expires": iso(now + int(ttl)),
           "nonce": secrets.token_hex(8)}
    if role:
        cmd["role"] = role
    cmd["sig"] = signature(cmd, secret)
    return cmd


def args_problem(verb, args):
    """What is wrong with the arguments of a known verb, or ''. The same
    check on the hub (make) and on the node (judge): the node never
    trusts that the hub checked."""
    if verb == "reboot.plan":
        if not AT_RE.match(str(args.get("at", ""))):
            return "reboot.plan: Zeitpunkt als 'JJJJ-MM-TT HH:MM' auf der Uhr des Knotens."
        if not str(args.get("reason", "")).strip():
            return "reboot.plan: ein Grund in Worten, die jeder Mandant lesen kann."
    for k in ("reason",):
        if len(str(args.get(k, ""))) > REASON_MAX:
            return f"{verb}: Grund höchstens {REASON_MAX} Zeichen."
    if "tenant" in VERBS.get(verb, ()) and not LABEL_RE.match(str(args.get("tenant", ""))):
        return f"{verb}: das Kürzel eines Mandanten (Kleinbuchstaben, Ziffern, Bindestrich)."
    if "instance" in VERBS.get(verb, ()) and not INSTANCE_RE.match(str(args.get("instance", ""))):
        return f"{verb}: der Name einer Instanz."
    return ""


def cmd_topic(entry, node, cid):
    return f"oaap-fleet/control/{entry}/cmd/{node}/{cid}"


def cmd_filter(node):
    """What the node subscribes: its own commands through any entry."""
    return f"oaap-fleet/control/+/cmd/{node}/#"


def answer_topic(root, node, cid):
    return f"{root}/{node}/cmd/{cid}"


def judge(cmd, topic, node, secret, now, seen, accept, tenants=None):
    """The node's verdict on one received command.

    -> (state, reason) with state "accepted" or "refused" -- or (None, why)
    for a message that gets NO answer: one without a usable id (nobody to
    answer), or an id this node has already judged (a QoS-1 redelivery
    must not overwrite the first answer; a replay learns nothing)."""
    if not isinstance(cmd, dict) or not ID_RE.match(str(cmd.get("id", ""))):
        return None, "keine Kommando-Nummer"
    cid = cmd["id"]
    if cid in (seen or {}):
        return None, "schon bearbeitet"
    if not secret:
        return "refused", "dieser Knoten nimmt keine Kommandos an (kein Schlüssel)"
    if not hmac.compare_digest(signature(cmd, secret), str(cmd.get("sig", ""))):
        return "refused", "Signatur stimmt nicht"
    if set(cmd) - set(FIELDS):
        return "refused", "unbekannte Felder"
    p = str(topic or "").split("/")
    if cmd.get("node") != node or len(p) != 6 or p[:2] != ["oaap-fleet", "control"] \
            or p[3:] != ["cmd", node, cid]:
        return "refused", "Kommando für einen anderen Knoten"
    issued, expires = parse_iso(cmd.get("issued")), parse_iso(cmd.get("expires"))
    if issued is None or expires is None or expires - issued > TTL_MAX:
        return "refused", "Zeitangaben ungültig"
    if issued > now + SKEW:
        return "refused", "ausgestellt in der Zukunft (Uhr prüfen)"
    if expires + SKEW < now:
        return "refused", "abgelaufen"
    verb = cmd.get("verb")
    if verb not in VERBS:
        return "refused", f"unbekanntes Verb {verb!r}"
    if verb not in (accept or ()):
        return "refused", f"Verb {verb} wird hier nicht angenommen"
    args = cmd.get("args")
    if not isinstance(args, dict) or set(args) != set(VERBS[verb])             or not all(isinstance(v, str) for v in args.values()):
        return "refused", "Angaben passen nicht zum Verb"
    bad = args_problem(verb, args)
    if bad:
        return "refused", bad
    bad = scope_problem(verb, cmd.get("scope"), args)
    if bad:
        return "refused", bad
    bad = owner_problem(verb, cmd.get("scope"), cmd.get("role"), tenants)
    if bad:
        return "refused", bad
    if verb not in BUILT:
        return "refused", f"{verb} kann dieser Knoten noch nicht (RFC-0089 Stufe 2)"
    return "accepted", ""


def remember(seen, cid, now):
    """The journal: the ids of the last seven days."""
    out = {k: v for k, v in (seen or {}).items()
           if isinstance(v, int) and v > now - JOURNAL_KEEP}
    out[cid] = int(now)
    return out


def answer(cid, state, now, text="", data=None):
    out = {"v": 1, "id": cid, "state": state, "at": iso(now)}
    if text:
        out["text"] = str(text)[:300]
    if data:
        out["data"] = data
    return out


def ping(version, uptime, now):
    """-> (text, data) of a ping."""
    d, rest = divmod(int(uptime or 0), 86400)
    h = rest // 3600
    up = f"{d} T {h} h" if d else f"{h} h {rest % 3600 // 60} min"
    return (f"Version {version or '?'}, läuft seit {up}, Uhr {iso(now)}",
            {"version": version or "", "uptime": int(uptime or 0), "clock": iso(now)})


# --------------------------------------------------------------- the hub's view

def view(sent, answers, now):
    """The hub's list: each sent command with its last state. No answer
    before expiry is „wartet“, after it „keine Antwort“ -- never refused
    (RFC-0089 §2.5, the lesson of RFC-0019)."""
    rows = []
    for c in sent or []:
        a = (answers or {}).get(c.get("id")) or {}
        exp = parse_iso(c.get("expires")) or 0
        if a.get("state") in STATES:
            st = a["state"]
        else:
            st = "wartet" if now <= exp + SKEW else "keine Antwort"
        rows.append({**{k: c.get(k) for k in ("id", "node", "verb", "by", "issued", "expires",
                                              "entry", "args", "scope", "role", "for")},
                     "state": st, "text": a.get("text", ""), "at": a.get("at", ""),
                     "data": a.get("data")})
    return rows
