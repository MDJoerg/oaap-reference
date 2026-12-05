"""The metrics sender: forwards the node's outbound queue to an MQTT broker.

RFC-0052 stage 1. Host side only -- like `metrics.py` it takes the
directories it works in and the time it works at, and the acting (the
minutely job, the command) is `cmd_metrics` in appctl.py.

The whole contract in four lines:

  * the queue is read oldest first and a sample is deleted from it only
    after the broker has acknowledged every message of it;
  * delivery is at least once -- a crash between the acknowledgement and
    the deletion sends the sample again;
  * a run never raises: a broker that is down is a counted, shown delay
    (`sender-state.json`), with a backoff, never a failed unit;
  * the secret is never in any text this module returns.

**RFC-0085 stage 2** adds the node's other classes, each from a file the
host prepared (appctl's minute job), so this module still reads nothing
but its own directories:

  * `alive` on every run, also when the queue is empty: time, a sequence
    number that grows with every delivered `alive`, the version, the
    interval the node promises and how many samples its outbox lost;
  * `status` -- the node's /fleet/status document -- when the host wrote a
    new one (`status-out.json`), retained;
  * `events/<type>` -- the node's RFC-0080 notifications, one file each in
    `events-out/`, NOT retained, deleted after the broker acknowledged it;
  * `broker` -- a broker node's own counters (`broker-watch.json`).

The client speaks MQTT 5 and nothing but what it needs: CONNECT, PUBLISH
at QoS 1, PUBACK, DISCONNECT -- and, for the host's broker watch only,
SUBSCRIBE at QoS 0 (nothing to acknowledge). MQTT 5 and not 3.1.1 for one reason: in
3.1.1 a publish the broker's ACL denies is acknowledged and dropped, so
the node would delete data nobody received. MQTT 5 puts the verdict into
the PUBACK's reason code. No library: the host has none and should not
need one.
"""
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import time

import fleet_cmd
import metrics

DEFAULT_ROOT = "oaap-node"
CONNECT_TIMEOUT = 5
RUN_BUDGET = 20
KEEPALIVE = 30
BACKOFF_STEP = 60
BACKOFF_MAX = 15 * 60
ACK_EVERY = 200             # entries; the queue file is rewritten by an ack
STATE_FILE = metrics.SENDER_STATE_FILE
CA_FILE = "ca.crt"
INFO_FILE = metrics.SENDER_INFO_FILE
CONFIG_FILE = "sender.json"
ALIVE_INTERVAL = 60          # what the node promises: the minutely unit
STATUS_OUT = "status-out.json"       # written by the host, published once
BROKER_OUT = "broker-watch.json"     # written by the host's broker watch
EVENTS_OUT = "events-out"            # one file per notification
EVENTS_KEEP = 500
BROKER_FRESH = 180           # an older broker-watch.json is not sent
SECRET_FILE = "sender.secret"
# RFC-0089: commands from the hub -- the node's own decision (§2.4)
COMMAND_FILE = "command.json"        # {"accept": [verbs], "since", "tenants": {label: [verbs]}}
COMMAND_SECRET = "command.secret"    # the HMAC secret the hub shares, 0600
COMMAND_SEEN = "command-seen.json"   # the journal: ids of the last 7 days
COMMAND_LOG = "command-log.jsonl"    # what came and the verdict, newest last
COMMAND_LOG_KEEP = 500
COMMAND_PENDING = "command-pending.json"   # {id: {verb, wait, until}}: a result still to come
PENDING_MAX = 6 * 3600               # a result that has not come by then is a failure
COMMAND_WAIT = 2                     # seconds to gather what waits after CONNECT
SESSION_EXPIRY = 7 * 86400           # = the brokers' persistent_client_expiration

_NODE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$")
_LEVEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class ConfigError(Exception):
    """The operator's input or the stored configuration is not usable."""


class SenderError(Exception):
    """A network, TLS or protocol failure; worth a retry with backoff."""
    kind = "network"


class AuthRefused(SenderError):
    """The broker said no: wrong login, or not allowed to publish there.
    Retrying soon changes nothing and a wrong password hammered at a
    broker gets a node banned -- so this waits the long time."""
    kind = "auth"


# --- the operator's input ---------------------------------------------

def normalise_node(name):
    n = re.sub(r"[^a-z0-9-]+", "-", (name or "").lower()).strip("-")
    if not _NODE_RE.match(n):
        raise ConfigError("node name: 2-40 characters, lower-case letters, "
                          "digits and '-', starting and ending with a letter "
                          "or digit")
    return n


def validate_root(root):
    if not root or len(root) > 64 or root.startswith("/") or root.endswith("/"):
        raise ConfigError("topic root: 1-64 characters, no leading or "
                          "trailing '/'")
    for level in root.split("/"):
        if not _LEVEL_RE.match(level):
            raise ConfigError("topic root: each level starts with a "
                              "lower-case letter or digit and holds only "
                              "lower-case letters, digits, '.', '_', '-' "
                              "(no wildcard, nothing starting with '$')")
    return root


def parse_url(url):
    """(scheme, host, port) of an mqtt:// or mqtts:// URL."""
    m = re.match(r"^(mqtts?)://([^/:@\s]+)(?::(\d{1,5}))?/?$", url or "")
    if not m:
        raise ConfigError("url: mqtts://host[:port] (or mqtt://host[:port] "
                          "with --allow-plain)")
    scheme, host = m.group(1), m.group(2)
    port = int(m.group(3)) if m.group(3) else (8883 if scheme == "mqtts" else 1883)
    if not 0 < port < 65536:
        raise ConfigError("url: port out of range")
    return scheme, host, port


def is_private_host(host):
    """True when every address `host` names is private or loopback."""
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_private
                               for a in addrs)


def topic(cfg, series):
    return f"{cfg['root']}/{cfg['node']}/metrics/{series}"


def class_topic(cfg, cls, sub=""):
    """`<root>/<node>/<class>[/<sub>]` (RFC-0085 §3)."""
    return f"{cfg['root']}/{cfg['node']}/{cls}" + (f"/{sub}" if sub else "")


# --- the stored configuration -----------------------------------------

def _path(directory, name):
    return os.path.join(directory, name)


def load_config(cfg_dir):
    try:
        with open(_path(cfg_dir, CONFIG_FILE), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def load_secret(cfg_dir):
    try:
        with open(_path(cfg_dir, SECRET_FILE), encoding="utf-8") as f:
            return f.read().strip() or None
    except OSError:
        return None


def _write_private(path, text):
    """Create `path` with mode 0600 FROM THE START (never world-readable
    for even a moment), replacing any earlier file."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def configure(cfg_dir, url, user, secret, node=None, root=None, ca=None,
              allow_plain=False, default_node=None, address=None, classes=None):
    """Validate and store. The secret goes into its own file.

    `address` (an IP literal) is where to CONNECT when the URL's name does
    not lead there from this node -- a broker in the same LAN behind a
    router that does no hairpin NAT (measured 2026-11-12: oaap-demo's
    public name refuses 8883 from inside the house). TLS still verifies
    the certificate against the URL's NAME, as `curl --resolve` does.
    """
    scheme, host, port = parse_url(url)
    if address:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            raise ConfigError("--address: an IP address, e.g. 10.10.10.75 "
                              "(the name stays in the URL)") from None
    if scheme == "mqtt":
        if not allow_plain:
            raise ConfigError("mqtt:// sends the password in the clear; "
                              "use mqtts://, or --allow-plain for a "
                              "private address")
        if not is_private_host(address or host):
            raise ConfigError("--allow-plain is only accepted for a private "
                              "address; this one is not (or does not resolve)")
    if not user or not re.match(r"^[\x21-\x7e]{1,64}$", user):
        raise ConfigError("user: 1-64 printable characters, no spaces")
    if not secret:
        raise ConfigError("the secret is empty (it is read from standard "
                          "input)")
    cfg = {"url": f"{scheme}://{host}:{port}", "user": user,
           "node": normalise_node(node or default_node or "node"),
           "root": validate_root(root or DEFAULT_ROOT),
           "allow_plain": bool(allow_plain)}
    if address:
        cfg["address"] = address
    if classes is not None:
        # RFC-0085 §4.4 / A3: what the node offers; alive always (without it
        # the hub cannot tell a silent node from a removed one)
        cfg["classes"] = offered(classes)
    if ca and not os.path.isfile(ca):
        raise ConfigError(f"--ca: no such file: {ca}")
    os.makedirs(cfg_dir, exist_ok=True)
    try:
        os.chmod(cfg_dir, 0o700)
    except OSError:
        pass
    if ca:
        # a COPY: the file the operator named may live in /tmp, which a
        # reboot empties (measured on a Raspberry Pi, RFC-0054 stage 5)
        keep = _path(cfg_dir, CA_FILE)
        if not (os.path.exists(keep) and os.path.samefile(ca, keep)):
            with open(ca, "rb") as src, open(keep, "wb") as dst:
                dst.write(src.read())
        cfg["ca"] = keep
    _write_private(_path(cfg_dir, SECRET_FILE), secret + "\n")
    _write_private(_path(cfg_dir, CONFIG_FILE), json.dumps(cfg, indent=2) + "\n")
    return cfg


CLASSES = ("alive", "metrics", "status", "events")


def offered(values):
    """The classes a node sends: alive always, unknown names never."""
    want = set(values or ())
    return [c for c in CLASSES if c in want or c == "alive"]


def set_classes(cfg_dir, classes):
    """Change what a configured sender sends; returns the classes."""
    cfg = load_config(cfg_dir)
    if not cfg:
        raise ConfigError("no sender configured")
    cfg["classes"] = offered(classes)
    _write_private(_path(cfg_dir, CONFIG_FILE), json.dumps(cfg, indent=2) + "\n")
    return cfg["classes"]


def sends(cfg, cls):
    """A configuration without `classes` (made by hand, before stage 3)
    sends everything, as before."""
    return "classes" not in cfg or cls in (cfg.get("classes") or ())


def write_info(metrics_dir, cfg):
    """The one non-secret fact the health page needs: that a sender exists,
    and where it sends. The portal mounts `metrics_dir` read-only; the
    configuration and the secret are not there."""
    scheme, host, port = parse_url(cfg["url"])
    os.makedirs(metrics_dir, exist_ok=True)
    tmp = _path(metrics_dir, INFO_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"host": host, "port": port, "node": cfg["node"],
                   "root": cfg["root"]}, f)
    os.replace(tmp, _path(metrics_dir, INFO_FILE))


def reset_state(metrics_dir):
    """A new target starts clean: the failures and the wait of the OLD one
    say nothing about it (measured: a corrected key waited out the old
    back-off)."""
    try:
        os.remove(_path(metrics_dir, STATE_FILE))
    except OSError:
        pass


def remove_config(cfg_dir, metrics_dir):
    """Delete configuration, secret and state. The queue stays."""
    gone = False
    for d, name in ((cfg_dir, CONFIG_FILE), (cfg_dir, SECRET_FILE),
                    (metrics_dir, STATE_FILE), (metrics_dir, INFO_FILE)):
        try:
            os.remove(_path(d, name))
            gone = True
        except OSError:
            pass
    return gone


# --- commands from the hub (RFC-0089) ---------------------------------

def load_command(cfg_dir):
    """{"accept": [...], "secret"} when this node takes commands, else None."""
    d = _read_json(_path(cfg_dir, COMMAND_FILE))
    try:
        with open(_path(cfg_dir, COMMAND_SECRET), encoding="utf-8") as f:
            secret = f.read().strip()
    except OSError:
        secret = ""
    if not isinstance(d, dict) or not secret:
        return None
    acc = [v for v in d.get("accept") or [] if v in fleet_cmd.VERBS]
    return {"accept": acc, "secret": secret, "since": d.get("since", ""),
            "tenants": _tenant_lists(d.get("tenants"))}


def _tenant_lists(raw):
    """{label: [tenant verbs in list order]} -- what a tenant owner may ask
    of this node through the hub (RFC-0089 stage 4); empty lists dropped."""
    out = {}
    for label, verbs in (raw.items() if isinstance(raw, dict) else ()):
        if fleet_cmd.LABEL_RE.match(str(label)) and isinstance(verbs, list):
            keep = [v for v in fleet_cmd.TENANT_VERBS if v in verbs]
            if keep:
                out[str(label)] = keep
    return out


def _write_command(cfg_dir, have, accept=None, tenants=None):
    _write_private(_path(cfg_dir, COMMAND_FILE), json.dumps(
        {"accept": have["accept"] if accept is None else accept,
         "since": have.get("since", ""),
         "tenants": (have.get("tenants") or {}) if tenants is None else tenants}) + "\n")


def enable_command(cfg_dir, now):
    """Make the secret (once) and the accepted list (D3: ping, status.send).
    -> (config, made) -- `made` False when it was already enabled."""
    have = load_command(cfg_dir)
    if have:
        return have, False
    os.makedirs(cfg_dir, exist_ok=True)
    _write_private(_path(cfg_dir, COMMAND_SECRET), fleet_cmd.new_secret() + "\n")
    _write_private(_path(cfg_dir, COMMAND_FILE), json.dumps(
        {"accept": list(fleet_cmd.DEFAULT_ACCEPT), "since": fleet_cmd.iso(now)}) + "\n")
    return load_command(cfg_dir), True


def set_accept(cfg_dir, verb, on):
    have = load_command(cfg_dir)
    if not have:
        raise ConfigError("commands are off on this node ('oaap fleet command enable')")
    if verb not in fleet_cmd.VERBS:
        raise ConfigError(f"unknown verb {verb!r} (known: {', '.join(fleet_cmd.VERBS)})")
    acc = [v for v in fleet_cmd.VERBS
           if (v in have["accept"] and v != verb) or (v == verb and on)]
    _write_command(cfg_dir, have, accept=acc)
    return acc


def set_tenant_accept(cfg_dir, label, verb, on):
    """Open or close one tenant verb for one tenant's owner (stage 4).
    -> that tenant's list. Whether the tenant exists the caller checks."""
    have = load_command(cfg_dir)
    if not have:
        raise ConfigError("commands are off on this node ('oaap fleet command enable')")
    if verb not in fleet_cmd.TENANT_VERBS:
        raise ConfigError("only a tenant verb can be opened for a tenant "
                          f"({', '.join(fleet_cmd.TENANT_VERBS)})")
    if not fleet_cmd.LABEL_RE.match(str(label or "")):
        raise ConfigError("the tenant's label (lower case, digits, hyphen)")
    tenants = dict(have.get("tenants") or {})
    cur = tenants.get(label) or []
    tenants[label] = [v for v in fleet_cmd.TENANT_VERBS
                      if (v in cur and v != verb) or (v == verb and on)]
    tenants = _tenant_lists(tenants)
    _write_command(cfg_dir, have, tenants=tenants)
    return tenants.get(label, [])


def disable_command(cfg_dir):
    gone = False
    for name in (COMMAND_FILE, COMMAND_SECRET, COMMAND_PENDING):
        try:
            os.remove(_path(cfg_dir, name))
            gone = True
        except OSError:
            pass
    return gone


def command_key(cfg_dir, now):
    """The key text a person carries to the hub (holds the secret)."""
    cfg, have = load_config(cfg_dir), load_command(cfg_dir)
    if not cfg or not have:
        raise ConfigError("no sender, or commands are off on this node")
    return fleet_cmd.key_text(cfg["node"], have["secret"], now)


def command_log(cfg_dir, n=20):
    try:
        with open(_path(cfg_dir, COMMAND_LOG), encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return []
    out = []
    for line in lines[-n:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def _log_command(cfg_dir, rec):
    path = _path(cfg_dir, COMMAND_LOG)
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()[-(COMMAND_LOG_KEEP - 1):]
    except OSError:
        lines = []
    lines.append(json.dumps(rec, ensure_ascii=False) + "\n")
    _write_private(path, "".join(lines))


def _uptime():
    try:
        with open("/proc/uptime", encoding="ascii") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0


class Later:
    """What an action returns when its result comes later (RFC-0089
    stage 2, `backup.run`): the node answers `accepted` now with `text`,
    keeps `wait` and asks `actions["follow"](verb, wait, now)` on every
    run until it says done or failed."""

    def __init__(self, text, wait, within=PENDING_MAX):
        self.text, self.wait, self.within = text, dict(wait or {}), int(within)


def _execute(verb, args, cmd, cfg, st, version, now, actions):
    """-> (text, data) for done, a Later, or raises for failed.
    ping and status.send are the sender's own; the rest are the host's
    (appctl hands them in) -- the sender knows no backup and no reboot."""
    if verb == "ping":
        return fleet_cmd.ping(version, _uptime(), now)
    if verb == "status.send":
        if not sends(cfg, "status"):
            raise RuntimeError("dieser Knoten bietet die Klasse status nicht an")
        if st is not None:
            st["status_sent"] = ""      # the next publish sends it, changed or not
        return "Status wird jetzt gesendet", None
    fn = (actions or {}).get(verb)
    if fn is None:
        raise RuntimeError(f"{verb} kann dieser Knoten nicht")
    return fn(args, cmd, now)


def _publish_answer(client, cfg, cid, ans):
    client.publish(fleet_cmd.answer_topic(cfg["root"], cfg["node"], cid),
                   json.dumps(ans, ensure_ascii=False, separators=(",", ":"))
                   .encode("utf-8"), retain=False)


def _audit(audit, rec):
    if audit:
        try:
            audit({"event": "command", **rec})
        except Exception:  # noqa: BLE001 -- the log line holds it
            pass


def load_pending(cfg_dir):
    d = _read_json(_path(cfg_dir, COMMAND_PENDING))
    return d if isinstance(d, dict) else {}


def handle_commands(client, cfg, cfg_dir, have, msgs, now, version, audit=None,
                    actions=None, st=None):
    """Judge, run and answer what arrived. -> how many answers went out."""
    seen = _read_json(_path(cfg_dir, COMMAND_SEEN))
    seen = seen if isinstance(seen, dict) else {}
    n = 0
    for topic_name, payload in msgs:
        try:
            cmd = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            cmd = None
        state, why = fleet_cmd.judge(cmd, topic_name, cfg["node"], have["secret"], now,
                                     seen, have["accept"], have.get("tenants"))
        c = cmd if isinstance(cmd, dict) else {}
        rec = {"at": fleet_cmd.iso(now), "id": str(c.get("id", ""))[:40],
               "verb": str(c.get("verb", ""))[:40], "by": str(c.get("by", ""))[:120],
               "topic": topic_name[:200], "verdict": state or "ignored", "why": why}
        if state is None:
            _log_command(cfg_dir, rec)
            continue
        cid = c["id"]
        # spent BEFORE it runs: a crash after this never runs it twice
        seen = fleet_cmd.remember(seen, cid, now)
        _write_private(_path(cfg_dir, COMMAND_SEEN), json.dumps(seen))
        if state == "accepted" and (actions or {}).get("scope") is not None:
            # stage 3: does the instance belong to the scope's tenant? Only
            # the host knows; outside it is a refusal, not a failure (§2.2)
            try:
                why = str(actions["scope"](c) or "")
            except Exception as exc:  # noqa: BLE001 -- refused, with the reason
                why = f"Geltungsbereich nicht prüfbar: {type(exc).__name__}"
            if why:
                state = "refused"
                rec.update({"verdict": state, "why": why})
        if state == "accepted":
            try:
                res = _execute(c["verb"], dict(c.get("args") or {}), c, cfg, st, version,
                               now, actions)
                if isinstance(res, Later):
                    pend = load_pending(cfg_dir)
                    pend[cid] = {"verb": c["verb"], "wait": res.wait, "since": now,
                                 "until": now + res.within, "by": rec["by"]}
                    _write_private(_path(cfg_dir, COMMAND_PENDING), json.dumps(pend))
                    ans = fleet_cmd.answer(cid, "accepted", now, res.text)
                else:
                    text, data = res
                    ans = fleet_cmd.answer(cid, "done", now, text, data)
            except Exception as exc:  # noqa: BLE001 -- the answer says it
                msg = str(exc) if isinstance(exc, (RuntimeError, ValueError)) \
                    else f"{type(exc).__name__}: {exc}"
                ans = fleet_cmd.answer(cid, "failed", now, msg)
        else:
            ans = fleet_cmd.answer(cid, "refused", now, why)
        _publish_answer(client, cfg, cid, ans)
        n += 1
        rec.update({"answer": ans["state"], "text": ans.get("text", "")})
        _log_command(cfg_dir, rec)
        _audit(audit, rec)
    return n


def follow_pending(client, cfg, cfg_dir, now, actions=None, audit=None):
    """The second answer of a command answered `accepted` (§2.5: the last
    state counts on the hub). -> how many answers went out."""
    pend = load_pending(cfg_dir)
    if not pend:
        return 0
    follow = (actions or {}).get("follow")
    n, keep = 0, {}
    for cid, p in pend.items():
        res = None
        try:
            if follow is not None:
                res = follow(p.get("verb", ""), p.get("wait") or {}, now)
        except Exception as exc:  # noqa: BLE001 -- the answer says it
            res = ("failed", f"{type(exc).__name__}: {exc}", None)
        if res is None and now > int(p.get("until") or 0):
            res = ("failed", "kein Ergebnis in der erwarteten Zeit", None)
        if res is None:
            keep[cid] = p
            continue
        state, text, data = res
        ans = fleet_cmd.answer(cid, state if state in ("done", "failed") else "failed",
                               now, text, data)
        _publish_answer(client, cfg, cid, ans)
        n += 1
        rec = {"at": fleet_cmd.iso(now), "id": cid, "verb": p.get("verb", ""),
               "by": p.get("by", ""), "verdict": "accepted", "why": "",
               "answer": ans["state"], "text": ans.get("text", ""), "later": True}
        _log_command(cfg_dir, rec)
        _audit(audit, rec)
    if keep:
        _write_private(_path(cfg_dir, COMMAND_PENDING), json.dumps(keep))
    else:
        try:
            os.remove(_path(cfg_dir, COMMAND_PENDING))
        except OSError:
            pass
    return n


# --- the run state ----------------------------------------------------

def load_state(metrics_dir):
    try:
        with open(_path(metrics_dir, STATE_FILE), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _save_state(metrics_dir, st):
    os.makedirs(metrics_dir, exist_ok=True)
    tmp = _path(metrics_dir, STATE_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, _path(metrics_dir, STATE_FILE))


def backoff_seconds(fails, kind):
    if kind in ("auth", "config"):
        return BACKOFF_MAX
    return min(BACKOFF_STEP * 2 ** max(0, fails - 1), BACKOFF_MAX)


# --- the wire (MQTT 5) ------------------------------------------------

def _varlen(n):
    out = bytearray()
    while True:
        b, n = n % 128, n // 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _utf8(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def connect_packet(client_id, user, secret, keepalive=KEEPALIVE, persistent=False):
    """`persistent` (RFC-0089 §2.1): clean start off and a session expiry,
    so a command published while the node was away waits in the broker."""
    if persistent:
        flags, props = b"\xc0", b"\x05\x11" + struct.pack(">I", SESSION_EXPIRY)
    else:
        flags, props = b"\xc2", b"\x00"     # clean start, no properties
    body = (_utf8("MQTT") + b"\x05" + flags + struct.pack(">H", keepalive)
            + props + _utf8(client_id) + _utf8(user) + _utf8(secret))
    return b"\x10" + _varlen(len(body)) + body


def publish_packet(topic_name, payload, packet_id, retain=True):
    body = (_utf8(topic_name) + struct.pack(">H", packet_id) + b"\x00"
            + payload)
    return bytes([0x32 | (1 if retain else 0)]) + _varlen(len(body)) + body


def subscribe_packet(filters, packet_id, qos=0):
    """SUBSCRIBE at `qos` for every filter (MQTT 5, no properties)."""
    body = struct.pack(">H", packet_id) + b"\x00" + b"".join(
        _utf8(f) + bytes([qos]) for f in filters)
    return b"\x82" + _varlen(len(body)) + body


def puback_packet(packet_id):
    return b"\x40\x02" + struct.pack(">H", packet_id)


def publish_id(flags, body):
    """The packet id of a QoS-1/2 PUBLISH, else None."""
    if not (flags >> 1) & 3:
        return None
    n = struct.unpack(">H", body[:2])[0]
    return struct.unpack(">H", body[2 + n:4 + n])[0]


def parse_publish(flags, body):
    """(topic, payload bytes, retained) of an incoming PUBLISH."""
    n = struct.unpack(">H", body[:2])[0]
    name = body[2:2 + n].decode("utf-8", "replace")
    i = 2 + n
    if (flags >> 1) & 3:
        i += 2                      # the packet id
    plen, mult = 0, 1               # the properties' varint length
    while True:
        b = body[i]
        i += 1
        plen += (b & 127) * mult
        if not b & 128:
            break
        mult *= 128
    return name, body[i + plen:], bool(flags & 1)


DISCONNECT = b"\xe0\x00"


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SenderError("the broker closed the connection")
        buf += chunk
    return buf


def read_packet(sock):
    """(type, flags, body) of the next packet."""
    first = _recv_exact(sock, 1)[0]
    mult, length = 1, 0
    for _ in range(4):
        b = _recv_exact(sock, 1)[0]
        length += (b & 127) * mult
        if not b & 128:
            break
        mult *= 128
    else:
        raise SenderError("malformed packet from the broker")
    return first >> 4, first & 15, _recv_exact(sock, length) if length else b""


class Client:
    """One connection. `deadline` is a time.monotonic() value for the
    whole run; every wait is cut to what is left of it."""

    def __init__(self, cfg, deadline, client_id=None):
        self.cfg = cfg
        self.deadline = deadline
        self.sock = None
        self.pid = 0
        # The sender's own id by default; another host-side publisher
        # (the node's care event, appctl._care_publish) names itself,
        # so that two connections never kick each other off the broker.
        self.client_id = client_id or "oaap-metrics-" + cfg["node"]
        # RFC-0089: QoS-1 messages that arrive while this client waits for
        # something else -- acknowledged and kept, never skipped (a skipped
        # one would come again only at the next connection, and again ...)
        self.inbox = []

    def _incoming(self, flags, body):
        """A PUBLISH from the broker: acknowledge it (QoS 1), keep it."""
        name, payload, _retained = parse_publish(flags, body)
        pid = publish_id(flags, body)
        if pid is not None:
            self.sock.sendall(puback_packet(pid))
        self.inbox.append((name, payload))

    def _timeout(self, cap):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise SenderError("the time budget of this run is used up")
        return max(0.5, min(cap, left))

    def connect(self, secret, persistent=False):
        scheme, host, port = parse_url(self.cfg["url"])
        dial = self.cfg.get("address") or host
        try:
            sock = socket.create_connection(
                (dial, port), timeout=self._timeout(CONNECT_TIMEOUT))
        except OSError as exc:
            raise SenderError(f"cannot connect to {dial}:{port} "
                              f"({type(exc).__name__})") from None
        if scheme == "mqtts":
            try:
                ctx = ssl.create_default_context(cafile=self.cfg.get("ca"))
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except (ssl.SSLError, OSError) as exc:
                sock.close()
                raise SenderError(f"TLS to {host}:{port} failed, nothing "
                                  f"was sent ({type(exc).__name__})") from None
        self.sock = sock
        try:
            sock.settimeout(self._timeout(CONNECT_TIMEOUT))
            sock.sendall(connect_packet(self.client_id, self.cfg["user"], secret,
                                        persistent=persistent))
            ptype, _flags, body = read_packet(sock)
        except (OSError, struct.error) as exc:
            self.close()
            raise SenderError(f"no answer to CONNECT ({type(exc).__name__})") \
                from None
        if ptype != 2 or len(body) < 2:
            self.close()
            raise SenderError("the broker did not answer CONNECT with CONNACK")
        rc = body[1]
        if rc == 0:
            return
        self.close()
        if rc in (0x86, 0x87, 0x8a):        # bad login, not authorised, banned
            raise AuthRefused(f"the broker refused the login (reason 0x{rc:02x})")
        if rc == 0x84:
            raise SenderError("the broker does not speak MQTT 5")
        raise SenderError(f"the broker refused CONNECT (reason 0x{rc:02x})")

    def collect(self, filters, seconds):
        """Subscribe at QoS 0 and gather what arrives for `seconds`:
        {topic: (payload bytes, retained)}, the last one per topic. A
        refused filter is said (the broker's SUBACK reason)."""
        self.pid = self.pid % 65535 + 1
        out = {}
        try:
            self.sock.settimeout(self._timeout(CONNECT_TIMEOUT))
            self.sock.sendall(subscribe_packet(filters, self.pid))
            end = time.monotonic() + seconds
            while True:
                left = min(end - time.monotonic(), self.deadline - time.monotonic())
                if left <= 0:
                    break
                self.sock.settimeout(max(0.05, left))
                try:
                    ptype, flags, body = read_packet(self.sock)
                except socket.timeout:
                    break
                if ptype == 9:          # SUBACK: one reason code per filter
                    codes = body[3:] if len(body) > 3 else b""
                    bad = [f for f, c in zip(filters, codes) if c >= 0x80]
                    if bad:
                        raise AuthRefused("the broker refused the subscription "
                                          f"to {', '.join(bad)}")
                elif ptype == 3:
                    name, payload, retained = parse_publish(flags, body)
                    out[name] = (payload, retained)
        except (OSError, struct.error, IndexError) as exc:
            raise SenderError(f"subscription failed ({type(exc).__name__})") from None
        return out

    def receive(self, filters, seconds):
        """Subscribe at QoS 1 and gather for `seconds` what arrives; every
        message is acknowledged and lands in `self.inbox` (RFC-0089)."""
        self.pid = self.pid % 65535 + 1
        try:
            self.sock.settimeout(self._timeout(CONNECT_TIMEOUT))
            self.sock.sendall(subscribe_packet(filters, self.pid, qos=1))
            end = time.monotonic() + seconds
            while True:
                left = min(end - time.monotonic(), self.deadline - time.monotonic())
                if left <= 0:
                    break
                self.sock.settimeout(max(0.05, left))
                try:
                    ptype, flags, body = read_packet(self.sock)
                except socket.timeout:
                    break
                if ptype == 9:
                    codes = body[3:] if len(body) > 3 else b""
                    bad = [f for f, c in zip(filters, codes) if c >= 0x80]
                    if bad:
                        raise AuthRefused("the broker refused the subscription "
                                          f"to {', '.join(bad)}")
                elif ptype == 3:
                    self._incoming(flags, body)
        except (OSError, struct.error, IndexError) as exc:
            raise SenderError(f"subscription failed ({type(exc).__name__})") from None
        out, self.inbox = self.inbox, []
        return out

    def subscribe_only(self, filters):
        """Subscribe at QoS 1, wait for the SUBACK, acknowledge nothing: a
        command that arrives meanwhile stays with the broker (open_session)."""
        self.pid = self.pid % 65535 + 1
        try:
            self.sock.settimeout(self._timeout(CONNECT_TIMEOUT))
            self.sock.sendall(subscribe_packet(filters, self.pid, qos=1))
            while True:
                ptype, _flags, body = read_packet(self.sock)
                if ptype == 9:
                    codes = body[3:] if len(body) > 3 else b""
                    bad = [f for f, c in zip(filters, codes) if c >= 0x80]
                    if bad:
                        raise AuthRefused("the broker refused the subscription "
                                          f"to {', '.join(bad)}")
                    return
        except (OSError, struct.error, IndexError) as exc:
            raise SenderError(f"subscription failed ({type(exc).__name__})") from None

    def publish(self, topic_name, payload, retain=True):
        self.pid = self.pid % 65535 + 1
        try:
            self.sock.settimeout(self._timeout(CONNECT_TIMEOUT))
            self.sock.sendall(publish_packet(topic_name, payload, self.pid, retain))
            while True:
                ptype, flags, body = read_packet(self.sock)
                if ptype == 4 and len(body) >= 2 and \
                        struct.unpack(">H", body[:2])[0] == self.pid:
                    break
                if ptype == 3:          # a command arriving meanwhile: keep it
                    self._incoming(flags, body)
                # (anything else is not ours: skip it)
        except (OSError, struct.error) as exc:
            raise SenderError(f"no acknowledgement ({type(exc).__name__})") \
                from None
        rc = body[2] if len(body) > 2 else 0
        if rc >= 0x80:
            if rc in (0x87, 0x86):
                raise AuthRefused("the broker refused this publish: the "
                                  "account may not write to "
                                  f"{topic_name} (reason 0x{rc:02x})")
            raise SenderError(f"the broker refused a publish (reason 0x{rc:02x})")

    def close(self):
        if self.sock is not None:
            try:
                self.sock.sendall(DISCONNECT)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# --- one run ----------------------------------------------------------

def _clean(text, secret):
    return text.replace(secret, "***") if secret else text


def _fail(metrics_dir, st, now, exc, secret):
    kind = getattr(exc, "kind", "config" if isinstance(exc, ConfigError)
                   else "network")
    fails = int(st.get("fails", 0)) + 1
    st.update({"fails": fails, "kind": kind, "err": _clean(str(exc), secret),
               "err_at": now,
               "next_try": now + backoff_seconds(fails, kind)})
    _save_state(metrics_dir, st)
    return {"status": "error", "kind": kind, "error": st["err"], "sent": 0}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def events_pending(metrics_dir):
    d = _path(metrics_dir, EVENTS_OUT)
    try:
        names = sorted(n for n in os.listdir(d) if n.endswith(".json"))
    except OSError:
        return []
    return [os.path.join(d, n) for n in names]


def spool_event(metrics_dir, item):
    """The host's half: one notification as a file for the next run. Never
    raises; the oldest beyond EVENTS_KEEP go (counted in the next alive as
    `events_dropped`)."""
    try:
        d = _path(metrics_dir, EVENTS_OUT)
        os.makedirs(d, mode=0o700, exist_ok=True)
        name = f"{time.time():.6f}-{item.get('id', 'x')}.json"
        tmp = os.path.join(d, "." + name)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(item, f, ensure_ascii=False)
        os.replace(tmp, os.path.join(d, name))
        old = events_pending(metrics_dir)[:-EVENTS_KEEP]
        for path in old:
            os.remove(path)
        if old:
            st = load_state(metrics_dir)
            st["events_dropped"] = int(st.get("events_dropped", 0)) + len(old)
            _save_state(metrics_dir, st)
        return True
    except OSError:
        return False


def _publish_classes(client, cfg, metrics_dir, st, now, version, accept=None, tenants=None):
    """alive, then events, status and broker. Updates `st` in place;
    returns how many messages went out."""
    n = 0
    seq = int(st.get("alive_seq", 0)) + 1
    alive = {"v": 1, "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
             "seq": seq, "version": version or "", "interval": ALIVE_INTERVAL,
             "lost": metrics.queue_status(metrics_dir)["lost"],
             "events_dropped": int(st.get("events_dropped", 0))}
    if "classes" in cfg:
        alive["classes"] = list(cfg.get("classes") or ())
    if accept is not None:
        alive["commands"] = list(accept)        # RFC-0089 §2.4: what the hub may ask
        if tenants:
            # stage 4: what a tenant owner may ask -- only the tenants the
            # operator opened, so the hub learns no other label
            alive["command_tenants"] = {k: list(v) for k, v in tenants.items()}
    client.publish(class_topic(cfg, "alive"),
                   json.dumps(alive, separators=(",", ":")).encode("utf-8"))
    st["alive_seq"] = seq
    n += 1
    for path in events_pending(metrics_dir):
        item = _read_json(path)
        if not sends(cfg, "events"):
            item = None                 # not offered: it does not leave the node
        if isinstance(item, dict) and re.match(r"^[a-z][a-z0-9.]{0,40}$", str(item.get("type", ""))):
            client.publish(class_topic(cfg, "events", item["type"]),
                           json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                           .encode("utf-8"), retain=False)
            n += 1
        os.remove(path)             # sent, or unreadable: either way done
    doc = _read_json(_path(metrics_dir, STATUS_OUT))
    if isinstance(doc, dict) and doc.get("digest") and sends(cfg, "status") and \
            doc["digest"] != st.get("status_sent"):
        client.publish(class_topic(cfg, "status"),
                       json.dumps(doc.get("document"), ensure_ascii=False,
                                  separators=(",", ":")).encode("utf-8"))
        st["status_sent"] = doc["digest"]
        n += 1
    bw = _read_json(_path(metrics_dir, BROKER_OUT))
    if isinstance(bw, dict) and now - int(bw.get("at", 0)) <= BROKER_FRESH:
        client.publish(class_topic(cfg, "broker"),
                       json.dumps(bw, separators=(",", ":")).encode("utf-8"))
        n += 1
    return n


def run(metrics_dir, cfg_dir, now=None, client_factory=Client, version="", audit=None,
        actions=None):
    """Send `alive`, the class files and what is waiting. Never raises;
    returns what happened:
    {"status": "unconfigured"|"backoff"|"ok"|"error", "sent": n}."""
    now = int(time.time() if now is None else now)
    cfg = load_config(cfg_dir)
    if not cfg:
        return {"status": "unconfigured", "sent": 0}
    if not os.path.exists(_path(metrics_dir, INFO_FILE)):
        try:
            write_info(metrics_dir, cfg)        # a hand-made configuration
        except (OSError, ConfigError):
            pass
    st = load_state(metrics_dir)
    if st.get("next_try", 0) > now:
        return {"status": "backoff", "sent": 0}
    secret = load_secret(cfg_dir)
    sent = 0
    done = None
    client = None
    try:
        if not secret:
            raise ConfigError("the secret file is missing or empty")
        scheme, host, _port = parse_url(cfg["url"])
        if scheme == "mqtt" and not (cfg.get("allow_plain")
                                     and is_private_host(host)):
            raise ConfigError("a plain mqtt:// target is not allowed here")
        client = client_factory(cfg, time.monotonic() + RUN_BUDGET)
        have = load_command(cfg_dir)
        if have:
            # RFC-0089: a persistent session -- what the hub sent while this
            # node was away waits in the broker and arrives right here
            client.connect(secret, persistent=True)
            msgs = client.receive([fleet_cmd.cmd_filter(cfg["node"])], COMMAND_WAIT)
            st["commands_answered"] = int(st.get("commands_answered", 0)) + \
                handle_commands(client, cfg, cfg_dir, have, msgs, now, version, audit,
                                actions, st) + \
                follow_pending(client, cfg, cfg_dir, now, actions, audit)
        else:
            client.connect(secret)
        # RFC-0085 stage 2: alive on every run -- a node with nothing
        # queued is exactly the node whose silence must be noticed.
        st["class_sent_total"] = int(st.get("class_sent_total", 0)) + \
            _publish_classes(client, cfg, metrics_dir, st, now, version,
                             have["accept"] if have else None,
                             have.get("tenants") if have else None)
        for e in metrics.queue_pending(metrics_dir):
            if not sends(cfg, "metrics"):
                done = e["q"]           # not offered: taken off the queue unsent
                continue
            for line in metrics.sample_lines(cfg["node"], e):
                client.publish(topic(cfg, line["m"]),
                               json.dumps(line, separators=(",", ":"))
                               .encode("utf-8"))
            done = e["q"]
            sent += 1
            if sent % ACK_EVERY == 0:
                metrics.queue_ack(metrics_dir, done)
        if have and getattr(client, "inbox", None):
            msgs, client.inbox = client.inbox, []
            st["commands_answered"] = int(st.get("commands_answered", 0)) + \
                handle_commands(client, cfg, cfg_dir, have, msgs, now, version, audit,
                                actions, st)
        client.close()
        client = None
    except SenderError as exc:
        if "budget" not in str(exc) or not sent:
            if done:
                metrics.queue_ack(metrics_dir, done)
            return dict(_fail(metrics_dir, st, now, exc, secret), sent=sent)
        # the budget ran out between entries: that is not a failure
    except Exception as exc:                # noqa: BLE001 -- must never raise
        if done:
            metrics.queue_ack(metrics_dir, done)
        return dict(_fail(metrics_dir, st, now, exc, secret), sent=sent)
    finally:
        if client is not None:
            client.close()
    if done:
        metrics.queue_ack(metrics_dir, done)
    st.update({"fails": 0, "kind": "", "err": "", "next_try": 0,
               "ok_at": now, "sent_total": int(st.get("sent_total", 0)) + sent})
    _save_state(metrics_dir, st)
    return {"status": "ok", "sent": sent}


def open_session(cfg_dir, client_factory=Client):
    """RFC-0089 §2.1: make the node's persistent session at the broker now.

    A broker keeps QoS 1 messages only for a session that exists; before
    the node's first persistent subscribe there is none, and what the hub
    sends in that gap is lost (measured on oaap-test, 05.12.). So `enable`
    connects once, subscribes and leaves -- whatever arrives in that short
    wait stays unacknowledged and comes again on the next run.
    Returns (ok, sentence)."""
    cfg = load_config(cfg_dir)
    secret = load_secret(cfg_dir)
    if not cfg or not secret:
        return False, "no sender configured"
    client = client_factory(cfg, time.monotonic() + RUN_BUDGET)
    try:
        client.connect(secret, persistent=True)
        client.subscribe_only([fleet_cmd.cmd_filter(cfg["node"])])
    except SenderError as exc:
        return False, _clean(str(exc), secret)
    finally:
        client.close()
    return True, "the broker keeps commands for this node from now on"


def test(cfg_dir):
    """Connect, publish nothing, say why or why not: (ok, sentence)."""
    cfg = load_config(cfg_dir)
    if not cfg:
        return False, "no sender configured"
    secret = load_secret(cfg_dir)
    if not secret:
        return False, "the secret file is missing or empty"
    client = Client(cfg, time.monotonic() + RUN_BUDGET)
    try:
        client.connect(secret)
    except SenderError as exc:
        return False, _clean(str(exc), secret)
    finally:
        client.close()
    return True, f"connected to {cfg['url']} as {cfg['user']}; nothing was published"
