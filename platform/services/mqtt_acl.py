"""Who may touch which MQTT topic -- the pure rules (RFC-0054 stage 2).

`/mqtt-auth/aclcheck` in app.py asks `decide()`. Nothing here reads a file
or a request: a key record, a topic, the access type and the metrics root
go in, a verdict and a sentence come out, so every rule can be tested
without Flask, Mosquitto or a clock.

Three kinds of key reach the broker:

  tenant    the RFC-0027 key of a principal of a tenant. Its tree is
            `oaap/<tenant-id>/...`, READ ONLY, and nothing else.
            A record without a `kind` is one of these. Until 0.1.360 it
            could also write there -- and so put a forged twin state,
            retained, onto the relay's topics (RFC-0127 F3, measured
            2026-11-24). Since RFC-0127 D11 only platform principals
            publish in a tenant's tree: the relay (identity's own check,
            not this module) and nobody else.
  node      one OAAP node (RFC-0052). May publish under
            `<root>/<node>/#`, and read one thing: its own commands
            (RFC-0089, `cmd_filter`), signed and expiring. A stolen node
            key reads nothing else, not even its own branch.
  operator  the operator's own people, tools and devices: a list of
            grants (a topic filter and read / write / readwrite) on trees
            OUTSIDE `oaap/`. Writing is allowed -- the broker is not a
            read-only mirror.

The metrics branch `<root>/#` is protected HERE, where the decision is
made, not where a key is issued: nobody but the matching node key writes
under the root, whatever grants another key carries. A value on that
branch is therefore always a value the node sent.

The bridged branch `oaap-via/#` (RFC-0085 amendment A1) is protected the
same way, only harder: NO key writes there, not even a node key. On a hub,
a bridge to an entry remaps the entry's `oaap-node/<n>/...` to
`oaap-via/<entry>/<n>/...`, and Mosquitto delivers what a bridge brings in
without asking this module (measured 2026-11-12, RFC-0085 section 14). The
bridge is therefore the only writer there, and the topic itself says
through which entry a value came. Reading it is an ordinary grant.
"""
import re

ACC_READ, ACC_WRITE, ACC_SUBSCRIBE, ACC_UNSUBSCRIBE = 1, 2, 4, 8
# Mosquitto's own numbers, passed on by the go-auth plugin: a delivery to
# a subscriber is a READ, a subscription is a SUBSCRIBE, a publish a
# WRITE. Anything else is not a question this module can answer, and the
# answer to an unknown question is no.
_READS = (ACC_READ, ACC_SUBSCRIBE, ACC_UNSUBSCRIBE)

BROKER_KINDS = ("node", "operator")
DEFAULT_ROOT = "oaap-node"
# What a hub's bridge writes for an entry (RFC-0085 A1). Fixed, not
# configurable: the hub's bridge configuration and the fleet service read
# the same constant.
VIA_ROOT = "oaap-via"
# The fleet's own infrastructure tree (RFC-0085 §3): bridge state on an
# entry, later the hub's commands. Fixed like VIA_ROOT.
FLEET_ROOT = "oaap-fleet"
# The platform's watching principal (RFC-0085 stage 2): reads, never writes.
WATCH_USER = "oaap.watch"
# The hub's commanding principal (RFC-0089 stage 1): publishes commands into
# the control tree and does nothing else -- no read, no other topic.
COMMAND_USER = "oaap.command"
_COMMAND_TOPIC = re.compile(r"^oaap-fleet/control/[a-z0-9][a-z0-9-]{0,38}[a-z0-9]/cmd/"
                            r"[a-z0-9][a-z0-9-]{0,38}[a-z0-9]/c-\d{8}-[0-9a-f]{8}$")
ACCESS = ("read", "write", "readwrite")
MAX_GRANTS = 50
MAX_FILTER = 200

NODE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$")
_LEVEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,39}$")


def need(acc):
    """'read', 'write' or None for the access type the plugin sent."""
    try:
        acc = int(acc)
    except (TypeError, ValueError):
        return None
    if acc == ACC_WRITE:
        return "write"
    if acc in _READS:
        return "read"
    return None


def valid_root(root):
    if not isinstance(root, str) or not root or len(root) > 64:
        return False
    if root.startswith("/") or root.endswith("/"):
        return False
    if root.split("/")[0] == VIA_ROOT:
        return False          # the bridged branch is nobody's root (A1)
    return all(_LEVEL_RE.match(level) for level in root.split("/"))


def valid_filter(f):
    """An MQTT topic filter: `+` and `#` only as whole levels, `#` only
    last, no empty level, no NUL."""
    if not isinstance(f, str) or not f or len(f) > MAX_FILTER or "\x00" in f:
        return False
    levels = f.split("/")
    for i, level in enumerate(levels):
        if level == "":
            return False
        if level == "#":
            if i != len(levels) - 1:
                return False
        elif "#" in level or ("+" in level and level != "+"):
            return False
    return True


def overlaps(a, b):
    """Could ONE topic match both filters?"""
    la, lb = a.split("/"), b.split("/")
    i = 0
    while True:
        if i >= len(la) and i >= len(lb):
            return True
        if i < len(la) and la[i] == "#":
            return True
        if i < len(lb) and lb[i] == "#":
            return True
        if i >= len(la) or i >= len(lb):
            return False
        if la[i] != "+" and lb[i] != "+" and la[i] != lb[i]:
            return False
        i += 1


def covers(grant, requested):
    """Is EVERY topic the `requested` filter can match also matched by
    `grant`? (A publish topic is a filter without wildcards.) A request
    that is wider than the grant -- `#` against `a/#`, `+` against a
    literal -- is not covered."""
    lg, lr = grant.split("/"), requested.split("/")
    i = 0
    while True:
        if i < len(lg) and lg[i] == "#":
            return True
        if i >= len(lr):
            return i >= len(lg)
        if i >= len(lg):
            return False
        if lr[i] == "#":
            return False
        if lg[i] == "+":
            i += 1
            continue
        if lr[i] != lg[i]:
            return False
        i += 1


def parse_grants(raw, root=None):
    """Validate the grants of an operator key. Returns the clean list;
    raises ValueError with a sentence an operator can act on.

    `root` is the metrics root. A grant that WRITES where only the node
    itself may (`decide` ignores it for everybody else) is refused here,
    so that a key never says something the broker will not do."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("an operator key needs at least one grant")
    if len(raw) > MAX_GRANTS:
        raise ValueError(f"at most {MAX_GRANTS} grants per key")
    out = []
    for g in raw:
        if not isinstance(g, dict):
            raise ValueError("a grant is a filter and an access")
        f, a = g.get("filter"), g.get("access")
        if a not in ACCESS:
            raise ValueError(f"access must be one of {', '.join(ACCESS)}: "
                             f"{a!r}")
        if not valid_filter(f):
            raise ValueError(f"not a valid MQTT topic filter: {f!r}")
        first = f.split("/")[0]
        if first.startswith("$"):
            raise ValueError("the broker's own '$' topics cannot be granted")
        if first in ("#", "+", "oaap"):
            # `#` and `+` as the first level reach every tree, including
            # the tenants'; `oaap/` IS the tenants' tree.
            raise ValueError(
                f"{f!r} reaches the tenant trees ('oaap/...'). Operator "
                "grants live outside them: start with a name of your own, "
                "e.g. 'home/#'")
        if a in ("write", "readwrite") and overlaps(f"{VIA_ROOT}/#", f):
            raise ValueError(
                f"{f!r} reaches the bridged branch '{VIA_ROOT}/...', which "
                "only a hub's bridge writes. Grant 'read' there, or choose "
                "another tree")
        if root and a in ("write", "readwrite") and overlaps(f"{root}/#", f):
            raise ValueError(
                f"{f!r} reaches the metrics branch '{root}/...', which only "
                "the node itself may write. Grant 'read' there, or choose "
                "another tree")
        out.append({"filter": f, "access": a})
    return out


def watch_allows(topic, acc, root):
    """(allowed, reason) for the platform principal `oaap.watch`.

    It is the broker side of the fleet: the hub's fleet service reads every
    node's branch, the bridged branch and the fleet tree; a broker node's
    minutely job reads the broker's own counters under `$SYS/broker/`
    (which no key may read -- measured 2026-11-12: go-auth asks about
    `$SYS` too). It READS, and that is all: nothing it could write would
    be true by having been written by it."""
    if need(acc) != "read":
        return False, "the watch principal only reads"
    if not isinstance(topic, str) or not topic:
        return False, "not a topic"
    for f in ("$SYS/broker/#", f"{root}/#", f"{VIA_ROOT}/#", f"{FLEET_ROOT}/#"):
        if covers(f, topic):
            return True, ""
    return False, "outside what the watch principal reads"


def command_allows(topic, acc):
    """(allowed, reason) for `oaap.command`: one literal command topic,
    publish only. What it may SAY there is the node's business (signature,
    accepted verbs -- fleet_cmd.judge)."""
    if need(acc) != "write":
        return False, "the command principal only publishes"
    if not isinstance(topic, str) or not _COMMAND_TOPIC.match(topic):
        return False, "only oaap-fleet/control/<entry>/cmd/<node>/<id>"
    return True, ""


def cmd_filter(node):
    """What a node key may subscribe and read: its own commands through any
    entry (RFC-0089 §2.1) -- signed and expiring, so reading them gives a
    stolen key nothing it could use."""
    return f"{FLEET_ROOT}/control/+/cmd/{node}/#"


def decide(rec, topic, acc, root, tenant_allowed):
    """(allowed, reason) for one key record, one topic, one access.

    `tenant_allowed(topic, tenant)` is the pre-existing rule for a tenant
    key (the `oaap/<tenant-id>/` prefix), passed in so that nothing about
    it changes.
    """
    what = need(acc)
    if what is None:
        return False, "unknown access type"
    if not isinstance(topic, str) or not topic or topic.startswith("$"):
        return False, "not a topic this key may use"
    kind = rec.get("kind") or "tenant"
    if what == "write" and overlaps(f"{VIA_ROOT}/#", topic):
        # The bridged branch: only a hub's bridge writes there, and a
        # bridge is never asked (RFC-0085 A1).
        return False, ("the bridged branch is written by a hub's bridge "
                       "only, never by a key")
    if what == "write" and overlaps(f"{root}/#", topic):
        # The metrics branch: only the node itself writes there.
        if kind != "node":
            return False, ("the metrics branch is written by the node "
                           "itself, nobody else")
    if kind == "node":
        node = rec.get("node") or ""
        if not NODE_RE.match(node):
            return False, "a node key without a valid node name"
        if what == "write" and covers(f"{root}/{node}/#", topic):
            return True, ""
        if what == "read" and covers(cmd_filter(node), topic):
            return True, ""             # RFC-0089: its own commands
        return False, ("a node key may only publish under "
                       f"{root}/{node}/ and read its commands")
    if kind == "operator":
        for g in rec.get("grants") or []:
            if g.get("access") in ("readwrite", what) and \
                    isinstance(g.get("filter"), str) and \
                    covers(g["filter"], topic):
                return True, ""
        return False, "no grant of this key covers that topic"
    if not tenant_allowed(topic, rec.get("tenant", "")):
        return False, "topic outside this principal's tenant"
    if what == "write":
        # RFC-0127 D11: the tenant's tree is written by the platform only
        # (the relay, its own principal). A tenant key reads it.
        return False, ("only the platform publishes in a tenant's tree "
                       "(RFC-0127 D11); a tenant key reads it")
    return True, ""
