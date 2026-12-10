"""OAAP built-in minimal identity provider (oaap.core.identity, skeleton).

Local user store on disk, username + password, session cookie. The
gateway calls /verify on every request (forward auth); /auth/* is the
only identity surface exposed through the gateway. /internal/* is
reachable only on the internal container network.

Spec oaap.core.identity 2.3: /verify evaluates the current user store
on every call — sessions carry only the username, never roles — so
role changes and deactivation act on the user's next request.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import sys
import secrets
import tempfile
import time
import uuid
from datetime import timedelta
import urllib.error
import urllib.request
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from datetime import datetime, timezone

from flask import (Flask, g, make_response, redirect, render_template_string,
                   request, session)
from flask.sessions import SecureCookieSessionInterface
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

# Which tenant a host names and what its face is (RFC-0042 T2/T3), and
# what a tenant's own identity provider may do (RFC-0041).
# The SAME file the portal has -- see docker-compose.yml. The login page
# is the first page a club member ever sees, and it has to reach the
# same answer as the portal behind it; two readings of one hostname is
# how a login page ends up wearing one club's colours in front of
# another club's portal.
# place.py sits BESIDE this file in the image (the build context is
# services/, see docker-compose.yml) and one level up in the
# repository, where a test runs app.py straight from the tree. Both
# are true at once only if we say so.
_SIBLING = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.isfile(os.path.join(_SIBLING, "place.py")):
    sys.path.insert(0, _SIBLING)
import place  # noqa: E402
import idp  # noqa: E402
# Who may touch which MQTT topic (RFC-0054 stage 2): the pure rules
# behind /mqtt-auth/aclcheck. In services/ beside place.py and idp.py (the
# image is built from there), so a test can reach them without Flask.
import mqtt_acl  # noqa: E402
# Business authorization (RFC-0045): the pure half, beside idp.py.
import authorization as authz  # noqa: E402
import assertion  # noqa: E402
# RFC-0073 procedure I: checking an act token (RS256 against the realm's keys).
import act  # noqa: E402
# RFC-0135: gates -- the field list, the templates and the ping, shared
# with appctl (and copied into the `vorgaenge` app, which checks deliveries).
import gates  # noqa: E402
# RFC-0147: a gate's OpenAPI from its field list (shared with the portal)
import gate_openapi  # noqa: E402
# RFC-0136: coupling tickets -- the ticket form and the states, shared with
# appctl and the portal.
import coupling  # noqa: E402
import app_apis  # noqa: E402 -- RFC-0147 §11, an app's own API
# RFC-0142 stage 2: a phone paired to a person -- codes, device sessions,
# the device key and the passkey (pure; this file keeps the store).
import devices  # noqa: E402
import mobile_actions  # noqa: E402
import notify  # noqa: E402
import webpush  # noqa: E402

# The mount inside the container. Overridable only so that a test can
# drive this service without inventing a /data on the developer's
# machine -- the variable is never set in production, and appctl reads
# its own data directory the same way.
DATA_DIR = os.environ.get("OAAP_IDENTITY_DATA_DIR", "/data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
STATE_FILE = os.path.join(DATA_DIR, "state.json")

# Standard roles a user account may hold (RFC-0002 + RFC-0008; `public`
# is a route marker, not a role). server_admin is platform authority
# (users, groups, edge/external routing, backup, visibility bypass) and
# is never forwarded to apps as something app-specific — see RFC-0008.
# admin is unchanged: an app-facing role only, carrying no platform
# authority by itself. tenant_admin (oaap.core.tenant 2.3) is the half
# RFC-0008 left open: platform authority INSIDE ONE TENANT -- the
# tenant of the holder's own record, never one named in a request.
# support (RFC-0039) is the read-only counterpart to server_admin: the
# service provider who looks after this node and reads its node-wide
# status surfaces, changing nothing.
ASSIGNABLE_ROLES = ("server_admin", "tenant_admin", "support", "admin",
                    "keyuser", "user", "guest", "partner")
# Roles whose authority reaches past a tenant. server_admin administers
# the node; support reads the health page, which lists every instance on
# the machine. A tenant_admin may grant neither -- otherwise the role is
# a two-step path out of its own tenant (oaap.core.tenant 2.3 rule 1).
#
# RFC-0039: `partner` used to stand here, carrying that node-wide read
# while RFC-0002 published it as "external partner organization" -- an
# app-facing classification. One word, two meanings, and the unsafe one
# was the one nobody wrote down. The privilege moved out to `support`;
# `partner` stayed and now means only what RFC-0002 always said, which
# is why a tenant_admin may hand it out like any other app-facing role.
NODE_WIDE_ROLES = frozenset({"server_admin", "support"})
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,39}$")

# RFC-0046 §6 (identity 0.6): a person's lifetime on this node.
#
# `must_change_password`: an initial password that somebody else typed
# (an administrator, a handout) is a password somebody else knows. While
# the flag stands, a SESSION reaches the password page and nothing else.
# `deactivate_at` / `delete_at`: two optional dates, acted on by a
# worker (RFC-0046 §5), never by a request. `schedule_reason` says why
# the dates exist ("cohort kurs-2026-10") so that the page a person
# lands on can name it.
SCHEDULE_REASON_MAX = 80
PASSWORD_MIN = 8

# RFC-0040: the person behind the name.
#
# THE IDENTITY. Every user record carries a UUID that is assigned once,
# never changed and never reused -- not even after deactivation. It is
# what an app anchors on; `username` goes back to being what it always
# was, a name. UUID rather than the short hex RFC-0026 gave instances,
# because this identifier will be mapped one-to-one onto a foreign
# provider's subject claim (RFC-0040 §6) and it leaves the node.
#
# THE ADDRESS. `email` plus `email_verified`. The platform sends no
# mail in this version, so the flag is set only by an administrator
# asserting it or, later, by the verification flow a foreign identity
# provider brings. Setting a DIFFERENT address clears the flag -- an
# address that changed is an address nobody proved.
#
# Deliberately loose validation: one '@', something on either side of
# it, no spaces, no control characters, 254 characters at most. The
# platform is not the arbiter of address syntax (RFC 5322 allows more
# than anyone wants to implement), and the flag, not the regex, is what
# says whether an address is real.
EMAIL_MAX = 254
EMAIL_RE = re.compile(r"^[^\s@,;<>\"]+@[^\s@,;<>\".]+(\.[^\s@,;<>\".]+)+$")
DISPLAY_NAME_MAX = 80
# Free-form visibility tags (RFC-0007) — no registry, a group exists
# the moment any user carries it. Kept short and simple like usernames.
GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")

# API keys (RFC-0027). A key is the second way to answer the one
# question /verify asks -- WHICH PRINCIPAL IS THIS -- and nothing after
# that answer knows the difference: roles, visibility groups, tenant and
# the identity headers are the same code for a cookie and for a key.
#
# Presented as `Authorization: Bearer oaapk_<id>_<secret>`. The id
# travels in clear so the audit log and the portal can name a key
# without ever holding its secret; only a hash of the secret is stored.
KEYS_FILE = os.path.join(DATA_DIR, "api-keys.json")
KEY_PREFIX = "oaapk_"   # what makes a bearer OURS (I-44)
KEY_TOKEN_RE = re.compile(r"^oaapk_([0-9a-f]{8})_([A-Za-z0-9_-]{22,})$")
# What werkzeug's generate_password_hash writes (scrypt or pbkdf2) -- the only
# form a hash made elsewhere may have (issue_key with secret_hash).
KEY_HASH_RE = re.compile(r"^(scrypt:\d+:\d+:\d+|pbkdf2:sha256:\d+)\$[A-Za-z0-9./+=_-]{4,64}\$[0-9a-f]{32,256}$")
KEY_DEFAULT_DAYS, KEY_MAX_DAYS = 90, 365
# RFC-0027 D2: no key ever carries platform authority. A leaked
# server_admin key is the whole node, and unlike a password it lives in
# a config file, a CI variable, a screenshot. Enforced twice -- refused
# at issue, and filtered again at use, because a role can be added to a
# principal after its key was written.
KEY_FORBIDDEN_ROLES = frozenset({"server_admin"})
# RFC-0054: two kinds of key that belong to the OPERATOR, not to a tenant
# and not to a person -- a node key and an operator key. They exist for
# the MQTT broker and for nothing else: `_by_key` refuses them on every
# HTTP path (no principal, no roles, no session), `/mqtt-auth/getuser`
# is the only door that accepts them.
BROKER_KINDS = mqtt_acl.BROKER_KINDS
# The root of the metrics branch (RFC-0052 2): nobody but the matching
# node key writes under it. A setting of the node that carries the
# broker; an invalid value falls back to the default rather than to
# "no protection".
METRICS_ROOT = (os.environ.get("OAAP_METRICS_ROOT") or "").strip()
if not mqtt_acl.valid_root(METRICS_ROOT):
    METRICS_ROOT = mqtt_acl.DEFAULT_ROOT
# RFC-0028: a terminal session. A browser cannot put an Authorization
# header on an ordinary navigation, so a kiosk cannot present a key the
# way a script does -- it needs a cookie. Enrolment exchanges the key
# for one, ONCE, and the session keeps naming the key: every request
# re-checks it, so `oaap key revoke` kills the terminal within seconds
# and deactivating the principal does the same. The cookie is the
# carrier; the key remains the credential.
TERMINAL_SESSION_DAYS = 365

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]
app.permanent_session_lifetime = timedelta(days=TERMINAL_SESSION_DAYS)
app.config.update(
    SESSION_COOKIE_NAME="oaap_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

EXTERNAL_HOST_FILE = "/platform-apps/external.json"
# Accounts and tenants of this node (oaap.core.tenant 0.1). Identity
# READS this file and never writes it — appctl on the host owns it. The
# mount is read-only, which makes that structural rather than a promise.
TENANTS_FILE = "/platform-apps/tenants.json"


def default_tenant_id():
    """The default tenant's UUID, or '' when the node has none yet.

    Empty is a normal state, not an error: identity may start before
    the host-side migration has run. Everything here then reads the
    absent tenant as the default one (spec 2.2), which is exactly what
    a single-tenant node means anyway.
    """
    try:
        with open(TENANTS_FILE, encoding="utf-8") as f:
            tenants = (json.load(f) or {}).get("tenants") or {}
    except (OSError, ValueError):
        return ""
    for tid, t in sorted(tenants.items()):
        if t.get("label") == "default":
            return tid
    return ""


def known_tenants():
    try:
        with open(TENANTS_FILE, encoding="utf-8") as f:
            return (json.load(f) or {}).get("tenants") or {}
    except (OSError, ValueError):
        return {}


# RFC-0059: instances in maintenance. Written by the platform's own commands
# synchronously; read here on every request, so switching it on holds at once.
MODES_FILE = os.environ.get("OAAP_MODES_FILE", "/platform-apps/instance-modes.json")
MAINTENANCE_DEFAULT = ("Diese Anwendung wird gerade gewartet. "
                       "Wir sind in Kürze wieder da.")


def maintenance_of(instance):
    """{'message', 'tenant'} when this instance is in maintenance, else None.
    An unreadable file means "not in maintenance" -- the platform command
    that wrote it is the authority, and a missing file is the normal case."""
    if not instance:
        return None
    try:
        with open(MODES_FILE, encoding="utf-8") as f:
            rec = ((json.load(f) or {}).get("instances") or {}).get(instance)
    except (OSError, ValueError):
        return None
    if not rec or not rec.get("maintenance"):
        return None
    return {"message": rec["maintenance"].get("message") or "",
            "tenant": rec.get("tenant") or ""}


def may_pass_maintenance(user, maint):
    """Only an administrator: the server administrator, or the tenant
    administrator of the tenant the instance belongs to (RFC-0059 D3)."""
    if not user:
        return False
    roles = set(user.get("roles") or [])
    if "server_admin" in roles:
        return True
    if "tenant_admin" in roles:
        want = resolve_tenant(maint.get("tenant"))
        mine = resolve_tenant(user.get("tenant"))
        return want is not None and want == mine
    return False


def maintenance_response(maint):
    """503 with Retry-After: the page, or JSON for a machine caller. The
    sentence is the operator's own text, escaped; the page is the
    platform's, never the app's."""
    from markupsafe import escape
    message = maint.get("message") or MAINTENANCE_DEFAULT
    accept = request.headers.get("Accept", "")
    headers = {"Retry-After": "300", "Cache-Control": "no-store"}
    if "application/json" in accept and "text/html" not in accept:
        return (json.dumps({"error": "maintenance", "message": message}), 503,
                {**headers, "Content-Type": "application/json"})
    body = ("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Wartung</title><style>body{font-family:system-ui,sans-serif;"
            "display:grid;place-items:center;min-height:100vh;margin:0;"
            "background:#f4f5f7;color:#1c2330}main{max-width:32rem;padding:2rem;"
            "text-align:center}h1{font-size:1.4rem}a{color:#555;font-size:.85rem}"
            "</style></head><body><main><h1>Wartungsarbeiten</h1><p>"
            + str(escape(message)) + "</p><p><a href=\"/auth/login\">"
            "Administrator? Anmelden</a></p></main></body></html>")
    return body, 503, {**headers, "Content-Type": "text/html; charset=utf-8"}


def resolve_tenant(ref):
    """Spec 2.5, and the difference between the two rules is the whole
    safety argument: ABSENT means the default tenant (that is how every
    record written before tenants existed reads), UNKNOWN means None --
    refused, never healed onto the default one. Mapping an unknown
    tenant onto `default` would move a customer's user into the
    OPERATOR's tenant, which is a data leak wearing the clothes of
    robustness.
    """
    ref = (ref or "").strip()
    if not ref:
        return default_tenant_id() or ""
    return ref if ref in known_tenants() else None


def single_tenant():
    """While true, nothing about tenants may be visible anywhere."""
    return len(known_tenants()) <= 1


AUDIT_LOG = "/audit/tenant-log.jsonl"


def audit(action, tenant, subject, result="ok", who="?", role="-", detail=""):
    """One line in the tenant audit log (oaap.core.tenant 1.7).

    Identity writes here because user administration is the one state
    change that never passes through the host -- appctl writes
    everything else into the same file. Both only ever APPEND single
    short lines, and nothing rewrites the file, which is what makes two
    writers safe. A failure to write must not fail the operation: the
    log is a record, not a lock. It is reported instead.
    """
    import datetime
    entry = {"when": datetime.datetime.now(datetime.timezone.utc)
                              .isoformat(timespec="seconds"),
             "who": who or "?", "role": role or "-", "action": action,
             "tenant": tenant or "", "tenant_label": _label_of(tenant),
             "subject": subject, "result": result}
    if detail:
        entry["detail"] = detail
    try:
        os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        print(f"WARNING: could not write the tenant audit log: {e}", flush=True)


def _label_of(tid):
    return (known_tenants().get(tid or "") or {}).get("label", "")


def authority(actor_name):
    """What an actor may do, and where (spec 2.3).

    Returns (role, tenant, error). `role` is "server_admin" (everything,
    RFC-0022 D5), "tenant_admin" (their own tenant and nothing else) or
    "" (nothing). The tenant comes from the ACTOR'S OWN RECORD -- a
    tenant that arrives in a request is a tenant the caller chose, and a
    caller who chooses their own tenant has no boundary.
    """
    u = find_user(load_users(), actor_name or "")
    if not u or not u.get("active", True):
        return "", "", "Der handelnde Benutzer ist unbekannt oder inaktiv."
    roles = set(u.get("roles") or [])
    if "server_admin" in roles:
        return "server_admin", resolve_tenant(u.get("tenant")) or "", ""
    if "tenant_admin" not in roles:
        return "", "", "Benutzerverwaltung erfordert server_admin oder tenant_admin."
    own = resolve_tenant(u.get("tenant"))
    if own is None:
        return ("tenant_admin", "",
                "Dein Konto nennt einen Mandanten, den dieser Knoten nicht hat.")
    return "tenant_admin", own, ""


def may_see(role, actor_tenant, u):
    """Whether an actor may see/act on one user record.

    A tenant_admin sees their own tenant only. Everyone else who got
    this far is a server_admin, who sees everything (D5) -- and whose
    every action lands in the customer's own audit log, which is the
    counterweight.
    """
    if role != "tenant_admin":
        return True
    return (resolve_tenant(u.get("tenant")) or "") == actor_tenant


def _external_host():
    try:
        with open(EXTERNAL_HOST_FILE, encoding="utf-8") as f:
            return json.load(f).get("host", "").lower()
    except (OSError, ValueError):
        return ""


class DomainAwareSessionInterface(SecureCookieSessionInterface):
    """Widen the session cookie to the registered external hostname.

    Externally the apps live on <instance>.<host> (RFC-0005 level 3);
    a host-only cookie set on the portal apex would never reach them.
    On LAN requests (IP + ports share one host) the default host-only
    behavior remains.
    """

    def get_cookie_domain(self, app):
        # RFC-0115: a tenant's own domain gets a cookie of its own, never
        # shared with the node's names (place.cookie_scope, D4)
        try:
            scope = place.cookie_scope(request.host, _external_host(), known_tenants())
        except Exception:        # noqa: BLE001 -- a login must survive a bad store
            scope = ""
        if scope:
            return scope
        return super().get_cookie_domain(app)


app.session_interface = DomainAwareSessionInterface()


def _load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def _save(path, data):
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# THE WRITE LOCK ON THE USER FILE (RFC-0040 §4, D6)
#
# Every change to a user goes read -> modify -> write-whole-file. Two of
# those at the same time lose one of the changes, and lose it silently:
# the second writer's file is complete and valid, it simply does not
# contain what the first one did.
#
# Today that is nearly unreachable -- an administrator creates accounts
# one at a time through the portal. It stops being unreachable the
# moment records are created by INCOMING TRAFFIC, which is exactly what
# a foreign identity provider brings (RFC-0040 §6) and what
# self-registration needs. RFC-0040 fixes it now rather than in the RFC
# that needs it, because by then the bug is live.
#
# The service already knew how: _braked_note() takes an exclusive flock
# for precisely this reason. It was simply never applied to the file
# that matters most.
#
# THE LOCK MUST SPAN THE READ. A lock around the write alone fixes
# nothing -- the stale copy was read before it was taken. So the unit is
# `with users_rw() as users:`, which holds the lock across load, change
# and save. Reads (verify, whoami, authority) stay lock-free: _save()
# swaps the file in with os.replace(), so a reader sees the old file or
# the new one, never half of either.
USERS_LOCK_FILE = os.path.join(DATA_DIR, "users.lock")


@contextlib.contextmanager
def _users_lock():
    """Exclusive lock for a read-modify-write of the user file.

    A lock FILE of its own, never users.json itself: _save() replaces
    that file, so a lock held on it would be a lock on an inode nobody
    writes to any more.

    On a platform without fcntl (a developer's Windows machine running
    the tests) this is a no-op -- said out loud rather than hidden,
    because the guarantee it makes is then absent. The service itself
    only ever runs in a Linux container.
    """
    try:
        import fcntl
    except ImportError:
        yield
        return
    fd = os.open(USERS_LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def users_rw():
    """The user store, open for change: lock, load, hand over.

    The caller mutates the list and calls save_users() on it INSIDE the
    block -- or returns without saving, which is a legitimate outcome
    (a validation error changes nothing). Either way the lock is held
    from before the read until after the write.
    """
    with _users_lock():
        yield load_users()


def save_users(users):
    """Write the user store back. Only ever called inside users_rw().

    Assigns an `id` to any record that lacks one, so a creation path
    that forgets cannot produce a record without an identity. That has
    happened four times in this codebase with other identifiers: a path
    was rebuilt and one writer stayed on the old one. Here the missing
    field would not be an error anybody sees -- it would be an app
    anchoring its permissions on an empty string.

    Takes no lock of its own: flock is per file descriptor, so opening
    the lock file a second time in the same process would wait for a
    lock this process already holds. The lock belongs to users_rw().
    """
    for u in users:
        if not u.get("id"):
            u["id"] = new_user_id()
    _save(USERS_FILE, users)


def new_user_id():
    """A fresh user identity (RFC-0040 D1): a UUID, never reused."""
    return str(uuid.uuid4())


def load_users():
    users = _load(USERS_FILE, [])
    for u in users:
        u.setdefault("display_name", "")
        u.setdefault("active", True)
        # RFC-0040 §3.1: the identity, as opposed to the name. Read as
        # "" when absent so that no reader crashes on a hand-edited
        # file; _backfill_user_ids() below makes absent a state that
        # does not survive a restart, and save_users() one that does
        # not survive a write.
        u.setdefault("id", "")
        # RFC-0040 §3.2: the address, and whether anybody proved it.
        u.setdefault("email", "")
        u.setdefault("email_verified", False)
        # Sessions are stateless (signed cookie, no server-side store) —
        # logout alone cannot invalidate a copy of the cookie held
        # elsewhere (another tab/window, browser history). This counter,
        # bumped on logout, is what actually revokes it (see verify()).
        u.setdefault("session_epoch", 0)
        # RFC-0007: free-form visibility group tags.
        u.setdefault("groups", [])
        # RFC-0027 D1 (Joerg, 2026-09-02): machine principals are
        # users with a kind, not a parallel species -- so tenant,
        # roles, visibility groups, deactivation and audit all apply
        # without a second implementation, and the tenant check stays
        # in ONE place. A machine has no password and cannot use the
        # login form; it authenticates by key only.
        u.setdefault("kind", "human")
        # oaap.core.tenant 1.1: which tenant this user belongs to.
        # Empty means the default tenant — that is the reading rule for
        # every record written before tenants existed, and it is why
        # this migration cannot break a running node.
        u.setdefault("tenant", "")
        # RFC-0046 §6.2/§6.3. Absent reads as "no": every record written
        # before 0.6 keeps signing in exactly as it did.
        u.setdefault("must_change_password", False)
        u.setdefault("deactivate_at", "")
        u.setdefault("delete_at", "")
        u.setdefault("schedule_reason", "")
    return users


def _migrate_tenant_once():
    """oaap.core.tenant 1.5 step 2: every existing user joins the
    default tenant.

    Strictly speaking this changes no behaviour — an absent tenant
    already READS as the default one (spec 2.2). It is done anyway so
    that the stored data says what is true, and so `oaap tenant check`
    can tell "belongs to the default tenant" apart from "was never
    asked". Nothing is displayed: on a one-tenant node the user must
    not learn that tenants exist.

    Skipped without a flag while the tenant store is missing — identity
    can start before the host migration ran, and the next start does
    it. Never guesses an id.
    """
    state = _load(STATE_FILE, {})
    if state.get("tenant_migrated"):
        return
    tid = default_tenant_id()
    if not tid:
        return
    with users_rw() as users:
        changed = False
        for u in users:
            if not u.get("tenant"):
                u["tenant"] = tid
                changed = True
        if changed:
            save_users(users)
    state["tenant_migrated"] = True
    _save(STATE_FILE, state)


def _migrate_server_admin_once():
    """RFC-0008, one-time upgrade step: every existing `admin` holder
    also becomes `server_admin`, so nobody presently trusted with the
    server loses access when the two roles split apart. Runs once per
    installation (STATE_FILE flag), not on every load — after this,
    the two roles are granted independently.
    """
    state = _load(STATE_FILE, {})
    if state.get("server_admin_migrated"):
        return
    with users_rw() as users:
        changed = False
        for u in users:
            if "admin" in u["roles"] and "server_admin" not in u["roles"]:
                u["roles"] = sorted(set(u["roles"]) | {"server_admin"})
                changed = True
        if changed:
            save_users(users)
            print(f"RFC-0008 migration: granted server_admin to "
                  f"{sum(1 for u in users if 'server_admin' in u['roles'])} existing admin(s)",
                  flush=True)
    state["server_admin_migrated"] = True
    _save(STATE_FILE, state)


def _migrate_support_once():
    """RFC-0039, one-time upgrade step: every existing `partner` holder
    also becomes `support`, so nobody who looks after this node loses
    the health page when the node-wide half of `partner` moves out.

    The same shape as the RFC-0008 migration above, and for the same
    reason: today's `partner` holders ARE service providers -- that is
    the only meaning the role was usable for, because it was the only
    one the platform enforced. So this preserves exactly the access
    they have and grants nobody anything new.

    `partner` is deliberately NOT removed. Taking a role away is the
    riskier direction (an app route may require it), and the platform
    cannot tell a service provider from a genuine external company --
    guessing would either strip a real partner or leave a technician
    mislabelled. Sorting that out is an operator task, named in the
    release note.
    """
    state = _load(STATE_FILE, {})
    if state.get("support_migrated"):
        return
    with users_rw() as users:
        changed = False
        for u in users:
            if "partner" in u["roles"] and "support" not in u["roles"]:
                u["roles"] = sorted(set(u["roles"]) | {"support"})
                changed = True
        if changed:
            save_users(users)
            print(f"RFC-0039 migration: granted support to "
                  f"{sum(1 for u in users if 'support' in u['roles'])} existing "
                  f"partner(s) -- review who should keep 'partner'",
                  flush=True)
    state["support_migrated"] = True
    _save(STATE_FILE, state)


def _backfill_user_ids():
    """RFC-0040 §7: every existing user receives an `id` on the first
    start after the update, written once.

    DELIBERATELY WITHOUT A STATE FLAG, unlike the three migrations
    above. Those change what a record MEANS (a role granted, a tenant
    joined), so repeating them would undo an operator's cleanup -- the
    flag is what makes them safe. Filling in a missing identity changes
    no meaning and is idempotent: a record that has one is left alone.

    Without the flag this also heals the cases a flag would miss -- a
    users.json restored from a backup older than the update, a file
    edited by hand on the machine, a creation path nobody thought of.
    Together with save_users() it means a user record without an
    identity survives neither a write nor a restart.
    """
    with users_rw() as users:
        missing = [u for u in users if not u.get("id")]
        if not missing:
            return
        save_users(users)
        print(f"RFC-0040: assigned a stable id to {len(missing)} existing "
              f"user record(s)", flush=True)


_migrate_server_admin_once()
_migrate_support_once()
_migrate_tenant_once()
_backfill_user_ids()


def find_user(users, username):
    return next((u for u in users if u["username"] == username), None)


def _flat_username():
    """The one person of the session form before RFC-0137 -- a terminal's
    form to this day (D7)."""
    user = session.get("user")
    if isinstance(user, dict):  # session format before user management
        return user.get("username")
    return user


# RFC-0137: one sign-in per tenant in one browser. Every tenant under the
# node's names shares the one cookie (place.cookie_scope), so a single
# person in it meant that signing in to tenant B's chat signed the browser
# out of tenant A's. The session now holds
#   session["accounts"] = {<tenant id>: {"user", "epoch", "at",
#                                        "idp"?, "idp_out"?}}
#   session["last"]     = <tenant id of the newest sign-in>
# and every request picks exactly ONE of them (_pick) -- by the tenant of
# the instance or place it is about, never by anything the browser says.
ACCOUNTS_MAX = 8                     # D5; ~150 bytes each, the cookie holds 4 KB
SITE_TENANT_HEADER = "X-OAAP-Site-Tenant"   # set by the gateway on an instance's /auth/*


def _accounts():
    """The sign-ins of this browser, {tenant id: entry}; {} for none and
    for a terminal (D7: a terminal keeps exactly one person, the old form).

    The form before RFC-0137 (one person at the top level) is read as a
    list of one and rewritten in the new form, so nobody is signed out by
    the update."""
    if session.get("terminal_key"):
        return {}
    acc = session.get("accounts")
    if isinstance(acc, dict):
        return acc
    name = _flat_username()
    if not name:
        return {}
    u = find_user(load_users(), name)
    tid = resolve_tenant(u.get("tenant")) if u else None
    entry = {"user": name, "epoch": session.get("epoch", 0), "at": _signin_at()}
    for k in ("idp", "idp_out"):
        if session.get(k):
            entry[k] = session[k]
    for k in ("user", "epoch", "idp", "idp_out"):
        session.pop(k, None)
    if tid is None:
        return {}
    session["accounts"] = {tid: entry}
    session["last"] = tid
    return session["accounts"]


def _context_tenant():
    """(tenant id or None, known) -- which tenant this request is about.

    /verify: the instance's tenant, written by the generated gateway config.
    An identity page on an instance's address: the same, as the header the
    gateway sets on that site's /auth/* (a client cannot pick a sign-in it
    does not hold either way -- the choice is only among this browser's
    own). A tenant's place: the host. Anything else (the node's own name, a
    LAN address): not known. A known but unresolvable tenant is (None,
    True) and fails closed further on."""
    if request.path == "/verify":
        ref = (request.args.get("tenant") or "").strip()
        return (resolve_tenant(ref), True) if ref else (None, False)
    ref = (request.headers.get(SITE_TENANT_HEADER) or "").strip()
    if ref:
        return resolve_tenant(ref), True
    try:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        tid, _resolved = place.host_place(_forwarded_host(), _external_host(),
                                          known_tenants(), default_tenant_id(), now)
    except Exception:            # noqa: BLE001 -- a bad store must not cost a login
        tid = None
    return (tid, True) if tid else (None, False)


def _signin_at():
    """When a sign-in happened, to the microsecond: two in one second must
    still sort, or "newest" and the limit of D5 would guess."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _newest(acc):
    return max(acc, key=lambda k: acc[k].get("at", "")) if acc else None


def _pick():
    """(tenant id, entry) of the ONE sign-in this request uses, or (None, None).

    1. A known tenant: that tenant's sign-in. Without one, a server_admin's
       sign-in (D4: the member wins where the browser holds one), else none
       -- the browser is not signed in THERE and goes to that login.
    2. Unknown context: the newest sign-in (D3), today's behaviour.
    A tenant the node does not have takes the newest too, so the tenant
    boundary refuses it exactly as before."""
    acc = _accounts()
    if not acc:
        return None, None
    tid, known = _context_tenant()
    if known and tid is not None:
        if tid in acc:
            return tid, acc[tid]
        users = load_users()
        for k in sorted(acc, key=lambda k: acc[k].get("at", ""), reverse=True):
            u = find_user(users, acc[k].get("user", ""))
            if u and "server_admin" in (u.get("roles") or []):
                return k, acc[k]
        return None, None
    last = session.get("last")
    k = last if last in acc else _newest(acc)
    return k, acc[k]


def _put_accounts(acc):
    """Write the list back (a new dict, so the session sees the change)."""
    if not acc:
        for k in ("accounts", "last"):
            session.pop(k, None)
        return
    session["accounts"] = dict(acc)
    if session.get("last") not in acc:
        session["last"] = _newest(acc)


def _add_account(u, idp_rec=None, idp_out=None):
    """A sign-in of `u` beside the others (RFC-0137 §2.1, §2.3).

    One per tenant (D2): a second sign-in of the same tenant replaces the
    first. At most ACCOUNTS_MAX (D5), the oldest drops out. The provider's
    id token hint is kept for the newest realm sign-in only -- it only
    spares the provider's "really sign out?" question, and several of them
    would burst the cookie. A terminal's session is replaced, as before."""
    acc = {} if session.get("terminal_key") else dict(_accounts())
    oidc = session.get("oidc")
    session.clear()
    if oidc:
        session["oidc"] = oidc
    tid = resolve_tenant(u.get("tenant"))
    tid = tid if tid is not None else ""
    entry = {"user": u["username"], "epoch": u.get("session_epoch", 0),
             "at": _signin_at()}
    if idp_rec:
        entry["idp"] = idp_rec
    if idp_out:
        entry["idp_out"] = dict(idp_out)
        if idp_out.get("hint"):
            for k, e in list(acc.items()):
                if (e.get("idp_out") or {}).get("hint"):
                    acc[k] = dict(e, idp_out={x: y for x, y in e["idp_out"].items()
                                              if x != "hint"})
    acc[tid] = entry
    while len(acc) > ACCOUNTS_MAX:
        acc.pop(min((k for k in acc if k != tid), key=lambda k: acc[k].get("at", "")))
    session["accounts"] = acc
    session["last"] = tid


def _drop_account(tid):
    acc = dict(_accounts())
    acc.pop(tid, None)
    _put_accounts(acc)


def session_username():
    """The person of the sign-in this request uses (RFC-0137 _pick)."""
    if session.get("terminal_key"):
        return _flat_username()
    _tid, entry = _pick()
    return (entry or {}).get("user")


def signins_view():
    """RFC-0137 §2.5 (stage 2): the sign-ins of THIS browser for its user
    menu -- the one this request uses first, the others newest first, each
    with its place as a link. Only what the browser already holds: its own
    sign-ins, never anyone else's, so naming their places tells nobody
    anything new. A terminal holds none (D7)."""
    acc = _accounts()
    if not acc:
        return []
    cur, entry = _pick()
    tenants = known_tenants()
    users = load_users()
    ext, host = _external_host(), _forwarded_host()
    scheme = _forwarded_scheme()
    out = []
    order = ([cur] if entry is not None and cur in acc else []) + \
        sorted((k for k in acc if not (entry is not None and k == cur)),
               key=lambda k: acc[k].get("at", ""), reverse=True)
    for k in order:
        u = find_user(users, acc[k].get("user", "")) or {}
        try:
            ph = place.place_host_of(k, tenants, ext, default_tenant_id(), host)
        except Exception:        # noqa: BLE001 -- a bad store costs the link, not the menu
            ph = None
        t = tenants.get(k) or {}
        out.append({"user": acc[k].get("user", ""),
                    "display_name": u.get("display_name") or "",
                    "place": t.get("title") or t.get("label") or k or "",
                    "url": f"{scheme}://{ph}/" if ph else "",
                    "current": entry is not None and k == cur})
    return out


@app.get("/auth/signins")
def signins():
    """The list behind „Angemeldet als ...“ in the user menu (RFC-0137 §2.5).
    401 without a sign-in, like whoami -- the caller is a script."""
    rows = signins_view()
    if not rows:
        return {"error": "not signed in"}, 401
    return {"signins": rows, "add": "/auth/login", "logout": "/auth/logout",
            "logout_all": {"action": "/auth/logout", "field": "all", "value": "1"}}


def signed_in_names():
    """The persons this browser is signed in as, newest first."""
    acc = _accounts()
    return [acc[k].get("user", "") for k in
            sorted(acc, key=lambda k: acc[k].get("at", ""), reverse=True)]


def public_user(u):
    """User record for list/UI use — never the password hash (spec 5.7).

    Carries the tenant since oaap.core.tenant 0.2: the portal has to be
    able to show a tenant_admin their own tenant and nobody else's, and
    it cannot filter by something it is not told. This record goes to
    the portal over the key-protected internal API and to `oaap user
    list` on the machine — never to an app, and never into a header.

    Carries the RFC-0040 identity and address since 0.4.0. `id` so the
    portal can show an administrator the thing apps anchor on --
    otherwise the one field a support question is about would be
    visible nowhere. `email` WITH its verification flag, always
    together: an address shown without it invites the reader to believe
    it, which is the same mistake D2 keeps out of the headers.
    """
    return {"username": u["username"], "display_name": u["display_name"],
            "roles": u["roles"], "groups": u["groups"], "active": u["active"],
            "tenant": u.get("tenant", ""), "kind": u.get("kind", "human"),
            "id": u.get("id", ""), "email": u.get("email", ""),
            "email_verified": bool(u.get("email_verified")),
            "must_change_password": bool(u.get("must_change_password")),
            "deactivate_at": u.get("deactivate_at", ""),
            "delete_at": u.get("delete_at", ""),
            "schedule_reason": u.get("schedule_reason", ""),
            # oaap.core.tenant 2.8.1: which roles a realm group gave.
            "role_source": dict(u.get("role_source") or {}),
            # RFC-0134 D10 (a): what an agent becomes in a target system --
            # shown to whoever lists machines, it is the reason to look.
            **({"fixed_propagate": dict(u["fixed_propagate"])}
               if u.get("kind") == "machine" and u.get("fixed_propagate") else {})}


def _header_value(value):
    """A header value an app can always percent-decode (RFC-0040 D4).

    HTTP header values are not a safe place for arbitrary Unicode, and
    the failure is not a clean error -- it is mojibake in one app and a
    dropped header in another, found in production. A display name is
    "Jörg Müller"; an e-mail local part can be worse.

    Plain whenever the value is printable ASCII WITHOUT a percent sign
    -- the common case, and it stays readable for whoever is looking at
    it. Otherwise UTF-8 percent-encoded.

    The percent sign is what makes the rule total. An ASCII name
    containing one ("100% sicher") would be indistinguishable from an
    escape sequence, so it is encoded as well -- which is why the
    instruction to apps can be the simple one: ALWAYS percent-decode.
    A rule with an exception is a rule half the apps will get wrong.
    """
    if value and all(32 <= ord(c) < 127 for c in value) and "%" not in value:
        return value
    return quote(value, safe="", encoding="utf-8")


# The node's assertion key (oaap.core.identity 2.11): written by the
# host into its own directory, mounted read-only here and into the one
# service that checks assertions. Read on every call through the mtime,
# so a key made after this process started is used without a restart.
ASSERTION_KEY_FILE = os.environ.get("ASSERTION_KEY_FILE",
                                    "/platform-assertion/key")
_assertion_key = {"mtime": None, "key": b""}


def assertion_key():
    try:
        mt = os.stat(ASSERTION_KEY_FILE).st_mtime
    except OSError:
        return b""
    if mt != _assertion_key["mtime"]:
        try:
            with open(ASSERTION_KEY_FILE, encoding="ascii") as f:
                raw = bytes.fromhex(f.read().strip())
        except (OSError, ValueError):
            raw = b""
        _assertion_key.update(mtime=mt, key=raw if len(raw) >= 32 else b"")
    return _assertion_key["key"]


def user_assertion(user, instance):
    """The sixth header's value, or "" (spec 2.11): a person only, an
    instance only, a key only."""
    if not instance or (user.get("kind") or "human") != "human":
        return ""
    return assertion.mint(assertion_key(), user.get("id", ""),
                          user.get("username", ""),
                          resolve_tenant(user.get("tenant")) or "",
                          instance,
                          (user.get("idp") or {}).get("propagate") or {})


def machine_assertion(user, instance):
    """RFC-0134 D10 (a): an assertion for a MACHINE principal (an agent of
    RFC-0067), or "".

    Only from the claims the operator fixed on its record
    (`fixed_propagate`, `oaap machine propagate`) -- never from a sign-in,
    which a machine never has, and never for a person: a person's claims
    come from their sign-in and nowhere else (user_assertion). The claims
    pass the same filter as a sign-in's (idp.propagation_from), so a fixed
    claim can name nothing a provider could not have named."""
    if not instance or user.get("kind") != "machine":
        return ""
    prop = idp.propagation_from(user.get("fixed_propagate") or {})
    if not prop:
        return ""
    return assertion.mint(assertion_key(), user.get("id", ""),
                          user.get("username", ""),
                          resolve_tenant(user.get("tenant")) or "",
                          instance, prop)


def user_idp(user):
    """The seventh header's value (spec 2.12, RFC-0095 D2): "<issuer> <sub>" of the
    person's binding at the tenant's OIDC identity provider, or "". An identifier,
    never a token; the gateway keeps it out of the access log like the others."""
    idp = user.get("idp") or {}
    provider, subject = str(idp.get("provider") or ""), str(idp.get("subject") or "")
    if not provider.startswith("oidc|") or not subject:
        return ""
    issuer = provider[len("oidc|"):]
    if " " in issuer or " " in subject:
        return ""
    return _header_value(f"{issuer} {subject}")


def identity_headers(user, instance=""):
    """The trusted headers the gateway copies onto the app's request.

    ALWAYS all five, empty where there is no value, never a shorter
    list. The gateway's anti-spoofing guarantee works by OVERWRITING
    what the client sent (deployment contract guarantee 1); a header
    this answer leaves out is a header whose client-sent value has
    nothing to overwrite it. So absent is expressed as empty, not as
    missing, and apps are told to read the two the same way.

    `X-OAAP-Email` carries a PROVEN address or nothing (RFC-0040 D2).
    An address in a platform header will be treated as proven whatever
    flag stands next to it, so an unverified one is not handed over at
    all. hbsha asked for the address plus a flag; this is the narrower
    answer, and it can be widened later without breaking anybody.
    """
    return {
        "X-OAAP-User": user["username"],
        "X-OAAP-Roles": ",".join(user["roles"]),
        "X-OAAP-User-Id": user.get("id", ""),
        "X-OAAP-Display-Name": _header_value(user.get("display_name") or ""),
        "X-OAAP-Email": (_header_value(user.get("email") or "")
                         if user.get("email_verified") else ""),
        # 0.6.2: always present, empty where there is none -- the same
        # overwrite rule as the five above.
        assertion.HEADER: user_assertion(user, instance),
        # 0.1.307: always present, empty where there is none (the overwrite rule).
        "X-OAAP-User-Idp": user_idp(user),
    }


# The originally requested address, carried through the login (RFC-0040
# §5). An invitation link is the ordinary case this fixes: today the
# path and query are lost and only the instance survives, so a person
# who follows an invitation lands on the app's start page and the token
# in the link is gone.
RETURN_MAX = 512

# Paths that are never a place to send somebody back to.
#
# /auth/login and /auth/logout are the obvious ones: the flow that just
# ran is not the destination.
#
# /verify and /throttle are the SAFETY NET for the day the gateway stops
# telling us the original address. _requested_uri() then falls back to
# the request identity actually sees -- which on a forward-auth call is
# the verify call itself. Without this line that fallback would produce
# a return target of "/verify?roles=user": a login that lands on a
# 204 with no page. Named here rather than guarded at the call site,
# because the fallback is exactly the path nobody will be watching.
NOT_A_RETURN = frozenset({"/auth/login", "/auth/logout", "/auth/terminal",
                          "/auth/oidc/start", "/auth/oidc/callback",
                          "/verify", "/throttle"})


def _return_target(raw):
    """A place inside this platform, or "" (RFC-0040 D5).

    A return target taken from a URL is the classic open-redirect hole:
    a link to our own login page that sends the visitor to somebody
    else's site AFTER they signed in, which is where a convincing
    phishing page belongs. So only a local path passes, and the rule is
    written here once rather than trusted to a code review.

    Refused: anything not starting with a single "/" (a scheme, a bare
    word), "//host" and "/\\host" -- the second because browsers have
    historically read a backslash as a slash, so it is protocol-relative
    to a browser and local-looking to a regex. Control characters,
    because a header cannot carry them and a splitter might. And the
    platform's own auth plumbing (NOT_A_RETURN below), because bouncing
    back into the flow that just ran is a loop, not a return.
    """
    if not raw or len(raw) > RETURN_MAX:
        return ""
    if not raw.startswith("/") or raw[:2] in ("//", "/\\"):
        return ""
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return ""
    if raw.split("?", 1)[0].rstrip("/") in NOT_A_RETURN:
        return ""
    return raw



LOGIN_HINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,99}$")


def _login_hint(raw_hint, target):
    """Der Name, den der Anbieter in sein Anmeldefeld schreiben darf, oder "".

    OIDC `login_hint` (Core 3.1.2.1): nur ein Vorschlag fürs Namensfeld --
    kein Beweis, kein Konto, keine Abkürzung am Kennwort vorbei. Er kommt
    als eigener Parameter oder steckt in der Rückkehradresse (`next`), weil
    ein QR-Code des Chats die Adresse samt `?login_hint=` trägt und das
    Gateway sie unverändert als `next` weitergibt. Nur ein schlichter Name
    passiert; alles andere fällt still weg (die Anmeldung geht trotzdem).
    """
    hint = (raw_hint or "").strip()
    if not hint and target and "?" in target:
        hint = (parse_qs(target.split("?", 1)[1]).get("login_hint") or [""])[0].strip()
    return hint if LOGIN_HINT_RE.match(hint) else ""


def _requested_uri():
    """Where the caller was actually going.

    On a forward-auth call that is the gateway's X-Forwarded-Uri -- the
    only place the original address still exists, because the request
    identity sees was rewritten to /verify. Read whole, NOT through
    _forwarded(): that helper takes the first comma-separated element,
    and a URI may legitimately contain a comma.

    On a direct call (identity's own pages, reached through the
    reserved /auth/* handler) the request itself is the answer.
    """
    fwd = request.headers.get("X-Forwarded-Uri", "")
    if fwd:
        return fwd
    return request.full_path[:-1] if request.full_path.endswith("?") \
        else request.full_path


API_NO_KEY_HINT = ("not authenticated: this path is an API of the app. Present the key of "
                   "a subscription as 'Authorization: Bearer <key>' (RFC-0147 §11); the "
                   "tenant admin issues it in the portal under „Schnittstellen“.")


def _api_no_key():
    """RFC-0147 F8: a script without any credential under a prefix the app
    declares as its API gets 401, never a redirect to the login form -- a
    client that follows the 303 would see 200 and HTML. The gateway names
    the prefixes of the route (`apis`, written from the instance record);
    a browser navigating there still gets the login form."""
    if request.path != "/verify" or is_navigation():
        return None
    prefixes = [p for p in (request.args.get("apis") or "").split(",")
                if p and not app_apis.path_error(p)]
    path = app_apis.request_path(_requested_uri()) if prefixes else None
    if not path or not any(app_apis.under(path, p) for p in prefixes):
        return None
    return (API_NO_KEY_HINT, 401,
            {"WWW-Authenticate": 'Bearer error="invalid_request", '
                                 'error_description="a subscription key is required"'})


def login_redirect():
    """Send an unauthenticated visitor to the login form -- and remember
    where they were going (RFC-0040 §5).
    """
    api = _api_no_key()
    if api is not None:
        return api
    target = _return_target(_requested_uri())
    query = []
    if target and target != "/":
        query.append("next=" + quote(target, safe=""))
    # On the gateway's call the instance's tenant is a parameter (it is
    # what /verify checks the session against). Passing it on is what lets
    # the login page know WHOSE instance the visitor was going to -- the
    # host alone cannot say: `<instance>.<node>` names no tenant.
    tenant = request.args.get("tenant", "") if request.path == "/verify" else ""
    if tenant:
        query.append("tenant=" + quote(tenant, safe=""))
    return redirect("/auth/login" + ("?" + "&".join(query) if query else ""),
                    code=303)


def _forwarded_scheme():
    return (request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip()
            or request.scheme)


def _forwarded_host():
    return (request.headers.get("X-Forwarded-Host", "").split(",")[0].strip()
            or request.host).split(":")[0].lower()


def _return_host(raw):
    """A host the visitor may be sent back to after a login elsewhere, or "".

    Only this node's own external name and the names under it -- the very
    set the session cookie is valid for (DomainAwareSessionInterface), so
    a login completed at the tenant's place is also a login at the
    instance. Anything else would be an open redirect after sign-in,
    where a phishing page does its best work.
    """
    ext = _external_host()
    h = str(raw or "").strip().lower()
    if not h or not re.fullmatch(r"[a-z0-9.-]{1,253}", h):
        return ""
    # RFC-0115: the same cookie scope as the host the login happens on --
    # the node's names for the node's names, a tenant domain for itself
    tenants = known_tenants()
    here = place.cookie_scope(_forwarded_host(), ext, tenants)
    return h if here and place.cookie_scope(h, ext, tenants) == here else ""


def login_handoff(target):
    """Where this login belongs, if not here: an absolute URL, or "".

    A visitor who opens an INSTANCE's address and has no session is sent
    here by the gateway. If the instance's tenant has its own identity
    provider, the platform's login form is the wrong first page: the
    person is not a platform user, and the form is a dead end (RFC-0041).
    The way in is the provider -- but the realm accepts the return
    address of the tenant's PLACE only (`<label>.<node>`, or the node's
    own name for the default tenant), so the sign-in is started there and
    the visitor comes back to the instance's address. The session cookie
    covers both (same external domain).

    Empty -- keep the page as it is -- when this host IS a place already
    (the form, with the provider button and the platform login, belongs
    there), when there is no external name, when the host is not under
    it (a LAN name), or when the tenant has no working provider.
    """
    ext = _external_host()
    host = _forwarded_host()
    tenants = known_tenants()
    # RFC-0115: a host below a tenant's own domain is handed to that
    # domain's place, where the cookie of the login reaches it again
    under_domain = place.domain_of_host(host, tenants)[0] is not None
    if not under_domain and (not ext or not host.endswith("." + ext)):
        return ""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    dflt = default_tenant_id()
    tid_here, _resolved = place.host_place(host, ext, tenants, dflt, now)
    if tid_here is not None:
        return ""
    ref = (request.args.get("tenant") or "").strip()
    if ref not in tenants:
        return ""
    provider, secret = tenant_provider(ref)
    if not provider or not secret:
        return ""
    place_host = place.place_host_of(ref, tenants, ext, dflt, host)
    if not place_host or place_host == host:
        return ""
    return (f"{_forwarded_scheme()}://{place_host}/auth/oidc/start?"
            + urlencode({"next": target, "back": host} if target
                        else {"back": host}))


def other_active_server_admin_exists(users, username):
    """RFC-0008: the platform must keep at least one active server_admin
    (losing the last one would lock everyone out of user/edge/store
    management — the same protection RFC-0002 gave `admin` originally,
    now attached to the role that actually carries platform authority).
    """
    return any(u["active"] and "server_admin" in u["roles"] and u["username"] != username
               for u in users)


# Login throttling (first hardening step for exposed setups): after 5
# failures per client+username within 5 minutes, one attempt per
# minute. State lives in /data so it is shared across gunicorn workers
# (in-process memory would give every worker its own counter).
THROTTLE_FILE = os.path.join(DATA_DIR, "login-throttle.json")
_LOCK_THRESHOLD, _LOCK_WINDOW, _LOCK_SECONDS = 5, 300, 60


def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() if fwd else (request.remote_addr or "?")


def _throttle_state(key):
    """Pruned failure timestamps for key plus the full (pruned) table."""
    now = time.time()
    table = _load(THROTTLE_FILE, {})
    table = {k: hits for k, hits in
             ((k, [t for t in v if now - t < _LOCK_WINDOW]) for k, v in table.items())
             if hits}
    return table.get(key, []), table


def _login_blocked(key):
    hits, _ = _throttle_state(key)
    return len(hits) >= _LOCK_THRESHOLD and time.time() - hits[-1] < _LOCK_SECONDS


def _login_failed(key):
    hits, table = _throttle_state(key)
    table[key] = hits + [time.time()]
    _save(THROTTLE_FILE, table)


def _login_succeeded(key):
    hits, table = _throttle_state(key)
    if key in table:
        del table[key]
        _save(THROTTLE_FILE, table)


# ----------------------------------------------------------- API keys

def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _in_days_iso(days):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ",
                         time.gmtime(time.time() + days * 86400))


def load_keys():
    keys = _load(KEYS_FILE, [])
    for k in keys:
        k.setdefault("instance", "")
        k.setdefault("label", "")
        k.setdefault("revoked", False)
        k.setdefault("last_used", "")
        k.setdefault("terminal", False)
        k.setdefault("kind", "tenant")
    return keys


def public_key(k):
    """A key record without its hash -- for the portal and the CLI.

    Same rule as public_user: the secret never leaves this module, and
    it left exactly once, at creation.
    """
    return {"id": k["id"], "principal": k["principal"],
            "tenant": k.get("tenant", ""), "roles": k["roles"],
            "instance": k.get("instance", ""), "label": k.get("label", ""),
            "created": k.get("created", ""), "expires": k.get("expires", ""),
            "last_used": k.get("last_used", ""),
            "created_by": k.get("created_by", ""),
            "terminal": bool(k.get("terminal")),
            "revoked": bool(k.get("revoked")),
            # RFC-0054: nothing secret here -- the node name and the
            # grants are what the operator needs to see to know what a
            # key may do.
            "kind": k.get("kind") or "tenant", "node": k.get("node", ""),
            "grants": k.get("grants") or [],
            # RFC-0147 §11: the prefixes a subscription key reaches
            "paths": k.get("paths") or []}


def issue_key(users, principal, roles, instance, label, days, created_by,
              terminal=False, secret_hash=None, paths=None):
    """Mint one key. Returns (record, secret) -- the secret is the only
    time the caller ever sees it.

    With `secret_hash` (RFC-0135 stage 2, the portal's page „Tore“) the
    caller made the secret itself and hands over only its hash: the record
    stores that hash and the second value returned is None. The readable
    key then never passes the spool, the host or this process.

    Two ceilings, both checked here and the second one again at use
    (RFC-0027 3.3): a key may not carry more than its PRINCIPAL holds,
    and the caller may not grant more than they hold themselves.
    """
    u = find_user(users, principal)
    if not u:
        raise ValueError(f"Diesen Prinzipal gibt es nicht: '{principal}'.")
    if not u["active"]:
        raise ValueError(f"'{principal}' ist deaktiviert.")
    wanted = {r for r in (roles or []) if r in ASSIGNABLE_ROLES}
    if not wanted:
        raise ValueError("Mindestens eine gueltige Rolle ist erforderlich.")
    if wanted & KEY_FORBIDDEN_ROLES:
        raise ValueError("Ein Schluessel darf server_admin nicht tragen "
                         "(RFC-0027 D2).")
    if not wanted <= set(u["roles"]):
        raise ValueError(f"'{principal}' haelt diese Rollen selbst nicht: "
                         + ",".join(sorted(wanted - set(u["roles"]))))
    # `days or DEFAULT` would read 0 as "unset" and quietly hand out 90
    # days to a caller who meant "never". Absent and zero are different
    # answers, and only one of them is a request we refuse out loud.
    if days is None or days == "":
        days = KEY_DEFAULT_DAYS
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("Gueltigkeit in Tagen muss eine Zahl sein.")
    if not 1 <= days <= KEY_MAX_DAYS:
        raise ValueError(f"Gueltigkeit: 1 bis {KEY_MAX_DAYS} Tage "
                         "(RFC-0027 D3 -- 'nie' gibt es nicht).")
    keys = load_keys()
    while True:
        kid = secrets.token_hex(4)
        if not any(k["id"] == kid for k in keys):
            break
    if secret_hash is not None:
        secret_hash = str(secret_hash)
        if not KEY_HASH_RE.match(secret_hash):
            raise ValueError("Der Hash des Schluessels hat nicht die Form eines "
                             "Passwort-Hashes (scrypt/pbkdf2).")
        secret = None
    else:
        secret = secrets.token_urlsafe(32)
        secret_hash = generate_password_hash(secret)
    rec = {"id": kid, "principal": principal, "tenant": u.get("tenant", ""),
           "roles": sorted(wanted), "instance": (instance or "").strip(),
           "label": (label or "").strip(),
           "hash": secret_hash,
           "created": _now_iso(), "expires": _in_days_iso(days),
           "last_used": "", "created_by": created_by, "revoked": False,
           # Only a label for the list -- a terminal key is an ordinary
           # key in every way that matters, which is why enrolling one
           # needed no new store (RFC-0028 4.1: the device IS the key).
           "terminal": bool(terminal)}
    if paths:
        # RFC-0147 §11 (D10): a subscription key reaches only these
        # prefixes of its instance, never the app's pages.
        if not rec["instance"] or app_apis.key_paths_error(paths):
            raise ValueError("Die Pfade eines Abos brauchen eine Instanz und die Form [{name, path}].")
        rec["paths"] = [{"name": x["name"], "path": x["path"]} for x in paths]
    keys.append(rec)
    _save(KEYS_FILE, keys)
    return rec, (f"oaapk_{kid}_{secret}" if secret is not None else None)


def issue_broker_key(kind, name, node, grants, label, days, created_by):
    """Mint a node key or an operator key (RFC-0054). Returns (record,
    secret); the secret is shown once, like every key's.

    These belong to no tenant and to no person: there is no principal to
    look up, no role to hold. `principal` carries `<kind>:<name>` only so
    that lists and the audit log can name the key -- a colon no username
    can contain, so it can never be mistaken for one.
    """
    if kind not in BROKER_KINDS:
        raise ValueError("kind: node or operator")
    name = (name or "").strip()
    if not mqtt_acl.NAME_RE.match(name):
        raise ValueError("name: 2-40 characters, lower-case letters, "
                         "digits, '.', '_', '-'")
    rec_node, rec_grants = "", []
    if kind == "node":
        node = (node or "").strip()
        if not mqtt_acl.NODE_RE.match(node):
            raise ValueError("node: the node's name on the wire, 2-40 "
                             "characters, lower-case letters, digits, '-'")
        if grants:
            raise ValueError("a node key has no grants of its own: it may "
                             f"publish under {METRICS_ROOT}/{node}/ and "
                             "nothing else")
        rec_node = node
    else:
        if node:
            raise ValueError("--node belongs to a node key")
        rec_grants = mqtt_acl.parse_grants(grants, METRICS_ROOT)
    if days is None or days == "":
        days = KEY_DEFAULT_DAYS
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("Gueltigkeit in Tagen muss eine Zahl sein.")
    if not 1 <= days <= KEY_MAX_DAYS:
        raise ValueError(f"Gueltigkeit: 1 bis {KEY_MAX_DAYS} Tage "
                         "(RFC-0027 D3 -- 'nie' gibt es nicht).")
    keys = load_keys()
    while True:
        kid = secrets.token_hex(4)
        if not any(k["id"] == kid for k in keys):
            break
    secret = secrets.token_urlsafe(32)
    rec = {"id": kid, "principal": f"{kind}:{name}", "tenant": "",
           "roles": [], "instance": "", "label": (label or "").strip(),
           "kind": kind, "node": rec_node, "grants": rec_grants,
           "hash": generate_password_hash(secret),
           "created": _now_iso(), "expires": _in_days_iso(days),
           "last_used": "", "created_by": created_by, "revoked": False,
           "terminal": False}
    keys.append(rec)
    _save(KEYS_FILE, keys)
    return rec, f"oaapk_{kid}_{secret}"


def revoke_key(kid):
    """Immediate, by the same reasoning that produced session_epoch: a
    credential you cannot withdraw within seconds is one you do not
    really control. The record is kept -- a revoked key that vanished
    would take its own history with it."""
    keys = load_keys()
    rec = next((k for k in keys if k["id"] == kid), None)
    if rec is None:
        return None
    rec["revoked"] = True
    rec["revoked_at"] = _now_iso()
    _save(KEYS_FILE, keys)
    return rec


def _touch_key(kid):
    """Record that a key was used -- at most once an hour.

    last_used answers "is this key still needed" without archaeology,
    which is what makes rotation possible at all. Writing it on every
    request would put a file write in front of every single call, so
    the resolution is deliberately coarse.
    """
    now = _now_iso()
    keys = load_keys()
    rec = next((k for k in keys if k["id"] == kid), None)
    if rec is None or rec["last_used"][:13] == now[:13]:
        return
    rec["last_used"] = now
    _save(KEYS_FILE, keys)


def _key_refusal(code, detail, status=401):
    """A machine gets an answer, never a redirect to a login form.

    That is the one place where the two methods must NOT look alike: a
    script following a 303 to /auth/login would receive an HTML page
    with status 200 and call it success.
    """
    return (detail, status,
            {"WWW-Authenticate": 'Bearer error="' + code
                                 + '", error_description="' + detail + '"'})


def _by_key(token, instance, mqtt=False, uri=None):
    """Method `key` (RFC-0027 3.2): which principal is this bearer?

    `mqtt=True` only from the broker's login check. A node key or an
    operator key (RFC-0054) is valid THERE and nowhere else: on every
    HTTP path it is refused like a key limited to another instance, so
    that a credential made for a broker can never open a page.
    """
    m = KEY_TOKEN_RE.fullmatch(token)
    if not m:
        return None, "key", _key_refusal("invalid_token",
                                         "malformed key")
    kid, secret = m.group(1), m.group(2)
    # Two brakes (RFC-0010 reused): one on the key id, one on the
    # client. The second is the one that matters -- an attacker
    # enumerating ids never repeats one, so a per-id brake alone would
    # never fire.
    brakes = ["key|" + kid, "keyclient|" + _client_ip()]
    rec = next((k for k in load_keys() if k["id"] == kid), None)
    # CS 552: every call from the host arrives from the bridge address, so
    # one stale client with a revoked key braked the node's own status
    # sender too. The client brake now stops what an enumerator sends --
    # an unknown or revoked id -- before any hashing; a live id is still
    # checked (its own brake stops guessing its secret), so a correct key
    # passes a braked address.
    live = rec is not None and not rec["revoked"]
    if _login_blocked(brakes[0]) or (_login_blocked(brakes[1]) and not live):
        return None, "key", _key_refusal("invalid_token",
                                         "too many failed attempts", 429)
    if not live or not check_password_hash(rec["hash"], secret):
        for b in brakes:
            _login_failed(b)
        return None, "key", _key_refusal("invalid_token",
                                         "unknown or revoked key")
    if rec.get("expires") and rec["expires"] <= _now_iso():
        return None, "key", _key_refusal(
            "invalid_token", "the key expired on " + rec["expires"][:10])
    if rec.get("kind") in BROKER_KINDS:
        if not mqtt:
            return None, "key", _key_refusal(
                "insufficient_scope",
                "this key is for the MQTT broker only", 403)
        for b in brakes:
            _login_succeeded(b)
        _touch_key(kid)
        return ({"username": rec["principal"], "roles": [],
                 "kind": rec["kind"]}, "key", None)
    # Instance scoping (RFC-0027 D5). Fail CLOSED where the gateway did
    # not say which instance this is: a site generated before this
    # version passes no `instance`, and a scoped key must refuse there
    # rather than silently reach everything.
    if rec.get("instance") and rec["instance"] != instance:
        return None, "key", _key_refusal(
            "insufficient_scope",
            "this key is limited to instance '" + rec["instance"] + "'", 403)
    user = find_user(load_users(), rec["principal"])
    if not user or not user["active"]:
        return None, "key", _key_refusal(
            "invalid_token", "the principal is gone or deactivated")
    if rec.get("paths"):
        # RFC-0147 §11: a subscription key -- its prefixes, its limit, its count
        refusal = _api_key_gate(rec, user, uri)
        if refusal is not None:
            for b in brakes:
                _login_succeeded(b)
            return None, "key", refusal
    for b in brakes:
        _login_succeeded(b)
    _touch_key(kid)
    # Roles come from the LIVE user store on every request, exactly as
    # for a session (spec 2.3). A key can only ever narrow: taking a
    # role off the principal takes it off every key it ever issued.
    effective = sorted((set(rec["roles"]) & set(user["roles"]))
                       - KEY_FORBIDDEN_ROLES)
    return dict(user, roles=effective), "key", None


# ---- RFC-0147 §11: an app's own API as an offering ---------------------------

API_PREFIX = "api:"                     # api:<instance>.<label>, a machine principal
API_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
API_INSTANCE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
API_RATE_DEFAULT = 120                  # D13, as D7 for twin clients
API_RATE_MAX = 6000
API_USAGE_DAYS = 400                    # as D6
API_USAGE_DB = os.path.join(DATA_DIR, "api-usage.sqlite")


def _api_db():
    import sqlite3
    db = sqlite3.connect(API_USAGE_DB, timeout=2, isolation_level=None)
    db.execute("CREATE TABLE IF NOT EXISTS usage (day TEXT NOT NULL, key TEXT NOT NULL, "
               "api TEXT NOT NULL, cls TEXT NOT NULL, result TEXT NOT NULL, n INTEGER NOT NULL, "
               "PRIMARY KEY (day, key, api, cls, result))")
    db.execute("CREATE TABLE IF NOT EXISTS refusal (key TEXT PRIMARY KEY, at TEXT NOT NULL, "
               "text TEXT NOT NULL)")
    return db


def _api_count(kid, api, cls, result, why=""):
    """One call of a subscription key (D12): day, key, API, read/write and
    the result at the gate -- never a path below the prefix, a query, a
    body or an address. A counter that cannot write never fails the call."""
    day = _now_iso()[:10]
    try:
        db = _api_db()
        try:
            db.execute("INSERT INTO usage VALUES (?, ?, ?, ?, ?, 1) ON CONFLICT "
                       "(day, key, api, cls, result) DO UPDATE SET n = n + 1",
                       (day, kid, api or "-", cls, result))
            if why:
                db.execute("INSERT OR REPLACE INTO refusal VALUES (?, ?, ?)",
                           (kid, _now_iso(), why[:200]))
            if secrets.randbelow(500) == 0:
                old = time.strftime("%Y-%m-%d", time.gmtime(time.time() - API_USAGE_DAYS * 86400))
                db.execute("DELETE FROM usage WHERE day < ?", (old,))
        finally:
            db.close()
    except Exception as e:  # noqa: BLE001
        print(f"identity: API usage not counted: {e}", file=sys.stderr)


def _api_key_gate(rec, user, uri):
    """None when the subscription key `rec` may make this call, else the
    refusal. Fail closed: no forwarded path, no call (as for `instance`)."""
    kid = rec["id"]
    method = request.headers.get("X-Forwarded-Method") or request.method
    cls = app_apis.call_class(method)
    path = app_apis.request_path(uri) if uri is not None else None
    api = app_apis.match(path, rec["paths"]) if path else ""
    if not api:
        reach = ", ".join(p["path"] for p in rec["paths"])
        why = "this key reaches only " + reach
        _api_count(kid, "-", cls, "refused", f"Pfad außerhalb des Abos ({cls})")
        return _key_refusal("insufficient_scope", why, 403)
    try:
        rate = int((user.get("app_client") or {}).get("rate") or API_RATE_DEFAULT)
    except (TypeError, ValueError):
        rate = API_RATE_DEFAULT
    now = time.time()
    allowed, oldest = _RATE.hit("apikey|" + kid, max(1, rate), 60, now)
    if not allowed:
        wait = max(1, int(60 - (now - (oldest or now))) + 1)
        _api_count(kid, api, cls, "limited", f"Grenze {rate} pro Minute erreicht")
        detail, status, headers = _key_refusal(
            "rate_limited", f"more than {rate} calls per minute; retry in {wait} s", 429)
        return detail, status, dict(headers, **{"Retry-After": str(wait)})
    _api_count(kid, api, cls, "passed")
    return None


def _api_scope(body_or_args):
    """(role, tid, error) of the actor for the app-client doors: a
    tenant_admin in their own tenant, a server_admin in the tenant named."""
    actor_name = _actor(body_or_args)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return "", "", err or "Nicht berechtigt."
    tid = actor_tenant
    if role == "server_admin" and body_or_args.get("tenant"):
        tid = resolve_tenant(str(body_or_args.get("tenant"))) or ""
    if not tid:
        return "", "", "Kein Mandant."
    return role, tid, ""


def _api_client_of(users, tid, principal):
    u = find_user(users, str(principal or ""))
    if not u or not str(u.get("username", "")).startswith(API_PREFIX) \
            or not isinstance(u.get("app_client"), dict) \
            or resolve_tenant(u.get("tenant")) != tid:
        return None
    return u


def _api_usage_of(kids, days=30):
    """{api: {passed, refused, limited}} over the last `days` for these keys,
    and the newest refusal in words ({at, text} or None)."""
    if not kids:
        return {}, None
    since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - days * 86400))
    out, last = {}, None
    try:
        db = _api_db()
        try:
            q = ",".join("?" * len(kids))
            for api, result, n in db.execute(
                    f"SELECT api, result, SUM(n) FROM usage WHERE day >= ? AND key IN ({q}) "
                    "GROUP BY api, result", [since, *kids]):
                out.setdefault(api, {"passed": 0, "refused": 0, "limited": 0})[result] = n
            row = db.execute(f"SELECT at, text FROM refusal WHERE key IN ({q}) "
                             "ORDER BY at DESC LIMIT 1", kids).fetchone()
            if row:
                last = {"at": row[0], "text": row[1]}
        finally:
            db.close()
    except Exception as e:  # noqa: BLE001
        print(f"identity: API usage not read: {e}", file=sys.stderr)
    return out, last


def _api_client_public(u, keys):
    ac = u.get("app_client") or {}
    mine = [public_key(k) for k in keys if k.get("principal") == u["username"]
            and not k.get("revoked")]
    usage, last = _api_usage_of([k["id"] for k in mine])
    return {"principal": u["username"], "label": ac.get("label", ""),
            "instance": ac.get("instance", ""), "paths": ac.get("paths") or [],
            "rate": ac.get("rate") or API_RATE_DEFAULT, "created": ac.get("created", ""),
            "created_by": ac.get("created_by", ""), "keys": mine, "usage": usage,
            "last_refusal": last}


@app.get("/internal/app-clients")
def app_clients_list():
    """The tenant's app clients (RFC-0147 §11), optionally of one instance,
    with their keys (no secret), usage over 30 days and the last refusal."""
    role, tid, err = _api_scope(request.args)
    if not role:
        return {"error": err}, 403
    inst = request.args.get("instance", "")
    keys = load_keys()
    out = [_api_client_public(u, keys) for u in load_users()
           if _api_client_of([u], tid, u.get("username")) is not None
           and (not inst or (u.get("app_client") or {}).get("instance") == inst)]
    return {"clients": sorted(out, key=lambda c: (c["instance"], c["label"]))}


@app.post("/internal/app-clients")
def app_clients_create():
    """Make one app client: a machine principal `api:<instance>.<label>` of
    the tenant with the role user and the prefixes it may reach (D11). The
    portal names the instance and the prefixes from the instance's record;
    a key is born later, by coupling or shown at once."""
    body = request.get_json(force=True, silent=True) or {}
    role, tid, err = _api_scope(body)
    if not role:
        return {"error": err}, 403
    label = str(body.get("label") or "").strip().lower()
    inst = str(body.get("instance") or "").strip()
    paths = body.get("paths")
    if not API_LABEL_RE.match(label):
        return {"error": "Name des Abos: Kleinbuchstaben, Ziffern, Bindestrich, 2-31 Zeichen."}, 400
    if not API_INSTANCE_RE.match(inst):
        return {"error": "Unbekannte Instanz."}, 400
    why = app_apis.key_paths_error(paths)
    if why:
        return {"error": why}, 400
    principal = f"{API_PREFIX}{inst}.{label}"
    actor_name = _actor(body)
    with users_rw() as users:
        if find_user(users, principal):
            return {"error": f"Das Abo '{label}' gibt es an dieser Instanz schon."}, 409
        users.append({"username": principal, "kind": "machine", "password_hash": "",
                      "display_name": f"Abo {label} an {inst}"[:80], "roles": ["user"],
                      "groups": [], "tenant": tid, "active": True,
                      "app_client": {"instance": inst, "label": label,
                                     "paths": [{"name": p["name"], "path": p["path"]}
                                               for p in paths],
                                     "rate": API_RATE_DEFAULT, "created": _now_iso(),
                                     "created_by": actor_name}})
        save_users(users)
    audit("app_client.create", tid, subject=principal, who=actor_name, role=role,
          detail="reaches " + ", ".join(f"{p['name']} {p['path']}" for p in paths))
    return {"ok": True, "principal": principal}, 201


@app.post("/internal/app-clients/remove")
def app_clients_remove():
    """Remove an app client: every key of it revoked, the principal gone."""
    body = request.get_json(force=True, silent=True) or {}
    role, tid, err = _api_scope(body)
    if not role:
        return {"error": err}, 403
    principal = str(body.get("principal") or "")
    with users_rw() as users:
        u = _api_client_of(users, tid, principal)
        if u is None:
            return {"error": "Dieses Abo gibt es hier nicht."}, 404
        users.remove(u)
        save_users(users)
    revoked = [k["id"] for k in load_keys() if k.get("principal") == principal
               and not k.get("revoked")]
    for kid in revoked:
        revoke_key(kid)
    audit("app_client.remove", tid, subject=principal, who=_actor(body), role=role,
          detail="keys revoked: " + (", ".join(revoked) or "none"))
    return {"ok": True, "revoked": revoked}


@app.post("/internal/app-clients/rate")
def app_clients_rate():
    """D13: an app client's calls per minute (1 to API_RATE_MAX)."""
    body = request.get_json(force=True, silent=True) or {}
    role, tid, err = _api_scope(body)
    if not role:
        return {"error": err}, 403
    try:
        rate = int(str(body.get("rate") or "").strip())
    except ValueError:
        rate = 0
    if not 1 <= rate <= API_RATE_MAX:
        return {"error": f"Grenze: 1 bis {API_RATE_MAX} Aufrufe pro Minute."}, 400
    principal = str(body.get("principal") or "")
    with users_rw() as users:
        u = _api_client_of(users, tid, principal)
        if u is None:
            return {"error": "Dieses Abo gibt es hier nicht."}, 404
        u["app_client"]["rate"] = rate
        save_users(users)
    audit("app_client.rate", tid, subject=principal, who=_actor(body), role=role,
          detail=f"{rate} per minute")
    return {"ok": True, "rate": rate}


@app.post("/internal/app-clients/key")
def app_clients_key():
    """„Schlüssel sofort zeigen“ (D14 keeps it): one key for the client,
    limited to its instance and its prefixes. The secret is in this answer
    and nowhere else."""
    body = request.get_json(force=True, silent=True) or {}
    role, tid, err = _api_scope(body)
    if not role:
        return {"error": err}, 403
    principal = str(body.get("principal") or "")
    actor_name = _actor(body)
    with users_rw() as users:
        u = _api_client_of(users, tid, principal)
        if u is None:
            return {"error": "Dieses Abo gibt es hier nicht."}, 404
        why = key_coupling_refusal(users, actor_name, principal, ["user"],
                                   u["app_client"]["instance"])
        if why:
            return {"error": why}, 403
        try:
            rec, secret = issue_key(users, principal, ["user"], u["app_client"]["instance"],
                                    str(body.get("label") or f"Abo {u['app_client']['label']}")[:80],
                                    body.get("days"), actor_name,
                                    paths=u["app_client"]["paths"])
        except ValueError as e:
            return {"error": str(e)}, 400
    audit("key.issue", tid, subject=principal, who=actor_name, role=role,
          detail=f"key {rec['id']}, app client, instance {rec['instance']}, until {rec['expires']}")
    return {"key": public_key(rec), "secret": secret}, 201


def _terminal_key_ok(kid):
    """Is the key behind a terminal session still good?

    Checked on EVERY request, not once at enrolment. Without this the
    cookie would outlive the credential it came from, and revoking a
    key would leave the screen it was issued for running until somebody
    rebooted it -- which is the same as not revoking it.
    """
    rec = next((k for k in load_keys() if k["id"] == kid), None)
    return bool(rec and not rec["revoked"]
                and (not rec.get("expires") or rec["expires"] > _now_iso()))


def _by_session():
    """Method `session` (RFC-0027 3.2): the browser cookie.

    RFC-0137: the sign-in this request is about (_pick). A stale one --
    signed out elsewhere, deactivated, moved to another tenant -- drops
    out of the list alone; the browser's other sign-ins stay."""
    kid = session.get("terminal_key")
    if kid:
        username = _flat_username()
        user = find_user(load_users(), username) if username else None
        if (not user or not user["active"]
                or session.get("epoch") != user.get("session_epoch", 0)
                or not _terminal_key_ok(kid)):
            session.clear()
            return None, "session", login_redirect()
    else:
        tid, entry = _pick()
        if entry is None:
            return None, "session", login_redirect()
        user = find_user(load_users(), entry.get("user", ""))
        if (not user or not user["active"]
                or entry.get("epoch") != user.get("session_epoch", 0)
                or resolve_tenant(user.get("tenant")) != tid):
            _drop_account(tid)
            return None, "session", login_redirect()
    # RFC-0046 §6.2: a session whose password somebody else chose reaches
    # the password page and nothing else. Here, in the one function every
    # session-shaped answer comes from (/verify, /auth/whoami), so that no
    # route can forget it.
    if user.get("must_change_password"):
        return None, "session", _must_change_refusal()
    return user, "session", None


def _must_change_refusal():
    """The answer for a session that has to change its password first.

    A browser NAVIGATING gets sent to the password page, with the place it
    was going remembered -- a bare 403 there would be the first thing a
    course participant sees after signing in. A script (a fetch, a
    WebSocket upgrade) gets the 403 and the reason, never a redirect it
    would follow into an HTML page and call success.
    """
    if is_navigation():
        target = _return_target(_requested_uri())
        return redirect("/auth/password" + (
            "?next=" + quote(target, safe="") if target else ""), code=303)
    return ("Forbidden: this account must change its password first "
            "(open /auth/password).", 403)


def resolve_principal(instance=""):
    """WHICH PRINCIPAL IS THIS? -- and nothing else (RFC-0027 3.2).

    An ordered list of methods, not a branch. Everything after this
    answer -- roles, visibility groups, the tenant boundary, the two
    headers -- is written once and shared. That is what lets a
    customer's own identity provider become a third method later
    instead of a rewrite.

    Returns (user, method, refusal). Exactly one of user and refusal is
    set.
    """
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() == "bearer ":
        token = auth[7:].strip()
        # I-44: a bearer that is not in OUR form belongs to the app (a
        # Keycloak console, an SPA with its own OIDC tokens). With a
        # session beside it the session decides -- the token is the app's
        # business and travels on to it as before. Without a session it
        # stays the machine's answer (401, never a redirect). Anything
        # that LOOKS like ours stays a key, valid or not: a broken key is
        # never rescued by a cookie that happens to come along.
        # RFC-0142 stage 2: a phone's device session. Its own prefix, its
        # own store -- and only where the gateway says this is the phone's
        # door (`/verify?device=1`, written by appctl, never by a client).
        # Everywhere else it is refused, never rescued by a cookie.
        if token.startswith(devices.TOKEN_PREFIX):
            if request.args.get("device") != "1":
                return None, "device", _key_refusal(
                    "insufficient_scope", "a phone's session opens /m/api only", 403)
            return _by_device(token)
        if not token.startswith(KEY_PREFIX) and session_username():
            return _by_session()
        # RFC-0147 §11: only the gateway's check carries the path a
        # subscription key is judged against; anywhere else it is refused
        return _by_key(token, instance,
                       uri=_requested_uri() if request.path == "/verify" else None)
    return _by_session()


# Look & feel per oaap-design/docs/design-guidelines.md v0.1 (blue,
# hexagon mark, German UI, no external resources). Kept in sync with
# the portal's stylesheet by hand — the guidelines file is the source
# of truth.
_CARD_STYLE = """
<style>
  :root{--blue-600:#2563eb;--blue-700:#1d4ed8;--bg:#f4f6fa;--text:#1f2937;
        --muted:#6b7280;--border:#e5e7eb;--err:#b91c1c;--ok:#15803d;
        /* RFC-0042 T3: what a tenant theme moves on this page. Unset,
           they are the platform's own values, so there is one code path
           and not a themed and an unthemed one. */
        --brand:#1e3a8a;--btn-text:#ffffff}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
       display:grid;place-items:center;min-height:100vh;margin:0;
       background:var(--bg);color:var(--text)}
  .card{background:#fff;padding:2rem;border-radius:.6rem;border:1px solid var(--border);
       box-shadow:0 1px 3px rgba(23,37,84,.06);width:min(22rem,92vw)}
  .mark{text-align:center;margin-bottom:.4rem;color:var(--brand)}
  .mark img{max-height:3.4rem;max-width:12rem}
  .place{text-align:center;color:var(--muted);font-size:.78rem;
       margin:.1rem 0 .9rem;word-break:break-word}
  h1{font-size:1.2rem;margin:.2rem 0 1rem;text-align:center}
  .wordmark{text-align:center;letter-spacing:.08em;font-weight:700;
       color:var(--brand)}
  input{width:100%;padding:.55rem;margin:.25rem 0 1rem;border:1px solid var(--border);
       border-radius:.4rem;font-size:.95rem}
  button{width:100%;padding:.65rem;border:0;border-radius:.4rem;background:var(--blue-600);
       color:var(--btn-text);font-size:1rem;cursor:pointer;min-height:44px}
  button:hover{background:var(--blue-700)}
  .err{color:var(--err)}.ok{color:var(--ok)}.hint{color:var(--muted);font-size:.9rem}
  a{color:var(--blue-600)}
  details.local{margin-top:1.1rem;border-top:1px solid var(--border);padding-top:.7rem}
  details.local summary{color:var(--muted);font-size:.85rem;cursor:pointer;
       text-align:center;list-style:none}
  details.local summary::-webkit-details-marker{display:none}
  details.local[open] summary{margin-bottom:.8rem}
</style>
"""

# The platform's mark, or -- at a tenant's own address with a logo set
# -- that tenant's picture. Either way the line underneath names the
# ADDRESS, which is built from the label and cannot be chosen freely:
# that is the anchor T3 asks for, and it is what keeps a face from
# claiming to be somebody else's.
_MARK_SVG = """
<p class="mark">{% if show_face and face.logo_url %}<img src="{{ face.logo_url }}" alt="">
{% else %}<svg viewBox="0 0 100 100" width="46" height="46" aria-hidden="true">
  <polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill="none"
           stroke="currentColor" stroke-width="6" stroke-linejoin="round"/>
  <polygon points="50,28 69,39 69,61 50,72 31,61 31,39" fill="currentColor"/></svg>
{% endif %}</p>
"""

_FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' "
            "viewBox='0 0 100 100'%3E%3Cpolygon points='50,4 90,27 90,73 50,96 "
            "10,73 10,27' fill='%232563eb'/%3E%3C/svg%3E")

_HEAD = ('<!doctype html><html lang="de"><meta charset="utf-8">'
         '<meta name="viewport" content="width=device-width, initial-scale=1">'
         f'<link rel="icon" href="{_FAVICON}">')

LOGIN_PAGE = _HEAD + "<title>Anmelden — {{ face.title if at_place else 'OAAP' }}</title>"     + _CARD_STYLE + "{{ theme_style }}" + _MARK_SVG.join([
    "<body><div class='card'>",
    """<div class="wordmark">{{ face.title if at_place else "OAAP" }}</div>
{% if at_place %}<p class="place">{{ face.address }} ·
   {{ "Betreibersicht" if not show_face else "OAAP" }}</p>{% endif %}
<h1>Anmelden</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if signed_in %}<p class="hint">Angemeldet als {{ signed_in|join(", ") }}.
   Hier meldest du dich zusätzlich an; die bisherigen Anmeldungen bleiben.</p>{% endif %}
{% if not has_users %}
  <p class="hint">Es gibt noch keine Benutzer — bitte zuerst die
  Einrichtung abschließen (URL und Token stehen in der
  Installationsausgabe).</p>
{% endif %}
{% if provider %}
<form method="get" action="/auth/oidc/start">
{% if next %}<input type="hidden" name="next" value="{{ next }}">{% endif %}
  <button>{{ provider }}</button>
</form>
{% endif %}
{% if provider %}<details class="local"{% if error %} open{% endif %}>
<summary>Mit einem Konto dieses Knotens anmelden</summary>{% endif %}
<form method="post" action="/auth/login">
{% if next %}<input type="hidden" name="next" value="{{ next }}">{% endif %}
  <label>Benutzername <input name="username"{% if not provider or error %} autofocus{% endif %} autocomplete="username"></label>
  <label>Passwort <input name="password" type="password" autocomplete="current-password"></label>
  <button>Anmelden</button>
</form>
{% if provider %}</details>{% endif %}
</div></body></html>"""])


# The page a failed provider login lands on. Its own template rather
# than the login form with an error, because the two say different
# things: the form says "try again", this says "the way in is broken
# and here is which part". RFC-0041 3 -- failure is closed AND legible.
IDP_FAILED_PAGE = _HEAD + "<title>Anmeldung — OAAP</title>" + _CARD_STYLE \
    + "{{ theme_style }}" + _MARK_SVG.join([
        "<body><div class='card'>",
        """<h1>Anmeldung nicht m&ouml;glich</h1>
<p class="err">{{ reason }}</p>
<p class="hint">Es wurde keine Sitzung angelegt.</p>
<p><a href="/auth/login">Zur&uuml;ck zur Anmeldung</a></p>
</div></body></html>"""])

PASSWORD_PAGE = _HEAD + "<title>Passwort ändern — OAAP</title>" + _CARD_STYLE + "{{ theme_style }}" + _MARK_SVG.join([
    "<body><div class='card'>",
    """<h1>Passwort ändern</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if done %}
  <p class="ok">Das Passwort wurde geändert.</p>
  <p><a href="{{ next or '/' }}">{{ 'Weiter' if next else 'Zurück zum Portal' }}</a></p>
{% else %}
{% if forced %}<p class="hint">Dieses Passwort hat jemand anderes vergeben.
   Bitte wähle jetzt Dein eigenes — vorher geht es nicht weiter.</p>{% endif %}
<form method="post" action="/auth/password">
{% if next %}<input type="hidden" name="next" value="{{ next }}">{% endif %}
  <label>Aktuelles Passwort <input name="current" type="password" required autocomplete="current-password"></label>
  <label>Neues Passwort (mind. 8 Zeichen)
    <input name="new" type="password" minlength="8" required autocomplete="new-password"></label>
  <button>Passwort ändern</button>
</form>
{% if not forced %}<p><a href="/">Zurück zum Portal</a></p>{% endif %}
{% endif %}
</div></body></html>"""])


PROFILE_PAGE = _HEAD + "<title>Profil — OAAP</title>" + _CARD_STYLE + "{{ theme_style }}" + _MARK_SVG.join([
    "<body><div class='card'>",
    """<h1>Profil</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if done %}
  <p class="ok">Der Anzeigename wurde geändert.</p>
{% endif %}
<form method="post" action="/auth/profile">
  <label>Anzeigename (max. 80 Zeichen)
    <input name="display_name" maxlength="80" value="{{ display_name }}"></label>
  <button>Speichern</button>
</form>
<p><a href="/">Zurück zum Portal</a></p>
</div></body></html>"""])


def request_face():
    """(tenant_id or None, face, show it?) for the host of this request.

    RFC-0042 T2/T3. The judgement is `place.host_place` -- the very same
    call the portal makes -- so the login page and the page behind it
    cannot disagree about whose address this is.

    `show` is the second half of T3's first rule: a caller holding
    node-wide power gets the PLATFORM's chrome even here. Somebody who
    is not logged in holds no role at all and therefore DOES see the
    tenant's face, which is the entire reason for theming this page.
    """
    ext = _external_host()
    tenants = known_tenants()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tid, _resolved = place.host_place(request.host, ext, tenants,
                                      default_tenant_id(), now)
    t = (tenants.get(tid) or {}) if tid else {}
    face = place.theme_of(t, t.get("label", ""), ext)
    roles = ()
    who = session_username()
    if who:
        roles = (find_user(load_users(), who) or {}).get("roles") or ()
    show = bool(tid and face["themed"] and not place.platform_chrome(roles))
    return tid, face, show


@app.context_processor
def _face_context():
    """Give every card page its face, without touching ten render calls.

    Wrapped, and deliberately: a node whose tenant store cannot be read
    must still be able to show a LOGIN form. A missing face is a page in
    the platform's own colours; a raised exception is a node nobody can
    get into.
    """
    try:
        tid, face, show = request_face()
    except Exception:            # noqa: BLE001 -- see the docstring
        tid, face, show = None, place.theme_of({}), False
    return {"face": face, "at_place": bool(tid), "show_face": show,
            "theme_style": Markup(place.card_style(face) if show else "")}


@app.get("/auth/profile")
def profile_form():
    if not session_username():
        return login_redirect()
    users = load_users()
    u = find_user(users, session_username() or "")
    if not u or not u["active"]:
        return login_redirect()
    return render_template_string(
        PROFILE_PAGE, error=None, done=False,
        display_name=u.get("display_name") or "")


@app.post("/auth/profile")
def profile_change():
    """Self-service display-name change (RFC-0036 Teil B).

    Deliberately the only field this route touches. Roles, groups,
    tenant, active status and the username itself stay admin-only
    (spec 2.2/2.3) -- this is the one thing about themselves that was
    previously stuck behind "ask an admin" for no security reason: a
    misspelled or outdated display name carries no privilege.
    """
    name = (request.form.get("display_name") or "").strip()
    with users_rw() as users:
        u = find_user(users, session_username() or "")
        if not u or not u["active"]:
            return login_redirect()
        if len(name) > DISPLAY_NAME_MAX:
            return render_template_string(
                PROFILE_PAGE,
                error=f"Der Anzeigename darf höchstens {DISPLAY_NAME_MAX} "
                      "Zeichen haben.",
                done=False, display_name=name[:DISPLAY_NAME_MAX]), 400
        u["display_name"] = name
        save_users(users)
    print(f"profile changed: {u['username']} (display_name)", flush=True)
    return render_template_string(PROFILE_PAGE, error=None, done=True,
                                  display_name=name)


# ---------------------------------------------------------------------------
# CORS ON A REFUSAL (RFC-0038 §"Open for later" follow-up, Jörgs Befund
# 2026-09-15/17)
#
# WHY THIS EXISTS. A page on another origin calls an app on this node.
# The gateway refuses it -- no session (303 -> /auth/login), no or a
# wrong API key (401/403), too many requests (429) -- and the refusal
# carries no CORS header, because nothing ever put one there. So the
# browser does not report "not authenticated". It reports a CORS error,
# and the status it actually received is invisible both to the script
# and to the person debugging it. That is the wrong question, and it
# cost Jörg the 15.09.: the true answer ("this one call carries no
# key") sat in the gateway's access log the whole time.
#
# ONE PLACE, because there is only one. Every refusal the gateway can
# produce on an app route comes from this service: /verify answers
# session, key, role, group and tenant, /throttle answers the brake
# (appctl.site_body and _throttle_block are the only two forward_auth
# calls a generated site makes). A rule written here therefore cannot
# be forgotten at the ninth call site -- the failure mode this codebase
# keeps finding.
#
# WHAT IS DELIBERATELY NOT DONE: no `Access-Control-Allow-Credentials`.
# A cookie-bearing cross-origin call still cannot read this answer, so
# no foreign page can use a refusal to probe whether its visitor has a
# session on this node. The case this serves is the one that is MEANT
# to work -- an API key in `Authorization` (RFC-0027), which is not a
# credential in the CORS sense -- and there it replaces a lie with the
# truth. A caller that insists on cookies across origins keeps the CORS
# error, and that is the honest answer: cookies are not the way in from
# another origin.
CORS_REFUSAL_PATHS = ("/verify", "/throttle")

# Only what a browser needs to READ a refusal, and nothing that would
# let it act on one. `Vary` is added, never assigned: the answer depends
# on the caller's Origin, so a cache must not hand one caller's copy to
# the next.
CORS_REFUSAL_HINT = ("not authenticated: a call from another origin cannot "
                     "use the browser login of this platform. Present an "
                     "OAAP API key as 'Authorization: Bearer <key>' "
                     "(RFC-0027), issued in the portal under „Zugänge“.")


def _forwarded(header, default=""):
    """The first value of a hop-by-hop list header, or `default`."""
    return request.headers.get(header, "").split(",")[0].strip() or default


def site_origin():
    """The origin of the site the gateway is protecting, as the browser
    sees it -- never this container's own host.

    forward_auth calls arrive at identity:8000, so `request.host` is
    useless here; the gateway's X-Forwarded-* headers carry the name the
    caller typed. Absent (a direct call to /verify on the container
    network) yields "", and then every Origin counts as foreign -- the
    harmless direction: the only thing that follows is a header on a
    refusal.
    """
    host = _forwarded("X-Forwarded-Host")
    return f'{_forwarded("X-Forwarded-Proto", "https")}://{host}' if host else ""


def foreign_origin():
    """The Origin of a cross-origin browser call, or "".

    "" for a same-origin call (whose refusal needs no CORS header, and
    whose redirect to the login form is exactly right) and for the
    literal `null` an opaque document sends, which no reflected origin
    can help.
    """
    origin = request.headers.get("Origin", "").strip()
    if not origin or origin.lower() == "null":
        return ""
    return "" if origin.lower() == site_origin().lower() else origin


def is_navigation():
    """Is the browser NAVIGATING here, rather than a script calling?

    Fetch metadata, which every current browser sends and no script can
    forge (the Sec- prefix makes it browser-owned). The distinction
    decides whether a refusal may stay a redirect: for a navigation --
    a cross-origin form post, a link -- the login form IS the answer,
    and turning it into a 401 would break a sign-in that works today.
    For a fetch() it is useless: the browser follows the 303, the login
    page answers 200 without CORS headers, and the script reports a CORS
    error on a URL it never called.

    A browser too old to send these headers and posting a form across
    origins is judged a script call and gets a 401. Accepted knowingly:
    it is a narrow case, the message says what to do, and the other
    direction would keep the misleading answer for everybody.
    """
    return (request.headers.get("Sec-Fetch-Mode", "").lower() == "navigate"
            or request.headers.get("Sec-Fetch-Dest", "").lower() == "document")


@app.after_request
def cors_on_refusal(resp):
    """Let a cross-origin caller READ why the gateway refused it."""
    if request.path not in CORS_REFUSAL_PATHS or resp.status_code < 300:
        return resp
    origin = foreign_origin()
    if not origin:
        return resp
    if resp.status_code in (301, 302, 303, 307, 308) and not is_navigation():
        # A machine gets an answer, never a redirect to a login form --
        # the same rule _key_refusal() already holds for a bad key, now
        # applied where the caller presented NO credential at all.
        resp = make_response(CORS_REFUSAL_HINT, 401)
        resp.headers["WWW-Authenticate"] = (
            'Bearer error="invalid_token", error_description="no session and '
            'no API key"')
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.vary.add("Origin")
    resp.headers["Access-Control-Expose-Headers"] = "WWW-Authenticate"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------------------
# PROCEDURE I (RFC-0073 §4): a person through an MCP gateway, carried by
# the platform. The door /platform/mcp/to/<source> exists only on a
# consuming gateway's own site, one block per source of its tenant, and
# its forward_auth asks /verify?act=oaap.mcp.sources:<gateway>&instance=
# <source>&tenant=...&roles=... -- all of it written by appctl, which only
# writes a door for a source of the same tenant that declares `mcp:` and
# is not a rehearsal (RFC-0073 §4.1 check 4 is enforced where the door is
# written; here the tenant is compared once more).
#
# Two credentials, both required, neither enough alone:
#   * the gateway's sources key, limited to EXACTLY that scope -- an
#     unlimited key of an operator does not open the door;
#   * the act token: the person's provider token, exchanged by the gateway
#     for one addressed to the platform's own client of the realm.
# The person comes from the binding {provider, sub} and from nothing the
# gateway says (D4). No binding: refused, nothing created (D5). Any
# failure is a refusal, never a call as the gateway (§8.5).
ACT_KEYS = {}
_ACT_KEYS_LOCK = __import__("threading").Lock()


def _act_keys(issuer):
    """The verifier's key cache for one issuer (one per worker)."""
    with _ACT_KEYS_LOCK:
        keys = ACT_KEYS.get(issuer)
        if keys is None:
            def fetch():
                doc, bad = _discovery(issuer)
                if bad:
                    raise act.Invalid(f"the provider is not readable: {bad}")
                uri = str(doc.get("jwks_uri") or "")
                if not act.same_origin(uri, issuer):
                    raise act.Invalid("the provider names keys on another origin")
                jwks, bad = _back_channel(uri)
                if bad:
                    raise act.Invalid(f"the provider's keys are not readable: {bad}")
                return jwks
            keys = ACT_KEYS[issuer] = act.Keys(fetch)
        return keys


def _sources_key_gateway(scope, target):
    """Step 1 at both MCP doors of a gateway (procedure I, discovery):
    (gw, gateway principal, tenant, None) or (.., refusal).

    The gateway's own key, limited to exactly this door's scope, and the
    source in the gateway's tenant."""
    gw = act.gateway_of(scope)
    if not gw or not target:
        return gw, None, None, ("Forbidden: not an MCP door", 403)
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() != "bearer ":
        return gw, None, None, _key_refusal(
            "invalid_token", "the gateway's sources key is missing")
    token = auth[7:].strip()
    gwuser, _m, refusal = _by_key(token, scope)
    if refusal is not None:
        return gw, None, None, refusal
    m = KEY_TOKEN_RE.fullmatch(token)
    rec = next((k for k in load_keys() if m and k["id"] == m.group(1)), None)
    if not rec or rec.get("instance") != scope \
            or gwuser.get("username") != f"instance:{gw}" \
            or gwuser.get("kind") != "machine":
        return gw, None, None, _key_refusal(
            "insufficient_scope",
            "only this gateway's sources key opens this door", 403)
    want = resolve_tenant(request.args.get("tenant", ""))
    if want is None or resolve_tenant(gwuser.get("tenant")) != want:
        return gw, None, None, (
            "Forbidden: the gateway and the source belong to different tenants", 403)
    return gw, gwuser, want, None


def _verify_act(scope):
    """The forward-auth answer at an MCP gateway's door (procedure I)."""
    target = request.args.get("instance", "")
    # 1. The gateway's own key, limited to exactly this door's scope.
    gw, _gwuser, want, refusal = _sources_key_gateway(scope, target)
    if refusal is not None:
        return refusal
    # 2. The person's credential -- one of two, never both:
    #    the act token (a provider token exchanged for the platform), or
    #    since RFC-0074 the platform's OWN assertion addressed to this
    #    gateway, which the gateway got at a chat's via door (procedure A).
    raw = request.headers.get(act.HEADER, "").strip()
    own = request.headers.get(ACT_ASSERTION_HEADER, "").strip()
    if raw and own:
        return _key_refusal("invalid_request", "an act token and an act "
                            "assertion together: one credential per call")
    if own:
        person, refusal = _act_assertion_person(own, gw, want, target, "mcp.act")
        if refusal is not None:
            return refusal
    else:
        person, refusal = _act_token_person(raw, gw, want, target)
        if refusal is not None:
            return refusal
    if not person.get("active") or person.get("kind", "human") != "human":
        return "Forbidden: this person is deactivated", 403
    return _act_answer(person, target, want, f"instance:{gw}", "mcp.act",
                       "A" if own else "I")


def _act_token_person(raw, gw, want, target):
    """(person, None) from a provider's act token, or (None, refusal)."""
    if not raw:
        return None, _key_refusal("invalid_token", "no act token: procedure I "
                                  "needs a signed-in person's token, exchanged "
                                  "for the platform")
    provider, _secret = tenant_provider(want)
    if not provider:
        return None, ("Forbidden: this tenant has no identity provider", 403)
    try:
        claims = act.check(raw, _act_keys(provider["issuer"]),
                           provider["issuer"], provider.get("client_id", ""))
    except act.Invalid as e:
        audit("mcp.act", want, target, result="denied", who=f"instance:{gw}",
              detail=f"act token refused: {e}")
        return None, _key_refusal("invalid_token", f"act token refused: {e}")
    # The person behind it: the binding, and nothing else (D4, D5).
    person = idp.find_binding(load_users(), idp.provider_key(provider),
                              str(claims.get("sub") or ""), want)
    if person is None:
        audit("mcp.act", want, target, result="denied", who=f"instance:{gw}",
              detail="no binding on this node")
        return None, ("Diese Person hat sich an diesem Ort noch nie angemeldet "
                      "— einmal im Portal anmelden.", 403)
    return person, None


def _act_assertion_person(raw, audience, want, target, event):
    """(person, None) from the platform's own assertion, or (None, refusal).

    RFC-0074 §3.2: a token the platform addressed to `audience` -- the
    instance presenting it -- checked with the platform's own key. The
    person is the record with that id in that tenant; a person, active.
    No fallback: anything else is 401/403, never the caller itself."""
    claims, why = assertion.check(assertion_key(), raw, audience)
    if claims is None:
        audit(event, want, target, result="denied", who=f"instance:{audience}",
              detail=f"act assertion refused: {why}")
        return None, _key_refusal("invalid_token", f"act assertion refused: {why}")
    if claims.get("ten") != want:
        audit(event, want, target, result="denied", who=f"instance:{audience}",
              detail="act assertion of another tenant")
        return None, _key_refusal("invalid_token", "act assertion refused: it "
                                  "belongs to another tenant")
    person = next((u for u in load_users() if u.get("id") == claims.get("sub")),
                  None)
    if (not person or person.get("kind", "human") != "human"
            or not person.get("active", True)
            or resolve_tenant(person.get("tenant")) != want):
        audit(event, want, target, result="denied", who=f"instance:{audience}",
              detail="the person of the assertion is not here, not active, "
                     "or not a person")
        return None, ("Forbidden: this person is not entitled here", 403)
    return person, None


def _act_answer(person, target, want, who, event, procedure):
    """Maintenance and route of `target` against the person, the audit
    line, and the six headers with the assertion addressed to `target`."""
    maint = maintenance_of(target)
    if maint is not None and not may_pass_maintenance(person, maint):
        return maintenance_response(maint)
    # The target's route, exactly as for a session (fresh, every call).
    required = request.args.get("roles", "")
    groups = request.args.get("groups", "")
    route_refusal = ""
    if required and not set(required.split(",")) & set(person["roles"]):
        route_refusal = "Forbidden: missing role"
    elif (groups and "server_admin" not in person["roles"]
            and not set(groups.split(",")) & set(person.get("groups") or [])):
        route_refusal = "Forbidden: not in a visibility group for this app"
    elif resolve_tenant(person.get("tenant")) != want:
        route_refusal = "Forbidden: this app belongs to another tenant"
    if route_refusal:
        # Every act is in the tenant's log (§8.7), the refused ones too.
        audit(event, want, target, result="denied", who=who,
              detail=f"for {person['username']} ({procedure}): {route_refusal}")
        return route_refusal, 403
    audit(event, want, target, who=who,
          detail=f"for {person['username']} ({procedure})")
    # The six headers of a person (spec 2.3), the assertion addressed to
    # the target -- built by the same function as for a session.
    return "", 204, identity_headers(person, target)


# ---------------------------------------------------------------------------
# DISCOVERY (RFC-0073 §16, D14/D15): a gateway reads a source's catalog
# without a person. The door /platform/mcp/discover/<source> sits next to
# the door of procedure I on the gateway's own site; its forward_auth asks
# /verify?discover=oaap.mcp.sources:<gateway>&instance=<source>&... and
# carries the request body base64-encoded in DISCOVER_HEADER
# (appctl.mcp_discover_lines; a header carries no line break).
# The body is PARSED here -- never matched as text: a nested "method" or a
# \u escape defeats every pattern. Only the catalog set passes; the app
# sees the gateway's machine principal and no assertion (spec 2.11).
DISCOVER_HEADER = "X-OAAP-MCP-Request"
DISCOVER_MAX_BYTES = 8192
DISCOVER_METHODS = frozenset({
    "initialize", "notifications/initialized", "ping", "tools/list",
    "resources/list", "resources/templates/list", "prompts/list"})
DISCOVER_UI_SCHEME = "ui://"


def _no_duplicate_keys(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"duplicate key {k!r}")
        seen[k] = v
    return seen


def discover_body(b64):
    """The request body from the door's header (strict base64, UTF-8):
    '' for none, None when it does not decode."""
    if not b64:
        return ""
    if len(b64) > (DISCOVER_MAX_BYTES * 4) // 3 + 8:
        return None
    try:
        return base64.b64decode(b64, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def discover_refusal(http_method, raw):
    """'' when this request may pass the discovery door, else why not.
    `raw` is the decoded body; None means the header did not decode.

    POST with exactly one JSON-RPC 2.0 request object whose method is in
    DISCOVER_METHODS; DELETE (closing the session) without a body. Every
    other shape -- a call, a read, a batch, a response, a GET, a duplicate
    key, more than DISCOVER_MAX_BYTES -- is refused. Pure, for the tests."""
    http_method = (http_method or "").upper()
    if raw is None:
        return "the request body did not arrive intact"
    if http_method == "DELETE":
        return "" if not raw else "a DELETE carries no body"
    if http_method != "POST":
        return f"{http_method or 'this method'} is not a catalog request"
    if not raw:
        return "no request body reached the check"
    if len(raw.encode("utf-8", "surrogatepass")) > DISCOVER_MAX_BYTES:
        return "the request is larger than a catalog request"
    try:
        msg = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError):
        return "the request is not one JSON object"
    if not isinstance(msg, dict):
        return "a batch or a bare value is not a catalog request"
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return "not a JSON-RPC 2.0 request"
    if msg["method"] == "resources/read":
        # The views of MCP Apps (RFC-0075) are part of the catalog: the
        # gateway reads and pins what a tool names. ui:// and nothing else,
        # and no parameter besides the URI (Jörg, 2026-11-18, §16 D14).
        p = msg.get("params")
        uri = p.get("uri") if isinstance(p, dict) else None
        if not (isinstance(uri, str) and uri.startswith(DISCOVER_UI_SCHEME)
                and len(uri) > len(DISCOVER_UI_SCHEME)
                and set(p) <= {"uri", "_meta"}):
            return "resources/read passes only for a view (ui://)"
        return ""
    if msg["method"] not in DISCOVER_METHODS:
        return f"{msg['method']} is not a catalog request"
    return ""


def _verify_discover(scope):
    """The forward-auth answer at a gateway's discovery door (§16)."""
    target = request.args.get("instance", "")
    gw, gwuser, want, refusal = _sources_key_gateway(scope, target)
    if refusal is not None:
        return refusal
    # No person at this door, and no credential that would name one.
    if request.headers.get(act.HEADER, "").strip() \
            or request.headers.get(ACT_ASSERTION_HEADER, "").strip():
        return _key_refusal("invalid_request", "the discovery door carries "
                            "no person: neither an act token nor an assertion")
    raw = discover_body(request.headers.get(DISCOVER_HEADER, ""))
    why = discover_refusal(request.headers.get("X-Forwarded-Method", ""), raw)
    method = ""
    if not why and raw:
        method = json.loads(raw)["method"]
    who = f"instance:{gw}"
    if why:
        audit("mcp.discover", want, target, result="denied", who=who,
              detail=why[:200])
        return f"Forbidden: {why} (RFC-0073 §16)", 403
    maint = maintenance_of(target)
    if maint is not None and not may_pass_maintenance(gwuser, maint):
        return maintenance_response(maint)
    # The source's route, against the gateway's own principal (D15).
    required = request.args.get("roles", "")
    groups = request.args.get("groups", "")
    if required and not set(required.split(",")) & set(gwuser["roles"]):
        why = "the gateway's principal lacks a role of the source's route"
    elif groups and not set(groups.split(",")) & set(gwuser.get("groups") or []):
        why = "the gateway's principal is in no visibility group of the source"
    if why:
        audit("mcp.discover", want, target, result="denied", who=who, detail=why)
        return f"Forbidden: {why}", 403
    # One line per session opened, not per page of a list.
    if method == "initialize":
        audit("mcp.discover", want, target, who=who, detail="catalog read")
    return "", 204, identity_headers(gwuser, "")


# ---------------------------------------------------------------------------
# PROCEDURE A (RFC-0074 §3.2): a chat acts at its tenant's MCP gateway as
# the person speaking to it. The door /platform/mcp/via/<gateway>/ exists
# only on the site of an instance declaring `mcp_client`, one block per
# gateway of its tenant; its forward_auth asks /verify?via=oaap.mcp.client:
# <chat>&instance=<gateway>&tenant=...&roles=... -- all of it written by
# appctl. Two credentials, both required, neither enough alone:
#   * the chat's client key, limited to EXACTLY that scope;
#   * the assertion the platform gave the chat for this person, addressed
#     to the chat, copied unchanged into X-OAAP-Act-Assertion.
# The answer carries the person's six headers with a NEW assertion
# addressed to the gateway: a credential addressed to the chat is never
# used at the gateway (the rule of RFC-0073 §4.2).
ACT_ASSERTION_HEADER = "X-OAAP-Act-Assertion"
MCP_CLIENT_PREFIX = "oaap.mcp.client:"
# RFC-0104 §4: the same door to the tenant's model gateway. One check for
# both kinds; only the audit word differs.
AI_CLIENT_PREFIX = "oaap.ai.client:"
VIA_CLIENT_KINDS = ((MCP_CLIENT_PREFIX, "mcp.via"), (AI_CLIENT_PREFIX, "ai.via"))


def _verify_via(scope):
    """The forward-auth answer at a chat's via door (procedure A)."""
    target = request.args.get("instance", "")
    chat, what = "", ""
    for prefix, word in VIA_CLIENT_KINDS:
        chat = act.gateway_of(scope, prefix)
        if chat:
            what = word
            break
    if not chat or not target:
        return "Forbidden: not a client door", 403
    # 1. The chat's own key, limited to exactly this door's scope.
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() != "bearer ":
        return _key_refusal("invalid_token", "the chat's client key is missing")
    token = auth[7:].strip()
    chatuser, _m, refusal = _by_key(token, scope)
    if refusal is not None:
        return refusal
    m = KEY_TOKEN_RE.fullmatch(token)
    rec = next((k for k in load_keys() if m and k["id"] == m.group(1)), None)
    if not rec or rec.get("instance") != scope \
            or chatuser.get("username") != f"instance:{chat}" \
            or chatuser.get("kind") != "machine":
        return _key_refusal("insufficient_scope",
                            "only this chat's client key opens this door", 403)
    want = resolve_tenant(request.args.get("tenant", ""))
    if want is None or resolve_tenant(chatuser.get("tenant")) != want:
        return "Forbidden: the chat and the gateway belong to different tenants", 403
    # 2. The person: the platform's assertion, addressed to the chat (§5.1),
    #    never an act token -- a provider token has no business here.
    if request.headers.get(act.HEADER, "").strip():
        return _key_refusal("invalid_request", "procedure A takes the "
                            "platform's assertion, not a provider token")
    own = request.headers.get(ACT_ASSERTION_HEADER, "").strip()
    if not own:
        return _key_refusal("invalid_token", "no act assertion: procedure A "
                            "needs the assertion of the person speaking to the chat")
    person, refusal = _act_assertion_person(own, chat, want, target, what)
    if refusal is not None:
        return refusal
    return _act_answer(person, target, want, f"instance:{chat}", what, "A")


OTHER_TENANT_PAGE = _HEAD + "<title>Anderer Mandant — OAAP</title>" + _CARD_STYLE \
    + "{{ theme_style }}" + _MARK_SVG.join([
        "<body><div class='card'>",
        """<h1>Anderer Mandant</h1>
<p>Diese Anwendung gehört zu einem anderen Mandanten als dein Konto
   <strong>{{ who }}</strong>.</p>
<form method="get" action="/auth/login">
{% if next %}<input type="hidden" name="next" value="{{ next }}">{% endif %}
{% if tenant %}<input type="hidden" name="tenant" value="{{ tenant }}">{% endif %}
  <button>Mit anderem Konto anmelden</button>
</form>
<p class="hint">Deine bisherige Anmeldung bleibt bestehen.</p>
</div></body></html>"""])


def _other_tenant_refusal(user):
    """RFC-0137 stage 0: a person reaching another tenant's instance. A
    browser navigating gets a page with the way to the right sign-in; a
    script the sentence, as before."""
    if not is_navigation():
        return "Forbidden: this app belongs to another tenant", 403
    target = _return_target(_requested_uri())
    return render_template_string(
        OTHER_TENANT_PAGE, who=user.get("username", ""),
        next=target if target and target != "/" else "",
        tenant=request.args.get("tenant", "")), 403


@app.get("/verify")
def verify():
    """Forward-auth endpoint for the gateway (RFC-0002 default deny).

    Optional ?roles=a,b restricts the route to users holding at least
    one of the given roles (route-level authorization from the app
    manifest, spec oaap.apps.runtime 2.4). Optional ?groups=a,b is an
    ADDITIONAL restriction from the instance's visibility setting
    (RFC-0007): the caller needs at least one of the listed groups,
    unless they hold server_admin (RFC-0008's platform-wide bypass —
    the true administrator sees every instance regardless of
    visibility). Roles and groups always come from the current user
    store, never from the session (spec 2.3).

    Since RFC-0027 the caller may present a session cookie OR an API
    key; resolve_principal() answers which principal it is, and
    EVERYTHING BELOW IS UNCHANGED for both. Optional ?instance=<key>
    lets a key be limited to one app.
    """
    # RFC-0073 procedure I: an MCP gateway's door. The parameter comes from
    # the generated gateway config, never from a client (forward_auth's
    # `uri` is written by appctl), and it switches to a check of its own.
    if request.args.get("act"):
        return _verify_act(request.args.get("act", ""))
    if request.args.get("discover"):
        return _verify_discover(request.args.get("discover", ""))
    if request.args.get("via"):
        return _verify_via(request.args.get("via", ""))
    # RFC-0135: a gate's delivery or reading -- its own check, never a session
    if request.args.get("gate"):
        return _verify_gate(request.args.get("gate", ""))
    user, _method, refusal = resolve_principal(
        request.args.get("instance", ""))
    # RFC-0059: before anything else, so an anonymous visitor sees the
    # "back soon" page rather than a login form they could not use.
    maint = maintenance_of(request.args.get("instance", ""))
    if maint is not None and not may_pass_maintenance(
            user if refusal is None else None, maint):
        return maintenance_response(maint)
    if refusal is not None:
        return refusal
    required = request.args.get("roles", "")
    if required and not set(required.split(",")) & set(user["roles"]):
        return "Forbidden: missing role", 403
    required_groups = request.args.get("groups", "")
    if (required_groups and "server_admin" not in user["roles"]
            and not set(required_groups.split(",")) & set(user["groups"])):
        return "Forbidden: not in a visibility group for this app", 403
    # The tenant boundary (oaap.core.tenant 3.1), enforced here and
    # nowhere else: the instance's tenant arrives as a parameter from
    # the generated gateway config, and a session from another tenant is
    # refused BEFORE the app is reached. An app that filtered by tenant
    # itself would be one bug away from a leak between customers.
    #
    # server_admin passes (RFC-0022 D5: the operator may reach
    # everything, and the audit log is the counterweight, not a barrier
    # that would be a lie). Comparison is on the RESOLVED value on both
    # sides, so an instance naming a tenant this node does not have
    # matches nobody -- fail closed, exactly as spec 2.5 requires.
    required_tenant = request.args.get("tenant", "")
    if required_tenant and "server_admin" not in user["roles"]:
        want = resolve_tenant(required_tenant)
        mine = resolve_tenant(user.get("tenant"))
        if want is None or mine is None or want != mine:
            return _other_tenant_refusal(user)
    # Spec 2.11: an assertion says a PERSON is at the screen. A key is not
    # that, whoever it belongs to, so it gets the header empty.
    hdrs = identity_headers(user, "" if _method == "key" else request.args.get("instance", ""))
    # RFC-0142 §4a, stage 2b: a phone paired from another node's app. The
    # gateway's /m/api door copies this one header to the portal, which
    # answers CORS for exactly this origin -- no other caller has it.
    home = (getattr(g, "device", None) or {}).get("home", "") if _method == "device" else ""
    if home:
        hdrs[DEVICE_ORIGIN_HEADER] = home
    # RFC-0142 §6, stage 3: an action from the phone carries the passkey's
    # answer. Checked here, where the passkey is; the portal learns only
    # which action was confirmed. A wrong answer stops the call.
    proof = request.headers.get(DEVICE_PROOF_HEADER, "") if _method == "device" else ""
    if proof:
        confirmed, why = _device_proof(proof, user)
        if why:
            return _device_json({"ok": False, "error": why}, 403)
        hdrs[DEVICE_CONFIRMED_HEADER] = confirmed
    return "", 204, hdrs


@app.get("/agent-assertion")
def agent_assertion():
    """RFC-0134 D10 (a): the platform answers an instance's question "an
    assertion for the agent whose key I hold, addressed to me".

    Reached only through the reserved /platform/assertion block of an
    instance site, which writes `instance` and `tenant` itself (a client's
    query never arrives). The key must be limited to exactly that instance
    and belong to a machine principal with a fixed claim of the same tenant.
    The answer is the assertion and nothing else; connect checks it like a
    person's. A session is refused: a person's assertion comes with every
    request through the gateway and needs no door."""
    instance = request.args.get("instance", "")
    if not instance:
        return {"error": "no instance"}, 400
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() != "bearer ":
        return {"error": "a machine's key is required"}, 401
    user, method, refusal = _by_key(auth[7:].strip(), instance)
    if refusal is not None:
        return refusal
    m = KEY_TOKEN_RE.fullmatch(auth[7:].strip())
    rec = next((k for k in load_keys() if m and k["id"] == m.group(1)), None)
    # _by_key lets an UNscoped key pass anywhere; this door wants the key
    # limited to exactly this instance, so it cannot be used for another.
    if user.get("kind") != "machine" or not rec or rec.get("instance") != instance:
        return {"error": "only a machine's key limited to this instance"}, 403
    want = resolve_tenant(request.args.get("tenant", ""))
    if want is None or resolve_tenant(user.get("tenant")) != want:
        return {"error": "this principal belongs to another tenant"}, 403
    tok = machine_assertion(user, instance)
    if not tok:
        return {"error": "no claim is fixed for this principal "
                         "(oaap machine propagate)"}, 404
    resp = make_response({"assertion": tok, "expires_in": assertion.LIFETIME})
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------- gates (RFC-0135 stage 1)
#
# A gate is a named way in of one tenant, /gate/<name> on the tenant's
# place. appctl writes the gates into gates.json (read-only here) and the
# gateway's blocks: ping and templates come to /gate-door/<name> below,
# a delivery and a reading by ref pass /verify?gate=<tenant>/<name> and
# go on to the gate's target. Both ask gate_access() -- one rule, one
# function.
GATES_FILE = os.environ.get("OAAP_GATES_FILE", "/platform-apps/gates.json")
# stage 2b: the node's counts from the access log, beside gates.json
GATE_STATS_FILE = os.path.join(os.path.dirname(GATES_FILE), "gate-stats.json")
# set by the gateway on the gate door only, after stripping what a client sent
GATE_TENANT_HEADER = "X-OAAP-Gate-Tenant"
GATE_TARGET_HEADER = "X-OAAP-Gate-Target"


def load_gates():
    doc = _load(GATES_FILE, None)
    if not isinstance(doc, dict):
        return gates.empty_store()
    doc.setdefault("gates", {})
    doc.setdefault("processes", {})
    return doc


def _gate_credential():
    """(basic_user or None, token) from Authorization, or None.

    Basic is taken here and nowhere else: the password is the key, the
    user is the gate's user name (RFC-0135 §3). A client's `sap-user`
    header is never read -- it says what SAP believes, not who calls."""
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() == "bearer ":
        return None, auth[7:].strip()
    if auth[:6].lower() == "basic ":
        try:
            raw = base64.b64decode(auth[6:].strip(), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        user, sep, pw = raw.partition(":")
        if not sep:
            return None
        return user, pw
    return None


def gate_access(tid, name):
    """(gate, principal, key record) for a valid access to this gate, or
    None -- for EVERY reason alike (unknown gate, no or wrong credential,
    a key of another gate, of another tenant, an unlimited key, a person),
    so that the address tells a stranger nothing (RFC-0135 D6)."""
    if not tid or not gates.NAME_RE.match(name or ""):
        return None
    gate = load_gates()["gates"].get(gates.gate_key(tid, name))
    cred = _gate_credential()
    if not gate or not cred:
        return None
    buser, token = cred
    # a Basic password that is not our key is not a gate's credential
    if not token.startswith(KEY_PREFIX):
        return None
    if buser is not None and buser != (gate.get("user") or name):
        return None
    sc = gates.scope(tid, name)
    user, _m, refusal = _by_key(token, sc)
    if refusal is not None:
        return None
    m = KEY_TOKEN_RE.fullmatch(token)
    rec = next((k for k in load_keys() if m and k["id"] == m.group(1)), None)
    # _by_key lets an unlimited key pass anywhere; a gate wants exactly its own
    if not rec or rec.get("instance") != sc or user.get("kind") != "machine":
        return None
    if resolve_tenant(user.get("tenant")) != tid:
        return None
    return gate, user, rec


def _gate_wants_json():
    return "application/json" in (request.headers.get("Accept") or "")


def _gate_answer(code, text, doc=None):
    if _gate_wants_json():
        resp = make_response(json.dumps(doc if doc is not None else {"error": text.strip()},
                                        ensure_ascii=False), code)
        resp.headers["Content-Type"] = "application/json; charset=utf-8"
    else:
        resp = make_response(text if text.endswith("\n") else text + "\n", code)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _gate_refusal(name):
    shown = name if gates.NAME_RE.match(name or "") else "?"
    resp = _gate_answer(401, f"Tor {shown}: Anmeldung fehlt oder Schluessel ungueltig")
    resp.headers["WWW-Authenticate"] = f'Basic realm="OAAP-Tor {shown}", charset="UTF-8"'
    return resp


def _gate_process_line(tid, gate, target):
    proc = load_gates()["processes"].get(gates.gate_key(tid, gate.get("process") or ""))
    if not proc:
        return "keiner zugeordnet - Lieferungen werden abgelehnt"
    what = f"Vorgang im Bereich {proc.get('queue') or 'eingang'}"
    if proc.get("label"):
        what = f"{proc['label']} ({what})"
    return what + ("" if target and target != "-" else " - Ziel nicht erreichbar")


def _verify_gate(spec):
    """forward_auth of a gate's delivery and reading (RFC-0135 §3). The
    tenant and the name come from the generated gateway config."""
    tid, _, name = (spec or "").partition("/")
    got = gate_access(tid, name)
    if not got:
        return _gate_refusal(name)
    _gate, user, rec = got
    h = identity_headers(user, "")
    h["X-OAAP-Gate-Access"] = user["username"]
    h["X-OAAP-Gate-Label"] = quote(rec.get("label") or user.get("display_name") or "", safe="")
    return "", 204, h


@app.route("/gate-door/<name>", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
@app.route("/gate-door/<name>/<path:rest>", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
def gate_door(name, rest=""):
    """Ping and templates of a gate (RFC-0135 §4/§5) -- and the answer for
    whatever the gateway sends here because the gate has no target."""
    tid = request.headers.get(GATE_TENANT_HEADER, "").strip()
    if not tid:
        return _gate_answer(404, "nicht gefunden")
    got = gate_access(tid, name)
    if not got:
        return _gate_refusal(name)
    gate, user, rec = got
    target = request.headers.get(GATE_TARGET_HEADER, "").strip()
    rest = rest.strip("/")
    if request.method in ("GET", "HEAD") and rest == "":
        now = _now_iso()
        proc = _gate_process_line(tid, gate, target)
        label = rec.get("label") or user.get("display_name") or user["username"]
        text = gates.ping_text(gate, _label_of(tid) or tid, label, rec.get("expires", ""),
                               proc, now)
        st = ((_load(GATE_STATS_FILE, None) or {}).get("gates") or {}).get(
            gates.gate_key(tid, gate["name"])) or {}
        last = st.get("last_delivery") if isinstance(st, dict) else ""
        text = text.rstrip("\n") + "\nZuletzt angenommen: " + (
            f"{last} (gezaehlt jede Minute)" if last else "noch nie") + "\n"
        return _gate_answer(200, text, {
            "last_delivery": last or "",
            "gate": gate["name"], "tenant": _label_of(tid) or tid, "access": label,
            "expires": rec.get("expires", ""), "process": proc,
            "fields": len(gate["fields"]),
            "required": sum(1 for f in gate["fields"] if f["required"]),
            "template": f"/gate/{gate['name']}/template?form=placeholders",
            "max_kb": gates.BODY_MAX_KB, "now": now})
    if request.method in ("GET", "HEAD") and rest == "template":
        form = request.args.get("form", "sample")
        if form not in gate_openapi.FORMS:
            return _gate_answer(400, "form: sample, placeholders, fields oder openapi")
        if form == "openapi":
            # RFC-0147 §2: the gate's OpenAPI from the same field list; the
            # origin is the place the caller came to (the gateway keeps Host)
            proto = request.headers.get("X-Forwarded-Proto", "https").split(",")[0].strip()
            origin = gate_openapi.origin_of(f"{proto}://{request.host}/gate/")
            resp = make_response(json.dumps(gate_openapi.openapi(gate, origin), indent=2,
                                            ensure_ascii=False) + "\n", 200)
            resp.headers["Content-Type"] = "application/json; charset=utf-8"
            resp.headers["Cache-Control"] = "no-store"
            return resp
        resp = make_response(gates.template(gate["fields"], form), 200)
        resp.headers["Content-Type"] = ("application/json; charset=utf-8" if form == "sample"
                                        else "text/plain; charset=utf-8")
        resp.headers["Cache-Control"] = "no-store"
        return resp
    return _gate_answer(503, f"Tor {gate['name']}: kein Ziel erreichbar "
                             "(Prozess fehlt oder seine Instanz)")


# ------------------------------------------------------------ couplings
# RFC-0136 stage 1: a gate access is handed over as a TICKET with a one-time
# redemption code, not as a shown key. The ticket record lives here, beside
# the keys; it keeps only the SHA-256 of the code and of the browser link.
# The principal is made with the ticket, INACTIVE ("wartet auf Einlösung",
# D4); the key is born at redemption -- before, there is nothing to steal.
# Everything that changes a ticket runs under the user store's lock, so a
# redemption is one step: two calls with one code, one of them gets 410.
COUPLINGS_FILE = os.path.join(DATA_DIR, "couplings.json")
# set by the gateway on the couple door only, after stripping what a client sent
COUPLE_TENANT_HEADER = "X-OAAP-Couple-Tenant"


def load_couplings():
    recs = _load(COUPLINGS_FILE, [])
    return recs if isinstance(recs, list) else []


def _gate_principal_name(users, gate):
    n = 1
    while find_user(users, f"gate-{gate}-{n}"[:40]):
        n += 1
    return f"gate-{gate}-{n}"[:40]


def coupling_create(tid, gate, address, user, label, key_days, window_min, issuer,
                    code_hash, link_hash, trust=None):
    """A ticket for one access to a gate -> its public record. The caller
    (appctl, for the CLI or the portal) made code and link and hands over
    only their hashes; `trust` is what the ticket says about the certificate
    (pin, ca) -- kept so the browser page and the list can show it."""
    if not gates.NAME_RE.match(gate or ""):
        raise ValueError("gate: not a gate name")
    if gates.gate_key(tid, gate) not in load_gates()["gates"]:
        raise ValueError(f"no gate '{gate}' in this tenant")
    for h in (code_hash, link_hash):
        if not coupling.HASH_RE.match(str(h or "")):
            raise ValueError("code and link arrive as SHA-256 (hex)")
    window = coupling.window_minutes(window_min)
    days = int(key_days) if str(key_days or "").isdigit() else KEY_DEFAULT_DAYS
    if not 1 <= days <= KEY_MAX_DAYS:
        raise ValueError(f"key validity: 1 to {KEY_MAX_DAYS} days")
    label = str(label or "").strip()[:80]
    if not label:
        raise ValueError("--label is required")
    now = time.time()
    with users_rw() as users:
        recs = load_couplings()
        if any(r.get("code_hash") == code_hash or r.get("link_hash") == link_hash
               for r in recs):
            raise ValueError("this code was used before -- make a new one")
        # a ticket that ended unredeemed more than 30 days ago leaves the
        # list -- and so does the inactive principal it made, which never
        # held a key (measured on oaap-test: every unredeemed ticket left one)
        kept = coupling.prune(recs, now)
        keyed = {k["principal"] for k in load_keys()}
        for r in recs:
            # only a gate ticket made its own principal; a platform-key
            # ticket names one that was there before (stage 2) and stays
            if r in kept or r.get("state") == "redeemed" \
                    or (r.get("kind") or "gate-access") != "gate-access":
                continue
            u = find_user(users, r.get("principal") or "")
            if u and not u.get("active") and u.get("kind") == "machine" \
                    and u["username"] not in keyed:
                users.remove(u)
        recs = kept
        p = _gate_principal_name(users, gate)
        users.append({"username": p, "display_name": label, "password_hash": "",
                      "kind": "machine", "roles": ["user"], "groups": [],
                      "tenant": tid, "active": False})
        save_users(users)
        rec = {"id": secrets.token_hex(4), "kind": "gate-access", "tenant": tid,
               "gate": gate, "scope": gates.scope(tid, gate), "principal": p,
               "label": label, "address": address or "", "user": user or gate,
               "key_days": days, "code_hash": code_hash, "link_hash": link_hash,
               "issued": coupling.iso(now), "until": coupling.iso(now + window * 60),
               "issuer": issuer or "?", "state": "open",
               "trust": "pin" if (trust or {}).get("pin") else "public"}
        recs = recs + [rec]
        _save(COUPLINGS_FILE, recs)
    audit("coupling.issue", tid, subject=gate, who=issuer or "?",
          detail=f"ticket {rec['id']}, principal {p}, label {label}, until {rec['until']}")
    return coupling.public(rec, _now_iso())


def place_origin(tid):
    """https://<the tenant's place as the platform prints it>, or "" (RFC-0115 §5)."""
    try:
        at = place.canonical_place_host(tid, known_tenants(), _external_host(),
                                        default_tenant_id())
    except Exception:        # noqa: BLE001 -- no address is an answer, not a crash
        at = ""
    return f"https://{at}" if at else ""


def key_coupling_refusal(users, actor_name, principal, roles, instance):
    """Why `actor_name` may not have a key for `principal` with `roles` and
    `instance` -> '' or a sentence. The rules of the people's key door
    (keys_create), asked once at issue and AGAIN at redemption: a ticket
    redeemed in seven days carries the rights its issuer holds then."""
    if str(actor_name or "").startswith("instance:"):
        return app_share_refusal(users, actor_name, principal, roles, instance)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return err or "Nicht berechtigt."
    target = find_user(users, principal or "")
    if not target:
        return f"Diesen Prinzipal gibt es nicht: '{principal}'."
    if not target.get("active", True):
        return f"'{principal}' ist deaktiviert."
    if not may_see(role, actor_tenant, target):
        return "Dieser Prinzipal gehoert zu einem anderen Mandanten."
    if str(principal).startswith(API_PREFIX):
        # RFC-0147 §11: an app client's key -- its own instance, the role user
        ac = target.get("app_client") or {}
        if not ac or instance != ac.get("instance") or sorted(roles or []) != ["user"]:
            return "Ein Abo trägt genau die Rolle user und gilt nur an seiner Instanz."
        why = ""
    else:
        why = door_refusal(principal, instance)
    if not why and str(principal).startswith("client:") and sorted(roles or []) != ["user"]:
        why = "Ein Integrations-Client trägt genau die Rolle user."
    if why:
        return why
    wanted = {r for r in (roles or []) if r in ASSIGNABLE_ROLES}
    if not wanted:
        return "Mindestens eine gueltige Rolle ist erforderlich."
    if wanted & KEY_FORBIDDEN_ROLES:
        return "Ein Schluessel darf server_admin nicht tragen (RFC-0027 D2)."
    excess = wanted - set((find_user(users, actor_name) or {}).get("roles") or [])
    if excess:
        return ("Sie koennen keine Rolle vergeben, die Sie selbst nicht halten: "
                + ",".join(sorted(excess)))
    if not wanted <= set(target.get("roles") or []):
        return (f"'{principal}' haelt diese Rollen selbst nicht: "
                + ",".join(sorted(wanted - set(target.get("roles") or []))))
    return ""


SHARE_NOT_IN_BROWSER = ("Eine Freigabe wird auf der Seite „Eingehende Freigaben“ der Plattform "
                        "des Partners eingelöst, nicht im Browser.")
SHARE_SUMMARY_KEYS = ("root", "root_title", "relations", "types", "groups", "personal",
                      "link", "by")
APP_SHARE_PREFIX = "client:app-"


def app_share_refusal(users, actor_name, principal, roles, instance):
    """RFC-0145 §14.2 (D14, D15): why the app instance `actor_name` may not
    have a share ticket for `principal` -> '' or a sentence. Asked at issue
    and again at redemption, like a person's rights: the instance must still
    be an active machine of the tenant, the tenant must still let apps lay
    shares, and the principal must be that instance's own share client."""
    me = find_user(users, actor_name)
    if not me or me.get("kind") != "machine" or not me.get("active", True):
        return f"'{actor_name}' ist keine Instanz dieses Knotens (mehr)."
    tid = me.get("tenant") or ""
    if not (known_tenants().get(tid) or {}).get("app_shares"):
        return ("Dieser Mandant lässt Apps keine Freigaben anlegen -- der tenant_admin "
                "schaltet es auf der Seite „Freigaben“ ein (RFC-0145 D14).")
    inst = actor_name[len("instance:"):]
    if not str(principal or "").startswith(f"{APP_SHARE_PREFIX}{inst}-"):
        return "Eine App koppelt nur ihre eigenen Freigaben."
    target = find_user(users, principal)
    if not target or target.get("kind") != "machine" or target.get("tenant") != tid:
        return f"Diesen Prinzipal gibt es nicht: '{principal}'."
    if not target.get("active", True):
        return f"'{principal}' ist deaktiviert (die Freigabe ist beendet)."
    if instance != TWIN_SCOPE or sorted(roles or []) != ["user"]:
        return "Eine Freigabe koppelt einen Schlüssel mit der Rolle user, nur für den Zwilling."
    return ""


@app.post("/internal/app-shares")
def app_share_create():
    """RFC-0145 §14.2 (D15): the twin asks for the ticket of a share an app
    laid. The twin has checked the manifest's shape and the root; identity
    checks the instance and the tenant's switch, makes the share's machine
    principal and the ticket (code and link born here), and answers the
    ticket line once -- the key itself is born at redemption."""
    body = request.get_json(force=True, silent=True) or {}
    inst = str(body.get("instance") or "")
    principal = str(body.get("principal") or "")
    actor = f"instance:{inst}"
    if not re.fullmatch(r"client:app-[a-z0-9-]{1,90}", principal) \
            or not principal.startswith(f"{APP_SHARE_PREFIX}{inst}-"):
        return {"error": "Eine App koppelt nur ihre eigenen Freigaben."}, 400
    with users_rw() as users:
        me = find_user(users, actor)
        if not me or me.get("kind") != "machine" or not me.get("active", True):
            return {"error": f"'{inst}' ist keine Instanz dieses Knotens."}, 403
        tid = me.get("tenant") or ""
        if find_user(users, principal) is None:
            users.append({"username": principal, "kind": "machine", "password_hash": "",
                          "display_name": f"Freigabe von {inst}"[:80], "roles": ["user"],
                          "groups": [], "tenant": tid, "active": True})
            save_users(users)
    code, link = coupling.new_code(), coupling.new_link()
    status, ans = coupling_create_key(
        actor, principal, ["user"], TWIN_SCOPE, str(body.get("label") or "Freigabe")[:80],
        365, body.get("window") or 1440, coupling.digest(code), coupling.digest(link),
        kind="twin-share", share=body.get("share"))
    if status != 201:
        return ans, status
    d = dict(ans["coupling"])
    try:
        d.update(coupling.probe_trust(d.get("address", "")[len("https://"):]))
    except Exception:  # noqa: BLE001 -- a public address needs no pin
        pass
    tk = coupling.share_ticket(d, code)
    return {"ok": True, "coupling": d.get("id"), "until": d.get("until"),
            "address": d.get("address"), "ticket": coupling.encode(tk)}, 201


@app.post("/internal/app-shares/end")
def app_share_end():
    """The end of an app's share (the app, its tenant_admin, or the app's
    removal): every key of its principal revoked, the principal
    deactivated -- the partner's next read is refused (RFC-0145 D6)."""
    body = request.get_json(force=True, silent=True) or {}
    principal = str(body.get("principal") or "")
    if not principal.startswith(APP_SHARE_PREFIX):
        return {"error": "Das ist keine Freigabe einer App."}, 400
    n = 0
    for k in load_keys():
        if k.get("principal") == principal and not k.get("revoked"):
            revoke_key(k["id"])
            n += 1
    tid = ""
    with users_rw() as users:
        u = find_user(users, principal)
        if u is not None:
            tid = u.get("tenant") or ""
            u["active"] = False
            save_users(users)
    audit("app_share.end", tid, subject=principal, who=str(body.get("by") or "?")[:80],
          detail=f"{n} key(s) revoked, principal deactivated")
    return {"ok": True, "revoked": n}


def _share_summary(raw):
    """What a twin-share ticket says is shared (RFC-0145 §4) -- the portal
    read it from the twin; kept short, never a secret."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for k in SHARE_SUMMARY_KEYS:
        v = raw.get(k)
        if isinstance(v, str):
            out[k] = v[:200]
        elif isinstance(v, list):
            out[k] = [str(x)[:100] for x in v[:50]]
        elif k == "personal" and isinstance(v, dict):
            # stage 3, D3: the personal attributes that leave, each with its reason
            out[k] = {str(a)[:63]: str(w)[:200] for a, w in list(v.items())[:50]}
        elif isinstance(v, (bool, int)) or v is None:
            out[k] = v
    return out


def coupling_create_key(actor_name, principal, roles, instance, label, key_days,
                        window_min, code_hash, link_hash, kind="platform-key", share=None):
    """A ticket for one platform key (RFC-0136 stage 2, the page „Zugänge“)
    -> (status, answer). The principal is there already -- a person or a
    machine -- and stays as it is; the key is born at redemption with the
    same rules as the people's key door, asked again then (D4). The
    portal made code and link and hands over only their hashes."""
    for h in (code_hash, link_hash):
        if not coupling.HASH_RE.match(str(h or "")):
            return 400, {"error": "Code und Link kommen als SHA-256 (hex)."}
    try:
        window = coupling.window_minutes(window_min)
    except ValueError:
        return 400, {"error": "Fenster: 1 Minute bis 7 Tage."}
    days = str(key_days or "").strip()
    days = int(days) if days.isdigit() else KEY_DEFAULT_DAYS
    if not 1 <= days <= KEY_MAX_DAYS:
        return 400, {"error": f"Gueltigkeit: 1 bis {KEY_MAX_DAYS} Tage."}
    label = str(label or "").strip()[:80]
    if not label:
        return 400, {"error": "Wofür ist der Schlüssel? Die Kopplung braucht eine Bezeichnung."}
    principal = str(principal or "").strip()
    instance = str(instance or "").strip()
    roles = sorted({r for r in (roles or []) if r in ASSIGNABLE_ROLES})
    if kind not in coupling.KEY_KINDS:
        return 400, {"error": "Diese Art der Kopplung gibt es nicht."}
    if kind == "app-client" and not principal.startswith(API_PREFIX):
        return 400, {"error": "Ein Abo koppelt den Schlüssel seines App-Clients (RFC-0147 §11)."}
    if kind != "app-client" and principal.startswith(API_PREFIX):
        return 400, {"error": "Der Schlüssel eines Abos wird als Abo gekoppelt."}
    if kind in coupling.TWIN_KINDS and (not principal.startswith("client:")
                                        or instance != TWIN_SCOPE or roles != ["user"]):
        return 400, {"error": ("Eine Freigabe" if kind == "twin-share" else "Ein Client")
                     + " koppelt den Schlüssel ihres Integrations-Clients, begrenzt auf den "
                       "Zwilling (RFC-0145, RFC-0147)."}
    now = time.time()
    with users_rw() as users:
        role, _at, _e = authority(actor_name)
        why = key_coupling_refusal(users, actor_name, principal, roles, instance)
        target = find_user(users, principal)
        tid = (resolve_tenant((target or {}).get("tenant")) or "") if target else ""
        if why:
            audit("coupling.refused", tid, subject=principal, who=actor_name or "?",
                  role=role, result="refused", detail=f"platform key not issued: {why}"[:200])
            return (403 if target else 404), {"error": why}
        origin = place_origin(tid)
        if not origin:
            return 400, {"error": "Dieser Mandant hat keine äußere Adresse -- eine Kopplung "
                                  "wird dort eingelöst (oaap external oder die Domain "
                                  "des Mandanten)."}
        recs = load_couplings()
        if any(r.get("code_hash") == code_hash or r.get("link_hash") == link_hash
               for r in recs):
            return 400, {"error": "Dieser Code wurde schon benutzt -- bitte neu erzeugen."}
        rec = {"id": secrets.token_hex(4), "kind": kind, "tenant": tid,
               "principal": principal, "roles": roles, "instance": instance,
               "label": label, "address": origin, "key_days": days,
               "code_hash": code_hash, "link_hash": link_hash,
               "issued": coupling.iso(now), "until": coupling.iso(now + window * 60),
               "issuer": actor_name, "state": "open"}
        if kind == "twin-share":
            rec["share"] = _share_summary(share)
        _save(COUPLINGS_FILE, coupling.prune(recs, now) + [rec])
    audit("coupling.issue", tid, subject=principal, who=actor_name, role=role,
          detail=f"ticket {rec['id']}, "
                 f"{ {'twin-share': 'share', 'twin-client': 'twin client', 'app-client': 'app client'}.get(kind, 'platform key')}, "
                 f"roles {','.join(roles)}"
                 + (f", instance {instance}" if instance else "")
                 + f", label {label}, until {rec['until']}")
    pub = coupling.public(rec, _now_iso())
    pub.update(redeem=origin + "/platform/couple/redeem", browser=origin + "/platform/couple/")
    return 201, {"ok": True, "coupling": pub}


def _redeem_key_ticket(users, rec, ip, via):
    """The redemption of a platform-key ticket inside the lock -> (status,
    answer). The issuer's rights are asked again: a tenant_admin who lost
    the role, a principal deactivated, a role taken away -- no key."""
    tid = rec.get("tenant") or ""
    why = key_coupling_refusal(users, rec.get("issuer") or "", rec.get("principal"),
                               rec.get("roles"), rec.get("instance"))
    if why:
        audit("coupling.refused", tid, subject=rec.get("principal"), result="refused",
              who=f"ticket:{rec['id']}", detail=f"{why}, from {ip}"[:200])
        return 410, {"error": coupling.GONE}
    try:
        target = find_user(users, rec["principal"]) or {}
        paths = ((target.get("app_client") or {}).get("paths")
                 if rec.get("kind") == "app-client" else None)
        if rec.get("kind") == "app-client" and not paths:
            raise ValueError("the app client has no paths")
        krec, secret = issue_key(users, rec["principal"], rec["roles"], rec.get("instance") or "",
                                 rec["label"], rec["key_days"], f"coupling:{rec['id']}",
                                 paths=paths)
    except ValueError as e:
        audit("coupling.refused", tid, subject=rec.get("principal"), result="refused",
              who=f"ticket:{rec['id']}", detail=f"key not issued: {e}"[:200])
        return 500, {"error": "Der Schlüssel konnte nicht erzeugt werden."}
    rec.update(state="redeemed", redeemed=_now_iso(), redeemed_from=ip, key_id=krec["id"],
               via=via)
    audit("coupling.redeem", tid, subject=rec["principal"], who=f"ticket:{rec['id']}",
          detail=f"key {krec['id']}, platform key, from {ip}, via {via}, "
                 f"until {krec['expires']}")
    ans = {"kind": rec.get("kind") or "platform-key", "key": secret,
           "principal": rec["principal"], "roles": krec["roles"],
           "instance": krec.get("instance") or "", "address": rec.get("address") or "",
           "expires": krec["expires"], "label": rec["label"],
           "use": "Authorization: Bearer <key>"}
    if rec.get("kind") in coupling.TWIN_KINDS:
        ans["twin"] = (rec.get("address") or "") + "/twin/v1"
    if rec.get("kind") == "twin-share":
        ans["share"] = rec.get("share") or {}
    if rec.get("kind") == "app-client":
        # RFC-0147 §11: the prefixes the key reaches, at the instance
        ans["paths"] = krec.get("paths") or []
    if rec.get("kind") == "twin-client":
        # RFC-0147 §6: both faces of the door, one key
        ans["openapi"] = ans["twin"] + "/openapi.json"
        ans["mcp"] = ans["twin"] + "/mcp"
    return 200, ans


def coupling_redeem(tid, ip, code=None, link=None):
    """(status, answer) of one redemption (§3). 200 with the key once; 410
    for a ticket that is over; 404 for an unknown code -- never which."""
    h = coupling.digest(code if code is not None else link)
    field = "code_hash" if code is not None else "link_hash"
    now = _now_iso()
    with users_rw() as users:
        recs = load_couplings()
        rec = next((r for r in recs if r.get(field) == h and r.get("tenant") == tid), None)
        if rec is None:
            return 404, {"error": coupling.UNKNOWN}, None
        st = coupling.state(rec, now)
        if rec.get("kind") == "twin-share" and code is None:
            # RFC-0145 §4/§8.2: the share's key travels by coupling only, to
            # the partner's platform -- a browser page would show it to a person
            return 400, {"error": SHARE_NOT_IN_BROWSER}, rec
        if rec.get("kind") in coupling.KEY_KINDS:
            if st != "open":
                audit("coupling.refused", tid, subject=rec.get("principal"), result="refused",
                      who=f"ticket:{rec['id']}", detail=f"{st}, from {ip}")
                return 410, {"error": coupling.GONE}, rec
            status, ans = _redeem_key_ticket(users, rec, ip,
                                             "link" if code is None else "code")
            if status == 200:
                _save(COUPLINGS_FILE, recs)
            return status, ans, rec
        gate = load_gates()["gates"].get(gates.gate_key(tid, rec["gate"]))
        u = find_user(users, rec["principal"])
        if st != "open" or not gate or not u:
            why = st if st != "open" else ("gate removed" if not gate else "principal gone")
            audit("coupling.refused", tid, subject=rec["gate"], result="refused",
                  who=f"ticket:{rec['id']}", detail=f"{why}, from {ip}")
            return 410, {"error": coupling.GONE}, rec
        u["active"] = True
        save_users(users)
        try:
            krec, secret = issue_key(users, rec["principal"], ["user"], rec["scope"],
                                     rec["label"], rec["key_days"], f"coupling:{rec['id']}")
        except ValueError as e:
            u["active"] = False
            save_users(users)
            audit("coupling.refused", tid, subject=rec["gate"], result="refused",
                  who=f"ticket:{rec['id']}", detail=f"key not issued: {e}")
            return 500, {"error": "Der Schlüssel konnte nicht erzeugt werden."}, rec
        rec.update(state="redeemed", redeemed=now, redeemed_from=ip, key_id=krec["id"],
                   via="link" if code is None else "code")
        _save(COUPLINGS_FILE, recs)
    audit("coupling.redeem", tid, subject=rec["gate"], who=f"ticket:{rec['id']}",
          detail=f"key {krec['id']}, principal {rec['principal']}, from {ip}, "
                 f"via {rec['via']}, until {krec['expires']}")
    addr = rec.get("address") or ""
    host, _, path = (addr[len("https://"):] if addr.startswith("https://") else "").partition("/")
    user = gate.get("user") or rec["gate"]
    return 200, {"kind": "gate-access", "key": secret, "user": user, "address": addr,
                 "expires": krec["expires"], "label": rec["label"],
                 "sm59": {"host": host, "port": "443", "path": "/" + path if path else "",
                          "user": user, "logon": "basic"}}, rec


def coupling_withdraw(tid, cid, who):
    """Withdraw an open ticket (§5) -> '' or why not. The principal stays
    inactive and never gets a key."""
    now = _now_iso()
    with users_rw() as users:
        recs = load_couplings()
        rec = next((r for r in recs if r.get("id") == cid and r.get("tenant") == tid), None)
        if rec is None:
            return f"no coupling '{cid}' in this tenant"
        if coupling.state(rec, now) != "open":
            return f"coupling '{cid}' is not open ({coupling.state(rec, now)})"
        rec.update(state="withdrawn", withdrawn=now, withdrawn_by=who or "?")
        # a platform-key ticket names a principal that was there before it --
        # a person, perhaps: withdrawing the ticket leaves it as it is
        u = find_user(users, rec["principal"]) \
            if (rec.get("kind") or "gate-access") == "gate-access" else None
        if u and not any(k["principal"] == rec["principal"] for k in load_keys()):
            u["active"] = False
            save_users(users)
        _save(COUPLINGS_FILE, recs)
    audit("coupling.withdraw", tid, subject=rec.get("gate") or rec.get("principal"),
          who=who or "?",
          detail=f"ticket {cid}, principal {rec['principal']}")
    return ""


def _couple_json(code, doc):
    resp = make_response(json.dumps(doc, ensure_ascii=False), code)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _couple_tenant():
    return request.headers.get(COUPLE_TENANT_HEADER, "").strip()


def _couple_blocked(ip):
    return _login_blocked(f"couple|{ip}")


COUPLE_PAGE = _HEAD + "<title>Kopplung — OAAP</title>" + _CARD_STYLE + "{{ theme_style }}" \
    + _MARK_SVG.join(["<body><div class='card'>", """
<h1>Kopplung{% if rec %}: {{ rec.label }}{% endif %}</h1>
{% if error %}<p class="err">{{ error }}</p>
{% elif key %}
  <p class="ok">Der Schlüssel ist erzeugt. <strong>Er wird nur jetzt angezeigt</strong> —
  diese Seite lässt sich nicht noch einmal öffnen.</p>
  <p><code style="word-break:break-all;font-size:1.05rem">{{ key }}</code></p>
  <p class="hint">Gültig bis {{ ans.expires[:10] }}.</p>
  {% if ans.kind == "twin-client" %}
  <h2>Verwendung</h2>
  <p>Als Kopfzeile <code>Authorization: Bearer &lt;Schlüssel&gt;</code>, am besten aus der
  Variablen <code>OAAP_TWIN_KEY</code>. Derselbe Schlüssel gilt für beide Wege in den Zwilling:</p>
  <p>REST <code>{{ ans.twin }}</code> · Beschreibung <code>{{ ans.openapi }}</code><br>
  MCP <code>{{ ans.mcp }}</code> -- für KI-Clients und Agenten.</p>
  <p class="hint">Er handelt als <code>{{ ans.principal }}</code> mit genau den Typen, die
  der Mandant diesem Client gibt.</p>
  {% elif ans.kind == "platform-key" %}
  <h2>Verwendung</h2>
  <p>Als Kopfzeile <code>Authorization: Bearer &lt;Schlüssel&gt;</code> an
  <code>{{ ans.address }}</code>{% if ans.instance %}, begrenzt auf
  <code>{{ ans.instance }}</code>{% endif %}. Er handelt als <code>{{ ans.principal }}</code>
  mit den Rollen {{ ans.roles|join(", ") }}.</p>
  {% else %}
  <h2>In SAP: SM59, Verbindungstyp G</h2>
  <p>Zielhost <code>{{ ans.sm59.host }}</code> · Servicenummer <code>443</code>, SSL aktiv<br>
  Pfadpräfix <code>{{ ans.sm59.path }}</code><br>
  Anmeldung: Basis-Authentifizierung · Benutzer <code>{{ ans.user }}</code> ·
  Passwort = der Schlüssel oben</p>
  <p class="hint">Der Verbindungstest ist der Ping. Die Vorlage zum Befüllen:
  <code>{{ ans.address }}/template?form=placeholders</code></p>
  {% endif %}
{% else %}
  {% if rec.kind == "twin-client" %}
  <p>Hier entsteht der Schlüssel <strong>{{ rec.label }}</strong> des Integrations-Clients
  <code>{{ rec.principal }}</code> für den Zwilling an {{ rec.address }} -- über REST und MCP.</p>
  {% elif rec.kind == "platform-key" %}
  <p>Hier entsteht ein Schlüssel <strong>{{ rec.label }}</strong> für
  <code>{{ rec.principal }}</code> an {{ rec.address }}{% if rec.instance %}, begrenzt auf
  <code>{{ rec.instance }}</code>{% endif %}.</p>
  {% else %}
  <p>Hier entsteht der Schlüssel für den Zugang <strong>{{ rec.label }}</strong>
  zum Tor <code>{{ rec.gate }}</code> ({{ rec.address }}).</p>
  {% endif %}
  <p class="hint">Erst der Knopf erzeugt ihn — und nur einmal. Danach ist dieser Link
  verbraucht. Gültig bis {{ rec.until.replace("T", " ")[:16] }} UTC.</p>
  <form method="post"><button>Schlüssel jetzt erzeugen</button></form>
{% endif %}
</div></body></html>"""])


def _couple_page(status, **kw):
    kw.setdefault("rec", None)
    kw.setdefault("error", None)
    kw.setdefault("key", None)
    kw.setdefault("ans", None)
    resp = make_response(render_template_string(COUPLE_PAGE, **kw), status)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@app.post("/couple-door/redeem")
def couple_redeem():
    """The redemption door (§3): POST {"code": ...}, JSON or form, no login."""
    tid = _couple_tenant()
    if not tid:
        return _couple_json(404, {"error": coupling.UNKNOWN})
    ip = _throttle_client()
    if _couple_blocked(ip):
        return _couple_json(429, {"error": "Zu viele Versuche — bitte später noch einmal."})
    body = request.get_json(silent=True) if request.is_json else None
    code = str(((body if isinstance(body, dict) else None) or request.form).get("code") or "")
    code = "".join(code.split())[:200]
    if not coupling.CODE_RE.match(code):
        _login_failed(f"couple|{ip}")
        return _couple_json(404, {"error": coupling.UNKNOWN})
    status, ans, _rec = coupling_redeem(tid, ip, code=code)
    if status == 404:
        _login_failed(f"couple|{ip}")
    return _couple_json(status, ans)


@app.route("/couple-door/<link>", methods=["GET", "HEAD"])
def couple_link_page(link):
    """The browser link (§3, D5): shows what will be made and a button --
    nothing is redeemed here, so a link preview spends nothing (F3)."""
    tid = _couple_tenant()
    ip = _throttle_client()
    if not tid or not coupling.LINK_RE.match(link or ""):
        return _couple_page(404, error=coupling.UNKNOWN)
    if _couple_blocked(ip):
        return _couple_page(429, error="Zu viele Versuche — bitte später noch einmal.")
    h = coupling.digest(link)
    rec = next((r for r in load_couplings()
                if r.get("link_hash") == h and r.get("tenant") == tid), None)
    if rec is None:
        _login_failed(f"couple|{ip}")
        return _couple_page(404, error=coupling.UNKNOWN)
    if coupling.state(rec, _now_iso()) != "open":
        return _couple_page(410, error=coupling.GONE)
    if rec.get("kind") == "twin-share":
        return _couple_page(400, error=SHARE_NOT_IN_BROWSER)
    return _couple_page(200, rec=rec)


@app.post("/couple-door/<link>")
def couple_link_redeem(link):
    """The click: redeem by the link, show the key once."""
    tid = _couple_tenant()
    ip = _throttle_client()
    if not tid or not coupling.LINK_RE.match(link or ""):
        return _couple_page(404, error=coupling.UNKNOWN)
    if _couple_blocked(ip):
        return _couple_page(429, error="Zu viele Versuche — bitte später noch einmal.")
    status, ans, rec = coupling_redeem(tid, ip, link=link)
    if status == 404:
        _login_failed(f"couple|{ip}")
    if status != 200:
        return _couple_page(status, rec=rec, error=ans.get("error"))
    return _couple_page(200, rec=rec, key=ans["key"], ans=ans)


@app.post("/internal/couplings")
def couplings_create():
    """A platform-key ticket (RFC-0136 stage 2) for the portal's page
    „Schlüssel ausstellen“. Same rules as POST /internal/keys, judged from
    the actor's own record; the portal sends only the hashes."""
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    role, _t, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    status, ans = coupling_create_key(
        actor_name, body.get("principal"), body.get("roles") or [], body.get("instance"),
        body.get("label"), body.get("days"), body.get("window"),
        body.get("code_hash"), body.get("link_hash"),
        kind=body.get("kind") or "platform-key", share=body.get("share"))
    return ans, status


@app.post("/internal/couplings/<cid>/withdraw")
def couplings_withdraw(cid):
    """Withdraw an open platform-key ticket from the page „Kopplungen“ (a
    gate's ticket goes through the host, `oaap gate withdraw`). A
    tenant_admin withdraws in their own tenant, a server_admin anywhere."""
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    rec = next((r for r in load_couplings() if r.get("id") == str(cid)), None)
    if rec is None or (role == "tenant_admin" and rec.get("tenant") != actor_tenant):
        return {"error": "Diese Kopplung gibt es hier nicht."}, 404
    if rec.get("kind") not in coupling.KEY_KINDS:
        return {"error": "Die Kopplung eines Tors zieht die Seite „Tore“ zurück."}, 400
    why = coupling_withdraw(rec.get("tenant") or "", rec["id"], actor_name)
    if why:
        return {"error": "Diese Kopplung ist nicht mehr offen."}, 409
    return {"ok": True}


@app.get("/internal/couplings")
def couplings_list():
    """The tickets this actor may see (§5): a server_admin every tenant, a
    tenant_admin their own -- judged from the actor's own record."""
    actor_name = _actor(request.args)
    if not actor_name:
        return {"error": "actor fehlt."}, 400
    role, actor_tenant, _err = authority(actor_name)
    now = _now_iso()
    recs = [coupling.public(r, now) for r in load_couplings()
            if role == "server_admin" or (role == "tenant_admin" and actor_tenant
                                           and r.get("tenant") == actor_tenant)]
    recs.sort(key=lambda r: r.get("issued") or "", reverse=True)
    return {"couplings": recs, "scope": role or "self"}


@app.get("/auth/login")
def login_form():
    away = login_handoff(_return_target(request.args.get("next", "")))
    if away:
        return redirect(away, code=303)
    return render_template_string(
        LOGIN_PAGE, error=None, has_users=_has_people(load_users()),
        provider=login_provider_label(),
        next=_return_target(request.args.get("next", "")),
        signed_in=signed_in_names())


@app.post("/auth/login")
def login():
    users = load_users()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    # Validated again on the way out, not only on the way in: the form
    # travels through the visitor's browser, so what comes back is an
    # input like any other (RFC-0040 D5).
    target = _return_target(request.form.get("next", ""))
    throttle_key = f"{_client_ip()}|{username}"
    if _login_blocked(throttle_key):
        return render_template_string(
            LOGIN_PAGE, error="Zu viele Fehlversuche — bitte eine Minute warten.",
            has_users=_has_people(users), provider=login_provider_label(),
            next=target), 429
    u = find_user(users, username)
    # Generic error either way — no username enumeration (spec 4.4).
    # A machine principal has no password (RFC-0027 3.1) and must not
    # be able to acquire a session by any route -- said explicitly here
    # rather than relying on check_password_hash refusing an empty
    # stored hash, which is a library behaviour, not a decision of ours.
    # A record that has no local password cannot acquire a local
    # session -- said out loud, not left to what check_password_hash
    # does with an empty string. Since RFC-0041 that is not only the
    # machine principals of RFC-0027 but every person a realm
    # introduced: "never falls back to a local password for a
    # realm-backed identity" (RFC-0041 3) is only true if the fallback
    # does not exist, and it is asked here as a FUNCTION so a test can
    # run the rule instead of reading it.
    if (u and u["active"] and u.get("kind", "human") != "machine"
            and idp.has_local_password(u)
            and check_password_hash(u["password_hash"], password)):
        _login_succeeded(throttle_key)
        _add_account(u)   # RFC-0137: beside the browser's other sign-ins
        print(f"login ok: {u['username']} from {_client_ip()}", flush=True)
        if u.get("must_change_password"):
            # RFC-0046 §6.2: straight to the one page this session may
            # use, carrying the place they were going.
            return redirect("/auth/password" + (
                "?next=" + quote(target, safe="") if target else ""),
                code=303)
        # Back to where they were going, or the start page (RFC-0040
        # §5). The instance always survived, because the browser stays
        # on the same hostname; the path and query did not, which is
        # what turned every invitation link into a landing on "/".
        return redirect(target or "/", code=303)
    _login_failed(throttle_key)
    print(f"login failed: '{username}' from {_client_ip()}", flush=True)
    return render_template_string(
        LOGIN_PAGE, error="Benutzername oder Passwort ist falsch.",
        has_users=_has_people(users), provider=login_provider_label(), next=target
    ), 401


# ---------------------------------------------------------------------------
# LOGGING IN THROUGH A TENANT'S OWN IDENTITY PROVIDER (RFC-0041)
#
# K1: the relying party is Identity, not the gateway. Everything an
# OIDC client needs is already here -- /auth/* on every entry point,
# the session cookie, the throttle, the return target -- and the
# gateway has none of it.
#
# Worth saying plainly, because it is what keeps the blast radius
# small: this is NOT a third method in resolve_principal(). It is a
# second way to ESTABLISH the session that method 1 already reads.
# Nothing downstream -- /verify, the headers, the tenant boundary, an
# app -- can tell the difference, and that is RFC-0040 6's promise
# ("the app never sees the provider") held structurally rather than by
# discipline.
#
# The client secret is NOT in tenants.json: that file is world-readable
# on the node and travels in a tenant archive. It lives in a 0600 file
# of its own, written by appctl on the host and mounted READ-ONLY here
# -- its own mount rather than a corner of /platform-apps, so that the
# portal, which mounts that directory too, is structurally unable to
# see it (RFC-0041 3: never visible to an app, and the fewer readers
# the shorter the sentence stays true).
IDP_SECRETS_FILE = "/platform-idp/secrets.json"
OIDC_DISCOVERY_TTL = int(os.environ.get("OAAP_OIDC_DISCOVERY_TTL", "300"))
# How long an expired description may still be used while a fresh one is
# fetched behind it. A provider's description changes with an upgrade, not
# between two logins; a day bounds how long a vanished one is believed.
OIDC_DISCOVERY_STALE = 86400
OIDC_HTTP_TIMEOUT = 8
_discovery_cache = {}
_discovery_lock = __import__("threading").Lock()
_discovery_busy = {}          # issuer -> Event of the one fetch under way


def tenant_provider(tid):
    """(provider object, client secret) for a tenant, or ({}, "")."""
    t = known_tenants().get(tid or "") or {}
    provider = idp.provider_of(t)
    if not provider:
        return {}, ""
    try:
        with open(IDP_SECRETS_FILE, encoding="utf-8") as f:
            held = (json.load(f) or {}).get("providers") or {}
    except (OSError, ValueError):
        held = {}
    return provider, str((held.get(tid) or {}).get("client_secret") or "")


def login_tenant():
    """Which tenant's provider THIS entry point offers (K5).

    The host decides, exactly as it decides the face: a login through
    `hbvp.<node>` goes to the hbvp realm and produces a principal in
    the hbvp tenant. The same human arriving through `cls.<node>` is a
    different principal in a different tenant -- RFC-0022 D3 made
    operational instead of theoretical.

    None means "this entry point offers nothing", which is the only
    safe answer for a host naming a place this node does not have. The
    node's own apex means the default tenant, whose place IS the apex.
    """
    ext = _external_host()
    tenants = known_tenants()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    dflt = default_tenant_id()
    tid, resolved = place.host_place(request.host, ext, tenants, dflt, now)
    if not resolved:
        return None
    return tid or dflt or ""


def login_provider_label():
    """The wording on the provider button, or "" when there is none."""
    try:
        tid = login_tenant()
        if tid is None:
            return ""
        provider, secret = tenant_provider(tid)
        if not provider or not secret:
            return ""
        return provider.get("label") or "Mit dem Vereinskonto anmelden"
    except Exception:            # noqa: BLE001 -- a broken provider must
        return ""                # never take the password form with it


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects on the back channel.

    A redirect on the token endpoint is a request to send the client
    secret somewhere else, and on the discovery document it is a
    request to be a different issuer. Neither is ever legitimate for a
    provider object that names its issuer exactly (RFC-0041 K3: fail
    loudly, never guess).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _back_channel(url, data=None, headers=None):
    """One back-channel call: (parsed json, refusal sentence).

    Never raises. A provider that is unreachable must produce a
    LEGIBLE refusal, not a stack trace and not a login.
    """
    req = urllib.request.Request(url, data=data, headers=headers or {})
    opener = urllib.request.build_opener(_NoRedirect)
    where = url.split("?")[0]
    try:
        with opener.open(req, timeout=OIDC_HTTP_TIMEOUT) as r:
            return json.loads(r.read(1 << 20).decode("utf-8")), ""
    except urllib.error.HTTPError as e:
        return None, f"{where} antwortete mit {e.code}"
    except ValueError:
        return None, f"{where} antwortete nicht mit JSON"
    except Exception as e:       # noqa: BLE001 -- socket, TLS, DNS, timeout
        return None, (f"{where} ist nicht erreichbar "
                      f"({e.__class__.__name__})")


def _discovery(issuer):
    """The provider's own description of itself: (doc, refusal).

    Cached briefly, because it is asked twice per login and a provider
    is not expected to move between the two. Checked every time it is
    USED, not only when it is fetched: `endpoints_refusal` insists that
    the document names the issuer we configured, to the character.

    0.1.506: a request thread never waits on the back channel when it
    can avoid it. The description is read through the provider's public
    address, and on this node that address is guarded by identity itself
    (the gateway's /throttle): every thread waiting here is one fewer to
    answer that guard. Two synchronous workers waiting on each other held
    the login check of every app of oaapx01 for 8 s at a time (10.12.).
    So: an expired description is used at once and refreshed behind the
    request; only one fetch per issuer runs in a worker, the others wait
    for ITS answer; and a worker warms every provider when it starts.
    """
    now = time.time()
    hit = _discovery_cache.get(issuer)
    if hit and hit[0] > now:
        return hit[1], ""
    if hit and hit[0] + OIDC_DISCOVERY_STALE > now:
        _discovery_behind(issuer)
        return hit[1], ""
    return _discovery_fetch(issuer)


def _discovery_fetch(issuer):
    """The one fetch of `issuer` in this worker: (doc, refusal). A second
    caller waits for the running one instead of starting its own."""
    with _discovery_lock:
        running = _discovery_busy.get(issuer)
        if running is None:
            running = _discovery_busy[issuer] = __import__("threading").Event()
            mine = True
        else:
            mine = False
    if not mine:
        running.wait(OIDC_HTTP_TIMEOUT + 1)
        hit = _discovery_cache.get(issuer)
        if hit:
            return hit[1], ""
        return None, (f"{idp.discovery_url(issuer).split('?')[0]} ist nicht "
                      "erreichbar (eine laufende Abfrage kam ohne Antwort zurück)")
    try:
        doc, bad = _back_channel(idp.discovery_url(issuer))
        if not bad:
            bad = idp.endpoints_refusal(doc, issuer)
        if bad:
            return None, bad
        _discovery_cache[issuer] = (time.time() + OIDC_DISCOVERY_TTL, doc)
        return doc, ""
    finally:
        with _discovery_lock:
            _discovery_busy.pop(issuer, None)
        running.set()


def _discovery_behind(issuer):
    """Refresh `issuer` on a thread of its own, unless a fetch is running."""
    with _discovery_lock:
        if issuer in _discovery_busy:
            return
    __import__("threading").Thread(target=_discovery_fetch, args=(issuer,),
                                   daemon=True).start()


def _discovery_warm(delay=2.0):
    """Every tenant provider's description, once, when a worker starts --
    on a thread of its own, so the guard that the fetch passes through is
    answered by the request threads that are still idle."""
    time.sleep(delay)
    try:
        issuers = {p["issuer"] for p in
                   (idp.provider_of(t) for t in known_tenants().values())
                   if p and p.get("issuer")}
    except Exception as e:       # noqa: BLE001 -- warming is a courtesy
        print(f"discovery: no warm-up ({e.__class__.__name__})", flush=True)
        return
    for issuer in sorted(issuers):
        try:
            _discovery_fetch(issuer)
        except Exception:        # noqa: BLE001
            pass


if os.environ.get("OAAP_IDENTITY_WARM_DISCOVERY") == "1":
    __import__("threading").Thread(target=_discovery_warm, daemon=True).start()


def _oidc_redirect_uri():
    """Where the provider sends the browser back -- absolute, per host.

    Per host on purpose: the tenant address IS the entry point (K5), so
    `hbvp.<node>` and the apex are two redirect URIs and the realm
    registers the one that belongs to it. Built from what the gateway
    forwarded, because inside the container the request arrived on
    http:8000 no matter what the visitor typed.
    """
    scheme = (request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip()
              or request.scheme)
    host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip() \
        or request.host
    return f"{scheme}://{host}/auth/oidc/callback"


def _idp_failed(reason, status=400, who="?", tid="", detail=""):
    """Refuse a provider login: no session, a sentence, a log line."""
    print(f"idp login refused: {reason}", flush=True)
    audit("user.idp-login", tid, who, result="denied", who=who, role="-",
          detail=detail or reason)
    return render_template_string(IDP_FAILED_PAGE, reason=reason), status


@app.get("/auth/oidc/start")
def oidc_start():
    """Send the visitor to their tenant's provider."""
    tid = login_tenant()
    if tid is None:
        return _idp_failed("Diese Adresse gehört zu keinem Mandanten "
                           "dieses Knotens.", 404)
    provider, secret = tenant_provider(tid)
    if not provider or not secret:
        return _idp_failed("Für diesen Zugang ist kein Anmeldedienst "
                           "hinterlegt.", 404, tid=tid)
    doc, bad = _discovery(provider["issuer"])
    if bad:
        return _idp_failed(f"Der Anmeldedienst ist nicht verfügbar: {bad}",
                           502, tid=tid)
    ends = idp.endpoints_of(doc)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    redirect_uri = _oidc_redirect_uri()
    # The whole attempt travels in the (signed) session cookie, so the
    # callback compares against what THIS browser started and not
    # against anything a request could carry.
    session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier,
                       "tenant": tid, "issuer": provider["issuer"],
                       "redirect_uri": redirect_uri,
                       "back": _return_host(request.args.get("back", "")),
                       "next": _return_target(request.args.get("next", ""))}
    params = {"response_type": "code", "scope": "openid profile email",
              "client_id": provider["client_id"],
              "redirect_uri": redirect_uri, "state": state,
              "nonce": nonce, "code_challenge": challenge,
              "code_challenge_method": "S256"}
    hint = _login_hint(request.args.get("login_hint", ""), session["oidc"]["next"])
    if hint:
        params["login_hint"] = hint     # nur das Namensfeld vorbelegt
    query = urlencode(params)
    sep = "&" if "?" in ends["authorize"] else "?"
    return redirect(ends["authorize"] + sep + query, code=303)


def _token_auth(doc, client_id, client_secret, form):
    """How this provider wants the client to prove itself.

    Basic when it is offered (the OIDC default), form fields when only
    those are, and a refusal when neither -- K3's "fail loudly, never
    guess" applied to the one call that carries the secret.
    """
    supported = doc.get("token_endpoint_auth_methods_supported") or \
        ["client_secret_basic"]
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Accept": "application/json"}
    if "client_secret_basic" in supported:
        raw = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(
            raw.encode("utf-8")).decode("ascii")
        return headers, form, ""
    if "client_secret_post" in supported:
        return headers, dict(form, client_id=client_id,
                             client_secret=client_secret), ""
    return None, None, ("Der Anmeldedienst verlangt ein Verfahren zur "
                        "Client-Anmeldung, das diese Fassung nicht kennt "
                        f"({', '.join(map(str, supported))[:120]})")


@app.get("/auth/oidc/callback")
def oidc_callback():
    """Take the provider's answer and turn it into a local session."""
    started = session.pop("oidc", None) or {}
    if not started and not request.args:
        # The provider sends the browser here after a sign-out (this is
        # the one address the realm already accepts for this host). There
        # is nothing to complete -- go to the front door.
        return redirect("/auth/login", code=303)
    if not started:
        return _idp_failed("Zu dieser Rückmeldung gibt es keinen "
                           "begonnenen Anmeldeversuch.", 400)
    if request.args.get("error"):
        return _idp_failed("Der Anmeldedienst hat die Anmeldung abgelehnt "
                           f"({str(request.args.get('error'))[:80]}).", 403,
                           tid=started.get("tenant", ""))
    if not secrets.compare_digest(str(request.args.get("state", "")),
                                  str(started.get("state", ""))):
        return _idp_failed("Diese Rückmeldung gehört nicht zu diesem "
                           "Anmeldeversuch.", 400,
                           tid=started.get("tenant", ""))
    tid = started.get("tenant", "")
    provider, secret = tenant_provider(tid)
    if not provider or not secret \
            or provider["issuer"] != started.get("issuer"):
        return _idp_failed("Der Anmeldedienst dieses Mandanten hat sich "
                           "während der Anmeldung geändert.", 409, tid=tid)
    doc, bad = _discovery(provider["issuer"])
    if bad:
        return _idp_failed(f"Der Anmeldedienst ist nicht verfügbar: {bad}",
                           502, tid=tid)
    ends = idp.endpoints_of(doc)
    form = {"grant_type": "authorization_code",
            "code": request.args.get("code", ""),
            "redirect_uri": started.get("redirect_uri", ""),
            "code_verifier": started.get("verifier", "")}
    headers, form, bad = _token_auth(doc, provider["client_id"], secret, form)
    if bad:
        return _idp_failed(bad, 502, tid=tid)
    tok, bad = _back_channel(ends["token"],
                             data=urlencode(form).encode("ascii"),
                             headers=headers)
    if bad:
        return _idp_failed(f"Der Anmeldedienst hat den Code nicht "
                           f"eingelöst: {bad}", 502, tid=tid)
    claims = idp.jwt_claims((tok or {}).get("id_token") or "")
    bad = idp.claims_refusal(claims, provider["issuer"], provider["client_id"],
                             started.get("nonce", ""), time.time())
    if bad:
        return _idp_failed(f"Die Antwort des Anmeldedienstes ist nicht "
                           f"verwendbar: {bad}", 403, tid=tid)
    user, bad = _idp_principal(tid, provider, claims)
    if bad:
        return _idp_failed(bad, 403, tid=tid,
                           who=str(claims.get("sub"))[:40])
    idp_rec = {"provider": idp.provider_key(provider),
               "factor": idp.second_factor(claims)}
    # What signing OUT at the provider needs. The id token is only a hint
    # (it lets the provider skip its "really log out?" question), and it
    # travels in the cookie, which has a hard size limit -- so a large one
    # is left out rather than risking the whole session.
    raw_token = str((tok or {}).get("id_token") or "")
    idp_out = {"tenant": tid}
    if raw_token and len(raw_token) <= IDP_HINT_MAX:
        idp_out["hint"] = raw_token
    _add_account(user, idp_rec, idp_out)   # RFC-0137: beside the others
    print(f"idp login ok: {user['username']} from {_client_ip()}", flush=True)
    path = _return_target(started.get("next", "")) or "/"
    back = _return_host(started.get("back", ""))
    if back and back != _forwarded_host():
        # Started from an instance's address, finished at the tenant's
        # place: the cookie is already valid under the whole domain.
        return redirect(f"{_forwarded_scheme()}://{back}{path}", code=303)
    return redirect(path, code=303)


def _idp_principal(tid, provider, claims):
    """The local record behind this assertion: (user, refusal).

    Binds, or creates and binds. Both under the write lock, because
    this is exactly the path RFC-0040 D6 built it for: records created
    by INCOMING TRAFFIC rather than by an administrator, two of which
    can arrive in the same second.
    """
    pkey = idp.provider_key(provider)
    subject = str(claims.get("sub") or "").strip()
    tenant_rec = known_tenants().get(tid) or {}
    policy = idp.policy_of(tenant_rec)
    profile = idp.profile_from(claims)
    factor = idp.second_factor(claims)
    # K7 is explicit that OAAP does not enforce a second factor: the
    # realm does, and a login that arrives here is one the realm let
    # through. What OAAP can do is notice that none was NAMED -- not
    # refuse an authentication it did not perform (RFC-0041 K7).
    #
    # It asks `idp.factor_asserted` rather than looking for silence,
    # and that is a correction the machine made on 2026-09-23: Keycloak
    # answers `acr=1` to an ordinary password login, so the provider is
    # never silent and a rule waiting for silence never fires. Measured
    # with a person who was already in the realm when the switch was
    # turned on -- Keycloak let them in without a factor, exactly as it
    # should, and the log said nothing about it.
    if idp.factor_expected(policy) and not idp.factor_asserted(claims):
        factor = ((factor + " · " if factor else "")
                  + "kein zweiter Faktor genannt, obwohl der Ort einen "
                    "verlangen soll")
    with users_rw() as users:
        u = idp.find_binding(users, pkey, subject, tid)
        if u is not None:
            if not u.get("active", True):
                return None, ("Dieses Konto ist auf diesem Knoten "
                              "deaktiviert.")
            # The provider owns the address; OAAP owns what it may do.
            # `email_verified` is copied only when the provider asserted
            # it -- an address nobody proved must not arrive here
            # wearing a flag that says somebody did (RFC-0040 3.2).
            changed = False
            for field in ("display_name", "email"):
                if profile[field] and u.get(field, "") != profile[field]:
                    u[field] = profile[field]
                    changed = True
            if profile["email"] and \
                    bool(u.get("email_verified")) != profile["email_verified"]:
                u["email_verified"] = profile["email_verified"]
                changed = True
            first_login = not u["idp"].get("last_login")
            u["idp"]["last_login"] = _now_iso()
            u["idp"]["factor"] = factor
            # Replaced, never merged (spec 2.11): what the provider no
            # longer says, the platform no longer acts on.
            prop = idp.propagation_from(claims)
            if (u["idp"].get("propagate") or {}) != prop:
                changed = True
            if prop:
                u["idp"]["propagate"] = prop
            else:
                u["idp"].pop("propagate", None)
            # oaap.core.tenant 2.8.1: the roles a realm group gives, synced
            # at every login -- only those the mapping gave, never one a
            # person gave by hand. Under the same write lock as the rest.
            new_roles, source, role_changes = idp.role_sync(u, policy, claims)
            if u.get("invited_by") and role_changes:
                # RFC-0126 §5: a person an app invited stays at `partner` at
                # most -- a realm group mapping never raises them; only a
                # tenant admin by hand, which ends the app's hold on them.
                new_roles = [r for r in new_roles if r in ("partner", "guest")] or ["partner"]
                role_changes = new_roles != u.get("roles")
            if role_changes:
                u["roles"] = new_roles
            if source:
                u["role_source"] = source
            else:
                u.pop("role_source", None)
            save_users(users)
            audit("user.idp-login", tid, u["username"], who=u["username"],
                  role="-", detail=f"{pkey} · {factor or 'kein Faktor genannt'}"
                  + (" · Profil aktualisiert" if changed else ""))
            if role_changes:
                audit("user.idp-role-sync", tid, u["username"],
                      who=u["username"], role="-",
                      detail=idp.role_changes_text(role_changes))
            _authz_sync_login(tid, u.get("id", ""), u["username"], claims)
            if first_login:
                person_event(u, "activated")
            return u, ""
        roles, groups = idp.first_login_grant(policy, claims)
        roles, source, role_changes = idp.role_sync(
            {"roles": roles}, policy, claims)
        username = idp.local_username(
            claims, [x.get("username", "") for x in users],
            prefix=idp.tenant_name_prefix(tenant_rec))
        if not username:
            return None, "Für dieses Konto war kein freier Name zu finden."
        record = {
            "username": username,
            # No local password, ever, unless an administrator sets one
            # later. login() asks idp.has_local_password() rather than
            # relying on what check_password_hash does with "".
            "password_hash": "",
            "roles": roles, "groups": groups, "active": True,
            "kind": "human", "tenant": tid,
            "display_name": profile["display_name"],
            "email": profile["email"],
            "email_verified": profile["email_verified"],
            "id": new_user_id(), "session_epoch": 0,
            "idp": {"provider": pkey, "subject": subject,
                    "bound": _now_iso(), "last_login": _now_iso(),
                    "factor": factor},
        }
        if source:
            record["role_source"] = source
        prop = idp.propagation_from(claims)
        if prop:
            record["idp"]["propagate"] = prop
        users.append(record)
        save_users(users)
    audit("user.idp-first-login", tid, username, who=username, role="-",
          detail=f"{pkey} · {policy['first_login']} · "
                 f"Rollen: {','.join(roles) or '-'} · "
                 f"Gruppen: {','.join(groups) or '-'} · "
                 f"{factor or 'kein Faktor genannt'}")
    if role_changes:
        audit("user.idp-role-sync", tid, username, who=username, role="-",
              detail=idp.role_changes_text(role_changes))
    _authz_sync_login(tid, record["id"], username, claims)
    return record, ""


def _keep_epoch(username, epoch):
    """This browser stays signed in as `username` after a change that
    revoked every other copy (RFC-0137: in each entry of that person)."""
    if session.get("terminal_key"):
        session["epoch"] = epoch
        return
    acc = dict(_accounts())
    for k, e in list(acc.items()):
        if e.get("user") == username:
            acc[k] = dict(e, epoch=epoch)
    _put_accounts(acc)


def _revoke_sessions(username):
    """Bump a user's session epoch, invalidating every copy of their
    cookie immediately (see load_users()/verify()) — used by logout and
    password change, since a signed cookie cannot otherwise be revoked.
    """
    with users_rw() as users:
        u = find_user(users, username)
        if u:
            u["session_epoch"] = u.get("session_epoch", 0) + 1
            save_users(users)


TERMINAL_DONE = """
<!doctype html><meta charset="utf-8"><title>Terminal eingerichtet</title>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:1rem">
<h1>Dieses Gerät ist jetzt ein Terminal</h1>
<p>Es meldet sich ab sofort selbst an, auch nach einem Neustart, als
   <strong>{{ who }}</strong>.</p>
<p>Es meldet sich <em>nicht</em> mehr ab. Beendet wird das im Portal unter
   Zugänge, indem der Schlüssel dieses Geräts entzogen wird — das wirkt
   sofort, auch wenn niemand am Gerät ist.</p>
<p><a href="/">Weiter</a></p>
</body>"""


@app.post("/auth/terminal")
def terminal_enrol():
    """Exchange a key for a long-lived session (RFC-0028 4.2).

    Why this exists at all: a browser puts no Authorization header on an
    ordinary navigation, so a kiosk cannot present a key the way a
    script does. It gets a cookie instead -- and the cookie keeps naming
    the key, so nothing about revocation changes.

    The key arrives as a form field because the page that carries it was
    rendered exactly once, by the portal, for the administrator standing
    at the machine. It must never travel in a URL.
    """
    token = (request.form.get("key") or "").strip()
    user, _method, refusal = _by_key(token, "")
    if refusal is not None:
        return refusal
    if user.get("kind") != "machine":
        return ("Nur ein Maschinen-Prinzipal kann ein Terminal sein "
                "(RFC-0028 4.1)."), 403
    session.clear()
    session.permanent = True
    session["user"] = user["username"]
    session["epoch"] = user.get("session_epoch", 0)
    session["terminal_key"] = KEY_TOKEN_RE.fullmatch(token).group(1)
    audit("terminal.enrol", user.get("tenant", ""), user["username"],
          who=user["username"], role="-",
          detail="key " + session["terminal_key"])
    print(f"terminal enrolled: {user['username']} from {_client_ip()}",
          flush=True)
    return render_template_string(TERMINAL_DONE, who=user["username"])


IDP_HINT_MAX = 1800


def _provider_logout_url(out):
    """Where to send a browser that signed in through a provider, so the
    provider's own session ends too. "" when there is nothing to do.

    Without this, signing out only ended OUR session: the login page sent
    the browser straight back to the provider, whose session was still
    valid, and the person was signed in again without being asked
    (oaapx02, 2026-10-02). Best effort -- a provider that cannot be asked
    must not stop somebody from leaving, so every failure is "".

    The return address is the callback of the tenant's PLACE, because
    that is the one address the realm knows (login_handoff starts every
    sign-in there); the callback recognises a return without a login
    attempt and goes to the login page. 0.1.313: until then it was the
    callback of the host the person signed out on -- on an instance's
    address (`vorgaenge.bec.<node>`) the realm answered "Ungültige
    Redirect URI" and nobody could sign out there (bec, 2026-11-19).
    """
    tid = (out or {}).get("tenant") or ""
    if not tid:
        return ""
    provider, _secret = tenant_provider(tid)
    if not provider:
        return ""
    try:
        doc, bad = _discovery(provider["issuer"])
    except Exception:  # noqa: BLE001 -- leaving must never fail
        return ""
    if bad:
        return ""
    ends = idp.endpoints_of(doc)
    if not ends["end_session"].lower().startswith(("http://", "https://")):
        return ""
    query = {"client_id": provider["client_id"],
             "post_logout_redirect_uri": _place_callback(tid)}
    if out.get("hint"):
        query["id_token_hint"] = out["hint"]
    sep = "&" if "?" in ends["end_session"] else "?"
    return ends["end_session"] + sep + urlencode(query)


def _place_callback(tid):
    """The callback at the tenant's place (`<label>.<node>`, the node's own
    name for the default tenant) -- the address the realm registered. On a
    LAN name or without an external name: this host's, as before."""
    ext = _external_host()
    host = _forwarded_host()
    tenants = known_tenants()
    # RFC-0115: on a tenant's own domain the place IS the domain
    if not place.cookie_scope(host, ext, tenants):
        return _oidc_redirect_uri()
    place_host = place.place_host_of(tid, tenants, ext, default_tenant_id(), host)
    if not place_host:
        return _oidc_redirect_uri()
    return f"{_forwarded_scheme()}://{place_host}/auth/oidc/callback"


@app.post("/auth/logout")
def logout():
    # A terminal has no one to log out. Offering it the button anyway
    # would mean one stray tap in a warehouse leaves a dead screen until
    # somebody with an administrator password walks over -- and the
    # person who tapped it has no way to know that is what happened.
    if session.get("terminal_key"):
        return ("Ein Terminal meldet sich nicht ab. Beendet wird das im "
                "Portal unter Zugänge, indem der Schlüssel dieses Geräts "
                "entzogen wird."), 403
    # RFC-0137 D6: the sign-in of THIS place; `all=1` ("Überall abmelden")
    # every sign-in of this browser.
    acc = dict(_accounts())
    if request.form.get("all") == "1":
        targets = list(acc)
    else:
        tid, entry = _pick()
        targets = [tid] if entry is not None else []
    away = ""
    for tid in targets:
        username = acc[tid].get("user", "")
        if username:
            _revoke_sessions(username)
            print(f"logout: {username}", flush=True)
            away = away or _provider_logout_url(acc[tid].get("idp_out") or {})
        acc.pop(tid, None)
    if acc:
        _put_accounts(acc)
    else:
        session.clear()
    if away:
        return redirect(away, code=303)
    # No return target here, deliberately (RFC-0040 §5 is about a
    # refused request, not a deliberate sign-out): somebody who signs
    # out asked to LEAVE the page they were on, and sending them back
    # to it after the next login would undo that.
    return redirect("/auth/login", code=303)


@app.get("/auth/password")
def password_form():
    if not session_username():
        return login_redirect()
    u = find_user(load_users(), session_username() or "")
    return render_template_string(
        PASSWORD_PAGE, error=None, done=False,
        forced=bool(u and u.get("must_change_password")),
        next=_return_target(request.args.get("next", "")))


@app.post("/auth/password")
def password_change():
    """Self-service password change (spec 2.4).

    Also the way OUT of `must_change_password` (RFC-0046 §6.2): the flag
    is cleared here and nowhere else. A forced change must produce a
    DIFFERENT password -- "change it to what it already is" would clear
    the flag and leave the handout's password standing.
    """
    target = _return_target(request.form.get("next", ""))
    with users_rw() as users:
        u = find_user(users, session_username() or "")
        if not u or not u["active"]:
            return login_redirect()
        forced = bool(u.get("must_change_password"))

        def again(msg, status):
            return render_template_string(
                PASSWORD_PAGE, error=msg, done=False, forced=forced,
                next=target), status

        if not check_password_hash(u["password_hash"], request.form.get("current", "")):
            return again("Das aktuelle Passwort stimmt nicht.", 403)
        new = request.form.get("new", "")
        if len(new) < PASSWORD_MIN:
            return again("Das neue Passwort braucht mindestens 8 Zeichen.", 400)
        if forced and new == request.form.get("current", ""):
            return again("Das neue Passwort muss sich vom bisherigen "
                         "unterscheiden.", 400)
        u["password_hash"] = generate_password_hash(new)
        u["must_change_password"] = False
        # Standard practice: a password change signs out every OTHER copy of
        # this user's cookie. Keep this browser signed in by advancing its
        # own session to match (else the request right after this one would
        # find itself logged out too).
        u["session_epoch"] = u.get("session_epoch", 0) + 1
        _keep_epoch(u["username"], u["session_epoch"])
        save_users(users)
    print(f"password changed: {u['username']} (other sessions revoked)", flush=True)
    if forced:
        audit("user.password-changed", resolve_tenant(u.get("tenant")) or "",
              u["username"], who=u["username"], role="-",
              detail="first-login change (must_change_password cleared)")
        return redirect(target or "/", code=303)
    return render_template_string(PASSWORD_PAGE, error=None, done=True,
                                  forced=False, next="")


@app.get("/auth/whoami")
def whoami():
    """What an app may know about the person in front of it (spec 2.7).

    The same question /verify answers, in a form a page can read. Three
    rules make it safe to expose on every instance entry point:

    1. It answers about THE CALLER and nobody else. There is no
       parameter, so there is no request in which a caller can ask
       about someone else.
    2. `roles` is the SAME list /verify puts in X-OAAP-Roles -- read
       from the same resolve_principal() result, not computed again.
       whoami is a second reading of one truth, never a second truth.
    3. No tenant and no groups. The tenant boundary is enforced at the
       gateway before the app is reached (oaap.core.tenant 3.1);
       handing the app its caller's tenant would invite it to filter by
       that itself -- a weaker second enforcement, one bug away from a
       leak between customers -- and on a single-tenant node it would
       make tenants visible where nothing may be. Groups are absent for
       the same reason no X-OAAP-Groups header exists (spec 2.6).

    An unauthenticated caller gets 401, never the 303 to the login form
    that a browser route would give: whoever calls this is a script
    inside a page, and a script following a redirect would receive an
    HTML login page with status 200 and call it success.
    """
    user, method, refusal = resolve_principal(request.args.get("instance", ""))
    if refusal is not None:
        # A key refusal is already a proper machine answer; a failed
        # session is a redirect, which has to be turned into one.
        return refusal if method == "key" else (
            {"error": "not signed in"}, 401,
            {"WWW-Authenticate": 'Bearer error="invalid_token", '
                                 'error_description="not signed in"'})
    # A machine principal has no password, so it is not offered the
    # page for changing one -- an app rendering this menu would show a
    # link that leads to a form the caller can never fill in.
    links = {"logout": "/auth/logout"}
    if user.get("kind", "human") != "machine":
        links["password"] = "/auth/password"
    if method == "session" and len(_accounts()) >= 1:
        links["signins"] = "/auth/signins"     # RFC-0137 §2.5, stage 2
    # RFC-0040: the same three values the headers carry, for the same
    # reason `roles` is here -- a page that can read one truth should
    # not have to guess the other. NOT percent-encoded: this is JSON,
    # which carries Unicode natively, and D4's encoding exists only
    # because HTTP headers do not. `email` follows D2 exactly: a proven
    # address or an empty string, never an unproven one with a flag.
    return ({"username": user["username"],
             "id": user.get("id", ""),
             "display_name": user.get("display_name") or "",
             "email": ((user.get("email") or "")
                       if user.get("email_verified") else ""),
             "roles": list(user["roles"]),
             "kind": user.get("kind", "human"),
             "method": method,
             "links": links},
            200,
            # Describes THIS session. A shared cache holding it would
            # hand one person's name to the next.
            {"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Request throttling for public routes (RFC-0010).
#
# Public routes carry no authentication at all — the platform hands the
# request straight to the app. This is the one gateway-side brake it can
# still apply: requests per client address per instance and route (the
# route since the RFC's amendment of 2026-09-29). It is a volume brake,
# not an authentication substitute (see the RFC).
#
# Counters live in ONE small SQLite file in /dev/shm that every gunicorn
# worker of this container shares (RFC-0140 F1/D9). Until 0.1.400 they
# lived in each worker's own memory, and the documented consequence --
# "the effective ceiling is the limit times the worker count" -- was
# measured on oaap-test: with two workers the first 429 came at request
# 594 of a 300-per-minute route. tmpfs keeps it in RAM (this runs in the
# hot path of every public request) and a restart still forgets it, which
# is fine for a coarse abuse brake. Should the file ever fail -- /dev/shm
# full, a locked database for longer than the timeout -- the brake falls
# back to this worker's own memory for that request instead of failing
# the request: a brake that answers 500 would be worse than a lax one.

_RATE_MAX_KEYS = 20000
_RATE_KEEP = 3600          # rows older than this (or the longest window) go


class _SharedRate:
    """The brake's buckets, shared by every worker of this container.

    One transaction per hit (BEGIN IMMEDIATE): drop the key's expired
    rows, count, then either refuse or record -- so two workers can never
    both take the last slot. Opened lazily and again after a fork, since a
    SQLite connection must not cross one."""

    def __init__(self, path):
        import threading
        self.path = path
        self._pid = None
        self._db = None
        self._lock = threading.Lock()
        self._n = 0
        self._keep = _RATE_KEEP
        self.local = {}          # the fallback: this worker's own memory

    def _conn(self):
        import sqlite3
        if self._db is None or self._pid != os.getpid():
            db = sqlite3.connect(self.path, timeout=2, isolation_level=None,
                                 check_same_thread=False)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=OFF")
            db.execute("CREATE TABLE IF NOT EXISTS hits (k TEXT NOT NULL, t REAL NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS hits_kt ON hits (k, t)")
            self._db, self._pid = db, os.getpid()
        return self._db

    def hit(self, key, limit, window, now):
        """(allowed, oldest hit still in the window or None)."""
        try:
            with self._lock:
                db = self._conn()
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute("DELETE FROM hits WHERE k = ? AND t <= ?", (key, now - window))
                    n, oldest = db.execute(
                        "SELECT COUNT(*), MIN(t) FROM hits WHERE k = ?", (key,)).fetchone()
                    if n >= limit:
                        db.execute("COMMIT")
                        return False, oldest
                    db.execute("INSERT INTO hits (k, t) VALUES (?, ?)", (key, now))
                    self._keep = max(self._keep, window)
                    self._n += 1
                    if self._n % 500 == 0:
                        # every key's leftovers, so a spray of addresses
                        # cannot fill /dev/shm
                        db.execute("DELETE FROM hits WHERE t <= ?", (now - self._keep,))
                    db.execute("COMMIT")
                    return True, oldest if oldest is not None else now
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except Exception as e:  # noqa: BLE001 -- see the comment above the class
            print(f"identity: shared brake unavailable, counting in this worker: {e}",
                  file=sys.stderr)
            self._db = None
            return self._hit_local(key, limit, window, now)

    def _hit_local(self, key, limit, window, now):
        hits = [t for t in self.local.get(key, ()) if now - t < window]
        if len(hits) >= limit:
            self.local[key] = hits
            return False, hits[0]
        hits.append(now)
        if key not in self.local and len(self.local) >= _RATE_MAX_KEYS:
            self.local.pop(min(self.local, key=lambda k: self.local[k][-1]), None)
        self.local[key] = hits
        return True, hits[0]

    def clear(self):
        """Forget every bucket (tests)."""
        self.local.clear()
        with self._lock:
            self._conn().execute("DELETE FROM hits")


def _rate_path():
    """One file per identity (its data directory names it): every worker of
    this container finds the same file, a second identity on the same
    host -- a test run beside another -- never shares its buckets."""
    if os.environ.get("OAAP_THROTTLE_DB"):
        return os.environ["OAAP_THROTTLE_DB"]
    shm = os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK)
    d = "/dev/shm" if shm else tempfile.gettempdir()
    tag = hashlib.sha256(os.path.abspath(DATA_DIR).encode()).hexdigest()[:10]
    return os.path.join(d, f"oaap-throttle-{tag}.sqlite")


_RATE = _SharedRate(_rate_path())


def _throttle_client():
    """The client address the gateway vouches for.

    Never derived from X-Forwarded-For here: on a directly exposed
    route a client can send that header itself. The gateway sets
    X-OAAP-Client per site, because only it knows whether the peer is
    the real client (direct) or the edge (behind-edge mode), and the
    edge overwrites X-Forwarded-For with the true peer.
    """
    return (request.headers.get("X-OAAP-Client", "").split(",")[0].strip()
            or request.remote_addr or "?")


# How often the brake actually engaged (RFC-0010 decision 2). Without
# this a 429 leaves nothing but a line in an access log nobody reads,
# and abuse stays invisible until somebody goes looking.
#
# Two properties this has to have, and neither is free:
#   - it must be COMPLETE across gunicorn workers, or the number is a
#     lie in the same way the effective limit is (each worker counts on
#     its own). So the file is the shared state, and any worker can
#     answer for all of them.
#   - it must not become an amplifier: one line per braked request is
#     exactly what an attacker would like to trigger. So counts go into
#     HOURLY BUCKETS, pruned to 24 hours — bounded by instances times
#     24, no matter how hard anyone knocks — and are flushed at most
#     every few seconds.

BRAKED_FILE = os.path.join(DATA_DIR, "throttle-braked.json")
BRAKED_HOURS = 24
# RFC-0083 stage 1: per bucket also WHO and WHEN, so "2312" can read
# "1 Adresse, in einer Minute" (a scanner, not an overload). Who = a keyed
# hash of the client address, 8 hex digits, at most BRAKED_CLIENTS per
# bucket -- a count, never an address on disk. When = braked per minute of
# the hour (at most 60 keys). The file stays bounded as before.
BRAKED_CLIENTS = 50


def _braked_client_tag(client):
    import hashlib
    import hmac as _hmac
    key = (os.environ.get("INTERNAL_API_KEY") or "oaap-braked").encode()
    return _hmac.new(key, (client or "?").encode(), hashlib.sha256).hexdigest()[:8]


def _braked_bucket(v):
    """A bucket as a dict -- before RFC-0083 it was a bare count."""
    if isinstance(v, dict):
        return {"n": int(v.get("n") or 0), "c": list(v.get("c") or [])[:BRAKED_CLIENTS],
                "m": {str(k): int(x) for k, x in (v.get("m") or {}).items()},
                "full": bool(v.get("full"))}
    return {"n": int(v or 0), "c": [], "m": {}, "full": False}


def _braked_note(scope, client=None, path=None):
    """Record one braked request, straight through to the shared file.

    Batching in process memory was tried first and produces a wrong
    number, not merely a late one: a reader can force a flush only in
    the gunicorn worker that happens to answer it, so whatever the
    OTHER workers still hold is missing — and after a short burst
    nothing follows to settle it. Measured on a real node: 14 braked
    requests showed up as 2.

    Writing per braked request is affordable because the file does not
    grow with traffic — one integer per instance per hour, pruned to 24
    hours. The extra cost is a small locked read-modify-write on a page
    already in cache, next to the full HTTP request the brake performs
    anyway. So a flood cannot inflate this into a disk problem; it can
    only make the number it produces larger.
    """
    import fcntl
    now = time.time()
    hour = int(now // 3600)
    minute = str(int(now // 60) % 60)
    tag = _braked_client_tag(client) if client is not None else None
    oldest = hour - BRAKED_HOURS + 1
    try:
        fd = os.open(path or BRAKED_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return
    try:
        with os.fdopen(fd, "r+", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                data = json.load(f)
            except ValueError:
                data = {}
            buckets = {k: v for k, v in (data.get(scope) or {}).items()
                       if str(k).isdigit() and int(k) >= oldest}
            b = _braked_bucket(buckets.get(str(hour)))
            b["n"] += 1
            b["m"][minute] = b["m"].get(minute, 0) + 1
            if tag and tag not in b["c"]:
                if len(b["c"]) < BRAKED_CLIENTS:
                    b["c"].append(tag)
                else:
                    b["full"] = True
            buckets[str(hour)] = b
            data[scope] = buckets
            # drop instances whose last brake fell out of the window
            data = {s: b for s, b in data.items()
                    if any(str(k).isdigit() and int(k) >= oldest for k in b)}
            f.seek(0)
            json.dump(data, f)
            f.truncate()
    except OSError:
        return


# RFC-0084: a request for a well-known secret path (.env, .git/, a key, a
# dump ...) is refused by the gateway before the app is reached, and lands
# HERE -- counted like a braked request (who, when; never an address), so
# the health page and the weekly report can say "a scanner looked for
# secrets". The answer is a plain 404: nothing tells the scanner whether
# the file exists.
GUARD_FILE = os.path.join(DATA_DIR, "guard-denied.json")


@app.route("/guard", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def guard_denied():
    scope = request.args.get("scope", "")[:120]
    if scope:
        _braked_note(scope, _throttle_client(), path=GUARD_FILE)
    return ("Not found", 404, {"Cache-Control": "no-store", "Content-Type": "text/plain"})


@app.get("/throttle")
def throttle():
    scope = request.args.get("scope", "")
    try:
        limit = max(1, int(request.args.get("limit", "300")))
        window = max(1, int(request.args.get("window", "60")))
    except ValueError:
        limit, window = 300, 60
    # One bucket per route (RFC-0010 amendment, 2026-09-29): a hall's
    # displays and sixty voting phones share one address, and the votes
    # must not starve the boards. A site written before the amendment
    # sends no route and lands in the instance-wide bucket it always
    # had, until the update rewrites it. The route comes from the
    # gateway's own site file, never from the client; the cap only
    # keeps a broken file from growing the table.
    route = request.args.get("route", "")[:200]
    key = f"{scope}|{route}|{_throttle_client()}"
    now = time.time()
    allowed, oldest = _RATE.hit(key, limit, window, now)
    if not allowed:
        _braked_note(scope, _throttle_client())
        retry = max(1, int(window - (now - (oldest or now))))
        return ("Too many requests", 429,
                {"Retry-After": str(retry), "Cache-Control": "no-store"})
    return "", 204


# ---------------------------------------------------------------------------
# Internal API — the portal is responsible for admin authorization of its
# callers; this layer only establishes that the caller IS the portal.
#
# WHY THIS GUARD EXISTS (RFC-0015 addendum A4, found 2026-08-11). The
# only protection used to be "reachable on the container network" — and
# every app instance ran on that same flat network. So any code inside
# any app container could POST /internal/users with
# `roles: ["server_admin"]` and hand itself the platform. The gateway
# enforces RFC-0002 perfectly on the way IN; there was nothing sideways.
# RFC-0016 (0.1.30) closed that structurally by giving each app its own
# network, so an app can no longer reach identity at all. This key stays
# as defence in depth: if a future mistake reconnects something, the
# internal API still refuses a caller that is not the portal.
#
# Checked in one place, by path prefix, rather than per route: the
# failure we are fixing is precisely the kind where someone adds an
# endpoint and forgets the decorator. A new /internal/* route is covered
# the moment it exists.
#
# Deliberately FAIL CLOSED when the key is missing. A node whose key was
# never generated then loses portal user administration and says why —
# loudly, in a way somebody fixes. Failing open would restore exactly the
# hole this closes, invisibly and forever. Login, /verify and app traffic
# do not pass through here and keep working either way.
INTERNAL_KEY = os.environ.get("INTERNAL_API_KEY", "")
INTERNAL_HEADER = "X-OAAP-Internal-Key"


@app.before_request
def _guard_internal_api():
    if not request.path.startswith("/internal/"):
        return None
    if not INTERNAL_KEY:
        return {"error": "internal API key is not configured on this node — "
                         "run 'sudo oaap update' to generate it"}, 503
    if not secrets.compare_digest(
            request.headers.get(INTERNAL_HEADER, ""), INTERNAL_KEY):
        return {"error": "internal API requires the platform key"}, 401
    return None


# ------------------------------------------------- MQTT broker auth (RFC-0032 D2)
# oaap.events.broker 0.1: mosquitto-go-auth's http backend calls these
# two routes for every CONNECT (getuser) and every publish or subscribe
# (aclcheck) on the broker gated by the 'broker' node profile
# (services/broker/mosquitto.conf.template). Deliberately NOT under
# '/internal/' -- that prefix's guard above checks a HEADER
# (X-OAAP-Internal-Key), and the plugin has no configuration option to
# set one (checked against its own documentation while building this).
# The one exception to that convention: the same shared secret travels
# in the query string instead. Safe here because this call never leaves
# the compose network -- mosquitto.conf.template's auth_opt_http_host is
# the container name 'identity', never something a browser or a device
# can reach or observe.
MQTT_AUTH_PARAM = "k"

# The platform's own outbox relay (oaap.data.twin 0.3, RFC-0032 build
# order step 2) -- Jörg's decision of 2026-09-12: a node secret of its
# own, not one RFC-0027 key per tenant. A key is confined to its own
# tenant's tree (_topic_allowed below); the relay publishes for EVERY
# tenant on the node. The dot makes RELAY_USER a name no key id
# ([0-9a-f]{8}, KEY_TOKEN_RE) can ever be, so the two paths can never be
# mistaken for each other. Must match services/twin/relay.py exactly.
RELAY_USER = "oaap.relay"
RELAY_KEY = os.environ.get("BROKER_RELAY_KEY", "")
# The fleet's watching principal (RFC-0085 stage 2): the other half of the
# relay -- it only reads (mqtt_acl.watch_allows). Its own secret, so that
# neither can act as the other; held by identity, the fleet service and the
# host's broker watch.
WATCH_USER = mqtt_acl.WATCH_USER
WATCH_KEY = os.environ.get("BROKER_WATCH_KEY", "")
# The hub's commanding principal (RFC-0089): publishes into the control
# tree only (mqtt_acl.command_allows). Its own secret, read by the host.
COMMAND_USER = mqtt_acl.COMMAND_USER
COMMAND_KEY = os.environ.get("BROKER_COMMAND_KEY", "")
# mosquitto-go-auth's 'acc': 1 read, 2 write (publish), 3 read+write,
# 4 subscribe. The relay only ever publishes.
MQTT_ACC_WRITE = 2
# Exactly the shape relay.topic_for() builds -- tenant, type, object,
# optionally group; literal levels only, never a wildcard.
_RELAY_TOPIC_RE = re.compile(
    r"^oaap/([0-9a-f-]{36})/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+"
    r"(?:/[A-Za-z0-9._-]+)?$")


def _relay_login_ok(password):
    """Fail closed: a node whose relay secret was never generated has no
    relay principal at all -- not even for an empty password."""
    return bool(RELAY_KEY) and secrets.compare_digest(
        (password or "").encode("utf-8"), RELAY_KEY.encode("utf-8"))


def _relay_topic_ok(topic, acc):
    """Publish only, and only into the tree of a tenant this node knows."""
    try:
        acc = int(acc)
    except (TypeError, ValueError):
        return False
    m = _RELAY_TOPIC_RE.fullmatch(topic or "")
    return (bool(RELAY_KEY) and acc == MQTT_ACC_WRITE and m is not None
            and m.group(1) in known_tenants())


def _mqtt_auth_ok():
    if not INTERNAL_KEY:
        return False
    return secrets.compare_digest(
        request.args.get(MQTT_AUTH_PARAM, ""), INTERNAL_KEY)


def _topic_allowed(topic, tenant):
    """Is `topic` inside this principal's own 'oaap/<tenant>/...' tree?

    RFC-0032 §1.1: tenant first, so one rule scopes a client to
    everything it owns and nothing else -- the same boundary-at-the-edge
    principle RFC-0022 uses at the gateway. Applies identically to a
    literal publish topic and a subscription filter (mosquitto passes
    both through aclcheck the same way, wildcards included): a filter
    like 'oaap/<tenant>/#' still starts with 'oaap/<tenant>/', and one
    reaching outside it (a bare '#', or another tenant's prefix) does
    not.
    """
    if not tenant:
        return False
    prefix = f"oaap/{tenant}"
    return topic == prefix or topic.startswith(prefix + "/")


@app.post("/mqtt-auth/getuser")
def mqtt_auth_getuser():
    """Which principal is this MQTT client? RFC-0027 method 'key', reused:

    the client's MQTT password carries the full token
    ('oaapk_<id>_<secret>'); its username must be that same id, in the
    clear -- a copy-paste/ordering mistake refuses rather than silently
    authenticating as the wrong half of the pair. Only an UNSCOPED key
    is accepted (instance=None): an instance-scoped key like the twin's
    own is for one app's HTTP calls through '/twin/*', not for this.
    """
    if not _mqtt_auth_ok():
        return {"Ok": False, "Error": "denied"}, 200
    body = request.get_json(force=True, silent=True) or {}
    if body.get("username", "") == RELAY_USER:
        if _relay_login_ok(body.get("password", "")):
            return {"Ok": True, "Error": ""}, 200
        return {"Ok": False, "Error": "invalid credentials"}, 200
    if body.get("username", "") == WATCH_USER:
        # fail closed exactly like the relay: no secret, no principal
        if WATCH_KEY and secrets.compare_digest(
                (body.get("password", "") or "").encode("utf-8"),
                WATCH_KEY.encode("utf-8")):
            return {"Ok": True, "Error": ""}, 200
        return {"Ok": False, "Error": "invalid credentials"}, 200
    if body.get("username", "") == COMMAND_USER:
        if COMMAND_KEY and secrets.compare_digest(
                (body.get("password", "") or "").encode("utf-8"),
                COMMAND_KEY.encode("utf-8")):
            return {"Ok": True, "Error": ""}, 200
        return {"Ok": False, "Error": "invalid credentials"}, 200
    token = body.get("password", "")
    m = KEY_TOKEN_RE.fullmatch(token)
    if not m or body.get("username", "") != m.group(1):
        return {"Ok": False, "Error": "invalid credentials"}, 200
    user, _method, err = _by_key(token, instance=None, mqtt=True)
    if err or not user:
        return {"Ok": False, "Error": "invalid credentials"}, 200
    return {"Ok": True, "Error": ""}, 200


@app.post("/mqtt-auth/aclcheck")
def mqtt_auth_aclcheck():
    """May this already-authenticated client touch this topic?

    Runs after getuser already accepted the CONNECT, so this only looks
    the key back up by id (the MQTT username) for its tenant -- no
    secret to check again, the same way a session is trusted for the
    rest of its lifetime once /verify has accepted it once.
    """
    if not _mqtt_auth_ok():
        return {"Ok": False, "Error": "denied"}, 200
    body = request.get_json(force=True, silent=True) or {}
    kid = body.get("username", "")
    if kid == RELAY_USER:
        # Publish only, never subscribe or read, and only into a known
        # tenant's tree -- the relay has no reason to hear anything.
        if _relay_topic_ok(body.get("topic", ""), body.get("acc")):
            return {"Ok": True, "Error": ""}, 200
        return {"Ok": False,
                "Error": "the relay may only publish into a known tenant's tree"}, 200
    if kid == WATCH_USER:
        ok_, why = mqtt_acl.watch_allows(body.get("topic", ""), body.get("acc"),
                                         METRICS_ROOT)
        return {"Ok": bool(WATCH_KEY) and ok_,
                "Error": "" if (WATCH_KEY and ok_) else (why or "no watch secret")}, 200
    if kid == COMMAND_USER:
        ok_, why = mqtt_acl.command_allows(body.get("topic", ""), body.get("acc"))
        return {"Ok": bool(COMMAND_KEY) and ok_,
                "Error": "" if (COMMAND_KEY and ok_) else (why or "no command secret")}, 200
    rec = next((k for k in load_keys()
                if k["id"] == kid and not k["revoked"]), None)
    if not rec:
        return {"Ok": False, "Error": "unknown key"}, 200
    if rec.get("expires") and rec["expires"] <= _now_iso():
        return {"Ok": False, "Error": "the key expired"}, 200
    allowed, why = mqtt_acl.decide(rec, body.get("topic", ""),
                                   body.get("acc"), METRICS_ROOT,
                                   _topic_allowed)
    return {"Ok": allowed, "Error": "" if allowed else why}, 200


@app.get("/internal/status")
def internal_status():
    state = _load(STATE_FILE, {})
    return {"setup_done": bool(state.get("setup_done"))}


@app.get("/internal/throttle-braked")
def internal_throttle_braked():
    """Per-instance count of braked requests in the last 24 hours.

    Answers for ALL workers, not just this one: the file is the state,
    written through on every braked request, so no worker holds a count
    that this answer would miss.
    """
    try:
        with open(BRAKED_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    oldest = int(time.time() // 3600) - BRAKED_HOURS + 1
    return {"hours": BRAKED_HOURS, "instances": braked_summary(data, oldest)}


@app.get("/internal/guard-denied")
def internal_guard_denied():
    """RFC-0084: refused secret-path requests per instance, last 24 hours."""
    try:
        with open(GUARD_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    oldest = int(time.time() // 3600) - BRAKED_HOURS + 1
    return {"hours": BRAKED_HOURS, "instances": braked_summary(data, oldest)}


def braked_summary(data, oldest, newest=None):
    """{scope: {count, last_hour, clients, clients_more, minutes, peak_count,
    peak_at}} over the hour buckets oldest..newest. `clients` counts
    distinct tags (a bucket of an old format has none: 0 = unknown);
    `clients_more` says the cap was hit somewhere."""
    out = {}
    for scope, buckets in (data or {}).items():
        fresh = {int(h): _braked_bucket(v) for h, v in buckets.items()
                 if str(h).isdigit() and int(h) >= oldest
                 and (newest is None or int(h) <= newest)}
        if not fresh:
            continue
        tags, more, minutes, peak = set(), False, 0, (0, 0)
        for h, b in fresh.items():
            tags.update(b["c"])
            more = more or b["full"]
            minutes += len(b["m"])
            for m, n in b["m"].items():
                if n > peak[0]:
                    peak = (n, h * 3600 + int(m) * 60)
        out[scope] = {"count": sum(b["n"] for b in fresh.values()),
                      "last_hour": max(fresh), "clients": len(tags),
                      "clients_more": more, "minutes": minutes,
                      "peak_count": peak[0], "peak_at": peak[1]}
    return out


@app.post("/internal/setup")
def internal_setup():
    """Create the first admin. Called by the portal's first-run wizard.

    Under the user-file lock (RFC-0040 D6) like every other write: two
    wizard submissions arriving together would both find the store
    empty, and the second would overwrite the first -- leaving a node
    whose one administrator cannot sign in with the password its
    operator just chose.
    """
    with _users_lock():
        return _first_admin()


def _has_people(users):
    """Is there a person on this node -- not just machine principals?

    I-68 (3), 2026-11-23: an app installed before the first administrator
    (a profile run on a fresh node) brings its machine principal along
    (RFC-0027), and "any record at all" then refused the first-run wizard
    with 409 -- a node nobody could ever sign in to. Machines never sign
    in with a password, so they never count as "somebody is here".
    """
    return any((u.get("kind") or "human") == "human" for u in users)


def _first_admin():
    state = _load(STATE_FILE, {})
    if state.get("setup_done"):
        return {"error": "Die Einrichtung ist bereits abgeschlossen; das Token ist nicht mehr gültig."}, 410
    existing = load_users()
    if _has_people(existing):
        return {"error": "Es existieren bereits Benutzer."}, 409

    body = request.get_json(force=True)
    if not secrets.compare_digest(body.get("token", ""), os.environ["SETUP_TOKEN"]):
        return {"error": "Das Setup-Token ist ungültig."}, 403
    username = body.get("username", "").strip()
    password = body.get("password", "")
    if not USERNAME_RE.fullmatch(username) or len(password) < 8:
        return {"error": "Benutzername: Kleinbuchstaben/Ziffern/._- (2–40 Zeichen); "
                         "das Passwort braucht mindestens 8 Zeichen."}, 400

    if find_user(existing, username):
        return {"error": f"Der Name '{username}' gehört schon einem Maschinenkonto."}, 409

    # Appended, never written over: the machine principals already in the
    # file belong to installed apps, and losing them cuts those apps off.
    _save(USERS_FILE, existing + [{
        "username": username,
        # RFC-0040 §3.1: the first user gets an identity like every
        # other one. Written here rather than left to the backfill so
        # that the very first record on a node is complete.
        "id": new_user_id(),
        "display_name": "",
        "email": "",
        "email_verified": False,
        "password_hash": generate_password_hash(password),
        # RFC-0008: the initial user gets both server_admin (platform
        # authority — can designate further server admins) and admin
        # (app-facing, unchanged) — no behavior change for the common
        # single-operator install.
        "roles": ["server_admin", "admin", "keyuser"],
        "groups": [],
        # The first user of a fresh node joins its default tenant. May
        # be empty here when the node is being set up before the first
        # `oaap update`; the migration above fills it in later, and the
        # reading rule covers the gap in the meantime.
        "tenant": default_tenant_id(),
        "active": True,
    }])
    # Both migrations are marked done on a fresh node: there is nothing
    # to upgrade, and the first user deliberately gets neither `partner`
    # nor `support` -- a node's own operator holds server_admin, which
    # already sees everything (RFC-0039 §3.7).
    _save(STATE_FILE, {"setup_done": True, "server_admin_migrated": True,
                       "support_migrated": True})
    return {"ok": True}, 201


def _validated_roles(raw):
    roles = [r for r in (raw or []) if r in ASSIGNABLE_ROLES]
    if not roles:
        raise ValueError("Mindestens eine gültige Rolle ist erforderlich.")
    return sorted(set(roles))


def _validated_email(raw):
    """An address, or "" (RFC-0040 §3.2). Never a guess."""
    value = (raw or "").strip()
    if not value:
        return ""
    if len(value) > EMAIL_MAX or not EMAIL_RE.fullmatch(value):
        raise ValueError("Das sieht nicht wie eine E-Mail-Adresse aus "
                         "(name@beispiel.de).")
    return value


def _validated_groups(raw):
    """Free-form visibility tags (RFC-0007) — no registry, just a
    filtered, deduplicated list of short lowercase tokens."""
    groups = [g.strip().lower() for g in (raw or []) if g and g.strip()]
    bad = [g for g in groups if not GROUP_RE.fullmatch(g)]
    if bad:
        raise ValueError(f"Ungültige Gruppen-Stichworte: {', '.join(bad)} "
                          "(Kleinbuchstaben/Ziffern/._-, max. 40 Zeichen).")
    return sorted(set(groups))


def _when(raw, label):
    """A moment as `YYYY-MM-DDTHH:MM:SSZ` (UTC), or "" for none.

    Accepts a plain date (start of that day, UTC) or a date with a time.
    Anything else is refused rather than guessed: a date read in the wrong
    zone or the wrong order is an account deleted a day early.
    """
    value = raw.strip() if isinstance(raw, str) else raw
    if not value:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{label}: ein Datum als JJJJ-MM-TT oder "
                         "JJJJ-MM-TTThh:mm:ssZ.")
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(value, fmt).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    raise ValueError(f"{label}: ein Datum als JJJJ-MM-TT oder "
                     "JJJJ-MM-TTThh:mm:ssZ (UTC).")


def _validated_schedule(body, u_roles, was):
    """(deactivate_at, delete_at, reason) for a create or an update.

    RFC-0046 §6.3. `was` is what the record holds now (or {} on create); a
    key ABSENT from the body keeps it -- the portal's edit form does not
    send these fields and must not clear them by saying nothing. "" clears.

    Refused, not silently fired: a moment in the past; a deletion that is
    not after the deactivation; and any date at all on a holder of
    server_admin (the node's last administrator cannot leave on a timer,
    and the rule is easier to keep as "never" than as "unless").
    """
    now = _now_iso()
    out = {}
    for key, label in (("deactivate_at", "Deaktivierung"),
                       ("delete_at", "Löschung")):
        if key in body:
            out[key] = _when(body[key], label)
            # A value the record already holds is not NEW: the portal's
            # form sends the stored dates back with every save, and a
            # date that has since passed (the worker has not run yet, or
            # a deletion is waiting for an empty seat) must not make an
            # unrelated edit impossible.
            if out[key] and out[key] <= now and out[key] != was.get(key):
                raise ValueError(f"{label}: der Zeitpunkt liegt nicht in der "
                                 "Zukunft.")
        else:
            out[key] = was.get(key, "")
    if out["deactivate_at"] and out["delete_at"] \
            and out["delete_at"] <= out["deactivate_at"]:
        raise ValueError("Die Löschung muss nach der Deaktivierung liegen.")
    reason = (body["schedule_reason"] if "schedule_reason" in body
              else was.get("schedule_reason", ""))
    reason = str(reason or "").strip()[:SCHEDULE_REASON_MAX]
    if (out["deactivate_at"] or out["delete_at"]) \
            and "server_admin" in (u_roles or []):
        raise ValueError("Für einen server_admin gibt es keine Termine.")
    return (out["deactivate_at"], out["delete_at"],
            reason if (out["deactivate_at"] or out["delete_at"]) else "")


def _actor(body_or_args):
    """The user this call is made ON BEHALF OF, from the portal.

    Required, and deliberately so: without it identity cannot tell a
    server_admin from a tenant_admin, and would have to assume the more
    powerful one. The internal API is key-protected, but a boundary
    that depends on the caller remembering to mention itself is not a
    boundary.
    """
    return str(body_or_args.get("actor") or "").strip()


def _key_visible(role, actor_tenant, actor_name, k):
    """Who may see a key: the node (server_admin), one tenant
    (tenant_admin), or one's own (anybody else).

    Same three answers as users_list, and for the same reason -- a
    portal that cannot ask "which of these are mine" would have to be
    told, and being told is not a boundary.
    """
    if role == "server_admin":
        return True
    if k.get("kind") in BROKER_KINDS:
        # RFC-0054: a node key or an operator key belongs to the
        # operator. No tenant sees it, whatever tenant "" resolves to.
        return False
    if role == "tenant_admin":
        return resolve_tenant(k.get("tenant")) == actor_tenant
    return k.get("principal") == actor_name


@app.get("/internal/keys")
def keys_list():
    actor_name = _actor(request.args)
    if not actor_name:
        return {"error": "actor fehlt."}, 400
    role, actor_tenant, _err = authority(actor_name)
    keys = [k for k in load_keys()
            if _key_visible(role, actor_tenant, actor_name, k)]
    return {"keys": [public_key(k) for k in keys],
            "scope": role or "self"}


# RFC-0120 §1.6 (measured on oaap-test 2026-11-22): the door below is the one
# the portal and the CLI use for PEOPLE's keys. Until 0.1.346 a tenant_admin
# could ask it for a key of the platform's own machine principals
# (`instance:<app>`, `remote:<label>`) and with a scope that names a platform
# capability (`oaap.twin`, `oaap.authz.admin`, `oaap.cases.submit:<x>`) --
# and act as that app on the twin, the authorization door or the cases door.
# Those keys are minted by the platform itself (appctl through issue_key),
# never here. A scope with a dot is a capability (an app id has none), and
# the platform's principal kinds are named by their prefix.
PLATFORM_PRINCIPAL_PREFIXES = ("instance:", "remote:", "client:", "api:")


TWIN_SCOPE = "oaap.twin"                 # must agree with appctl.TWIN_KEY_SCOPE


def door_refusal(principal, instance):
    """Why the people's key door refuses this principal or scope -> '' or a sentence.

    One case is the point of RFC-0120 D2: the tenant admin issues the key of
    an integration client of their OWN tenant (may_see judged before this),
    scoped to the twin and nothing else. An integration client is nobody's
    app: its rights come from the record the host keeps for it."""
    if str(principal or "").startswith("client:") and str(instance or "") == TWIN_SCOPE:
        return ""
    if str(principal or "").startswith(PLATFORM_PRINCIPAL_PREFIXES):
        return (f"Schlüssel für '{principal}' stellt nur die Plattform aus "
                "(Prinzipale von Instanzen, Lesern und Integrations-Clients).")
    if "." in str(instance or ""):
        return (f"Die Begrenzung '{instance}' ist eine Fähigkeit der Plattform und wird "
                "hier nicht ausgestellt; begrenzt wird auf eine Instanz.")
    return ""


@app.post("/internal/keys")
def keys_create():
    """Issue one key. The secret is in this response and nowhere else,
    ever again (RFC-0027 3.3)."""
    body = request.get_json(force=True)
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    users = load_users()
    principal = (body.get("principal") or "").strip()
    target = find_user(users, principal)
    if not target:
        return {"error": f"Diesen Prinzipal gibt es nicht: '{principal}'."}, 404
    # RFC-0027 D4: a tenant_admin issues inside their own tenant and
    # nowhere else. Checked against the ACTOR'S record, never against a
    # tenant named in the request.
    if not may_see(role, actor_tenant, target):
        return {"error": "Dieser Prinzipal gehoert zu einem anderen "
                         "Mandanten."}, 403
    why = door_refusal(principal, body.get("instance"))
    if not why and principal.startswith("client:") and sorted(body.get("roles") or []) != ["user"]:
        why = "Ein Integrations-Client trägt genau die Rolle user."
    if why:
        audit("key.refused", target.get("tenant", ""), principal, who=actor_name, role=role,
              detail=why[:200])
        return {"error": why}, 403
    actor = find_user(users, actor_name)
    wanted = {r for r in (body.get("roles") or []) if r in ASSIGNABLE_ROLES}
    # The second ceiling (RFC-0027 3.3): nobody hands out authority they
    # do not hold. Without this a tenant_admin could mint a key with a
    # role they cannot otherwise grant.
    excess = wanted - set((actor or {}).get("roles") or [])
    if excess:
        return {"error": "Sie koennen keine Rolle vergeben, die Sie selbst "
                         "nicht halten: " + ",".join(sorted(excess))}, 403
    try:
        rec, secret = issue_key(
            users, principal, sorted(wanted), body.get("instance") or "",
            body.get("label") or "", body.get("days"), actor_name,
            terminal=bool(body.get("terminal")))
    except ValueError as e:
        return {"error": str(e)}, 400
    audit("key.issue", rec["tenant"], principal, who=actor_name, role=role,
          detail=f"key {rec['id']}, roles: " + ",".join(rec["roles"])
                 + (f", instance {rec['instance']}" if rec["instance"] else "")
                 + f", expires {rec['expires'][:10]}")
    return {"ok": True, "key": public_key(rec), "secret": secret}, 201


@app.get("/internal/broker-info")
def broker_info():
    """What the portal must say about the broker's keys, and nothing
    more: the metrics root, which is identity's setting (RFC-0054 s.6)."""
    return {"root": METRICS_ROOT}


@app.post("/internal/keys/broker")
def keys_create_broker():
    """Issue a node key or an operator key (RFC-0054 stage 4). The same
    function the CLI calls, so one set of rules; the secret is in this
    response and nowhere else."""
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    role, _tenant, err = authority(actor_name)
    if role != "server_admin":
        # a tenant_admin has no business here, and is told so plainly
        return {"error": "Knoten- und Betreiberschluessel stellt nur ein "
                         "server_admin aus."}, 403
    try:
        rec, secret = issue_broker_key(
            body.get("kind"), body.get("name"), body.get("node"),
            body.get("grants") if body.get("kind") == "operator" else None,
            body.get("label"), body.get("days"), actor_name)
    except ValueError as e:
        return {"error": str(e)}, 400
    audit("key.issue", "", rec["principal"], who=actor_name, role=role,
          detail=f"key {rec['id']}, MQTT {rec['kind']}"
                 + (f", node {rec['node']}" if rec["node"] else "")
                 + "".join(f", {g['access']} {g['filter']}"
                           for g in rec["grants"])
                 + f", expires {rec['expires'][:10]}")
    return {"ok": True, "key": public_key(rec), "secret": secret,
            "root": METRICS_ROOT}, 201


@app.post("/internal/keys/<kid>/revoke")
def keys_revoke(kid):
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    rec = next((k for k in load_keys() if k["id"] == kid), None)
    if rec is None:
        return {"error": f"Diesen Schluessel gibt es nicht: '{kid}'."}, 404
    if not _key_visible(role, actor_tenant, actor_name, rec):
        return {"error": "Dieser Schluessel gehoert zu einem anderen "
                         "Mandanten."}, 403
    if rec["revoked"]:
        return {"ok": True, "already": True}
    revoke_key(kid)
    audit("key.revoke", rec.get("tenant", ""), rec["principal"],
          who=actor_name, role=role, detail=f"key {kid}")
    return {"ok": True}


@app.get("/internal/users")
def users_list():
    """The users this actor may see (spec 2.4).

    Three answers, not two: a server_admin sees the node, a
    tenant_admin sees their own tenant, and anybody else sees only
    themselves -- which is what the portal needs to look up its own
    caller's visibility groups without being an administration call.
    """
    actor_name = _actor(request.args)
    if not actor_name:
        return {"error": "actor fehlt."}, 400
    role, actor_tenant, _err = authority(actor_name)
    users = load_users()
    if role == "server_admin":
        visible = users
    elif role == "tenant_admin":
        visible = [u for u in users if may_see(role, actor_tenant, u)]
    else:
        visible = [u for u in users if u["username"] == actor_name]
    return {"users": [public_user(u) for u in visible],
            "scope": role or "self",
            "tenant": actor_tenant if role == "tenant_admin" else ""}


@app.post("/internal/users")
def users_create():
    body = request.get_json(force=True)
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    # Under the lock from here (RFC-0040 D6): the duplicate-name check
    # and the append have to be one indivisible step, or two requests
    # naming the same user both find it free and one of them is lost.
    # That is unreachable while an administrator types names in the
    # portal, and ordinary the moment records appear through incoming
    # traffic (RFC-0040 §4).
    with users_rw() as users:
        return _create_user(body, users, actor_name, role, actor_tenant)


def _create_user(body, users, actor_name, role, actor_tenant):
    username = (body.get("username") or "").strip()
    if not USERNAME_RE.fullmatch(username):
        return {"error": "Benutzername: Kleinbuchstaben/Ziffern/._- (2–40 Zeichen)."}, 400
    if find_user(users, username):
        return {"error": f"Benutzer '{username}' existiert bereits."}, 409
    # A machine principal (RFC-0027 3.1) has no password at all -- it
    # authenticates by key and cannot use the login form. Giving it an
    # unusable password instead would leave a hash nobody can explain.
    kind = "machine" if (body.get("kind") == "machine") else "human"
    if kind == "human" and len(body.get("password") or "") < PASSWORD_MIN:
        return {"error": "Das Passwort braucht mindestens 8 Zeichen."}, 400
    try:
        roles = _validated_roles(body.get("roles"))
        groups = _validated_groups(body.get("groups"))
        email = _validated_email(body.get("email"))
        deactivate_at, delete_at, reason = _validated_schedule(body, roles, {})
    except ValueError as e:
        return {"error": str(e)}, 400
    # Which tenant the account is created into (spec 2.2). A
    # server_admin may name one; anyone else gets their own, whatever
    # the request says -- rule 3 of oaap.core.tenant 2.3, and the
    # reason the role cannot walk out of its tenant.
    if role == "server_admin":
        tenant = resolve_tenant(body.get("tenant") or "")
        if tenant is None:
            return {"error": "Diesen Mandanten gibt es auf diesem Knoten nicht."}, 400
    else:
        tenant = actor_tenant
    # Rule 1 of spec 2.3: a tenant_admin may not grant a node-wide role.
    # Without that the role is a two-step path out of its tenant --
    # create an account, give it server_admin (the node) or support
    # (the health page, which names every instance on the machine),
    # sign in as it. Granting tenant_admin IS allowed, because `tenant`
    # above is already forced to the actor's own: the new administrator
    # cannot land anywhere else.
    if role == "tenant_admin" and NODE_WIDE_ROLES & set(roles):
        return {"error": "Ein tenant_admin darf server_admin und support "
                         "nicht vergeben."}, 403
    # server_admin on a machine is refused for the same reason a key
    # may not carry it (RFC-0027 D2): nothing that authenticates from a
    # config file should hold the node.
    if kind == "machine" and "server_admin" in roles:
        return {"error": "Ein Maschinen-Prinzipal darf server_admin nicht "
                         "halten (RFC-0027 D2)."}, 400
    users.append({
        "username": username,
        # RFC-0040 D1: assigned here, at creation, and never again.
        "id": new_user_id(),
        "display_name": (body.get("display_name") or "").strip()[:DISPLAY_NAME_MAX],
        # An address an administrator types is not thereby proven. The
        # flag is set in a separate, deliberate step (users_update), so
        # that asserting "this address is real" is never something that
        # happens as a side effect of filling in a form.
        "email": email,
        "email_verified": False,
        "password_hash": ("" if kind == "machine"
                          else generate_password_hash(body["password"])),
        "kind": kind,
        "roles": roles,
        "groups": groups,
        "tenant": tenant,
        "active": True,
        # RFC-0046 §6.2: the password an administrator typed is known to
        # somebody else, so the first sign-in has to replace it. The
        # default is "yes"; a caller that really means an initial
        # password to keep says so (`false`), and a machine has none.
        "must_change_password": (kind == "human"
                                 and body.get("must_change_password", True)
                                 is not False),
        "deactivate_at": deactivate_at,
        "delete_at": delete_at,
        "schedule_reason": reason,
    })
    save_users(users)
    audit("user.create", tenant, username, who=actor_name, role=role,
          detail=("machine, " if kind == "machine" else "")
                 + "roles: " + ",".join(roles)
                 + (f"; deactivate {deactivate_at}" if deactivate_at else "")
                 + (f"; delete {delete_at}" if delete_at else ""))
    return {"ok": True}, 201


@app.put("/internal/users/<username>")
def users_update(username):
    body = request.get_json(force=True)
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    with users_rw() as users:
        return _update_user(username, body, users, actor_name, role, actor_tenant)


def _update_user(username, body, users, actor_name, role, actor_tenant):
    u = find_user(users, username)
    # "Not found", not "forbidden", for a user of another tenant: the
    # difference between the two answers tells a tenant_admin that the
    # name exists somewhere on this node, which is already information
    # across the boundary (spec 2.3 rule 2).
    if not u or not may_see(role, actor_tenant, u):
        return {"error": "Benutzer nicht gefunden."}, 404
    if role == "tenant_admin" and NODE_WIDE_ROLES & set(body.get("roles") or []):
        return {"error": "Ein tenant_admin darf server_admin und support "
                         "nicht vergeben."}, 403
    try:
        roles = _validated_roles(body.get("roles"))
        groups = _validated_groups(body.get("groups"))
        email = _validated_email(body.get("email"))
        deactivate_at, delete_at, reason = _validated_schedule(body, roles, u)
    except ValueError as e:
        return {"error": str(e)}, 400
    active = bool(body.get("active", True))
    # Last-server_admin protection (RFC-0008): the platform must keep
    # at least one active server_admin, or nobody could manage users,
    # edge routes, external hostnames or the store any more.
    loses_server_admin = "server_admin" in u["roles"] and u["active"] and \
                         ("server_admin" not in roles or not active)
    if loses_server_admin and not other_active_server_admin_exists(users, username):
        return {"error": "Das ist der letzte aktive server_admin — "
                         "bitte zuerst jemand anderem server_admin geben."}, 409
    was_roles, was_active = list(u["roles"]), u["active"]
    was_email, was_verified = u.get("email", ""), bool(u.get("email_verified"))
    u["roles"] = roles
    # oaap.core.tenant 2.8.1: an origin only for a role still held. A role
    # a person takes away the mapping gives back at the next login if
    # the group still says so; one a person adds is theirs.
    source = {r: g for r, g in (u.get("role_source") or {}).items()
              if r in roles}
    if source:
        u["role_source"] = source
    else:
        u.pop("role_source", None)
    u["groups"] = groups
    u["active"] = active
    was_when = (u.get("deactivate_at", ""), u.get("delete_at", ""))
    u["deactivate_at"], u["delete_at"] = deactivate_at, delete_at
    u["schedule_reason"] = reason
    u["display_name"] = (body.get("display_name") or "").strip()[:DISPLAY_NAME_MAX]
    # RFC-0040 §3.2: a CHANGED address is an address nobody proved, so
    # the flag falls with it -- the caller cannot keep an old assertion
    # alive under a new address by simply not mentioning the flag. An
    # unchanged address keeps whatever the request says, which is how an
    # administrator asserts one ("I know this person, this is their
    # address"), the only writer of the flag until an identity provider
    # brings a verification flow (§6).
    u["email"] = email
    u["email_verified"] = (bool(body.get("email_verified"))
                           and bool(email) and email == was_email)
    # The tenant is deliberately NOT settable here (spec 2.2): moving a
    # user between tenants is moving a person between customers, and the
    # honest form of that is a new account, not a field edit.
    # The `id` is not settable at all, by anybody, ever (RFC-0040 D1) --
    # it is not in this list, and there is no request that puts it there.
    save_users(users)
    detail = "roles: " + ",".join(roles)
    if set(was_roles) != set(roles):
        detail += " (was " + ",".join(was_roles) + ")"
    if was_active != active:
        detail += "; deactivated" if not active else "; reactivated"
        person_event(u, "unlocked" if active else "locked", by="admin")
    if was_when != (deactivate_at, delete_at):
        detail += (f"; deactivate_at {deactivate_at or '-'}, "
                   f"delete_at {delete_at or '-'}"
                   + (f" ({reason})" if reason else ""))
    if was_email != email:
        detail += "; e-mail set" if email else "; e-mail removed"
    if u["email_verified"] != was_verified:
        detail += ("; e-mail asserted as verified" if u["email_verified"]
                   else "; e-mail no longer verified")
    elif bool(body.get("email_verified")) and not u["email_verified"]:
        # Said in the log, not swallowed: the caller asked for the
        # assertion and did not get it, because the address changed in
        # the same request. A silent "no" here is how an administrator
        # comes to believe an address was proven.
        detail += "; verification refused (the address changed)"
    audit("user.change", resolve_tenant(u.get("tenant")) or "", username,
          who=actor_name, role=role, detail=detail)
    return {"ok": True}


@app.post("/internal/users/<username>/password")
def users_set_password(username):
    body = request.get_json(force=True)
    actor_name = _actor(body)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    with users_rw() as users:
        u = find_user(users, username)
        if not u or not may_see(role, actor_tenant, u):
            return {"error": "Benutzer nicht gefunden."}, 404
        if len(body.get("password") or "") < PASSWORD_MIN:
            return {"error": "Das Passwort braucht mindestens 8 Zeichen."}, 400
        if u.get("kind", "human") == "machine":
            return {"error": "Ein Maschinen-Prinzipal hat kein Passwort."}, 400
        u["password_hash"] = generate_password_hash(body["password"])
        # RFC-0046 §6.2: a password somebody else set is one somebody
        # else knows -- the person changes it at the next sign-in. Said
        # `false` only by a caller that means it (an operator fixing their
        # own account on purpose).
        forced = body.get("must_change_password", True) is not False
        u["must_change_password"] = forced
        # Existing sessions of that person end with the old password.
        u["session_epoch"] = u.get("session_epoch", 0) + 1
        save_users(users)
    audit("user.password", resolve_tenant(u.get("tenant")) or "", username,
          who=actor_name, role=role,
          detail="must change at next sign-in" if forced else "")
    return {"ok": True}


@app.delete("/internal/users/<username>")
def users_delete(username):
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body) or _actor(request.args)
    role, actor_tenant, err = authority(actor_name)
    if not role:
        return {"error": err or "Nicht berechtigt."}, 403
    with users_rw() as users:
        return _delete_user(username, users, actor_name, role, actor_tenant)


def _delete_user(username, users, actor_name, role, actor_tenant):
    """Remove a user record (RFC-0046 §6.4; identity 2.4 left this open).

    The record goes. The audit log keeps the name and the `id` as TEXT
    (entries already written must stay readable); apps that stored the
    name keep a string that no longer resolves, which is what "the person
    is gone" should look like. Sessions die by themselves -- a cookie
    naming a user that does not exist fails `_by_session`.

    Refused, each with its reason: the actor themselves (an administrator
    who deletes their own account cannot be told what happened); a holder
    of server_admin (RFC-0008: the node keeps its administrators); the
    last tenant_admin of a tenant (nobody would remain to manage it); a
    user with an API key that still works (revoke it first -- deleting the
    principal would leave a credential naming nobody). Whether a person's
    INSTANCES are gone is not identity's to know; the caller that owns
    that rule (RFC-0046 §5) asks before it comes here.
    """
    u = find_user(users, username)
    if not u or not may_see(role, actor_tenant, u):
        return {"error": "Benutzer nicht gefunden."}, 404
    if username == actor_name:
        return {"error": "Das eigene Konto löscht man nicht selbst."}, 409
    if "server_admin" in u["roles"]:
        return {"error": "Ein server_admin wird nicht gelöscht — zuerst "
                         "die Rolle abgeben."}, 409
    if "tenant_admin" in u["roles"]:
        mine = resolve_tenant(u.get("tenant"))
        others = [x for x in users if x["username"] != username
                  and "tenant_admin" in x["roles"]
                  and resolve_tenant(x.get("tenant")) == mine]
        if not others:
            return {"error": "Das ist der letzte tenant_admin dieses "
                             "Mandanten — zuerst jemand anderem die Rolle "
                             "geben."}, 409
    live = [k["id"] for k in load_keys()
            if k["principal"] == username and not k["revoked"]
            and (not k.get("expires") or k["expires"] > _now_iso())]
    if live:
        return {"error": "Es gibt noch gültige API-Schlüssel dieses "
                         "Benutzers (" + ", ".join(live) + ") — zuerst "
                         "entziehen.", "keys": live}, 409
    users.remove(u)
    save_users(users)
    with authz_rw() as st:
        if authz.end_for_subject(st, u.get("id", ""), who=actor_name):
            save_authz(st)
    audit("user.delete", resolve_tenant(u.get("tenant")) or "", username,
          who=actor_name, role=role,
          detail=f"id {u.get('id', '')}"
                 + (f", {u['display_name']}" if u.get("display_name") else "")
                 + ("; machine" if u.get("kind") == "machine" else ""))
    return {"ok": True, "id": u.get("id", "")}


def _delete_tenant_accounts(tenant, users, actor_name, role, dry=False):
    """Every local account of one tenant, for a rollback that removes the
    tenant itself (RFC-0055 §11, RFC-0104 2026-11-20).

    The last-tenant_admin rule of `_delete_user` protects a tenant that
    goes on; here the tenant goes, so nobody is left to manage -- that
    rule does not apply. The others do: a server_admin is never deleted
    this way, and a user with a working API key is named, not deleted.
    All or nothing: one refusal deletes nobody. Realm persons are not
    accounts of this file and stay. `dry` only answers who would go.
    """
    if role != "server_admin":
        return {"error": "Nur ein server_admin entfernt die Konten eines "
                         "Mandanten."}, 403
    # Never `resolve_tenant("")`: an empty reference means the DEFAULT
    # tenant there, and this deletes every account of what it finds.
    ref = (tenant or "").strip()
    known = known_tenants()
    tid = ref if ref in known else next(
        (k for k, t in known.items() if ref and (t or {}).get("label") == ref), "")
    if not tid or tid == default_tenant_id():
        return {"error": "Mandant nicht gefunden."}, 404
    mine = [u for u in users if resolve_tenant(u.get("tenant")) == tid]
    admins = [u["username"] for u in mine if "server_admin" in u["roles"]]
    if admins:
        return {"error": "Ein server_admin wird nicht gelöscht — zuerst die "
                         "Rolle abgeben: " + ", ".join(admins)}, 409
    now = _now_iso()
    keyed = sorted({k["principal"] for k in load_keys()
                    if k["principal"] in {u["username"] for u in mine}
                    and not k["revoked"]
                    and (not k.get("expires") or k["expires"] > now)})
    if keyed:
        return {"error": "Gültige API-Schlüssel — zuerst entziehen: "
                         + ", ".join(keyed), "keys": keyed}, 409
    names = [u["username"] for u in mine]
    if dry:
        return {"ok": True, "would_delete": names}, 200
    for u in mine:
        users.remove(u)
    save_users(users)
    with authz_rw() as st:
        changed = False
        for u in mine:
            changed = authz.end_for_subject(st, u.get("id", ""), who=actor_name) or changed
        if changed:
            save_authz(st)
    for u in mine:
        audit("user.delete", tid, u["username"], who=actor_name, role=role,
              detail=f"id {u.get('id', '')}; Rückbau des Mandanten")
    return {"ok": True, "deleted": names}, 200


# ---------------------------------------------------------------------------
# BUSINESS AUTHORIZATION (oaap.core.authorization 0.1, RFC-0045 stages 1+2)
#
# What a person may DO inside an app -- never what may enter the node.
# The pure half (declaration check, comparison, resolution) is
# authorization.py; this is the half that holds the state, checks who
# asks, and writes the tenant log.
#
# One file, one lock, like the user file. Reads are lock-free because
# the save swaps the file in whole.

AUTHZ_FILE = os.path.join(DATA_DIR, "authorization.json")
AUTHZ_LOCK_FILE = os.path.join(DATA_DIR, "authorization.lock")
AUTHZ_SCOPE = "oaap.authz"           # must agree with appctl.AUTHZ_KEY_SCOPE


def load_authz():
    state = _load(AUTHZ_FILE, None) or {}
    base = authz.empty_state()
    for k, v in base.items():
        state.setdefault(k, v)
    return state


def save_authz(state):
    """Only ever called inside authz_rw()."""
    _save(AUTHZ_FILE, state)


@contextlib.contextmanager
def authz_rw():
    """The authorization state, open for change: lock, load, hand over."""
    try:
        import fcntl
    except ImportError:
        yield load_authz()
        return
    fd = os.open(AUTHZ_LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield load_authz()
    finally:
        os.close(fd)


def _authz_actor(body_or_args):
    """(role, tenant, actor record, error response or None).

    The tenant of a tenant_admin is the one on their OWN record; a
    server_admin names the tenant, and only a server_admin may. Business
    grants belong to a tenant and nothing here can cross it.
    """
    door = g.get("authz_admin")
    if door:
        # Through the admin door (spec 2.10) the key is authenticated and the
        # person verified already; the tenant is the KEY'S, whatever this
        # request says, and a server_admin does not choose another one.
        return door["role"], door["tenant"], door["person"], None
    name = _actor(body_or_args)
    if not name:
        return "", "", None, ({"error": "actor fehlt."}, 400)
    if (name == "root" and str(body_or_args.get("operator")).lower()
            in ("1", "true") and not find_user(load_users(), "root")):
        # The host operator (`oaap authz ...`): the internal key that got
        # this far is the host's own credential. Acts as server_admin, so
        # the tenant must be named like for any server_admin; a real
        # account called "root" turns this door off rather than sharing it.
        tid = _tenant_by_ref(str(body_or_args.get("tenant") or "").strip())
        if not tid:
            return "", "", None, ({"error": "Welcher Mandant? 'tenant' "
                                            "nennen."}, 400)
        return "server_admin", tid, {"username": "root", "id": ""}, None
    role, tenant, err = authority(name)
    if not role:
        return "", "", None, ({"error": err or "Nicht berechtigt."}, 403)
    if role == "server_admin":
        # Named, never assumed: a grant belongs to ONE tenant, and an
        # operator who forgot to say which must not land in their own.
        ref = str(body_or_args.get("tenant") or "").strip()
        tid = _tenant_by_ref(ref) if ref else ""
        if not tid:
            return "", "", None, ({"error": "Welcher Mandant? 'tenant' "
                                            "nennen."}, 400)
        tenant = tid
    if not tenant:
        return "", "", None, ({"error": err or "Kein Mandant."}, 403)
    return role, tenant, find_user(load_users(), name), None


def _tenant_by_ref(ref):
    """A tenant id from an id or a label, or ''."""
    tenants = known_tenants()
    if ref in tenants:
        return ref
    for tid, t in tenants.items():
        if (t.get("label") or "").lower() == ref.lower():
            return tid
    return ""


def _authz_audit(action, tenant, subject, actor, role, detail=""):
    door = g.get("authz_admin")
    if door:
        # the person is the actor; the log also says which tool they used
        detail = (detail + "; " if detail else "") \
            + "ueber App-Instanz " + door["instance"]
    audit(action, tenant, subject, who=actor, role=role, detail=detail)


@app.post("/internal/authz/register")
def authz_register():
    """The host registers a package's declaration at install (spec 2.2).

    No actor: this is the operator's install path. A destructive change
    answers 409 with the impact UNLESS `confirm` is true -- the caller
    shows it first.
    """
    body = request.get_json(force=True, silent=True) or {}
    app_id = str(body.get("app") or "").strip()
    with authz_rw() as st:
        try:
            if body.get("declaration") is None:
                kind, removed, impact = authz.withdraw(
                    st, app_id, confirm=bool(body.get("confirm")))
            else:
                kind, removed, impact = authz.register(
                    st, app_id, body.get("version"), body["declaration"],
                    confirm=bool(body.get("confirm")))
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        if kind == "destructive" and not body.get("confirm"):
            return {"ok": False, "kind": kind, "removed": removed,
                    "impact": impact}, 409
        save_authz(st)
    for tid, row in impact.items():
        _authz_audit("authz.register", tid, app_id, "root", "root",
                     f"{kind}: {len(removed)} entfernt; Rollen: "
                     + ", ".join(row["roles"])
                     + f"; Zuordnungen: {row['assignments']}")
    if not impact:
        audit("authz.register", "", app_id, who="root", role="root",
              detail=f"{kind} v{body.get('version', '')}")
    return {"ok": True, "kind": kind, "removed": removed, "impact": impact}


@app.post("/internal/authz/instance")
def authz_instance():
    """The host says which app an instance is, when it mints its key.

    `effective` answers for ONE app and one tenant; both come from here,
    never from the request of the app that asks.
    """
    body = request.get_json(force=True, silent=True) or {}
    name = str(body.get("instance") or "").strip()
    tid = resolve_tenant(body.get("tenant"))
    app_id = str(body.get("app") or "").strip()
    if not (name and app_id and tid):
        return {"error": "instance, app und tenant werden gebraucht."}, 400
    rec = {"app": app_id, "tenant": tid}
    if body.get("administer") is True:
        # the admin door opens for this instance (spec 2.10); anything else
        # CLOSES it again -- a redeploy without the manifest key must not
        # leave the door standing
        rec["administer"] = True
    with authz_rw() as st:
        st["instances"][name] = rec
        save_authz(st)
    return {"ok": True}


@app.get("/internal/authz/declarations")
def authz_declarations():
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    st = load_authz()
    out = []
    for app_id, d in sorted(st["declarations"].items()):
        out.append({"app": app_id, "version": d["version"],
                    "declaration": d["declaration"],
                    "roles": sum(1 for r in st["roles"].values()
                                 if r["tenant"] == tenant
                                 and r["app"] == app_id)})
    return {"declarations": out, "tenant": tenant}


def _public_role(st, r):
    return dict(r, collections=[c["name"] for c in st["collections"].values()
                                if r["id"] in c["roles"]])


@app.get("/internal/authz/roles")
def authz_roles_list():
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    st = load_authz()
    return {"roles": [_public_role(st, r) for r in st["roles"].values()
                      if r["tenant"] == tenant]}


@app.post("/internal/authz/roles")
def authz_roles_create():
    body = request.get_json(force=True, silent=True) or {}
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        try:
            rid = authz.create_role(
                st, tenant, str(body.get("app") or ""),
                str(body.get("template") or ""), str(body.get("name") or ""),
                body.get("values") or {}, who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        save_authz(st)
        r = st["roles"][rid]
    _authz_audit("authz.role-create", tenant, r["name"], actor["username"],
                 role, f"{r['app']}/{r['template']} {r['values']}")
    return {"ok": True, "role": r}, 201


@app.get("/internal/authz/collections")
def authz_collections_list():
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    st = load_authz()
    return {"collections": [c for c in st["collections"].values()
                            if c["tenant"] == tenant]}


@app.post("/internal/authz/collections")
def authz_collections_create():
    body = request.get_json(force=True, silent=True) or {}
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        # a role may be named by id or by its (tenant-unique) name
        wanted = []
        by_name = {r["name"]: r["id"] for r in st["roles"].values()
                   if r["tenant"] == tenant}
        for ref in body.get("roles") or []:
            wanted.append(ref if ref in st["roles"] else by_name.get(ref, ref))
        try:
            cid = authz.create_collection(
                st, tenant, str(body.get("name") or ""), wanted,
                who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        save_authz(st)
        c = st["collections"][cid]
    _authz_audit("authz.collection-create", tenant, c["name"],
                 actor["username"], role,
                 "Rollen: " + ", ".join(st["roles"][r]["name"]
                                        for r in c["roles"]))
    return {"ok": True, "collection": c}, 201


@app.get("/internal/authz/assignments")
def authz_assignments_list():
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    st = load_authz()
    who = request.args.get("user", "")
    today = datetime.now(timezone.utc).date()
    return {"assignments": [dict(a, live=authz._live(a, today),
                                 orphaned=authz.orphaned(st, a, today))
                            for a in st["assignments"].values()
                            if a["tenant"] == tenant
                            and (not who or a["subject"] == who)]}


@app.post("/internal/authz/assignments")
def authz_assignments_create():
    body = request.get_json(force=True, silent=True) or {}
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    subject = str(body.get("user") or "").strip()
    target = next((u for u in load_users() if u.get("id") == subject), None)
    if not target or resolve_tenant(target.get("tenant")) != tenant:
        return {"error": "Diese Benutzer-ID gibt es in diesem Mandanten "
                         "nicht."}, 404
    with authz_rw() as st:
        coll = body.get("collection")
        by_name = {c["name"]: c["id"] for c in st["collections"].values()
                   if c["tenant"] == tenant}
        coll = coll if coll in st["collections"] else by_name.get(coll, coll)
        if target.get("kind") == "machine" and coll in st["collections"] \
                and authz.has_may_grant(st, st["collections"][coll]):
            # 400, like every other refusal of THIS assignment: the actor is
            # an admin, and an admin app reads 403 as "you may not administer"
            return {"error": AUTHZ_MACHINE_NO_GRANT}, 400
        try:
            # granted_by is the AUTHENTICATED actor, whatever the body says
            aid = authz.assign(
                st, tenant, coll, subject, body.get("context") or {},
                body.get("valid_from"), body.get("valid_to"),
                granted_by=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        st["assignments"][aid]["granted_by_id"] = actor.get("id", "")
        save_authz(st)
        a = st["assignments"][aid]
        cname = st["collections"][a["collection"]]["name"]
    _authz_audit("authz.assign", tenant, target["username"],
                 actor["username"], role,
                 f"{cname}; Kontext {a['context']}; "
                 f"{a['valid_from'] or '-'} bis {a['valid_to'] or '-'}")
    return {"ok": True, "assignment": a}, 201


@app.delete("/internal/authz/assignments/<aid>")
def authz_assignments_revoke(aid):
    body = request.get_json(force=True, silent=True) or {}
    body = dict(request.args.to_dict(), **body)
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        try:
            changed = authz.revoke(st, tenant, aid, who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 404
        save_authz(st)
        a = st["assignments"][aid]
    if changed:
        _authz_audit("authz.revoke", tenant, a["subject"], actor["username"],
                     role, f"Zuordnung {aid[:8]}")
    return {"ok": True, "ended": changed}


@app.post("/internal/authz/roles/<rid>/retire")
def authz_role_retire(rid):
    body = request.get_json(force=True, silent=True) or {}
    body = dict(request.args.to_dict(), **body)
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        rid = rid if rid in st["roles"] else next(
            (r["id"] for r in st["roles"].values()
             if r["tenant"] == tenant and r["name"] == rid), rid)
        r0 = st["roles"].get(rid)
        if not r0 or r0["tenant"] != tenant:
            return {"error": "Dieser Mandant hat keine solche "
                             "Rolle."}, 404
        try:
            changed = authz.retire_role(st, tenant, rid,
                                        who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 409
        if changed:
            save_authz(st)
    if changed:
        _authz_audit("authz.role-retire", tenant, r0["name"],
                     actor["username"], role, "")
    return {"ok": True, "changed": changed}


@app.post("/internal/authz/collections/<cid>/retire")
def authz_collection_retire(cid):
    body = request.get_json(force=True, silent=True) or {}
    body = dict(request.args.to_dict(), **body)
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        cid = cid if cid in st["collections"] else next(
            (c["id"] for c in st["collections"].values()
             if c["tenant"] == tenant and c["name"] == cid), cid)
        c0 = st["collections"].get(cid)
        if not c0 or c0["tenant"] != tenant:
            return {"error": "Dieser Mandant hat keine solche "
                             "Sammlung."}, 404
        try:
            changed = authz.retire_collection(st, tenant, cid,
                                              who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 409
        if changed:
            save_authz(st)
    if changed:
        _authz_audit("authz.collection-retire", tenant, c0["name"],
                     actor["username"], role, "")
    return {"ok": True, "changed": changed}


# ----------------------------------------------- the admin door (spec 2.10)
# RFC-0045 A7. Until this existed no app could administer: the whole
# administration API opened only to the host's internal key. This is ONE more
# door, for an instance the operator confirmed as a tenant administrator's
# tool. It authenticates a key of its own scope, takes the TENANT from what the
# host recorded for that instance, and verifies the PERSON itself -- the
# handlers behind it are the same functions the host's door uses.

AUTHZ_ADMIN_SCOPE = "oaap.authz.admin"   # must agree with appctl


def _authz_admin_door():
    """Authenticate one admin call. None when it may go on (and the caller is
    then in `g.authz_admin`), else the response to send."""
    if request.headers.get("Authorization", "")[:7].lower() != "bearer ":
        return {"error": "Ein Schluessel (Bereich " + AUTHZ_ADMIN_SCOPE
                + ") wird gebraucht."}, 401
    user, method, refusal = resolve_principal(AUTHZ_ADMIN_SCOPE)
    if refusal is not None:
        return refusal
    if method != "key" or user.get("kind") != "machine" \
            or not str(user.get("username", "")).startswith("instance:"):
        return {"error": "Nur eine App-Instanz mit ihrem Schluessel kommt "
                         "hier hinein."}, 403
    # An unscoped key passes `_by_key` for any scope; this door answers only
    # to a key made for exactly this purpose.
    tok = request.headers.get("Authorization", "")[7:].strip()
    hit = KEY_TOKEN_RE.fullmatch(tok)
    krec = next((k for k in load_keys() if hit and k["id"] == hit.group(1)),
                None)
    if not krec or krec.get("instance") != AUTHZ_ADMIN_SCOPE:
        return {"error": "Dieser Schluessel ist nicht fuer die Verwaltung "
                         "ausgestellt (Bereich " + AUTHZ_ADMIN_SCOPE
                + ")."}, 403
    name = user["username"].split(":", 1)[1]
    inst = load_authz()["instances"].get(name)
    if not inst or not inst.get("administer"):
        return {"error": "Diese Instanz ist nicht zur Verwaltung "
                         "freigegeben."}, 403
    if resolve_tenant(user.get("tenant")) != inst["tenant"]:
        return {"error": "Der Schluessel gehoert zu einem anderen "
                         "Mandanten als die Instanz."}, 403
    body = request.get_json(force=True, silent=True) or {}
    uid = str(request.args.get("on_behalf_of")
              or (body.get("on_behalf_of") if isinstance(body, dict) else "")
              or "").strip()
    if not uid:
        return {"error": "on_behalf_of (die Benutzer-ID) wird "
                         "gebraucht."}, 400
    person = next((u for u in load_users() if u.get("id") == uid), None)
    if (not person or person.get("kind", "human") == "machine"
            or not person.get("active", True)):
        return {"error": "Diese Person ist hier nicht berechtigt."}, 403
    role, ptenant, _err = authority(person["username"])
    if not (role == "server_admin"
            or (role == "tenant_admin" and ptenant == inst["tenant"])):
        return {"error": "Diese Person ist hier nicht berechtigt."}, 403
    g.authz_admin = {"role": role, "tenant": inst["tenant"],
                     "person": person, "instance": name}
    return None


def authz_admin_users():
    door = g.get("authz_admin")
    if not door:
        return {"error": "nicht ueber die Verwaltungs-Tuer"}, 403
    # ?kind=machine (RFC-0067 §4): the agents of the tenant, so that an admin
    # app can show their rights. Principals the platform made for itself
    # (`instance:`, `remote:`) are nobody's to assign to, and stay out.
    want = "machine" if request.args.get("kind") == "machine" else "human"
    out = [dict({"id": u["id"], "username": u.get("username", ""),
                 "display_name": u.get("display_name", ""),
                 "active": u.get("active", True)},
                **({"kind": "machine"} if want == "machine" else {}))
           for u in load_users()
           if u.get("id") and u.get("kind", "human") == want
           and ":" not in u.get("username", "")
           and resolve_tenant(u.get("tenant")) == door["tenant"]]
    return {"users": sorted(out, key=lambda u: u["username"].lower())}


def authz_admin_effective():
    door = g.get("authz_admin")
    if not door:
        return {"error": "nicht ueber die Verwaltungs-Tuer"}, 403
    tenant = door["tenant"]
    uid = (request.args.get("user") or "").strip()
    target = next((u for u in load_users() if u.get("id") == uid), None)
    if not target or resolve_tenant(target.get("tenant")) != tenant:
        return {"error": "unknown user"}, 404
    st = load_authz()
    today = datetime.now(timezone.utc).date()
    apps = sorted({i["app"] for i in st["instances"].values()
                   if i["tenant"] == tenant and i["app"] in st["declarations"]})
    rows = []
    for a in st["assignments"].values():
        if a["tenant"] != tenant or a["subject"] != uid:
            continue
        c = st["collections"].get(a["collection"]) or {}
        rows.append(dict(
            a, collection_name=c.get("name", ""),
            roles=[(st["roles"].get(r) or {}).get("name", "")
                   for r in c.get("roles", [])],
            live=authz._live(a, today),
            orphaned=authz.orphaned(st, a, today)))
    rows.sort(key=lambda a: a["granted_at"], reverse=True)
    return {"user": uid, "username": target.get("username", ""),
            "kind": target.get("kind", "human"),
            "apps": [{"app": a, "grants": authz.effective(st, tenant, a, uid)}
                     for a in apps],
            "assignments": rows}


def authz_admin_log():
    door = g.get("authz_admin")
    if not door:
        return {"error": "nicht ueber die Verwaltungs-Tuer"}, 403
    rows = []
    try:
        with open(AUDIT_LOG, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if (e.get("tenant") == door["tenant"]
                        and str(e.get("action", "")).startswith("authz.")):
                    rows.append(e)
    except OSError:
        pass
    return {"log": rows[-200:][::-1]}


_AUTHZ_ADMIN_ONE = {
    ("GET", "declarations"): "authz_declarations",
    ("GET", "roles"): "authz_roles_list",
    ("POST", "roles"): "authz_roles_create",
    ("GET", "collections"): "authz_collections_list",
    ("POST", "collections"): "authz_collections_create",
    ("GET", "assignments"): "authz_assignments_list",
    ("POST", "assignments"): "authz_assignments_create",
    ("GET", "mappings"): "authz_mappings_list",
    ("POST", "mappings"): "authz_mappings_create",
    ("GET", "teams"): "authz_teams_list",
    ("GET", "users"): "authz_admin_users",
    ("GET", "effective"): "authz_admin_effective",
    ("GET", "log"): "authz_admin_log",
}
_AUTHZ_ADMIN_ID = {
    ("DELETE", "assignments", ""): "authz_assignments_revoke",
    ("DELETE", "mappings", ""): "authz_mappings_remove",
    ("POST", "roles", "retire"): "authz_role_retire",
    ("POST", "collections", "retire"): "authz_collection_retire",
}


@app.route("/authz/admin/<path:rest>", methods=["GET", "POST", "DELETE"])
def authz_admin_door(rest):
    """The one route of the admin door; the table above is the whole list.

    Anything not in it -- `register`, `instance`, a key, a user -- is a 404
    here, not a refusal: through this door those do not exist.
    """
    bad = _authz_admin_door()
    if bad is not None:
        return bad
    parts = rest.strip("/").split("/")
    fn = None
    if len(parts) == 1:
        fn = _AUTHZ_ADMIN_ONE.get((request.method, parts[0]))
        args = ()
    elif len(parts) in (2, 3) and parts[1]:
        fn = _AUTHZ_ADMIN_ID.get((request.method, parts[0],
                                  parts[2] if len(parts) == 3 else ""))
        args = (parts[1],)
    if not fn:
        return {"error": "Das gibt es an dieser Tuer nicht."}, 404
    return globals()[fn](*args)


def _authz_instance_caller():
    """The asking instance: (name, its record, None) or (None, None, refusal).

    Authenticated HERE, not by the gateway: the route trusts no header,
    only a bearer key issued for scope `oaap.authz` to an instance
    principal. The app and the tenant come from what the host recorded
    when it minted that key, never from the request.
    """
    if request.headers.get("Authorization", "")[:7].lower() != "bearer ":
        # An API route: no key is a 401, not a redirect to a login page
        # that a script would follow and call success.
        return None, None, ({"error": "Ein Schluessel (Bereich " + AUTHZ_SCOPE
                             + ") wird gebraucht."}, 401)
    user, method, refusal = resolve_principal(AUTHZ_SCOPE)
    if refusal is not None:
        return None, None, refusal
    if method != "key" or user.get("kind") != "machine" \
            or not str(user.get("username", "")).startswith("instance:"):
        return None, None, ({"error": "Nur eine App-Instanz mit ihrem "
                             "Schluessel fragt das."}, 403)
    # `_by_key` lets an UNSCOPED key through for any instance (that is
    # what unscoped means). Here that is not good enough: this route
    # answers only to a key made for exactly this purpose.
    tok = request.headers.get("Authorization", "")[7:].strip()
    hit = KEY_TOKEN_RE.fullmatch(tok)
    krec = next((k for k in load_keys() if hit and k["id"] == hit.group(1)),
                None)
    if not krec or krec.get("instance") != AUTHZ_SCOPE:
        return None, None, ({"error": "Dieser Schluessel ist nicht fuer "
                             "Fachrechte ausgestellt (Bereich " + AUTHZ_SCOPE
                             + ")."}, 403)
    name = user["username"].split(":", 1)[1]
    inst = load_authz()["instances"].get(name)
    if not inst:
        return None, None, ({"error": "Diese Instanz ist fuer Fachrechte "
                             "nicht eingetragen."}, 403)
    if resolve_tenant(user.get("tenant")) != inst["tenant"]:
        return None, None, ({"error": "Der Schluessel gehoert zu einem anderen "
                             "Mandanten als die Instanz."}, 403)
    return name, inst, None


# Delegation (spec 2.12, RFC-0067 §3). The instance's ordinary key opens the
# door; the PERSON is proven by the assertion the gateway gave the app for this
# very person, copied here unchanged. There is no `on_behalf_of`: at this door
# an app cannot name anybody. Not the header X-OAAP-User-Assertion itself: the
# gateway strips every identity header on /authz/*, and that stays true.
AUTHZ_PROOF_HEADER = "X-OAAP-Person-Proof"
AUTHZ_MACHINE_NO_GRANT = ("Ein Maschinen-Prinzipal gibt nichts weiter: Pakete "
                          "mit may_grant bekommt er nicht (RFC-0067 D2).")


def _authz_delegate_person(name, inst):
    """(person, None) from the signed proof, or (None, refusal)."""
    claims, why = assertion.check(assertion_key(),
                                  request.headers.get(AUTHZ_PROOF_HEADER, ""),
                                  name)
    if claims is None:
        return None, ({"error": why}, 401)
    if claims.get("ten") != inst["tenant"]:
        return None, ({"error": "the assertion belongs to another tenant"}, 401)
    person = next((u for u in load_users() if u.get("id") == claims.get("sub")),
                  None)
    if (not person or person.get("kind", "human") != "human"
            or not person.get("active", True)
            or resolve_tenant(person.get("tenant")) != inst["tenant"]):
        return None, ({"error": "Diese Person ist hier nicht berechtigt."}, 403)
    return person, None


@app.route("/authz/delegate/<path:rest>", methods=["GET", "POST", "DELETE"])
def authz_delegate_door(rest):
    name, inst, bad = _authz_instance_caller()
    if bad is not None:
        return bad
    person, bad = _authz_delegate_person(name, inst)
    if bad is not None:
        return bad
    parts = rest.strip("/").split("/")
    if request.method == "GET" and parts == ["grantable"]:
        return {"grantable": authz.grantable(load_authz(), inst["tenant"],
                                             inst["app"], person["id"])}
    if request.method == "GET" and parts == ["person"]:
        return _authz_delegate_lookup(inst, person)
    if request.method == "POST" and parts == ["assignments"]:
        return _authz_delegate_assign(name, inst, person)
    if request.method == "DELETE" and len(parts) == 2 \
            and parts[0] == "assignments" and parts[1]:
        return _authz_delegate_end(name, inst, person, parts[1])
    return {"error": "Das gibt es an dieser Tuer nicht."}, 404


def _authz_delegate_lookup(inst, person):
    """One exact name to one id, never a list (RFC-0067 D7). Every question is
    in the log: this is how somebody would test which names exist."""
    tenant = inst["tenant"]
    wanted = (request.args.get("name") or "").strip()[:128]
    if not authz.grantable(load_authz(), tenant, inst["app"], person["id"]):
        audit("authz.delegate-lookup", tenant, wanted, result="refused",
              who=person["username"], role="delegate")
        return {"error": "Du gibst hier nichts weiter."}, 403
    target = find_user(load_users(), wanted) if wanted else None
    if (not target or ":" in wanted or not target.get("active", True)
            or resolve_tenant(target.get("tenant")) != tenant):
        audit("authz.delegate-lookup", tenant, wanted, result="not_found",
              who=person["username"], role="delegate")
        return {"error": "Diesen Namen gibt es hier nicht."}, 404
    audit("authz.delegate-lookup", tenant, wanted, who=person["username"],
          role="delegate")
    return {"id": target["id"], "name": target["username"],
            "display_name": target.get("display_name", ""),
            "kind": target.get("kind", "human")}


def _authz_delegate_assign(name, inst, person):
    body = request.get_json(force=True, silent=True)
    body = body if isinstance(body, dict) else {}
    tenant = inst["tenant"]
    uid = str(body.get("user") or "").strip()
    target = next((u for u in load_users() if u.get("id") == uid), None)
    if not target or resolve_tenant(target.get("tenant")) != tenant:
        return {"error": "Diese Benutzer-ID gibt es in diesem Mandanten "
                         "nicht."}, 404
    with authz_rw() as st:
        cid = str(body.get("collection") or "")
        coll = st["collections"].get(cid)
        if target.get("kind") == "machine" and coll \
                and authz.has_may_grant(st, coll):
            return {"error": AUTHZ_MACHINE_NO_GRANT}, 403
        context = body.get("context") if isinstance(body.get("context"),
                                                    dict) else {}
        try:
            _via, end = authz.hand_on(st, tenant, inst["app"], person["id"], uid,
                                      cid, context, body.get("valid_to"))
        except authz.AuthzError as e:
            return {"error": str(e)}, 403
        try:
            aid = authz.assign(st, tenant, cid, uid, context, None, end or None,
                               granted_by=person["username"],
                               source="delegated")
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        st["assignments"][aid]["granted_by_id"] = person["id"]
        save_authz(st)
        a = st["assignments"][aid]
        cname = st["collections"][cid]["name"]
    audit("authz.delegate-assign", tenant, target["username"],
          who=person["username"], role="delegate",
          detail=f"{cname}; Kontext {a['context']}; bis {a['valid_to'] or '-'}; "
                 f"ueber App-Instanz {name}")
    return {"ok": True, "assignment": a,
            "end_set_by_holder": bool(end and not body.get("valid_to"))}, 201


def _authz_delegate_end(name, inst, person, aid):
    tenant = inst["tenant"]
    with authz_rw() as st:
        a = st["assignments"].get(aid)
        if not a or not authz.may_end(st, tenant, inst["app"], person["id"], a):
            # the same answer for "not there" and "not yours": a delegate does
            # not learn which assignments exist outside their contexts
            return {"error": "Diese Zuordnung kannst du nicht beenden."}, 403
        changed = authz.revoke(st, tenant, aid, who=person["username"])
        save_authz(st)
        subject = a["subject"]
    if changed:
        audit("authz.delegate-revoke", tenant, subject, who=person["username"],
              role="delegate", detail=f"Zuordnung {aid[:8]}; "
                                      f"ueber App-Instanz {name}")
    return {"ok": True, "ended": changed}


@app.get("/authz/effective")
def authz_effective():
    """What the asking app's own objects allow a person NOW (spec 2.4)."""
    _name, inst, bad = _authz_instance_caller()
    if bad is not None:
        return bad
    st = load_authz()
    uid = (request.args.get("user") or "").strip()
    target = next((u for u in load_users() if u.get("id") == uid), None)
    if not target or resolve_tenant(target.get("tenant")) != inst["tenant"]:
        # not "an empty list": a person of another tenant is unknown here
        return {"error": "unknown user"}, 404
    grants = authz.effective(st, inst["tenant"], inst["app"], uid)
    resp = {"user": uid, "app": inst["app"], "tenant": inst["tenant"],
            "grants": grants, "fresh_for": authz.FRESH_FOR}
    return resp


def _authz_sync_login(tid, user_id, username, claims):
    """At EVERY login through a provider: the person's mapped groups
    become (or stop being) assignments (RFC-0045 section 5.2).

    Never refuses a login: rights bookkeeping must not lock a person out
    of the place they are allowed to be in. A failure is reported and the
    next login tries again. What it never does is read a group as a
    platform role -- it cannot, this function has no way to name one.
    """
    try:
        groups = idp.realm_groups(claims)
        with authz_rw() as st:
            added, ended = authz.sync_login(st, tid, user_id, groups)
            if added or ended:
                save_authz(st)
                names = {cid: c["name"]
                         for cid, c in st["collections"].items()}
        if added or ended:
            audit("authz.idp-sync", tid, username, who=username, role="-",
                  detail="; ".join(
                      [f"gegeben: {names.get(cid, cid)} (Gruppe {g})"
                       for cid, g in added]
                      + [f"beendet: {names.get(cid, cid)} (Gruppe {g})"
                         for cid, g in ended]))
    except Exception as e:                       # noqa: BLE001
        print(f"WARNING: authorization sync at login failed for "
              f"{username}: {e}", flush=True)


@app.get("/internal/authz/mappings")
def authz_mappings_list():
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    st = load_authz()
    names = {cid: c["name"] for cid, c in st["collections"].items()}
    return {"mappings": [dict(m, collection_name=names.get(m["collection"], ""))
                         for m in st["mappings"].values()
                         if m["tenant"] == tenant]}


@app.get("/internal/authz/teams")
def authz_teams_list():
    """The tenant's teams and what each team's realm group gives (RFC-0131
    §12): the page "Organisation" shows it, an admin app offers the groups.
    Read only; identity reads tenants.json and never writes it."""
    role, tenant, _u, bad = _authz_actor(request.args)
    if bad:
        return bad
    org = (known_tenants().get(tenant) or {}).get("org") or {}
    return {"teams": authz.team_rights(load_authz(), tenant, org)}


@app.post("/internal/authz/mappings")
def authz_mappings_create():
    body = request.get_json(force=True, silent=True) or {}
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        by_name = {c["name"]: c["id"] for c in st["collections"].values()
                   if c["tenant"] == tenant}
        coll = body.get("collection")
        coll = coll if coll in st["collections"] else by_name.get(coll, coll)
        try:
            mid = authz.add_mapping(st, tenant, str(body.get("group") or ""),
                                    coll, who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 400
        save_authz(st)
        m = st["mappings"][mid]
        cname = st["collections"][m["collection"]]["name"]
    _authz_audit("authz.mapping-add", tenant, m["group"], actor["username"],
                 role, f"Gruppe '{m['group']}' gibt '{cname}' "
                       "(bei jeder Anmeldung neu gelesen)")
    return {"ok": True, "mapping": m}, 201


@app.delete("/internal/authz/mappings/<mid>")
def authz_mappings_remove(mid):
    body = request.get_json(force=True, silent=True) or {}
    body = dict(request.args.to_dict(), **body)
    role, tenant, actor, bad = _authz_actor(body)
    if bad:
        return bad
    with authz_rw() as st:
        try:
            m = dict(st["mappings"].get(mid) or {})
            n = authz.remove_mapping(st, tenant, mid, who=actor["username"])
        except authz.AuthzError as e:
            return {"error": str(e)}, 404
        save_authz(st)
    _authz_audit("authz.mapping-remove", tenant, m.get("group", ""),
                 actor["username"], role,
                 f"{n} Zuordnung(en) beendet")
    return {"ok": True, "ended": n}


# ------------------------------------------------ RFC-0126: apps invite people
#
# The gateway serves /platform/people/* on an instance's own site, lets only
# the key scoped to oaap.people.invite:<instance> through and passes here as
# /people/v1/... with the source headers. identity believes the source only
# when its own principal names the same instance, takes the tenant from that
# principal's record, and acts at the tenant's realm only through the realm's
# own invitation client (D12; secret written by `oaap tenant people <t> on`).
import hashlib  # noqa: E402
import people_kc  # noqa: E402

PEOPLE_LIMITS_FILE = os.path.join(DATA_DIR, "people-limits.json")
PEOPLE_PER_HOUR, PEOPLE_PER_DAY, PEOPLE_PER_ADDRESS_DAY = 20, 100, 3
_people_realms = {}


def _people_caller():
    """(instance, tid, tenant_record, realm) or raises people_kc.RealmError."""
    user = request.headers.get("X-OAAP-User", "")
    src = request.headers.get("X-OAAP-Source-Instance", "")
    if not src or user != f"instance:{src}":
        raise people_kc.RealmError(403, "this door is for an instance's own people key, "
                                        "on its own site (RFC-0126 §4)")
    me = find_user(load_users(), user)
    if not me or me.get("kind") != "machine" or not me.get("active", True):
        raise people_kc.RealmError(403, f"'{src}' is not an instance of this node")
    tid = me.get("tenant") or ""
    t = known_tenants().get(tid) or {}
    if not t.get("people_invite"):
        raise people_kc.RealmError(403, "this tenant does not let apps invite people -- "
                                        "the server_admin turns it on (RFC-0126 D2)")
    try:
        with open(IDP_SECRETS_FILE, encoding="utf-8") as f:
            held = ((json.load(f) or {}).get("providers") or {}).get(tid) or {}
    except (OSError, ValueError):
        held = {}
    p = held.get("people") or {}
    if not p.get("secret") or not p.get("issuer"):
        raise people_kc.RealmError(503, "the realm credential for invitations is missing -- "
                                        "`oaap tenant people <label> on` again")
    key = (tid, p["issuer"], p["client_id"], p["secret"])
    realm = _people_realms.get(key)
    if realm is None:
        realm = _people_realms[key] = people_kc.Realm(p["issuer"], p["client_id"], p["secret"])
    return src, tid, t, realm


def _people_events():
    now = time.time()
    try:
        with open(PEOPLE_LIMITS_FILE, encoding="utf-8") as f:
            return [e for e in json.load(f) if now - e[0] < 86400]
    except (OSError, ValueError):
        return []


def _people_hash(email):
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]


def _people_limit(instance, email, kind):
    """'' or the sentence of the limit reached (D5). Counts only mails that
    went out (_people_sent) -- a refused attempt sends nothing and costs
    nothing (measured 2026-11-24: refused attempts used up an address)."""
    now, ev, h = time.time(), _people_events(), _people_hash(email)
    mine = [e for e in ev if e[1] == instance]
    if len([e for e in mine if now - e[0] < 3600]) >= PEOPLE_PER_HOUR:
        return f"more than {PEOPLE_PER_HOUR} invitations an hour from this app"
    if len(mine) >= PEOPLE_PER_DAY:
        return f"more than {PEOPLE_PER_DAY} invitations a day from this app"
    if len([e for e in ev if e[2] == h]) >= PEOPLE_PER_ADDRESS_DAY:
        return f"more than {PEOPLE_PER_ADDRESS_DAY} mails a day to this address"
    return ""


def _people_sent(instance, email, kind):
    ev = _people_events()
    ev.append([time.time(), instance, _people_hash(email), kind])
    _save(PEOPLE_LIMITS_FILE, ev)


def _people_hours(t):
    try:
        return max(1, min(int(t.get("people_link_hours") or people_kc.LINK_HOURS_DEFAULT), 720))
    except (TypeError, ValueError):
        return people_kc.LINK_HOURS_DEFAULT


def _people_public(u, realm, src, hours):
    try:
        doc = realm.read(u["idp"]["subject"], src)
        status = people_kc.status_of(doc, (u.get("people") or {}).get("invited_at_ts"), hours)
    except people_kc.RealmError as e:
        status = "unknown" if e.status != 403 else "foreign"
    if not u.get("active", True) and status != "gone":
        status = "locked"
    return {"user_id": u["id"], "status": status, "email": u.get("email", ""),
            "ref": (u.get("people") or {}).get("ref", ""),
            "invited_at": (u.get("people") or {}).get("invited_at", ""),
            "last_login": (u.get("idp") or {}).get("last_login", "")}


def _people_err(e):
    return {"error": str(e)}, e.status


@app.post("/people/v1/invite")
def people_invite():
    try:
        src, tid, t, realm = _people_caller()
    except people_kc.RealmError as e:
        return _people_err(e)
    body = request.get_json(silent=True) or {}
    email = str(body.get("email") or "").strip()
    bad = people_kc.email_error(email)
    if bad:
        return {"error": bad}, 400
    name = str(body.get("name") or "")[:200]
    lang = str(body.get("language") or (t.get("language") or "de"))[:5]
    ref = str(body.get("ref") or "")[:200]
    provider, _secret = tenant_provider(tid)
    if not provider:
        return {"error": "the tenant has no provider -- invitations need its realm (D9)"}, 409
    pkey = idp.provider_key(provider)
    with users_rw() as users:
        low = email.lower()
        if any((u.get("email") or "").lower() == low and u.get("tenant") == tid for u in users):
            return {"error": "exists: this address already belongs to a person of the tenant; "
                             "the tenant admin links existing people (RFC-0126 D8)"}, 409
        why = _people_limit(src, email, "invite")
        if why:
            audit("people.invite", tid, low, "refused", who=f"instance:{src}", detail=why)
            return {"error": why}, 429
        try:
            sub = realm.create(email, src, name, lang)
        except people_kc.RealmError as e:
            audit("people.invite", tid, low, "refused", who=f"instance:{src}", detail=str(e))
            return _people_err(e)
        username = idp.local_username({"preferred_username": low, "email": low},
                                      [x.get("username", "") for x in users],
                                      prefix=idp.tenant_name_prefix(t))
        now = _now_iso()
        record = {
            "username": username, "password_hash": "", "roles": ["partner"], "groups": [],
            "active": True, "kind": "human", "tenant": tid, "display_name": name or low,
            "email": low, "email_verified": False, "id": new_user_id(), "session_epoch": 0,
            "idp": {"provider": pkey, "subject": sub, "bound": now, "last_login": ""},
            "invited_by": f"instance:{src}",
            "people": {"invited_at": now, "invited_at_ts": time.time(), "ref": ref},
        }
        users.append(record)
        save_users(users)
    hours = _people_hours(t)
    try:
        realm.mail(sub, src, hours)
    except people_kc.RealmError as e:
        audit("people.invite", tid, username, "failed", who=f"instance:{src}",
              detail=f"login made, mail not sent: {e}")
        return {"user_id": record["id"], "status": "invited", "mail": "failed",
                "error": str(e)}, 201
    _people_sent(src, email, "invite")
    audit("people.invite", tid, username, who=f"instance:{src}", role="-",
          detail=f"ref={ref} · link {hours} h · partner")
    return {"user_id": record["id"], "status": "invited", "ref": ref}, 201


def _people_mine(users, src, uid):
    u = next((x for x in users if x.get("id") == uid), None)
    if not u or u.get("invited_by") != f"instance:{src}":
        return None
    return u


@app.get("/people/v1")
@app.get("/people/v1/")
def people_list():
    try:
        src, tid, t, realm = _people_caller()
    except people_kc.RealmError as e:
        return _people_err(e)
    ref = request.args.get("ref")
    mine = [u for u in load_users() if u.get("invited_by") == f"instance:{src}"
            and u.get("tenant") == tid
            and (ref is None or (u.get("people") or {}).get("ref") == ref)]
    hours = _people_hours(t)
    return {"people": [_people_public(u, realm, src, hours) for u in mine[:200]]}


@app.get("/people/v1/<uid>")
def people_one(uid):
    try:
        src, tid, t, realm = _people_caller()
    except people_kc.RealmError as e:
        return _people_err(e)
    u = _people_mine(load_users(), src, uid)
    if not u:
        return {"error": "not a person this app invited"}, 404
    return _people_public(u, realm, src, _people_hours(t))


@app.post("/people/v1/<uid>/<action>")
def people_act(uid, action):
    if action not in ("resend", "lock", "unlock"):
        return {"error": "resend, lock or unlock"}, 404
    try:
        src, tid, t, realm = _people_caller()
    except people_kc.RealmError as e:
        return _people_err(e)
    with users_rw() as users:
        u = _people_mine(users, src, uid)
        if not u:
            return {"error": "not a person this app invited"}, 404
        sub = u["idp"]["subject"]
        try:
            if action == "resend":
                st_now = people_kc.status_of(realm.read(sub, src),
                                             (u.get("people") or {}).get("invited_at_ts"),
                                             _people_hours(t))
                if st_now not in ("invited", "expired"):
                    return {"error": f"the person is {st_now}; an invitation goes only to "
                                     "someone who has not confirmed yet -- 'forgot password' "
                                     "is the realm's own way (RFC-0126 D11)"}, 409
                why = _people_limit(src, u.get("email", ""), "resend")
                if why:
                    return {"error": why}, 429
                realm.mail(sub, src, _people_hours(t))
                _people_sent(src, u.get("email", ""), "resend")
                u.setdefault("people", {})["invited_at_ts"] = time.time()
            else:
                realm.set_enabled(sub, src, action == "unlock")
                changed = u.get("active", True) != (action == "unlock")
                u["active"] = action == "unlock"
                if action == "lock":
                    u["session_epoch"] = u.get("session_epoch", 0) + 1
        except people_kc.RealmError as e:
            audit(f"people.{action}", tid, u["username"], "refused", who=f"instance:{src}", detail=str(e))
            return _people_err(e)
        save_users(users)
    audit(f"people.{action}", tid, u["username"], who=f"instance:{src}", role="-")
    if action != "resend" and changed:
        person_event(u, action + "ed", by="app")
    return _people_public(u, realm, src, _people_hours(t))


# ------------------------------------- RFC-0127 stage 2: identity publishes
#
# identity tells the instance that invited a person (RFC-0126) when that
# person logs in for the first time, is locked or unlocked -- addressed
# events of the platform types in the twin's bus_model (oaap.events.bus
# 0.4). identity holds no database: it writes each event into a small
# outbox file first and hands it to the twin's internal door with the
# platform key, in order; what the twin cannot take yet (down, restarting)
# stays and is tried again every 30 seconds. A refusal (4xx) is final and
# written to stderr -- the event was wrong, retrying would not change it.
import threading  # noqa: E402

BUS_OUTBOX_FILE = os.path.join(DATA_DIR, "bus-outbox.json")
BUS_OUTBOX_LOCK = os.path.join(DATA_DIR, "bus-outbox.lock")
BUS_URL = os.environ.get("OAAP_TWIN_URL", "http://twin:8000") + "/internal/bus/platform"
BUS_OUTBOX_MAX, BUS_OUTBOX_DAYS, BUS_RETRY_S = 1000, 7, 30


def person_event_item(u, what, by="", now=None):
    """The outbox item for user record `u`, or None when no app invited the
    person (pure; tested)."""
    inst = u.get("invited_by") or ""
    if not inst.startswith("instance:") or not u.get("id"):
        return None
    data = {"user_id": u["id"]}
    ref = (u.get("people") or {}).get("ref")
    if ref:
        data["ref"] = ref
    if by:
        data["by"] = by
    return {"tenant": u.get("tenant", ""), "publisher": "identity",
            "type": f"oaap.identity.person.{what}.v1", "subject": u["id"],
            "data": data, "to": inst[len("instance:"):],
            "at": time.time() if now is None else now}


@contextlib.contextmanager
def _bus_lock():
    try:
        import fcntl
    except ImportError:
        yield
        return
    fd = os.open(BUS_OUTBOX_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _bus_queue():
    try:
        with open(BUS_OUTBOX_FILE, encoding="utf-8") as f:
            q = json.load(f)
        return q if isinstance(q, list) else []
    except (OSError, ValueError):
        return []


def person_event(u, what, by=""):
    item = person_event_item(u, what, by)
    if item is None:
        return
    try:
        with _bus_lock():
            q = _bus_queue()
            q.append(item)
            _save(BUS_OUTBOX_FILE, q[-BUS_OUTBOX_MAX:])
    except OSError as e:
        print(f"bus: {item['type']} for {item['subject']} not queued: {e}",
              file=sys.stderr, flush=True)
        return
    threading.Thread(target=bus_flush, daemon=True).start()


def _bus_send(item):
    """'sent', 'refused' or 'later'."""
    body = json.dumps({k: v for k, v in item.items() if k != "at"}).encode()
    req = urllib.request.Request(BUS_URL, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-OAAP-Internal-Key": INTERNAL_KEY})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read()
            return "sent"
    except urllib.error.HTTPError as e:
        if 400 <= e.code < 500 and e.code not in (401, 408, 429):
            print(f"bus: {item['type']} for {item['subject']} refused {e.code}: "
                  f"{e.read()[:200]!r}", file=sys.stderr, flush=True)
            return "refused"
        return "later"
    except (OSError, ValueError):
        return "later"


def bus_flush():
    """Hand the outbox to the twin, oldest first; stop at the first
    'later' so the order per person holds."""
    if not os.path.exists(BUS_OUTBOX_FILE):
        return
    with _bus_lock():
        q = _bus_queue()
        if not q:
            return
        old = time.time() - BUS_OUTBOX_DAYS * 86400
        keep = [i for i in q if i.get("at", 0) >= old]
        while keep:
            if _bus_send(keep[0]) == "later":
                break
            keep.pop(0)
        if keep != q:
            _save(BUS_OUTBOX_FILE, keep)


def _bus_loop():
    while True:
        time.sleep(BUS_RETRY_S)
        try:
            bus_flush()
        except Exception as e:  # noqa: BLE001 -- the loop must not die
            print(f"bus: flush failed: {e}", file=sys.stderr, flush=True)


if os.environ.get("OAAP_IDENTITY_BUS_LOOP", "1") == "1" and INTERNAL_KEY:
    threading.Thread(target=_bus_loop, daemon=True).start()


# ------------------------------------------------- a phone (RFC-0142 stage 2)
#
# Pairing: the portal asks for a code on behalf of the signed-in person
# (/internal/devices/code), shows it as QR and text; the installed app
# redeems it at /auth/device/pair with the public half of its device key
# and receives a device session. /auth/* is a public route at every site
# (strip_identity): the code, the device key's signature and the token are
# the only proofs here. The token opens /m/api and nothing else (see
# resolve_principal).

DEVICES_FILE = os.path.join(DATA_DIR, "devices.json")
# stage 2b: the header /verify answers for a foreign pairing (appctl copies
# it at the /m/api door only), and the preflight that door forwards
DEVICE_ORIGIN_HEADER = "X-OAAP-Device-Origin"
DEVICE_PREFLIGHT = "/auth/device/preflight"
# stage 3: the phone's passkey answer for one action comes in PROOF; /verify
# checks it and names the action it confirmed in CONFIRMED (appctl copies
# that at the /m/api door only, the portal compares it with the request)
DEVICE_PROOF_HEADER = "X-OAAP-Device-Proof"
DEVICE_CONFIRMED_HEADER = "X-OAAP-Device-Confirmed"
PROOF_MAX = 8192
DEVICES_LOCK_FILE = os.path.join(DATA_DIR, "devices.lock")
# last_seen is written at most this often per device -- a phone polls
# every minute, and the store is a file
DEVICE_TOUCH_S = 300


@contextlib.contextmanager
def devices_rw():
    """The device store, open for change -- the lock spans the read
    (users_rw's reasoning). A no-op lock where fcntl is missing."""
    try:
        import fcntl
    except ImportError:
        fcntl = None
    fd = None
    if fcntl is not None:
        fd = os.open(DEVICES_LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        store = devices.normal(_load(DEVICES_FILE, devices.empty()))
        before = json.dumps(store, sort_keys=True)
        yield store
        devices.prune(store, time.time())
        if json.dumps(store, sort_keys=True) != before:
            _save(DEVICES_FILE, store)
    finally:
        if fd is not None:
            os.close(fd)


def load_devices():
    return devices.normal(_load(DEVICES_FILE, devices.empty()))


def _device_refusal(detail, status=401):
    return _key_refusal("invalid_token" if status == 401 else "insufficient_scope",
                        detail, status)


def _by_device(token):
    """Method `device`: which person's phone is this? Roles from the LIVE
    user store, like a session -- and unlike an API key it carries
    server_admin, because it reaches /m/api only, lasts 8 hours and is
    renewed only with the phone's own key (RFC-0142 D3)."""
    now = time.time()
    dev, why = devices.by_token(load_devices(), token, now)
    if dev is None:
        return None, "device", _device_refusal(why)
    user = find_user(load_users(), dev["user"])
    if not user or not user["active"]:
        return None, "device", _device_refusal("the person is gone or deactivated")
    # moved to another tenant: the phone was paired for the old one
    if (resolve_tenant(user.get("tenant")) or "") != (dev.get("tenant") or ""):
        return None, "device", _device_refusal("the person now belongs to another tenant")
    if now - dev.get("last_seen", 0) > DEVICE_TOUCH_S:
        with devices_rw() as store:
            d = devices.find(store, dev["id"])
            if d is not None:
                d["last_seen"] = now
    g.device = dev
    return user, "device", None


def _device_json(obj, status=200):
    resp = make_response(json.dumps(obj, ensure_ascii=False), status)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _device_host():
    """The address the phone talks to (the gateway keeps Host)."""
    return (request.host or "").split(":")[0].lower()


def _device_who(user, dev):
    t = resolve_tenant(user.get("tenant")) or ""
    return {"user": user["username"], "display_name": user.get("display_name") or "",
            "tenant": t, "tenant_label": _label_of(t), "roles": user.get("roles") or [],
            "device": dev["id"], "host": dev.get("host", "")}


@app.post("/internal/devices/code")
def devices_code():
    """A pairing code for the ACTOR's own phone at `host` (§4). The portal
    asks on behalf of the signed-in person; nobody pairs a phone for
    somebody else."""
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    u = find_user(load_users(), actor_name)
    if not u or not u.get("active", True):
        return {"error": "Der handelnde Benutzer ist unbekannt oder inaktiv."}, 403
    if (u.get("kind") or "human") != "human":
        return {"error": "Nur Menschen koppeln ein Handy."}, 403
    host = str(body.get("host") or "").split(":")[0].lower()
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", host):
        return {"error": "Adresse fehlt."}, 400
    now = time.time()
    with devices_rw() as store:
        code = devices.new_code(store, actor_name, host, actor_name, now)
    return {"ok": True, "code": code, "expires": devices.iso(now + devices.CODE_TTL),
            "ttl": devices.CODE_TTL}


@app.get("/internal/devices")
def devices_list():
    """The phones this actor may see: the node (server_admin), the
    tenant's people (tenant_admin), else one's own -- _key_visible's
    three answers."""
    actor_name = _actor(request.args)
    if not actor_name:
        return {"error": "actor fehlt."}, 400
    role, actor_tenant, _err = authority(actor_name)
    out = []
    for d in load_devices()["devices"]:
        if (role == "server_admin"
                or (role == "tenant_admin" and (d.get("tenant") or "") == actor_tenant)
                or d.get("user") == actor_name):
            out.append(devices.public(d))
    out.sort(key=lambda d: (d["revoked"], d["user"], d["created"]))
    return {"devices": out, "scope": role or "self"}


@app.post("/internal/devices/<did>/revoke")
def devices_revoke(did):
    """Trennen (§4): the person themself, their tenant_admin, the node's
    server_admin."""
    body = request.get_json(force=True, silent=True) or {}
    actor_name = _actor(body)
    role, actor_tenant, _err = authority(actor_name)
    with devices_rw() as store:
        d = devices.find(store, did)
        if d is None:
            return {"error": "Dieses Gerät gibt es nicht."}, 404
        if not (role == "server_admin" or d.get("user") == actor_name
                or (role == "tenant_admin" and (d.get("tenant") or "") == actor_tenant)):
            return {"error": "Dieses Gerät gehört nicht in deinen Bereich."}, 403
        was = d.get("revoked")
        devices.revoke(store, did, actor_name, time.time())
    if not was:
        audit("device.revoke", d.get("tenant", ""), d.get("user", ""), who=actor_name,
              role=role or "self", detail=f"device {did} ({d.get('name', '')})")
    return {"ok": True, "already": bool(was)}


@app.post("/auth/device/pair")
def device_pair():
    """{code, name, key} -> {ok, device, token, expires, who, passkey}.
    `key` is the device key's public half (WebCrypto raw, base64url)."""
    body = request.get_json(force=True, silent=True) or {}
    brake = "devcode|" + _client_ip()
    if _login_blocked(brake):
        return _device_json({"ok": False, "error": "Zu viele falsche Codes — "
                                                   "in einer Minute noch einmal."}, 429)
    now = time.time()
    host = _device_host()
    home, why = _device_home(host)
    if why:
        return _device_json({"ok": False, "error": why}, 400)
    users = load_users()
    with devices_rw() as store:
        entry, why = devices.redeem(store, body.get("code"), host, now)
        if entry is None:
            _login_failed(brake)
            return _device_json({"ok": False, "error": why}, 403)
        user = find_user(users, entry["user"])
        if not user or not user["active"]:
            return _device_json({"ok": False, "error": "Das Konto ist deaktiviert."}, 403)
        try:
            dev, token = devices.new_device(
                store, entry, body.get("name"), str(body.get("key") or ""),
                resolve_tenant(user.get("tenant")) or "", now, home=home)
        except ValueError as e:
            return _device_json({"ok": False, "error": str(e)}, 400)
        # a passkey is bound to its domain: an app of another node cannot
        # make one for this node (§4a) -- its actions confirm at home
        challenge = "" if home else devices.passkey_challenge(dev, now)
    _login_succeeded(brake)
    audit("device.pair", dev["tenant"], dev["user"], who=dev["user"], role="self",
          detail=f"device {dev['id']} ({dev['name']}) at {host}"
                 + (f", in the app of {home}" if home else ""))
    return _device_json({
        "ok": True, "device": dev["id"], "token": token,
        "expires": devices.iso(dev["session"]["expires"]), "who": _device_who(user, dev),
        "home": home,
        "passkey": None if home else {
            "challenge": challenge, "rp": host, "user_handle": devices.user_handle(dev),
            "name": user["username"],
            "display_name": user.get("display_name") or user["username"]}})


def _device_home(host):
    """('' | the app's origin, why): a pairing request from this node's own
    page has no foreign origin; one from another node's app (stage 2b)
    must come from an https origin, which the pairing then records."""
    origin = request.headers.get("Origin", "").strip()
    if not origin or origin.lower() == "null":
        return "", ""
    try:
        ohost = (urlsplit(origin).hostname or "").lower()
    except ValueError:
        ohost = ""
    if ohost == host:
        return "", ""
    home = devices.origin_of(origin)
    if not home:
        return "", "Die App stammt von keiner https-Adresse -- so lässt sie sich nicht koppeln."
    return home, ""


def _device_origin():
    """The Origin of a call from another node's app, or ''."""
    o = devices.origin_of(request.headers.get("Origin", ""))
    if not o or o.split("://", 1)[1].split(":")[0] == _device_host():
        return ""
    return o


def _device_cors(resp, origin):
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.vary.add("Origin")
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
    resp.headers["Access-Control-Max-Age"] = "600"
    return resp


@app.after_request
def device_cors(resp):
    """The phone's own doors (/auth/device/*) answer an app of another
    node (stage 2b, B10): each of them wants a code, a signature or a
    token, never a cookie -- no Allow-Credentials, so a cookie never
    rides along. /m/api is stricter: the paired origins only (preflight
    below, the answer through /verify's header)."""
    if not request.path.startswith("/auth/device/") or request.path == DEVICE_PREFLIGHT:
        return resp
    origin = _device_origin()
    return _device_cors(resp, origin) if origin else resp


@app.route(DEVICE_PREFLIGHT, methods=["GET", "OPTIONS"])
def device_preflight():
    """The gateway's /m/api door sends a browser's preflight here: an
    origin that holds a live pairing gets its CORS answer, any other
    nothing (and the browser stops before the call)."""
    resp = make_response("", 204)
    resp.headers["Cache-Control"] = "no-store"
    origin = _device_origin()
    if origin and origin in devices.home_origins(load_devices()):
        _device_cors(resp, origin)
    resp.vary.add("Origin")
    return resp


def _device_bearer():
    """(device, user) for this request's device token, or a refusal."""
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
    dev, why = devices.by_token(load_devices(), token, time.time())
    if dev is None:
        return None, _device_json({"ok": False, "error": why}, 401)
    return dev, None


@app.post("/auth/device/passkey")
def device_passkey():
    """The phone's passkey for this pairing: GET-free -- with no body a
    fresh challenge, with {clientDataJSON, attestationObject} the
    registration (RFC-0142 §4, used by stage 3's confirmations)."""
    dev, refusal = _device_bearer()
    if refusal:
        return refusal
    body = request.get_json(force=True, silent=True) or {}
    now = time.time()
    with devices_rw() as store:
        d = devices.find(store, dev["id"])
        if not body.get("attestationObject"):
            ch = devices.passkey_challenge(d, now)
            return _device_json({"ok": True, "challenge": ch, "rp": _device_host(),
                                 "user_handle": devices.user_handle(d)})
        why = devices.register_passkey(d, body.get("clientDataJSON"),
                                       body.get("attestationObject"), _device_host(), now)
    if why:
        return _device_json({"ok": False, "error": why}, 400)
    audit("device.passkey", dev.get("tenant", ""), dev["user"], who=dev["user"], role="self",
          detail=f"device {dev['id']}")
    return _device_json({"ok": True})


@app.post("/auth/device/renew")
def device_renew():
    """{device, ts, sig} -> {ok, token, expires}: the device key signed
    `oaap-device-renew|<device>|<ts>`. Silent -- no fingerprint (D3)."""
    body = request.get_json(force=True, silent=True) or {}
    did = str(body.get("device") or "")[:24]
    brakes = ["devrenew|" + did, "devrenewclient|" + _client_ip()]
    if any(_login_blocked(b) for b in brakes):
        return _device_json({"ok": False, "error": "Zu viele Fehlversuche."}, 429)
    users = load_users()
    with devices_rw() as store:
        dev, token, why = devices.renew(store, did, body.get("ts"), body.get("sig"), time.time())
        if dev is not None:
            user = find_user(users, dev["user"])
            if (not user or not user["active"]
                    or (resolve_tenant(user.get("tenant")) or "") != (dev.get("tenant") or "")):
                dev["session"] = None
                dev, token, why = None, None, "Das Konto ist deaktiviert oder umgezogen."
    if dev is None:
        for b in brakes:
            _login_failed(b)
        return _device_json({"ok": False, "error": why}, 401)
    return _device_json({"ok": True, "token": token,
                         "expires": devices.iso(dev["session"]["expires"]),
                         "who": _device_who(user, dev)})


@app.post("/auth/device/foreign")
def device_foreign():
    """{foreign: [{host, user}]}: the home app reports its pairings with
    other nodes -- the page *Geräte* lists them as a reminder (§4a: a lost
    phone means one tap per node)."""
    dev, refusal = _device_bearer()
    if refusal:
        return refusal
    if dev.get("home"):
        return _device_json({"ok": False, "error": "Das meldet nur die App am eigenen Knoten."},
                            400)
    items = (request.get_json(force=True, silent=True) or {}).get("foreign")
    if not isinstance(items, list):
        return _device_json({"ok": False, "error": "foreign muss eine Liste sein."}, 400)
    with devices_rw() as store:
        d = devices.find(store, dev["id"])
        devices.set_foreign(d, items, time.time())
        out = list(d.get("foreign") or [])
    return _device_json({"ok": True, "foreign": out})


@app.post("/auth/device/confirm")
def device_confirm():
    """{instance, action, params} -> {ok, challenge, credential, rp, title}:
    the question the passkey answers before an action (RFC-0142 §6, stage
    3) -- bound to exactly this action, two minutes, one try. The answer
    goes with the action itself to /m/api, through /verify."""
    dev, refusal = _device_bearer()
    if refusal:
        return refusal
    if dev.get("home"):
        return _device_json({"ok": False, "error": (
            "Aktionen für diesen Knoten gehen in seiner eigenen App oder im Portal — "
            "ein Fingerabdruck gehört zu einer Adresse.")}, 409)
    if not (dev.get("passkey") or {}).get("key"):
        return _device_json({"ok": False, "error": (
            "Für Aktionen braucht dieses Konto einen Fingerabdruck — unter Konten "
            "„Fingerabdruck hinterlegen“.")}, 409)
    body = request.get_json(force=True, silent=True) or {}
    action = str(body.get("action") or "")
    payload, why = mobile_actions.clean(action, body.get("params"))
    # an action of the node (stage 3, third part) names no instance
    name, why_name = mobile_actions.instance_of(action, body.get("instance"))
    why = why or why_name
    if why:
        return _device_json({"ok": False, "error": why}, 400)
    with devices_rw() as store:
        d = devices.find(store, dev["id"])
        ch = devices.confirm_challenge(d, mobile_actions.digest(name, action, payload),
                                       time.time())
        cred = d["passkey"]["id"]
    return _device_json({"ok": True, "challenge": ch, "credential": cred,
                         "rp": dev.get("host") or _device_host(),
                         "title": mobile_actions.title(action, payload)})


def _device_proof(proof, user):
    """(digest, '') for a passkey answer to this device's pending question,
    or ('', why). The question is spent either way; a wrong answer lands in
    the audit."""
    dev = getattr(g, "device", None) or {}
    data = None
    if len(proof) <= PROOF_MAX:
        try:
            data = json.loads(devices.ub64u(proof).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
    with devices_rw() as store:
        d = devices.find(store, dev.get("id", ""))
        if d is None:
            return "", "Die Kopplung gibt es nicht mehr."
        confirmed, why = devices.verify_assertion(d, data, d.get("host") or _device_host(),
                                                  time.time())
    if why:
        audit("device.confirm", dev.get("tenant", ""), user["username"], who=user["username"],
              role="self", result="denied", detail=f"device {dev.get('id', '')}: {why}")
    return confirmed, why


@app.post("/auth/device/forget")
def device_forget():
    """„Abmelden“ on the phone: this pairing ends, here and there."""
    dev, refusal = _device_bearer()
    if refusal:
        return refusal
    with devices_rw() as store:
        devices.revoke(store, dev["id"], dev["user"], time.time())
    audit("device.revoke", dev.get("tenant", ""), dev["user"], who=dev["user"], role="self",
          detail=f"device {dev['id']} ({dev.get('name', '')}), on the phone")
    return _device_json({"ok": True})


# ------------------------------------------------- push to a phone (RFC-0142 §5)
#
# The phone subscribes with the node's VAPID key and hands the
# subscription to its pairing (/auth/device/push, with its token); the
# person chooses the types (D4). The host's minute job, which knows WHO a
# notification is for (the routing, the roles), hands the messages to
# /internal/devices/push; identity knows WHICH phones, holds the key and
# sends -- it has `cryptography`, the host does not need it.

VAPID_FILE = os.path.join(DATA_DIR, "vapid.json")


def _vapid():
    """The node's push key, made once (0600, identity's own data)."""
    k = _load(VAPID_FILE, None)
    if isinstance(k, dict) and k.get("private") and k.get("public"):
        return k
    k = webpush.new_vapid()
    k["created"] = devices.iso(time.time())
    _save(VAPID_FILE, k)
    return k


def _push_offer(dev, user, store):
    choices = devices.push_choices(user.get("roles"), notify.CATALOGUE)
    chosen = devices.push_chosen(store, dev["user"])
    if chosen is None:
        chosen = devices.push_default(choices, notify.CATALOGUE)
    return choices, chosen


@app.route("/auth/device/push", methods=["GET", "POST"])
def device_push():
    """GET -> {key, on, types: [{type, title, category}], chosen}; POST
    {sub: PushSubscription | null, types: [...]} switches this pairing's
    push on or off and keeps the person's choice. With the token only."""
    dev, refusal = _device_bearer()
    if refusal:
        return refusal
    user = find_user(load_users(), dev["user"])
    if not user or not user["active"]:
        return _device_json({"ok": False, "error": "Das Konto ist deaktiviert."}, 401)
    if request.method == "GET":
        store = load_devices()
        choices, chosen = _push_offer(dev, user, store)
        return _device_json({
            "ok": True, "key": _vapid()["public"],
            "on": bool((dev.get("push") or {}).get("endpoint")),
            "types": [{"type": t, "title": notify.CATALOGUE[t]["title"],
                       "category": notify.CATALOGUE[t]["category"],
                       "category_word": notify.CATEGORY_WORDS.get(
                           notify.CATALOGUE[t]["category"], "")} for t in choices],
            "chosen": chosen})
    body = request.get_json(force=True, silent=True) or {}
    sub = body.get("sub", False)            # absent: keep the subscription
    types = body.get("types")
    if types is not None and not isinstance(types, list):
        return _device_json({"ok": False, "error": "types muss eine Liste sein."}, 400)
    with devices_rw() as store:
        d = devices.find(store, dev["id"])
        choices, chosen = _push_offer(d, user, store)
        if types is None and sub and devices.push_chosen(store, d["user"]) is None:
            types = chosen                   # the first switch-on keeps the default
        why = devices.set_push(store, d, sub, types, choices, time.time())
        on = bool((d.get("push") or {}).get("endpoint"))
        now_chosen = devices.push_chosen(store, d["user"]) or []
    if why:
        return _device_json({"ok": False, "error": why}, 400)
    if sub is not False:
        audit("device.push", dev.get("tenant", ""), dev["user"], who=dev["user"], role="self",
              detail=f"device {dev['id']}: push {'on' if on else 'off'}")
    return _device_json({"ok": True, "on": on, "chosen": now_chosen})


@app.post("/internal/devices/push")
def devices_push_send():
    """{messages: [{type, title, tag, users, urgency}]} -> per message
    {sent, gone, failed, phones}. The host decided who each message is
    for; here: which phones, the person's choice, the 30-day rule, one
    push per subscription. A person who is gone, deactivated or moved
    gets nothing (as at /verify)."""
    body = request.get_json(force=True, silent=True) or {}
    msgs = [m for m in (body.get("messages") or []) if isinstance(m, dict)][:200]
    if not msgs:
        return {"ok": True, "results": []}
    users = load_users()
    now = time.time()
    store = load_devices()
    key = _vapid()
    results, gone = [], set()
    for m in msgs:
        ntype = str(m.get("type") or "")
        wanted = set()
        for name in (m.get("users") or [])[:500]:
            u = find_user(users, str(name))
            if u and u["active"]:
                wanted.add(u["username"])
        targets = devices.push_targets(store, wanted, ntype, now)
        out = {"type": ntype, "phones": len(targets), "sent": 0, "gone": 0, "failed": 0,
               "said": []}
        urgency = "high" if (notify.CATALOGUE.get(ntype) or {}).get("category") == "critical" \
            else "normal"
        for t in targets:
            if t["sub"]["endpoint"] in gone:
                continue
            dev0 = devices.find(store, t["devices"][0]) or {}
            payload = webpush.message(m.get("title"), m.get("tag") or ntype, t["devices"])
            res, said = webpush.send(t["sub"], payload, key["private"],
                                     f"https://{dev0.get('host') or 'localhost'}", urgency)
            out[res] += 1
            out["said"].append(said)
            if res == "gone":
                gone.add(t["sub"]["endpoint"])
        out["said"] = "; ".join(out["said"])[:300]
        results.append(out)
    if gone:
        with devices_rw() as st:
            for ep in gone:
                devices.drop_push(st, ep)
    return {"ok": True, "results": results}
