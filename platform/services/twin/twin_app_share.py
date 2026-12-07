"""Shares laid by an app (RFC-0145 §14.2, D14-D18; oaap.data.twin 0.25 §2.33).

A share is an integration client with a scope (§2.29). The tenant admin's
shares live in the host's `twin-clients.json`; an app's live in the tenant's
own table `app_shares`, so the twin can lay one without the host. Its client
is `client:app-<instance>-<n>`; its scope is the manifest's `shares` shape as
it was when the share was laid (D17), its root one object the app owns.

`record()` answers such a client in the shape of a `twin-clients.json`
record, so `twin_share.of`, the reads, the feed and the webhooks treat both
the same: one decision, `in_share`.
"""
import datetime
import json
import re
import secrets

PREFIX = "client:app-"
LABEL_PREFIX = "app-"
SITE_RE = re.compile(r"https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?")
REF_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def is_app_share(name):
    return str(name or "").startswith(PREFIX)


def instance_of(label):
    """'app-inv1-bestand-1a2b3c' -> 'inv1-bestand' (the suffix is hex)."""
    if not label.startswith(LABEL_PREFIX):
        return None
    rest = label[len(LABEL_PREFIX):]
    inst, _, n = rest.rpartition("-")
    return inst if inst and re.fullmatch(r"[0-9a-f]{6}", n or "") else None


def new_principal(instance):
    return f"{PREFIX}{instance}-{secrets.token_hex(3)}"


def _iso(v):
    return v.isoformat() if isinstance(v, datetime.datetime) else v


def _rec(tenant_id, row):
    shape = row["shape"] if isinstance(row["shape"], dict) else json.loads(row["shape"])
    share = {"root": str(row["root"]), "relations": list(shape.get("relations") or []),
             "personal": dict(shape.get("personal") or {}), "app": row["instance"],
             "ref": row["ref"]}
    if shape.get("groups") is not None:
        share["groups"] = list(shape["groups"])
    if row["ended_at"]:
        share["ended"] = _iso(row["ended_at"])
    return {"tenant": tenant_id, "reads": list(shape.get("reads") or []), "share": share,
            "app": row["instance"]}


def record(conn, tenant_id, principal):
    """The client record of an app's share, or None (no table yet: None)."""
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('app_shares') AS t")
        if not (cur.fetchone() or {}).get("t"):
            return None
        cur.execute("SELECT * FROM app_shares WHERE principal = %s", (principal,))
        row = cur.fetchone()
    return _rec(tenant_id, row) if row else None


def records(conn, tenant_id, live=False):
    """{label: record} of every app share of the tenant -- for the hooks
    service, which keys its clients by label; with `live`, only those not
    ended (to the hooks service an ended share is a removed client, §13)."""
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('app_shares') AS t")
        if not (cur.fetchone() or {}).get("t"):
            return {}
        cur.execute("SELECT * FROM app_shares" + (" WHERE ended_at IS NULL" if live else ""))
        rows = cur.fetchall()
    return {r["principal"][len("client:"):]: _rec(tenant_id, r) for r in rows}


def check_shape(decl):
    """The manifest's `shares` as stored in the registry -> the shape, or a
    sentence (str). appctl validated it at install; asked again here because
    the twin trusts no file blindly."""
    if not isinstance(decl, dict) or not decl.get("from"):
        return "this app declares no `shares` in its manifest (RFC-0145 D14)"
    rels = [r for r in decl.get("relations") or [] if isinstance(r, str)]
    reads = [t for t in decl.get("reads") or [] if isinstance(t, str)]
    if not rels or not reads or decl["from"] not in reads:
        return "the manifest's `shares` names its relations and reads, `from` among them"
    shape = {"from": decl["from"], "relations": rels, "reads": reads,
             "personal": {str(k): str(v) for k, v in (decl.get("personal") or {}).items()}}
    if isinstance(decl.get("groups"), list):
        shape["groups"] = [g for g in decl["groups"] if isinstance(g, str)]
    if isinstance(decl.get("link"), str) and decl["link"].startswith("/"):
        shape["link"] = decl["link"]
    return shape


def link_of(shape, site, ref):
    """The way back to ordering: the app's own site and the manifest's path
    with `{ref}` filled in -- or None."""
    path = shape.get("link")
    if not path or not site or not SITE_RE.fullmatch(site):
        return None
    return site + path.replace("{ref}", ref)


def lay(conn, instance, root, ref, title, shape, link):
    """Insert the share's row -> its principal. The caller's transaction."""
    principal = new_principal(instance)
    with conn.cursor() as cur:
        cur.execute("INSERT INTO app_shares (principal, instance, root, ref, title, shape, link) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (principal, instance, root, ref, title[:200], json.dumps(shape), link))
    return principal


def live_for(conn, instance, root):
    with conn.cursor() as cur:
        cur.execute("SELECT principal FROM app_shares WHERE instance = %s AND root = %s "
                    "AND ended_at IS NULL", (instance, root))
        r = cur.fetchone()
    return r["principal"] if r else None


def of_instance(conn, instance=None):
    with conn.cursor() as cur:
        if instance is None:
            cur.execute("SELECT * FROM app_shares ORDER BY created_at DESC")
        else:
            cur.execute("SELECT * FROM app_shares WHERE instance = %s ORDER BY created_at DESC",
                        (instance,))
        return cur.fetchall()


def end(conn, principal, by):
    """Mark it ended -> True if it was live."""
    with conn.cursor() as cur:
        cur.execute("UPDATE app_shares SET ended_at = now(), ended_by = %s "
                    "WHERE principal = %s AND ended_at IS NULL", (by[:80], principal))
        return cur.rowcount == 1
