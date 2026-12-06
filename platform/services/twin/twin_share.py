"""A partner's share of the twin (RFC-0145 stage 1, oaap.data.twin 0.17 §2.28).

A share is an integration client (§2.17) whose record names a **scope**:
a root object, the relations followed down from it, and -- from the client's
`reads` -- the types that count. An object is in the scope when it is the
root, or the target of a listed relation from an object in the scope, valid
at the moment, and of a listed type (RFC-0145 §3).

`in_share` is the one decision. Every read of `/twin/v1` asks it through
`twin_read.Snapshot`, the change feed and the webhooks through
`twin_read.changes`, the time series through the twin's routes -- so the
bait (an object of another customer under the same types) is never named.

For the present the scope is kept in `share_members` and recomputed only
when an event of one of the share's types came after the last check
(`walk`, level by level); a read for a moment in the past builds the scope
from the relations as recorded then (`walk_past`). When an object
drops out of the scope or comes back, `share_feed` keeps `share.left` /
`share.entered` at the position of the event id it was found after, so
the feed answers them in order, again on a second read (at least once).
An erasure (RFC-0090 §6, twin_erase) writes `object.erased` into the feed
of every share that held the object, so the partner erases its copy too.
"""
import datetime
import hashlib
import json

import twin_tree as tt

KINDS = ("share.entered", "share.left", "object.erased")


def of(principal, record):
    """The share of a client record ({tenant, reads, share: {...}}), or None.
    `types` are the client's reads; `groups` None means every group;
    `personal` names the personal attributes that may leave, `reasons` gives
    each one's reason (D3, stage 3: {key: reason} in the record)."""
    s = (record or {}).get("share")
    if not isinstance(s, dict) or not s.get("root"):
        return None
    groups = s.get("groups")
    pers = s.get("personal") or {}
    if isinstance(pers, list):           # before stage 3: names without reasons
        pers = {p: "" for p in pers}
    reasons = {str(k): str(v) for k, v in pers.items() if isinstance(k, str)}         if isinstance(pers, dict) else {}
    return {"principal": principal,
            "root": str(s["root"]).rsplit(":", 1)[-1].lower(),
            "relations": frozenset(r for r in s.get("relations") or [] if isinstance(r, str)),
            "types": frozenset(t for t in record.get("reads") or [] if isinstance(t, str)),
            "groups": frozenset(groups) if isinstance(groups, list) else None,
            "personal": frozenset(reasons),
            "reasons": reasons,
            "ended": s.get("ended") or None}


def split(relations):
    """(down, up): a listed key follows its relation from source to target;
    '^key' follows it backwards, from the target to every object pointing at
    it -- a stock written child -> parent (RFC-0123 'stockPartOf') is shared
    from its root with '^stockPartOf' (RFC-0145 §14)."""
    down = frozenset(r for r in relations if not r.startswith("^"))
    up = frozenset(r[1:] for r in relations if r.startswith("^") and len(r) > 1)
    return down, up


def fingerprint(share):
    """What the membership depends on -- a change of it is a new walk."""
    raw = json.dumps([share["root"], sorted(share["relations"]), sorted(share["types"])])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def walk(conn, share, day=None):
    """The scope at `day` (a date; None = today): the root and everything
    reached along the share's relations, level by level, of its types."""
    if share.get("ended"):
        return set()
    day = day or datetime.date.today()
    root = tt._canonical(conn, [share["root"]])[share["root"]]
    head = tt._headers(conn, [root], day).get(root)
    if head is None or head["type"] not in share["types"]:
        return set()
    down, up = split(share["relations"])
    keep, level = {root}, [root]
    while level:
        nxt = []
        # each direction answers only for its own keys: a 'stockPartOf'
        # found downwards (child -> parent) must not count for '^stockPartOf'
        found = [(down, kids) for kids in tt.children(conn, level, day).values()] if down else []
        if up:
            found += [(up, kids) for kids in tt.referrers(conn, level, day, up).values()]
        for keys, kids in found:
            for rel, child, h in kids:
                if child in keep or rel not in keys or h["type"] not in share["types"]:
                    continue
                keep.add(child)
                nxt.append(child)
        level = nxt
    return keep


def walk_past(conn, share, at):
    """The scope at the moment `at` (a datetime), from the relations as they
    were recorded then -- the snapshot every read builds (twin_read), so a
    relation ended and written again since is seen as it was."""
    if share.get("ended"):
        return set()
    import twin_read as tr
    snap = tr.Snapshot(conn, share["types"], at)
    root = snap.canonical(share["root"])
    if root not in snap.objects:
        return set()
    down, up = split(share["relations"])
    kids = {}
    for src, key, dst, _group in snap.edges():
        if key in down:
            kids.setdefault(src, []).append(dst)
        if key in up:
            kids.setdefault(dst, []).append(src)
    keep, level = {root}, [root]
    while level:
        level = [c for p in level for c in kids.get(p, ()) if c not in keep]
        keep.update(level)
    return keep


def _touched_since(conn, share, upto):
    """The newest event id after `upto` of an object of the share's types,
    a merge or an unmerge -- what may change the scope -- or None; and the
    newest event id of all."""
    with conn.cursor() as cur:
        cur.execute("SELECT coalesce(max(id), 0) AS m FROM events")
        top = int(cur.fetchone()["m"])
        if top <= upto:
            return None, top
        cur.execute("SELECT max(e.id) AS m FROM events e LEFT JOIN objects o ON o.id = e.object_id "
                    "WHERE e.id > %s AND (coalesce(o.type_key, e.type_key) = ANY(%s) "
                    "OR e.kind LIKE 'object.%%merged')",
                    (upto, sorted(share["types"])))
        r = cur.fetchone()
    return (int(r["m"]) if r and r["m"] else None), top


def current(conn, share):
    """The scope now, from `share_members`; walked again when an event of
    the share's types came after the last check. The first check of a share
    records the scope without entries (the partner's first load is the
    export); every later difference becomes `share.left` / `share.entered`."""
    p = share["principal"]
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("share:" + p,))
        cur.execute("SELECT checked_upto, fingerprint FROM share_state WHERE principal = %s", (p,))
        st = cur.fetchone()
    fp = fingerprint(share) + (":ended" if share.get("ended") else "")
    upto = int(st["checked_upto"]) if st else 0
    touched, top = _touched_since(conn, share, upto)
    if st and st["fingerprint"] == fp and touched is None:
        if top > upto:
            with conn.cursor() as cur:
                cur.execute("UPDATE share_state SET checked_upto = %s WHERE principal = %s",
                            (top, p))
        return members(conn, p)
    now = walk(conn, share)
    old = members(conn, p) if st else set()
    left, entered = sorted(old - now), sorted(now - old)
    with conn.cursor() as cur:
        if st:
            for kind, ids in (("share.left", left), ("share.entered", entered)):
                if ids:
                    cur.execute("INSERT INTO share_feed (principal, after_event, kind, object_id) "
                                "SELECT %s, %s, %s, x FROM unnest(%s::uuid[]) AS x",
                                (p, top, kind, ids))
        if left:
            cur.execute("DELETE FROM share_members WHERE principal = %s "
                        "AND object_id = ANY(%s::uuid[])", (p, left))
        if entered:
            cur.execute("INSERT INTO share_members (principal, object_id) "
                        "SELECT %s, x FROM unnest(%s::uuid[]) AS x ON CONFLICT DO NOTHING",
                        (p, entered))
        cur.execute("INSERT INTO share_state (principal, checked_upto, fingerprint, size, checked_at) "
                    "VALUES (%s, %s, %s, %s, now()) ON CONFLICT (principal) DO UPDATE SET "
                    "checked_upto = EXCLUDED.checked_upto, fingerprint = EXCLUDED.fingerprint, "
                    "size = EXCLUDED.size, checked_at = now()", (p, top, fp, len(now)))
    return now


def members(conn, principal):
    with conn.cursor() as cur:
        cur.execute("SELECT object_id FROM share_members WHERE principal = %s", (principal,))
        return {str(r["object_id"]) for r in cur.fetchall()}


def scope(conn, share, at=None):
    """The scope at the moment `at` (a datetime) or now."""
    if at is None:
        return current(conn, share)
    return walk_past(conn, share, at)


def in_share(conn, share, ids, at=None):
    """The ids of `ids` (canonical) that are in the share at `at` -- the one
    decision of RFC-0145 §3. Without a share every id passes."""
    ids = {str(i) for i in ids}
    if share is None:
        return ids
    return ids & scope(conn, share, at)


def feed(conn, share, since, upto):
    """The share's own entries after position `since` up to `upto`, in
    order: [(after_event, seq, kind, object id, recorded_at)]."""
    with conn.cursor() as cur:
        cur.execute("SELECT id, after_event, kind, object_id, recorded_at FROM share_feed "
                    "WHERE principal = %s AND after_event > %s AND after_event <= %s "
                    "ORDER BY after_event, id", (share["principal"], since, upto))
        return [(int(r["after_event"]), int(r["id"]), r["kind"], str(r["object_id"]),
                 r["recorded_at"]) for r in cur.fetchall()]


def personal_out(share, reg_attributes):
    """The personal attributes that stay home: all but those the share names."""
    return {k for k, d in reg_attributes.items() if d.get("personal")} - set(share["personal"])


def status(conn, principal):
    """{size, checked_at, checked_upto} of a share, or None before its first read."""
    with conn.cursor() as cur:
        cur.execute("SELECT size, checked_at, checked_upto FROM share_state WHERE principal = %s",
                    (principal,))
        r = cur.fetchone()
    if not r:
        return None
    return {"size": int(r["size"]), "checked_upto": int(r["checked_upto"]),
            "checked_at": r["checked_at"].isoformat().replace("+00:00", "Z")}
