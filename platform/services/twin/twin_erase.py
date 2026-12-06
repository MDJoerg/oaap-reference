"""Erasure in the twin (RFC-0090 §6, D6 accepted 2026-12-06; oaap.data.twin
0.20 §2.31).

Distinct from retiring (the object stays in the history) and from archiving
(not built): the details are not kept anywhere the platform controls.

- **Who** (D6): the `tenant_admin` for the objects of their own twin, the
  `server_admin` also for objects written by the platform (`platform:*`), the
  operator on the node with `oaap data twin erase`. A replica object of an
  incoming share (RFC-0145) is erased by its puller when the provider erased
  it, by a person only once the share has ended -- while it is live the next
  read would bring it back.
- **Always explicit**: a preview first (`preview`), then the object's title
  typed as confirmation and a reason (8-200 characters).
- **What**: the object's groups with every attribute, relation, activity and
  period row (the whole history), its events, `states` snapshots, statuses,
  old titles, the copies in the event store, its time series (the caller
  passes the driver), and the retained MQTT messages on its topics (the relay
  clears them, `erasure_clear`). Objects merged into it go with it. With
  `whole` also the hull: the object row, its source keys, its merges, its
  retirement, and the relations and activities of other objects that point
  at it. Without `whole` the hull stays: id, type, title, source keys -- the
  graph's other ends keep their relation to it (RFC-0090 §5).
- **The trace**: one row in `erasures` -- when, by whom, type, number of
  objects and rows, the reason given, whole or hull. Never the title, the key
  or a value. One `object.erased` event (with the type, since the object row
  may be gone) tells the change feed, the webhooks and the relay.
- **Shares** (RFC-0145 §6): every share whose scope held the object gets
  `object.erased` in its own feed at the event's position, so the partner's
  replica erases it too -- whatever the scope says afterwards.
- **After a share's end** (RFC-0145 §13, D10-D13): the share's key is
  revoked and its feed unread, but its doorbell's URL and secret stay in
  `webhooks`. Every erasure therefore also queues one row per share webhook
  in `erasure_notes`; the `hooks` service sends it to an ended share's bell
  as a signed note with the ids only, and drops it for a live share once the
  bell has passed the event (the feed carried it). A path closes when the
  partner answers 410 or the provider's tenant_admin closes it (`close_path`).
"""
import json

REASON_MIN, REASON_MAX = 8, 200
KIND = "object.erased"
PLATFORM_PREFIX = "platform:"
SHARE_PREFIX = "share:"


class Refused(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def family(conn, oid):
    """(canonical id, [canonical + every id merged into it]) -- an alias
    resolves to its canonical first; `None` when the object does not exist."""
    fams = families(conn, [oid])
    return fams[0] if fams else (None, [])


def families(conn, oids):
    """[(canonical id, [canonical + every id merged into it])] for each of
    `oids` that exists, each family once -- the aliases read once."""
    with conn.cursor() as cur:
        cur.execute("SELECT alias_id, canonical_id FROM aliases WHERE unmerged_at IS NULL")
        alias = {str(r["alias_id"]): str(r["canonical_id"]) for r in cur.fetchall()}
        canons = []
        for oid in oids:
            oid, seen = str(oid).lower(), set()
            while oid in alias and oid not in seen:
                seen.add(oid)
                oid = alias[oid]
            if oid not in canons:
                canons.append(oid)
        cur.execute("SELECT id FROM objects WHERE id = ANY(%s::uuid[])", (canons,))
        there = {str(r["id"]) for r in cur.fetchall()}
    back = {}
    for a, c in alias.items():
        back.setdefault(c, []).append(a)
    out = []
    for oid in canons:
        if oid not in there:
            continue
        ids, level = [oid], [oid]
        while level:
            level = [a for c in level for a in back.get(c, ()) if a not in ids]
            ids += level
        out.append((oid, ids))
    return out


def _head(conn, oid):
    with conn.cursor() as cur:
        cur.execute("SELECT id, type_key, title, owner_origin FROM objects WHERE id = %s", (oid,))
        return cur.fetchone()


# (table, column) of the rows that are the object's own details
_OWN = (("attributes", "object_id"), ("relations", "object_id"), ("activities", "object_id"),
        ("periods", "object_id"), ("statuses", "object_id"), ("renames", "object_id"),
        ("states", "object_id"), ("events", "object_id"))
# the rows of OTHER objects pointing at it -- go only with the hull
_POINTING = (("relations", "target_id"), ("activities", "target_id"))


def _count(cur, table, col, ids):
    keep = " AND kind <> 'object.erased'" if table == "events" else ""
    cur.execute(f"SELECT count(*) AS n FROM {table} WHERE {col} = ANY(%s::uuid[]){keep}", (ids,))
    return int(cur.fetchone()["n"])


def preview(conn, oid):
    """What an erasure of `oid` would remove -- counts, never values:
    {object, type, title, owner, merged, rows: {table: n}, pointing, shares,
    platform, replica}. The title is the one to type as confirmation."""
    canon, ids = family(conn, oid)
    if canon is None:
        raise Refused("no such object", 404)
    head = _head(conn, canon)
    rows = {}
    with conn.cursor() as cur:
        for table, col in _OWN:
            rows[table] = _count(cur, table, col, ids)
        cur.execute("SELECT count(*) AS n FROM groups WHERE object_id = ANY(%s::uuid[])", (ids,))
        rows["groups"] = int(cur.fetchone()["n"])
        cur.execute("SELECT count(*) AS n FROM bus_events WHERE subject = ANY(%s)",
                    ([f"urn:oaap:obj:{i}" for i in ids],))
        rows["bus_events"] = int(cur.fetchone()["n"])
        pointing = sum(_count(cur, t, c, ids) for t, c in _POINTING)
        cur.execute("SELECT DISTINCT principal FROM share_members "
                    "WHERE object_id = ANY(%s::uuid[]) ORDER BY principal", (ids,))
        shares = [r["principal"] for r in cur.fetchall()]
    owner = head["owner_origin"]
    return {"object": f"urn:oaap:obj:{canon}", "type": head["type_key"], "title": head["title"],
            "owner": owner, "merged": len(ids) - 1, "rows": rows, "pointing": pointing,
            "shares": shares, "note_paths": sorted(note_paths(conn, shares)),
            "platform": owner.startswith(PLATFORM_PREFIX),
            "replica": owner[len(SHARE_PREFIX):] if owner.startswith(SHARE_PREFIX) else None}


def may(roles, owner, replica_ended=None):
    """None when a person with `roles` may erase an object of this owner,
    else (sentence, code) -- D6: tenant_admin own twin, server_admin also the
    platform's objects; a replica only after its share ended."""
    roles = set(roles or ())
    if not roles & {"tenant_admin", "server_admin"}:
        return "erasing is a tenant_admin action (RFC-0090 D6)", 403
    if owner.startswith(PLATFORM_PREFIX) and "server_admin" not in roles:
        return (f"this object is written by the platform ({owner}) -- erasing it is the "
                "server_admin's (RFC-0090 D6)"), 403
    if owner.startswith(SHARE_PREFIX) and not replica_ended:
        return ("a copy of an incoming share -- the provider erases it, and the copy goes "
                "with it; once the share has ended, the copy is yours to erase (RFC-0145 §6)"), 409
    return None


def check_reason(reason):
    reason = " ".join(str(reason or "").split())
    if not REASON_MIN <= len(reason) <= REASON_MAX:
        raise Refused(f"a reason of {REASON_MIN} to {REASON_MAX} characters -- what the trace "
                      "keeps instead of the object (no names in it)", 400)
    return reason


def erase(conn, oid, who, origin, reason, confirm=None, whole=False, check_title=True):
    """Erase `oid` (and what was merged into it) in this connection's
    transaction -> {type, objects, rows, whole, event, shares, ids}. The
    caller commits, then erases the time series (`erase_series`) with `ids`.
    `confirm` must equal the title unless `check_title` is False (the
    puller of a share, the provider's word is the confirmation)."""
    reason = check_reason(reason)
    canon, ids = family(conn, oid)
    if canon is None:
        raise Refused("no such object", 404)
    head = _head(conn, canon)
    if check_title and " ".join(str(confirm or "").split()) != " ".join(head["title"].split()):
        raise Refused("the confirmation is the object's title, typed exactly", 409)
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("erase:" + canon,))
        n, eids, shares, noted = _wipe(cur, [(canon, ids, head["type_key"])], origin, whole)
        eid, shares = eids[canon], sorted(shares.get(canon, ()))
        cur.execute("INSERT INTO erasures (erased_by, origin, type_key, objects, rows, whole, "
                    "reason, event_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (who, origin, head["type_key"], len(ids), n, bool(whole), reason, eid))
    return {"type": head["type_key"], "objects": len(ids), "rows": n, "whole": bool(whole),
            "event": eid, "shares": len(shares), "share_list": shares, "noted": sorted(noted),
            "ids": ids}


def erase_all(conn, oids, who, origin, reason, lock, whole=True):
    """Erase many objects at once -- an incoming share removed with its
    replica (RFC-0145 §13.4): every object as `erase` would, each with its
    own `object.erased` (so a share of the replica hears of it), but ONE
    row in the trace for all of them. `lock` names what is erased (one
    advisory lock, not one per object). -> as `erase`, `type` the most
    frequent type (with how many others)."""
    reason = check_reason(reason)
    fams = families(conn, oids)
    if not fams:
        return {"type": None, "objects": 0, "rows": 0, "whole": bool(whole), "event": None,
                "shares": 0, "share_list": [], "noted": [], "ids": []}
    with conn.cursor() as cur:
        cur.execute("SELECT id, type_key FROM objects WHERE id = ANY(%s::uuid[])",
                    ([c for c, _ids in fams],))
        tof = {str(r["id"]): r["type_key"] for r in cur.fetchall()}
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("erase:" + lock,))
        n, eids, shares, noted = _wipe(cur, [(c, ids, tof[c]) for c, ids in fams], origin, whole)
        count = {}
        for t in tof.values():
            count[t] = count.get(t, 0) + 1
        top = sorted(count, key=lambda t: (-count[t], t))
        tk = top[0] + (f" (+{len(top) - 1})" if len(top) > 1 else "")
        last = max(eids.values())
        everyone = sorted({p for ps in shares.values() for p in ps})
        allids = [i for _c, ids in fams for i in ids]
        cur.execute("INSERT INTO erasures (erased_by, origin, type_key, objects, rows, whole, "
                    "reason, event_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (who, origin, tk, len(allids), n, bool(whole), reason, last))
    return {"type": tk, "objects": len(allids), "rows": n, "whole": bool(whole), "event": last,
            "shares": len(everyone), "share_list": everyone, "noted": sorted(noted),
            "ids": allids}


def _wipe(cur, fams, origin, whole):
    """The one way rows go (`erase`, `erase_all`): fams = [(canonical, ids,
    type)] -> (rows removed, {canonical: event id}, {canonical: {share}},
    {share noted}). Per family one `object.erased`, its shares' feed rows,
    the notes to their bells and the relay's topics to clear."""
    import psycopg2.extras
    ex = psycopg2.extras.execute_values
    canon_of = {i: c for c, ids, _t in fams for i in ids}
    ids = list(canon_of)
    urns = [f"urn:oaap:obj:{i}" for i in ids]
    n = 0
    cur.execute("SELECT object_id, group_key FROM events WHERE object_id = ANY(%s::uuid[]) "
                "AND group_key <> '' UNION SELECT object_id, group_key FROM groups "
                "WHERE object_id = ANY(%s::uuid[])", (ids, ids))
    topics = {}
    for r in cur.fetchall():
        topics.setdefault(canon_of[str(r["object_id"])], set()).add(r["group_key"])
    cur.execute("SELECT DISTINCT object_id, principal FROM share_members "
                "WHERE object_id = ANY(%s::uuid[])", (ids,))
    shares = {}
    for r in cur.fetchall():
        shares.setdefault(canon_of[str(r["object_id"])], set()).add(r["principal"])
    # the rows of the history first (they refer to the groups), then the groups
    for table, col in _OWN:
        # an earlier erasure's own event stays: the relay and the feed still need it
        keep = " AND kind <> 'object.erased'" if table == "events" else ""
        cur.execute(f"DELETE FROM {table} WHERE {col} = ANY(%s::uuid[]){keep}", (ids,))
        n += cur.rowcount
    if whole:
        for table, col in _POINTING:
            cur.execute(f"DELETE FROM {table} WHERE {col} = ANY(%s::uuid[])", (ids,))
            n += cur.rowcount
    cur.execute("DELETE FROM groups WHERE object_id = ANY(%s::uuid[])", (ids,))
    n += cur.rowcount
    cur.execute("DELETE FROM bus_events WHERE subject = ANY(%s)", (urns,))
    n += cur.rowcount
    if whole:
        cur.execute("DELETE FROM share_members WHERE object_id = ANY(%s::uuid[])", (ids,))
        for table, col in (("aliases", "alias_id"), ("aliases", "canonical_id"),
                           ("retirements", "object_id"), ("source_keys", "object_id"),
                           ("objects", "id")):
            cur.execute(f"DELETE FROM {table} WHERE {col} = ANY(%s::uuid[])", (ids,))
            n += cur.rowcount
    got = ex(cur, "INSERT INTO events (kind, object_id, group_key, origin, type_key) VALUES %s "
                  "RETURNING id, object_id", [(KIND, c, "", origin, t) for c, _i, t in fams],
             template="(%s, %s::uuid, %s, %s, %s)", page_size=1000, fetch=True)
    eids = {str(r["object_id"]): int(r["id"]) for r in got}
    feed = [(p, eids[c], KIND, c) for c in eids for p in sorted(shares.get(c, ()))]
    if feed:
        ex(cur, "INSERT INTO share_feed (principal, after_event, kind, object_id) VALUES %s",
           feed, template="(%s, %s, %s, %s::uuid)", page_size=1000)
    # the note to an ended share's bell (RFC-0145 §13): one per share webhook
    # whose path is open; the hooks service decides at delivery
    noted = set()
    if feed:
        got = ex(cur, "INSERT INTO erasure_notes (event_id, hook_id, principal, object_id) "
                      "SELECT v.e, w.id, w.principal, v.o FROM (VALUES %s) AS v(e, o, p) "
                      "JOIN webhooks w ON w.principal = v.p AND w.removed_at IS NULL "
                      "AND w.notes_closed_at IS NULL RETURNING principal",
                 [(e, c, p) for p, e, _k, c in feed], template="(%s::bigint, %s::uuid, %s)",
                 page_size=1000, fetch=True)
        noted = {r["principal"] for r in got}
    ex(cur, "INSERT INTO erasure_clear (event_id, object_id, type_key, groups) VALUES %s",
       [(eids[c], c, t, sorted(topics.get(c, ()))) for c, _i, t in fams],
       template="(%s, %s::uuid, %s, %s::text[])", page_size=1000)
    return n, eids, shares, noted


def note_paths(conn, principals):
    """The shares among `principals` an erasure note can still reach: a
    webhook with an open path (RFC-0145 §13)."""
    if not principals:
        return set()
    with conn.cursor() as cur:
        cur.execute("SELECT DISTINCT principal FROM webhooks WHERE principal = ANY(%s) "
                    "AND removed_at IS NULL AND notes_closed_at IS NULL", (sorted(principals),))
        return {r["principal"] for r in cur.fetchall()}


NOTE_WORDS = {"pending": "unterwegs", "sent": "Kopie beim Partner gelöscht",
              "feed": "über den Strom der laufenden Freigabe", "gone":
              "Partner hat die Freigabe entfernt", "given_up": "nicht erreicht",
              "closed": "Weg geschlossen, Kopie bleibt"}


def notes(conn, limit=100):
    """The newest notes per erasure and share: state, ids erased/unknown at
    the partner, the last error -- never an id."""
    with conn.cursor() as cur:
        cur.execute("SELECT n.event_id, n.principal, n.state, max(n.sent_at) AS sent_at, "
                    "max(n.last_error) AS last_error, max(n.failures) AS failures, "
                    "min(n.created_at) AS created_at, "
                    "sum(coalesce((n.answer->>'erased')::int, 0)) AS erased "
                    "FROM erasure_notes n GROUP BY n.event_id, n.principal, n.state "
                    "ORDER BY n.event_id DESC, n.principal LIMIT %s", (limit,))
        return [{"event": int(r["event_id"]), "share": r["principal"], "state": r["state"],
                 "word": NOTE_WORDS.get(r["state"], r["state"]),
                 "since": r["created_at"].isoformat().replace("+00:00", "Z"),
                 "sent_at": r["sent_at"].isoformat().replace("+00:00", "Z")
                 if r["sent_at"] else None, "erased": int(r["erased"] or 0),
                 "failures": int(r["failures"] or 0), "last_error": r["last_error"]}
                for r in cur.fetchall()]


def paths(conn, live):
    """The paths to shares (one per share webhook): open or closed, and
    whether the share is live (`live(principal)`) -- the tenant_admin
    closes an ended one's path (D11)."""
    with conn.cursor() as cur:
        cur.execute("SELECT w.id, w.principal, w.ended_at, w.notes_closed_at, w.notes_closed_why, "
                    "(SELECT count(*) FROM erasure_notes n WHERE n.hook_id = w.id) AS notes "
                    "FROM webhooks w WHERE w.removed_at IS NULL AND EXISTS (SELECT 1 FROM "
                    "share_members m WHERE m.principal = w.principal UNION SELECT 1 FROM "
                    "erasure_notes n WHERE n.hook_id = w.id) ORDER BY w.principal, w.id")
        return [{"hook": int(r["id"]), "share": r["principal"], "live": bool(live(r["principal"])),
                 "ended_at": r["ended_at"].isoformat().replace("+00:00", "Z")
                 if r["ended_at"] else None,
                 "closed_at": r["notes_closed_at"].isoformat().replace("+00:00", "Z")
                 if r["notes_closed_at"] else None, "closed_why": r["notes_closed_why"],
                 "notes": int(r["notes"])} for r in cur.fetchall()]


def close_path(conn, hook_id, who, live):
    """The tenant_admin closes the path to an ended share (D11): later
    erasures no longer reach its copy; notes still waiting go with it."""
    with conn.cursor() as cur:
        cur.execute("SELECT principal, notes_closed_at FROM webhooks WHERE id = %s "
                    "AND removed_at IS NULL", (hook_id,))
        r = cur.fetchone()
        if r is None:
            raise Refused("no such path", 404)
        if live(r["principal"]):
            raise Refused("the share is live -- its feed carries erasures; end the share first",
                          409)
        if r["notes_closed_at"] is None:
            cur.execute("UPDATE webhooks SET notes_closed_at = now(), notes_closed_why = %s "
                        "WHERE id = %s", (f"geschlossen von {who}", hook_id))
            cur.execute("UPDATE erasure_notes SET state = 'closed', object_id = NULL "
                        "WHERE hook_id = %s AND state = 'pending'", (hook_id,))
    return r["principal"]


def erase_series(drv, ids, who):
    """The time series of the erased objects -> number of series; nothing
    when the tenant has none (`drv` None)."""
    if drv is None:
        return 0
    return drv.erase_objects([str(i) for i in ids], by=who)


def trace(conn, limit=50):
    """The newest erasures: when, by whom, type, counts, reason -- nothing else."""
    with conn.cursor() as cur:
        cur.execute("SELECT erased_at, erased_by, type_key, objects, rows, series, whole, reason "
                    "FROM erasures ORDER BY id DESC LIMIT %s", (limit,))
        return [{"at": r["erased_at"].isoformat().replace("+00:00", "Z"), "by": r["erased_by"],
                 "type": r["type_key"], "objects": int(r["objects"]), "rows": int(r["rows"]),
                 "series": int(r["series"] or 0), "whole": bool(r["whole"]),
                 "reason": r["reason"]} for r in cur.fetchall()]


def note_series(conn, event_id, n):
    with conn.cursor() as cur:
        cur.execute("UPDATE erasures SET series = %s WHERE event_id = %s", (n, event_id))


def topics(tenant_id, type_key, object_id, groups, segment_ok):
    """The retained topics of one erased object the relay clears: the
    object's own, its status and each of its groups' (relay.topic_for)."""
    base = ["oaap", tenant_id, type_key, str(object_id)]
    if not all(segment_ok(p) for p in base[1:]):
        return []
    out = ["/".join(base), "/".join(base + ["status"])]
    out += ["/".join(base + [g]) for g in groups or [] if segment_ok(g)]
    return out


def dumps(result):
    return json.dumps({k: v for k, v in result.items()
                       if k not in ("ids", "share_list", "noted")})


def main(stdin, out):
    """`oaap data twin erase` on the node: one JSON request on stdin
    {tenant, object, who, confirm?, reason?, whole?, trace?, close?} -> one JSON
    answer on stdout. Without `confirm` it answers the preview."""
    import app as m
    req = json.loads(stdin.read() or "{}")
    conn = m.get_conn(req.get("tenant") or "")
    if conn is None:
        out.write(json.dumps({"error": "this tenant has no twin schema", "code": 409}))
        return 1
    who = f"operator:{req.get('who') or 'root'}"
    try:
        with conn:
            live = lambda p: m.resolve_client(p.split(":", 1)[-1])  # noqa: E731
            if req.get("close"):
                try:
                    share = close_path(conn, int(req["close"]), who, live)
                except (Refused, ValueError) as e:
                    out.write(json.dumps({"error": str(e), "code": getattr(e, "code", 400)}))
                    return 1
                out.write(json.dumps({"closed": share}))
                return 0
            if req.get("trace"):
                out.write(json.dumps({"erasures": trace(conn), "notes": notes(conn),
                                      "paths": paths(conn, live)}))
                return 0
            try:
                if req.get("confirm") is None:
                    out.write(json.dumps(preview(conn, req.get("object") or "")))
                    return 0
                res = erase(conn, req.get("object") or "", who, who, req.get("reason"),
                            req.get("confirm"), whole=bool(req.get("whole")))
            except Refused as e:
                out.write(json.dumps({"error": str(e), "code": e.code}))
                return 1
    finally:
        conn.close()
    drv = m.get_ts(req["tenant"])
    n = 0
    if drv is not None:
        try:
            n = erase_series(drv, res["ids"], who)
        finally:
            drv.conn.close()
        if n:
            conn = m.get_conn(req["tenant"])
            try:
                with conn:
                    note_series(conn, res["event"], n)
            finally:
                conn.close()
    res["series"] = n
    res["note_paths"] = res.get("noted") or []
    out.write(dumps(res))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.stdin, sys.stdout))
