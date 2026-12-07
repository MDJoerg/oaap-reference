"""An incoming share: the partner's side of RFC-0145 (stage 2,
oaap.data.twin 0.18 §2.30).

A tenant redeemed a provider's `twin-share` coupling; its twin keeps the
share's key in `share_in` and this module -- run by the `hooks` service --
reads the provider's `/twin/v1` with it and writes a **replica** into the
tenant's own twin:

- **The model** (`GET /twin/v1/model`) becomes types of this tenant: the
  provider's object type `t.prov.Knoten` arrives as `t.<tenant>.<Label>Knoten`,
  its groups as `<ns>.<group>`, its relations as `<ns><Relation>` -- `ns` from
  the tenant and the share's label, so two shares do not collide on one node
  (group and relation keys are node-wide). Attribute keys stay: the same key
  with the same meaning is reused, another meaning refuses the share with a
  sentence (`twin_sync.create_types`).
- **Objects** are upserted under the origin `share:<label>`, the provider's
  id as source key (`twin_sync.Door`): the same read twice writes nothing.
  The owner is `share:<label>`; every other origin is refused
  (`twin_write.replica_refusal`) -- the replica is read-only.
- **First load** from `export`, the cursor taken BEFORE it
  (`changes?since=now`), so nothing that happens during the load is lost;
  then `changes?since=<cursor>` -- at least once, the cursor moves only after
  the replica's transaction committed.
- **Leaving**: `share.left` (or a 404 for an object read again) marks the
  object in `share_in_left`; it stays in the replica as it was. The relation
  that led to it ends with its parent's next write, so the replica's tree
  drops it as the provider's did. `share.entered` takes the mark away.
- **Refused**: 401/403 from the provider (key revoked, share removed) ends
  the reading: state `refused`, the sentence on the page; nothing more is
  read until the tenant admin asks again.
- **The end** (stage 3, D6): the first refusal stamps `ended_at`; the
  replica stays as it was, marked *Freigabe beendet* with that date on the
  page and on every replica object (`replica_of`), and receives nothing
  more. A later successful read (the provider issued a new key, the admin
  asked again) takes the mark away.
- **Personal attributes** (stage 3, §6): the model names the ones the
  provider lets leave, each with its reason; they are kept in `personal`
  and shown with the incoming share and on every replica object.
- **Erasure** (stage 3, §6; RFC-0090 D6): `object.erased` in the share's
  feed erases the copy whole (`erase_replica`), before anything else of the
  same read, with this twin's own trace. Once the share has ended the
  tenant admin may erase a copy by hand (`twin_erase.may`).
- **Removing** (§13.4): the tenant admin removes an incoming share -- its
  replica goes whole with one row in the trace, the share's row with it.
  After that committed, a live share's doorbell is unregistered at the
  provider; from then on the bell answers 410 for this share, which stops
  the provider's webhook and closes its path.

`fetch(method, url, key, body=None, ca=None)` -> (status, parsed JSON or
None) is hooks.get_json in the service and a fake in the tests.
"""
import datetime
import json
import re

import psycopg2

import twin_sync as tsy
import twin_write as tw

LABEL_RE = re.compile(r"^[a-z][a-z0-9-]{1,19}$")
POLL_S = 900                 # D1: without a ring, read every 15 minutes
RESYNC_AT = 200              # more touched objects than this: read the export again
BULK = True                  # the first load in a few statements (tests compare both ways)
PAGE = 1000
CHUNK = 500                  # objects per transaction of a load
BELL_KINDS = []              # every kind rings


def origin(label):
    return f"share:{label}"


def _alnum(s):
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


def prefix(label):
    """'muster-gmbh' -> 'MusterGmbh': the start of the replica's type keys."""
    return "".join(p[:1].upper() + p[1:] for p in str(label).split("-") if p)


def ns(tenant_label, label):
    """The node-wide namespace of the replica's group and relation keys."""
    return "s" + _alnum(tenant_label) + _alnum(label)


def local(type_key):
    return str(type_key).rsplit(".", 1)[-1]


def _cap(s):
    return s[:1].upper() + s[1:]


def _base(gkey):
    """A merged duplicate's group reads as 'stock.loc+<id>' -- the group is 'stock.loc'."""
    return str(gkey).split("+", 1)[0]


def observed(nodes, edges):
    """What the data uses: {(type, group)} and {(source type, relation, target type)}."""
    tof = {_pid(n["id"]): n.get("type") for n in nodes}
    groups = {(n.get("type"), _base(g)) for n in nodes for g in (n.get("groups") or {})}
    rels = {(tof.get(_pid(e["source"])), e["key"], tof.get(_pid(e["target"])))
            for e in edges}
    return groups, {r for r in rels if r[0] and r[2]}


def names(tenant_label, label, model, groups_seen=(), rels_seen=()):
    """{types, groups, relations}: provider key -> replica key. A group of
    the provider may sit on several types and a relation run between
    several -- the replica's are per type (`<ns>.<type>.<group>`) and per
    pair (`<ns><Source><Relation><Target>`), because a group type of the
    node attaches to one type and a relation type joins one pair."""
    n, p = ns(tenant_label, label), prefix(label)
    types = {t["key"]: tsy.tenant_type_key(tenant_label, p + local(t["key"]))
             for t in model.get("types") or []}
    mg, mr = model.get("groups") or {}, model.get("relations") or {}
    gpairs = {(g["on"], k) for k, g in mg.items() if g.get("on")} | set(groups_seen)
    rtrip = {(r["from"], k, r["to"]) for k, r in mr.items() if r.get("from") and r.get("to")}
    rtrip |= set(rels_seen)
    out = {"types": types, "groups": {}, "relations": {}}
    for t, g in sorted(gpairs):
        if t in types and g in mg:
            out["groups"][f"{t}|{g}"] = f"{n}.{_alnum(local(t))}.{g}"
    for a, k, b in sorted(rtrip):
        if a in types and b in types and k in mr:
            key = n + _cap(local(a)) + _cap(k) + _cap(local(b))
            if len(key) > 63:
                import hashlib
                key = n + "R" + hashlib.sha256(f"{a}|{k}|{b}".encode()).hexdigest()[:12]
            out["relations"][f"{a}|{k}|{b}"] = key
    return out


def _attrs(g):
    return [{k: a[k] for k in ("key", "title", "value_type", "values", "unit", "periodic",
                               "personal") if k in a}
            for a in g.get("attributes") or []]


def apply_model(conn, tenant_id, tenant_label, label, model, groups_seen=(), rels_seen=()):
    """Register the replica's types -> the names. Two passes: the object
    types, then each type's groups with their attributes AND relations in
    one go (the relation targets exist by then). One go, because the
    tenant's role may INSERT into the registry but never UPDATE it
    (appctl's grant): a group is registered whole or not at all."""
    nm = names(tenant_label, label, model, groups_seen, rels_seen)
    who = origin(label)
    mine = set(nm["types"].values())
    mg, mr = model.get("groups") or {}, model.get("relations") or {}

    def may(t):
        return t in mine

    for t in model.get("types") or []:
        tk = t["key"]
        body = {"object_type": {"key": prefix(label) + local(tk),
                                "title": t.get("title") or local(tk)}, "groups": []}
        if t.get("semantic_id"):
            body["object_type"]["semantic_id"] = t["semantic_id"]
        tsy.create_types(conn, tenant_id, tenant_label, who, body, may)
    # a provider relation goes into the replica group of its source type
    # that lists it -- or, when no group of the type lists it, into the
    # type's first replica group
    nm["home"] = {}
    for t in model.get("types") or []:
        tk = t["key"]
        mine_g = [k.split("|", 1)[1] for k in nm["groups"] if k.split("|", 1)[0] == tk]
        if not mine_g:
            continue
        per = {g: [] for g in mine_g}
        for trip, rkey in nm["relations"].items():
            a, k, b = trip.split("|")
            if a != tk:
                continue
            home = next((g for g in mine_g if k in (mg[g].get("relations") or [])), mine_g[0])
            per[home].append({"key": rkey, "to": nm["types"][b],
                              "title": mr[k].get("title") or k})
            nm["home"][trip] = nm["groups"][f"{tk}|{home}"]
        groups = []
        for g in mine_g:
            d = {"key": nm["groups"][f"{tk}|{g}"], "title": mg[g].get("title") or g,
                 "attributes": _attrs(mg[g])}
            if per[g]:
                d["relations"] = per[g]
            _no_growth(conn, d)
            groups.append(d)
        tsy.create_types(conn, tenant_id, tenant_label, who, {"on": nm["types"][tk],
                                                              "groups": groups}, may)
    return nm


def _no_growth(conn, d):
    """A replica group registered earlier must already hold what the
    provider's model now asks of it: the registry is not changed in place
    (no UPDATE grant), so a grown group is a sentence for the admin."""
    row, old = tsy._type_row(conn, d["key"])
    if row is None:
        return
    more = [a["key"] for a in d.get("attributes") or [] if a["key"] not in
            (old.get("attributes") or [])]
    more += [r["key"] for r in d.get("relations") or [] if r["key"] not in
             (old.get("relations") or [])]
    if more:
        raise RuntimeError(f"Der Anbieter hat die Gruppe {d['key']} erweitert "
                           f"({', '.join(more)}) -- die Kopie kann ein registriertes Modell "
                           "nicht ändern; bitte die Freigabe neu einlösen (neue Bezeichnung).")


def door(conn, tenant_id, label, nm):
    b = [{"type_key": t, "direction": "contributes", "role": "owner", "group_key": None,
          "declared_as": "incoming share"} for t in sorted(set(nm["types"].values()))]
    return tsy.Door(conn, tenant_id, origin(label), origin(label), b)


def _pid(urn):
    return str(urn).rsplit(":", 1)[-1].lower()


def _periodic(conn, keys):
    import twin_values as tv
    defs = tv.attribute_types(conn, list(keys))
    return {k for k, d in defs.items() if tv.periodic(d)}


class NeedLoad(RuntimeError):
    """The data uses a group or relation the replica has not registered --
    read the model and the export again."""


def write_node(d, nm, node, periodic):
    """Upsert one provider object (export node or object read) without its
    relations -> replica id."""
    body = node_body(nm, node, periodic)
    if body is None:
        return None
    return d.upsert(_pid(node["id"]), body)["id"]


def node_body(nm, node, periodic):
    """The replica's {type, title, groups} of one provider object, or None."""
    ptype = node.get("type")
    tkey = nm["types"].get(ptype)
    if tkey is None:
        return None
    groups = {}
    for g in sorted(node.get("groups") or {}, key=lambda k: ("+" in k, k)):
        rg = nm["groups"].get(f"{ptype}|{_base(g)}")
        if rg is None:
            raise NeedLoad(f"group {_base(g)} on {ptype}")
        if rg in groups:
            continue                  # the canonical object's own group came first
        attrs = (node["groups"][g].get("attributes") or {})
        groups[rg] = {"attributes": {k: v for k, v in attrs.items() if k not in periodic}}
    if not groups:
        first = next((v for k, v in sorted(nm["groups"].items())
                      if k.split("|", 1)[0] == ptype), None)
        if first is None:
            return None
        groups[first] = {"attributes": {}}
    return {"type": tkey, "title": node.get("title") or "?", "groups": groups}


def bulk_first(conn, d, nm, nodes, edges, periodic):
    """The first load into an empty replica in a few statements instead of
    some twenty per object (0.1.465 measured 4 min for 11 111 objects
    through `Door.upsert`). The same rows and events the door writes, the
    same checks made once per group type and attribute type: type owned,
    group active and on that type, attribute and relation named by the
    group, values of their registered type -- a refusal stops the load as
    the door's would."""
    import psycopg2.extras
    import uuid
    import twin_values as tv
    who = d.origin
    bodies, gdefs = [], {}
    for node in nodes:
        b = node_body(nm, node, periodic)
        if b is None:
            continue
        if b["type"] not in d.owns:
            tsy._refuse(f"'{who}' may not create objects of '{b['type']}'", 403)
        for g, c in b["groups"].items():
            if (g, b["type"]) not in gdefs:
                gdefs[(g, b["type"])] = d._group_type(g, b["type"])
            allowed = gdefs[(g, b["type"])].get("attributes")
            extra = [k for k in c["attributes"] if allowed and k not in allowed]
            if extra:
                tsy._refuse(f"group '{g}' has no attribute '{extra[0]}'")
        bodies.append((tsy.source_key(_pid(node["id"])), b))
    adefs = tv.attribute_types(conn, {k for _p, b in bodies for c in b["groups"].values()
                                      for k in c["attributes"]})
    objs, keys, grps, attrs, events, ids = [], [], [], [], [], {}
    for pid, b in bodies:
        oid = str(uuid.uuid4())
        ids[pid] = (oid, b["type"])
        title = tsy._title(b["title"], "") or "?"
        core = next(iter(b["groups"]))
        objs.append((oid, b["type"], title, who, who))
        keys.append((oid, who, pid, who))
        events.append(("object.created", oid, core, who))
        for g, c in b["groups"].items():
            grps.append((oid, g, who, who))
            vals = []
            for k, v in c["attributes"].items():
                if tv.periodic(adefs.get(k)):
                    raise tw.Refused(f"attribute '{k}' has periods", 400)
                try:
                    v = tv.check(k, adefs.get(k), v)
                except tv.Wrong as e:
                    raise tw.Refused(str(e), 400)
                vals.append((oid, g, k, json.dumps(v), who))
            attrs += vals
            if vals or g != core:
                events.append(("group.written", oid, g, who))
    have_g = {(r[0], r[1]) for r in grps}
    rels, rel_groups, rel_seen = [], set(), set()
    back = {v: k for k, v in nm["types"].items()}
    for e in edges:
        src, tgt = ids.get(_pid(e["source"])), ids.get(_pid(e["target"]))
        if src is None or tgt is None:
            continue
        trip = f"{back.get(src[1])}|{e['key']}|{back.get(tgt[1])}"
        rk, home = nm["relations"].get(trip), (nm.get("home") or {}).get(trip)
        if rk is None or home is None:
            raise NeedLoad(f"relation {trip}")
        gd = gdefs.get((home, src[1])) or d._group_type(home, src[1])
        gdefs[(home, src[1])] = gd
        if gd.get("relations") and rk not in gd["relations"]:
            tsy._refuse(f"group '{home}' has no relation '{rk}'")
        if (src[0], home, rk, tgt[0], who) in rel_seen:
            continue
        rel_seen.add((src[0], home, rk, tgt[0], who))
        rels.append((src[0], home, rk, tgt[0], who))
        if (src[0], home) not in have_g:
            grps.append((src[0], home, who, who))
            have_g.add((src[0], home))
        rel_groups.add((src[0], home))
    events += [("group.written", o, g, who) for o, g in sorted(rel_groups)]
    with conn.cursor() as cur:
        ex = psycopg2.extras.execute_values
        ex(cur, "INSERT INTO objects (id, type_key, title, owner_origin, recorded_by) VALUES %s",
           objs, page_size=1000)
        ex(cur, "INSERT INTO source_keys (object_id, origin, source_key, recorded_by) VALUES %s",
           keys, page_size=1000)
        ex(cur, "INSERT INTO groups (object_id, group_key, origin, created_by) VALUES %s",
           grps, page_size=1000)
        ex(cur, "INSERT INTO attributes (object_id, group_key, attr_key, value, recorded_by) "
                "VALUES %s", attrs, page_size=1000)
        ex(cur, "INSERT INTO relations (object_id, group_key, rel_key, target_id, recorded_by) "
                "VALUES %s", rels, page_size=1000)
        ex(cur, "INSERT INTO events (kind, object_id, group_key, origin) VALUES %s",
           events, page_size=1000)
    return len(objs)


def write_relations(conn, d, nm, pid, ptype, rels):
    """The provider object's relations now ([(key, target provider id)]) onto
    its replica: a target not in the replica is skipped, a replica relation
    the provider no longer has ends today."""
    oid = tw.find_by_source_key(conn, d.origin, pid)
    if oid is None:
        return 0
    back = {v: k for k, v in nm["types"].items()}
    o = tsy._object(conn, oid)
    today = datetime.date.today().isoformat()
    wanted = {}
    for key, target in rels:
        tid = tw.find_by_source_key(conn, d.origin, target)
        if tid is None:
            continue
        ttype = back.get(tsy._object(conn, tid)["type_key"])
        trip = f"{ptype}|{key}|{ttype}"
        rk, home = nm["relations"].get(trip), (nm.get("home") or {}).get(trip)
        if rk is None or home is None:
            raise NeedLoad(f"relation {trip}")
        wanted.setdefault(home, set()).add((rk, tid))
    mine = {g for k, g in nm["groups"].items() if k.split("|", 1)[0] == ptype}
    with conn.cursor() as cur:
        cur.execute("SELECT group_key, rel_key, target_id FROM current_relations "
                    "WHERE object_id = %s AND (valid_to IS NULL OR valid_to > now())", (oid,))
        have = {}
        for r in cur.fetchall():
            if r["group_key"] in mine:
                have.setdefault(r["group_key"], set()).add((r["rel_key"], str(r["target_id"])))
    n = 0
    for rg in sorted(set(wanted) | set(have)):
        add = wanted.get(rg, set()) - have.get(rg, set())
        end = have.get(rg, set()) - wanted.get(rg, set())
        if not add and not end:
            continue
        out = [{"key": k, "target": "urn:oaap:obj:" + t} for k, t in sorted(add)]
        out += [{"key": k, "target": "urn:oaap:obj:" + t, "valid_to": today}
                for k, t in sorted(end)]
        n += d.write_group(oid, o, rg, {"relations": out})
    return n


def _mark(conn, iid, pids, left):
    if not pids:
        return
    with conn.cursor() as cur:
        if left:
            cur.execute("INSERT INTO share_in_left (share_in, provider_id) "
                        "SELECT %s, x FROM unnest(%s::uuid[]) AS x ON CONFLICT DO NOTHING",
                        (iid, sorted(pids)))
        else:
            cur.execute("DELETE FROM share_in_left WHERE share_in = %s "
                        "AND provider_id = ANY(%s::uuid[])", (iid, sorted(pids)))


def _counts(conn, inc):
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM source_keys WHERE origin = %s",
                    (origin(inc["label"]),))
        total = int(cur.fetchone()["n"])
        cur.execute("SELECT count(*) AS n FROM share_in_left WHERE share_in = %s", (inc["id"],))
        left = int(cur.fetchone()["n"])
        cur.execute("UPDATE share_in SET objects = %s, left_count = %s WHERE id = %s",
                    (total - left, left, inc["id"]))


class Stop(Exception):
    """The provider refused (401/403/404 of the door) -- reading ends."""


def _get(fetch, inc, path):
    st, doc = fetch("GET", inc["address"].rstrip("/") + "/twin/v1" + path, inc["key"],
                    ca=(inc.get("trust") or {}).get("ca"))
    if st in (401, 403):
        raise Stop(f"Der Anbieter lehnt das Lesen ab (HTTP {st}) -- die Freigabe ist beendet "
                   "oder ihr Schlüssel widerrufen.")
    if st != 200 or not isinstance(doc, dict):
        raise RuntimeError(f"GET {path.split('?')[0]}: HTTP {st}")
    return doc


def _replica_now(conn, origin, nm):
    """The replica of one share as it stands, in four reads: {ids: pid ->
    (oid, type, title), groups: {(oid, group)}, attrs: (oid, group) -> {key: value}, rels: oid ->
    {group: {(rel, target oid)}}} -- current relations of the share's own
    groups only."""
    mine = set(nm["groups"].values())
    ids, attrs, rels = {}, {}, {}
    with conn.cursor() as cur:
        cur.execute("SELECT s.source_key, o.id, o.type_key, o.title FROM source_keys s "
                    "JOIN objects o ON o.id = s.object_id WHERE s.origin = %s", (origin,))
        for r in cur.fetchall():
            ids[r["source_key"]] = (str(r["id"]), r["type_key"], r["title"])
        cur.execute("SELECT g.object_id, g.group_key FROM groups g JOIN source_keys s "
                    "ON s.object_id = g.object_id AND s.origin = %s", (origin,))
        groups = {(str(r["object_id"]), r["group_key"]) for r in cur.fetchall()}
        cur.execute("SELECT a.object_id, a.group_key, a.attr_key, a.value FROM current_attributes a "
                    "JOIN source_keys s ON s.object_id = a.object_id AND s.origin = %s", (origin,))
        for r in cur.fetchall():
            attrs.setdefault((str(r["object_id"]), r["group_key"]), {})[r["attr_key"]] = r["value"]
        cur.execute("SELECT r.object_id, r.group_key, r.rel_key, r.target_id FROM current_relations r "
                    "JOIN source_keys s ON s.object_id = r.object_id AND s.origin = %s "
                    "WHERE r.valid_to IS NULL OR r.valid_to > now()", (origin,))
        for r in cur.fetchall():
            if r["group_key"] in mine:
                rels.setdefault(str(r["object_id"]), {}).setdefault(r["group_key"], set()).add(
                    (r["rel_key"], str(r["target_id"])))
    return {"ids": ids, "groups": groups, "attrs": attrs, "rels": rels}


def _same_node(now, pid, body):
    """True when the replica already holds this body: same type and title,
    every group there with every value equal. Anything else -> the door."""
    have = now["ids"].get(pid)
    if have is None or have[1] != body["type"] or have[2] != (tsy._title(body["title"], "") or "?"):
        return False
    for g, c in body["groups"].items():
        if (have[0], g) not in now["groups"]:
            return False
        cur = now["attrs"].get((have[0], g)) or {}
        for k, v in c["attributes"].items():
            if k not in cur or json.dumps(cur[k], sort_keys=True) != json.dumps(
                    v, sort_keys=True):
                return False
    return True


def _same_relations(now, nm, pid, ptype, rels):
    """True when the replica's current relations of this object are exactly
    the provider's now (targets not in the replica left out, as
    write_relations does)."""
    have = now["ids"].get(pid)
    if have is None:
        return True                    # not in the replica: write_relations does nothing
    back = {v: k for k, v in nm["types"].items()}
    wanted = {}
    for key, target in rels:
        t = now["ids"].get(target)
        if t is None:
            continue
        trip = f"{ptype}|{key}|{back.get(t[1])}"
        rk, home = nm["relations"].get(trip), (nm.get("home") or {}).get(trip)
        if rk is None or home is None:
            return False               # write_relations raises NeedLoad
        wanted.setdefault(home, set()).add((rk, t[0]))
    return wanted == now["rels"].get(have[0], {})


def load(conn, tenant_id, tenant_label, inc, fetch):
    """The export written into the replica -> number of objects. Objects
    in the replica the export no longer names are marked left."""
    model = _get(fetch, inc, "/model")
    with conn.cursor() as cur:
        cur.execute("UPDATE share_in SET personal = %s WHERE id = %s",
                    (json.dumps(model.get("personal") or {}), inc["id"]))
    doc = _get(fetch, inc, "/export")
    if doc.get("truncated"):
        raise RuntimeError("the export was cut off -- the share is larger than one export")
    nodes, edges = doc.get("nodes") or [], doc.get("edges") or []
    gseen, rseen = observed(nodes, edges)
    nm = apply_model(conn, tenant_id, tenant_label, inc["label"], model, gseen, rseen)
    with conn.cursor() as cur:
        cur.execute("UPDATE share_in SET names = %s WHERE id = %s", (json.dumps(nm), inc["id"]))
    conn.commit()
    inc["names"] = nm
    d = door(conn, tenant_id, inc["label"], nm)
    periodic = _periodic(conn, {a for n in nodes for g in (n.get("groups") or {}).values()
                                for a in (g.get("attributes") or {})})
    tof = {_pid(n["id"]): n.get("type") for n in nodes}
    seen = set(tof)
    with conn.cursor() as cur:
        cur.execute("SELECT source_key FROM source_keys WHERE origin = %s", (d.origin,))
        have = {r["source_key"] for r in cur.fetchall()}
    if not have and BULK:
        bulk_first(conn, d, nm, nodes, edges, periodic)
        conn.commit()
    else:
        # a filled replica: only what differs goes through the door (0.1.466
        # measured 245 s for reading 11 111 objects again of which one had changed)
        now = _replica_now(conn, d.origin, nm)
        k = 0
        for node in nodes:
            body = node_body(nm, node, periodic)
            if body is None or _same_node(now, _pid(node["id"]), body):
                continue
            write_node(d, nm, node, periodic)
            k += 1
            if k % CHUNK == 0:
                conn.commit()
        conn.commit()
        rels = {}
        for e in edges:
            rels.setdefault(_pid(e["source"]), []).append((e["key"], _pid(e["target"])))
        now = _replica_now(conn, d.origin, nm)
        k = 0
        for pid in sorted(seen):
            if _same_relations(now, nm, pid, tof[pid], rels.get(pid, [])):
                continue
            write_relations(conn, d, nm, pid, tof[pid], rels.get(pid, []))
            k += 1
            if k % CHUNK == 0:
                conn.commit()
    _mark(conn, inc["id"], have - seen, True)
    _mark(conn, inc["id"], seen, False)
    return len(nodes)


def catch_up(conn, tenant_id, tenant_label, inc, fetch):
    """Read the feed from the cursor and write what changed -> (entries, cursor)."""
    nm = inc.get("names") or {}
    if isinstance(nm, str):
        nm = json.loads(nm)
    cursor = inc["cursor"]
    touched, left, entered, retired, erased, n = set(), set(), set(), set(), set(), 0
    while True:
        doc = _get(fetch, inc, f"/changes?since={cursor}&limit={PAGE}")
        for c in doc.get("changes") or []:
            pid = _pid(c.get("object") or "")
            if not pid:
                continue
            n += 1
            kind = c.get("kind")
            if kind == "share.left":
                left.add(pid)
                entered.discard(pid)
            elif kind == "share.entered":
                entered.add(pid)
                left.discard(pid)
                touched.add(pid)
            elif kind == "object.erased":
                erased.add(pid)
            elif kind == "object.retired":
                retired.add(pid)
            elif kind != "type.created":
                touched.add(pid)
        cursor = str(doc.get("next") or cursor)
        if not doc.get("more"):
            break
    if n == 0:
        return 0, cursor
    if erased:
        # first and on its own: a reload below must not keep what the provider erased
        erase_replica(conn, inc, erased)
        conn.commit()
        touched -= erased
        left -= erased
        entered -= erased
        retired -= erased
    if len(touched - left) > RESYNC_AT:
        load(conn, tenant_id, tenant_label, inc, fetch)
        return n, cursor
    try:
        _apply(conn, tenant_id, inc, fetch, nm, touched, left, entered, retired)
    except NeedLoad:
        conn.rollback()
        load(conn, tenant_id, tenant_label, inc, fetch)
    return n, cursor


def erase_replica(conn, inc, pids, reason=None):
    """The provider erased these objects (RFC-0145 §6, RFC-0090 §6): their
    copies go too, whole -- with the trace in this twin's own `erasures`
    and an `object.erased` of its own, so whoever reads this replica further
    hears of it as well. -> number of copies erased."""
    import twin_erase as te
    o = origin(inc["label"])
    k = 0
    for pid in sorted(pids):
        oid = tw.find_by_source_key(conn, o, pid)
        if oid is not None:
            te.erase(conn, oid, o, o,
                     reason or f"beim Anbieter gelöscht (Freigabe {inc['label']})",
                     whole=True, check_title=False)
            k += 1
    with conn.cursor() as cur:
        cur.execute("DELETE FROM share_in_left WHERE share_in = %s "
                    "AND provider_id = ANY(%s::uuid[])", (inc["id"], sorted(pids)))
    if k:
        _counts(conn, inc)
    return k


def _apply(conn, tenant_id, inc, fetch, nm, touched, left, entered, retired):
    d = door(conn, tenant_id, inc["label"], nm)
    nodes = {}
    for pid in sorted(touched - left):
        st, obj = fetch("GET", inc["address"].rstrip("/") + f"/twin/v1/objects/{pid}",
                        inc["key"], ca=(inc.get("trust") or {}).get("ca"))
        if st in (401, 403):
            raise Stop(f"Der Anbieter lehnt das Lesen ab (HTTP {st}) -- die Freigabe ist "
                       "beendet oder ihr Schlüssel widerrufen.")
        if st == 404:
            left.add(pid)
            continue
        if st != 200 or not isinstance(obj, dict):
            raise RuntimeError(f"GET objects/{pid}: HTTP {st}")
        nodes[pid] = obj
    periodic = _periodic(conn, {a for o in nodes.values() for g in (o.get("groups") or {}).values()
                                for a in (g.get("attributes") or {})})
    for pid, obj in nodes.items():
        write_node(d, nm, obj, periodic)
    for pid, obj in nodes.items():
        rels = [(r["key"], _pid(r["target"])) for gd in (obj.get("groups") or {}).values()
                for r in (gd.get("relations") or [])]
        write_relations(conn, d, nm, pid, obj.get("type"), rels)
    for pid in sorted(retired):
        oid = tw.find_by_source_key(conn, d.origin, pid)
        if oid is not None:
            d.retire(oid, tsy._object(conn, oid), "retired by the provider")
    _mark(conn, inc["id"], left, True)
    _mark(conn, inc["id"], set(nodes) | (entered - left), False)


def due(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('share_in') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return []
        cur.execute("SELECT * FROM share_in WHERE state IN ('new', 'live') AND "
                    "(next_at IS NULL OR next_at <= now() OR "
                    " (rung_at IS NOT NULL AND (read_at IS NULL OR rung_at > read_at))) "
                    "ORDER BY id")
        return cur.fetchall()


def _bell(conn, inc, fetch):
    """Register the doorbell on the provider (a webhook of the share's
    client pointing at this tenant's bell) once -- a failure is noted and
    the 15 minutes remain."""
    if inc.get("bell_hook") or not inc.get("bell_url"):
        return None
    st, doc = fetch("POST", inc["address"].rstrip("/") + "/twin/v1/webhooks", inc["key"],
                    body={"url": inc["bell_url"], "kinds": BELL_KINDS},
                    ca=(inc.get("trust") or {}).get("ca"))
    if st in (200, 201) and isinstance(doc, dict) and doc.get("secret"):
        with conn.cursor() as cur:
            cur.execute("UPDATE share_in SET bell_hook = %s, bell_secret = %s WHERE id = %s",
                        (doc.get("id"), doc["secret"], inc["id"]))
        return None
    why = (doc or {}).get("error") if isinstance(doc, dict) else None
    return f"Klingel nicht angemeldet (HTTP {st}{': ' + str(why)[:120] if why else ''})"


def step(conn, tenant_id, tenant_label, inc, fetch, poll_s=POLL_S):
    """One read of one incoming share -> a word for the log."""
    with conn.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(hashtext(%s)) AS got",
                    (f"share_in:{inc['id']}",))
        if not cur.fetchone()["got"]:
            return "busy"
    conn.commit()
    try:
        return _step(conn, tenant_id, tenant_label, inc, fetch, poll_s)
    finally:
        conn.rollback()            # whatever _step left open; its own work is committed
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(hashtext(%s))", (f"share_in:{inc['id']}",))
        conn.commit()


def _step(conn, tenant_id, tenant_label, inc, fetch, poll_s):
    note = None
    try:
        if inc["cursor"] is None:
            start = _get(fetch, inc, "/changes?since=now&limit=1")
            cursor = str(start.get("next"))
            n = load(conn, tenant_id, tenant_label, inc, fetch)
            what = f"loaded {n}"
        else:
            n, cursor = catch_up(conn, tenant_id, tenant_label, inc, fetch)
            what = f"read {n}" if n else "nothing"
        note = _bell(conn, inc, fetch)
        _counts(conn, inc)
        with conn.cursor() as cur:
            cur.execute("UPDATE share_in SET cursor = %s, state = 'live', read_at = now(), "
                        "next_at = now() + %s * interval '1 second', last_error = %s, "
                        "ended_at = NULL WHERE id = %s", (cursor, poll_s, note, inc["id"]))
        conn.commit()
        return what
    except Stop as e:
        conn.rollback()
        with conn.cursor() as cur:
            cur.execute("UPDATE share_in SET state = 'refused', read_at = now(), "
                        "ended_at = coalesce(ended_at, now()), last_error = %s WHERE id = %s",
                        (str(e)[:300], inc["id"]))
        conn.commit()
        return "refused"
    except (tw.Refused, RuntimeError, OSError, ValueError, psycopg2.Error) as e:
        conn.rollback()
        with conn.cursor() as cur:
            cur.execute("UPDATE share_in SET last_error = %s, next_at = now() + "
                        "interval '60 seconds' WHERE id = %s",
                        ((str(e) or e.__class__.__name__)[:300], inc["id"]))
        conn.commit()
        return "failed"


def run(conn, tenant_id, tenant_label, fetch, poll_s=POLL_S):
    out = []
    for inc in due(conn):
        conn.commit()
        out.append((inc["id"], step(conn, tenant_id, tenant_label, inc, fetch, poll_s)))
    return out


# ------------------------------------------------------------- the tenant admin's side
PUBLIC = ("id", "label", "address", "principal", "summary", "state", "objects", "left_count",
          "read_at", "rung_at", "last_error", "created_at", "created_by", "bell_hook",
          "personal", "ended_at")


def public(r):
    out = {k: r.get(k) for k in PUBLIC}
    for k in ("read_at", "rung_at", "created_at", "ended_at"):
        if out.get(k) is not None:
            out[k] = out[k].isoformat().replace("+00:00", "Z")
    out["bell"] = bool(r.get("bell_hook"))
    out.pop("bell_hook", None)
    return out


def add(conn, label, address, principal, summary, key, trust, bell_base, who):
    """A redeemed share -> its public record; a sentence (ValueError) when
    the label is taken or malformed."""
    if not LABEL_RE.match(label or ""):
        raise ValueError("Die Bezeichnung ist [a-z0-9-], 2 bis 20 Zeichen, beginnt mit einem "
                         "Buchstaben.")
    if not str(address or "").startswith("https://"):
        raise ValueError("Die Adresse des Anbieters beginnt mit https://.")
    if not str(key or "").startswith("oaapk_"):
        raise ValueError("Die Einlösung brachte keinen Schlüssel.")
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM share_in WHERE label = %s", (label,))
        if cur.fetchone():
            raise ValueError(f"Eine eingehende Freigabe '{label}' gibt es schon.")
        cur.execute("INSERT INTO share_in (label, address, principal, summary, key, trust, "
                    "created_by) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
                    (label, address.rstrip("/"), principal or "", json.dumps(summary or {}),
                     key, json.dumps(trust or {}), who))
        iid = cur.fetchone()["id"]
        # the doorbell: this tenant's place + the bell route with the id
        bell = (str(bell_base).rstrip("/") + f"/{iid}"
                if str(bell_base or "").startswith("https://") else None)
        cur.execute("UPDATE share_in SET bell_url = %s WHERE id = %s RETURNING *", (bell, iid))
        return public(cur.fetchone())


def replica_of(conn, owner_origin):
    """What a replica object says about itself (RFC-0145 §6, §7, stage 3):
    {share, address, personal: {key: reason}, ended_at} for an object whose
    owner is `share:<label>`, else None."""
    if not str(owner_origin or "").startswith("share:"):
        return None
    label = owner_origin.split(":", 1)[1]
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('share_in') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return None
        cur.execute("SELECT label, address, personal, ended_at, summary FROM share_in "
                    "WHERE label = %s", (label,))
        r = cur.fetchone()
    if not r:
        return None
    # RFC-0145 §14.2: a share an app laid carries the way back to ordering --
    # an https address at the provider, shown as a link, nothing else
    link = (r.get("summary") or {}).get("link")
    if not (isinstance(link, str) and link.startswith("https://") and len(link) < 400):
        link = None
    return {"share": r["label"], "address": r["address"], "personal": r["personal"] or {},
            "ended_at": r["ended_at"].isoformat().replace("+00:00", "Z")
            if r["ended_at"] else None, "link": link,
            "by": (r.get("summary") or {}).get("by")}


def listing(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('share_in') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return []
        cur.execute("SELECT * FROM share_in ORDER BY id")
        return [public(r) for r in cur.fetchall()]


def again(conn, iid):
    """The tenant admin asks to read again (after a refusal or an error)."""
    with conn.cursor() as cur:
        cur.execute("UPDATE share_in SET state = CASE WHEN cursor IS NULL THEN 'new' ELSE 'live' "
                    "END, next_at = now(), last_error = NULL WHERE id = %s RETURNING id", (iid,))
        return cur.fetchone() is not None


REMOVE_REASON = "eingehende Freigabe entfernt (Freigabe {label})"


def remove(conn, iid, who, confirm):
    """The tenant admin removes an incoming share (RFC-0145 §13.4) -> {label,
    erased, rows, shares, bell}. The name typed as confirmation. The replica
    goes whole (`twin_erase.erase_all`, one row in the trace), then the
    share's row with its key and bell secret. The replica's types stay
    registered (the registry takes no UPDATE or DELETE from a tenant).
    `bell` is what `unregister` needs AFTER the caller committed -- a live
    share's doorbell at the provider; None for an ended one. Raises
    ValueError (sentence, code)."""
    import twin_erase as te
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM share_in WHERE id = %s", (iid,))
        inc = cur.fetchone()
        if inc is None:
            raise ValueError("Diese eingehende Freigabe gibt es nicht.", 404)
        if " ".join(str(confirm or "").split()) != inc["label"]:
            raise ValueError("Zur Bestätigung den Namen der Freigabe genau eintippen.", 409)
        cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s)) AS got",
                    (f"share_in:{iid}",))
        if not cur.fetchone()["got"]:
            raise ValueError("Die Freigabe wird gerade gelesen -- bitte gleich noch einmal.", 409)
    o = origin(inc["label"])
    with conn.cursor() as cur:
        cur.execute("SELECT object_id FROM source_keys WHERE origin = %s", (o,))
        oids = [str(r["object_id"]) for r in cur.fetchall()]
    res = te.erase_all(conn, oids, who, o, REMOVE_REASON.format(label=inc["label"]), lock=o)
    with conn.cursor() as cur:
        cur.execute("DELETE FROM share_in_left WHERE share_in = %s", (iid,))
        cur.execute("DELETE FROM share_in WHERE id = %s", (iid,))
    bell = None
    if inc["ended_at"] is None and inc.get("bell_hook"):
        bell = {"url": inc["address"].rstrip("/") + f"/twin/v1/webhooks/{int(inc['bell_hook'])}",
                "key": inc["key"], "ca": (inc.get("trust") or {}).get("ca")}
    return {"label": inc["label"], "erased": res["objects"], "rows": res["rows"],
            "shares": res["shares"], "bell": bell}


def unregister(bell, fetch):
    """After the removal committed: unregister a live share's doorbell at
    the provider (`DELETE` with the share's key) -> a word. A failure is
    only said -- the bell answers 410 at the next ring, which stops the
    provider's webhook (§13.4)."""
    if not bell:
        return None
    try:
        st, _doc = fetch("DELETE", bell["url"], bell["key"], ca=bell.get("ca"))
    except Exception as e:          # noqa: BLE001 -- the 410 at the next ring stops it
        return f"nicht abgemeldet ({e.__class__.__name__})"
    return "abgemeldet" if st in (200, 204, 404) else f"nicht abgemeldet (HTTP {st})"


NOTE_IDS_MAX = 1000
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def bell(conn, iid, header, raw, verify):
    """The bell route's whole answer -> (status, body). A plain ring of a
    live share makes the next loop read (`ring`). An erasure note
    (RFC-0145 §13: `{"kind": "share.erased", "ids": [...]}`) is taken only
    for an ENDED share -- signed with the same secret, the ids looked up by
    source key among this share's copies only, each erased whole with its
    trace. A live share's erasures come through its feed: the note is
    refused. An incoming share that is gone answers 410 -- to a ring and to
    a note --, which stops the provider's webhook and closes its path."""
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM share_in WHERE id = %s", (iid,))
        inc = cur.fetchone()
    if inc is None:
        # a ring as well as a note: the provider stops ringing and closes its path (§13.4)
        return 410, {"error": "no such incoming share -- it was removed"}
    try:
        note = json.loads(raw or b"{}")
    except ValueError:
        note = None
    if not (isinstance(note, dict) and note.get("kind") == "share.erased"):
        if ring(conn, iid, header, raw, verify):
            return 200, {"ok": True}
        return 401, {"error": "the signature does not fit"}
    if not inc["bell_secret"] or not verify(inc["bell_secret"], header or "", raw):
        return 401, {"error": "the signature does not fit"}
    if inc["ended_at"] is None:
        return 409, {"error": "the share is live -- its feed carries erasures"}
    ids = note.get("ids")
    if not isinstance(ids, list) or not ids or len(ids) > NOTE_IDS_MAX             or not all(isinstance(i, str) and _UUID.match(i) for i in ids):
        return 400, {"error": f"'ids' is a list of 1 to {NOTE_IDS_MAX} object ids"}
    k = erase_replica(conn, inc, set(ids),
                      f"beim Anbieter nach Ende der Freigabe gelöscht (Freigabe {inc['label']})")
    return 200, {"erased": k, "unknown": len(set(ids)) - k}


def ring(conn, iid, header, raw, verify):
    """The doorbell: True when the signature fits (`verify(secret, header,
    raw)`), then the next loop reads."""
    with conn.cursor() as cur:
        cur.execute("SELECT bell_secret FROM share_in WHERE id = %s AND state = 'live'", (iid,))
        r = cur.fetchone()
        if not r or not r["bell_secret"] or not verify(r["bell_secret"], header or "", raw):
            return False
        cur.execute("UPDATE share_in SET rung_at = now() WHERE id = %s", (iid,))
    return True
