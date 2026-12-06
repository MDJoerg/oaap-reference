"""The relation tree from one object, read in bulk (oaap.data.twin 0.16.7
§2.10, RFC-0123 D26).

The tree used to load every node with `_load_object` -- one object, its
groups, attributes, periods, relations and activities -- and then once more
for every child it found. At 1 111 nodes that took 8.2 s and depth 4 was
killed by the worker after 30 s (RFC-0123 §1.4 S6). Here one level costs a
fixed handful of queries, whatever its width:

1. the aliases of the level's objects (a merged-away id's relations count
   at its canonical object, as on the object page);
2. their relations, open at `at` (the schema ties each to a group);
3. where each target was merged to;
4. the targets' headers, and whether they were retired by `at`.

A node that is not opened says how many children it has (`more`), so a page
can open it on demand (`expand`) instead of asking for the whole tree. The
walk stops at TREE_NODES_MAX nodes and says so (`truncated`).
"""

TREE_NODES_MAX = 2000
EXPAND_MAX = 50


def _open(row, at):
    if at is None:
        return True
    vf, vt = row.get("valid_from"), row.get("valid_to")
    if vf and vf > at:
        return False
    if vt and vt <= at:
        return False
    return True


def _canonical(conn, ids):
    """{id: canonical id} for every id; an id never merged maps to itself."""
    ids = list({str(i) for i in ids})
    out = {i: i for i in ids}
    if not ids:
        return out
    with conn.cursor() as cur:
        cur.execute("SELECT alias_id, canonical_id FROM aliases WHERE alias_id = ANY(%s::uuid[]) "
                    "AND unmerged_at IS NULL", (ids,))
        for r in cur.fetchall():
            out[str(r["alias_id"])] = str(r["canonical_id"])
    return out


def _headers(conn, ids, at):
    """{id: {type, title}} of the objects that exist and were not retired by
    `at` (a read for a day before the retirement still sees it)."""
    ids = list({str(i) for i in ids})
    if not ids:
        return {}
    with conn.cursor() as cur:
        cur.execute("SELECT id, type_key, title FROM objects WHERE id = ANY(%s::uuid[])", (ids,))
        found = {str(r["id"]): {"type": r["type_key"], "title": r["title"]} for r in cur.fetchall()}
        cur.execute("SELECT DISTINCT ON (object_id) object_id, retired_at FROM retirements "
                    "WHERE object_id = ANY(%s::uuid[]) ORDER BY object_id, id", (ids,))
        for r in cur.fetchall():
            if at is None or r["retired_at"].date() <= at:
                found.pop(str(r["object_id"]), None)
    return found


def children(conn, parents, at):
    """{parent: [(rel_key, child canonical id, child header)]} for canonical
    parent ids -- one level, in four queries. Children are ordered by
    relation key, then title, then id."""
    parents = list({str(p) for p in parents})
    out = {p: [] for p in parents}
    if not parents:
        return out
    owner = {p: p for p in parents}
    with conn.cursor() as cur:
        cur.execute("SELECT alias_id, canonical_id FROM aliases WHERE canonical_id = ANY(%s::uuid[]) "
                    "AND unmerged_at IS NULL", (parents,))
        for r in cur.fetchall():
            owner[str(r["alias_id"])] = str(r["canonical_id"])
        cur.execute("SELECT object_id, rel_key, target_id, valid_from, valid_to "
                    "FROM current_relations WHERE object_id = ANY(%s::uuid[])",
                    (list(owner),))
        rows = [r for r in cur.fetchall() if _open(r, at)]
    canon = _canonical(conn, [r["target_id"] for r in rows])
    heads = _headers(conn, canon.values(), at)
    seen = set()
    for r in rows:
        parent = owner[str(r["object_id"])]
        child = canon[str(r["target_id"])]
        if child not in heads or child == parent or (parent, child) in seen:
            continue
        seen.add((parent, child))
        out[parent].append((r["rel_key"], child, heads[child]))
    for p in out:
        out[p].sort(key=lambda c: (c[0], c[2]["title"] or "", c[1]))
    return out


def referrers(conn, targets, at, keys):
    """{target: [(rel_key, source canonical id, source header)]}: the objects
    whose relation of one of `keys` points AT a target -- one level against
    the direction of the relation. A stock written child -> parent
    ('stockPartOf', RFC-0123) is walked downwards this way (RFC-0145 §14)."""
    targets = list({str(t) for t in targets})
    out = {t: [] for t in targets}
    if not targets or not keys:
        return out
    owner = {t: t for t in targets}
    with conn.cursor() as cur:
        cur.execute("SELECT alias_id, canonical_id FROM aliases WHERE canonical_id = ANY(%s::uuid[]) "
                    "AND unmerged_at IS NULL", (targets,))
        for r in cur.fetchall():
            owner[str(r["alias_id"])] = str(r["canonical_id"])
        cur.execute("SELECT object_id, rel_key, target_id, valid_from, valid_to "
                    "FROM current_relations WHERE target_id = ANY(%s::uuid[]) "
                    "AND rel_key = ANY(%s)", (list(owner), sorted(keys)))
        rows = [r for r in cur.fetchall() if _open(r, at)]
    canon = _canonical(conn, [r["object_id"] for r in rows])
    heads = _headers(conn, canon.values(), at)
    seen = set()
    for r in rows:
        tgt = owner[str(r["target_id"])]
        src = canon[str(r["object_id"])]
        if src not in heads or src == tgt or (tgt, src) in seen:
            continue
        seen.add((tgt, src))
        out[tgt].append((r["rel_key"], src, heads[src]))
    return out


def tree(conn, root_id, at=None, depth=2, expand=()):
    """The tree from `root_id` as nested nodes, or None if there is no such
    object (or it was retired by `at`).

    A node is opened when it lies above `depth` or its id is in `expand`;
    an object appears once, where the walk meets it first (breadth first).
    A node left closed carries `more`: how many children opening it would
    show, not counting objects already in the tree. The root carries
    `truncated` when the walk stopped at TREE_NODES_MAX."""
    expand = {str(e) for e in list(expand)[:EXPAND_MAX]}
    root = _canonical(conn, [root_id])[str(root_id)]
    head = _headers(conn, [root], at).get(root)
    if head is None:
        return None
    root_node = {"id": f"urn:oaap:obj:{root}", "type": head["type"], "title": head["title"],
                 "children": []}
    nodes = {root: root_node}
    level = {root: 0}
    frontier = [root]
    truncated = False
    closed = []
    while frontier:
        opening = [p for p in frontier if level[p] < depth or p in expand]
        closed += [p for p in frontier if p not in opening]
        kids = children(conn, opening, at)
        nxt = []
        for p in opening:
            for rel_key, child, h in kids[p]:
                if child in nodes:
                    continue
                if len(nodes) >= TREE_NODES_MAX:
                    truncated = True
                    closed.append(p)
                    break
                node = {"id": f"urn:oaap:obj:{child}", "type": h["type"], "title": h["title"],
                        "via": rel_key, "children": []}
                nodes[p]["children"].append(node)
                nodes[child] = node
                level[child] = level[p] + 1
                nxt.append(child)
        frontier = nxt
    if closed:
        kids = children(conn, closed, at)
        for p in closed:
            n = sum(1 for _k, c, _h in kids[p] if c not in nodes)
            if n:
                nodes[p]["more"] = n
    if truncated:
        root_node["truncated"] = True
    root_node["nodes"] = len(nodes)
    return root_node
