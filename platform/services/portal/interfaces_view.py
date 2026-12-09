"""The portal's page „Schnittstellen“ (RFC-0147 §7) -- the pure part.

One list of what a tenant offers outward, with its faces, subscriptions,
usage and state: the twin (REST, MCP, events; clients and share clients),
the tenant's gates with their accesses, the views of its MCP gateways with
the keys that open them, and the routes reached without login. Plain
functions over what the portal already reads (twin-clients.json, the twin's
internal answers, gates_view, the registry, the host's snapshot
interfaces.json), so they are tested without a running portal. The page
changes nothing: each offering links to the page that manages it.
"""

METHODS = ("get", "post", "put", "patch", "delete")


def twin_offering(clients, usage, shares, hooks, receivers, connect):
    """The twin as an offering: its faces and its subscriptions.
    `clients` as _integration_clients gives them (share clients are among
    them only through `shares`), `usage` {principal: summary}."""
    own = [c for c in clients or [] if not any(
        s.get("client") == "client:" + c["label"] for s in shares or [])]
    total = mcp = refused = limited = 0
    for c in own:
        u = usage.get("client:" + c["label"]) or {}
        faces = u.get("faces") or {}
        total += u.get("total") or 0
        mcp += (faces.get("mcp") or {}).get("calls") or 0
        refused += sum((faces.get(f) or {}).get("refused") or 0 for f in ("rest", "mcp"))
        limited += u.get("limited") or 0
    live_shares = [s for s in shares or [] if not s.get("ended")]
    return {
        "clients": len(own),
        "writing": sum(1 for c in own if c.get("writes") or c.get("models")),
        "events_only": sum(1 for c in own if c.get("events")),
        # "valid_keys", not "keys": Jinja would read twin.keys as dict.keys
        "valid_keys": sum(len(c.get("client_keys") or []) for c in own),
        "shares": len(live_shares),
        "hooks": len(hooks or []),
        "hooks_stopped": sum(1 for h in hooks or [] if h.get("state") == "stopped"),
        "receivers": len(receivers or []),
        "calls": total, "mcp_calls": mcp, "refused": refused, "limited": limited,
        "connect": connect,
        "state": ("ok" if own or live_shares else "idle"),
    }


def gate_rows(view):
    """The tenant's gates (gates_view.tenant_view) as offerings."""
    out = []
    for g in (view or {}).get("gates") or []:
        acc = g.get("accesses") or []
        out.append({"name": g["name"], "url": g.get("url") or "", "light": g.get("light") or "red",
                    "why": g.get("why") or "", "accesses": len(acc),
                    "valid": sum(1 for a in acc if a.get("state") in ("valid", "soon")),
                    "pending": len(g.get("pending") or []),
                    "last_use": g.get("last_use") or "", "counts": g.get("counts")})
    return out


def gateway_rows(snapshot, tid, gateways):
    """The views of the tenant's MCP gateways from the host's snapshot.
    `gateways` are the instance names the registry calls gateways of this
    tenant now; one the snapshot does not know yet shows „noch nicht
    gelesen“, one the snapshot knows that is gone is left out.
    -> (rows, read_at or '')."""
    t = ((snapshot or {}).get("tenants") or {}).get(tid) or {}
    known = {g.get("instance"): g for g in t.get("gateways") or [] if isinstance(g, dict)}
    rows = []
    for name in gateways:
        g = known.get(name)
        if g is None:
            rows.append({"instance": name, "read": False, "error": "", "views": []})
            continue
        views = []
        for v in g.get("views") or []:
            keys = v.get("keys")
            # "subs", not "keys": Jinja would read v.keys as dict.keys
            views.append({"id": v.get("id", ""), "title": v.get("title", ""),
                          "subs": keys if isinstance(keys, list) else None,
                          "calls": sum(k.get("calls") or 0 for k in keys or [])})
        rows.append({"instance": name, "read": True, "error": g.get("error") or "",
                     "views": views})
    return rows, (t.get("read_at") or "") if known else ""


def public_rows(instances, tid, resolve):
    """Routes of the tenant's instances that answer without login: those
    the package makes public, and those an operator opened (RFC-0146 §14)
    while that is in effect. A rehearsal opens nothing."""
    rows = []
    for name, inst in sorted((instances or {}).items()):
        if resolve(inst.get("tenant")) != tid or inst.get("rehearsal"):
            continue
        have = {r.get("path") for r in inst.get("routes") or []}
        for r in inst.get("routes") or []:
            if "public" in (r.get("roles") or []):
                rows.append({"instance": name, "app": inst.get("app_id") or inst.get("app") or "",
                             "path": r.get("path") or "/", "why": "package", "by": "", "since": ""})
        blocked = bool(inst.get("login_required") or inst.get("maintenance"))
        allowed = set(inst.get("public_optional") or [])
        for path, o in sorted((inst.get("public_opened") or {}).items()):
            if path in allowed and path in have and not blocked:
                o = o if isinstance(o, dict) else {}
                rows.append({"instance": name, "app": inst.get("app_id") or inst.get("app") or "",
                             "path": path, "why": "opened", "by": o.get("by", ""),
                             "since": str(o.get("since", ""))[:16].replace("T", " ")})
    return rows


def _schema_text(s, depth=0):
    """A short line for a JSON schema: type, enum, items."""
    if not isinstance(s, dict) or depth > 2:
        return ""
    if s.get("enum"):
        return " | ".join(str(x) for x in s["enum"][:8])
    t = s.get("type") or ("object" if s.get("properties") else "")
    if t == "array":
        inner = _schema_text(s.get("items") or {}, depth + 1)
        return f"Liste von {inner}" if inner else "Liste"
    if isinstance(t, list):
        return " | ".join(str(x) for x in t)
    return str(t or "")


def openapi_ops(doc):
    """The operations of an OpenAPI 3.1 document, in path order, for a
    readable page: method, path, summary, description, parameters and the
    fields of a JSON body. Nothing is fetched; refs are named, not resolved."""
    out = []
    for path, ops in sorted(((doc or {}).get("paths") or {}).items()):
        if not isinstance(ops, dict):
            continue
        for m in METHODS:
            op = ops.get(m)
            if not isinstance(op, dict):
                continue
            params = []
            for p in op.get("parameters") or []:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                params.append({"name": p["name"], "in": p.get("in", ""),
                               "required": p.get("required") is True,
                               "type": _schema_text(p.get("schema") or {}),
                               "description": p.get("description") or ""})
            body = []
            content = ((op.get("requestBody") or {}).get("content") or {})
            schema = (content.get("application/json") or {}).get("schema") or {}
            req = set(schema.get("required") or [])
            for name, s in (schema.get("properties") or {}).items():
                body.append({"name": name, "required": name in req,
                             "type": _schema_text(s if isinstance(s, dict) else {}),
                             "description": (s or {}).get("description") or ""
                             if isinstance(s, dict) else ""})
            if not body and schema.get("$ref"):
                body.append({"name": schema["$ref"].rsplit("/", 1)[-1], "required": True,
                             "type": "Schema", "description": ""})
            out.append({"method": m.upper(), "path": path, "summary": op.get("summary") or "",
                        "description": op.get("description") or "", "params": params,
                        "body": body,
                        "responses": sorted(str(k) for k in (op.get("responses") or {}))})
    return out


def app_rows(instances, tid, resolve, clients):
    """One row per instance of the tenant that offers its own API (manifest
    0.30 `apis`) or an MCP door (RFC-0147 §11): its faces, its app clients
    and their calls over 30 days. A rehearsal offers nothing."""
    by_inst = {}
    for c in clients or []:
        by_inst.setdefault(c.get("instance"), []).append(c)
    rows = []
    for name, inst in sorted((instances or {}).items()):
        if resolve(inst.get("tenant")) != tid or inst.get("rehearsal"):
            continue
        apis = inst.get("apis") or []
        mcp = (inst.get("mcp") or {}).get("path") or ""
        if not apis:
            continue
        mine = by_inst.get(name, [])
        passed = refused = limited = 0
        for c in mine:
            for u in (c.get("usage") or {}).values():
                passed += u.get("passed", 0)
                refused += u.get("refused", 0)
                limited += u.get("limited", 0)
        rows.append({"instance": name, "app": inst.get("app_id") or inst.get("app") or "",
                     "apis": apis, "mcp": mcp, "clients": len(mine),
                     "keys": sum(len(c.get("keys") or []) for c in mine),
                     "passed": passed, "refused": refused, "limited": limited})
    return rows
