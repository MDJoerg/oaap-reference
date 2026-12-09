"""The MCP face of the door /twin/v1 (RFC-0147 stages 1-2, oaap.data.twin 0.29 §2.36).

An integration client -- a partner's agent, a modelling tool, an AI client
outside the platform -- reaches its tenant's twin over MCP with the SAME key
and EXACTLY the same rights as over REST. That is why no tool here reads the
database: each tool names one REST request of the door (`request_for`), and
app.py runs that request through the door's own route, with the caller's
headers. One rule, two doors (§2.15): a tool can never reach further than
the route it names. Stage 2: a writing client (one with `writes`) also
gets the writing tools -- each names one write of the door (`write_for`),
with the route's checks and sentences; retire stays REST only (D5).

JSON-RPC only -- no Flask, no Postgres, testable alone. The shape of every
OAAP door: JSON answers, no session.

Descriptions are English and fixed (RFC-0147 D4, §9.1: the door to the other
world speaks English): a gateway that registers this face pins them once;
the caller's types come from `twin_types`, never from the schema."""
import json
import re
from urllib.parse import quote

MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
SERVER = "oaap-twin-v1"
VERSION = "0.29"
# A page over MCP is smaller than over REST (500): an answer goes into a
# model's context.
LIST_MAX = 100
OBJ_RE = re.compile(r"^(?:urn:oaap:obj:)?[0-9a-fA-F-]{36}$")
KEY_RE = re.compile(r"^[^\x00-\x1f]{1,300}$")

INSTRUCTIONS = (
    "The digital twin of one OAAP tenant: business objects (companies, sites, machines, "
    "orders ...) with groups of attributes and relations, read as this integration client may "
    "read them -- only the types it is bound to. Start with twin_types (the types, their "
    "groups, attributes and relations), then twin_list to find objects of a type (filters in "
    "'where'), twin_object for one object, twin_graph and twin_paths for relations, "
    "twin_periods and twin_series for values over time, twin_changes for what changed. "
    "Ids are urn:oaap:obj:<uuid>. Every answer names its moment 'at'.")


def _tool(name, title, description, properties=None, required=(), writes=False,
          idempotent=True):
    ann = {"title": title, "readOnlyHint": not writes, "destructiveHint": False,
           "openWorldHint": False}
    if writes:
        ann["idempotentHint"] = idempotent
    return {"name": name, "title": title, "description": description,
            "inputSchema": {"type": "object", "properties": properties or {},
                            **({"required": list(required)} if required else {}),
                            "additionalProperties": False},
            "annotations": ann}


_ID = {"type": "string", "description": "object id: urn:oaap:obj:<uuid> or the bare uuid"}
_AT = {"type": "string", "description": "the moment to read: a date (end of that day, UTC) "
                                        "or a date-time; default now"}
_REL = {"type": "array", "items": {"type": "string"},
        "description": "relation keys to follow (default: all)"}
_DIR = {"type": "string", "enum": ["out", "in", "both"], "description": "default both"}
_TYPES = {"type": "array", "items": {"type": "string"},
          "description": "type keys (from twin_types)"}

TOOLS = [
    _tool("twin_types", "Types",
          "Lists the object types this client may read (and write), each with its key, title, "
          "groups, attributes and relations. Call this first: every other tool takes these "
          "type, group and attribute keys."),
    _tool("twin_list", "List objects",
          "Lists objects of one type, ordered by title, at most 100 per page; 'next' is the "
          "cursor for the following page. Filter with 'where' (all must hold, at most 8): "
          "'<group>.<attr><op><value>' with op = != < <= > >=, '<group>.<attr> in a,b' or "
          "'<group>.<attr> has'. 'fields' names the groups to include (default none).",
          {"type": {"type": "string", "description": "type key (from twin_types)"},
           "where": {"type": "array", "items": {"type": "string"}},
           "fields": {"type": "array", "items": {"type": "string"},
                      "description": "group keys to include in each object"},
           "limit": {"type": "integer", "minimum": 1, "maximum": LIST_MAX},
           "cursor": {"type": "string", "description": "'next' of the previous page"},
           "at": _AT},
          required=("type",)),
    _tool("twin_object", "Read object",
          "Reads one object: type, title, owner, every group with its attributes and "
          "relations, and its status where the type declares one. Give 'id', or 'key' -- the "
          "key this client gave the object when it wrote it.",
          {"id": _ID, "key": {"type": "string", "description": "this client's own key"},
           "at": _AT}),
    _tool("twin_status", "Status history",
          "The status of an object, the transitions its type declares and the history of "
          "changes, newest first.",
          {"id": _ID, "at": _AT}, required=("id",)),
    _tool("twin_graph", "Neighbourhood",
          "The objects around one object along its relations: nodes with their depth and the "
          "edges between them, at most 2000 nodes ('truncated' says so).",
          {"id": _ID, "depth": {"type": "integer", "minimum": 1, "maximum": 5,
                                "description": "default 2"},
           "relations": _REL, "direction": _DIR, "types": _TYPES, "at": _AT},
          required=("id",)),
    _tool("twin_paths", "Paths between objects",
          "The shortest paths between two objects along relations, each with its nodes and "
          "edges.",
          {"from": _ID, "to": _ID, "relations": _REL, "direction": _DIR,
           "max": {"type": "integer", "minimum": 1, "maximum": 10, "description": "default 3"},
           "length": {"type": "integer", "minimum": 1, "maximum": 6,
                      "description": "most hops"},
           "at": _AT},
          required=("from", "to")),
    _tool("twin_periods", "Values with a period",
          "Values of periodic attributes of an object (e.g. a yearly CO2e), each with "
          "valid_from, valid_to, unit, source and quality; optionally one attribute and a "
          "window.",
          {"id": _ID,
           "attribute": {"type": "string", "description": "<group>.<attribute>"},
           "from": {"type": "string", "description": "window start (date)"},
           "to": {"type": "string", "description": "window end (date)"},
           "at": _AT},
          required=("id",)),
    _tool("twin_series", "Measurement series",
          "Without 'series': the measurement series of an object (give 'object'). With "
          "'series': its values -- the latest one, or a range from/to with an optional step.",
          {"object": _ID,
           "series": {"type": "integer", "description": "series id from the list"},
           "latest": {"type": "boolean"},
           "from": {"type": "string", "description": "date-time"},
           "to": {"type": "string", "description": "date-time"},
           "step": {"type": "string", "description": "e.g. 1h, 1d"}}),
    _tool("twin_changes", "Changes",
          "What changed in objects of this client's types after the event id 'since', in "
          "order; 'since': 'now' gives no change and the newest 'next'. Use 'next' as the "
          "following 'since'.",
          {"since": {"type": "string", "description": "an event id or 'now'"},
           "types": _TYPES,
           "limit": {"type": "integer", "minimum": 1, "maximum": 1000,
                     "description": "default 200"}}),
]
NAMES = {t["name"] for t in TOOLS}

# Stage 2 (D5): the writes of the door for a writing client -- never for a
# reading one, which does not see them in tools/list. An object is named by
# 'id' or by 'key', the key this client gave it.
_KEY = {"type": "string", "description": "this client's own key of the object"}
_GROUP = {"type": "string", "description": "group key (from twin_types)"}
WRITE_TOOLS = [
    _tool("twin_upsert", "Create or update object",
          "Finds the object this client knows by 'key' or creates it, and writes the groups "
          "given. A new object needs 'type' (one this client creates objects of), 'title' and "
          "at least one group -- the first is its core group. 'groups' maps a group key to "
          "{attributes: {key: value}, relations: [{type, target}]}. The same call again "
          "changes nothing.",
          {"key": _KEY, "type": {"type": "string", "description": "type key, for a new object"},
           "title": {"type": "string"},
           "groups": {"type": "object", "description": "{group key: {attributes, relations}}"}},
          required=("key",), writes=True),
    _tool("twin_set_group", "Write a group",
          "Writes one group of an object: its attributes and relations as this client says "
          "them now. Only groups this client may write, only types it writes.",
          {"id": _ID, "key": _KEY, "group": _GROUP,
           "attributes": {"type": "object", "description": "{attribute key: value}"},
           "relations": {"type": "array", "items": {"type": "object"},
                         "description": "[{type, target}] -- target an object id"},
           "valid_from": {"type": "string"}, "valid_to": {"type": "string"}},
          required=("group",), writes=True),
    _tool("twin_add_period", "Add a value with a period",
          "Adds one value of a periodic attribute (e.g. a yearly CO2e) from valid_from to "
          "valid_to; the same bounds again correct the value, value null withdraws it. "
          "Periods of one attribute must not overlap.",
          {"id": _ID, "key": _KEY, "group": _GROUP,
           "attribute": {"type": "string", "description": "attribute key within the group"},
           "value": {"description": "the value; null withdraws the period"},
           "valid_from": {"type": "string", "description": "date or date-time"},
           "valid_to": {"type": "string", "description": "date (last day) or date-time"},
           "unit": {"type": "string"}, "source": {"type": "string"},
           "quality": {"type": "string"}},
          required=("group", "attribute", "valid_from", "valid_to"), writes=True),
    _tool("twin_set_status", "Change status",
          "Moves an object to another status along a transition its type declares "
          "(twin_status lists them).",
          {"id": _ID, "key": _KEY, "to": {"type": "string", "description": "the new status"},
           "reason": {"type": "string"}},
          required=("to",), writes=True, idempotent=False),
    _tool("twin_batch", "Write a batch",
          "Several writes, all or nothing, under an 'id': the same id again answers the first "
          "result and writes nothing. Each operation is {op: upsert|group|period|status, ...} "
          "with the fields of the single tool and 'object' (id) or 'key'; at most 500. "
          "An operation may carry 'if_match' (the version its object must be at) and an upsert "
          "'if_none_match': '*'. With dry_run: true every operation is tried, every refusal "
          "named, and nothing is kept.",
          {"id": {"type": "string", "description": "the batch's id, 1..100 of [A-Za-z0-9._:-]"},
           "operations": {"type": "array", "items": {"type": "object"}},
           "dry_run": {"type": "boolean", "description": "try only: nothing is written"}},
          required=("id", "operations"), writes=True),
]
WRITE_NAMES = {t["name"] for t in WRITE_TOOLS}
GROUP_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,119}$")


class Wrong(Exception):
    """Arguments the caller can fix; the sentence goes back as a tool error."""


def _s(args, key, required=False):
    v = args.get(key)
    if v is None or v == "":
        if required:
            raise Wrong(f"'{key}' is required")
        return None
    if isinstance(v, bool) or not isinstance(v, (str, int, float)):
        raise Wrong(f"'{key}' is a string")
    return str(v).strip()


def _int(args, key, lo, hi):
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise Wrong(f"'{key}' is a whole number from {lo} to {hi}")
    return str(v)


def _list(args, key):
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, str):
        v = [x for x in v.split(",") if x.strip()]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise Wrong(f"'{key}' is a list of strings")
    return [x.strip() for x in v if x.strip()]


def _oid(args, key, required=True):
    v = _s(args, key, required)
    if v is None:
        return None
    if not OBJ_RE.match(v):
        raise Wrong(f"'{key}' is urn:oaap:obj:<uuid> or a uuid")
    return quote(v, safe=":")


def request_for(name, args):
    """(path, query) of the GET this tool is -- query a list of pairs, a key
    repeated where the route repeats it (where). Raises Wrong."""
    q = []

    def put(key, value):
        if value is not None:
            q.append((key, value))

    def csv(key):
        v = _list(args, key)
        if v:
            q.append((key, ",".join(v)))

    if name == "twin_types":
        return "/twin/v1/types", q
    if name == "twin_list":
        put("type", _s(args, "type", True))
        for w in (_list(args, "where") or [])[:8]:
            q.append(("where", w))
        fields = _list(args, "fields")
        if fields is not None:
            q.append(("fields", ",".join(fields)))
        put("limit", _int(args, "limit", 1, LIST_MAX) or "50")
        put("cursor", _s(args, "cursor"))
        put("at", _s(args, "at"))
        return "/twin/v1/objects", q
    if name == "twin_object":
        oid, key = _oid(args, "id", False), _s(args, "key")
        if bool(oid) == bool(key):
            raise Wrong("give either 'id' or 'key'")
        if key:
            if not KEY_RE.match(key):
                raise Wrong("'key' is at most 300 printable characters")
            return "/twin/v1/objects/by-key/" + quote(key, safe=""), q
        put("at", _s(args, "at"))
        return f"/twin/v1/objects/{oid}", q
    if name == "twin_status":
        oid = _oid(args, "id")
        put("at", _s(args, "at"))
        return f"/twin/v1/objects/{oid}/status", q
    if name == "twin_graph":
        oid = _oid(args, "id")
        put("depth", _int(args, "depth", 1, 5))
        csv("relations")
        put("direction", _s(args, "direction"))
        csv("types")
        put("at", _s(args, "at"))
        return f"/twin/v1/objects/{oid}/graph", q
    if name == "twin_paths":
        put("from", _oid(args, "from"))
        put("to", _oid(args, "to"))
        csv("relations")
        put("direction", _s(args, "direction"))
        put("max", _int(args, "max", 1, 10))
        put("length", _int(args, "length", 1, 6))
        put("at", _s(args, "at"))
        return "/twin/v1/paths", q
    if name == "twin_periods":
        oid = _oid(args, "id")
        for k in ("attribute", "from", "to", "at"):
            put(k, _s(args, k))
        return f"/twin/v1/objects/{oid}/periods", q
    if name == "twin_series":
        sid = args.get("series")
        if sid is None:
            put("object", _oid(args, "object"))
            return "/twin/v1/series", q
        if isinstance(sid, bool) or not isinstance(sid, int) or sid < 1:
            raise Wrong("'series' is a series id (a whole number)")
        if args.get("latest") is True:
            return f"/twin/v1/series/{sid}/latest", q
        for k in ("from", "to", "step"):
            put(k, _s(args, k))
        return f"/twin/v1/series/{sid}/range", q
    if name == "twin_changes":
        put("since", _s(args, "since"))
        csv("types")
        put("limit", _int(args, "limit", 1, 1000))
        return "/twin/v1/changes", q
    raise Wrong(f"unknown tool '{name}'")


def _key(args):
    key = _s(args, "key")
    if key is not None and not KEY_RE.match(key):
        raise Wrong("'key' is at most 300 printable characters")
    return key


def target_of(args):
    """(id, key) naming the object of a write -- exactly one of them."""
    oid, key = _oid(args, "id", False), _key(args)
    if bool(oid) == bool(key):
        raise Wrong("give either 'id' or 'key'")
    return oid, key


def by_key(key):
    """The path that names an object by this client's key."""
    return "/twin/v1/objects/by-key/" + quote(key, safe="")


def _group(args):
    g = _s(args, "group", True)
    if not GROUP_KEY_RE.match(g):
        raise Wrong("'group' is a group key (from twin_types)")
    return quote(g, safe="")


def write_for(name, args, oid):
    """(method, path, body) of the write this tool is, for the object `oid`
    (already resolved from 'key' where the tool names one). Raises Wrong."""
    body = {}
    if name == "twin_upsert":
        key = _key(args)
        if not key:
            raise Wrong("'key' is required -- this client's own key of the object")
        for k in ("type", "title"):
            v = _s(args, k)
            if v is not None:
                body[k] = v
        groups = args.get("groups")
        if groups is not None:
            if not isinstance(groups, dict):
                raise Wrong("'groups' is an object {group key: {attributes, relations}}")
            body["groups"] = groups
        return "PUT", by_key(key), body
    if name == "twin_batch":
        bid = _s(args, "id", True)
        ops = args.get("operations")
        if not isinstance(ops, list) or not ops:
            raise Wrong("'operations' is a list of at least one operation")
        body = {"id": bid, "operations": ops}
        if args.get("dry_run") is True:
            body["dry_run"] = True          # oaap.data.twin 0.32 §2.44
        return "POST", "/twin/v1/batch", body
    path = "/twin/v1/objects/" + quote(str(oid), safe=":")
    if name == "twin_set_group":
        attrs = args.get("attributes")
        if attrs is not None and not isinstance(attrs, dict):
            raise Wrong("'attributes' is an object {attribute key: value}")
        rels = args.get("relations")
        if rels is not None and not isinstance(rels, list):
            raise Wrong("'relations' is a list [{type, target}]")
        body = {"attributes": attrs or {}, "relations": rels or []}
        for k in ("valid_from", "valid_to"):
            v = _s(args, k)
            if v is not None:
                body[k] = v
        return "PUT", f"{path}/groups/{_group(args)}", body
    if name == "twin_add_period":
        if "value" not in args:
            raise Wrong("'value' is needed (null withdraws the period)")
        body = {"attribute": _s(args, "attribute", True), "value": args.get("value"),
                "valid_from": _s(args, "valid_from", True),
                "valid_to": _s(args, "valid_to", True)}
        for k in ("unit", "source", "quality"):
            v = _s(args, k)
            if v is not None:
                body[k] = v
        return "POST", f"{path}/groups/{_group(args)}/periods", body
    if name == "twin_set_status":
        body = {"to": _s(args, "to", True)}
        reason = _s(args, "reason")
        if reason is not None:
            body["reason"] = reason
        return "POST", f"{path}/status", body
    raise Wrong(f"unknown tool '{name}'")


def instructions(ctx):
    """The server's instructions: the fixed text, then (RFC-0147 §4) the
    tenant, the client's types and which tools write."""
    ctx = ctx or {}
    out = INSTRUCTIONS
    if ctx.get("tenant"):
        out += f" Tenant: {ctx['tenant']}."
    if ctx.get("reads"):
        out += " This client reads: " + ", ".join(ctx["reads"]) + "."
    if ctx.get("writes"):
        out += (" It writes: " + ", ".join(ctx["writes"]) + " -- with twin_upsert (by its own "
                "key), twin_set_group, twin_add_period, twin_set_status and twin_batch; it "
                "writes only its own groups, never what a person, an app or the platform "
                "keeps. Retiring an object is REST only.")
    else:
        out += " This client reads only."
    return out


def tool_result(status, body):
    """The tool's answer from the route's (status, body text)."""
    try:
        data = json.loads(body) if body else None
    except ValueError:
        data = None
    if 200 <= status < 300:
        out = {"content": [{"type": "text", "text": body if data is not None
                            else json.dumps({"answer": body})}],
               "isError": False}
        if isinstance(data, dict):
            out["structuredContent"] = data
        return out
    if isinstance(data, dict) and isinstance(data.get("error"), str):
        why = data["error"]
    else:
        why = (body or "").strip().splitlines()[0][:300] if (body or "").strip() else ""
    return said(f"HTTP {status}: {why or 'refused'}")


def said(text):
    return {"content": [{"type": "text", "text": text}], "isError": True}


def answer(msg, run, ctx=None):
    """The answer to one JSON-RPC message; None for a notification.

    `run(path, query)` runs one GET of the door as the caller and returns
    (status, body text) -- app.py's job; `run(path, [], method, body)` one
    write (stage 2). `ctx` says who calls: tenant, reads, writes -- with
    `writes` the writing tools are listed and callable. Returns (answer, operation, result)
    where operation names what is counted (the method, or the tool) and
    result its class -- 2xx, 4xx or 5xx, a tool call the class of the route's
    answer (RFC-0147 §5)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not msg.get("method"):
        return ({"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32600, "message": "Invalid Request"}}, "invalid", "4xx")
    method = str(msg["method"])[:60]
    if "id" not in msg:
        return None, method, "2xx"
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    def ok(result):
        return {"jsonrpc": "2.0", "id": msg["id"], "result": result}

    def err(code, text):
        return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": code, "message": text}}

    if method == "initialize":
        asked = params.get("protocolVersion")
        return ok({"protocolVersion": asked if asked in MCP_VERSIONS else MCP_VERSIONS[0],
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": SERVER, "version": VERSION},
                   "instructions": instructions(ctx)}), method, "2xx"
    if method == "ping":
        return ok({}), method, "2xx"
    writer = bool((ctx or {}).get("writes"))
    if method == "tools/list":
        return ok({"tools": TOOLS + (WRITE_TOOLS if writer else [])}), method, "2xx"
    if method == "prompts/list":
        return ok({"prompts": []}), method, "2xx"
    if method == "resources/list":
        return ok({"resources": []}), method, "2xx"
    if method != "tools/call":
        return err(-32601, "Method not found"), method, "4xx"
    name = params.get("name")
    if name not in NAMES and name not in WRITE_NAMES:
        return err(-32602, "Unknown tool"), "tools/call", "4xx"
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    if name in WRITE_NAMES:
        if not writer:
            return ok(said("this client reads only -- the tenant admin gives a client types "
                           "to write (RFC-0147 D5)")), name, "4xx"
        return write_call(name, args, run, ok)
    try:
        path, query = request_for(name, args)
    except Wrong as e:
        return ok(said(str(e))), name, "4xx"
    status, body = run(path, query)
    return ok(tool_result(status, body)), name, result_class(status)


def write_call(name, args, run, ok):
    """One writing tool: an object named by 'key' is resolved through the
    door's own GET first (a key this client may not read is refused there),
    then the write -- each a request of the door as the caller."""
    try:
        oid = None
        if name not in ("twin_upsert", "twin_batch"):
            oid, key = target_of(args)
            if key:
                status, body = run(by_key(key), [])
                if not 200 <= status < 300:
                    return ok(tool_result(status, body)), name, result_class(status)
                try:
                    oid = (json.loads(body) or {}).get("id")
                except ValueError:
                    oid = None
                if not oid:
                    return ok(said("the object of this key has no id")), name, "5xx"
        method, path, payload = write_for(name, args, oid)
    except Wrong as e:
        return ok(said(str(e))), name, "4xx"
    status, body = run(path, [], method, payload)
    return ok(tool_result(status, body)), name, result_class(status)


def result_class(status):
    if status >= 500:
        return "5xx"
    if status == 429:
        return "429"
    return "4xx" if status >= 400 else "2xx"
