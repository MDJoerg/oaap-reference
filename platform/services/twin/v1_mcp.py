"""The MCP face of the door /twin/v1 (RFC-0147 stage 1, oaap.data.twin 0.28 §2.36).

An integration client -- a partner's agent, a modelling tool, an AI client
outside the platform -- reaches its tenant's twin over MCP with the SAME key
and EXACTLY the same rights as over REST. That is why no tool here reads the
database: each tool names one REST request of the door (`request_for`), and
app.py runs that request through the door's own route, with the caller's
headers. One rule, two doors (§2.15): a tool can never reach further than
the route it names.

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
VERSION = "0.28"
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


def _tool(name, title, description, properties=None, required=()):
    return {"name": name, "title": title, "description": description,
            "inputSchema": {"type": "object", "properties": properties or {},
                            **({"required": list(required)} if required else {}),
                            "additionalProperties": False},
            "annotations": {"title": title, "readOnlyHint": True,
                            "destructiveHint": False, "openWorldHint": False}}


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


def answer(msg, run):
    """The answer to one JSON-RPC message; None for a notification.

    `run(path, query)` runs one GET of the door as the caller and returns
    (status, body text) -- app.py's job. Returns (answer, operation, result)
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
                   "instructions": INSTRUCTIONS}), method, "2xx"
    if method == "ping":
        return ok({}), method, "2xx"
    if method == "tools/list":
        return ok({"tools": TOOLS}), method, "2xx"
    if method == "prompts/list":
        return ok({"prompts": []}), method, "2xx"
    if method == "resources/list":
        return ok({"resources": []}), method, "2xx"
    if method != "tools/call":
        return err(-32601, "Method not found"), method, "4xx"
    name = params.get("name")
    if name not in NAMES:
        return err(-32602, "Unknown tool"), "tools/call", "4xx"
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    try:
        path, query = request_for(name, args)
    except Wrong as e:
        return ok(said(str(e))), name, "4xx"
    status, body = run(path, query)
    return ok(tool_result(status, body)), name, result_class(status)


def result_class(status):
    if status >= 500:
        return "5xx"
    if status == 429:
        return "429"
    return "4xx" if status >= 400 else "2xx"
