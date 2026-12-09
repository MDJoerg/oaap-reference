"""An app's own API as an offering (manifest 0.30 `apis`, RFC-0147 §11).

Pure and shared: appctl checks the manifest and copies the OpenAPI files,
identity limits a subscription key to the declared prefixes, the portal
lists the offering and shows the description. One module, so the three
readers can never disagree about what "under a prefix" means.
"""
import json
import re
from urllib.parse import unquote, urlsplit

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
FILE_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._/-]{0,120}\.json$")
MAX_APIS = 4
MAX_TITLE = 60
MAX_OPENAPI = 512 * 1024
MCP_NAME = "mcp"          # the name a subscription's MCP door counts under


def _roles(route):
    r = route.get("roles") if isinstance(route, dict) else None
    return [str(x) for x in r] if isinstance(r, list) else []


def under(path, prefix):
    """Is `path` the prefix itself or below it, by whole segments?
    `/api/v1` covers `/api/v1` and `/api/v1/x`, never `/api/v10`."""
    prefix = prefix.rstrip("/") or "/"
    if prefix == "/":
        return path.startswith("/")
    return path == prefix or path.startswith(prefix + "/")


def route_of(routes, path):
    """The route that serves `path`: the longest matching route path wins,
    as at the gateway. None if no route covers it."""
    best = None
    for r in routes or []:
        if not isinstance(r, dict):
            continue
        p = str(r.get("path") or "")
        if p and under(path, p) and (best is None or len(p) > len(str(best.get("path")))):
            best = r
    return best


def path_error(path):
    """'' when `path` is a usable prefix, else one sentence."""
    if not isinstance(path, str) or not path.startswith("/") or path == "/":
        return "path ist ein Präfix wie /api/v1, nie '/'."
    if path.endswith("/") or len(path) > 120:
        return "path endet ohne '/' und ist höchstens 120 Zeichen lang."
    for seg in path[1:].split("/"):
        if seg in ("", ".", "..") or not SEGMENT_RE.match(seg):
            return f"path '{path}': nur Buchstaben, Ziffern und . _ ~ - je Abschnitt."
    return ""


def declaration_errors(m):
    """Sentences for everything wrong with `apis:` (empty when valid or absent)."""
    if "apis" not in m:
        return []
    apis = m.get("apis")
    if not isinstance(apis, list) or not apis:
        return ["apis ist eine Liste mit mindestens einem Eintrag."]
    if len(apis) > MAX_APIS:
        return [f"apis: höchstens {MAX_APIS} Einträge."]
    errs, names, paths = [], set(), []
    routes = m.get("routes") or []
    for i, a in enumerate(apis):
        where = f"apis[{i}]"
        if not isinstance(a, dict):
            errs.append(f"{where} ist ein Objekt.")
            continue
        extra = set(a) - {"name", "title", "path", "openapi", "writes"}
        if extra:
            errs.append(f"{where}: unbekannte Felder {', '.join(sorted(extra))}.")
        name = a.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name) or name == MCP_NAME:
            errs.append(f"{where}.name: Kleinbuchstaben, Ziffern, Bindestrich, 2-31 Zeichen, "
                        f"nicht '{MCP_NAME}'.")
        elif name in names:
            errs.append(f"{where}.name '{name}' kommt zweimal vor.")
        else:
            names.add(name)
        title = a.get("title")
        if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE:
            errs.append(f"{where}.title: 1-{MAX_TITLE} Zeichen.")
        path = a.get("path")
        why = path_error(path)
        if why:
            errs.append(f"{where}.{why}")
        else:
            r = route_of(routes, path)
            if r is None:
                errs.append(f"{where}.path '{path}' liegt unter keiner Route der App.")
            elif "public" in _roles(r) or r.get("may_be_public"):
                errs.append(f"{where}.path '{path}' liegt unter einer Route ohne Anmeldung "
                            "(public oder may_be_public) -- dort gibt es kein Abo.")
            for q in paths:
                if under(path, q) or under(q, path):
                    errs.append(f"{where}.path '{path}' überschneidet sich mit '{q}'.")
            paths.append(path)
        f = a.get("openapi")
        if f is not None and (not isinstance(f, str) or not FILE_RE.match(f)
                              or ".." in f.split("/")):
            errs.append(f"{where}.openapi: eine .json-Datei im Paket, relativ, ohne '..'.")
        if "writes" in a and not isinstance(a.get("writes"), bool):
            errs.append(f"{where}.writes ist true oder false.")
    return errs


def apis_of(m):
    """The normalised declaration for the instance record ([] without one)."""
    if declaration_errors(m) or not m.get("apis"):
        return []
    return [{"name": a["name"], "title": a["title"].strip(), "path": a["path"],
             "openapi": a.get("openapi") or "", "writes": bool(a.get("writes"))}
            for a in m["apis"]]


def openapi_error(raw):
    """'' when `raw` (bytes) is an OpenAPI 3.x document we will show, else a sentence."""
    if len(raw) > MAX_OPENAPI:
        return f"größer als {MAX_OPENAPI // 1024} KiB"
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "kein JSON"
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3."):
        return "kein OpenAPI 3.x (Feld openapi)"
    if not isinstance(doc.get("paths"), dict):
        return "ohne paths"
    return ""


def with_servers(doc, base):
    """The document as a partner sees it: `servers` is the instance's address
    plus the API prefix; whatever the file said there is replaced."""
    d = dict(doc)
    d["servers"] = [{"url": base}]
    return d


# ---- the subscription key (identity) ----------------------------------------

def request_path(uri):
    """The path of a forwarded URI, or None when it must be refused:
    `..` segments and encoded slashes, dots or backslashes never match."""
    if not isinstance(uri, str) or not uri.startswith("/"):
        return None
    raw = urlsplit(uri).path
    low = raw.lower()
    if "%2f" in low or "%5c" in low or "%2e" in low or "\\" in raw:
        return None
    p = unquote(raw)
    if any(seg in (".", "..") for seg in p.split("/")):
        return None
    return p


def key_paths(apis, chosen, mcp_path=""):
    """[{name, path}] of a subscription: the chosen API names of `apis`, and
    the MCP door when `mcp` is chosen and the app has one."""
    out = [{"name": a["name"], "path": a["path"]} for a in apis or []
           if a.get("name") in (chosen or [])]
    if MCP_NAME in (chosen or []) and mcp_path:
        out.append({"name": MCP_NAME, "path": mcp_path})
    return out


def key_paths_error(paths):
    """'' when `paths` (from a client record) has the shape identity stores."""
    if not isinstance(paths, list) or not paths or len(paths) > MAX_APIS + 1:
        return "Ein Abo braucht mindestens eine API."
    for p in paths:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) \
                or not (NAME_RE.match(p["name"]) or p["name"] == MCP_NAME) \
                or path_error(p.get("path")):
            return "Die Pfade des Abos haben nicht die erwartete Form."
    return ""


def match(path, paths):
    """The name of the entry of `paths` that covers `path`, or ''."""
    for p in paths or []:
        if under(path, p["path"]):
            return p["name"]
    return ""


def call_class(method):
    return "read" if str(method or "").upper() in ("GET", "HEAD", "OPTIONS") else "write"


# ---- the node copies the descriptions (appctl) -------------------------------

def extract(pkg, apis, dest):
    """Copy the OpenAPI file of each entry of `apis` out of the unpacked
    package `pkg` into `dest/<name>.json` -> (published [name], dropped
    [{name, reason}]). A link is never followed, nor a path that leaves the
    package; a file that is no OpenAPI 3.x is said, not copied."""
    import os
    import stat
    published, dropped = [], []
    root = os.path.realpath(pkg)
    for a in apis or []:
        f = a.get("openapi") or ""
        if not f:
            continue
        p = os.path.join(pkg, *f.split("/"))
        try:
            if os.path.realpath(p) != os.path.join(root, *f.split("/")) \
                    or not stat.S_ISREG(os.lstat(p).st_mode):
                dropped.append({"name": a["name"], "reason": "not a plain file in the package"})
                continue
            with open(p, "rb") as fh:
                raw = fh.read(MAX_OPENAPI + 1)
        except OSError:
            dropped.append({"name": a["name"], "reason": f"{f} is not in the package"})
            continue
        why = openapi_error(raw)
        if why:
            dropped.append({"name": a["name"], "reason": f"{f}: {why}"})
            continue
        os.makedirs(dest, mode=0o755, exist_ok=True)
        out = os.path.join(dest, a["name"] + ".json")
        with open(out, "wb") as fh:
            fh.write(raw)
        os.chmod(out, 0o644)
        published.append(a["name"])
    return published, dropped
