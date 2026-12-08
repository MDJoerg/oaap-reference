"""Rights per instance, runtime 2.47 (manifest 0.28, RFC-0146 §12, D9).

Without containers:
  1. the manifest block `instance_rights` -- form, values, the kinds read;
  2. the record's grants in one shape, the instance's own event namespace;
  3. the record's `events`: the manifest's declaration plus the granted
     types, never a foreign namespace, never twice;
  4. `instance_rights_change`: every refusal (unknown instance, rehearsal,
     kind the manifest does not allow, unknown type, foreign namespace,
     missing title or reason), grant, again (nothing to change), revoke --
     with the store, keys and container replaced by recorders;
  5. the install keeps `granted` and never lets the manifest's binding
     sweep remove a marked binding (source checks).

What this file cannot check: the twin and the bus answering -- measured on
oaap-test (RFC-0146 §11.3).

Run: python3 test/test_instance_rights.py
"""
import contextlib
import inspect
import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-rights-")
sys.path.insert(0, PLATFORM)
import appctl as a                                             # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    if cond:
        print(f"  PASS  {label}")
    else:
        fails += 1
        print(f"  FAIL  {label} {detail}")


def dies(fn, *args, **kw):
    a.LAST_DIE = ""
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            fn(*args, **kw)
    except SystemExit:
        return a.LAST_DIE or "died"
    return ""


print("1. the manifest block")
ok("absent: no error", a.instance_rights_errors({}) == [])
ok("both true", a.instance_rights_of({"instance_rights": {"twin": True, "events": True}})
   == ["events", "twin"])
ok("false grants nothing", a.instance_rights_of({"instance_rights": {"twin": False}}) == [])
ok("unknown key refused", a.instance_rights_errors({"instance_rights": {"mcp": True}}) != [])
ok("non-bool refused", a.instance_rights_errors({"instance_rights": {"twin": "yes"}}) != [])
ok("a list refused", a.instance_rights_errors({"instance_rights": ["twin"]}) != [])
ok("invalid block grants nothing", a.instance_rights_of({"instance_rights": {"twin": 1}}) == [])
ok("manifest 0.28 is read", a.MANIFEST_MINOR >= 28)

print("2. grants and namespace")
g = a.granted_of({"granted": {"reads": ["StockArticle", 3], "publishes": [{"type": "x"}, "y"]}})
ok("one shape", set(g) == {"reads", "writes", "groups", "publishes", "subscribes"})
ok("junk dropped", g["reads"] == ["StockArticle"] and g["publishes"] == [{"type": "x"}])
ok("empty record", a.granted_of(None)["writes"] == [])
pfx = a.instance_event_prefix("node-red", "inv1-flows")
ok("prefix drops dashes", pfx == "app.nodered.inv1flows.", pfx)

print("3. the record's events")
own = pfx + "alarm.raised.v1"
granted = {"publishes": [{"type": own, "title": "Alarm", "audience": "tenant"},
                         {"type": "app.nodered.other.alarm.raised.v1", "title": "fremd"}],
           "subscribes": [{"type": "app.vorgaenge.case.statuschanged.v1", "why": "Status"}]}
e = a.events_with_grants(None, granted, "node-red", "inv1-flows")
ok("granted publish added", [p["type"] for p in e["publishes"]] == [own], e)
ok("schema is any object", e["publishes"][0]["schema"] == {"type": "object"})
ok("marked as granted", e["publishes"][0]["granted"] is True)
ok("subscribe added", e["subscribes"][0]["type"] == "app.vorgaenge.case.statuschanged.v1")
ok("nothing: None", a.events_with_grants(None, {}, "node-red", "inv1-flows") is None)
decl = {"publishes": [{"type": own, "title": "Manifest"}], "subscribes": [], "endpoint": "/e"}
e2 = a.events_with_grants(decl, granted, "node-red", "inv1-flows")
ok("the manifest's type wins", len(e2["publishes"]) == 1 and e2["publishes"][0]["title"] == "Manifest")
ok("endpoint kept", e2["endpoint"] == "/e")
ok("declared without grants unchanged",
   a.events_with_grants(decl, {}, "node-red", "inv1-flows")["publishes"] == decl["publishes"])

print("4. grant and revoke")
REG = {"instances": {
    "inv1-flows": {"app_id": "node-red", "tenant": "inv1", "instance_rights": ["events", "twin"]},
    "inv1-shop": {"app_id": "shop", "tenant": "inv1", "instance_rights": []},
    "inv1-flows-r": {"app_id": "node-red", "tenant": "inv1", "instance_rights": ["twin"],
                     "rehearsal": {"of": "inv1-flows"}}}}
applied, audits = [], []
a.load_registry = lambda: REG
a.is_rehearsal = lambda inst: bool((inst or {}).get("rehearsal"))
a.model_type_index = lambda: [{"key": "StockArticle"}, {"key": "StockNode"}]
a.instance_rights_apply = lambda name, reg=None, quiet=False: applied.append(name) or ["applied"]
a.resolve_tenant = lambda ref: "tid-" + str(ref)
a.audit_tenant = lambda *ar, **kw: audits.append((ar, kw))
ch = a.instance_rights_change
ok("unknown instance", "no instance" in dies(ch, "nope", "grant", "read", "StockArticle"))
ok("rehearsal refused", "rehearsal" in dies(ch, "inv1-flows-r", "grant", "read", "StockArticle"))
ok("kind not allowed", "does not let" in dies(ch, "inv1-shop", "grant", "read", "StockArticle"))
ok("unknown type", "no registered type" in dies(ch, "inv1-flows", "grant", "read", "Nope"))
ok("bad kind", "kind" in dies(ch, "inv1-flows", "grant", "own", "StockArticle"))
lines, changed = ch("inv1-flows", "grant", "read", "StockArticle")
ok("read granted", changed and REG["instances"]["inv1-flows"]["granted"]["reads"] == ["StockArticle"])
ok("applied once", applied == ["inv1-flows"])
ok("audited with tenant id", audits and audits[-1][0][:3] == ("instance.rights", "tid-inv1", "inv1-flows")
   and audits[-1][1]["detail"] == "grant read StockArticle", audits)
lines, changed = ch("inv1-flows", "grant", "read", "StockArticle")
ok("again: nothing to change", not changed and len(applied) == 1)
ok("foreign namespace", "own namespace" in dies(ch, "inv1-flows", "grant", "publish",
                                                "app.nodered.other.alarm.raised.v1", title="x"))
ok("another app's namespace", dies(ch, "inv1-flows", "grant", "publish",
                                   "app.shop.order.placed.v1", title="x") != "")
ok("publish without title", "title" in dies(ch, "inv1-flows", "grant", "publish", own))
ok("bad audience", "audience" in dies(ch, "inv1-flows", "grant", "publish", own, title="A",
                                      audience="listed"))
lines, changed = ch("inv1-flows", "grant", "publish", own, title="Alarm  ausgelöst")
ok("publish granted, title folded", changed and REG["instances"]["inv1-flows"]["granted"]["publishes"]
   == [{"type": own, "title": "Alarm ausgelöst", "audience": "tenant"}])
ok("subscribe without reason", "why" in dies(ch, "inv1-flows", "grant", "subscribe",
                                              "app.vorgaenge.case.statuschanged.v1"))
ok("unknown platform type", "platform type" in dies(ch, "inv1-flows", "grant", "subscribe",
                                                    "oaap.nothing.here.v1", why="x"))
lines, changed = ch("inv1-flows", "grant", "subscribe", "app.vorgaenge.case.statuschanged.v1",
                    why="Status der Vorgänge")
ok("subscribe granted", changed and len(REG["instances"]["inv1-flows"]["granted"]["subscribes"]) == 1)
lines, changed = ch("inv1-flows", "revoke", "read", "StockArticle")
ok("read revoked", changed and REG["instances"]["inv1-flows"]["granted"]["reads"] == [])
lines, changed = ch("inv1-flows", "revoke", "read", "StockArticle")
ok("revoke again: nothing", not changed)
ok("revoke needs no allowed kind", not dies(ch, "inv1-shop", "revoke", "read", "StockArticle"))
txt = "\n".join(a.rights_lines("inv1-flows", REG["instances"]["inv1-flows"]))
ok("show names the namespace and grants", pfx in txt and own in txt and "subscribe" in txt, txt)
REG["instances"]["inv1-shop"]["granted"] = {"reads": ["StockNode"]}
txt = "\n".join(a.rights_lines("inv1-shop", REG["instances"]["inv1-shop"]))
ok("not applied is said", "(not applied)" in txt, txt)

print("5. install and the binding sweep (source)")
src = inspect.getsource(a.model_bind_declarations)
ok("the sweep spares marked bindings", "INSTANCE_RIGHT_MARK" in src)
inst_src = inspect.getsource(a._install_from_dir)
ok("install keeps granted", 'reg["instances"][name]["granted"] = granted_of(inst)' in inst_src)
ok("install binds the grants", "instance_rights_bind(name, twin_tenant" in inst_src)
ok("install merges granted events", "events_with_grants(" in inst_src)
ok("platform key also for granted twin types", "contributes or consumes or twin_granted" in inst_src)
bind_src = inspect.getsource(a.instance_rights_bind)
ok("bind deletes only marked rows", "declared_as = {_sql_lit(INSTANCE_RIGHT_MARK)}" in bind_src)
ok("a write is a contribution as owner", "'owner' if direction == 'contributes'" in bind_src)

ok("the write binding carries the granted group (D11)", "group_key = EXCLUDED.group_key" in bind_src
   and "groups.get(key" in bind_src)

print("6. a write grant with its group (D11)")
a.model_show = lambda k: {"StockArticle.core": {"kind": "group_types",
                                                "definition": {"on": "StockArticle"}},
                          "node.core": {"kind": "group_types", "definition": {"on": "StockNode"}},
                          "StockNode": {"kind": "object_types", "definition": {}}}.get(k)
F = REG["instances"]["inv1-flows"]
ok("group only with write", "only with write" in dies(ch, "inv1-flows", "grant", "read", "StockArticle",
                                                       group="StockArticle.core"))
ok("unknown group", "no registered group type" in dies(ch, "inv1-flows", "grant", "write",
                                                       "StockArticle", group="nope.g"))
ok("an object type is no group", "no registered group type" in dies(ch, "inv1-flows", "grant", "write",
                                                                    "StockArticle", group="StockNode"))
ok("a group on another type", "attaches to 'StockNode'" in dies(ch, "inv1-flows", "grant", "write",
                                                                "StockArticle", group="node.core"))
lines, changed = ch("inv1-flows", "grant", "write", "StockArticle", group="StockArticle.core")
ok("write with group granted", changed and F["granted"]["writes"] == ["StockArticle"]
   and F["granted"]["groups"] == {"StockArticle": "StockArticle.core"}, F["granted"])
ok("audited with the group", audits[-1][1]["detail"] == "grant write StockArticle group StockArticle.core")
ok("shown with the group", "group StockArticle.core" in " | ".join(a.rights_lines("inv1-flows", F)))
lines, changed = ch("inv1-flows", "grant", "write", "StockArticle", group="StockArticle.core")
ok("again: nothing", not changed)
lines, changed = ch("inv1-flows", "revoke", "write", "StockArticle", group="StockArticle.core")
ok("revoke only the group", changed and F["granted"]["writes"] == ["StockArticle"]
   and F["granted"]["groups"] == {}, F["granted"])
ch("inv1-flows", "grant", "write", "StockArticle", group="StockArticle.core")
lines, changed = ch("inv1-flows", "revoke", "write", "StockArticle")
ok("revoke the write takes the group along", changed and F["granted"]["writes"] == []
   and F["granted"]["groups"] == {}, F["granted"])
ok("a group of a type no longer written is dropped",
   a.granted_of({"granted": {"writes": [], "groups": {"X": "X.g"}}})["groups"] == {})

print("7. the twin writes a granted group, and only that one")
sys.path.insert(0, os.path.join(PLATFORM, "services", "twin"))
sys.path.insert(0, os.path.join(PLATFORM, "services"))
try:
    import twin_sync as tsy
except ImportError as e:            # psycopg missing outside the runner
    tsy = None
    print(f"  SKIP  twin_sync not importable here ({e})")
if tsy:
    ok("the same mark as appctl", tsy.INSTANCE_RIGHT_MARK == a.INSTANCE_RIGHT_MARK)

    class Cur:
        def __enter__(self): return self
        def __exit__(self, *x): return False
        def execute(self, *x): pass
        def fetchone(self): return None          # nothing activated for the tenant

    class Conn:
        def cursor(self): return Cur()

    tsy._type_row = lambda conn, k: ({"kind": "group_types", "origin": "app:sortiment"},
                                     {"on": "StockArticle"})
    granted_b = [{"type_key": "StockArticle", "direction": "contributes", "role": "owner",
                  "group_key": "sortiment.article", "declared_as": a.INSTANCE_RIGHT_MARK}]
    manifest_b = [dict(granted_b[0], declared_as="Artikel")]
    d = tsy.Door(Conn(), "t1", "inv1-flows", "app:inv1-flows", granted_b)
    ok("granted group accepted though not active", d._group_type("sortiment.article", "StockArticle")
       == {"on": "StockArticle"})
    try:
        d._group_type("sortiment.other", "StockArticle")
        ok("another group refused", False)
    except Exception as e:
        ok("another group refused", "not active" in str(e), e)
    d2 = tsy.Door(Conn(), "t1", "inv1-x", "app:inv1-x", manifest_b)
    try:
        d2._group_type("sortiment.article", "StockArticle")
        ok("a manifest's group_key opens nothing", False)
    except Exception as e:
        ok("a manifest's group_key opens nothing", "not active" in str(e), e)

    tsy._type_row = lambda conn, k: ({"kind": "group_types", "origin": "app:node-red"},
                                     {"on": "StockArticle"})
    class Cur2(Cur):
        n = 0
        def fetchone(self):          # the group: not active; its object type: active
            Cur2.n += 1
            return None if Cur2.n % 2 else {"?column?": 1}

    class Conn2:
        def cursor(self): return Cur2()

    d3 = tsy.Door(Conn2(), "t1", "inv1-flows", "app:node-red:inv1-flows", [])
    ok("D12: the package's own group type under the instance's origin",
       d3._group_type("nodered.own", "StockArticle") == {"on": "StockArticle"})
    Cur2.n = 0
    d4 = tsy.Door(Conn2(), "t1", "x", "app:node-redx", [])
    try:
        d4._group_type("nodered.own", "StockArticle")
        ok("D12: a look-alike origin owns nothing", False)
    except Exception as e:
        ok("D12: a look-alike origin owns nothing", "not active" in str(e), e)

print("8. the origin per instance (D12)")
import ast as _ast
TWIN_APP = os.path.join(PLATFORM, "services", "twin", "app.py")
_tree = _ast.parse(open(TWIN_APP, encoding="utf-8").read())
_ns = {}
for _n in _tree.body:
    if isinstance(_n, _ast.FunctionDef) and _n.name == "instance_origin":
        exec(compile(_ast.Module([_n], []), TWIN_APP, "exec"), _ns)
io_ = _ns["instance_origin"]
ok("a package with twin rights per instance: app:<id>:<instance>",
   io_("inv1-flows", {"app_id": "node-red", "instance_rights": ["events", "twin"]})
   == "app:node-red:inv1-flows")
ok("events only: unchanged", io_("x", {"app_id": "node-red", "instance_rights": ["events"]}) == "app:node-red")
ok("every other app: app:<id>", io_("inv1-sortiment", {"app_id": "sortiment"}) == "app:sortiment")
ok("resolve_instance uses it", "instance_origin(name, inst)" in open(TWIN_APP, encoding="utf-8").read())
sys.path.insert(0, os.path.join(PLATFORM, "services", "portal"))
import twin_view as _tv
ok("the portal names the instance", _tv.origin_label("app:node-red:inv1-flows") == "App node-red (inv1-flows)",
   _tv.origin_label("app:node-red:inv1-flows"))
ok("... and an app as before", _tv.origin_label("app:sortiment") == "App sortiment")

print()
print("ALL PASS" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
