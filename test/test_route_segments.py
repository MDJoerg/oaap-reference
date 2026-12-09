#!/usr/bin/env python3
"""Routes match by whole path segments (oaap.core.gateway 0.2.33, RFC-0148 F1).

A declared route `/x` covers `/x` and everything below `/x/`, never `/xyz`.
The gateway used the bare Caddy prefix `/x*`, which also caught `/xyz`:

    Matcher    every route but / gets a named matcher: path /x* plus
               not path_regexp ^/x[^/] -- the single path keeps Caddy's
               order of the handle blocks as it was
    Slash      a route declared as /x/ has its boundary, no `not`
    Escaped    a dot or a hyphen in the path is escaped in the regexp
    Preflight  the CORS preflight of a role-gated route has the same bound
    Names      readable, unique in the site, a clash gets the index
    One rule   what the regexp lets through is what app_apis.under says
    Public     a public route /public no longer opens /public-anything

Aufruf: python3 test/test_route_segments.py
"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-route-segments-test-")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))

import appctl as m                                            # noqa: E402
import app_apis                                               # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:600]}")


def block(text, start):
    """From `start` to the first line that closes at one tab."""
    i = text.find(start)
    if i < 0:
        return ""
    j = text.find("\n\t}\n", i)
    return text[i:j + 4] if j >= 0 else text[i:]


ROUTES = [{"path": "/public", "roles": ["public"]},
          {"path": "/oaap", "roles": ["admin"]},
          {"path": "/oaap/mcp", "roles": ["public"]},
          {"path": "/feed/v1.json", "roles": ["public"]},
          {"path": "/connect/", "roles": ["user"]},
          {"path": "/", "roles": ["user"]}]
site = "\n".join(m.site_body(ROUTES, "oaap-app-x", 8080, scope="x")) + "\n"

print("Matcher")
pub = block(site, "\t@route_public {")
ok("/public: path /public* und not path_regexp ^/public[^/]",
   "\t\tpath /public*\n" in pub and "\t\tnot path_regexp ^/public[^/]\n" in pub, pub)
ok("/public: handle über den Namen", "\thandle @route_public {" in site)
ok("kein nacktes handle /public* mehr", "handle /public*" not in site and "handle /oaap*" not in site)
ok("/ ohne Matcher, als letzter", site.rstrip().endswith("}") and "\thandle {" in site
   and site.rfind("\thandle {") > site.rfind("\thandle @route_"))
ok("der längere Pfad steht vor dem kürzeren (/oaap/mcp vor /oaap)",
   0 <= site.find("\thandle @route_oaap_mcp {") < site.find("\thandle @route_oaap {"))

print("\nSlash, Escape")
con = block(site, "\t@route_connect {")
ok("/connect/ hat seine Grenze schon: kein not", "path /connect/*" in con and "not " not in con, con)
feed = block(site, "\t@route_feed_v1_json {")
ok("/feed/v1.json: Punkt im Regexp maskiert",
   "not path_regexp ^/feed/v1\\.json[^/]" in feed, feed)

print("\nPreflight")
pre = [b for b in re.findall(r"\t@preflight\d+ \{\n(?:\t\t.*\n)*\t\}", site) if "path /oaap*" in b]
ok("Preflight von /oaap trägt dieselbe Grenze",
   len(pre) == 1 and "not path_regexp ^/oaap[^/]" in pre[0], pre)

print("\nNamen")
taken = set()
a = m.route_matcher_name("/a-b", taken, 1)
b = m.route_matcher_name("/a_b", taken, 2)
ok("Kollision bekommt den Index", a == "route_a_b" and b == "route_a_b_2", (a, b))

print("\nEine Regel")
rx = re.compile(r"^" + re.escape("/oaap") + r"[^/]")


def gateway_covers(path, prefix):
    return path.startswith(prefix) and not (not prefix.endswith("/") and re.match(
        "^" + re.escape(prefix) + "[^/]", path))


cases = ["/oaap", "/oaap/", "/oaap/x", "/oaapx", "/oaap-store", "/oaa", "/oaap.json"]
same = [(c, gateway_covers(c, "/oaap"), app_apis.under(c, "/oaap")) for c in cases]
ok("Gateway und app_apis.under sagen dasselbe", all(g == u for _, g, u in same), same)
ok("/oaap-store gehört nicht zu /oaap", not gateway_covers("/oaap-store", "/oaap"))

print("\nÖffentlich")
ok("/public-anything fällt nicht unter die öffentliche Route",
   not gateway_covers("/public-anything", "/public"))

print(f"\n{'ALLE BESTANDEN' if not fails else f'FAILED ({fails} Fehler)'}")
sys.exit(1 if fails else 0)
