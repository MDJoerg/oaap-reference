#!/usr/bin/env python3
"""Short-link counts over time, RFC-0144 stage 2 (reference 0.1.412).

  1. the folding (services/shortlinks_stats.py): which days are missing, a
     day's entry keeps counts only, the campaign tree rolls up, the series
     and their numbers (first, best, 7 against 7), old days become weeks,
     the week's part of the report (top links, campaigns by channel, quiet);
  2. the report: the section *Kampagnen* and the line in the summary;
  3. the node: the daily pull (backfill, resume, a failing day, no service,
     0600), the minute's timing and retry, the view's history, the report;
  4. the portal: the chart, the columns, the campaigns of an instance only
     from its own links, the tenant page.

What this file cannot check: a real provider -- measured on oaap-test.

Run: python3 test/test_shortlinks_stats.py
"""
import calendar
import json
import os
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-slstats-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
import appctl as a                                             # noqa: E402
import report                                                  # noqa: E402
import shortlinks_stats as ss                                  # noqa: E402

a.reload_gateway = lambda: None
a.refresh_cases_sites = lambda: False
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


print("=== 1. das Falten ===")
ok("erster Lauf: 14 Tage zurueck bis gestern",
   ss.days_to_pull("", "2026-11-27", 14) == ss.days_back("2026-11-27", 14)
   and ss.days_to_pull("", "2026-11-27", 14)[0] == "2026-11-14")
ok("danach nur, was fehlt", ss.days_to_pull("2026-11-25", "2026-11-27", 14) == ["2026-11-26", "2026-11-27"])
ok("nichts fehlt: leer", ss.days_to_pull("2026-11-27", "2026-11-27", 14) == [])
ok("nie mehr als 90 Tage zurueck", len(ss.days_to_pull("", "2026-11-27", 400)) == ss.DAYS)
ok("lange Pause: hoechstens das Nachholfenster",
   ss.days_to_pull("2026-01-01", "2026-11-27", 14)[0] == "2026-11-14")

e = ss.day_entry([{"id": "L1", "calls": 4, "visitors": 3, "campaign": "plakate", "channel": "print",
                   "owner": "web", "by_referer": {f"h{i}.example": i for i in range(12)},
                   "by_class": {"mobile": 3, "desktop": 1}, "ip": "203.0.113.9",
                   "user_agent": "Mozilla", "visitor": "abc"}], "T")
x = e["links"]["L1"]
ok("ein Tag: Aufrufe, Besucher, Kampagne, Kanal, Besitzer",
   (x["c"], x["v"], x["k"], x["ch"], x["o"]) == (4, 3, "plakate", "print", "web"), x)
ok("... nur Zahlen: keine Adresse, kein User-Agent, keine Tagesmarke",
   set(x) == {"c", "v", "k", "ch", "o", "ref", "dev"} and "203.0.113.9" not in json.dumps(e), x)
ok("... hoechstens 8 Herkunftsorte, die groessten", len(x["ref"]) == ss.MAX_KEYS and "h11.example" in x["ref"]
   and "h0.example" not in x["ref"])

CAMPS = [{"key": "fest", "title": "Sommerfest", "key_path": ["fest"], "depth": 1},
         {"key": "plakate", "title": "Plakate", "key_path": ["fest", "plakate"], "depth": 2},
         {"key": "innen", "title": "Innenstadt", "key_path": ["fest", "plakate", "innen"], "depth": 3},
         {"key": "alt", "title": "Alte Aktion", "key_path": ["alt"], "depth": 1, "archived": True},
         {"key": "rad", "title": "Radtour", "key_path": ["rad"], "depth": 1}]
tree = ss.tree_of(CAMPS)
ok("der Baum: Eltern aus key_path", tree["innen"]["parent"] == "plakate" and tree["fest"]["parent"] == ""
   and tree["alt"]["archived"])
ok("hochrollen: eine Unterkampagne zaehlt in jeder Ebene darueber",
   ss.rollup({"innen": 3, "plakate": 2, "fest": 1}, tree) == {"innen": 3, "plakate": 5, "fest": 6})
ok("... ein unbekannter Schluessel zaehlt nur fuer sich", ss.rollup({"weg": 2}, tree) == {"weg": 2})
loop = {"x": {"parent": "y"}, "y": {"parent": "x"}}
ok("... eine Schleife endet", ss.ancestors("x", loop) == ["x", "y"])

# 20 days: L1 (web, innen, print) daily 2, a peak of 9 on the 20th; L2 (shop, rad, social) 1 in the last week
st = ss.empty("t")
st["tree"] = tree
st["meta"] = {"L1": {"key": "k1", "title": "Flyer", "owner": "web"},
              "L2": {"key": "k2", "title": "Insta", "owner": "shop"}}
last = "2026-11-27"
for i, d in enumerate(ss.days_back(last, 20)):
    links = [{"id": "L1", "calls": 9 if d == "2026-11-20" else 2, "visitors": 1, "campaign": "innen",
              "channel": "print", "owner": "web"}]
    if i >= 13:
        links.append({"id": "L2", "calls": 1, "visitors": 1, "campaign": "rad", "channel": "social",
                      "owner": "shop"})
    st["days"][d] = ss.day_entry(links)
sm = ss.summarize(st, last)
L1 = sm["links"]["L1"]
ok("Reihe je Link: 90 Tage gezaehlt, 30 im Verlauf", len(L1["series"]) == ss.SERIES and L1["total"] == 2 * 19 + 9)
ok("... die letzten 7 gegen die 7 davor", (L1["last7"], L1["prev7"]) == (14, 2 * 6 + 9), (L1["last7"], L1["prev7"]))
ok("... bester Tag und erster Tag", L1["best"] == ["2026-11-20", 9] and L1["first"] == ss.days_back(last, 20)[0])
camps = {c["key"]: c for c in sm["campaigns"]}
ok("Kampagnen hochgerollt: Sommerfest = Plakate = Innenstadt", camps["fest"]["total"] == camps["innen"]["total"]
   == L1["total"] and camps["rad"]["total"] == 7)
ok("... in Baumordnung, mit Ebene", [c["key"] for c in sm["campaigns"]] == ["rad", "fest", "plakate", "innen"]
   and camps["innen"]["depth"] == 3, [c["key"] for c in sm["campaigns"]])
ok("je Instanz nur die eigenen Links", set(c["key"] for c in sm["owners"]["web"]) == {"fest", "plakate", "innen"}
   and [c["key"] for c in sm["owners"]["shop"]] == ["rad"])

wk = ss.days_back(last, 7)
part = ss.week_part(st, wk, [ss.day_add(d, -7) for d in wk])
ok("Woche: Aufrufe und Vorwoche", part["calls"] == 14 + 7 and part["prev_calls"] == 2 * 6 + 9, part)
ok("... die Spitzenlinks mit Titel und Instanz",
   part["top"][0]["title"] == "Flyer" and part["top"][0]["owner"] == "web" and part["top"][0]["campaign"] == "Innenstadt")
pc = {c["key"]: c for c in part["campaigns"]}
ok("... Kampagnen nach Kanal, hochgerollt", pc["fest"]["by_channel"] == {"print": 14} and pc["fest"]["prev"] == 21 and pc["rad"]["by_channel"] == {"social": 7})
ok("... keine Tage: kein Abschnitt", ss.week_part(st, ss.days_back("2025-01-07", 7), []) is None)
# quiet: rad had 7 the week before, nothing now
st2 = json.loads(json.dumps(st))
for d in wk:
    st2["days"][d]["links"].pop("L2", None)
wk_next = wk
prev = [ss.day_add(d, -7) for d in wk]
for d in prev:
    st2["days"].setdefault(d, {"links": {}})["links"]["L2"] = {"c": 1, "v": 1, "k": "rad", "ch": "social", "o": "shop"}
part2 = ss.week_part(st2, wk_next, prev)
ok("ruhig geworden: Radtour (Vorwoche 7, jetzt 0)", part2["quiet"] == ["Radtour"], part2["quiet"])
st3 = json.loads(json.dumps(st2))
st3["tree"]["rad"]["archived"] = True
ok("... eine archivierte Kampagne ist nicht ruhig, sondern fertig",
   ss.week_part(st3, wk_next, prev)["quiet"] == [])

big = ss.empty("t")
big["tree"] = tree
for d in ss.days_back(last, 120):
    big["days"][d] = ss.day_entry([{"id": "L1", "calls": 1, "campaign": "innen"}])
ss.trim(big, last)
ok("aelter als 90 Tage: in Wochen", len(big["days"]) == 90 and sum(w["links"]["L1"] for w in big["weeks"].values()) == 30)
ok("... Wochen kennen die hochgerollten Kampagnen",
   all(w["campaigns"].get("fest") == w["links"]["L1"] for w in big["weeks"].values()))
for n in range(60):
    big["weeks"][f"2020-W{n:02d}"] = {"links": {}, "campaigns": {}}
ss.trim(big, last)
ok("... hoechstens ein Jahr Wochen", len(big["weeks"]) == ss.WEEKS)

print("\n=== 2. der Wochenbericht ===")
md = report.build([], wk, "Wochenbericht T", scope_is_node=False, links=part)
ok("Abschnitt Kampagnen mit Spitzenlinks und Kanaelen",
   "## Kampagnen" in md and "| Flyer | web | Druck | Innenstadt |" in md and "Soziale Medien" in md, md)
ok("... Unterkampagnen eingerueckt", "    Innenstadt" in md)
ok("... eine Zeile oben", "Kurzlinks: 21 Aufrufe (Vorwoche 21)" in md)
md2 = report.build([], wk, "T", scope_is_node=False, links=part2)
ok("... ruhig geworden steht oben und unten", md2.count("Radtour") >= 2 and "ruhig geworden: Radtour" in md2)
ok("ohne Kurzlinkdienst: kein Abschnitt", "Kampagnen" not in report.build([], wk, "T", scope_is_node=False))

print("\n=== 3. der Knoten ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
tid = a.ensure_default_tenant()
reg = a.load_registry()
reg["instances"].update({
    "go": {"app_id": "wegweiser", "name": "go", "tenant": tid, "channel": "production", "version": "0.8.1",
           "container": "oaap-app-go", "svc_port": 8000, "provides": ["shortlinks"]},
    "web": {"app_id": "web", "name": "web", "tenant": tid, "channel": "production", "version": "1",
            "container": "oaap-app-web", "svc_port": 8000}})
a.save_registry(reg)
tenants = a.load_tenants()
tenants[tid]["shortlinks"] = {"instance": "go", "since": "2026-11-28T00:00:00Z", "by": "root"}
a.save_tenants(tenants)

CALLS = []
FAIL_DAY = {"d": ""}


def fake_http(key, prov, method, path, body=None, source="", timeout=8):
    CALLS.append((method, path))
    if path == "about":
        return 200, {"contract": a.SHORTLINKS_CONTRACT, "area": "k", "hosts": ["https://go.example"]}
    if path == "campaigns":
        return 200, {"campaigns": CAMPS}
    if path == "links":
        return 200, {"links": [{"id": "L1", "key": "k1", "url": "https://go.example/k/k1", "title": "Flyer",
                                "owner": "web", "channel": "print", "campaign": {"key": "innen", "title": "Innenstadt"},
                                "target_url": "https://web.example"}]}
    if path.startswith("stats?day="):
        day = path.split("=", 1)[1]
        if day == FAIL_DAY["d"]:
            return 502, None
        return 200, {"day": day, "links": [{"id": "L1", "calls": 2, "visitors": 1, "campaign": "innen",
                                            "channel": "print", "owner": "web"}]}
    return 404, None


a.shortlinks_http = fake_http
NOW = calendar.timegm(time.strptime("2026-11-28 06:00", "%Y-%m-%d %H:%M"))
days, msg = a.shortlinks_pull(tid, NOW)
ok("erster Abruf: 14 Tage bis gestern (UTC)", len(days) == 14 and days[-1] == "2026-11-27" and not msg, (days, msg))
ok("... ein Ruf je Tag, dazu Baum und Links", sum(1 for c in CALLS if c[1].startswith("stats")) == 14
   and ("GET", "campaigns") in CALLS and ("GET", "links") in CALLS)
path = a.shortlinks_store_path(tid)
ok("... gespeichert 0600", os.path.isfile(path) and stat.S_IMODE(os.stat(path).st_mode) & 0o077 == 0
   if os.name != "nt" else os.path.isfile(path))
stv = a.shortlinks_store_read(tid)
ok("... Zusammenfassung bis gestern", stv["summary"]["through"] == "2026-11-27"
   and stv["summary"]["links"]["L1"]["last7"] == 14 and stv["meta"]["L1"]["title"] == "Flyer")
CALLS.clear()
days, msg = a.shortlinks_pull(tid, NOW)
ok("zweiter Abruf am selben Tag: nichts", days == [] and not any(c[1].startswith("stats") for c in CALLS))
FAIL_DAY["d"] = "2026-11-29"
days, msg = a.shortlinks_pull(tid, NOW + 2 * 86400)
ok("ein Tag antwortet nicht: bis davor gespeichert, die Lücke bleibt offen",
   days == ["2026-11-28"] and a.shortlinks_store_read(tid)["pulled_through"] == "2026-11-28"
   and "stats 2026-11-29" in a.shortlinks_store_read(tid)["error"], (days, msg))
FAIL_DAY["d"] = ""
days, msg = a.shortlinks_pull(tid, NOW + 2 * 86400)
ok("... der naechste Versuch holt sie nach", days == ["2026-11-29"])

ran = []
real_pull = a.shortlinks_pull
a.shortlinks_pull = lambda t, now=None, force=False: (ran.append(t) or (["x"], ""))
real_view = a.shortlinks_view_write
a.shortlinks_view_write = lambda reg=None, only="": True
ok("Minute vor 00:20 UTC: nichts", a.shortlinks_pull_minute(NOW + 3 * 86400 - 6 * 3600 + 600) == {} and not ran)
st_now = a.shortlinks_store_read(tid)
st_now["tried_at"] = ""
a.shortlinks_store_write(tid, st_now)
a.shortlinks_pull_minute(NOW + 3 * 86400)
ok("... danach einmal, wenn gestern fehlt", ran == [tid])
st_now = a.shortlinks_store_read(tid)
st_now["tried_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW + 3 * 86400 - 60))
a.shortlinks_store_write(tid, st_now)
ran.clear()
a.shortlinks_pull_minute(NOW + 3 * 86400)
ok("... ein gescheiterter Versuch erst nach 30 Minuten wieder", ran == [])
a.shortlinks_pull_minute(NOW + 3 * 86400 + a.SHORTLINKS_RETRY)
ok("... dann wieder", ran == [tid])
st_now["pulled_through"] = "2026-11-30"
a.shortlinks_store_write(tid, st_now)
ran.clear()
a.shortlinks_pull_minute(NOW + 3 * 86400 + a.SHORTLINKS_RETRY)
ok("... gestern schon da: nichts", ran == [])
a.shortlinks_pull = real_pull
a.shortlinks_view_write = real_view

tenants = a.load_tenants()
tenants["t-none"] = {"label": "ohne", "slug": "ohne"}
a.save_tenants(tenants)
ok("ohne Dienst: abgewiesen, kein Speicher", a.shortlinks_pull("t-none", NOW)[1]
   and not os.path.isfile(a.shortlinks_store_path("t-none")))
ok("... kein Abschnitt im Bericht", a.shortlinks_week_part("t-none", ss.days_back("2026-11-27", 7)) is None)


ok("die Ansicht: je Link sein Verlauf, die Kampagnen, je Instanz die eigenen",
   a.shortlinks_view_write() and True)
view = json.load(open(a.SHORTLINKS_VIEW, encoding="utf-8"))["tenants"][tid]
ok("... Link L1 mit 7 Tagen und Reihe", (view["links"][0].get("history") or {}).get("last7") == 14
   and len(view["links"][0]["history"]["series"]) == ss.SERIES, view["links"][0].get("history"))
ok("... Kampagnen und je Besitzer", [c["key"] for c in view["campaigns"]] == ["fest", "plakate", "innen"]
   and set(view["campaigns_by_owner"]) == {"web"} and view["history_through"] == "2026-11-29",
   (view.get("campaigns"), view.get("history_through")))

week, rpath = a.report_write(tid, "2026-11-25")
md = open(rpath, encoding="utf-8").read()
ok("der Wochenbericht des Mandanten traegt die Kampagnen", "## Kampagnen" in md and "Innenstadt" in md
   and "| Flyer | web | Druck |" in md, md[-1500:])

print("\n=== 4. das Portal ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
import app as portal                                           # noqa: E402
import bindings                                                # noqa: E402
from jinja2 import Environment, StrictUndefined                # noqa: E402

sp = str(portal._sparkline([0, 1, 4, 2]))
ok("der Verlauf: SVG ohne Skript, hoechster Balken voll, leere Tage blass",
   sp.startswith("<svg") and "<script" not in sp and 'height="24.0"' in sp and 'opacity=".25"' in sp
   and "höchstens 4" in sp, sp)
ok("... keine Zahlen: nichts", str(portal._sparkline([])) == "")
portal.SHORTLINKS_VIEW_FILE = a.SHORTLINKS_VIEW
portal.load_instances = lambda: a.load_registry()["instances"]
portal.load_tenants = a.load_tenants
portal.resolve_tenant = lambda ref: ref or ""
tab = portal._shortlinks_tab("web", a.load_registry()["instances"]["web"])
ok("der Reiter: Link mit Verlauf, Kampagnen der Instanz, Stand",
   tab["links"][0]["h"]["last7"] == 14 and [c["title"] for c in tab["campaigns"]] == ["Sommerfest", "Plakate", "Innenstadt"]
   and tab["through"] == "29.11.", tab.get("through"))
ok("... eine Instanz ohne eigene Links: keine Kampagnen",
   portal._shortlinks_tab("go", a.load_registry()["instances"]["go"])["campaigns"] == [])
env = Environment(undefined=StrictUndefined, autoescape=True)
html = env.from_string(portal.SHORTLINKS_PANEL).render(
    i={"key": "web", "address_url": "https://web.example", "sl": tab}, may=bindings.ACTIONS["observer"])
ok("... gerendert: 7 Tage, Vorwoche, Verlauf, Kampagnen eingerueckt",
   "7&nbsp;Tage" in html and "Vorwoche&nbsp;" in html and '<svg class="spark"' in html
   and "Kampagnen dieser Instanz" in html and "&nbsp;&nbsp;&nbsp;&nbsp;Innenstadt" in html
   and "bis 29.11." in html, html[-2500:])
ok("... ohne Verlauf: ein Strich, kein Fehler",
   "–" in env.from_string(portal.SHORTLINKS_PANEL).render(
       i={"key": "web", "address_url": "", "sl": dict(tab, links=[dict(tab["links"][0], h=None)],
                                                       campaigns=[], through="")},
       may=bindings.ACTIONS["observer"]))
portal.require_user_admin = lambda: None
portal.caller_scope = lambda: ("tenant_admin", tid)
portal.caller_roles = lambda: {"tenant_admin"}
body = portal.app.test_client().get("/tenant/shortlinks").get_data(as_text=True)
ok("Mandantenseite: alle Kampagnen mit bestem Tag und Verlauf",
   ">Kampagnen</h2>" in body and "Sommerfest" in body and '<svg class="spark"' in body
   and "(Vorwoche" in body, [k for k in (">Kampagnen</h2>", "Sommerfest", "spark", "(Vorwoche") if k not in body])

print(f"\n{'OK' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
