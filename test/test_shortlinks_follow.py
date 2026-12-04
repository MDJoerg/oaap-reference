#!/usr/bin/env python3
"""The follow-through of a campaign, RFC-0144 stage 2 rest (reference 0.1.425).

  1. the page statistics read exactly `utm_campaign` (a campaign key) and
     keep it per day as a count: arrivals per campaign; a visit that BEGAN
     with such a view and had more than one page counts as stayed; a 404, an
     automaton, an asset, a foreign value -- nothing; the token beside it is
     never kept; read() sums them;
  2. the store: arrivals per day, rolled up the campaign tree, 7 and 90
     days on the tenant's campaigns, never in an owner instance's rows; old
     days into weeks; the week's part and the report (columns, a line);
  3. the node: the tenant's names for the provider (own instances, aliases,
     automatic names; not another tenant's, not a rehearsal), told only on
     a change, a provider before contract 0.2 is left alone; the daily pull
     collects the day's arrivals from every instance's page statistics;
  4. the portal: the tenant page's columns, the instance's statistics tab.

What this file cannot check: a real browser following a real short link --
measured on oaap-test.

Run: python3 test/test_shortlinks_follow.py
"""
import calendar
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-slfollow-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
import appctl as a                                             # noqa: E402
import report                                                  # noqa: E402
import shortlinks_stats as sls                                 # noqa: E402
import site_stats as ss                                        # noqa: E402

a.reload_gateway = lambda: None
a.refresh_cases_sites = lambda: False
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


NOW = calendar.timegm(time.strptime("2026-12-04 12:00", "%Y-%m-%d %H:%M"))
DAY = "2026-12-04"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"
FF = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
BOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def line(uri="/", status=200, ua=IPHONE, ctype="text/html; charset=utf-8", ts=NOW, ip="203.0.113.7",
         host="web.example.org"):
    return json.dumps({"ts": ts, "request": {"remote_ip": ip, "client_ip": ip, "method": "GET",
                                             "host": host, "uri": uri, "headers": {"User-Agent": [ua]}},
                       "status": status, "resp_headers": {"Content-Type": [ctype]} if ctype else {}})


print("=== 1. die Seitenstatistik ===")
ok("utm_campaign: ein Kampagnen-Kurzname", ss.campaign_of("/fest?utm_campaign=sommer-2027&utm_source=print")
   == "sommer-2027")
ok("... Reihenfolge egal, anderes daneben egal", ss.campaign_of("/?x=1&utm_source=web&utm_campaign=a1") == "a1")
ok("... Großbuchstaben, Zeichen, zu lang, leer: nicht unser",
   [ss.campaign_of(u) for u in ("/?utm_campaign=Sommer", "/?utm_campaign=a%20b", "/?utm_campaign=<x>",
                                "/?utm_campaign=" + "a" * 65, "/?utm_campaign=", "/?utm_campaign=-a")]
   == [""] * 6)
ok("... ohne Suchteil oder ohne den Schlüssel: nichts", ss.campaign_of("/fest") == ""
   and ss.campaign_of("/?utm_source=print") == "" and ss.campaign_of(None) == "")
HM = {"web.example.org": "web"}
LINES = [line("/fest?utm_campaign=plakate&utm_source=print&token=geheim", ip="198.51.100.1"),
         line("/fest?utm_campaign=plakate&utm_source=print", ip="198.51.100.2"),
         line("/fest?utm_campaign=social", ip="198.51.100.3", ua=FF),
         line("/weg?utm_campaign=plakate", status=404),
         line("/fest?utm_campaign=plakate", ua=BOT),
         line("/bild.png?utm_campaign=plakate", ctype="image/png"),
         line("/fest?utm_campaign=Fremd")]
stats = {}
st_run = {"salt": "s", "visits": {}}
vis = ss.Visits(st_run)
ss.fold(stats, LINES, HM, NOW, visit=vis.see)
d = stats["web"]["days"][DAY]
ok("Ankünfte je Kampagne: zwei Plakate, eine Social-Kampagne", d.get("arr") == {"plakate": 2, "social": 1},
   d.get("arr"))
ok("... ein 404, ein Automat, ein Bild, ein fremder Wert zählen nicht",
   sum((d.get("arr") or {}).values()) == 3 and d["views"] == 4)
ok("... der Token daneben steht nirgends", "geheim" not in json.dumps(stats) and "token" not in json.dumps(stats))
# the first visitor reads a second page (no utm), the others leave
ss.fold(stats, [line("/programm", ip="198.51.100.1", ts=NOW + 60)], HM, NOW + 60, visit=vis.see)
ended = vis.expire(NOW + 60 + ss.VISIT_IDLE + 1)
ok("ein Besuch merkt die Kampagne, mit der er begann",
   sorted((e[3], e[4]) for e in ended) == [(1, ""), (1, "plakate"), (1, "social"), (2, "plakate")], ended)
ss.close_visits(stats, ended)
d = stats["web"]["days"][DAY]
ok("... geblieben (mehr als eine Seite): einer aus Plakate", d.get("arrm") == {"plakate": 1}, d.get("arrm"))
ok("... die alten Besuchs-Tupel ohne Kampagne gehen weiter",
   ss.close_visits(stats, [("web", NOW, NOW + 10, 3)]) == {"web"})
ok("... ein offener Besuch von früher (drei Felder) endet ohne Kampagne",
   ss.Visits({"salt": "s", "visits": {"web": {"x": [NOW, NOW, 2]}}}).expire(NOW + 99999)[0][4] == "")
ok("ein Tag als Ankünfte: [aufgerufen, geblieben]", ss.arrivals_of_day(stats["web"], DAY)
   == {"plakate": [2, 1], "social": [1, 0]})
base = os.path.join(DATA, "inst-web")
os.makedirs(base, exist_ok=True)
ss._save(os.path.join(base, ss.FILE), stats["web"])
r = ss.read(base, 7, NOW)
ok("read(): Ankünfte über den Zeitraum", r["arrivals"] == {"plakate": [2, 1], "social": [1, 0]}, r.get("arrivals"))

print("\n=== 2. der Speicher ===")
CAMPS = [{"key": "fest", "title": "Sommerfest", "key_path": ["fest"], "depth": 1},
         {"key": "plakate", "title": "Plakate", "key_path": ["fest", "plakate"], "depth": 2},
         {"key": "social", "title": "Social", "key_path": ["social"], "depth": 1}]
st = sls.empty("t")
st["tree"] = sls.tree_of(CAMPS)
last = "2026-12-03"
for i, day in enumerate(sls.days_back(last, 10)):
    st["days"][day] = {"links": {"L1": {"c": 10, "k": "plakate", "o": "web", "ch": "print"}}}
    st["arrivals"][day] = {"plakate": [4, 1]} if i >= 3 else {}
st["arrivals"]["2026-12-03"]["social"] = [5, 2]
summ = sls.summarize(st, last)
camps = {c["key"]: c for c in summ["campaigns"]}
ok("Ankünfte rollen den Baum hinauf (Plakate -> Sommerfest)",
   camps["plakate"]["arrived"] == 28 and camps["fest"]["arrived"] == 28 and camps["fest"]["stayed"] == 7,
   {k: (c.get("arrived"), c.get("stayed")) for k, c in camps.items()})
ok("... 7 Tage für sich", camps["plakate"]["arrived7"] == 28 and camps["plakate"]["stayed7"] == 7)
ok("... eine Kampagne nur mit Ankünften (ohne Aufrufe) erscheint auch",
   camps.get("social", {}).get("arrived") == 5 and camps["social"]["total"] == 0, camps.get("social"))
ok("... nie in den Zeilen einer Besitzer-Instanz",
   all("arrived" not in c for c in summ["owners"]["web"]), summ["owners"]["web"][:1])
st2 = json.loads(json.dumps(st))
st2["arrivals"]["2026-08-01"] = {"plakate": [3, 1]}
sls.trim(st2, last)
ok("alte Tage: Ankünfte in die Woche, gerollt", "2026-08-01" not in st2["arrivals"]
   and st2["weeks"][sls.week_of("2026-08-01")]["arrivals"] == {"plakate": [3, 1], "fest": [3, 1]},
   st2["weeks"].get(sls.week_of("2026-08-01")))
wk = sls.days_back(last, 7)
part = sls.week_part(st, wk, [sls.day_add(x, -7) for x in wk])
ok("die Woche: angekommen zusammen ohne Doppelzählung der Ebenen",
   part["arrived"] == 28 + 5 and part["stayed"] == 7 + 2, (part.get("arrived"), part.get("stayed")))
pc = {c["key"]: c for c in part["campaigns"]}
ok("... je Kampagne", pc["fest"]["arrived"] == 28 and pc["social"]["arrived"] == 5, pc)
md = "\n".join(report.links_section(part))
ok("Bericht: Spalten Angekommen und Geblieben, ein Satz",
   "Angekommen | Geblieben" in md and "Auf den eigenen Seiten angekommen: 33" in md, md[:600])
md_none = "\n".join(report.links_section(dict(part, arrived=0, campaigns=[dict(c, arrived=0, stayed=0)
                                                                          for c in part["campaigns"]])))
ok("... ohne Ankünfte keine leeren Spalten", "Angekommen" not in md_none)

print("\n=== 3. der Knoten ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
tid = a.ensure_default_tenant()
tenants = a.load_tenants()
tenants["t-other"] = {"label": "andere", "slug": "andere"}
a.save_tenants(tenants)
reg = a.load_registry()
reg["instances"].update({
    "go": {"app_id": "wegweiser", "name": "go", "tenant": tid, "channel": "production", "version": "0.9.0",
           "container": "oaap-app-go", "svc_port": 8000, "provides": ["shortlinks"], "address": "go.example.org"},
    "web": {"app_id": "web", "name": "web", "tenant": tid, "channel": "production", "version": "1",
            "address": "web.example.org", "aliases": ["www.example.org"]},
    "probe": {"app_id": "web", "name": "probe", "tenant": tid, "channel": "test", "version": "1",
              "address": "probe.example.org", "rehearsal": {"of": "web"}},
    "fremd": {"app_id": "web", "name": "fremd", "tenant": "t-other", "channel": "production", "version": "1",
              "address": "fremd.example.org"}})
a.save_registry(reg)
a.is_rehearsal = (lambda real: lambda inst: bool((inst or {}).get("rehearsal")) or real(inst))(a.is_rehearsal)
hosts = a.shortlinks_follow_hosts(a.load_registry()["instances"], tid)
ok("die Namen des Mandanten: eigene Instanzen und Aliasse",
   {"go.example.org", "web.example.org", "www.example.org"} <= set(hosts), hosts)
ok("... nicht die eines anderen Mandanten, nicht eine Generalprobe",
   "fremd.example.org" not in hosts and "probe.example.org" not in hosts, hosts)

HELD = {"hosts": None}
CALLS = []


def fake_http(key, prov, method, path, body=None, source="", timeout=8):
    CALLS.append((method, path))
    if path == "follow":
        if HELD["hosts"] is None:
            return 404, None
        if method == "PUT":
            HELD["hosts"] = list(body["hosts"])
        return 200, {"hosts": HELD["hosts"]}
    return 404, None


a.shortlinks_http = fake_http
insts = a.load_registry()["instances"]
ok("ein Dienst vor Vertrag 0.2: in Ruhe gelassen",
   a.shortlinks_follow_sync("go", insts["go"], insts, tid) == "unsupported" and ("PUT", "follow") not in CALLS)
HELD["hosts"] = []
ok("eine Änderung: gesagt", a.shortlinks_follow_sync("go", insts["go"], insts, tid) == "set"
   and HELD["hosts"] == hosts)
CALLS.clear()
ok("... danach jede Minute nur nachgesehen", a.shortlinks_follow_sync("go", insts["go"], insts, tid) == "ok"
   and CALLS == [("GET", "follow")], CALLS)

# the daily pull reads the arrivals from every instance of the tenant
sdir = a.instance_metrics.instance_dir(a.METRICS_DIR, tid, "web")
os.makedirs(sdir, exist_ok=True)
ss._save(os.path.join(sdir, ss.FILE), stats["web"])
odir = a.instance_metrics.instance_dir(a.METRICS_DIR, "t-other", "fremd")
os.makedirs(odir, exist_ok=True)
ss._save(os.path.join(odir, ss.FILE), stats["web"])
ok("Ankünfte eines Tages über die Instanzen des Mandanten (nicht die eines anderen)",
   a.shortlinks_arrivals(tid, DAY) == {"plakate": [2, 1], "social": [1, 0]}, a.shortlinks_arrivals(tid, DAY))
SRC = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("der Tagesabzug legt sie je Tag ab", 'st["arrivals"][day] = shortlinks_arrivals(tid, day, insts)' in SRC)
ok("die Sicht sagt dem Dienst die Namen", 'rec["follow"] = shortlinks_follow_sync(key, prov, insts, tid)' in SRC)

print("\n=== 4. das Portal ===")
PSRC = open(os.path.join(HERE, "..", "platform", "services", "portal", "app.py"), encoding="utf-8").read()
ok("Mandantenseite: Spalten angekommen/geblieben nur, wenn es Ankünfte gibt",
   '{% set arr = f.campaigns|selectattr("arrived")|list %}' in PSRC and "{{ c.arrived7 }} / {{ c.arrived }}" in PSRC)
ok("Seitenstatistik: „Über Kampagnen angekommen“", "Über Kampagnen angekommen" in PSRC
   and 'i["campaign_titles"]' in PSRC)

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
