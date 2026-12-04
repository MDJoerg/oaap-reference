#!/usr/bin/env python3
"""Kampagnen im Zwilling und im Lagebild -- der Rest von RFC-0144 Stufe 2
(Referenz 0.1.427).

  A. Lagebild (situation.campaigns_of, build, only): Kampagnen mit
     auffällig vielen Aufrufen am letzten Tag unter „Anders als üblich“
     (nur die oberste, die zählt), die Zahlen der letzten 7 Tage je
     Mandant (Aufrufe, Vorwoche, angekommen, geblieben), still bei altem
     Speicher; eine zuständige Person sieht keine Mandantenzahlen; der
     Knoten liest den Speicher (situation_inputs); das Handy zeigt die
     Karte, das Werkzeug lage_woche nennt die Zahlen.
  B. Der Plan für den Zwilling (shortlinks_stats.mirror_plan): Tage nach
     dem letzten geschriebenen, höchstens 30; Kampagnen hochgerollt; nur
     Zahlen; nur die zuletzt gelisteten Links.
  C. Das Datenmodell (shortlinks_model): Typen Campaign und ShortLink,
     Schlüssel mit Präfix, gültige semantische IDs, Relationen.
  D. Der Schreiber (shortlinks_run.Writer.mirror) gegen einen Schreiber
     ohne Datenbank: Objekte nach Quellschlüssel, Relationen, Reihen mit
     Nullen, Verschwundenes als `removed`.
  E. Der Knoten (shortlinks_twin, die Minute, die Befehlszeile): Plan in
     den Container, twin_through erst bei Erfolg, Fehler im Speicher, nach
     einem Abruf einmal, sonst erst nach 30 Minuten wieder.

Was diese Datei nicht prüft: eine echte Datenbank -- gemessen auf oaap-test.

Aufruf: python3 test/test_campaign_mirror.py
"""
import calendar
import json
import os
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-campmirror-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "twin"))
import appctl as a                                             # noqa: E402
import situation                                               # noqa: E402
import shortlinks_stats as ss                                  # noqa: E402
import shortlinks_model as sm                                  # noqa: E402
import semantic                                                # noqa: E402
import lage_door as ld                                         # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


NOW = calendar.timegm(time.strptime("2026-12-05 09:00", "%Y-%m-%d %H:%M"))
THROUGH = "2026-12-04"


def camp(key, series, parent="", title=None, **kw):
    c = {"key": key, "title": title or key.capitalize(), "parent": parent, "series": series,
         "last7": sum(series[-7:]), "prev7": sum(series[-14:-7])}
    c.update(kw)
    return c


def summary(camps, through=THROUGH):
    return {"through": through, "campaigns": camps, "links": {}, "owners": {}}


print("=== A. Lagebild ===")
flat = [10] * 29
s1 = summary([camp("fest", flat + [120], arrived7=40, stayed7=12),
              camp("plakate", flat[:-1] + [0, 110], parent="fest"),
              camp("rad", [0] * 29 + [60]),
              camp("alt", [5] * 30, archived=True)])
nums, devs = situation.campaigns_of("t-a", s1, NOW)
texts = [d["text"] for d in devs]
ok("auffällig: 120 statt etwa 10 am letzten Tag",
   any("„Fest“" in t and "12×" in t and "120 statt etwa 10" in t and "4.12." in t for t in texts), texts)
ok("... die Unterkampagne nicht noch einmal (der Elternteil zählt sie mit)",
   not any("Plakate" in t for t in texts), texts)
ok("... vorher nichts: „ist angelaufen“", any("„Rad“ ist angelaufen: 60 Aufrufe" in t for t in texts), texts)
ok("... Art, Mandant, Verweis, Stufe",
   all(d["kind"] == "campaign.up" and d["tenant"] == "t-a" and d["link"] == "/tenant/shortlinks"
       and d["level"] == "info" and d["instance"] == "" for d in devs), devs)
ok("Zahlen: nur oberste Kampagnen, nach 7 Tagen sortiert",
   [r["key"] for r in nums["rows"]] == ["fest", "rad", "alt"], nums)
ok("... Summen: Aufrufe, Vorwoche, angekommen, geblieben",
   (nums["last7"], nums["arrived7"], nums["stayed7"]) == (180 + 60 + 35, 40, 12)
   and nums["through"] == THROUGH, nums)
quiet = summary([camp("fest", [10] * 29 + [25])])
ok("unter 50 am Tag: nichts auffällig", situation.campaigns_of("t-a", quiet, NOW)[1] == [])
twice = summary([camp("fest", [30] * 29 + [80])])
ok("nur das Zweieinhalbfache: nichts auffällig", situation.campaigns_of("t-a", twice, NOW)[1] == [])
old = summary(s1["campaigns"], through="2026-12-01")
ok("Speicher älter als zwei Tage: weder Zahlen noch Abweichung",
   situation.campaigns_of("t-a", old, NOW) == (None, []))
ok("kein Speicher: nichts", situation.campaigns_of("t-a", None, NOW) == (None, []))
many = summary([camp(f"k{i}", [0] * 29 + [i + 1]) for i in range(8)])
mn, _ = situation.campaigns_of("t-a", many, NOW)
ok("höchstens fünf Zeilen, der Rest gezählt", len(mn["rows"]) == 5 and mn["more"] == 3, mn)

inp = {"now": NOW, "tenants": {"t-a": "alpha", "t-b": "beta"},
       "instances": {"shop": {"tenant": "t-a"}, "blog": {"tenant": "t-b"}},
       "live": {"shop": {"services": [{"state": "running"}], "mode": "running"},
                "blog": {"services": [{"state": "running"}], "mode": "running"}},
       "matters": {}, "catalogue": a.notify.CATALOGUE, "pages": a.NOTIFY_PAGES,
       "checks": {}, "stats": {}, "cpu": {}, "plan": {}, "log": [], "words": {},
       "campaigns": {"t-a": s1, "t-x": s1}}
v = situation.build(inp)
ok("Sicht des Mandanten: seine Kampagnen und Abweichungen",
   list(v["t-a"]["campaigns"]) == ["t-a"] and v["t-a"]["campaigns"]["t-a"]["label"] == "alpha"
   and any(e["kind"] == "campaign.up" for e in v["t-a"]["deviations"]), v["t-a"].get("campaigns"))
ok("... der andere Mandant sieht nichts davon",
   v["t-b"]["campaigns"] == {} and not any(e["kind"] == "campaign.up" for e in v["t-b"]["deviations"]))
ok("... der Knoten sieht alle; ein unbekannter Mandant zählt nicht",
   list(v["node"]["campaigns"]) == ["t-a"])
cut = situation.only(v["t-a"], ["shop"])
ok("zuständige Person: keine Mandantenzahlen, keine Kampagnen-Abweichung",
   cut["campaigns"] == {} and not any(e["kind"] == "campaign.up" for e in cut["deviations"]))
ok("ohne Kampagnen im Eingang: leeres Feld, wie bisher",
   situation.build(dict(inp, campaigns={}))["t-a"]["campaigns"] == {})

wk = ld.week_of(v["t-a"], "https://portal.example")
kw = wk.get("kampagnen_7_tage") or []
ok("Werkzeug lage_woche: Kampagnen der 7 Tage mit Ort",
   len(kw) == 1 and kw[0]["aufrufe"] == nums["last7"] and kw[0]["angekommen"] == 40
   and kw[0]["wo"] == "https://portal.example/tenant/shortlinks"
   and kw[0]["kampagnen"][0]["titel"] == "Fest", kw)
try:
    import mobile_view as mv                                   # noqa: E402
    page = mv.PAGE
    ok("Handy: Karte „Kampagnen, 7 Tage“ im Reiter Woche",
       "function campNums" in page and "campNums(main)" in page and "Kampagnen, 7 Tage bis" in page)
except ImportError as e:
    print("SKIP  mobile_view:", e)

# the node reads the store
os.makedirs(a.APPS_DIR, exist_ok=True)
tid = a.ensure_default_tenant()
st = ss.empty(tid)
st["summary"] = s1
a.shortlinks_store_write(tid, st)
si = a.situation_inputs(NOW)
ok("Knoten: situation_inputs liest die Zusammenfassung des Speichers",
   (si.get("campaigns") or {}).get(tid, {}).get("through") == THROUGH, si.get("campaigns"))

print("\n=== B. Plan für den Zwilling ===")
TREE = ss.tree_of([{"key": "fest", "title": "Sommerfest", "key_path": ["fest"], "depth": 1,
                    "starts_on": "2027-06-01"},
                   {"key": "plakate", "title": "Plakate", "key_path": ["fest", "plakate"], "depth": 2}])
store = ss.empty(tid)
store["tree"] = TREE
store["meta"] = {"L1": {"key": "k1", "title": "Flyer", "owner": "web", "channel": "print",
                        "campaign": "plakate", "disabled": False},
                 "L2": {"key": "k2", "title": "Post", "owner": "web", "channel": "social",
                        "campaign": "fest", "disabled": True},
                 "L9": {"key": "k9", "title": "Weg", "owner": "web", "channel": "web",
                        "campaign": "", "disabled": False}}
store["listed"] = ["L1", "L2"]
for i, d in enumerate(ss.days_back(THROUGH, 40)):
    store["days"][d] = {"pulled": "T", "links": {
        "L1": {"c": 3, "v": 2, "k": "plakate", "ch": "print", "o": "web",
               "ref": {"instagram.com": 3}, "dev": {"mobile": 3}},
        "L2": {"c": 1, "v": 1, "k": "fest", "ch": "social", "o": "web", "ref": {}, "dev": {}}}}
store["arrivals"][THROUGH] = {"plakate": [2, 1]}
store["pulled_through"] = THROUGH
p = ss.mirror_plan(store)
ok("erster Lauf: die letzten 30 Tage", len(p["days"]) == 30 and p["days"][-1] == THROUGH
   and p["days"][0] == ss.day_add(THROUGH, -29), p["days"][:2])
ok("danach nur die Tage nach dem letzten geschriebenen",
   ss.mirror_plan(store, ss.day_add(THROUGH, -2))["days"] == [ss.day_add(THROUGH, -1), THROUGH])
ok("... nichts Neues: keine Tage, die Objekte trotzdem",
   ss.mirror_plan(store, THROUGH)["days"] == [] and len(ss.mirror_plan(store, THROUGH)["links"]) == 2)
ok("vor dem ersten Abruf: kein Plan", ss.mirror_plan(ss.empty(tid)) is None)
ok("Kampagne hochgerollt: fest = eigene 1 + plakate 3",
   p["calls"]["campaign:fest"][THROUGH] == 4 and p["calls"]["campaign:plakate"][THROUGH] == 3, p["calls"].get("campaign:fest"))
ok("Link: seine Aufrufe", p["calls"]["link:L1"][THROUGH] == 3)
ok("Ankünfte hochgerollt", p["arrivals"]["fest"][THROUGH] == [2, 1]
   and p["arrivals"]["plakate"][THROUGH] == [2, 1], p["arrivals"])
ok("nur die zuletzt gelisteten Links (L9 nicht)", [li["id"] for li in p["links"]] == ["L1", "L2"])
ok("Eltern vor Kindern", [c["key"] for c in p["campaigns"]] == ["fest", "plakate"]
   and p["campaigns"][1]["parent"] == "fest")
blob = json.dumps(p)
ok("nur Zahlen: keine Herkunft, kein Gerät, kein Ziel",
   "instagram" not in blob and "mobile" not in blob and "target" not in blob and '"v"' not in blob)

print("\n=== C. Datenmodell ===")
dm = sm.data_model()
ok("zwei Objekttypen: Campaign, ShortLink",
   [o["key"] for o in dm["object_types"]] == ["Campaign", "ShortLink"])
ok("Schlüssel mit Präfix shortlinks",
   all(x["key"].startswith("shortlinks") for x in dm["attribute_types"] + dm["relation_types"]))
ok("semantische IDs gültig",
   all(semantic.valid(x["semantic_id"]) for k in dm for x in dm[k]),
   [x["semantic_id"] for k in dm for x in dm[k] if not semantic.valid(x["semantic_id"])])
rel = {r["key"]: (r["from"], r["to"]) for r in dm["relation_types"]}
ok("part_of: Kampagne → Kampagne, belongs_to: Kurzlink → Kampagne",
   rel == {"shortlinksPartOf": ("Campaign", "Campaign"),
           "shortlinksBelongsTo": ("ShortLink", "Campaign")}, rel)
known = {x["key"] for x in dm["attribute_types"]}
ok("Gruppen nennen nur bekannte Attribute",
   all(set(g["attributes"]) <= known for g in dm["group_types"]))
problems = a.validate_data_model_sections({"data_model": dm})
ok("das Modell besteht die Prüfung des Knotens", not problems, problems)

print("\n=== D. Der Schreiber ===")
sys.modules.setdefault("psycopg2", types.ModuleType("psycopg2"))
sys.modules.setdefault("psycopg2.extras", types.ModuleType("psycopg2.extras"))
sys.modules["psycopg2"].extras = sys.modules["psycopg2.extras"]
try:
    import shortlinks_run as sr                                # noqa: E402
except ImportError as e:
    sr = None
    print("SKIP  shortlinks_run:", e)

if sr is not None:
    class FakeWriter(sr.Writer):
        def __init__(self, known=None):
            super().__init__(None, None, NOW)
            self.objs, self.groups, self.rels, self.pts, self._known = {}, [], {}, {}, dict(known or {})

        def obj(self, type_key, key, title, core):
            oid = self._known.get(key) or f"oid-{key}"
            self.objs[key] = (type_key, title, core)
            self.ids[key] = oid
            return oid

        def group(self, oid, group, values):
            self.groups.append((oid, group, sm.attrs(values)))

        def sync_rel(self, oid, group, rel, targets):
            self.rels[(oid, rel)] = sorted(t for t in targets if t)

        def known(self):
            k = dict(self._known)
            k.update({key: oid for key, oid in self.ids.items()})
            return k

        def series(self, oid, measure, points):
            self.pts[(oid, measure)] = list(points)

    w = FakeWriter(known={"link:L0": "oid-old", "campaign:weg": "oid-weg"})
    nc, nl, nr = w.mirror(p)
    ok("zwei Kampagnen, zwei Links, zwei verschwunden", (nc, nl, nr) == (2, 2, 2), (nc, nl, nr))
    ok("Objekte nach Quellschlüssel und Typ",
       w.objs["campaign:fest"][0] == "Campaign" and w.objs["link:L1"] == ("ShortLink", "Flyer", "oaap.shortlink"))
    ok("part_of: plakate → fest, fest ohne Eltern",
       w.rels[("oid-campaign:plakate", "partOf")] == ["oid-campaign:fest"]
       and w.rels[("oid-campaign:fest", "partOf")] == [])
    ok("belongs_to: L1 → plakate", w.rels[("oid-link:L1", "belongsTo")] == ["oid-campaign:plakate"])
    g = {(o, gk): v for o, gk, v in w.groups}
    ok("Kampagne: Kurzname, Zustand, Beginn, Ebene",
       g[("oid-campaign:fest", "oaap.campaign")] == {"shortlinksKey": "fest", "shortlinksState": "active",
                                                     "shortlinksStartsOn": "2027-06-01",
                                                     "shortlinksDepth": 1},
       g.get(("oid-campaign:fest", "oaap.campaign")))
    ok("Link: pausiert, Kanal, Instanz",
       g[("oid-link:L2", "oaap.shortlink")]["shortlinksState"] == "paused"
       and g[("oid-link:L2", "oaap.shortlink")]["shortlinksChannel"] == "social"
       and g[("oid-link:L2", "oaap.shortlink")]["shortlinksOwner"] == "web")
    ok("verschwunden: removed, Relation geschlossen",
       g[("oid-old", "oaap.shortlink")] == {"shortlinksState": "removed"}
       and w.rels[("oid-old", "belongsTo")] == []
       and g[("oid-weg", "oaap.campaign")] == {"shortlinksState": "removed"})
    cp = w.pts[("oid-campaign:fest", "calls")]
    ok("Reihe calls der Kampagne: jeder Tag, hochgerollt", len(cp) == 30 and cp[-1] == (THROUGH, 4))
    ok("Reihen arrived/stayed: Nullen an Tagen ohne Ankunft",
       w.pts[("oid-campaign:fest", "arrived")][-1] == (THROUGH, 2)
       and w.pts[("oid-campaign:fest", "stayed")][0][1] == 0)
    ok("ein Link hat keine Ankünfte (sie gehören der Kampagne)",
       ("oid-link:L1", "arrived") not in w.pts and w.pts[("oid-link:L1", "calls")][-1] == (THROUGH, 3))
    ok("Tag als Zeitpunkt: 00:00 UTC", sr.day_epoch("2026-12-04") == calendar.timegm((2026, 12, 4, 0, 0, 0)))

print("\n=== E. Der Knoten ===")
RUNS = []


class R:
    def __init__(self, out):
        self.stdout, self.returncode = out, 0


def fake_run(cmd, input=None, **kw):
    RUNS.append((cmd, json.loads(input) if input else None))
    return R(json.dumps(ANSWER["a"]))


ANSWER = {"a": {"ok": True, "error": "", "rows": 9, "points": 60, "campaigns": 2, "links": 2,
                "removed": 0}}
a.subprocess.run = fake_run
a.has_profile = lambda name: name == "store"
a._shortlinks_twin_ready = lambda t: ""
a.shortlinks_store_write(tid, store)
res = a.shortlinks_twin(tid, NOW)
ok("ein Lauf: Plan in den Container des Zwillings",
   res["ok"] and RUNS and RUNS[-1][0][:4] == ["docker", "exec", "-i", a.TWIN_CONTAINER]
   and RUNS[-1][0][-1] == "shortlinks_run.py" and RUNS[-1][1]["tenant"] == tid
   and len(RUNS[-1][1]["plan"]["days"]) == 30, res)
st2 = a.shortlinks_store_read(tid)
ok("... twin_through = bis wohin geschrieben, kein Fehler",
   st2["twin_through"] == THROUGH and st2["twin_error"] == "" and st2["twin_at"])
a.shortlinks_twin(tid, NOW)
ok("... der nächste Lauf: keine Tage mehr", RUNS[-1][1]["plan"]["days"] == [])
a.shortlinks_twin(tid, NOW, full=True)
ok("... `full`: wieder 30 Tage", len(RUNS[-1][1]["plan"]["days"]) == 30)
ANSWER["a"] = {"ok": False, "error": "OperationalError: no store"}
st2["twin_through"] = ss.day_add(THROUGH, -3)
a.shortlinks_store_write(tid, st2)
res = a.shortlinks_twin(tid, NOW)
st3 = a.shortlinks_store_read(tid)
ok("Fehler: twin_through bleibt, der Grund im Speicher",
   not res["ok"] and st3["twin_through"] == ss.day_add(THROUGH, -3)
   and "no store" in st3["twin_error"], st3.get("twin_error"))
a.has_profile = lambda name: False
n_runs = len(RUNS)
res = a.shortlinks_twin(tid, NOW)
ok("ohne Store kein Zwilling: kein Aufruf, der Grund gesagt",
   not res["ok"] and "no twin" in res["error"] and len(RUNS) == n_runs, res)
a.has_profile = lambda name: name == "store"

# the minute: after a pull once; a failed mirror again only after 30 minutes
tenants = a.load_tenants()
tenants[tid]["shortlinks"] = {"instance": "go", "since": "2026-12-01T00:00:00Z", "by": "root"}
a.save_tenants(tenants)
MIR = []
real_twin = a.shortlinks_twin
a.shortlinks_twin = lambda t, now=None, full=False: MIR.append(t) or {"ok": True}
a.shortlinks_pull = lambda t, now=None, force=False: (["2026-12-04"], "")
a.shortlinks_view_write = lambda reg=None, only="": True
st4 = a.shortlinks_store_read(tid)
st4.update(pulled_through="2026-12-03", tried_at="", twin_through="2026-12-03", twin_at="")
a.shortlinks_store_write(tid, st4)
MINUTE = NOW
a.shortlinks_pull_minute(MINUTE)
ok("Minute: nach einem Abruf mit neuen Tagen läuft der Spiegel", MIR == [tid], MIR)
MIR.clear()
st4 = a.shortlinks_store_read(tid)
st4.update(pulled_through="2026-12-04", twin_through="2026-12-04", twin_at="")
a.shortlinks_store_write(tid, st4)
a.shortlinks_pull_minute(MINUTE)
ok("... alles gespiegelt: nichts", MIR == [], MIR)
st4.update(twin_through="2026-12-03",
           twin_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(MINUTE - 60)))
a.shortlinks_store_write(tid, st4)
a.shortlinks_pull_minute(MINUTE)
ok("... ein gescheiterter Spiegel nicht gleich wieder", MIR == [], MIR)
a.shortlinks_pull_minute(MINUTE + a.SHORTLINKS_RETRY)
ok("... nach 30 Minuten wieder", MIR == [tid], MIR)
a.shortlinks_twin = real_twin

print("\n=== F. Bild, Befehl, Spec ===")
dock = open(os.path.join(HERE, "..", "platform", "services", "twin", "Dockerfile"), encoding="utf-8").read()
ok("Dockerfile kopiert shortlinks_model.py und shortlinks_run.py",
   "shortlinks_model.py" in dock and "shortlinks_run.py" in dock and "\\n" not in dock)
src = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("Befehl: oaap tenant shortlinks <t> twin", "show|off|pull|twin|check" in src
   and 'if want == "twin":' in src)
ok("Version 0.1.427", open(os.path.join(HERE, "..", "VERSION")).read().strip() == "0.1.427")

print(f"\n{'OK' if not fails else f'{fails} FAIL'}")
sys.exit(1 if fails else 0)
