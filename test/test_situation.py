#!/usr/bin/env python3
"""Das Lagebild und die Handy-App (RFC-0142 Stufe 1).

Der Knoten fügt alle fünf Minuten zusammen, was er ohnehin schreibt --
offene Meldungen, Zustand der Instanzen, Seiten-Check, Seitenstatistik,
CPU, Audit, geplanter Neustart -- zu einer Sicht je Bereich
(apps/situation/node.json und <mandant>.json, 0644). Das Portal zeigt sie
unter /m/ als installierbare App: der server_admin den Knoten (auf dem
Ort eines Mandanten dessen Sicht), ein tenant_admin seinen Mandanten,
sonst niemand. Die Regel steht in einer Funktion (situation.pick).

Der Test beißt: ohne den Vergleich mit der eigenen Geschichte, ohne die
Trennung der Mandanten und ohne die Rollenregel fallen Prüfungen.

Aufruf: python3 test/test_situation.py
"""
import json
import os
import re
import stat
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-situation-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))

import appctl as m                                            # noqa: E402
import situation                                              # noqa: E402

fails = 0
failed = []


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    if not cond:
        failed.append(label)
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:600]}")


# 2026-11-28 14:30 UTC, a Saturday
NOW = 1795876200
assert time.strftime("%H:%M", time.gmtime(NOW)) == "14:30", time.gmtime(NOW)


def day(i):
    return time.strftime("%Y-%m-%d", time.gmtime(NOW - i * 86400))


def stats_flat(per_day=100, today=None, nfp=0, nfp_week=None):
    """site.json: 35 days of `per_day` views spread over 24 hours."""
    days = {}
    for i in range(1, 36):
        hrs = [per_day // 24] * 24
        hrs[0] += per_day - sum(hrs)
        days[day(i)] = {"views": per_day, "hours": hrs,
                        "nfp": (nfp_week // 7 if nfp_week is not None and i <= 7 else nfp)}
    if today is not None:
        hrs = [0] * 24
        hrs[14] = today
        days[day(0)] = {"views": today, "hours": hrs}
    return {"v": 1, "days": days, "nfp_from": day(40)}


def base_inputs(**kw):
    inp = {"now": NOW, "tenants": {"t-a": "alpha", "t-b": "beta"},
           "instances": {"shop": {"tenant": "t-a"}, "blog": {"tenant": "t-b"},
                         "blog-test": {"tenant": "t-b", "channel": "test"}},
           "live": {"shop": {"services": [{"state": "running"}], "mode": "running"},
                    "blog": {"services": [{"state": "running"}], "mode": "running"},
                    "blog-test": {"services": [{"state": "exited"}], "mode": "running"}},
           "matters": {}, "catalogue": m.notify.CATALOGUE, "pages": m.NOTIFY_PAGES,
           "checks": {}, "stats": {}, "cpu": {}, "plan": {}, "log": [], "words": {}}
    inp.update(kw)
    return inp


print("=== Ruhe ===")
v = situation.build(base_inputs())
ok("drei Sichten: node, t-a, t-b", sorted(v) == ["node", "t-a", "t-b"], sorted(v))
ok("alles ruhig: nichts auffällig, nichts anders", not v["node"]["unusual"]
   and not v["node"]["deviations"], v["node"])
ok("eine Test-Instanz, die nicht läuft, ist nicht auffällig",
   v["node"]["instances"]["blog-test"]["state"] == "down"
   and not v["node"]["unusual"])
ok("Ampel: läuft = grün", v["node"]["instances"]["shop"]["light"] == "green")

print("=== Auffällig ===")
inp = base_inputs(
    live={"shop": {"services": [{"state": "exited"}], "mode": "running"},
          "blog": {"services": [{"state": "running"}], "mode": "running", "maintenance": True}},
    matters={"t-a": {"disk.full": {"type": "disk.full", "kurz": "93 %"},
                     "site.notfound/shop": {"type": "site.notfound", "instanz": "shop",
                                            "kurz": "41", "opened": "2026-11-27T08:00:00Z"}}},
    checks={"blog": {"red": 2, "yellow": 1, "at": "2026-11-27T03:00:00Z", "cert_days": 9}})
v = situation.build(inp)
node_u = [e["text"] for e in v["node"]["unusual"]]
ok("Produktiv-Instanz läuft nicht → rot", any(e["text"] == "shop: läuft nicht"
   and e["level"] == "red" for e in v["node"]["unusual"]), node_u)
ok("Wartung → gelb", any(e["text"] == "blog: in Wartung" and e["level"] == "yellow"
   for e in v["node"]["unusual"]), node_u)
ok("Seiten-Check 2 rote Punkte → gelb", any("Seiten-Check 2 rote Punkte" in t for t in node_u),
   node_u)
ok("offene Meldung mit Instanz, Kurztext und Link",
   any(e["kind"] == "site.notfound" and e["instance"] == "shop" and "(41)" in e["text"]
       and e["link"] == "/instances/shop?tab=statistik" for e in v["node"]["unusual"]), node_u)
ok("Knotenmeldung (disk.full) nur beim Knoten, nicht beim Mandanten",
   any(e["kind"] == "disk.full" for e in v["node"]["unusual"])
   and not any(e["kind"] == "disk.full" for e in v["t-a"]["unusual"]))
ok("rot vor gelb", [e["level"] for e in v["node"]["unusual"]]
   == sorted([e["level"] for e in v["node"]["unusual"]],
             key=lambda x: situation.LEVEL_ORDER[x]))
ok("Zertifikat endet in 9 Tagen → kommt", any("Zertifikat endet in 9 Tagen" in e["text"]
   for e in v["node"]["coming"]), v["node"]["coming"])
ok("Ampeln: shop rot, blog gelb", v["node"]["instances"]["shop"]["light"] == "red"
   and v["node"]["instances"]["blog"]["light"] == "yellow")

v2 = situation.build(base_inputs(matters={"t-a": {"advisory.image": {
    "type": "advisory.image", "instanz": "10 Instanzen", "kurz": "6"}}}))
e = v2["node"]["unusual"][0]
ok("Sammelmeldung („10 Instanzen“) ohne Instanz, Titel zuerst",
   e["instance"] == "" and e["text"].startswith("Sicherheitskorrekturen")
   and "10 Instanzen" in e["text"] and e["link"] == "/store", e)
ok("Knoten mit mehreren Mandanten nennt ihre Namen, ein Mandant nicht",
   v2["node"]["tenants"] == {"t-a": "alpha", "t-b": "beta"} and v2["t-a"]["tenants"] == {})

print("=== Mandanten getrennt ===")
ok("t-a sieht nur shop", sorted(v["t-a"]["instances"]) == ["shop"], sorted(v["t-a"]["instances"]))
ok("t-b sieht blog und blog-test, nichts von shop",
   sorted(v["t-b"]["instances"]) == ["blog", "blog-test"]
   and not any("shop" in json.dumps(e) for p in ("unusual", "deviations", "coming", "happened")
               for e in v["t-b"][p]), v["t-b"])

print("=== Anders als üblich ===")
# today until 14:59 UTC usually ~ 100*15/24 = 62; today 400 -> 6x
v = situation.build(base_inputs(stats={"shop": stats_flat(100, today=400)}))
d = [e["text"] for e in v["node"]["deviations"]]
ok("heute 6× so viele Aufrufe → Abweichung", any("heute" in t and "Aufrufe" in t for t in d), d)
ok("Instanz zeigt heute/üblich", v["node"]["instances"]["shop"]["views_today"] == 400
   and v["node"]["instances"]["shop"]["views_usual"] in (62, 63, 64),
   v["node"]["instances"]["shop"])
v = situation.build(base_inputs(stats={"shop": stats_flat(100, today=70)}))
ok("heute im üblichen Rahmen → nichts", not v["node"]["deviations"], v["node"]["deviations"])
v = situation.build(base_inputs(stats={"shop": stats_flat(400, today=5)}))
ok("heute auffällig wenige → gelb", any(e["level"] == "yellow" and "wenige" in e["text"]
   for e in v["node"]["deviations"]), v["node"]["deviations"])
st = stats_flat(10)
for i in range(1, 8):
    st["days"][day(i)]["nfp"] = 10
v = situation.build(base_inputs(stats={"shop": st}))
ok("404 der Menschen 70 statt 0 → gelb", any(e["kind"] == "site.notfound"
   for e in v["node"]["deviations"]), v["node"]["deviations"])
young = {"v": 1, "days": {day(i): {"views": 5, "hours": [0] * 24} for i in range(1, 4)}}
young["days"][day(0)] = {"views": 500, "hours": [0] * 14 + [500] + [0] * 9}
v = situation.build(base_inputs(stats={"shop": young}))
ok("ohne eine Woche Geschichte kein Urteil", not v["node"]["deviations"], v["node"]["deviations"])
v = situation.build(base_inputs(cpu={"shop": {"cpu": 80, "mem": 300, "cpu_hour": 75,
                                              "cpu_week": 8}}))
ok("CPU 75 % statt 8 % → gelb", any(e["kind"] == "cpu" for e in v["node"]["deviations"]),
   v["node"]["deviations"])
v = situation.build(base_inputs(cpu={"shop": {"cpu": 12, "cpu_hour": 12, "cpu_week": 3}}))
ok("CPU 12 % statt 3 % (unter 30 %) → nichts", not v["node"]["deviations"])

print("=== Passiert, kommt ===")
log = [{"when": "2026-11-27T10:00:00+00:00", "who": "joerg", "action": "instance.maintenance",
        "tenant": "t-a", "subject": "shop", "result": "ok", "detail": "on"},
       {"when": "2026-11-26T09:00:00Z", "who": "root", "action": "instance.promote",
        "tenant": "t-b", "subject": "blog", "result": "failed"},
       {"when": "2026-11-01T09:00:00Z", "who": "root", "action": "instance.restarted",
        "tenant": "t-a", "subject": "shop", "result": "ok"},
       {"when": "2026-11-27T11:00:00Z", "who": "root", "action": "key.created",
        "tenant": "t-a", "subject": "x", "result": "ok"}]
plan = {"state": "planned", "at": "2026-11-29T03:00:00Z", "at_local": "So 29.11. 04:00",
        "urgency": "care", "reason": "neuer Kernel"}
v = situation.build(base_inputs(log=log, plan=plan, plan_text="Geplanter Neustart: So 29.11."))
h = v["node"]["happened"]
ok("Woche: zwei Aktionen, neueste zuerst, alte und fremde Aktionen nicht",
   [e["kind"] for e in h] == ["instance.maintenance", "instance.promote"], h)
ok("Wartung mit Richtung: „Wartung an: shop“", h[0]["text"] == "Wartung an: shop", h[0])
ok("fehlgeschlagene Aktion → gelb, mit Wort", h[1]["level"] == "yellow"
   and "fehlgeschlagen" in h[1]["text"] and h[1]["text"].startswith("Test → Produktion"), h[1])
ok("Mandant t-a sieht nur seine Aktion", [e["kind"] for e in v["t-a"]["happened"]]
   == ["instance.maintenance"])
ok("geplanter Neustart kommt bei Knoten und jedem Mandanten",
   all(any(e["kind"] == "reboot" for e in v[s]["coming"]) for s in v), [v[s]["coming"] for s in v])

print("=== Wer liest was (situation.pick) ===")
T = {"t-a": {}, "t-b": {}}
ok("server_admin am Knoten → node", situation.pick("server_admin", "t-a", None, T) == ("node", None))
ok("server_admin am Ort von t-b → t-b", situation.pick("server_admin", "t-a", "t-b", T)
   == ("t-b", None))
ok("tenant_admin → eigener Mandant", situation.pick("tenant_admin", "t-a", None, T) == ("t-a", None))
ok("tenant_admin am fremden Ort → nichts", situation.pick("tenant_admin", "t-a", "t-b", T)[0] is None)
ok("ohne Verwalterrolle → nichts", situation.pick("", "t-a", None, T)[0] is None)
ok("safe_scope weist Pfade ab", situation.safe_scope("../x") == ""
   and situation.safe_scope("node") == "node")

print("=== Knoten: schreiben ===")
m.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
os.makedirs(m.APPS_DIR, exist_ok=True)
tid = m.ensure_default_tenant()
tenants = m.load_tenants()
tenants["t-club"] = {"label": "verein", "slug": "verein", "name": "Verein"}
m.save_tenants(tenants)
with open(m.REGISTRY, "w", encoding="utf-8") as f:
    json.dump({"instances": {"web": {"tenant": "t-club"}, "app": {}}}, f)
with open(m.STATE_VIEW, "w", encoding="utf-8") as f:
    json.dump({"instances": {"web": {"services": [{"state": "exited"}], "mode": "running"},
                             "app": {"services": [{"state": "running"}], "mode": "running"}}}, f)
idir = m.instance_metrics.instance_dir(m.METRICS_DIR, "t-club", "web")
os.makedirs(idir, exist_ok=True)
with open(os.path.join(idir, m.site_stats.FILE), "w", encoding="utf-8") as f:
    json.dump(stats_flat(50), f)
os.makedirs(os.path.join(m.APPS_DIR, "situation"), exist_ok=True)
with open(os.path.join(m.APPS_DIR, "situation", "t-gone.json"), "w") as f:
    f.write("{}")
m.backup_running_now = lambda now=None: False
views = m.situation_write(now=NOW, force=True)
files = sorted(os.listdir(m.SITUATION_DIR))
ok("Dateien je Bereich, ein entfernter Mandant verliert seine",
   files == sorted(["node.json", tid + ".json", "t-club.json"]), files)
mode = stat.S_IMODE(os.stat(os.path.join(m.SITUATION_DIR, "t-club.json")).st_mode)
ok("0644 für das Portal", os.name == "nt" or mode == 0o644, oct(mode))
club = json.load(open(os.path.join(m.SITUATION_DIR, "t-club.json"), encoding="utf-8"))
ok("Verein: web läuft nicht → rot, app gehört nicht dazu",
   sorted(club["instances"]) == ["web"]
   and any(e["text"] == "web: läuft nicht" for e in club["unusual"]), club)
ok("Seitenstatistik gelesen (7 Tage)", club["instances"]["web"]["views_week"] == 350,
   club["instances"]["web"])
ok("gleich danach nicht noch einmal (alle fünf Minuten)", m.situation_write(now=NOW + 60) is None)
m.backup_running_now = lambda now=None: True
ok("während des Backups nichts", m.situation_write(now=NOW + 600, force=True) is None)
m.backup_running_now = lambda now=None: False

print("=== Portal: /m/ ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services", "portal"))
try:
    import app as portal  # noqa: E402
    import mobile_view as mv_mod  # noqa: E402
except ImportError as e:
    portal = None
    print("SKIP  Portal (Flask fehlt):", e)
if portal is not None:
    USERS = [{"username": "root", "tenant": ""}, {"username": "vera", "tenant": "t-club"},
             {"username": "uli", "tenant": "t-club"}]
    portal.identity_users = lambda: USERS
    portal.TENANTS_FILE = m.TENANTS_FILE
    portal.SITUATION_DIR = m.SITUATION_DIR
    PLACE = {"tid": None}
    portal.host_tenant_scope = lambda host: (PLACE["tid"], True)
    c = portal.app.test_client()

    def get(path, user, roles):
        return c.get(path, headers={"X-OAAP-User": user, "X-OAAP-Roles": roles})

    r = get("/m", "root", "server_admin")
    ok("/m → /m/", r.status_code == 301 and r.headers["Location"].endswith("/m/"), r.status_code)
    r = get("/m/", "root", "server_admin")
    html = r.get_data(as_text=True)
    ok("Seite: Manifest mit Anmeldung (use-credentials), kein fremdes Skript",
       r.status_code == 200 and 'crossorigin="use-credentials"' in html
       and "<script src" not in html and not re.search(r"(src|href)=.https?:", html), html[:300])
    r = get("/m/manifest.webmanifest", "root", "server_admin")
    man = json.loads(r.get_data(as_text=True))
    ok("Manifest: Bereich /m/, eigenständig, zwei Symbole",
       man["scope"] == "/m/" and man["display"] == "standalone" and len(man["icons"]) == 3, man)
    r = get("/m/icon-192.png", "root", "server_admin")
    ok("Symbol ist ein PNG", r.get_data()[:8] == b"\x89PNG\r\n\x1a\n")
    ok("anderes Symbol → 404", get("/m/icon-77.png", "root", "server_admin").status_code == 404)
    r = get("/m/sw.js", "root", "server_admin")
    ok("Service Worker: JavaScript, fasst /m/api nicht an",
       "javascript" in r.headers["Content-Type"] and "/m/api/" in r.get_data(as_text=True))

    # Where am I (Jörg, 29.11.): the node's alias for its operators only
    portal.node_identity_view = lambda: {"alias": "oaapx07", "alias_set": True}
    html = get("/m/", "root", "server_admin").get_data(as_text=True)
    man = json.loads(get("/m/manifest.webmanifest", "root", "server_admin").get_data(as_text=True))
    ok("server_admin: Knotenalias in Titel, Kopfzeile und Name unter dem Symbol",
       "<title>Lage · oaapx07</title>" in html and 'id="sub">oaapx07<' in html
       and man["short_name"] == "oaapx07" and man["name"] == "Lage · oaapx07", man)
    html = get("/m/", "vera", "tenant_admin").get_data(as_text=True)
    man = json.loads(get("/m/manifest.webmanifest", "vera", "tenant_admin").get_data(as_text=True))
    ok("tenant_admin: sein Mandant im Namen, der Knotenalias nirgends",
       "oaapx07" not in html and "oaapx07" not in json.dumps(man)
       and man["name"].startswith("Lage · ") and man["name"] != "OAAP Lage", man)
    i_root = get("/m/icon-192.png", "root", "server_admin").get_data()
    i_vera = get("/m/icon-192.png", "vera", "tenant_admin").get_data()
    ok("Symbol: Farbe je Ort (Knoten des Betreibers, Mandant der Verwalterin)",
       i_root != i_vera and i_root[1:4] == b"PNG")
    html = get("/m/", "root", "server_admin").get_data(as_text=True)
    ok("Kopfzeile in der Farbe des Knotens", mv_mod.colour_hex("oaapx07") in html
       and mv_mod.colour_hex("oaapx07") != mv_mod.colour_hex("oaapx01"))
    ok("zwei Knoten, zwei Farben", mv_mod.icon_colour("oaapx01") != mv_mod.icon_colour("oaapx02"))
    ok("Seite: Gruppen je Mandant aufklappbar, Sprung in den Store",
       "details.grp" in html and "/store?care=update" in html and "/store/laeufe" in html)

    j = get("/m/api/lage", "root", "server_admin").get_json()
    ok("server_admin am Knoten: Sicht node mit beiden Instanzen",
       j["ok"] and j["who"]["scope"] == "node" and sorted(j["view"]["instances"]) == ["app", "web"],
       j)
    j = get("/m/api/lage", "vera", "tenant_admin").get_json()
    ok("tenant_admin: nur sein Mandant", j["ok"] and j["who"]["scope"] == "t-club"
       and sorted(j["view"]["instances"]) == ["web"], j)
    r = get("/m/api/lage", "uli", "user")
    ok("ohne Verwalterrolle: 403 mit Satz", r.status_code == 403
       and "server_admin" in r.get_json()["error"], r.get_data(as_text=True))
    PLACE["tid"] = tid
    r = get("/m/api/lage", "vera", "tenant_admin")
    ok("tenant_admin am Ort eines anderen Mandanten: 403", r.status_code == 403)
    j = get("/m/api/lage", "root", "server_admin").get_json()
    ok("server_admin am Ort eines Mandanten: dessen Sicht", j["who"]["scope"] == tid, j["who"])
    PLACE["tid"] = None
    os.remove(os.path.join(m.SITUATION_DIR, "node.json"))
    j = get("/m/api/lage", "root", "server_admin").get_json()
    ok("noch keine Lage: ok, ohne Sicht, mit Hinweis", j["ok"] and j["view"] is None and j["note"], j)

    # The phone makes short links (Jörg, 29.11.): tenant_admin, at the tenant's service
    print("=== Portal: Kurzlink vom Handy ===")
    portal.REGISTRY = m.REGISTRY
    j = get("/m/api/lage", "vera", "tenant_admin").get_json()
    ok("ohne Kurzlinkdienst: kein Knopf, mit Satz", j["shortlinks"]["ok"] is False
       and "Kurzlinkdienst" in j["shortlinks"]["why"], j["shortlinks"])
    t = m.load_tenants()
    t["t-club"]["shortlinks"] = {"instance": "web"}
    m.save_tenants(t)
    j = get("/m/api/lage", "vera", "tenant_admin").get_json()
    ok("mit Kurzlinkdienst: Knopf und Kanäle", j["shortlinks"]["ok"] is True
       and ["social", "Soziale Medien"] in j["shortlinks"]["channels"], j["shortlinks"])
    j = get("/m/api/lage", "root", "server_admin").get_json()
    ok("server_admin am Knoten: keine Kurzlinks (je Mandant)", j["shortlinks"]["ok"] is False, j["shortlinks"])
    SENT = []

    def fake_queue(name, payload, wait):
        SENT.append((name, payload))
        return {"ok": True, "message": f"new short link https://go.verein.de/v/ab12 -> {payload['target']}"}
    portal._queue_and_wait = fake_queue

    def post(user, roles, body, origin=None):
        h = {"X-OAAP-User": user, "X-OAAP-Roles": roles}
        if origin:
            h["Origin"] = origin
        return c.post("/m/api/kurzlink", json=body, headers=h)
    r = post("vera", "tenant_admin", {"target": "https://verein.de/fest", "title": " Post  Fest ",
                                      "channel": "social"})
    j = r.get_json()
    ok("tenant_admin legt an: Link, QR, beim Dienst als Quelle",
       r.status_code == 200 and j["ok"] and j["url"] == "https://go.verein.de/v/ab12"
       and j["qr"].startswith("<svg") and SENT and SENT[-1][0] == "web"
       and SENT[-1][1] == {"action": "shortlinks", "op": "create", "target": "https://verein.de/fest",
                           "channel": "social", "title": "Post Fest"}, (r.status_code, j, SENT))
    n = len(SENT)
    ok("fremde Herkunft: 403, nichts angelegt",
       post("vera", "tenant_admin", {"target": "https://x.de"}, origin="https://evil.example").status_code == 403
       and len(SENT) == n)
    ok("ohne Verwalterrolle: 403", post("uli", "user", {"target": "https://x.de"}).status_code == 403
       and len(SENT) == n)
    ok("server_admin am Knoten: 409 mit Satz",
       post("root", "server_admin", {"target": "https://x.de"}).status_code == 409 and len(SENT) == n)
    ok("Ziel ohne https: 400", post("vera", "tenant_admin", {"target": "http://x.de"}).status_code == 400)
    ok("unbekannter Kanal: 400",
       post("vera", "tenant_admin", {"target": "https://x.de", "channel": "fax"}).status_code == 400
       and len(SENT) == n)
    portal._queue_and_wait = lambda name, payload, wait: {"ok": False, "message": "the target must be an https:// address"}
    r = post("vera", "tenant_admin", {"target": "https://x.de"})
    ok("Absage des Dienstes kommt als Satz an", r.status_code == 422 and "https" in r.get_json()["error"])
    html = get("/m/", "vera", "tenant_admin").get_data(as_text=True)
    ok("Seite: Bildschirm Kurzlink mit Teilen", 'id="navlink"' in html and "navigator.share" in html)

print("=== Der Test beißt ===")
saved = situation.views_today
situation.views_today = lambda stats, now: (400, None, 0)
v = situation.build(base_inputs(stats={"shop": stats_flat(100, today=400)}))
ok("ohne den Vergleich mit der eigenen Geschichte fehlt die Abweichung",
   not any("heute" in e["text"] for e in v["node"]["deviations"]))
situation.views_today = saved
saved = situation.pick
situation.pick = lambda role, own, place, t: ("node", None)
if portal is not None:
    j = get("/m/api/lage", "vera", "tenant_admin").get_json()
    ok("ohne die Rollenregel sähe ein tenant_admin den Knoten (die Prüfung oben hält sie)",
       j["who"]["scope"] == "node")
situation.pick = saved

for f in failed:
    print("FAILED:", f)
print(f"\n{'OK' if not fails else f'{fails} FAIL'}")
sys.exit(1 if fails else 0)
