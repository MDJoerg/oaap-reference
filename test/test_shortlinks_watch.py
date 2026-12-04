#!/usr/bin/env python3
"""Being told about short links, RFC-0144 stage 3 (reference 0.1.424).

  1. the rules (services/shortlinks_watch.py): the 14-day mean, the surge
     bar (50 and three times), once per link and day, a paused link is not
     told; a check's record (two failed days in a row, a second check on
     the same day does not count twice, a new target starts afresh, an
     answer resets), which links are checked (active, https, at most 200,
     the oldest first), the link.dead condition (the target it points to
     now);
  2. the catalogue, the people bound to the instance, the portal page;
  3. the node: link.surge from the view once a day, to the owner (else the
     service); the daily check starts after 01:00 UTC once, and again only
     after two hours; HEAD, and GET where HEAD is refused;
  4. the matter: two failed days open link.dead, a retarget whose target
     answers closes it (with „Behoben“), a pause closes it without, a
     service that does not answer keeps it open.

What this file cannot check: real targets, a real mail -- measured on
oaap-test.

Run: python3 test/test_shortlinks_watch.py
"""
import calendar
import datetime
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-slwatch-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
import appctl as a                                             # noqa: E402
import bindings                                                # noqa: E402
import notify                                                  # noqa: E402
import shortlinks_watch as sw                                  # noqa: E402

a.reload_gateway = lambda: None
a.refresh_cases_sites = lambda: False
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


print("=== 1. die Regeln ===")
DAYS = {f"2026-12-{d:02d}": {"links": {"L1": {"c": 10}}} for d in range(1, 15)}
ok("Mittel der 14 Tage vor heute", sw.mean_before(DAYS, "L1", "2026-12-15") == 10.0)
ok("... heute zählt nicht mit", sw.mean_before(dict(DAYS, **{"2026-12-15": {"links": {"L1": {"c": 999}}}}),
                                               "L1", "2026-12-15") == 10.0)
ok("... ein fehlender Tag zählt 0", sw.mean_before({"2026-12-14": {"links": {"L1": {"c": 14}}}},
                                                   "L1", "2026-12-15") == 1.0)
ok("hebt ab: 50 bei Mittel 0", sw.surging(50, 0))
ok("... 49 nie", not sw.surging(49, 0))
ok("... 50 bei Mittel 17 nicht (dreimal wären 51)", not sw.surging(50, 17) and sw.surging(51, 17))
L = [{"id": "L1", "today_calls": 60, "url": "https://go.example/k/a", "title": "Flyer"},
     {"id": "L2", "today_calls": 60, "disabled": True},
     {"id": "L3", "today_calls": 20}]
hit = sw.surges(L, {}, {}, "2026-12-15")
ok("Kandidaten: nur der aktive Link über der Schwelle", [h[0]["id"] for h in hit] == ["L1"], hit)
ok("... schon gemeldet heute: nicht noch einmal", sw.surges(L, {}, {"L1": "2026-12-15"}, "2026-12-15") == [])
ok("... gestern gemeldet: heute wieder", len(sw.surges(L, {}, {"L1": "2026-12-14"}, "2026-12-15")) == 1)
ok("... nur die Marken von heute bleiben", sw.told_trim({"L1": "2026-12-14", "L2": "2026-12-15"},
                                                        "2026-12-15") == {"L2": "2026-12-15"})
ok("lebt: 200, 301, 303; tot: 404, 500, keine Antwort",
   all(sw.alive(s) for s in (200, 301, 303, 399)) and not any(sw.alive(s) for s in (404, 410, 500, 0)))
r1 = sw.record({}, "https://x.example/a", "2026-12-14", 404, "", "T1")
ok("erste Prüfung 404: ein Fehlschlag, seit", r1["fails"] == 1 and r1["since"] == "T1", r1)
r1b = sw.record(r1, "https://x.example/a", "2026-12-14", 404, "", "T2")
ok("... am selben Tag noch einmal: zählt nicht doppelt", r1b["fails"] == 1 and r1b["since"] == "T1", r1b)
r2 = sw.record(r1b, "https://x.example/a", "2026-12-15", 0, "timeout", "T3")
ok("... am nächsten Tag: zwei, seit bleibt", r2["fails"] == 2 and r2["since"] == "T1" and r2["err"] == "timeout", r2)
ok("... antwortet wieder: null", sw.record(r2, "https://x.example/a", "2026-12-15", 200)["fails"] == 0)
r3 = sw.record(r2, "https://x.example/b", "2026-12-15", 404, "", "T4")
ok("... neues Ziel fängt neu an", r3["fails"] == 1 and r3["since"] == "T4", r3)
r4 = sw.record(r1, "https://x.example/a", "2026-12-14", 200)
ok("... am selben Tag erst 404, dann 200: null", r4["fails"] == 0 and r4["since"] == "", r4)
many = [{"id": f"L{i:03d}", "target_url": "https://x.example/", "created_at": f"2026-01-01T00:{i % 60:02d}:{i // 60:02d}"}
        for i in range(230)]
many += [{"id": "P", "target_url": "https://x.example/", "disabled": True},
         {"id": "H", "target_url": "http://x.example/"}]
chk, over = sw.to_check(many)
ok("geprüft: höchstens 200, aktive mit https, die ältesten zuerst",
   len(chk) == sw.CHECK_MAX and over == 30 and "P" not in [c["id"] for c in chk]
   and "H" not in [c["id"] for c in chk] and chk[0]["created_at"] <= chk[-1]["created_at"], (len(chk), over))
ok("vergessen, was nicht mehr da ist", sw.checks_trim({"a": {}, "b": {}}, ["b"]) == {"b": {}})
LINK = {"id": "L1", "key": "fly", "url": "https://go.example/k/fly", "title": "Flyer",
        "target_url": "https://x.example/a"}
C2 = {"L1": dict(r2)}
d = sw.dead([LINK], C2, lambda l: "web")
ok("tot: zwei Tage, Ziel wie jetzt -> link.dead/L1 an web",
   list(d) == ["link.dead/L1"] and d["link.dead/L1"]["instanz"] == "web"
   and d["link.dead/L1"]["kurz"] == "fly" and d["link.dead/L1"]["began"] == "T1", d)
ok("... Text nennt Ziel, Antwort und den Weg zum Umleiten",
   "https://x.example/a" in d["link.dead/L1"]["text"] and "keine Antwort" in d["link.dead/L1"]["text"]
   and "umleiten" in d["link.dead/L1"]["text"])
ok("... ein Tag reicht nicht", sw.dead([LINK], {"L1": r1}, lambda l: "web") == {})
ok("... schon umgeleitet (anderes Ziel): nicht tot",
   sw.dead([dict(LINK, target_url="https://x.example/neu")], C2, lambda l: "web") == {})
ok("... pausiert: nicht tot", sw.dead([dict(LINK, disabled=True)], C2, lambda l: "web") == {})

print("\n=== 2. Katalog, Zuständige, Portal ===")
cs, cd = notify.CATALOGUE.get("link.surge") or {}, notify.CATALOGUE.get("link.dead") or {}
ok("link.surge: Ereignis, Mandant, Betrieb", cs.get("matter") is False and cs.get("scope") == "tenant"
   and cs.get("category") == "operations", cs)
ok("link.dead: Lage ohne Erinnerung, Mandant, Betrieb", cd.get("matter") is True and cd.get("scope") == "tenant"
   and cd.get("category") == "operations" and notify.remind_hours("link.dead") is None, cd)
ok("die Zuständigen hören beide", {"link.surge", "link.dead"} <= set(bindings.NOTIFY_TYPES)
   and all(t in bindings.NOTIFY_TITLES for t in bindings.NOTIFY_TYPES))
ok("... Betreuer ja, Beobachter nur eingeschaltet",
   bindings.hears({"role": "caretaker"}, "link.dead") and not bindings.hears({"role": "observer"}, "link.dead")
   and bindings.hears({"role": "observer", "notify": {"link.surge": True}}, "link.surge"))
ok("die Mail zeigt auf den Reiter Kurzlinks",
   a.NOTIFY_PAGES.get("link.dead") == a.NOTIFY_PAGES.get("link.surge") == "/instances/{instanz}?tab=kurzlinks")
ok("nie nur im Wochenbericht? nein -- es darf auf den Bericht gestellt werden",
   "link.dead" not in notify.NEVER_REPORT_ONLY and "link.surge" not in notify.NEVER_REPORT_ONLY)

print("\n=== 3. der Knoten ===")
os.makedirs(a.APPS_DIR, exist_ok=True)
tid = a.ensure_default_tenant()
reg = a.load_registry()
reg["instances"].update({
    "go": {"app_id": "wegweiser", "name": "go", "tenant": tid, "channel": "production", "version": "0.8.2",
           "container": "oaap-app-go", "svc_port": 8000, "provides": ["shortlinks"]},
    "web": {"app_id": "web", "name": "web", "tenant": tid, "channel": "production", "version": "1",
            "container": "oaap-app-web", "svc_port": 8000}})
a.save_registry(reg)
tenants = a.load_tenants()
tenants[tid]["shortlinks"] = {"instance": "go", "since": "2026-11-28T00:00:00Z", "by": "root"}
a.save_tenants(tenants)

NOW = calendar.timegm(time.strptime("2026-12-15 08:00", "%Y-%m-%d %H:%M"))
TODAY = "2026-12-15"
a._iso_now = lambda: datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc).isoformat(timespec="seconds")
_real_utc_day = a._utc_day
a._utc_day = lambda t=None, back=0: _real_utc_day(t or NOW, back)

LINKS = [{"id": "L1", "key": "fly", "url": "https://go.example/k/fly", "title": "Flyer", "owner": "web",
          "channel": "print", "target_url": "https://web.example/fest", "created_at": "2026-12-01T00:00:00Z"},
         {"id": "L2", "key": "ui", "url": "https://go.example/k/ui", "title": "Aus der Oberfläche", "owner": "",
          "channel": "social", "target_url": "https://web.example/ui", "created_at": "2026-12-02T00:00:00Z"}]
TODAY_CALLS = {"L1": 80, "L2": 70}
ANSWER = {"about": 200}


def fake_http(key, prov, method, path, body=None, source="", timeout=8):
    if ANSWER["about"] != 200:
        return None, None
    if path == "about":
        return 200, {"contract": a.SHORTLINKS_CONTRACT, "area": "k", "hosts": ["https://go.example"]}
    if path == "links" and method == "GET":
        return 200, {"links": [dict(x) for x in LINKS]}
    if path.startswith("links/") and method == "PATCH":
        lid = path.split("/", 1)[1]
        link = next(x for x in LINKS if x["id"] == lid)
        if "target_url" in body:
            link["target_url"] = body["target_url"]
        if "disabled" in body:
            link["disabled"] = body["disabled"]
        return 200, {"link": dict(link)}
    if path.startswith("stats?day="):
        return 200, {"links": [{"id": k, "calls": v, "visitors": v} for k, v in TODAY_CALLS.items()]}
    return 404, None


a.shortlinks_http = fake_http
st = a.shortlinks_store_read(tid)
st["days"] = {f"2026-12-{d:02d}": {"links": {"L1": {"c": 10}, "L2": {"c": 30}}} for d in range(1, 15)}
st["pulled_through"] = "2026-12-14"
a.shortlinks_store_write(tid, st)
ok("die Ansicht ist geschrieben", a.shortlinks_view_write())

EVENTS = []
real_event = a.notify_event


def cap_event(ntype, tid_, instanz="", kurz="", text="", op="event", key="", own=False, dauer=""):
    EVENTS.append({"type": ntype, "tenant": tid_, "instanz": instanz, "kurz": kurz, "text": text,
                   "op": op, "key": key})
    return "x"


a.notify_event = cap_event
SPAWNED = []
a.shortlinks_check_spawn = lambda t: SPAWNED.append(t) or True

out = a.shortlinks_watch_minute(NOW)
sur = [e for e in EVENTS if e["type"] == "link.surge"]
ok("hebt ab: L1 (80 gegen 10 im Mittel), L2 nicht (70 gegen 30)",
   [e["key"] for e in sur] == ["link.surge/L1"] and out.get(tid) == 1, EVENTS)
ok("... an die Besitzer-Instanz, Zahl im Betreff, Text mit Mittel",
   sur and sur[0]["instanz"] == "web" and sur[0]["kurz"] == "80" and "10.0 am Tag" in sur[0]["text"], sur)
EVENTS.clear()
a.shortlinks_watch_minute(NOW + 60)
ok("... in der nächsten Minute nicht noch einmal", not [e for e in EVENTS if e["type"] == "link.surge"], EVENTS)
TODAY_CALLS["L2"] = 95
a.shortlinks_view_write()
a.shortlinks_watch_minute(NOW + 120)
sur = [e for e in EVENTS if e["type"] == "link.surge"]
ok("... ein Link ohne Besitzer: an den Kurzlinkdienst",
   [e["key"] for e in sur] == ["link.surge/L2"] and sur[0]["instanz"] == "go", sur)
ok("... gemerkt in der eigenen Datei, 0600",
   a.shortlinks_watch_read(tid)["told"] == {"L1": TODAY, "L2": TODAY}
   and (os.name == "nt" or os.stat(a.shortlinks_watch_path(tid)).st_mode & 0o077 == 0))
ok("die tägliche Prüfung startet nach 01:00 UTC einmal", SPAWNED == [tid], SPAWNED)
a.shortlinks_watch_minute(NOW + 180)
ok("... und nicht in jeder Minute wieder", SPAWNED == [tid], SPAWNED)
a.shortlinks_watch_minute(NOW + a.SHORTLINKS_CHECK_RESPAWN + 200)
ok("... nach zwei Stunden ohne Ergebnis noch einmal", SPAWNED == [tid, tid], SPAWNED)
SPAWNED.clear()
w = a.shortlinks_watch_read(tid)
w.pop("check_started", None)
a.shortlinks_watch_update(tid, lambda ww: dict(w))
a.shortlinks_watch_minute(calendar.timegm(time.strptime("2026-12-15 00:30", "%Y-%m-%d %H:%M")))
ok("... vor 01:00 UTC nicht", SPAWNED == [], SPAWNED)


class FakeProbe:
    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def get(self, url, limit=0, method="GET"):
        self.asked.append((method, url))
        st_ = self.answers.get((method, url), self.answers.get(url, 200))
        return {"status": st_, "err": "" if st_ else "timeout"}


p = FakeProbe({"https://web.example/fest": 404, ("HEAD", "https://web.example/ui"): 405,
               ("GET", "https://web.example/ui"): 200})
res = a.shortlinks_check_run(tid, probe=p)
ok("Prüfung: zwei Ziele, einer tot", res.get("checked") == 2 and res.get("failed") == 1 and res.get("dead") == [], res)
ok("... HEAD; wer HEAD ablehnt, bekommt ein GET",
   ("HEAD", "https://web.example/fest") in p.asked and ("GET", "https://web.example/ui") in p.asked
   and ("GET", "https://web.example/fest") not in p.asked, p.asked)
ok("... der Tag ist geprüft, kein zweiter Lauf ohne force",
   a.shortlinks_watch_read(tid)["checked"] == TODAY and a.shortlinks_check_run(tid, probe=p)["checked"] == 0)
ok("... noch keine Lage nach einem Tag", "link.dead/L1" not in (a.shortlinks_dead_conditions().get(tid) or {}))

print("\n=== 4. die Lage ===")
NOW += 86400
TODAY = "2026-12-16"
res = a.shortlinks_check_run(tid, probe=FakeProbe({"https://web.example/fest": 0}))
ok("zweiter Tag ohne Antwort: tot", res.get("dead") == ["fly"], res)
now_dt = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc)
EVENTS.clear()
a.notify_matters({}, now_dt)
op = [e for e in EVENTS if e["type"] == "link.dead"]
ok("link.dead geöffnet, an web, mit Mail", [(e["op"], e["key"], e["instanz"]) for e in op]
   == [("open", "link.dead/L1", "web")], op)
EVENTS.clear()
a.notify_matters({}, now_dt + datetime.timedelta(days=2))
ok("... keine Erinnerung", not [e for e in EVENTS if e["type"] == "link.dead"], EVENTS)

ANSWER["about"] = 0
a.shortlinks_view_write()
EVENTS.clear()
a.notify_matters({}, now_dt)
opened = (a._notify_state_rw().get("matters") or {}).get(tid) or {}
ok("Dienst antwortet nicht: die Lage bleibt offen, keine Mail",
   "link.dead/L1" in opened and not [e for e in EVENTS if e["type"] == "link.dead"], EVENTS)
ANSWER["about"] = 200
a.shortlinks_view_write()

a._shortlinks_probe = lambda: FakeProbe({"https://web.example/neu": 200})
msg = a.shortlinks_job("web", reg["instances"]["web"],
                       {"op": "retarget", "link": "L1", "target": "https://web.example/neu"},
                       who="vera", role="owner")
ok("umleiten: das neue Ziel wird gleich geprüft", "the target answers" in msg, msg)
EVENTS.clear()
a.notify_matters({}, now_dt)
cl = [e for e in EVENTS if e["type"] == "link.dead"]
ok("... die Lage schließt mit „Behoben“", [(e["op"], e["key"]) for e in cl] == [("close", "link.dead/L1")], cl)

# again dead, then paused: closes without a mail
LINKS[0]["target_url"] = "https://web.example/fest"
a.shortlinks_view_write()
a.shortlinks_watch_update(tid, lambda ww: dict(ww, checks=dict(ww["checks"], L1={
    "target": "https://web.example/fest", "day": TODAY, "status": 404, "err": "", "fails": 2, "since": "T"})))
EVENTS.clear()
a.notify_matters({}, now_dt)
ok("noch einmal tot: offen", [e["op"] for e in EVENTS if e["type"] == "link.dead"] == ["open"], EVENTS)
a.shortlinks_job("web", reg["instances"]["web"], {"op": "pause", "link": "L1"}, who="vera", role="owner")
EVENTS.clear()
a.notify_matters({}, now_dt)
ok("... pausiert: die Lage geht, ohne „Behoben“",
   "link.dead/L1" not in ((a._notify_state_rw().get("matters") or {}).get(tid) or {})
   and not [e for e in EVENTS if e["type"] == "link.dead"], EVENTS)

print("\n=== 5. Quelltext ===")
SRC = open(os.path.join(HERE, "..", "platform", "appctl.py"), encoding="utf-8").read()
ok("der Minutenlauf ruft die Wache", "shortlinks_watch_minute()" in SRC)
ok("oaap tenant shortlinks <mandant> check", 'if want == "check":' in SRC)
ok("die ehrliche Kennung des Seiten-Checks", "site_check.user_agent(load_external())" in SRC
   and "_shortlinks_probe" in SRC)

a.notify_event = real_event
print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
