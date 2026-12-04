#!/usr/bin/env python3
"""Handy, Stufe 4, erster Teil (RFC-0142 §8, RFC-0144 §4, §21).

Was diese Datei verteidigt:

    Der Bildschirm „Kampagnen“: was die Kurzlinks und Kampagnen taten,
    die diese Person lesen darf -- die Verwalter des Mandanten alles
    seines Mandanten, eine gebundene Person nur die Links und
    Kampagnen IHRER Instanzen (eine Gruppe je Instanz). Nur Zahlen.
    Pausieren, Fortsetzen, Umleiten vom Handy: mit Fingerabdruck, nur
    ein Link, den diese Instanz besitzt, und nur so, wie das Handy ihn
    sah (Adresse, beim Umleiten das alte Ziel). Darf: wer die Instanz
    verwaltet oder dort Verantwortliche ist; ein Link aus der eigenen
    Oberfläche des Dienstes (ohne Besitzer) wird dort geändert.
    Kurzlinks anlegen jetzt auch für Zuständige: die Verantwortliche
    legt ihn für IHRE Instanz an (Besitzer = diese Instanz), nie für
    eine fremde, nie für eine Generalprobe.

Aufruf: python3 test/test_mobile_part4.py (braucht flask; fehlt es: SKIP
für den Portal-Teil).
"""
import importlib
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.join(HERE, "..", "platform", "services")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-mob4-")
sys.path.insert(0, SERVICES)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:400]}")


import mobile_actions as ma  # noqa: E402

# ------------------------------------------------------------------ rules
print("=== mobile_actions: die drei Kurzlink-Aktionen ===")
p, why = ma.clean("shortlink-pause", {"link": "L1", "url": "https://go.x/a", "extra": 1})
ok("Pausieren: genau Link und Adresse", p == {"link": "L1", "url": "https://go.x/a"} and not why, p)
ok("ein Link mit Schrägstrich ist keiner", ma.clean("shortlink-pause", {"link": "a/b"})[0] is None)
ok("ohne Link: abgelehnt", ma.clean("shortlink-resume", {"url": "x"})[0] is None)
RT = {"link": "L1", "url": "https://go.x/a", "from": "https://club.example/alt",
      "to": "https://club.example/neu"}
p, why = ma.clean("shortlink-retarget", RT)
ok("Umleiten: Link, Adresse, altes und neues Ziel", p == RT and not why, (p, why))
for bad, label in (("http://club.example/", "http statt https"), ("https://club.example/a b", "mit Leerzeichen"),
                   ("https://" + "a" * 2000, "über 2000 Zeichen"), ("", "leer"), (None, "fehlt"),
                   ("javascript:alert(1)", "kein https")):
    ok(f"Umleiten: neues Ziel {label} -> abgelehnt",
       ma.clean("shortlink-retarget", dict(RT, to=bad))[0] is None)
t = ma.title("shortlink-retarget", RT)
ok("der Satz der Frage nennt Link, von → nach",
   "https://go.x/a" in t and "club.example/alt → https://club.example/neu" in t, t)
ok("Pausieren/Fortsetzen: eigene Sätze",
   ma.title("shortlink-pause", RT).startswith("Kurzlink pausieren: https://go.x/a")
   and ma.title("shortlink-resume", RT).startswith("Kurzlink fortsetzen"))
ok("ein anderes Ziel ist eine andere Bestätigung",
   ma.digest("club-web", "shortlink-retarget", RT)
   != ma.digest("club-web", "shortlink-retarget", dict(RT, to="https://evil.example/")))
ok("die Instanz ist der Besitzer des Links (keine Aktion des Knotens)",
   ma.instance_of("shortlink-pause", "club-web") == ("club-web", "")
   and not (set(ma.SHORTLINK_OPS) & ma.NODE_ACTIONS) and set(ma.SHORTLINK_OPS) <= set(ma.ACTIONS))
ok("Zuordnung zur Spool-Operation", ma.SHORTLINK_OPS == {"shortlink-pause": "pause",
                                                         "shortlink-resume": "resume",
                                                         "shortlink-retarget": "retarget"})

# ------------------------------------------------------------------ portal
print("=== Portal ===")
try:
    import flask  # noqa: F401
except ImportError as e:
    print("SKIP  Portal:", e)
    flask = None
if flask is not None:
    import bindings  # noqa: E402
    import situation  # noqa: E402
    sys.path.insert(0, os.path.join(SERVICES, "portal"))
    sys.modules.pop("app", None)
    portal = importlib.import_module("app")
    import mobile_view as mv  # noqa: E402

    TEN = {"t-def": {}, "t-club": {"shortlinks": {"instance": "club-links"}}}

    def resolve(t):
        t = t or "t-def"
        return t if t in TEN else None
    INSTS = {
        "club-links": {"tenant": "t-club", "app_id": "wegweiser", "channel": "production"},
        "club-web": {"tenant": "t-club", "channel": "production",
                     "people": [{"person": "anna", "role": "owner"},
                                {"person": "otto", "role": "observer"}]},
        "club-shop": {"tenant": "t-club", "channel": "production",
                      "people": [{"person": "anna", "role": "caretaker"}]},
        "club-probe": {"tenant": "t-club", "rehearsal": True,
                       "people": [{"person": "anna", "role": "owner"}]},
        "web": {"tenant": "t-def", "channel": "production",
                "people": [{"person": "anna", "role": "owner"}]},
    }
    USERS = [{"username": "joerg", "tenant": "t-def", "roles": ["server_admin"], "active": True},
             {"username": "vera", "tenant": "t-club", "roles": ["tenant_admin"], "active": True},
             {"username": "anna", "tenant": "t-club", "roles": ["user"], "active": True},
             {"username": "otto", "tenant": "t-club", "roles": ["user"], "active": True},
             {"username": "paul", "tenant": "t-club", "roles": ["user"], "active": True}]
    H = {"last7": 9, "prev7": 1, "total": 10, "best": ["2026-12-02", 5], "series": list(range(30))}
    CAMP = [{"key": "sommer", "title": "Sommer", "depth": 1, "parent": "", "archived": False, **H},
            {"key": "flyer", "title": "Flyer", "depth": 2, "parent": "sommer", "archived": False, **H},
            {"key": "alt", "title": "Alt", "depth": 1, "archived": True, "last7": 0, "prev7": 0,
             "total": 3, "best": ["", 0], "series": []}]
    LINKS = [
        {"id": "L1", "url": "https://go.x/a", "target_url": "https://club.example/sommer",
         "title": "Flyer", "channel": "print", "owner": "club-web", "disabled": False,
         "campaign": "Flyer", "today_calls": 3, "history": H},
        {"id": "L2", "url": "https://go.x/b", "target_url": "https://club.example/shop",
         "title": "", "channel": "social", "owner": "club-shop", "disabled": True,
         "campaign": "", "today_calls": 0, "history": None},
        {"id": "L3", "url": "https://go.x/c", "target_url": "https://elsewhere.example/",
         "title": "aus der Oberfläche", "channel": "", "owner": "", "disabled": False},
        {"id": "L4", "url": "https://go.x/d", "target_url": "https://club.example/",
         "title": "vom Handy", "channel": "social", "owner": "club-links", "disabled": False},
        {"id": "L5", "url": "https://go.x/e", "target_url": "https://club.example/probe",
         "title": "", "channel": "", "owner": "club-probe", "disabled": False},
    ]
    SV = {"tenants": {"t-club": {"usable": True, "history_through": "2026-12-03",
                                 "campaigns": CAMP, "campaigns_by_owner": {"club-web": CAMP[:2]},
                                 "links": LINKS}}}
    portal._shortlinks_view = lambda: SV
    portal.load_instances = lambda: INSTS
    portal.identity_users = lambda: USERS
    portal.load_tenants = lambda: TEN
    portal.resolve_tenant = resolve
    portal.caller_record = lambda: next((u for u in USERS
                                         if u["username"] == portal.caller_name()), None)
    portal.host_tenant_scope = lambda host: ("", True)
    portal._mobile_node = lambda: ""
    portal.tenant_name = lambda t: {"t-club": "Club"}.get(t, t)
    portal.care_facts = lambda: {}
    portal._deploy_now = lambda name: False
    VIEW = {"scope": "t-club", "label": "Club", "instances": {k: {"tenant": "t-club"} for k in INSTS
                                                             if k != "web"},
            "unusual": [], "deviations": [], "happened": [], "coming": [], "tenants": {}}
    portal.situation_view = lambda scope: dict(VIEW, scope=scope)
    SENT = []
    ANSWER = {"res": {"ok": True, "message": "ok"}}

    def fake_queue(name, payload, wait):
        SENT.append((name, payload))
        return ANSWER["res"]
    portal._queue_and_wait = fake_queue
    pc = portal.app.test_client()
    HOST = "oaap-test.example"

    def hh(user, roles):
        return {"X-OAAP-User": user, "X-OAAP-Roles": roles, "Host": HOST}
    AN, OT, PA, VE, JO = (hh("anna", "user"), hh("otto", "user"), hh("paul", "user"),
                          hh("vera", "tenant_admin"), hh("joerg", "server_admin,user"))

    print("=== Portal: wer was im Bildschirm Kampagnen darf (/m/api/lage) ===")
    sl = pc.get("/m/api/lage", headers=AN).get_json()["shortlinks"]
    ok("Verantwortliche: lesen und anlegen -- nur für ihre Instanz club-web",
       sl["read"] and sl["ok"] and [k for k, _n in sl["instances"]] == ["club-web"], sl)
    ok("... nicht als Betreuerin (club-shop), nicht in der Generalprobe, nicht beim fremden Mandanten",
       all(k not in [x[0] for x in sl["instances"]] for k in ("club-shop", "club-probe", "web")))
    sl = pc.get("/m/api/lage", headers=OT).get_json()["shortlinks"]
    ok("Beobachter: lesen, nicht anlegen, mit Satz",
       sl["read"] and not sl["ok"] and sl["instances"] == [] and "Verantwortlichen" in sl["why"], sl)
    sl = pc.get("/m/api/lage", headers=VE).get_json()["shortlinks"]
    ok("tenant_admin: lesen und anlegen beim Dienst", sl["read"] and sl["ok"] and sl.get("service"))
    sl = pc.get("/m/api/lage", headers=JO).get_json()["shortlinks"]
    ok("server_admin in der Knotensicht: nichts (je Mandant)", not sl["read"] and not sl["ok"])
    TEN["t-club"] = {}
    sl = pc.get("/m/api/lage", headers=AN).get_json()["shortlinks"]
    ok("Mandant ohne Kurzlinkdienst: auch die Verantwortliche liest nichts",
       not sl["read"] and not sl["ok"] and "keinen Kurzlinkdienst" in sl["why"], sl)
    TEN["t-club"] = {"shortlinks": {"instance": "club-links"}}

    print("=== Portal: /m/api/kampagnen ===")
    j = pc.get("/m/api/kampagnen", headers=VE).get_json()
    g = (j.get("groups") or [{}])[0]
    ok("tenant_admin: eine Gruppe, der Mandant, alle Links", j["ok"] and len(j["groups"]) == 1
       and g["title"] == "Club" and [x["id"] for x in g["links"]] == ["L1", "L2", "L3", "L4", "L5"], j)
    may = {x["id"]: x["may"] for x in g["links"]}
    ok("... ändern darf er Links seiner Instanzen, nicht den ohne Besitzer, nicht den der Generalprobe",
       may == {"L1": True, "L2": True, "L3": False, "L4": True, "L5": False}, may)
    l1 = g["links"][0]
    ok("... je Link: heute, 7 Tage gegen davor, bester Tag, 14 Tage, Kanal deutsch",
       (l1["today"], l1["last7"], l1["prev7"], l1["best"], len(l1["series"]), l1["series"][-1],
        l1["channel"]) == (3, 9, 1, ["2026-12-02", 5], 14, 29, "Druck"), l1)
    ok("... ein Link ohne Verlauf: Nullen, keine Ausnahme",
       g["links"][1]["last7"] == 0 and g["links"][1]["series"] == [] and g["links"][1]["paused"])
    ok("... die Kampagnen des Mandanten, mit Tiefe; Stand der Zahlen",
       [c["key"] for c in g["campaigns"]] == ["sommer", "flyer", "alt"]
       and g["campaigns"][1]["depth"] == 2 and j["through"] == "2026-12-03", g["campaigns"])
    ok("... nur Zahlen: keine Besucherdaten außer Zählern",
       set(l1) == {"id", "url", "target", "title", "channel", "campaign", "owner", "paused", "today",
                   "last7", "prev7", "total", "best", "series", "may"}, sorted(l1))
    j = pc.get("/m/api/kampagnen", headers=AN).get_json()
    ok("gebunden: eine Gruppe je eigener Instanz mit Links (club-probe zählt mit, web nicht)",
       [x["instance"] for x in j["groups"]] == ["club-probe", "club-shop", "club-web"], j)
    gs = {x["instance"]: x for x in j["groups"]}
    ok("... nur die Links der Instanz, nicht L3/L4",
       [x["id"] for x in gs["club-web"]["links"]] == ["L1"]
       and [x["id"] for x in gs["club-shop"]["links"]] == ["L2"])
    ok("... ändern als Verantwortliche ja, als Betreuerin nein, in der Generalprobe nein",
       gs["club-web"]["links"][0]["may"] and not gs["club-shop"]["links"][0]["may"]
       and not gs["club-probe"]["links"][0]["may"])
    ok("... die Kampagnen nur dessen, was IHRE Links taten",
       [c["key"] for c in gs["club-web"]["campaigns"]] == ["sommer", "flyer"]
       and gs["club-shop"]["campaigns"] == [])
    j = pc.get("/m/api/kampagnen", headers=OT).get_json()
    ok("Beobachter: club-web lesen, nichts ändern",
       [x["instance"] for x in j["groups"]] == ["club-web"] and not j["groups"][0]["links"][0]["may"])
    r = pc.get("/m/api/kampagnen", headers=PA)
    ok("ohne Bindung: 403", r.status_code == 403)
    j = pc.get("/m/api/kampagnen", headers=JO).get_json()
    ok("server_admin in der Knotensicht: keine Gruppe, ein Satz",
       j["groups"] == [] and "je Mandant" in j["why"])
    SV["tenants"]["t-club"]["error"] = "links: 502"
    j = pc.get("/m/api/kampagnen", headers=VE).get_json()
    ok("Dienst antwortet nicht: der Satz steht über den Zahlen",
       "nicht geantwortet" in j["groups"][0]["problem"])
    del SV["tenants"]["t-club"]["error"]

    print("=== Portal: Pausieren, Fortsetzen, Umleiten (/m/api/aktion) ===")

    def act(h, inst, action, params, confirm=None):
        payload, _w = ma.clean(action, params)
        hdr = dict(h)
        hdr[portal.MOBILE_CONFIRMED_HEADER] = confirm or ma.digest(inst, action, payload or {})
        return pc.post("/m/api/aktion", json={"instance": inst, "action": action,
                                              "params": params}, headers=hdr)
    P1 = {"link": "L1", "url": "https://go.x/a"}
    R1 = dict(P1, **{"from": "https://club.example/sommer", "to": "https://club.example/herbst"})
    ANSWER["res"] = {"ok": True, "message": "https://go.x/a is paused"}
    del SENT[:]
    r = act(AN, "club-web", "shortlink-pause", P1)
    ok("Verantwortliche pausiert ihren Link: die Spool-Tür shortlinks, via mobile",
       r.status_code == 200 and SENT == [("club-web", {"action": "shortlinks", "op": "pause",
                                                       "link": "L1", "via": "mobile"})]
       and "Kurzlink pausieren" in r.get_json()["message"], (r.get_json(), SENT))
    r = act(AN, "club-web", "shortlink-retarget", R1)
    ok("... und leitet ihn um (das neue Ziel geht mit)",
       r.status_code == 200 and SENT[-1] == ("club-web", {"action": "shortlinks", "op": "retarget",
                                                          "link": "L1", "target": R1["to"],
                                                          "via": "mobile"}), SENT[-1])
    n = len(SENT)
    r = act(AN, "club-web", "shortlink-retarget", dict(R1, **{"from": "https://club.example/vorher"}))
    ok("ein altes Ziel, das nicht mehr stimmt: 409, nichts gesendet",
       r.status_code == 409 and len(SENT) == n and "geändert" in r.get_json()["error"])
    r = act(AN, "club-web", "shortlink-pause", dict(P1, url="https://go.x/zz"))
    ok("eine andere Adresse als die des Links: 409", r.status_code == 409 and len(SENT) == n)
    r = act(VE, "club-shop", "shortlink-pause", P1)
    ok("der Link einer anderen Instanz unter dieser: 409, nichts gesendet",
       r.status_code == 409 and len(SENT) == n and "nicht (mehr)" in r.get_json()["error"])
    r = act(AN, "club-shop", "shortlink-pause", {"link": "L2", "url": "https://go.x/b"})
    ok("als Betreuerin: 403", r.status_code == 403 and len(SENT) == n)
    r = act(OT, "club-web", "shortlink-pause", P1)
    ok("als Beobachter: 403", r.status_code == 403 and len(SENT) == n)
    r = act(PA, "club-web", "shortlink-pause", P1)
    ok("ohne Bindung: 403", r.status_code == 403 and len(SENT) == n)
    r = act(AN, "club-web", "shortlink-retarget", R1,
            confirm=ma.digest("club-web", "shortlink-retarget", dict(R1, to="https://evil.example/")))
    ok("bestätigt war ein anderes Ziel: 403", r.status_code == 403 and len(SENT) == n)
    r = act(VE, "club-links", "shortlink-resume", {"link": "L4", "url": "https://go.x/d"})
    ok("tenant_admin: den Link vom Handy (Besitzer = Dienst) fortsetzen",
       r.status_code == 200 and SENT[-1][0] == "club-links" and SENT[-1][1]["op"] == "resume")
    ANSWER["res"] = {"ok": False, "message": "this instance has no such short link"}
    r = act(VE, "club-web", "shortlink-pause", P1)
    ok("der Knoten findet ihn nicht: ein deutscher Satz", r.status_code == 409
       and "hat den Kurzlink nicht" in r.get_json()["error"], r.get_json())
    ANSWER["res"] = {"ok": True, "message": "ok"}

    print("=== Portal: Kurzlink anlegen als Verantwortliche (/m/api/kurzlink) ===")

    def make(h, **body):
        return pc.post("/m/api/kurzlink", json=dict({"target": "https://club.example/x",
                                                     "title": "Post", "channel": "social"}, **body),
                       headers=h)
    ANSWER["res"] = {"ok": True, "message": "new short link https://go.x/n -> https://club.example/x"}
    del SENT[:]
    r = make(AN, instance="club-web")
    ok("für ihre Instanz: der Auftrag geht an club-web (Besitzer), die Adresse kommt zurück",
       r.status_code == 200 and SENT and SENT[-1][0] == "club-web"
       and SENT[-1][1]["op"] == "create" and r.get_json()["url"] == "https://go.x/n", (r.get_json(), SENT))
    n = len(SENT)
    for inst, label in (("club-shop", "als Betreuerin"), ("club-probe", "Generalprobe"),
                        ("web", "fremder Mandant"), ("club-links", "der Dienst selbst"), ("", "ohne Instanz")):
        r = make(AN, instance=inst)
        ok(f"... {label}: 403, nichts gesendet", r.status_code == 403 and len(SENT) == n)
    r = make(OT, instance="club-web")
    ok("Beobachter: 403", r.status_code == 403 and len(SENT) == n)
    r = make(VE)
    ok("tenant_admin: wie bisher beim Dienst", r.status_code == 200 and SENT[-1][0] == "club-links")
    r = make(VE, instance="club-web")
    ok("... eine mitgeschickte Instanz ändert für Verwalter nichts", SENT[-1][0] == "club-links")

    page = mv.page("OAAP Lage", "Lage")
    ok("App: Reiter Kampagnen, sichtbar zum Lesen oder Anlegen",
       ">Kampagnen</button>" in page and "const slOn=()=>!!(sl&&(sl.ok||sl.read))" in page)
    ok("App: holt die Kampagnen, wenn der Bildschirm öffnet",
       "'/m/api/kampagnen'" in page and "if(view==='link'&&!linkForm&&!made)fetchCamp()" in page)
    ok("App: Pausieren/Umleiten mit Fingerabdruck, Antwort am Link",
       "'shortlink-retarget',{link:l.id,url:l.url,from:l.target,to:v},mk" in page
       and "pend.mk===mk" in page and "actMsg[x.mk]=m" in page)
    ok("App: Anlegen für die eigene Instanz", "fld('Für die Instanz',inst)" in page
       and "body.instance=inst.value" in page)

print()
print(f"{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
