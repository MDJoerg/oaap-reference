#!/usr/bin/env python3
"""Handy, Stufe 4, zweiter Teil: die Lesewerkzeuge des Chats (RFC-0142 §7, §21).

Was diese Datei verteidigt:

    A. appctl: jedes MCP-Gateway eines Mandanten bekommt die Quelle der
       Plattform `lage` (wie den Zwilling): Tür = Adresse auf der Site des
       Gateways, Erkundungs-Tür daneben. Die Tür fragt identity mit den
       Rollen, dem Mandanten und dem Scope des Gateways, geht zu
       portal:8000/situation/mcp und SETZT X-OAAP-Lage-Tenant. Eine
       Instanz `lage` mit Tür behält den Namen; Generalprobe: nichts.
    B. lage_door (rein): Katalog für jeden, den die Tür durchlässt; ein
       Aufruf nur für eine Person; vier Werkzeuge, alle nur lesend, mit
       festen Beschreibungen; was sie antworten, ist die Lage dieser
       Person -- heute, die Woche, eine Instanz, die Kampagnen --, mit dem
       Ort des Knopfs (`wo`) und nie einer Aktion. Fehler sind Sätze.
    C. Portal: /situation/mcp nur mit der Kopfzeile der Tür; dieselbe
       Regel wie am Handy (pick_for/only, _mobile_campaigns): Verwalter
       ihren Mandanten, eine gebundene Person IHRE Instanzen, sonst
       nichts; der Ort der Tür engt nur ein. „Frag den Assistenten“: das
       Handy nennt den Chat des Mandanten (nie eine Generalprobe,
       Produktion zuerst), mit angefangener Frage als Entwurf.

Aufruf: python3 test/test_lage_mcp.py (Teil C braucht flask; fehlt es: SKIP).
"""
import importlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.join(HERE, "..", "platform", "services")
DATA = tempfile.mkdtemp(prefix="oaap-lage-mcp-")
os.environ["OAAP_DATA_DIR"] = os.path.join(DATA, "appctl")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, SERVICES)
sys.path.insert(0, os.path.join(SERVICES, "portal"))

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


# ------------------------------------------------------------------ A. appctl
import appctl as a  # noqa: E402

a.reload_gateway = lambda: None
os.makedirs(a.CADDY_APPS_DIR, exist_ok=True)


def record(name, tenant, app_id="crm", port=8101, mcp="", sources=False, **extra):
    c = f"oaap-app-{name}"
    r = {"app_id": app_id, "app_name": app_id, "version": "1.0.0",
         "channel": "production", "port": port, "container": c, "svc_port": 8000,
         "image": f"oaap-app/{app_id}:1.0.0", "tenant": tenant,
         "id": name.replace("-", "")[:12].ljust(12, "x"), "name": name,
         "services": [{"service": "", "container": c, "image": "", "build": "", "port": 8000}],
         "routes": [{"path": "/", "roles": ["user", "admin"]}], "visibility": {},
         "mcp": {"path": mcp} if mcp else {}, "mcp_sources": sources}
    r.update(extra)
    return r


def site(name):
    with open(os.path.join(a.CADDY_APPS_DIR, f"{name}.caddy"), encoding="utf-8") as f:
        return f.read()


def block(body, opener):
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == opener:
            out, depth = [], 0
            for x in lines[i + 1:]:
                if x == "\t}" and depth == 0:
                    return out
                s = x.strip()
                depth += s.endswith("{") - (s == "}")
                out.append(s)
    return None


def write_all():
    for n, rec in a.load_registry()["instances"].items():
        a.write_app_caddy(n, rec)


print("A. Die Quelle lage auf der Site des Gateways")
tid = a.ensure_default_tenant()
reg = a.load_registry()
reg["instances"]["gw"] = record("gw", tid, "mcp-gateway", 8120, sources=True)
reg["instances"]["help"] = record("help", tid, "help", 8121, mcp="/mcp")
a.save_registry(reg)
a.save_profiles([])
write_all()
srcs = a.mcp_sources_of(a.load_registry()["instances"], "gw")
lg = next((s for s in srcs if s["name"] == "lage"), None)
door_url = f"http://{a.GATEWAY_CONTAINER}:8120/platform/mcp/to/lage"
ok("jedes Gateway: die Liste nennt lage, auch ohne Profil store", lg is not None, srcs)
lg = lg or {}
ok("… als Plattform-Quelle oaap.core.situation",
   lg.get("app") == "oaap.core.situation" and lg.get("channel") == "platform"
   and lg.get("version") == a.LAGE_MCP_VERSION and lg.get("path") == "/situation/mcp", lg)
ok("… Tür und Adresse sind dieselbe Tür auf der Site des Gateways (kein Agentenschlüssel)",
   lg.get("door") == door_url and lg.get("address") == door_url, lg)
ok("… die Erkundungs-Tür steht daneben",
   lg.get("discover") == f"http://{a.GATEWAY_CONTAINER}:8120/platform/mcp/discover/lage", lg)
body = site("gw")
for opener, kind in (("handle /platform/mcp/to/lage {", "act"),
                     ("handle /platform/mcp/discover/lage {", "discover")):
    d = block(body, opener)
    ok(f"die Site trägt {opener}", d is not None, body[-2500:])
    d = d or []
    fa = next((x for x in d if x.startswith("uri /verify")), "")
    ok(f"… fragt identity mit den Rollen, dem Mandanten und ?{kind}= des Gateways",
       "roles=admin,keyuser,server_admin,tenant_admin,user" in fa and f"tenant={tid}" in fa
       and "instance=lage" in fa and f"{kind}=oaap.mcp.sources:gw" in fa
       and "groups=" not in fa, fa)
    ok("… geht zum Portal auf /situation/mcp",
       "rewrite * /situation/mcp" in d and "reverse_proxy portal:8000 {" in d, d)
    sets = [x for x in d if x.startswith("request_header X-OAAP-Lage-Tenant")]
    ok("… SETZT X-OAAP-Lage-Tenant auf den Mandanten des Gateways, nach forward_auth",
       sets == [f"request_header X-OAAP-Lage-Tenant {tid}"]
       and d.index(sets[0]) > next(i for i, x in enumerate(d) if x.startswith("forward_auth")),
       d)
    ok("… und reicht Schlüssel und Act-Token nicht weiter",
       "request_header -Authorization" in d and "request_header -X-OAAP-Act-Token" in d, d)
ok("die Tür einer App-Quelle setzt keine Lage-Kopfzeile",
   not any("Lage-Tenant" in x for x in block(body, "handle /platform/mcp/to/help {") or []))
ok("die Site der Hilfe (keine mcp_sources) trägt keine lage-Tür",
   "/platform/mcp/to/lage" not in site("help"))
ok("die Site mit lage-Tür gilt nicht als veraltet", not a._site_identity_stale(body))
a.save_profiles(["store"])
write_all()
names = [s["name"] for s in a.mcp_sources_of(a.load_registry()["instances"], "gw")]
ok("mit store: Zwilling und Lage nebeneinander, beide zuletzt", names[-2:] == ["twin", "lage"], names)
a.save_profiles([])

reg = a.load_registry()
reg["instances"]["lage"] = record("lage", tid, "lage-app", 8122, mcp="/rpc")
a.save_registry(reg)
write_all()
lgs = [s for s in a.mcp_sources_of(a.load_registry()["instances"], "gw") if s["name"] == "lage"]
ok("eine Instanz lage mit Tür behält den Namen: eine Quelle, die App",
   len(lgs) == 1 and lgs[0]["app"] == "lage-app", lgs)
d = block(site("gw"), "handle /platform/mcp/to/lage {") or []
ok("… und ihre Tür geht zur App, ohne Lage-Kopfzeile",
   any("oaap-app-lage:8000" in x for x in d) and not any("Lage-Tenant" in x for x in d), d)
reg = a.load_registry()
del reg["instances"]["lage"]
reg["instances"]["gw"]["rehearsal"] = {"of": "gw-prod", "since": "2026-11-21T00:00:00Z"}
a.save_registry(reg)
ok("Generalprobe: keine Quellen, also auch keine Lage",
   a.mcp_sources_of(a.load_registry()["instances"], "gw") == [])
reg = a.load_registry()
reg["instances"]["gw"].pop("rehearsal")
reg["instances"]["gw"]["port"] = None
ok("ohne eigenen Port: keine Lage", a.lage_mcp_source(reg["instances"]["gw"], []) is None)
reg["instances"]["gw"]["port"] = 8120
reg["instances"]["gw"]["tenant"] = "bad tenant!"
ok("ein Mandant, der keine schlichte Kennung ist: keine Lage (die Kopfzeile bleibt sauber)",
   a.lage_mcp_source(reg["instances"]["gw"], []) is None)

# ------------------------------------------------------------------ B. lage_door
print("B. lage_door: Katalog, Person, vier lesende Werkzeuge")
import lage_door as ld  # noqa: E402


def rpc(method, params=None, i=1):
    m = {"jsonrpc": "2.0", "method": method, "id": i}
    if params is not None:
        m["params"] = params
    return m


TODAY = "2026-12-04"
VIEW = {
    "scope": "t-club", "label": "Club", "measured": f"{TODAY}T10:00:00Z",
    "unusual": [{"level": "red", "text": "club-web: läuft nicht", "instance": "club-web",
                 "tenant": "t-club", "link": "/instances/club-web", "kind": "instance.state",
                 "since": "2026-12-04T09:00:00Z",
                 "seen": [{"person": "vera", "at": "2026-12-04T09:10:00Z"}]}],
    "deviations": [{"level": "info", "text": "club-shop: heute dreimal so viele Aufrufe",
                    "instance": "club-shop", "tenant": "t-club", "link": "/instances/club-shop?tab=statistik",
                    "kind": "views.today"},
                   {"level": "info", "text": "club-shop: diese Woche doppelt so viele",
                    "instance": "club-shop", "tenant": "t-club", "link": "", "kind": "views.week"}],
    "coming": [{"level": "yellow", "text": "Geplanter Neustart: Sa 03:00", "instance": "",
                "tenant": "", "link": "/health", "kind": "reboot"}],
    "happened": [{"level": "info", "text": "Neu gestartet: club-web", "instance": "club-web",
                  "tenant": "t-club", "link": "", "kind": "instance.restart",
                  "when": f"{TODAY}T08:00:00Z", "who": "vera"},
                 {"level": "info", "text": "Wartung an: club-shop", "instance": "club-shop",
                  "tenant": "t-club", "link": "", "kind": "instance.maintenance",
                  "when": "2026-12-01T08:00:00Z", "who": "anna"}],
    "instances": {
        "club-web": {"tenant": "t-club", "light": "red", "state": "down", "state_text": "läuft nicht",
                     "channel": "production", "views_today": 0, "views_usual": 40,
                     "views_week": 300, "views_week_usual": 280,
                     "days7": [["2026-11-28", 40], [TODAY, 0]], "cpu": 1.5, "mem": 120.0,
                     "check": {"red": 1, "yellow": 2, "at": "2026-12-04T06:00:00Z", "lights": {}}},
        "club-shop": {"tenant": "t-club", "light": "green", "state": "running", "state_text": "läuft",
                      "channel": "production", "views_today": 120, "views_usual": 40,
                      "views_week": 900, "views_week_usual": 450, "days7": [], "cpu": None,
                      "mem": None, "check": None}},
    "tenants": {}}


class R:
    def __init__(self, view=VIEW, refusal=None, camp=None, base="https://club.node.example"):
        self._v, self._r, self._c, self.base = view, refusal, camp, base
        self.calls = 0

    def view(self):
        self.calls += 1
        return self._v, self._r

    def campaigns(self):
        return self._c


PERSON = {"user": "vera", "roles": {"tenant_admin"}}


def call(name, args=None, who=PERSON, reader=None):
    out = ld.answer(rpc("tools/call", {"name": name, "arguments": args or {}}), who, reader or R())
    res = out.get("result") or {}
    text = ((res.get("content") or [{}])[0]).get("text", "")
    if res.get("isError"):
        return None, text
    return json.loads(text), ""


init = ld.answer(rpc("initialize", {"protocolVersion": "2025-06-18"}), {}, R())["result"]
ok("initialize: ohne Person, mit Anweisung „vorschlagen, nicht auslösen“",
   init["serverInfo"]["name"] == "oaap-lage" and init["protocolVersion"] == "2025-06-18"
   and "schlägst du vor" in init["instructions"], init)
tl = ld.answer(rpc("tools/list"), {"user": "instance:gw", "roles": set()}, R())["result"]["tools"]
ok("tools/list für die Erkundung (Maschine): die vier Werkzeuge, dazu gast_stacks (RFC-0122 Stufe 5)",
   [t["name"] for t in tl] == ["lage_heute", "lage_woche", "instanz_lage", "kampagnen",
                               "gast_stacks"], tl)
ok("… alle nur lesend, nichts zerstörend, nichts nach außen",
   all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False
       and t["annotations"]["openWorldHint"] is False for t in tl))
ok("… keine Beschreibung nennt Werte, die sich ändern (fest, sonst gesperrt)",
   all("2026" not in t["description"] and "Club" not in t["description"] for t in tl))
for who, label in (({"user": "instance:gw", "roles": {"user"}}, "die Maschine des Gateways"),
                   ({"user": "", "roles": set()}, "niemand"),
                   ({"user": "remote:x", "roles": {"admin"}}, "ein fremder Knoten")):
    r = R()
    res, why = call("lage_heute", who=who, reader=r)
    ok(f"Aufruf durch {label}: ein Satz, keine Lage gelesen", res is None and "Person" in why
       and r.calls == 0, why)
ok("unbekanntes Werkzeug: JSON-RPC-Fehler",
   ld.answer(rpc("tools/call", {"name": "wartung_an"}), PERSON, R())["error"]["code"] == -32602)
ok("Benachrichtigung: keine Antwort", ld.answer({"jsonrpc": "2.0", "method": "notifications/initialized"},
                                                PERSON, R()) is None)
ok("kaputte Nachricht: Invalid Request", ld.answer({"method": "x"}, PERSON, R())["error"]["code"] == -32600)

res, why = call("lage_heute")
ok("lage_heute: Auffälliges mit Stufe, Instanz, seit, gesehen von, und `wo` als Adresse",
   res and res["auffaellig"] == [{"stufe": "rot", "text": "club-web: läuft nicht", "instanz": "club-web",
                                  "seit": "2026-12-04T09:00:00Z", "gesehen_von": ["vera"],
                                  "wo": "https://club.node.example/instances/club-web"}], res)
ok("… anders als üblich: die Abweichung von heute, nicht die der Woche",
   res and [e["text"] for e in res["anders_als_ueblich"]] == ["club-shop: heute dreimal so viele Aufrufe"])
ok("… heute passiert: nur heute, mit wer und wann",
   res and [(e["text"], e["wer"]) for e in res["heute_passiert"]] == [("Neu gestartet: club-web", "vera")])
ok("… steht an: der Neustart des Knotens",
   res and res["steht_an"][0]["text"].startswith("Geplanter Neustart")
   and res["steht_an"][0]["wo"] == "https://club.node.example/health")
ok("… je Instanz Ampel deutsch, Zustand, Aufrufe heute gegen üblich",
   res and res["instanzen"][1] == {"instanz": "club-web", "ampel": "rot", "zustand": "läuft nicht",
                                   "kanal": "production", "aufrufe_heute": 0,
                                   "aufrufe_heute_ueblich_bis_jetzt": 40,
                                   "wo": "https://club.node.example/instances/club-web"}, res and res["instanzen"])
ok("… und der Hinweis: Aktionen am Handy oder im Portal, nie durch den Assistenten",
   res and "nicht aus" in res["hinweis"] and "Handy" in res["hinweis"])
res, _ = call("lage_woche")
ok("lage_woche: beide Abweichungen, alles der 7 Tage, die Tage je Instanz",
   res and len(res["anders_als_ueblich"]) == 2 and len(res["passiert_7_tage"]) == 2
   and res["instanzen"][1]["tage"] == [{"tag": "2026-11-28", "aufrufe": 40}, {"tag": TODAY, "aufrufe": 0}]
   and res["instanzen"][0]["aufrufe_woche"] == 900, res)
res, _ = call("instanz_lage", {"name": "club-web"})
ok("instanz_lage: Zustand, Seiten-Check, CPU in %, Speicher in MB, ihre Einträge",
   res and res["seiten_check"] == {"rot": 1, "gelb": 2, "am": "2026-12-04T06:00:00Z"}
   and res["prozessor_prozent"] == 1.5 and res["speicher_mb"] == 120.0
   and [e["text"] for e in res["auffaellig"]] == ["club-web: läuft nicht"]
   and [e["text"] for e in res["passiert_7_tage"]] == ["Neu gestartet: club-web"]
   and res["anders_als_ueblich"] == [] and res["steht_an"][0]["text"].startswith("Geplanter"), res)
_, w1 = call("instanz_lage", {"name": "gibts-nicht"})
v2 = dict(VIEW, instances={"club-shop": VIEW["instances"]["club-shop"]})
_, w2 = call("instanz_lage", {"name": "club-web"}, reader=R(view=v2))
ok("eine Instanz, die die Lage dieser Person nicht zeigt: derselbe Satz wie für eine, die es nicht gibt",
   w1 and w1.replace("gibts-nicht", "X") == w2.replace("club-web", "X"), (w1, w2))
_, w = call("instanz_lage", {"name": ""})
ok("… ohne Namen: ein Satz", "Welche Instanz" in w, w)
_, w = call("lage_heute", reader=R(view=None, refusal="Dieser Ort gehört zu einem anderen Mandanten."))
ok("eine Ablehnung der Lage geht als Satz zurück", w == "Dieser Ort gehört zu einem anderen Mandanten.", w)
_, w = call("lage_heute", reader=R(view=None))
ok("noch keine Lage berechnet: ein Satz", "fünf Minuten" in w, w)


class Boom(R):
    def view(self):
        raise KeyError("x")


_, w = call("lage_heute", reader=Boom())
ok("ein Fehler beim Lesen: ein Satz, nie ein Absturz", "konnte das nicht lesen" in w, w)

H = {"last7": 9, "prev7": 1, "total": 10, "best": ["2026-12-02", 5], "series": [1, 2, 3]}
CAMP = {"ok": True, "why": "", "through": "2026-12-03", "groups": [
    {"title": "Club", "instance": "", "problem": "",
     "campaigns": [dict(H, key="sommer", title="Sommer", depth=1, archived=False),
                   dict(H, key="alt", title="Alt", depth=1, archived=True)],
     "links": [dict(H, id="L1", url="https://go.x/a", target="https://club.example/sommer",
                    title="Flyer", channel="Druck", campaign="Sommer", owner="club-web",
                    paused=False, today=3, may=True),
               dict(H, id="L2", url="https://go.x/b", target="https://club.example/shop",
                    title="", channel="", campaign="", owner="", paused=True, today=0, may=False)]}]}
res, _ = call("kampagnen", reader=R(camp=CAMP))
g = (res or {}).get("gruppen", [{}])[0]
ok("kampagnen: eine Gruppe je Lesart, Kampagnen mit Ebene, archiviert benannt",
   res and g["gruppe"] == "Club" and [c["kampagne"] for c in g["kampagnen"]] == ["Sommer", "Alt"]
   and g["kampagnen"][1].get("archiviert") is True, res)
ok("… je Link Adresse, Ziel, Kanal, pausiert, Instanz und die Zahlen",
   res and g["kurzlinks"][0]["adresse"] == "https://go.x/a" and g["kurzlinks"][0]["heute"] == 3
   and g["kurzlinks"][0]["letzte_7_tage"] == 9 and g["kurzlinks"][0]["instanz"] == "club-web"
   and g["kurzlinks"][1]["pausiert"] is True and "instanz" not in g["kurzlinks"][1], g)
ok("… die Tage mit Datum, endend mit dem Stand der Zahlen; bester Tag benannt",
   res and g["kampagnen"][0]["tage"] == [{"tag": "2026-12-01", "aufrufe": 1},
                                         {"tag": "2026-12-02", "aufrufe": 2},
                                         {"tag": "2026-12-03", "aufrufe": 3}]
   and g["kampagnen"][0]["bester_tag"] == {"tag": "2026-12-02", "aufrufe": 5}, g)
ok("… nichts vom Handy-Schalter (`may`, id) im Ergebnis",
   res and "may" not in json.dumps(res) and '"id"' not in json.dumps(res))
ok("… `wo` ist das Handy, mit Hinweis", res and res["wo"] == "https://club.node.example/m/"
   and "nicht aus" in res["hinweis"])
res, _ = call("kampagnen", {"suche": "SHOP"}, reader=R(camp=CAMP))
ok("suche: nach Ziel, ohne Groß/klein", res and [x["adresse"] for x in res["gruppen"][0]["kurzlinks"]]
   == ["https://go.x/b"] and res["gruppen"][0]["kampagnen"] == [], res)
res, _ = call("kampagnen", {"suche": "nirgends"}, reader=R(camp=CAMP))
ok("suche ohne Treffer: leer, mit Satz", res and res["gruppen"] == [] and "nirgends" in res["nichts_gefunden"])
many = dict(CAMP, groups=[dict(CAMP["groups"][0], links=[dict(CAMP["groups"][0]["links"][0], url=f"https://go.x/{i}")
                                                        for i in range(ld.LINK_MAX + 5)])])
res, _ = call("kampagnen", reader=R(camp=many))
ok(f"höchstens {ld.LINK_MAX} Links, dann der Hinweis „eingrenzen“",
   res and len(res["gruppen"][0]["kurzlinks"]) == ld.LINK_MAX and "eingrenzen" in res["gekuerzt"])
_, w = call("kampagnen", reader=R(camp={"ok": False, "error": "Die Lage sehen Verwalter"}))
ok("keine Kampagnen lesbar: der Satz der Regel", w == "Die Lage sehen Verwalter", w)
_, w = call("kampagnen", reader=R(camp={"ok": True, "groups": [], "why": "Deine Instanzen haben noch keine Kurzlinks."}))
ok("keine Gruppe: der Satz, warum", "noch keine Kurzlinks" in w, w)

# ------------------------------------------------------------------ C. portal
print("C. Portal: /situation/mcp und „Frag den Assistenten“")
try:
    import flask  # noqa: F401
except ImportError as e:
    print("SKIP  Portal:", e)
    flask = None
if flask is not None:
    import situation  # noqa: E402,F401
    sys.modules.pop("app", None)
    portal = importlib.import_module("app")

    TEN = {"t-def": {"label": "default"}, "t-club": {"label": "club", "shortlinks": {"instance": "club-links"}},
           "t-other": {"label": "other"}}

    def resolve(t):
        t = t or "t-def"
        return t if t in TEN else None
    INSTS = {
        "club-links": {"tenant": "t-club", "app_id": "wegweiser", "channel": "production"},
        "club-web": {"tenant": "t-club", "channel": "production",
                     "people": [{"person": "anna", "role": "owner"}, {"person": "otto", "role": "observer"}]},
        "club-shop": {"tenant": "t-club", "channel": "production"},
        "club-achat-test": {"tenant": "t-club", "app_id": "chat", "channel": "test",
                           "address": "chat-test.club.example"},
        "club-chat-probe": {"tenant": "t-club", "app_id": "chat", "channel": "production",
                            "rehearsal": {"of": "club-chat"}, "address": "probe.club.example"},
        "club-chat": {"tenant": "t-club", "app_id": "chat", "channel": "production",
                      "address": "chat.club.example"},
        "web": {"tenant": "t-def", "channel": "production"},
    }
    USERS = [{"username": "joerg", "tenant": "t-def", "roles": ["server_admin"], "active": True},
             {"username": "vera", "tenant": "t-club", "roles": ["tenant_admin"], "active": True},
             {"username": "anna", "tenant": "t-club", "roles": ["user"], "active": True},
             {"username": "otto", "tenant": "t-club", "roles": ["user"], "active": True},
             {"username": "paul", "tenant": "t-club", "roles": ["user"], "active": True}]
    LINKS = [{"id": "L1", "url": "https://go.x/a", "target_url": "https://club.example/sommer", "title": "Flyer",
              "channel": "print", "owner": "club-web", "disabled": False, "campaign": "", "today_calls": 3,
              "history": H},
             {"id": "L2", "url": "https://go.x/b", "target_url": "https://club.example/shop", "title": "",
              "channel": "", "owner": "club-shop", "disabled": False, "today_calls": 1, "history": H}]
    SV = {"tenants": {"t-club": {"usable": True, "history_through": "2026-12-03", "campaigns": [],
                                 "campaigns_by_owner": {}, "links": LINKS}}}
    portal._shortlinks_view = lambda: SV
    portal.load_instances = lambda: INSTS
    portal.identity_users = lambda: USERS
    portal.load_tenants = lambda: TEN
    portal.resolve_tenant = resolve
    portal.default_tenant_id = lambda: "t-def"
    portal.caller_record = lambda: next((u for u in USERS if u["username"] == portal.caller_name()), None)
    portal.host_tenant_scope = lambda host: ("", True)
    portal._mobile_node = lambda: ""
    portal.tenant_name = lambda t: {"t-club": "Club"}.get(t, t)
    portal.care_facts = lambda: {}
    portal._deploy_now = lambda name: False
    portal.external_host = lambda: "node.example"
    portal._place_url = lambda label, path="": f"https://{label}.node.example{path}" if label else ""
    CVIEW = dict(VIEW, instances=dict(VIEW["instances"]))
    DVIEW = dict(VIEW, scope="t-def", label="default", unusual=[], deviations=[], happened=[],
                 instances={"web": dict(VIEW["instances"]["club-shop"], tenant="t-def")})
    NVIEW = dict(VIEW, scope="node", label="Knoten")
    portal.situation_view = lambda scope: {"t-club": CVIEW, "t-def": DVIEW, "node": NVIEW}.get(scope)
    pc = portal.app.test_client()

    def door(user, roles, tenant="t-club", body=None, **extra):
        h = {"X-OAAP-User": user, "X-OAAP-Roles": roles, "Content-Type": "application/json"}
        if tenant is not None:
            h[ld.TENANT_HEADER] = tenant
        h.update(extra)
        return pc.post(ld.LAGE_PATH, headers=h, data=json.dumps(body if body is not None else rpc(
            "tools/call", {"name": "lage_heute", "arguments": {}})))

    def tool(user, roles, name="lage_heute", args=None, tenant="t-club"):
        r = door(user, roles, tenant, rpc("tools/call", {"name": name, "arguments": args or {}}))
        res = (r.get_json() or {}).get("result") or {}
        text = ((res.get("content") or [{}])[0]).get("text", "")
        return (None, text) if res.get("isError") else (json.loads(text), "")

    r = door("vera", "tenant_admin", tenant=None)
    ok("ohne Kopfzeile der Tür: 403, keine Lage", r.status_code == 403 and "Tür" in r.get_json()["error"], r.data)
    r = door("vera", "tenant_admin", tenant="t-gibts-nicht")
    ok("ein Mandant, den der Knoten nicht hat: 403", r.status_code == 403)
    r = pc.post(ld.LAGE_PATH, headers={"X-OAAP-User": "vera", "X-OAAP-Roles": "tenant_admin",
                                       ld.TENANT_HEADER: "t-club", "Content-Type": "text/plain"}, data="x")
    ok("kein JSON: 415", r.status_code == 415)
    r = door("vera", "tenant_admin", body={"jsonrpc": "2.0", "method": "notifications/initialized"})
    ok("Benachrichtigung: 202 ohne Rumpf", r.status_code == 202 and not r.data)
    r = pc.get(ld.LAGE_PATH)
    ok("GET: 405", r.status_code == 405)
    r = door("instance:gw", "user", body=rpc("tools/list"))
    ok("die Erkundung (Maschine) bekommt den Katalog",
       r.status_code == 200 and len(r.get_json()["result"]["tools"]) == 5, r.data)
    res, w = tool("instance:gw", "user")
    ok("… aber keine Lage", res is None and "Person" in w, w)

    res, w = tool("vera", "tenant_admin")
    ok("tenant_admin an der Tür seines Mandanten: die Lage des Mandanten",
       res and res["bereich"] == "Club" and {i["instanz"] for i in res["instanzen"]} == {"club-web", "club-shop"}, (res, w))
    ok("… Links an seinem Ort", res and res["auffaellig"][0]["wo"] == "https://club.node.example/instances/club-web")
    res, w = tool("vera", "tenant_admin", tenant="t-other")
    ok("tenant_admin an der Tür eines anderen Mandanten: nichts (der Ort engt nur ein)",
       res is None and "anderen Mandanten" in w, w)
    res, w = tool("joerg", "server_admin,user")
    ok("server_admin an der Tür eines Mandanten: dessen Lage, nicht die des Knotens",
       res and res["bereich"] == "Club", (res, w))
    res, w = tool("joerg", "server_admin,user", tenant="t-def")
    ok("… an der Tür des Standardmandanten: dessen Lage", res and res["bereich"] == "default", (res, w))
    res, w = tool("anna", "user")
    ok("gebundene Verantwortliche: nur IHRE Instanz",
       res and [i["instanz"] for i in res["instanzen"]] == ["club-web"], (res, w))
    ok("… und nur Einträge über sie (der Shop bleibt fremd)",
       res and "club-shop" not in json.dumps(res, ensure_ascii=False)
       and [e["text"] for e in res["heute_passiert"]] == ["Neu gestartet: club-web"], res)
    res, w = tool("anna", "user", "instanz_lage", {"name": "club-shop"})
    _, w0 = tool("anna", "user", "instanz_lage", {"name": "gibts-nicht"})
    ok("… nach der fremden Instanz gefragt: derselbe Satz wie für eine, die es nicht gibt",
       res is None and w.replace("club-shop", "X") == w0.replace("gibts-nicht", "X"), (w, w0))
    res, w = tool("paul", "user")
    ok("eine Person ohne Bindung und ohne Verwalterrolle: nichts, mit Satz",
       res is None and "Verwalter" in w, w)
    res, w = tool("vera", "tenant_admin", "kampagnen")
    ok("kampagnen, tenant_admin: alle Links des Mandanten",
       res and [x["adresse"] for x in res["gruppen"][0]["kurzlinks"]] == ["https://go.x/a", "https://go.x/b"], (res, w))
    res, w = tool("otto", "user", "kampagnen")
    ok("kampagnen, Beobachter: die Links seiner Instanz, eine Gruppe je Instanz",
       res and len(res["gruppen"]) == 1 and [x["adresse"] for x in res["gruppen"][0]["kurzlinks"]]
       == ["https://go.x/a"], (res, w))
    res, w = tool("paul", "user", "kampagnen")
    ok("kampagnen ohne Bindung: nichts", res is None and w, w)

    print("C2. „Frag den Assistenten“")
    who = pc.get("/m/api/lage", headers={"X-OAAP-User": "vera", "X-OAAP-Roles": "tenant_admin",
                                         "Host": "x.example"}).get_json()["who"]
    ok("das Handy nennt den Chat des Mandanten: Produktion, nicht die Generalprobe, nicht Test",
       who.get("chat") == "https://chat.club.example", who)
    who = pc.get("/m/api/lage", headers={"X-OAAP-User": "anna", "X-OAAP-Roles": "user",
                                         "Host": "x.example"}).get_json()["who"]
    ok("… auch einer gebundenen Person (der Chat entscheidet selbst, wen er lässt)",
       who.get("chat") == "https://chat.club.example", who)
    INSTS["club-chat"]["rehearsal"] = {"of": "x"}
    ok("ohne Produktion: der Test-Chat", portal._mobile_chat("t-club") == "https://chat-test.club.example")
    INSTS["club-chat"].pop("rehearsal")
    who = pc.get("/m/api/lage", headers={"X-OAAP-User": "joerg", "X-OAAP-Roles": "server_admin",
                                         "Host": "x.example"}).get_json()["who"]
    ok("die Knotensicht eines Knotens mit Mandanten: kein Chat", who.get("chat") == "", who)
    ok("ein Mandant ohne Chat: keiner", portal._mobile_chat("t-other") == "")
    import mobile_view as mv  # noqa: E402
    P = mv.PAGE
    ok("die Seite: askCard mit ?frage= und kontext=lage, nicht in „Alle“",
       "function askCard(main,frage)" in P and "'/?frage='+encodeURIComponent(frage)+'&kontext=lage'" in P
       and "if(!c||active==='all')return;" in P)
    ok("… auf Lage (beide Fälle), Woche, Instanz und Kampagnen",
       P.count("askCard(main,'Was war heute los? ')") == 2 and "askCard(main,'Was war diese Woche" in P
       and "askCard(main,'Wie steht es um die Instanz" in P and "askCard(main,'Welche Aktion lief" in P)

with open(os.path.join(SERVICES, "portal", "Dockerfile"), encoding="utf-8") as f:
    ok("lage_door.py steht im Dockerfile des Portals", "portal/lage_door.py" in f.read())
ok("Pfad und Kopfzeile: appctl und Portal sagen dasselbe",
   a.LAGE_MCP_PATH == ld.LAGE_PATH and a.LAGE_TENANT_HEADER == ld.TENANT_HEADER
   and a.LAGE_MCP_VERSION == ld.VERSION)

print(f"\n{'OK' if not fails else f'{fails} FEHLER'}")
sys.exit(1 if fails else 0)
