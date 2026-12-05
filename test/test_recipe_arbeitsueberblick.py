#!/usr/bin/env python3
"""Die Plattform-Vorlage „Arbeitsüberblick“ -- eine Vorlage über zwei Apps (RFC-0119 3c, D15).

Gemessen wird:

  * die Vorlage ist ein gültiges Rezept und frei (mitgeliefert, nichts rot, nur app.setup);
  * jede Quelle hat ihre eigene Ampelfrage, ohne Vorgabe; die Sicht liest beide Apps
    nur lesend (eine Liste `{"server", "effect": "read"}`), schreibende Werkzeuge gibt es nicht;
  * KEINE mitgelieferte Vorlage gibt einer gefragten Quellen-Ampel eine Vorgabe
    (D16-Nachtrag: die Plattform schlägt für eine Quelle keine Ampel vor);
  * beide Quellen rot: beide Fragen bleiben offen, kein Vorschlag;
  * Vorgänge von Hand gelb gesetzt, Projekte rot: nur die Projekte-Frage bleibt offen --
    die Ampel wird je Quelle über den Schlüssel ihres Bedarfs gefunden (`{vg_key}`), nicht
    über einen Bedarf `source`, den diese Vorlage nicht hat;
  * die Person wählt beide: der Plan setzt je Quelle ihre Ampel;
  * KÖDER die Vorgänge-Ampel gilt nicht für die Projekte (gleiche Ampelwerte vertauscht);
  * die Hilfe-Vorlage (Ampel als Konstante `green`) fragt nach wie vor nichts.

Aufruf: python3 test/test_recipe_arbeitsueberblick.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-arbeit-")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))

import appctl as a                                            # noqa: E402
import tenant_recipe as tr                                    # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


RID = "arbeitsueberblick"
DOC = a.shipped_recipe_doc(RID)
print("=== die Vorlage ===")
ok("ein gültiges Rezept für einen Assistenten",
   DOC and tr.recipe_problems(DOC) == [] and DOC["offers"] == "assistant",
   tr.recipe_problems(DOC) if DOC else "fehlt")
ok("frei für jeden tenant_admin (mitgeliefert, nichts rot, nur app.setup)",
   tr.free_problems(DOC, a.shipped_recipe_doc(RID)) == [],
   tr.free_problems(DOC, a.shipped_recipe_doc(RID)))
ok("braucht mcp-gateway ab 0.54.0 (eine Sicht aus mehreren Apps)",
   DOC["needs"]["tools"].get("min_version") == "0.54.0", DOC["needs"]["tools"])
items = DOC["steps"][0]["items"]
lights = {i["id"]: i["light"] for i in items if i["kind"] == "server_light"}
ok("je Quelle eine eigene Ampelfrage",
   lights == {"{vg_key}": "{ampel_vorgaenge}", "{pj_key}": "{ampel_projekte}"}, lights)
view = next(i for i in items if i["kind"] == "view")
ok("die Sicht liest beide Apps, nur lesend, ohne writes",
   view["tools"] == [{"server": "{vg_key}", "effect": "read"},
                     {"server": "{pj_key}", "effect": "read"}] and "writes" not in view, view)

print("=== keine Vorgabe für eine gefragte Quellen-Ampel (alle mitgelieferten) ===")
shipped = sorted(f[:-5] for f in os.listdir(a.SHIPPED_RECIPE_DIR) if f.endswith(".json"))
bad = []
for rid in shipped:
    d = a.shipped_recipe_doc(rid) or {}
    for st in d.get("steps") or []:
        for it in (st.get("items") or []) if isinstance(st, dict) else []:
            lt = str(it.get("light") or "") if isinstance(it, dict) else ""
            if it.get("kind") == "server_light" and lt.startswith("{"):
                p = (d.get("params") or {}).get(lt.strip("{}")) or {}
                if "default" in p or p.get("from"):
                    bad.append(f"{rid}:{lt}")
ok(f"{len(shipped)} mitgelieferte Vorlagen, keine schlägt eine Quellen-Ampel vor",
   bad == [] and RID in shipped, bad)

print("=== die Ampeln der Quellen beim Einrichten ===")
tenants = a.load_tenants()
tenants.update({"t-kunde": {"label": "kunde", "name": "Kunde"}})
a.save_tenants(tenants)
a._recipe_instances = lambda tid: [("kunde-vorgaenge", "vorgaenge", "vorgaenge"),
                                   ("kunde-projekt", "projekt", "projekt"),
                                   ("kunde-werkzeuge", "werkzeuge", "mcp-gateway"),
                                   ("kunde-modelle", "modelle", "ai-gateway"),
                                   ("kunde-chat", "chat", "chat")] if tid == "t-kunde" else []
a._recipe_versions = lambda tid: ({"kunde-werkzeuge": "0.54.0", "kunde-vorgaenge": "0.24.0"}
                                  if tid == "t-kunde" else {})


def reader(vg, pj):
    def read(key, kind):
        if kind == "alias":
            return [{"id": "standard", "title": "Standard", "light": "yellow"}]
        if kind == "server_light":
            return [{"id": "kunde-vorgaenge", "title": "Vorgänge", "light": vg},
                    {"id": "kunde-projekt", "title": "Projekte", "light": pj}]
        return []
    return read


def prepare(given, vg, pj, rid=RID):
    return a._recipe_prepare(rid, "kunde", given, "tenant_admin", actor_tid="t-kunde",
                             read_list=reader(vg, pj), soft=True)


def plan_lights(prof, vals):
    plan = tr.filled_plan(prof, vals) if prof else []
    return {i["id"]: i["light"] for _i, _t, ar in plan for i in ar.get("items") or []
            if i.get("kind") == "server_light"}


_d, _g, prof, vals, _c, ch, probs = prepare({}, "red", "red")
ok("beide rot: beide Fragen offen, kein Vorschlag",
   sum("Ampel der Quelle" in p for p in probs) == 2
   and not ch["ampel_vorgaenge"].get("suggested") and not ch["ampel_projekte"].get("suggested")
   and ch["ampel_vorgaenge"].get("current") == "red", (probs, ch.get("ampel_vorgaenge")))
_d, _g, prof, vals, _c, ch, probs = prepare({}, "yellow", "red")
ok("Vorgänge von Hand gelb, Projekte rot: nur die Projekte-Frage bleibt offen",
   len(probs) == 1 and "Projekte" in probs[0]
   and ch["ampel_vorgaenge"].get("current") == "yellow"
   and ch["ampel_projekte"].get("current") == "red", (probs, ch.get("ampel_vorgaenge")))
_d, _g, prof, vals, _c, ch, probs = prepare({}, "red", "green")
ok("KÖDER vertauscht (Vorgänge rot, Projekte grün): nur die Vorgänge-Frage bleibt offen",
   len(probs) == 1 and "Vorgänge" in probs[0], probs)
_d, _g, prof, vals, _c, ch, probs = prepare(
    {"ampel_vorgaenge": "yellow", "ampel_projekte": "green"}, "red", "red")
ok("die Person wählt beide: der Plan setzt je Quelle ihre Ampel",
   probs == [] and plan_lights(prof, vals) == {"kunde-vorgaenge": "yellow",
                                               "kunde-projekt": "green"},
   (probs, plan_lights(prof, vals)))
v = [i for _i, _t, ar in tr.filled_plan(prof, vals) for i in ar.get("items") or []
     if i.get("kind") == "view"]
ok("die gefüllte Sicht nennt beide Instanzen",
   v and v[0]["tools"] == [{"server": "kunde-vorgaenge", "effect": "read"},
                           {"server": "kunde-projekt", "effect": "read"}], v)

print("=== die Hilfe-Vorlage (Ampel als Konstante) ===")
a._recipe_instances = lambda tid: [("kunde-hilfe", "hilfe", "help"),
                                   ("kunde-werkzeuge", "werkzeuge", "mcp-gateway"),
                                   ("kunde-modelle", "modelle", "ai-gateway"),
                                   ("kunde-chat", "chat", "chat")] if tid == "t-kunde" else []
_d, _g, prof, vals, _c, ch, probs = prepare({}, "green", "green", rid="hilfe-assistent")
ok("fragt nichts zu Ampeln, setzt grün für die Hilfe",
   probs == [] and plan_lights(prof, vals) == {"kunde-hilfe": "green"},
   (probs, plan_lights(prof, vals) if prof else None))

print("")
print(f"{'FEHLER' if fails else 'Alles gruen'} - {fails} Fehlschlag(e)")
sys.exit(1 if fails else 0)
