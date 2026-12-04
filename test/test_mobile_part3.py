#!/usr/bin/env python3
"""Handy, Stufe 3, dritter Teil (RFC-0142 §6, D7, §19).

Was diese Datei verteidigt:

    Gebundene Personen (RFC-0143) sehen am Handy ihre Instanzen -- nur
    diese, und nur die Knöpfe ihrer Rolle. Die Regel steht einmal:
    situation.pick_for / situation.only, bindings.working.
    „Lage gesehen“ (D7): eine Quittung auf einer offenen Meldung, für
    alle sichtbar, die sie erhalten; sie mailt nichts und schließt
    nichts. Wer quittieren darf, sagt situation.may_ack -- am Knoten
    und im Portal dieselbe Funktion. Die Quittung gilt für diese
    Öffnung der Meldung; eine geschlossene nimmt ihre mit.
    Geplanten Neustart verschieben: eine neue Tür am Knoten
    (`care-reboot`, op `postpone`), nur server_admin, um einen Tag, mit
    dem Plan, den das Handy sah (von → nach). Hat sich der Plan
    bewegt, geschieht nichts.

Aufruf: python3 test/test_mobile_part3.py (braucht flask; fehlt es: SKIP
für den Portal-Teil).
"""
import importlib
import json
import os
import sys
import tempfile
import types
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = os.path.join(HERE, "..", "platform", "services")
NODE_DATA = tempfile.mkdtemp(prefix="oaap-mob3-node-")
os.environ["OAAP_DATA_DIR"] = NODE_DATA
sys.path.insert(0, SERVICES)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:400]}")


import bindings  # noqa: E402
import host_care  # noqa: E402
import mobile_actions as ma  # noqa: E402
import situation  # noqa: E402

TEN = {"t-def": {}, "t-club": {}}


def resolve(t):
    t = t or "t-def"
    return t if t in TEN else None


# ------------------------------------------------------------------ rules
print("=== situation.pick_for: wer welche Lage liest ===")
ok("server_admin: unverändert der Knoten, keine Schlüssel",
   situation.pick_for("server_admin", "t-def", "", TEN, ["x"]) == ("node", None, None))
ok("tenant_admin: unverändert sein Mandant",
   situation.pick_for("tenant_admin", "t-club", "", TEN, ["x"]) == ("t-club", None, None))
ok("gebunden: der eigene Mandant, auf die Instanzen beschnitten",
   situation.pick_for("", "t-club", "", TEN, ["club-web", "club-web"]) == ("t-club", ["club-web"], None))
ok("gebunden ohne Mandantensicht: der Knoten, ebenso beschnitten",
   situation.pick_for("", "t-solo", "", TEN, ["web"]) == ("node", ["web"], None))
s, k, why = situation.pick_for("", "t-club", "t-def", TEN, ["club-web"])
ok("gebunden, am Ort eines anderen Mandanten: nichts", s is None and k is None and "anderen" in why)
s, k, why = situation.pick_for("", "t-club", "", TEN, [])
ok("ohne Bindung: nichts, mit Satz", s is None and "Verwalter" in why)
ok("tenant_admin am fremden Ort bleibt abgewiesen, auch mit Bindungen",
   situation.pick_for("tenant_admin", "t-club", "t-def", TEN, ["club-web"])[0] is None)

print("=== situation.only: nur die eigenen Instanzen ===")
VIEW = {"scope": "t-club", "label": "Club",
        "instances": {"club-web": {"tenant": "t-club"}, "club-shop": {"tenant": "t-club"}},
        "unusual": [{"instance": "club-web", "tenant": "t-club", "text": "a"},
                    {"instance": "club-shop", "tenant": "t-club", "text": "b"},
                    {"instance": "", "tenant": "t-club", "text": "Mandant"}],
        "deviations": [{"instance": "club-shop", "tenant": "t-club"}],
        "happened": [{"instance": "club-web", "tenant": "t-club"},
                     {"instance": "", "tenant": "t-club", "text": "Nutzer angelegt"}],
        "coming": [{"instance": "", "tenant": "", "kind": "reboot"},
                   {"instance": "club-shop", "tenant": "t-club", "kind": "cert"}],
        "tenants": {"t-club": "Club"}}
o = situation.only(VIEW, ["club-web"])
ok("Instanzen: nur die gebundene", list(o["instances"]) == ["club-web"])
ok("Auffällig: nur über sie (nichts Mandantenweites, nichts über die andere)",
   [e["text"] for e in o["unusual"]] == ["a"], o["unusual"])
ok("Anders als üblich und Woche ebenso", o["deviations"] == [] and len(o["happened"]) == 1)
ok("Kommt: der Neustart des Knotens bleibt (er stoppt auch ihre), das fremde Zertifikat nicht",
   [e["kind"] for e in o["coming"]] == ["reboot"], o["coming"])
ok("keine Liste der Mandanten, als gebunden markiert", o["tenants"] == {} and o["bound"] is True)
ok("die Vorlage bleibt unverändert", len(VIEW["unusual"]) == 3)
ok("Knotensicht heißt für Gebundene „Meine Instanzen“",
   situation.only({"scope": "node", "label": "Knoten"}, ["x"])["label"] == "Meine Instanzen")

print("=== bindings.working: nur Bindungen, die wirken ===")
INSTS_B = {"club-web": {"tenant": "t-club", "people": [{"person": "anna", "role": "caretaker"}]},
           "club-shop": {"tenant": "t-club", "people": [{"person": "anna", "role": "observer"}]},
           "web": {"tenant": "t-def", "people": [{"person": "anna", "role": "owner"}]}}
USERS_B = [{"username": "anna", "tenant": "t-club", "roles": ["user"], "active": True}]
ok("gebunden, aktiv, eigener Mandant: beide Club-Instanzen, nicht die fremde",
   bindings.working(INSTS_B, "anna", USERS_B, resolve) == ["club-shop", "club-web"],
   bindings.working(INSTS_B, "anna", USERS_B, resolve))
ok("deaktiviert: keine", bindings.working(INSTS_B, "anna", [dict(USERS_B[0], active=False)],
                                         resolve) == [])

print("=== situation.may_ack: wer „gesehen“ sagen darf (D7) ===")
ok("server_admin: jede Meldung, auch die des Knotens",
   situation.may_ack(["server_admin"], "t-def", "t-club", "", True))
ok("tenant_admin: die seines Mandanten", situation.may_ack(["tenant_admin"], "t-club", "t-club", "", False))
ok("... nicht die eines anderen", not situation.may_ack(["tenant_admin"], "t-club", "t-def", "", False))
ok("... nicht die des Knotens", not situation.may_ack(["tenant_admin"], "t-def", "t-def", "", True))
ok("gebunden: über seine Instanz", situation.may_ack(["user"], "t-club", "t-club", "club-web", False,
                                                    ["club-web"]))
ok("... nicht über eine andere", not situation.may_ack(["user"], "t-club", "t-club", "club-shop",
                                                      False, ["club-web"]))
ok("... nicht ohne Instanz (mandantenweit)", not situation.may_ack(["user"], "t-club", "t-club", "",
                                                                  False, ["club-web"]))
ok("ohne Mandant: nichts", not situation.may_ack(["tenant_admin"], "", "", "", False))

print("=== situation.seen_*: die Quittung gilt für diese Öffnung ===")
MAT = {"t-club": {"instance.down/club-web": {"type": "instance.down", "instanz": "club-web",
                                             "opened": "2026-12-04T10:00:00+00:00"}}}
st, done = situation.seen_add({}, MAT, "t-club", "instance.down/club-web", "anna", "2026-12-04T10:05:00Z")
ok("eine Quittung für eine offene Meldung", done and
   st["t-club"]["instance.down/club-web"]["seen"][0]["person"] == "anna")
st, _ = situation.seen_add(st, MAT, "t-club", "instance.down/club-web", "vera", "2026-12-04T10:06:00Z")
st, _ = situation.seen_add(st, MAT, "t-club", "instance.down/club-web", "anna", "2026-12-04T10:07:00Z")
seen = situation.seen_of(st, "t-club", "instance.down/club-web", MAT["t-club"]["instance.down/club-web"])
ok("dieselbe Person zweimal: einmal, mit der neuen Zeit, neueste zuerst",
   [(x["person"], x["at"][11:16]) for x in seen] == [("anna", "10:07"), ("vera", "10:06")], seen)
again = {"opened": "2026-12-04T11:00:00+00:00", "type": "instance.down"}
ok("dieselbe Meldung neu geöffnet: niemand hat sie gesehen",
   situation.seen_of(st, "t-club", "instance.down/club-web", again) == [])
st2, done = situation.seen_add(st, {}, "t-club", "instance.down/club-web", "anna", "x")
ok("geschlossene Meldung: keine Quittung, und die alte fällt aus der Datei", not done and st2 == {})
for i in range(30):
    st, _ = situation.seen_add(st, MAT, "t-club", "instance.down/club-web", f"p{i}", f"2026-12-04T12:{i:02d}:00Z")
ok("höchstens SEEN_MAX Namen", len(st["t-club"]["instance.down/club-web"]["seen"]) == situation.SEEN_MAX)

v = situation.build({"now": 1_800_000_000, "tenants": {"t-club": "Club"},
                     "instances": {"club-web": {"tenant": "t-club"}},
                     "matters": MAT, "catalogue": {"instance.down": {"title": "Instanz ausgefallen",
                                                                       "category": "health"}},
                     "seen": {"t-club": {"instance.down/club-web": {
                         "opened": "2026-12-04T10:00:00+00:00",
                         "seen": [{"person": "vera", "at": "2026-12-04T10:06:00Z"}]}}}})
e = [x for x in v["t-club"]["unusual"] if x.get("matter")]
ok("die Lage trägt Schlüssel und Quittungen der Meldung",
   e and e[0]["matter"] == "instance.down/club-web" and e[0]["seen"][0]["person"] == "vera", e)

print("=== host_care: um einen Tag verschieben ===")
ok("dieselbe Stunde am nächsten Tag, ohne Zonenwort",
   host_care.postpone_to("2026-12-05 03:30 CET") == "2026-12-06 03:30")
ok("kein Zeittext: nichts", host_care.postpone_to("bald") == "")
try:
    from zoneinfo import ZoneInfo
    BER = ZoneInfo("Europe/Berlin")
except Exception:  # noqa: BLE001
    BER = None
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
STORED = {"source": "kernel", "kernel": "6.18.60", "urgency": "critical", "reason": "Sicherheit",
          "announced": "2026-12-03T12:00:00+00:00", "at": "2026-12-05T02:30:00+00:00",
          "at_local": "2026-12-05 03:30 CET", "state": "planned"}
if BER:
    p = host_care.postpone_plan(STORED, "joerg", now=NOW, tz=BER)
    ok("ein Plan von Hand, einen Tag später, Dringlichkeit und Grund bleiben",
       p["source"] == "manual" and p["at_local"].startswith("2026-12-06 03:30")
       and p["urgency"] == "critical" and p["reason"] == "Sicherheit" and p["by"] == "joerg"
       and p["postponed_from"] == "2026-12-05 03:30 CET", p)
    ok("... die Ankündigung bleibt die alte (kein kürzerer Vorlauf durch die Hintertür)",
       p["announced"] == STORED["announced"])
    sw = dict(STORED, at="2026-03-28T03:00:00+00:00", at_local="2026-03-28 04:00 CET")
    p = host_care.postpone_plan(sw, "joerg", now=datetime(2026, 3, 27, tzinfo=timezone.utc), tz=BER)
    ok("über die Umstellungsnacht: dieselbe Uhrzeit, neue Zone",
       p["at_local"] == "2026-03-29 04:00 CEST" and p["at"].startswith("2026-03-29T02:00"), p)
    plan2, _ev = host_care.compute_plan({"kernel": {"reboot_required": True}, "reboot_window": "03:00"},
                                        {}, host_care.postpone_plan(STORED, "j", now=NOW, tz=BER),
                                        now=NOW, tz=BER)
    ok("der Minutenlauf behält den verschobenen Plan (kein Rücksprung auf den gemessenen)",
       plan2["at_local"].startswith("2026-12-06 03:30") and plan2["source"] == "manual", plan2)
for bad, label in ((None, "kein Plan"), (dict(STORED, state="rebooting"), "Neustart läuft schon")):
    try:
        host_care.postpone_plan(bad, "j", now=NOW)
        ok(f"{label}: abgelehnt", False)
    except ValueError:
        ok(f"{label}: abgelehnt", True)

print("=== mobile_actions: eine Aktion des Knotens ===")
ok("reboot-postpone ist eine Aktion des Knotens, ohne Instanz",
   ma.instance_of("reboot-postpone", "shop") == ("", ""))
ok("jede andere braucht eine Instanz", ma.instance_of("restart", "") == ("", "Welche Instanz?")
   and ma.instance_of("restart", "shop") == ("shop", ""))
pl, why = ma.clean("reboot-postpone", {"at": "2026-12-05 03:30 CET", "to": "2026-12-06 03:30",
                                       "extra": "x"})
ok("Felder: von und nach, sonst nichts", pl == {"at": "2026-12-05 03:30 CET", "to": "2026-12-06 03:30"}
   and not why)
ok("Titel mit von → nach", ma.title("reboot-postpone", pl)
   == "Geplanten Neustart verschieben: 2026-12-05 03:30 CET → 2026-12-06 03:30")
ok("das Digest bindet die Zeit", ma.digest("", "reboot-postpone", pl)
   != ma.digest("", "reboot-postpone", dict(pl, to="2026-12-07 03:30")))
ident = open(os.path.join(SERVICES, "identity", "app.py"), encoding="utf-8").read()
ok("identity fragt mit derselben Regel (instance_of)", "mobile_actions.instance_of(" in ident)

# ------------------------------------------------------------------ node
print("=== Knoten: „Lage gesehen“ (matter-seen) ===")
sys.path.insert(0, os.path.join(HERE, "..", "platform"))
import appctl  # noqa: E402

appctl.run = lambda cmd, *a, **kw: types.SimpleNamespace(stdout="", stderr="", returncode=0)
os.makedirs(appctl.APPS_DIR, exist_ok=True)
appctl.resolve_tenant = resolve
appctl.ensure_default_tenant = lambda: "t-def"
with open(appctl.REGISTRY, "w", encoding="utf-8") as f:
    json.dump({"instances": INSTS_B}, f)
NODE_USERS = [{"username": "joerg", "tenant": "t-def", "roles": ["server_admin"], "active": True},
              {"username": "vera", "tenant": "t-club", "roles": ["tenant_admin"], "active": True},
              {"username": "otto", "tenant": "t-def", "roles": ["tenant_admin"], "active": True},
              {"username": "anna", "tenant": "t-club", "roles": ["user"], "active": True},
              {"username": "paul", "tenant": "t-club", "roles": ["user"], "active": True}]
appctl._read_identity_users = lambda: NODE_USERS
WROTE = []
appctl.situation_write = lambda now=None, force=False: WROTE.append(force)
os.makedirs(appctl.NOTIFY_DIR, exist_ok=True)
MATTERS = {"t-club": {"instance.down/club-web": {"type": "instance.down", "instanz": "club-web",
                                                 "opened": "2026-12-04T10:00:00+00:00"},
                      "instance.down/club-shop": {"type": "instance.down", "instanz": "club-shop",
                                                  "opened": "2026-12-04T10:00:00+00:00"}},
           "t-def": {"disk.full": {"type": "disk.full", "opened": "2026-12-04T09:00:00+00:00"}}}
with open(appctl.NOTIFY_STATE_FILE, "w", encoding="utf-8") as f:
    json.dump({"matters": MATTERS}, f)


def spool(rid, req):
    q = os.path.join(appctl.SPOOL_DIR, "queue")
    os.makedirs(q, exist_ok=True)
    with open(os.path.join(q, rid + ".json"), "w", encoding="utf-8") as f:
        json.dump(dict({"id": rid, "instance": ""}, **req), f)
    appctl.cmd_process_deploys(None)
    return json.load(open(os.path.join(appctl.SPOOL_DIR, "results", rid + ".json"), encoding="utf-8"))


def log_lines():
    try:
        return [json.loads(ln) for ln in open(appctl.TENANT_LOG, encoding="utf-8") if ln.strip()]
    except OSError:
        return []


def seen_file():
    try:
        return json.load(open(appctl.NOTIFY_SEEN_FILE, encoding="utf-8"))
    except OSError:
        return {}


def seen_names(tid, key):
    return [x["person"] for x in ((seen_file().get(tid) or {}).get(key) or {}).get("seen", [])]


r = spool("s1", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/club-web",
                 "by": "anna", "via": "mobile"})
ln = [e for e in log_lines() if e["action"] == "matter.seen"]
ok("gebundene Betreuerin quittiert ihre Instanz: vermerkt, Audit mit via: mobile",
   r.get("ok") and seen_names("t-club", "instance.down/club-web") == ["anna"]
   and ln and ln[-1]["who"] == "anna" and ln[-1].get("via") == "mobile", (r, ln))
ok("... die Lage wird sofort neu geschrieben", WROTE == [True])
ok("... die Meldung bleibt offen (schließt nichts)",
   "instance.down/club-web" in json.load(open(appctl.NOTIFY_STATE_FILE))["matters"]["t-club"])
r = spool("s2", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/club-web",
                 "by": "vera"})
ok("tenant_admin des Mandanten: auch", r.get("ok") and
   seen_names("t-club", "instance.down/club-web") == ["vera", "anna"])
r = spool("s3", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/club-web",
                 "by": "otto"})
ok("tenant_admin eines anderen Mandanten: abgelehnt, im Audit", not r.get("ok")
   and "not one you receive" in r["message"]
   and [e for e in log_lines() if e["action"] == "matter.seen"][-1]["result"] == "denied", r)
r = spool("s4", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/club-web",
                 "by": "paul"})
ok("ungebundene Person desselben Mandanten: abgelehnt", not r.get("ok"))
r = spool("s5", {"action": "matter-seen", "tenant": "t-def", "matter": "disk.full", "by": "otto"})
ok("tenant_admin: die Meldung des Knotens nicht", not r.get("ok"))
r = spool("s6", {"action": "matter-seen", "tenant": "t-def", "matter": "disk.full", "by": "joerg"})
ok("server_admin: die Meldung des Knotens ja", r.get("ok") and seen_names("t-def", "disk.full") == ["joerg"])
r = spool("s7", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/gone",
                 "by": "joerg"})
ok("eine geschlossene Meldung: „no longer open“", not r.get("ok") and "no longer open" in r["message"])
r = spool("s8", {"action": "matter-seen", "tenant": "t-club", "matter": "instance.down/club-web"})
ok("ohne Person: abgelehnt wie jeder Auftrag", not r.get("ok") and "signed-in" in r["message"])
ok("die Datei ist nur für root (0600)", (os.stat(appctl.NOTIFY_SEEN_FILE).st_mode & 0o077) == 0
   or os.name == "nt")
ok("die Eingaben der Lage lesen die Quittungen", "seen" in appctl.situation_inputs.__code__.co_names
   or "NOTIFY_SEEN_FILE" in appctl.situation_inputs.__code__.co_names)

print("=== Knoten: Neustart verschieben (care-reboot) ===")
CARE = []
appctl._care_fresh = lambda *a, **kw: CARE.append("fresh") or {}
ANN = []
appctl._care_announce = lambda events, **kw: ANN.append((events, kw))
appctl.host_care.local_tz = lambda *a, **kw: BER or timezone.utc
plan0 = dict(STORED, at="2027-01-05T02:30:00+00:00", at_local="2027-01-05 03:30 CET")
host_care.save_plan(plan0, appctl.APPS_DIR)
r = spool("c1", {"action": "care-reboot", "op": "postpone", "at": "2027-01-05 03:30 CET",
                 "to": "2027-01-06 03:30", "by": "vera"})
ok("tenant_admin: abgelehnt, der Plan bleibt", not r.get("ok") and "server admin" in r["message"]
   and host_care.load_plan(appctl.APPS_DIR)["at_local"] == "2027-01-05 03:30 CET", r)
r = spool("c2", {"action": "care-reboot", "op": "postpone", "at": "2027-01-04 03:30 CET",
                 "to": "2027-01-05 03:30", "by": "joerg"})
ok("ein Plan, den das Handy anders sah: abgelehnt, nichts bewegt", not r.get("ok")
   and "moved meanwhile" in r["message"] and not ANN, r)
r = spool("c2b", {"action": "care-reboot", "op": "postpone", "at": "2027-01-05 04:30 CET",
                  "to": "2027-01-06 03:30", "by": "joerg"})
ok("... auch wenn nur die Ausgangszeit nicht stimmt (das Ziel passt zum gespeicherten Plan)",
   not r.get("ok") and "moved meanwhile" in r["message"] and not ANN, r)
r = spool("c3", {"action": "care-reboot", "op": "postpone", "at": "2027-01-05 03:30 CET",
                 "to": "2027-01-07 03:30", "by": "joerg"})
ok("ein anderes Ziel als einen Tag: abgelehnt", not r.get("ok") and not ANN)
r = spool("c4", {"action": "care-reboot", "op": "postpone", "at": "2027-01-05 03:30 CET",
                 "to": "2027-01-06 03:30", "by": "joerg", "via": "mobile"})
pl = host_care.load_plan(appctl.APPS_DIR)
ok("server_admin: verschoben, als Plan von Hand gespeichert",
   r.get("ok") and pl["at_local"].startswith("2027-01-06 03:30") and pl["source"] == "manual"
   and pl["by"] == "joerg", (r, pl))
ok("... angekündigt wie an der Kommandozeile (reboot.moved, allen Mandanten), neu gemessen",
   ANN and ANN[-1][0][0][0] == "reboot.moved" and "postponed" in ANN[-1][0][0][2]
   and CARE == ["fresh"], ANN)
r = spool("c5", {"action": "care-reboot", "op": "cancel", "by": "joerg"})
ok("andere Operationen gibt es an dieser Tür nicht", not r.get("ok") and "unknown" in r["message"])

# ------------------------------------------------------------------ portal
print("=== Portal: gebundene Personen am Handy ===")
try:
    import flask  # noqa: F401
except ImportError as e:
    print("SKIP  Portal:", e)
    flask = None
if flask is not None:
    sys.path.insert(0, os.path.join(SERVICES, "portal"))
    sys.modules.pop("app", None)
    portal = importlib.import_module("app")
    import mobile_view as mv  # noqa: E402
    HOST = "oaap-test.example"
    USERS_P = NODE_USERS
    portal.load_instances = lambda: INSTS_B
    portal.identity_users = lambda: USERS_P
    portal.load_tenants = lambda: TEN
    portal.resolve_tenant = resolve
    portal.caller_record = lambda: next((u for u in USERS_P
                                         if u["username"] == portal.caller_name()), None)
    portal.host_tenant_scope = lambda host: ("", True)   # (tenant of the host, place known)
    portal._mobile_node = lambda: ""
    portal.tenant_name = lambda t: t
    VIEWS = {"t-club": VIEW, "node": dict(VIEW, scope="node", label="Knoten")}
    VIEW["unusual"][0]["matter"] = "instance.down/club-web"
    VIEW["unusual"][1]["matter"] = "instance.down/club-shop"
    portal.situation_view = lambda scope: VIEWS.get(scope)
    FACTS = {"plan": dict(plan0)}
    portal.care_facts = lambda: FACTS
    SENT = []
    ANSWER = {"res": {"ok": True, "message": "ok"}}

    def fake_queue(name, payload, wait):
        SENT.append((name, payload))
        return ANSWER["res"]
    portal._queue_and_wait = fake_queue
    pc = portal.app.test_client()

    def hh(user, roles):
        return {"X-OAAP-User": user, "X-OAAP-Roles": roles, "Host": HOST}
    AN, PA, VE, JO = (hh("anna", "user"), hh("paul", "user"), hh("vera", "tenant_admin"),
                      hh("joerg", "server_admin,user"))

    j = pc.get("/m/api/lage", headers=AN).get_json()
    ok("gebunden: eine Lage, nur ihre zwei Club-Instanzen (nicht die fremde web)",
       j["ok"] and sorted(j["view"]["instances"]) == ["club-shop", "club-web"], j)
    ok("... Rolle „zuständig“, keine Kurzlinks (Stufe 4), kein Knoten-Schalter",
       j["who"]["role"] == situation.BOUND_ROLE and not j["shortlinks"]["ok"]
       and j["node_switches"] == {}, j["who"])
    ok("... Knöpfe nach Rolle: Betreuerin schaltet, Beobachterin nicht",
       "maintenance" in (j["switches"]["club-web"].get("may") or [])
       and "promote" not in (j["switches"]["club-web"].get("may") or ["promote"])
       and j["switches"]["club-shop"].get("may") == sorted(bindings.ACTIONS["observer"]),
       j["switches"])
    r = pc.get("/m/api/lage", headers=PA)
    ok("ohne Bindung: 403", r.status_code == 403)
    j = pc.get("/m/api/lage", headers=VE).get_json()
    ok("tenant_admin: ganze Mandantensicht, ohne may-Liste",
       sorted(j["view"]["instances"]) == ["club-shop", "club-web"]
       and "may" not in j["switches"]["club-web"] and j["node_switches"] == {})
    j = pc.get("/m/api/lage", headers=JO).get_json()
    ok("server_admin: der Neustart mit von → nach",
       j["node_switches"] == {"reboot": {"at": "2027-01-05 03:30 CET", "to": "2027-01-06 03:30"}},
       j["node_switches"])
    with portal.app.test_request_context("/geraete", headers=AN):
        ok("Koppeln: auch für Gebundene", portal._may_pair())
    with portal.app.test_request_context("/geraete", headers=PA):
        ok("... nicht für Ungebundene", not portal._may_pair())
    import nav_view  # noqa: E402
    ok("die Seite Geräte erscheint für Gebundene im Menü",
       any(i[0] == "devices" and i[3] == "can_devices" for _t, its in nav_view.GROUPS for i in its))

    print("=== Portal: /m/api/gesehen ===")

    def seen_post(h, tenant, matter, origin_ok=True):
        hdr = dict(h)
        if not origin_ok:
            hdr.update({"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
        return pc.post("/m/api/gesehen", json={"tenant": tenant, "matter": matter}, headers=hdr)
    r = seen_post(AN, "t-club", "instance.down/club-web")
    ok("über ihre Instanz: an den Knoten, ohne Fingerabdruck, mit via",
       r.status_code == 200 and SENT[-1] == ("", {"action": "matter-seen", "tenant": "t-club",
                                                  "matter": "instance.down/club-web",
                                                  "via": "mobile"}), (r.get_json(), SENT))
    n = len(SENT)
    r = seen_post(AN, "t-def", "instance.down/web")
    ok("eine Meldung, die nicht in ihrer Lage steht (fremder Mandant): 404, nichts gesendet",
       r.status_code == 404 and len(SENT) == n, r.get_json())
    r = seen_post(PA, "t-club", "instance.down/club-web")
    ok("ohne Bindung: 403", r.status_code == 403 and len(SENT) == n)
    r = seen_post(AN, "t-club", "instance.down/club-web", origin_ok=False)
    ok("fremde Herkunft: 403", r.status_code == 403 and len(SENT) == n)
    ANSWER["res"] = {"ok": False, "message": "this matter is no longer open"}
    r = seen_post(VE, "t-club", "instance.down/club-shop")
    ok("inzwischen erledigt: ein deutscher Satz", r.status_code == 409
       and "erledigt" in r.get_json()["error"])

    print("=== Portal: Neustart verschieben (Aktion des Knotens) ===")
    RB = {"at": "2027-01-05 03:30 CET", "to": "2027-01-06 03:30"}

    def act(h, params, confirm=None):
        payload, _w = ma.clean("reboot-postpone", params)
        hdr = dict(h)
        hdr[portal.MOBILE_CONFIRMED_HEADER] = confirm or ma.digest("", "reboot-postpone", payload)
        return pc.post("/m/api/aktion", json={"instance": "", "action": "reboot-postpone",
                                              "params": params}, headers=hdr)
    ANSWER["res"] = {"ok": True, "message": "reboot postponed"}
    del SENT[:]
    r = act(JO, RB)
    ok("server_admin, bestätigt: die neue Knoten-Tür mit von → nach, via",
       r.status_code == 200 and SENT == [("", {"action": "care-reboot", "op": "postpone",
                                               "at": RB["at"], "to": RB["to"], "via": "mobile"})]
       and "2027-01-06 03:30" in r.get_json()["message"], (r.get_json(), SENT))
    r = act(JO, RB, confirm=ma.digest("", "reboot-postpone", dict(RB, to="2027-01-08 03:30")))
    ok("Digest eines anderen Ziels: 403", r.status_code == 403 and len(SENT) == 1)
    r = act(JO, dict(RB, to="2027-01-08 03:30"))
    ok("ein anderes Ziel als einen Tag: 409, nichts gesendet", r.status_code == 409 and len(SENT) == 1)
    FACTS["plan"] = dict(plan0, at_local="2027-01-09 03:30 CET")
    r = act(JO, RB)
    ok("der Plan hat sich inzwischen bewegt: 409", r.status_code == 409 and len(SENT) == 1
       and "geändert" in r.get_json()["error"])
    FACTS["plan"] = dict(plan0)
    r = act(VE, RB)
    ok("tenant_admin: 403", r.status_code == 403 and len(SENT) == 1)
    r = act(AN, RB)
    ok("gebunden: 403", r.status_code == 403 and len(SENT) == 1)
    FACTS["plan"] = dict(plan0, state="rebooting")
    j = pc.get("/m/api/lage", headers=JO).get_json()
    ok("während des Neustarts: kein Knopf", j["node_switches"] == {})
    FACTS["plan"] = dict(plan0)

    page = mv.page("OAAP Lage", "Lage")
    ok("App: Knöpfe nur nach may (Gebundene), sonst alle",
       "const can=a=>!s.may||s.may.indexOf(a)>=0" in page and "b2('maintenance'" in page
       and "b2('rebuild'" in page)
    ok("App: Beobachter lesen, mit Satz", "Als Beobachter liest du" in page)
    ok("App: „Gesehen“ mit Namen und Knopf, ohne Fingerabdruck",
       "'/m/api/gesehen'" in page and "'Gesehen: '" in page and "seenLine(t,e" in page)
    ok("App: Neustart verschieben mit von → nach, als Aktion des Knotens",
       "go('reboot-postpone',{at:rb.at,to:rb.to})" in page and "actCard(main,'')" in page)

print()
print(f"{'OK' if not fails else 'FEHLER'}: {fails} fehlgeschlagen")
sys.exit(1 if fails else 0)
