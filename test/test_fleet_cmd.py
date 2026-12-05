#!/usr/bin/env python3
"""Kommandos von der Zentrale zum Knoten (RFC-0089 Stufen 1 und 2), ohne Broker.

Geprueft wird, was die RFC verspricht und was am ehesten still schiefginge:
nur signierte, frische, eigene, angenommene Kommandos laufen; eine
Wiederzustellung laeuft nie zweimal und ueberschreibt keine Antwort; die
Zentrale zeigt „keine Antwort“, nie „abgelehnt“; ein Knotenschluessel liest
nur seine eigenen Kommandos; `oaap.command` schreibt nur Kommandothemen.

Aufruf: python3 test/test_fleet_cmd.py
"""
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))

import fleet_cmd as fc                                         # noqa: E402
import metrics_sender as s                                     # noqa: E402
import mqtt_acl as acl                                         # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:400]}")


NOW = 1796000000
SECRET = fc.new_secret()
ACC = list(fc.DEFAULT_ACCEPT)


def topic(c, node="oaap-test", entry="oaap-demo"):
    return fc.cmd_topic(entry, node, c["id"])


print("=== Schluesseltext ===")
t = fc.key_text("oaap-test", SECRET, NOW)
ok("Text beginnt mit OAAP-CMD1. und traegt Knoten + Geheimnis",
   t.startswith("OAAP-CMD1.") and fc.read_key_text(t[:20] + "\n  " + t[20:]) == ("oaap-test", SECRET))
for bad in ("OAAP-PAIR1.abc", "OAAP-CMD1.!!!", ""):
    try:
        fc.read_key_text(bad)
        ok(f"kaputter Text {bad!r} abgelehnt", False)
    except fc.Refusal:
        ok(f"kaputter Text {bad!r} abgelehnt", True)

print("\n=== Kommando machen ===")
c = fc.make("oaap-test", "ping", {}, "joerg", SECRET, NOW)
ok("signiert, 15 Minuten, Nummer im Muster",
   c["sig"].startswith("hmac-sha256:") and fc.parse_iso(c["expires"]) - NOW == 900
   and fc.ID_RE.match(c["id"]), c)
for verb, args, word in (("shell", {}, "Unbekannt"), ("ping", {"x": 1}, "genau"),
                         ("reboot.plan", {"at": "x"}, "genau")):
    try:
        fc.make("oaap-test", verb, args, "j", SECRET, NOW)
        ok(f"{verb} {args} abgelehnt", False)
    except fc.Refusal as e:
        ok(f"{verb} {args} abgelehnt", word in str(e), e)
for ttl in ("0m", "25h", "x"):
    try:
        fc.parse_ttl(ttl)
        ok(f"Ablauf {ttl} abgelehnt", False)
    except fc.Refusal:
        ok(f"Ablauf {ttl} abgelehnt", True)
ok("Ablauf 2h = 7200", fc.parse_ttl("2h") == 7200)

print("\n=== das Urteil des Knotens ===")
ok("gutes ping wird angenommen",
   fc.judge(c, topic(c), "oaap-test", SECRET, NOW + 30, {}, ACC) == ("accepted", ""))
forged = dict(c, verb="status.send")
cases = [
    ("falsches Geheimnis", c, topic(c), "oaap-test", fc.new_secret(), NOW, ACC, "Signatur"),
    ("Feld nachtraeglich geaendert", forged, topic(c), "oaap-test", SECRET, NOW, ACC, "Signatur"),
    ("fremder Knoten (Koerper)", c, topic(c, node="raspberrypi"), "raspberrypi", SECRET, NOW, ACC,
     "anderen Knoten"),
    ("Thema nennt anderen Knoten", c, topic(c, node="raspberrypi"), "oaap-test", SECRET, NOW, ACC,
     "anderen Knoten"),
    ("abgelaufen", c, topic(c), "oaap-test", SECRET, NOW + 900 + 121, ACC, "abgelaufen"),
    ("aus der Zukunft", c, topic(c), "oaap-test", SECRET, NOW - 200, ACC, "Zukunft"),
    ("Verb nicht angenommen", c, topic(c), "oaap-test", SECRET, NOW, ["status.send"],
     "nicht angenommen"),
    ("ohne Schluessel", c, topic(c), "oaap-test", "", NOW, ACC, "kein Schl"),
]
for label, cmd, tp, node, sec, now, acc, word in cases:
    st, why = fc.judge(cmd, tp, node, sec, now, {}, acc)
    ok(f"{label}: abgelehnt mit Grund", st == "refused" and word in why, (st, why))
ok("innerhalb der Uhrtoleranz (2 min nach Ablauf) noch gut",
   fc.judge(c, topic(c), "oaap-test", SECRET, NOW + 900 + 100, {}, ACC)[0] == "accepted")
st2 = fc.make("oaap-test", "status.send", {}, "j", SECRET, NOW)
ok("Stufe 2: status.send angenommen",
   fc.judge(st2, topic(st2), "oaap-test", SECRET, NOW, {}, ACC) == ("accepted", ""))
ALL = list(fc.VERBS)
rp = fc.make("oaap-test", "reboot.plan", {"at": "2026-12-07 03:00", "reason": "Kernel"}, "j",
             SECRET, NOW)
ok("reboot.plan mit Zeit und Grund angenommen",
   fc.judge(rp, topic(rp), "oaap-test", SECRET, NOW, {}, ALL) == ("accepted", ""))
for args, word in (({"at": "morgen", "reason": "x"}, "JJJJ"), ({"at": "2026-12-07 03:00",
                                                               "reason": "  "}, "Grund"),
                   ({"at": "2026-12-07 03:00", "reason": "x" * 201}, "200")):
    try:
        fc.make("oaap-test", "reboot.plan", args, "j", SECRET, NOW)
        ok(f"Zentrale: reboot.plan {str(args)[:40]} abgelehnt", False)
    except fc.Refusal as e:
        ok(f"Zentrale: reboot.plan {str(args)[:40]} abgelehnt", word in str(e), e)
forged_rp = dict(rp, args={"at": "jetzt", "reason": "x"})
forged_rp["sig"] = fc.signature(forged_rp, SECRET)
ok("Knoten prüft die Angaben selbst (signiert, aber 'jetzt'): abgelehnt",
   fc.judge(forged_rp, topic(rp), "oaap-test", SECRET, NOW, {}, ALL)[0] == "refused")
num = dict(rp, args={"at": 5, "reason": "x"})
num["sig"] = fc.signature(num, SECRET)
ok("Angabe kein Text: abgelehnt",
   fc.judge(num, topic(rp), "oaap-test", SECRET, NOW, {}, ALL)[0] == "refused")
ok("schon gesehene Nummer: keine Antwort",
   fc.judge(c, topic(c), "oaap-test", SECRET, NOW, {c["id"]: NOW}, ACC)[0] is None)
ok("Muell ohne Nummer: keine Antwort",
   fc.judge({"verb": "ping"}, "oaap-fleet/control/x/cmd/oaap-test/y", "oaap-test", SECRET, NOW,
            {}, ACC)[0] is None)
long = dict(c)
long["expires"] = fc.iso(NOW + 2 * 86400)
long["sig"] = fc.signature(long, SECRET)
ok("Ablauf ueber 24 h: abgelehnt (D6)",
   fc.judge(long, topic(long), "oaap-test", SECRET, NOW, {}, ACC)[0] == "refused")
j = fc.remember({"alt": NOW - 8 * 86400, "neu": NOW - 86400}, "c", NOW)
ok("Journal behaelt sieben Tage", set(j) == {"neu", "c"}, j)

print("\n=== die Sicht der Zentrale ===")
sent = [dict(c, entry="oaap-demo")]
ok("ohne Antwort vor Ablauf: wartet", fc.view(sent, {}, NOW + 60)[0]["state"] == "wartet")
ok("ohne Antwort nach Ablauf: keine Antwort (nie abgelehnt)",
   fc.view(sent, {}, NOW + 3600)[0]["state"] == "keine Antwort")
ok("mit Antwort: ihr Zustand und Text",
   fc.view(sent, {c["id"]: {"state": "done", "text": "Version 1"}}, NOW)[0]["text"] == "Version 1")

print("\n=== Broker-Rechte ===")
node = {"kind": "node", "node": "oaap-test"}
R, W, SUB = acl.ACC_READ, acl.ACC_WRITE, acl.ACC_SUBSCRIBE
ta = lambda t, tenant: False  # noqa: E731
ok("Knoten abonniert seine Kommandos",
   acl.decide(node, "oaap-fleet/control/+/cmd/oaap-test/#", SUB, "oaap-node", ta)[0])
ok("... und bekommt sie zugestellt",
   acl.decide(node, topic(c), R, "oaap-node", ta)[0])
for tp, acc, label in (("oaap-fleet/control/+/cmd/raspberrypi/#", SUB, "fremde Kommandos"),
                       ("oaap-fleet/control/#", SUB, "den ganzen Baum"),
                       ("oaap-fleet/control/+/cmd/+/#", SUB, "alle Knoten"),
                       (topic(c), W, "Kommandos schreiben"),
                       ("oaap-node/oaap-test/#", SUB, "den eigenen Zweig lesen")):
    ok(f"Knoten darf nicht: {label}", not acl.decide(node, tp, acc, "oaap-node", ta)[0])
ok("oaap.command schreibt ein Kommandothema", acl.command_allows(topic(c), W)[0])
for tp, acc, label in ((topic(c), R, "lesen"), ("oaap-fleet/control/oaap-demo/cmd/x/#", W,
                                                "Platzhalter"),
                       ("oaap-node/oaap-test/alive", W, "Knotenzweig"),
                       ("oaap-fleet/control/oaap-demo/revoke/oaap-test/c-1", W, "anderer Ast")):
    ok(f"oaap.command darf nicht: {label}", not acl.command_allows(tp, acc)[0])

print("\n=== der Sender des Knotens (Schein-Client) ===")


class FakeClient:
    """Empfaengt, was in `queue` liegt; sammelt, was veroeffentlicht wird."""
    queue, published, connects = [], [], []

    def __init__(self, cfg, deadline, client_id=None):
        self.cfg, self.inbox = cfg, []

    def connect(self, secret, persistent=False):
        FakeClient.connects.append(persistent)

    def receive(self, filters, seconds):
        FakeClient.filters = filters
        out, FakeClient.queue = FakeClient.queue, []
        return out

    def subscribe_only(self, filters):
        FakeClient.subscribed = filters

    def publish(self, topic_name, payload, retain=True):
        FakeClient.published.append((topic_name, json.loads(payload), retain))

    def close(self):
        pass


with tempfile.TemporaryDirectory() as tmp:
    mdir, cdir = os.path.join(tmp, "m"), os.path.join(tmp, "c")
    os.makedirs(mdir)
    s.configure(cdir, "mqtts://hub.example.org", "u", "geheim", node="oaap-test")
    s.run(mdir, cdir, now=NOW, client_factory=FakeClient, version="0.1.431")
    ok("ohne Freischaltung: saubere Sitzung, kein commands im alive",
       FakeClient.connects == [False]
       and "commands" not in FakeClient.published[0][1], FakeClient.published[:1])
    have, made = s.enable_command(cdir, NOW)
    ok("Freischalten: ping + status.send, Dateien 0600",
       made and have["accept"] == ["ping", "status.send"]
       and (os.name == "nt" or oct(os.stat(os.path.join(cdir, s.COMMAND_SECRET)).st_mode)[-3:] == "600"))
    ok("zweites Freischalten macht kein neues Geheimnis",
       s.enable_command(cdir, NOW + 1)[0]["secret"] == have["secret"])
    FakeClient.connects, FakeClient.subscribed = [], None
    sess_ok, _ = s.open_session(cdir, client_factory=FakeClient)
    ok("Sitzung gleich beim Freischalten: persistent, eigener Filter, nichts quittiert",
       sess_ok and FakeClient.connects == [True]
       and FakeClient.subscribed == ["oaap-fleet/control/+/cmd/oaap-test/#"])
    k = s.command_key(cdir, NOW)
    ok("Schluesseltext traegt das Geheimnis des Knotens",
       fc.read_key_text(k) == ("oaap-test", have["secret"]))
    cmd = fc.make("oaap-test", "ping", {}, "joerg", have["secret"], NOW)
    bad = fc.make("oaap-test", "ping", {}, "joerg", fc.new_secret(), NOW)
    FakeClient.queue = [(topic(cmd), json.dumps(cmd).encode()),
                        (topic(bad), json.dumps(bad).encode()),
                        (topic(cmd), json.dumps(cmd).encode())]      # Wiederzustellung
    FakeClient.published, FakeClient.connects = [], []
    audits = []
    s.run(mdir, cdir, now=NOW + 40, client_factory=FakeClient, version="0.1.431",
          audit=audits.append)
    answers = [p for p in FakeClient.published if "/cmd/" in p[0]]
    ok("persistente Sitzung, abonniert den eigenen Filter",
       FakeClient.connects == [True]
       and FakeClient.filters == ["oaap-fleet/control/+/cmd/oaap-test/#"])
    ok("zwei Antworten (die Wiederzustellung bekommt keine), nicht retained",
       len(answers) == 2 and not any(a[2] for a in answers), answers)
    a1 = next(a[1] for a in answers if a[1]["id"] == cmd["id"])
    ok("ping: erledigt mit Version, Uhr und Laufzeit",
       a1["state"] == "done" and a1["data"]["version"] == "0.1.431" and "Version 0.1.431" in a1["text"]
       and answers[0][0] == f"oaap-node/oaap-test/cmd/{cmd['id']}", a1)
    a2 = next(a[1] for a in answers if a[1]["id"] == bad["id"])
    ok("falsch signiert: abgelehnt mit Grund", a2["state"] == "refused" and "Signatur" in a2["text"], a2)
    alive = next(p[1] for p in FakeClient.published if p[0].endswith("/alive"))
    ok("alive nennt die angenommenen Verben", alive.get("commands") == ["ping", "status.send"], alive)
    log = s.command_log(cdir)
    ok("Knotenprotokoll: drei Zeilen, die dritte 'ignored' (schon bearbeitet)",
       [r["verdict"] for r in log] == ["accepted", "refused", "ignored"], log)
    ok("Audit je beantwortetem Kommando", [x["answer"] for x in audits] == ["done", "refused"], audits)
    ok("das Geheimnis steht in keinem Protokoll",
       have["secret"] not in json.dumps(log) + json.dumps(audits))
    ok("refuse ping: nur noch status.send", s.set_accept(cdir, "ping", False) == ["status.send"])
    try:
        s.set_accept(cdir, "shell", True)
        ok("unbekanntes Verb freischalten abgelehnt", False)
    except s.ConfigError:
        ok("unbekanntes Verb freischalten abgelehnt", True)
    ok("Abschalten loescht Schluessel; danach wieder saubere Sitzung",
       s.disable_command(cdir) and s.load_command(cdir) is None)

print("\n=== Stufe 2 im Sender: status.send, spätes Ergebnis, Aktionen des Wirts ===")
with tempfile.TemporaryDirectory() as tmp:
    mdir, cdir = os.path.join(tmp, "m"), os.path.join(tmp, "c")
    os.makedirs(mdir)
    s.configure(cdir, "mqtts://hub.example.org", "u", "geheim", node="oaap-test")
    have, _ = s.enable_command(cdir, NOW)
    for v in ("backup.run", "reboot.plan", "reboot.cancel"):
        s.set_accept(cdir, v, True)
    have = s.load_command(cdir)
    with open(os.path.join(mdir, s.STATUS_OUT), "w") as f:
        json.dump({"digest": "d1", "document": {"x": 1}}, f)
    FakeClient.published, FakeClient.queue = [], []
    s.run(mdir, cdir, now=NOW, client_factory=FakeClient, version="v")
    ok("Status geht einmal (Änderung)",
       sum(p[0].endswith("/status") for p in FakeClient.published) == 1)
    FakeClient.published = []
    s.run(mdir, cdir, now=NOW + 60, client_factory=FakeClient, version="v")
    ok("ohne Änderung kein zweites Mal",
       not any(p[0].endswith("/status") for p in FakeClient.published))
    calls, backup = [], {"state": "running"}

    def act_backup(args, cmd, now):
        calls.append(("backup", cmd["id"]))
        return s.Later("Sicherung gestartet; das Ergebnis folgt", {"kind": "backup"}, within=600)

    def act_plan(args, cmd, now):
        calls.append(("plan", args))
        return f"Neustart geplant: {args['at']}", {"at": args["at"]}

    def follow(verb, wait, now):
        if backup["state"] == "running":
            return None
        return ("done", "Sicherung fertig: 1.0 GB", {"bytes": 10 ** 9})

    ACTS = {"backup.run": act_backup, "reboot.plan": act_plan, "follow": follow}

    def send(*cmds, now):
        FakeClient.queue = [(topic(c), json.dumps(c).encode()) for c in cmds]
        FakeClient.published = []
        s.run(mdir, cdir, now=now, client_factory=FakeClient, version="v", actions=ACTS)
        return {p[1]["id"]: p[1] for p in FakeClient.published if "/cmd/" in p[0]}

    c_st = fc.make("oaap-test", "status.send", {}, "j", have["secret"], NOW + 100)
    ans = send(c_st, now=NOW + 120)
    ok("status.send: erledigt, und der Status geht im selben Lauf noch einmal",
       ans[c_st["id"]]["state"] == "done"
       and sum(p[0].endswith("/status") for p in FakeClient.published) == 1, FakeClient.published)
    c_b = fc.make("oaap-test", "backup.run", {}, "j", have["secret"], NOW + 200)
    c_p = fc.make("oaap-test", "reboot.plan", {"at": "2026-12-07 03:00", "reason": "Kernel 6.18"},
                  "j", have["secret"], NOW + 200)
    c_x = fc.make("oaap-test", "reboot.cancel", {"reason": ""}, "j", have["secret"], NOW + 200)
    ans = send(c_b, c_p, c_x, now=NOW + 220)
    ok("backup.run: sofort 'angenommen' mit Satz, Auftrag gemerkt",
       ans[c_b["id"]]["state"] == "accepted" and "folgt" in ans[c_b["id"]]["text"]
       and c_b["id"] in s.load_pending(cdir), ans)
    ok("reboot.plan: erledigt, die Aktion bekam Zeit und Grund",
       ans[c_p["id"]]["state"] == "done" and ("plan", {"at": "2026-12-07 03:00",
                                                       "reason": "Kernel 6.18"}) in calls, calls)
    ok("Verb ohne Aktion des Wirts: fehlgeschlagen, nicht still",
       ans[c_x["id"]]["state"] == "failed" and "kann dieser Knoten nicht" in ans[c_x["id"]]["text"],
       ans[c_x["id"]])
    ans = send(now=NOW + 280)
    ok("läuft noch: keine zweite Antwort", ans == {} and c_b["id"] in s.load_pending(cdir), ans)
    backup["state"] = "ok"
    ans = send(now=NOW + 340)
    ok("fertig: zweite Antwort 'erledigt' mit Zahlen, Auftrag weg",
       ans.get(c_b["id"], {}).get("state") == "done" and ans[c_b["id"]]["data"]["bytes"] == 10 ** 9
       and not s.load_pending(cdir), ans)
    ok("die Zentrale zeigt den letzten Stand (erledigt)",
       fc.view([dict(c_b, entry="x")], {c_b["id"]: ans[c_b["id"]]}, NOW + 400)[0]["state"] == "done")
    ans = send(now=NOW + 400)
    ok("nie ein drittes Mal", ans == {}, ans)
    backup["state"] = "running"
    c_b2 = fc.make("oaap-test", "backup.run", {}, "j", have["secret"], NOW + 500)
    send(c_b2, now=NOW + 510)
    ans = send(now=NOW + 510 + 601)
    ok("kein Ergebnis in der Frist: fehlgeschlagen mit Satz",
       ans.get(c_b2["id"], {}).get("state") == "failed"
       and "erwarteten Zeit" in ans[c_b2["id"]]["text"], ans)
    log = s.command_log(cdir)
    ok("das Knotenprotokoll führt die nachgereichte Antwort",
       any(r.get("later") and r["answer"] == "done" for r in log), log[-4:])

    def boom(args, cmd, now):
        raise RuntimeError("auf diesem Knoten ist keine nächtliche Sicherung eingerichtet")
    ACTS["backup.run"] = boom
    c_b3 = fc.make("oaap-test", "backup.run", {}, "j", have["secret"], NOW + 2000)
    ans = send(c_b3, now=NOW + 2010)
    ok("Aktion wirft: fehlgeschlagen mit dem Satz (ohne Typnamen)",
       ans[c_b3["id"]]["text"].startswith("auf diesem Knoten"), ans)
    s.disable_command(cdir)
    ok("Abschalten nimmt auch offene Aufträge mit",
       not os.path.exists(os.path.join(cdir, s.COMMAND_PENDING)))

print("\n=== CONNECT-Paket ===")
p0 = s.connect_packet("id", "u", "p")
p1 = s.connect_packet("id", "u", "p", persistent=True)
ok("sauber: Flags c2, keine Eigenschaften", p0[9] == 0xc2 and p0[12] == 0, p0[:16])
ok("persistent: Flags c0, Sitzungsablauf 7 Tage",
   p1[9] == 0xc0 and p1[12:18] == b"\x05\x11" + (7 * 86400).to_bytes(4, "big"), p1[:22])

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
