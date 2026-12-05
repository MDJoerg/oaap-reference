#!/usr/bin/env python3
"""Kommandos Stufe 2 auf dem Wirt (RFC-0089 §2.3/§2.4) und WireGuard nach
einem Neustart (RFC-0044 §5.1c).

A  die Angaben eines Verbs: genau die der geschlossenen Liste;
B  backup.run: dieselbe Einheit wie nachts, sofort „angenommen“, das
   Ergebnis aus backup-last.json -- nie aus einem Lauf von vorher;
C  reboot.plan nie früher als 24 h, nie „kritisch“, wie von Hand angekündigt
   mit Zentrale und Person; reboot.cancel wie von Hand;
D  die Karte „Kommandos“: nur der Server-Admin, Annehmen/Ablehnen am Knoten,
   die Sicht nennt kein Geheimnis;
E  die Seite bietet nur an, was der Knoten annimmt;
F  WireGuard kommt nach einem Neustart von selbst zurück -- nur mit
   Zustandsdatei, erst wenn das Gateway eine Adresse hat.

Braucht kein Docker und keinen Knoten. Aufruf: python3 test/test_fleet_cmd_stage2.py
"""
import ast
import datetime
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp(prefix="oaap-cmd2-test-")
os.environ["OAAP_DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(HERE, "..", "platform", "services"))
sys.path.insert(0, os.path.join(HERE, "..", "platform"))

import appctl as a                                             # noqa: E402
import fleet_cmd as fc                                         # noqa: E402
import host_care as hc                                         # noqa: E402
import metrics_sender as ms                                    # noqa: E402

try:
    from jinja2 import Environment
except ImportError:                                            # pragma: no cover
    print("jinja2 fehlt -- pip install jinja2")
    sys.exit(1)

fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:700]}")


def raises(fn, *x, **k):
    try:
        fn(*x, **k)
    except SystemExit:
        return a.LAST_DIE or "die"
    except Exception as exc:  # noqa: BLE001
        return str(exc)
    return ""


os.makedirs(a.APPS_DIR, exist_ok=True)
AUDIT = []
a.audit_fleet = lambda rec: AUDIT.append(rec)
ANNOUNCED = []
a._care_announce = lambda events, **k: ANNOUNCED.append((events, k))

print("=== A: Angaben eines Verbs ===")
ok("ping: keine Angaben", a.fleet_command_args("ping") == {})
ok("reboot.plan: Zeit und Grund", a.fleet_command_args("reboot.plan", "2026-12-07 03:00", " Kernel ")
   == {"at": "2026-12-07 03:00", "reason": "Kernel"})
ok("reboot.cancel: Grund darf leer sein", a.fleet_command_args("reboot.cancel") == {"reason": ""})
ok("ping --at: abgelehnt", "takes no --at" in raises(a.fleet_command_args, "ping", "2026-12-07 03:00"))

print("\n=== B: backup.run ===")
a.BACKUP_RUN_FILE = os.path.join(a.APPS_DIR, "backup-last.json")
SYSTEMCTL = []
a._systemctl = lambda *x, **k: (SYSTEMCTL.append(x)
                                or types.SimpleNamespace(returncode=0, stdout="", stderr=""))
a.backup_timer_installed = lambda: False
CMD = {"id": "c-20261205-0000abcd", "by": "joerg (server_admin, hub oaapi01)"}
ok("ohne nächtliche Sicherung: fehlgeschlagen mit Hinweis auf das Skript",
   "install-backup-timer" in raises(a._fleet_cmd_backup_run, {}, CMD, 0) and not SYSTEMCTL)
a.backup_timer_installed = lambda: True


def record(state, started, **f):
    with open(a.BACKUP_RUN_FILE, "w", encoding="utf-8") as fh:
        json.dump(dict({"state": state, "started": started}, **f), fh)


record("ok", "2026-12-05T03:30:00+00:00", bytes=10 ** 9)
res = a._fleet_cmd_backup_run({}, CMD, 0)
ok("startet die Einheit der Nacht, ohne zu warten",
   SYSTEMCTL == [("start", "--no-block", "oaap-backup.service")], SYSTEMCTL)
ok("antwortet später (Later), Frist vier Stunden",
   isinstance(res, ms.Later) and res.within == 4 * 3600 and res.wait.get("after"), vars(res))
ok("Audit der Zentrale-Handlung mit Person", AUDIT and AUDIT[-1]["by"] == CMD["by"], AUDIT)
after = res.wait
ok("der Lauf von heute Nacht ist NICHT das Ergebnis", a._fleet_cmd_follow("backup.run", after, 0) is None)
now_iso = a._iso_now()
record("running", now_iso)
ok("läuft: kein Ergebnis", a._fleet_cmd_follow("backup.run", after, 0) is None)
record("ok", now_iso, bytes=2_100_000_000, instances=9, downtime_seconds=14, total_seconds=80,
       finished=now_iso)
r = a._fleet_cmd_follow("backup.run", after, 0)
ok("fertig: erledigt mit Größe, Ausfall und Dauer",
   r and r[0] == "done" and "2.1 GB" in r[1] and "14 s" in r[1] and r[2]["bytes"] == 2_100_000_000, r)
record("failed", now_iso, message="tar exit 2: kein Platz")
r = a._fleet_cmd_follow("backup.run", after, 0)
ok("fehlgeschlagen: mit dem Grund der Sicherung", r and r[0] == "failed" and "kein Platz" in r[1], r)
SYSTEMCTL.clear()
record("running", now_iso)
res = a._fleet_cmd_backup_run({}, CMD, 0)
ok("läuft schon: kein zweiter Start, das laufende Ergebnis wird nachgereicht",
   not SYSTEMCTL and isinstance(res, ms.Later) and "läuft schon" in res.text, (SYSTEMCTL, vars(res)))

print("\n=== C: reboot.plan / reboot.cancel ===")
hc.local_tz = lambda *x, **k: datetime.timezone.utc
soon = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=3)).strftime(
    "%Y-%m-%d %H:%M")
later = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)).strftime(
    "%Y-%m-%d %H:%M")
ok("in 3 h: abgelehnt (früher entscheidet ein Mensch am Knoten)",
   "24 h" in raises(a._fleet_cmd_reboot_plan, {"at": soon, "reason": "Kernel"}, CMD, 0)
   and hc.load_plan(a.APPS_DIR) is None and not ANNOUNCED)
ok("'now': abgelehnt", "24 h" in raises(a._fleet_cmd_reboot_plan, {"at": "now", "reason": "x"}, CMD, 0))
text, data = a._fleet_cmd_reboot_plan({"at": later, "reason": "Kernel 6.18.56"}, CMD, 0)
plan = hc.load_plan(a.APPS_DIR) or {}
ok("in 2 Tagen: gespeichert als Plan von Hand, Pflege, mit Kommando-Nummer",
   plan.get("source") == "manual" and plan.get("urgency") == "care"
   and plan.get("via") == f"command {CMD['id']}" and plan.get("by") == CMD["by"], plan)
ok("angekündigt wie von Hand, mit Zentrale und Person",
   ANNOUNCED and ANNOUNCED[-1][0][0][0] == "reboot.planned"
   and "by command from the hub" in ANNOUNCED[-1][0][0][2] and ANNOUNCED[-1][1]["who"] == CMD["by"],
   ANNOUNCED[-1:])
ok("Antwort nennt die Zeit", later[:10] in text and data["at_local"].startswith(later[:10]), text)
text, data = a._fleet_cmd_reboot_cancel({"reason": "doch nicht"}, CMD, 0)
ok("absagen: Plan weg, angekündigt mit Grund",
   hc.load_plan(a.APPS_DIR) is None and data["cancelled"]
   and ANNOUNCED[-1][0][0][0] == "reboot.cancelled" and "doch nicht" in ANNOUNCED[-1][0][0][2])
ok("ohne Plan: erledigt, sagt es", a._fleet_cmd_reboot_cancel({"reason": ""}, CMD, 0)[1]
   == {"cancelled": False})
hc.save_plan({"state": "rebooting", "at": "2026-12-05T03:00:00Z", "at_local": "x"}, a.APPS_DIR)
ok("während des Neustarts: weder planen noch absagen",
   "startet gerade neu" in raises(a._fleet_cmd_reboot_cancel, {"reason": ""}, CMD, 0)
   and "startet gerade neu" in raises(a._fleet_cmd_reboot_plan, {"at": later, "reason": "x"}, CMD, 0))
hc.clear_plan(a.APPS_DIR)
ok("die Aktionen sind die, die der Sender bekommt",
   set(a.fleet_cmd_actions()) == {"backup.run", "reboot.plan", "reboot.cancel", "follow"})

print("\n=== D: die Karte „Kommandos“ (Spool) ===")
a.METRICS_SENDER_DIR = os.path.join(DATA, "metrics-sender")
a.FLEET_CMD_KEYS = os.path.join(DATA, "fleet", "command-keys.json")
a.FLEET_CMD_SENT = os.path.join(DATA, "fleet", "commands.json")
a.FLEET_STATE = os.path.join(DATA, "fleet", "state.json")
a.FLEET_CMD_VIEW = os.path.join(a.APPS_DIR, "fleet-command-view.json")
a.fleet_node_name = lambda: "oaapi01"
ms.configure(a.METRICS_SENDER_DIR, "mqtts://hub.example.org", "u", "geheim", node="oaapi01")
ok("tenant_admin: abgelehnt",
   a.fleet_command_job({"op": "accept", "args": {"verb": "backup.run"}}, "tenant_admin", "x")[0]
   is False)
okk, msg = a.fleet_command_job({"op": "accept", "args": {"verb": "backup.run"}}, "server_admin", "j")
ok("Kommandos aus: Annehmen sagt es", not okk and "off" in msg, msg)
have, _ = ms.enable_command(a.METRICS_SENDER_DIR, 0)
okk, msg = a.fleet_command_job({"op": "accept", "args": {"verb": "backup.run"}}, "server_admin", "j")
ok("annehmen: backup.run dazu, Audit mit Person",
   okk and "backup.run" in ms.load_command(a.METRICS_SENDER_DIR)["accept"]
   and AUDIT[-1]["event"] == "command.accept" and AUDIT[-1]["by"] == "j", (msg, AUDIT[-1:]))
okk, msg = a.fleet_command_job({"op": "refuse", "args": {"verb": "ping"}}, "server_admin", "j")
ok("ablehnen: ping weg", okk and "ping" not in ms.load_command(a.METRICS_SENDER_DIR)["accept"], msg)
okk, msg = a.fleet_command_job({"op": "send", "args": {"node": "oaap-test", "verb": "ping"}},
                               "server_admin", "j")
ok("senden ohne Schlüssel: der Satz der Befehlszeile, kein Absturz",
   not okk and "no command key" in msg, msg)
okk, msg = a.fleet_command_job({"op": "send", "args": {"node": "oaap-test", "verb": "shell"}},
                               "server_admin", "j")
ok("unbekanntes Verb: abgelehnt", not okk and "Unbekannt" in msg, msg)
okk, msg = a.fleet_command_job({"op": "rm", "args": {}}, "server_admin", "j")
ok("unbekannter Schritt: abgelehnt", not okk, msg)
os.makedirs(os.path.dirname(a.FLEET_CMD_KEYS), exist_ok=True)
SECRET = fc.new_secret()
with open(a.FLEET_CMD_KEYS, "w") as f:
    json.dump({"oaap-test": {"secret": SECRET, "added": "2026-12-05T09:00:00Z"}}, f)
with open(a.FLEET_STATE, "w") as f:
    json.dump({"nodes": {"oaapi01/oaap-test": {"name": "oaap-test", "via": "oaapi01", "rx": 100,
                                               "alive": {"commands": ["ping", "backup.run"]}},
                         "x/oaap-test": {"name": "oaap-test", "via": "x", "rx": 50,
                                         "alive": {"commands": []}}},
               "commands": {}}, f)
with open(a.FLEET_CMD_SENT, "w") as f:
    json.dump([{"id": "c-20261205-00000001", "node": "oaap-test", "verb": "backup.run",
                "by": "j", "issued": fc.iso(10), "expires": fc.iso(910), "entry": "oaapi01"}], f)
v = a.fleet_command_view_write(now=20)
raw = open(a.FLEET_CMD_VIEW, encoding="utf-8").read()
ok("Sicht: Knoten mit den Verben, die er zuletzt nannte (neuester Eingang)",
   v["hub"]["nodes"][0]["accepts"] == ["ping", "backup.run"] and v["hub"]["nodes"][0]["via"] == "oaapi01",
   v["hub"])
ok("Sicht: die gesendeten Kommandos mit Stand", v["hub"]["rows"][0]["state"] == "wartet", v["hub"]["rows"])
ok("Sicht: eigene Annahmen des Knotens", v["node"]["on"] and "backup.run" in v["node"]["accept"])
ok("Sicht nennt kein Geheimnis (weder Zentrale noch Knoten)",
   SECRET not in raw and have["secret"] not in raw and "secret" not in raw)
ok("Sicht für die Seite lesbar (0644)", os.name == "nt" or oct(os.stat(a.FLEET_CMD_VIEW).st_mode)[-3:] == "644")

print("\n=== E: die Seite ===")
APP_PY = os.path.join(HERE, "..", "platform", "services", "portal", "app.py")
tree = ast.parse(io.open(APP_PY, encoding="utf-8").read())


def const(name):
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, "id", "") == name for t in n.targets))
    return eval(compile(ast.Expression(node.value), APP_PY, "eval"), {})


TEXT = const("CMD_VERB_TEXT")
BODY = Environment(autoescape=True).from_string(const("FLEET_CMD_BODY"))
ctx = {"is_server_admin": True, "cv": v, "cmd_text": TEXT, "cmd_help": const("CMD_VERB_HELP"),
       "cmd_state": const("CMD_STATE_TEXT"), "cmd_verbs": list(TEXT)}
html = BODY.render(**ctx)
ok("Knöpfe nur für angenommene Verben (Ping, Sicherung), kein Neustart",
   'value="ping"' in html and 'value="backup.run"' in html and 'name="verb" value="reboot.plan"' not in html
   .split("Was dieser Knoten")[0], html[:2000])
ok("das Nicht-Angenommene steht da, mit wer es freischaltet",
   "Nicht angenommen:" in html and "nur der Knoten selbst" in html)
ok("„keine Antwort“ ist keine Ablehnung (Satz auf der Seite)", "keine Ablehnung" in html)
ok("eigene Annahmen mit Umschalter", 'value="refuse"' in html and 'value="accept"' in html)
ok("kein Schlüssel auf der Seite", SECRET not in html and "OAAP-CMD1." not in html)
ok("Nicht-Server-Admin: keine Karte", BODY.render(**dict(ctx, is_server_admin=False)).strip() == "")
v2 = dict(v, hub=dict(v["hub"], nodes=[dict(v["hub"]["nodes"][0],
                                            accepts=list(fc.VERBS))]))
html2 = BODY.render(**dict(ctx, cv=v2))
ok("nimmt alles an: Neustart planen mit Zeit und Grund (Pflicht)",
   'type="datetime-local" name="at" required' in html2 and 'name="reason" maxlength="200" required' in html2)
src = io.open(APP_PY, encoding="utf-8").read()
ok("die Seite macht aus dem Feld die Uhrzeit des Knotens (T -> Leerzeichen)",
   '.replace("T", " ")[:16]' in src)

print("\n=== F: WireGuard nach einem Neustart ===")
ACCESS = {"a1": {"id": "a1", "instance": "shop", "tenant": "t1", "shape": "wireguard",
                 "expires": "2999-01-01T00:00:00+00:00", "state": "open",
                 "target": {"peer_pubkey": "P", "tunnel_ip": "10.99.0.2"}}}
UPS, NS, STATE, GW = [], set(), {"shop": {"pubkey": "S"}}, {"ip": "172.20.0.2"}
a.access_alive = lambda rec: True
a.wg_instance_state = lambda inst: STATE.get(inst)
a.netns_exists = lambda ns: ns in NS
a.wg_netns = lambda inst: f"oaap-wg-{inst}"
a.wg_available = lambda: True
a.app_network = lambda inst: f"oaap-inst-{inst}"
a.container_ip = lambda c, net: GW["ip"]
a.wg_instance_up = lambda inst, net, gw: UPS.append((inst, net, gw)) or ("S", STATE.get(inst))
TA = []
a.audit_tenant = lambda *x, **k: TA.append((x, k))
ok("nach dem Neustart (kein Namensraum): wieder aufgebaut, gegen die Adresse von heute",
   a.wg_heal(ACCESS) == ["shop"] and UPS == [("shop", "oaap-inst-shop", "172.20.0.2")], UPS)
ok("im Protokoll des Mandanten", TA and TA[-1][0][:2] == ("access.rebuilt", "t1"), TA)
UPS.clear()
NS.add("oaap-wg-shop")
ok("steht schon: nichts", a.wg_heal(ACCESS) == [] and not UPS)
NS.clear()
GW["ip"] = ""
ok("Gateway noch ohne Adresse (Boot): nächste Minute", a.wg_heal(ACCESS) == [] and not UPS)
GW["ip"] = "172.20.0.2"
STATE.clear()
ok("ohne Zustandsdatei: nie (neuer Port machte jede .conf ungültig)",
   a.wg_heal(ACCESS) == [] and not UPS)
STATE["shop"] = {"pubkey": "S"}


def refuse(*x):
    raise a.WireguardRefused("wireguard-tools fehlt")


a.wg_instance_up = refuse
ok("Aufbau schlägt fehl: kein Absturz, nichts gemeldet", a.wg_heal(ACCESS) == [])
a.load_access = lambda: ACCESS
a.access_close = lambda *x, **k: None
ok("der Minutenlauf (access_sweep) ruft es auf und fällt nie um", a.access_sweep() == [])

print(f"\n{'OK' if not fails else 'FEHLER'}: {fails} Fehler")
sys.exit(1 if fails else 0)
