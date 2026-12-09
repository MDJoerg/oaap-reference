"""The situation picture (RFC-0142 §2, stage 1): one view per scope.

What it is for: the people the platform is for are not at a desk. The phone
(`/m` in the portal), later the weekly report and the chat need the same
facts -- built three times they would disagree. So the host joins, every
five minutes, what the node already keeps into one picture per scope:

- **unusual** -- open matters (RFC-0080), instances that should run and do
  not, instances in maintenance, red points of the site check;
- **deviations** -- today and this week against the person's own history
  (page views, people's 404, CPU), the rule of `site_stats.notfound_rising`:
  compare with the weeks before and say nothing when nothing is unusual;
- **happened** -- the week's actions from the audit log;
- **coming** -- a planned reboot, a certificate that ends soon;
- **instances** -- one line per instance for the list on the phone.

No new collection of data, no secret: no content of an app, no addresses of
visitors, the sentence-level facts a mail carries.

Pure: `build(inputs)` takes what appctl read and returns {scope: view};
the tests give it dicts. The scopes are "node" (everything, the
server_admin's) and each tenant id (that tenant's instances and matters,
plus what stops every tenant's apps -- a planned reboot).
"""
import time
from datetime import datetime, timezone

SCHEMA = "oaap.situation/0.1"
EVERY = 300                    # §2: every five minutes

# matters (notify.CATALOGUE category) -> level
LEVEL_OF_CATEGORY = {"critical": "red", "health": "red",
                     "security": "yellow", "operations": "yellow"}
LEVEL_ORDER = {"red": 0, "yellow": 1, "info": 2}

# deviations -- the bars a person would act on, never a table
BASE_DAYS = 28                 # up to four weeks of history ...
BASE_MIN = 7                   # ... and at least one, or no judgment
TODAY_MIN = 50                 # views so far today: at least this ...
TODAY_UP = 2.0                 # ... and twice the usual at this hour
TODAY_DOWN = 0.3               # or under a third of a usual >= TODAY_MIN
TODAY_FROM_HOUR = 6            # before 06 UTC a day says nothing yet
WEEK_MIN = 100                 # last 7 full days: at least this ...
WEEK_UP = 2.0                  # ... and twice the weekly mean before
WEEK_DOWN = 0.5                # or half of a usual week >= WEEK_MIN
NF_MIN = 20                    # people's 404 in 7 days (site_stats NF_MIN)
NF_UP = 2.0
CPU_MIN = 30.0                 # % of one core over the last hour ...
CPU_UP = 3.0                   # ... and three times the week's mean
CERT_DAYS = 14                 # a certificate ending within this is coming
# campaigns (RFC-0144 §4, stage 2): the tenant's short-link store, by UTC day
CAMP_MIN = 50                  # a campaign's calls on its last day: at least this ...
CAMP_UP = 3.0                  # ... and three times its daily mean of the 14 days before
CAMP_BASE = 14
CAMP_FRESH = 2                 # the store reaches yesterday or the day before, else silence
CAMP_ROWS = 5                  # campaigns per tenant in the picture's numbers

HAPPENED_DAYS = 7
HAPPENED_MAX = 40
SEEN_MAX = 20                  # D7: who saw a matter -- a few names, never a log

# audit actions the picture names; report.EVENT_WORDS covers the node's,
# these are the instance actions a person on the phone wants to see.
ACTION_WORDS = {
    "instance.maintenance": "Wartung umgeschaltet",
    "instance.restarted": "Neu gestartet",
    "instance.rebuild": "Neu gebaut",
    "instance.wake": "Aufgeweckt",
    "instance.standby": "Schlafen gelegt",
    "instance.promote": "Test → Produktion",
    "instance.deploy": "Ausgeliefert",
    "instance.rollback": "Zurück zur vorigen Version",
    "instance.install": "Installiert",
    "instance.remove": "Entfernt",
    "instance.login-required": "Anmeldung umgeschaltet",
    "instance.ai-fetchers": "KI-Abrufer umgeschaltet",
    "host.upgraded": "Updates des Servers eingespielt",
    "backup.failed": "Backup fehlgeschlagen",
    "fleet.command": "Kommando der Zentrale",
}

# the audit's `detail` says which way a switch went
ACTION_DETAIL = {
    "instance.maintenance": {"on": "Wartung an", "off": "Wartung aus"},
    "instance.login-required": {"on": "Anmeldung erzwungen", "off": "Anmeldung freigegeben"},
}

STATE_WORDS = {"running": "läuft", "standby": "schläft", "waking": "wacht auf",
               "maintenance": "Wartung", "down": "läuft nicht", "unknown": "unbekannt"}


# ------------------------------------------------------------------ helpers

def now_iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _epoch(s):
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S").replace(
            tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _times(n, base):
    """'3×' -- a factor a person reads at a glance."""
    f = n / base if base else 0
    return f"{f:.0f}×" if f >= 3 else f"{f:.1f}×".replace(".", ",")


def entry(level, text, instance="", tenant="", link="", kind=""):
    return {"level": level, "text": text, "instance": instance or "",
            "tenant": tenant or "", "link": link or "", "kind": kind or ""}


def _sorted(entries):
    return sorted(entries, key=lambda e: (LEVEL_ORDER.get(e["level"], 9),
                                          e.get("instance") or "", e["text"]))


# ------------------------------------------------------------------ pieces

def instance_state(inst, live):
    """running / standby / waking / maintenance / down / unknown.

    `inst` is the registry record, `live` its line in instance-state.json
    ({services: [{state}], mode, maintenance}) or None."""
    if inst.get("maintenance") or (live or {}).get("maintenance"):
        return "maintenance"
    mode = (live or {}).get("mode") or inst.get("state") or "running"
    if mode in ("standby", "waking"):
        return mode
    if live is None:
        return "unknown"
    svcs = live.get("services") or []
    if svcs and all(s.get("state") == "running" for s in svcs):
        return "running"
    return "down" if svcs else "unknown"


def views_today(stats, now):
    """(views so far today, usual views by this hour or None, days of base).

    Usual = the mean over up to BASE_DAYS earlier days of the same UTC hours
    -- a morning is compared with mornings, not with whole days."""
    days = (stats or {}).get("days") or {}
    today = days.get(_day(now)) or {}
    hour = time.gmtime(now).tm_hour
    so_far = sum(_int(n) for n in (today.get("hours") or [])[:hour + 1])
    base = []
    for i in range(1, BASE_DAYS + 1):
        d = days.get(_day(now - i * 86400))
        if d is None:
            continue
        hrs = d.get("hours") or []
        base.append(sum(_int(n) for n in hrs[:hour + 1]) if hrs else _int(d.get("views")))
    if len(base) < BASE_MIN:
        return so_far, None, len(base)
    return so_far, sum(base) / len(base), len(base)


def week_counts(stats, now, field="views"):
    """(last 7 full days, weekly mean of up to BASE_DAYS before or None)."""
    days = (stats or {}).get("days") or {}
    today = int(now // 86400) * 86400
    last = sum(_int((days.get(_day(today - i * 86400)) or {}).get(field))
               for i in range(1, 8))
    base = [i for i in range(8, 8 + BASE_DAYS) if _day(today - i * 86400) in days]
    if len(base) < BASE_MIN:
        return last, None
    mean = sum(_int(days[_day(today - i * 86400)].get(field)) for i in base) * 7 / len(base)
    return last, mean


def days7(stats, now):
    """[(day, views)] of the last seven UTC days, today last -- the detail's bars."""
    days = (stats or {}).get("days") or {}
    return [(_day(now - i * 86400), _int((days.get(_day(now - i * 86400)) or {}).get("views")))
            for i in range(6, -1, -1)]


def deviations_of(name, tid, stats, cpu, now):
    """The deviations of one instance -- only what a person would act on."""
    out = []
    link = f"/instances/{name}?tab=statistik"
    so_far, usual, _n = views_today(stats, now)
    if usual is not None and time.gmtime(now).tm_hour >= TODAY_FROM_HOUR:
        if so_far >= TODAY_MIN and so_far >= TODAY_UP * usual:
            out.append(entry("info", f"{name}: heute {_times(so_far, usual)} so viele Aufrufe "
                             f"wie üblich ({so_far} statt etwa {round(usual)})",
                             name, tid, link, "views.today"))
        elif usual >= TODAY_MIN and so_far <= TODAY_DOWN * usual:
            out.append(entry("yellow", f"{name}: heute auffällig wenige Aufrufe "
                             f"({so_far} statt etwa {round(usual)}) — erreichbar?",
                             name, tid, link, "views.today"))
    last, mean = week_counts(stats, now)
    if mean is not None:
        if last >= WEEK_MIN and last >= WEEK_UP * mean:
            out.append(entry("info", f"{name}: diese Woche {_times(last, mean)} so viele "
                             f"Aufrufe wie üblich ({last} statt etwa {round(mean)})",
                             name, tid, link, "views.week"))
        elif mean >= WEEK_MIN and last <= WEEK_DOWN * mean:
            out.append(entry("info", f"{name}: diese Woche nur {last} Aufrufe "
                             f"statt etwa {round(mean)}", name, tid, link, "views.week"))
    nf, nf_mean = week_counts(stats, now, "nfp")
    if nf_mean is not None and nf >= NF_MIN and nf >= NF_UP * nf_mean:
        out.append(entry("yellow", f"{name}: {_times(nf, nf_mean)} so viele Fehler "
                         f"„nicht gefunden“ (404) wie üblich ({nf} in 7 Tagen)",
                         name, tid, link, "site.notfound"))
    c = cpu or {}
    hour, week = _num(c.get("cpu_hour")), _num(c.get("cpu_week"))
    if hour is not None and week and hour >= CPU_MIN and hour >= CPU_UP * week:
        out.append(entry("yellow", f"{name}: Prozessorlast {_times(hour, week)} so hoch wie "
                         f"üblich ({round(hour)} % statt etwa {round(week)} %)",
                         name, tid, f"/instances/{name}", "cpu"))
    return out


def _de_day(day):
    try:
        y, m, d = str(day).split("-")
        return f"{int(d)}.{int(m)}."
    except ValueError:
        return str(day)


def campaigns_of(tid, summary, now):
    """The tenant's campaigns in the picture (RFC-0144 §4) -> (numbers, deviations).

    `summary` is shortlinks_stats.summarize of the tenant's store (the
    daily pull, by UTC day: the provider counts no "today"). Numbers: the
    top-level campaigns with the most calls of the last 7 days, with what
    arrived and stayed -- the tenant's own numbers, never an owner's.
    Deviation: a campaign whose last day had at least CAMP_MIN calls and
    CAMP_UP times its mean of the CAMP_BASE days before; of a campaign and
    its parent only the topmost that qualifies is named (the parent counts
    the child, §10). A store older than CAMP_FRESH days says nothing."""
    s = summary if isinstance(summary, dict) else {}
    through = str(s.get("through") or "")
    if not through or through < _day(now - CAMP_FRESH * 86400):
        return None, []
    camps = [c for c in s.get("campaigns") or [] if isinstance(c, dict) and c.get("key")]
    up = {}
    for c in camps:
        series = [_int(x) for x in c.get("series") or []]
        if len(series) < 2:
            continue
        last, base = series[-1], series[-1 - CAMP_BASE:-1]
        mean = sum(base) / CAMP_BASE
        if last >= CAMP_MIN and last >= CAMP_UP * mean:
            up[c["key"]] = (c, last, mean)
    devs = []
    link = "/tenant/shortlinks"
    for key, (c, last, mean) in sorted(up.items()):
        if (c.get("parent") or "") in up:
            continue
        title = str(c.get("title") or key)[:80]
        when = _de_day(through)
        if mean >= 1:
            text = (f"Kampagne „{title}“: am {when} {_times(last, mean)} so viele Aufrufe "
                    f"wie üblich ({last} statt etwa {round(mean)})")
        else:
            text = f"Kampagne „{title}“ ist angelaufen: {last} Aufrufe am {when}"
        devs.append(entry("info", text, "", tid, link, "campaign.up"))
    rows = [{"key": c["key"], "title": str(c.get("title") or c["key"])[:80],
             "last7": _int(c.get("last7")), "prev7": _int(c.get("prev7")),
             "arrived7": _int(c.get("arrived7")), "stayed7": _int(c.get("stayed7"))}
            for c in camps if not c.get("parent")
            and (c.get("last7") or c.get("prev7") or c.get("arrived7"))]
    rows.sort(key=lambda r: (-r["last7"], -r["prev7"], r["key"]))
    if not rows:
        return None, devs
    return {"through": through, "rows": rows[:CAMP_ROWS], "more": max(0, len(rows) - CAMP_ROWS),
            "last7": sum(r["last7"] for r in rows), "prev7": sum(r["prev7"] for r in rows),
            "arrived7": sum(r["arrived7"] for r in rows),
            "stayed7": sum(r["stayed7"] for r in rows)}, devs


def light_of(state, check_red, unusual_levels):
    if state == "down" or "red" in unusual_levels:
        return "red"
    if state == "maintenance" or check_red or "yellow" in unusual_levels:
        return "yellow"
    if state in ("standby", "waking", "unknown"):
        return "grey"
    return "green"


def happened_of(log, now, words):
    """Audit lines of the last HAPPENED_DAYS -> entries, newest first."""
    start = now - HAPPENED_DAYS * 86400
    out = []
    for e in log or []:
        t = _epoch(e.get("when"))
        a = str(e.get("action") or "")
        if t is None or t < start or a not in words:
            continue
        failed = str(e.get("result") or "ok") not in ("ok", "")
        subj = str(e.get("subject") or "")[:80]
        word = (ACTION_DETAIL.get(a) or {}).get(str(e.get("detail") or "")) or words[a]
        text = word + (f": {subj}" if subj else "")
        if failed:
            text += " — fehlgeschlagen"
        who = str(e.get("who") or "")
        out.append(dict(entry("yellow" if failed else "info", text,
                              subj if a.startswith("instance.") else "",
                              str(e.get("tenant") or ""), "", a),
                        when=now_iso(t), who=who[:60]))
    out.sort(key=lambda x: x["when"], reverse=True)
    return out[:HAPPENED_MAX]


# ------------------------------------------------------------------ build

def build(inp):
    """inputs (appctl reads them) -> {"node": view, <tid>: view, ...}.

    inp keys: now, tenants {tid: label}, instances {key: {tenant, name,
    channel, rehearsal, maintenance, state}}, live {key: line of
    instance-state.json}, matters {tid: {key: matter}}, catalogue
    (notify.CATALOGUE), pages (NOTIFY_PAGES), checks {key: {red, yellow,
    at, cert_days, lights}}, stats {key: site.json}, cpu {key: {cpu, mem,
    cpu_hour, cpu_week}}, plan (reboot plan) + plan_text, log (audit lines),
    words (action -> German), seen ({tid: {key: {opened, seen}}}, D7),
    campaigns ({tid: shortlinks_stats.summarize of the tenant's store},
    RFC-0144 §4), couplings ([{tenant, name, address, days}] of coupled
    destinations whose key ends soon, RFC-0136 D11)."""
    now = int(inp.get("now") or time.time())
    tenants = inp.get("tenants") or {}
    cat = inp.get("catalogue") or {}
    pages = inp.get("pages") or {}
    checks = inp.get("checks") or {}
    stats = inp.get("stats") or {}
    cpu = inp.get("cpu") or {}
    live = inp.get("live") or {}
    words = dict(inp.get("words") or {})
    words.update(ACTION_WORDS)
    seen_store = inp.get("seen") or {}

    unusual, deviations, coming, node_only = [], [], [], []
    instances = {}
    matter_inst = set()

    # open matters
    for tid, ms in (inp.get("matters") or {}).items():
        for key, m in (ms or {}).items():
            if not isinstance(m, dict):
                continue
            typ = m.get("type") or key.split("/")[0]
            c = cat.get(typ) or {}
            inst = str(m.get("instanz") or "")
            link = (pages.get(typ) or "").replace("{instanz}", inst)
            text = str(c.get("title") or typ)
            if inst and inst in (inp.get("instances") or {}):
                text = f"{inst}: {text}"
            elif inst:                 # a summary ("10 Instanzen"), no instance
                text = f"{text}: {inst}"
                inst, link = "", link if "{instanz}" not in (pages.get(typ) or "") else ""
            if m.get("kurz") and str(m.get("kurz")) not in text:
                text += f" ({m['kurz']})"
            e = entry(LEVEL_OF_CATEGORY.get(c.get("category"), "yellow"), text, inst,
                      tid, link, typ)
            e["since"] = str(m.get("began") or m.get("opened") or "")
            # D7 (stage 3): the matter's key, and who has seen it -- for
            # this opening only; a matter that closed and opened again
            # starts with nobody
            e["matter"] = str(key)
            e["seen"] = seen_of(seen_store, tid, key, m)
            (node_only if c.get("scope") == "node" else unusual).append(e)
            if inst:
                matter_inst.add((inst, typ))

    # instances
    for key, inst in sorted((inp.get("instances") or {}).items()):
        tid = inst.get("tenant") or ""
        state = instance_state(inst, live.get(key))
        production = (inst.get("channel") or "production") != "test" and not inst.get("rehearsal")
        mine = []
        if state == "down" and production and (key, "instance.down") not in matter_inst:
            mine.append(entry("red", f"{key}: läuft nicht", key, tid,
                              f"/instances/{key}", "instance.state"))
        if state == "maintenance":
            mine.append(entry("yellow", f"{key}: in Wartung", key, tid,
                              f"/instances/{key}", "instance.maintenance"))
        ck = checks.get(key) or {}
        red, yellow = _int(ck.get("red")), _int(ck.get("yellow"))
        if red and (key, "site.check") not in matter_inst:
            mine.append(entry("yellow", f"{key}: Seiten-Check {red} rote"
                              f"{'r' if red == 1 else ''} Punkt{'' if red == 1 else 'e'}",
                              key, tid, f"/instances/{key}?tab=statistik", "site.check"))
        cd = ck.get("cert_days")
        if isinstance(cd, int) and not isinstance(cd, bool) and 0 <= cd <= CERT_DAYS:
            coming.append(entry("red" if cd <= 3 else "yellow",
                                f"{key}: Zertifikat endet in {cd} Tag{'' if cd == 1 else 'en'}",
                                key, tid, f"/instances/{key}?tab=statistik", "cert"))
        unusual += mine
        devs = deviations_of(key, tid, stats.get(key), cpu.get(key), now)
        deviations += devs
        levels = {e["level"] for e in mine} | {e["level"] for e in unusual
                                              if e["instance"] == key}
        st = stats.get(key)
        so_far, usual, _n = views_today(st, now) if st else (0, None, 0)
        last, mean = week_counts(st, now) if st else (0, None)
        c = cpu.get(key) or {}
        instances[key] = {
            "tenant": tid, "label": tenants.get(tid, ""), "state": state,
            "state_text": STATE_WORDS.get(state, state),
            "channel": "test" if not production else "production",
            "light": light_of(state, red, levels),
            "views_today": so_far if st else None,
            "views_usual": round(usual) if usual is not None else None,
            "views_week": last if st else None,
            "views_week_usual": round(mean) if mean is not None else None,
            "days7": days7(st, now) if st else [],
            "cpu": _num(c.get("cpu")), "mem": _num(c.get("mem")),
            "check": ({"red": red, "yellow": yellow, "at": ck.get("at") or "",
                       "lights": ck.get("lights") or {}} if ck else None),
        }

    plan = inp.get("plan") or {}
    if plan and plan.get("state") in ("planned", "overdue", "rebooting", None) and plan.get("at"):
        coming.append(entry("red" if plan.get("urgency") == "critical" else "yellow",
                            inp.get("plan_text") or f"Geplanter Neustart: {plan.get('at_local')}",
                            "", "", "/health", "reboot"))

    # RFC-0136 D11: a coupled destination whose key ends -- coming, with
    # the page where a new ticket goes in
    for c in inp.get("couplings") or []:
        if not isinstance(c, dict) or c.get("tenant") not in tenants:
            continue
        left = _int(c.get("days"))
        text = (f"Destination {c.get('name')}: Schlüssel von {c.get('address')} "
                + ("ist abgelaufen — neu koppeln" if left < 0 else
                   f"endet {'heute' if left == 0 else f'in {left} Tag' + ('' if left == 1 else 'en')}"))
        lab = tenants.get(c["tenant"], "")
        coming.append(entry("red" if left <= 3 else "yellow", text, "", c["tenant"],
                            "/destinationen" + (f"?tenant={lab}" if lab else ""), "coupling"))

    happened = happened_of(inp.get("log"), now, words)

    camp_nums = {}
    for tid, summ in sorted((inp.get("campaigns") or {}).items()):
        if tid not in tenants:
            continue
        nums, devs = campaigns_of(tid, summ, now)
        deviations += devs
        if nums:
            camp_nums[tid] = dict(nums, label=tenants.get(tid, tid))

    def view(scope, keep):
        u = [e for e in unusual if keep(e)]
        if scope == "node":
            u += node_only
        insts = {k: v for k, v in instances.items() if scope == "node" or v["tenant"] == scope}
        return {"schema": SCHEMA, "measured": now_iso(now), "scope": scope,
                "label": "Knoten" if scope == "node" else tenants.get(scope, scope),
                "unusual": _sorted(u),
                "deviations": _sorted([e for e in deviations if keep(e)]),
                "happened": [e for e in happened if keep(e)],
                "coming": _sorted([e for e in coming if keep(e) or not e["tenant"]]),
                "instances": insts,
                # RFC-0144 §4: the tenant's campaigns, 7 days -- the node's
                # view carries every tenant's
                "campaigns": {t: v for t, v in camp_nums.items()
                              if scope == "node" or t == scope},
                "tenants": tenants if scope == "node" and len(tenants) > 1 else {}}

    out = {"node": view("node", lambda e: True)}
    for tid in tenants:
        out[tid] = view(tid, lambda e, tid=tid: e["tenant"] == tid)
    return out


# ------------------------------------------------------------------ reading

def pick(role, own_tid, place_tid, tenants):
    """Which view a person reads -- the one rule every surface uses (§2,
    „zwei Wege, eine Regel“). -> (scope, None) or (None, refusal).

    A server_admin reads the node; on a tenant's place (RFC-0115) that
    tenant's view. A tenant_admin reads their own tenant's view, and on
    another tenant's place nothing. Everyone else nothing."""
    if role == "server_admin":
        if place_tid and place_tid in tenants:
            return place_tid, None
        return "node", None
    if role == "tenant_admin":
        if not own_tid:
            return None, "Kein Mandant am Konto."
        if place_tid and place_tid != own_tid:
            return None, "Dieser Ort gehört zu einem anderen Mandanten."
        return own_tid, None
    return None, ("Die Lage sehen Verwalter: erfordert die Rolle server_admin "
                  "oder tenant_admin.")



# ------------------------------------------------------------------ D7

def may_ack(roles, own_tid, matter_tid, instance, node_scope, bound=()):
    """D7: may a person mark this matter as seen? Whoever receives it --
    whoever the picture shows it to (`pick_for`, `only`): a server_admin
    every matter; a tenant_admin those of their tenant, not the node's
    own; a bound person those about an instance whose binding works
    (`bound`, bindings.working). The node and the portal ask this one
    function."""
    roles = set(roles or ())
    if "server_admin" in roles:
        return True
    if node_scope or not own_tid or own_tid != matter_tid:
        return False
    if "tenant_admin" in roles:
        return True
    return bool(instance) and instance in set(bound or ())


def seen_of(store, tid, key, matter):
    """[{person, at}] who saw this opening of the matter, newest first."""
    rec = ((store or {}).get(tid) or {}).get(key) or {}
    if not isinstance(rec, dict) or not isinstance(matter, dict):
        return []
    if str(rec.get("opened") or "") != str(matter.get("opened") or ""):
        return []
    out = [{"person": str(x.get("person") or "")[:60], "at": str(x.get("at") or "")}
           for x in (rec.get("seen") or []) if isinstance(x, dict) and x.get("person")]
    return sorted(out, key=lambda x: x["at"], reverse=True)[:SEEN_MAX]


def seen_add(store, matters, tid, key, person, at):
    """-> (new store, True) with `person` seen now; (store, False) when
    the matter is not open. Acks of closed matters are dropped on the
    way -- the file never grows beyond the open matters."""
    m = ((matters or {}).get(tid) or {}).get(key)
    new = {}
    for t, ms in (store or {}).items():
        for k, rec in (ms or {}).items() if isinstance(ms, dict) else ():
            cur = ((matters or {}).get(t) or {}).get(k)
            if (isinstance(cur, dict) and isinstance(rec, dict)
                    and str(rec.get("opened") or "") == str(cur.get("opened") or "")):
                new.setdefault(t, {})[k] = rec
    if not isinstance(m, dict):
        return new, False
    rec = new.setdefault(tid, {}).get(key) or {"opened": str(m.get("opened") or ""), "seen": []}
    seen = [x for x in rec.get("seen") or [] if isinstance(x, dict) and x.get("person") != person]
    seen.insert(0, {"person": person, "at": at})
    new[tid][key] = {"opened": rec["opened"], "seen": seen[:SEEN_MAX]}
    return new, True


BOUND_ROLE = "zuständig"       # what the app's top bar names a bound person


def pick_for(role, own_tid, place_tid, tenants, bound=()):
    """`pick`, and the bound persons (stage 3, RFC-0143): -> (scope, keys,
    refusal). `keys` None = the whole scope; a list = only these
    instances -- the reader then MUST pass the view through `only`.

    A person who is neither server_admin nor tenant_admin but bound to
    instances (`bound`: the keys whose binding works, judged by the
    caller with bindings.judge) reads their tenant's view, cut down to
    those instances; on a single-tenant node, where no tenant view
    exists, the node's -- cut down the same way. On another tenant's
    place nothing."""
    scope, refusal = pick(role, own_tid, place_tid, tenants)
    if not refusal:
        return scope, None, None
    keys = sorted({str(k) for k in (bound or ()) if k})
    if role in ("server_admin", "tenant_admin") or not keys:
        return None, None, refusal
    if place_tid and place_tid != own_tid:
        return None, None, "Dieser Ort gehört zu einem anderen Mandanten."
    return (own_tid if own_tid and own_tid in (tenants or {}) else "node"), keys, None


def only(view, keys):
    """The view of a bound person: their instances and the entries about
    them -- nothing about another instance, nothing of the node's own
    (disks, updates), no list of tenants. What stops every app (a planned
    reboot: no instance, no tenant) stays: it stops theirs too."""
    if not view:
        return view
    keep = set(keys or ())

    def about(e):
        return (e.get("instance") or "") in keep

    def coming(e):
        return about(e) or (not e.get("instance") and not e.get("tenant"))

    out = dict(view)
    out["instances"] = {k: v for k, v in (view.get("instances") or {}).items() if k in keep}
    for part in ("unusual", "deviations", "happened"):
        out[part] = [e for e in (view.get(part) or []) if about(e)]
    out["coming"] = [e for e in (view.get("coming") or []) if coming(e)]
    out["tenants"] = {}
    # a tenant's campaigns are the tenant's numbers, no instance's (RFC-0144 §4)
    out["campaigns"] = {}
    out["bound"] = True
    if out.get("scope") == "node":   # the node's name is not theirs
        out["label"] = "Meine Instanzen"
    return out

def safe_scope(scope):
    """A scope as a file name: 'node' or a tenant id (letters, digits, -)."""
    s = str(scope or "")
    return s if s and all(ch.isalnum() or ch in "-_" for ch in s) else ""
