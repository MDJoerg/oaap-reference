"""RFC-0144 stage 3: being told about a tenant's short links (§5, D6, D7).

Two notifications per link, routed like any other -- to the tenant's lists
and to the people bound to the link's owner instance (RFC-0143):

- `link.surge` -- an EVENT: a link's calls today are at least SURGE_MIN and
  at least SURGE_FACTOR times its daily mean of the SURGE_DAYS days before
  today. Once per link and day, no reminder.
- `link.dead` -- a MATTER: the target of an active link answered 4xx/5xx or
  not at all on DEAD_AFTER daily checks in a row; it closes when the target
  answers again (the next daily check, or at once after a retarget).

The node keeps what it checked in apps/shortlinks/<tenant>.watch.json
(0600, beside the counts of stage 2, its own file so the daily check and
the daily pull never write the same file):

    checks   {link id: {target, day, status, err, fails, since}}
    checked  the UTC day of the last full daily check
    told     {link id: day of the last link.surge}

Pure functions: no file, no network, no clock -- appctl reads the view and
the store, probes the targets and keeps the file.
"""

SCHEMA = 1
SURGE_MIN = 50          # §5: at least 50 calls today ...
SURGE_FACTOR = 3        # ... and at least three times ...
SURGE_DAYS = 14         # ... the daily mean of the last 14 days
DEAD_AFTER = 2          # D7: two failed daily checks in a row
CHECK_MAX = 200         # §5: at most 200 targets per tenant and day
CHECK_TIMEOUT = 10      # seconds per target
CHECK_GAP = 0.2         # seconds between two targets (the site check's pace)


def empty():
    return {"schema": SCHEMA, "checks": {}, "checked": "", "told": {}}


def mean_before(days, link_id, today, n=SURGE_DAYS):
    """The link's daily mean over the n days before `today` (store `days`
    of stage 2, {day: {links: {id: {c}}}}). A day not kept counts 0: the
    first pull reaches 14 days back, so a missing day is a day without
    calls, not one without numbers."""
    import datetime
    t = datetime.date.fromisoformat(today)
    total = 0
    for i in range(1, n + 1):
        d = (t - datetime.timedelta(days=i)).isoformat()
        row = (((days or {}).get(d) or {}).get("links") or {}).get(str(link_id)) or {}
        total += int(row.get("c") or 0)
    return total / float(n)


def surging(calls, mean):
    """§5: at least SURGE_MIN today and at least SURGE_FACTOR times the mean."""
    calls = int(calls or 0)
    return calls >= SURGE_MIN and calls >= SURGE_FACTOR * float(mean or 0)


def surges(links, days, told, today):
    """The view's links of one tenant (today_calls, from the provider's
    `stats?day=today`) -> [(link, calls, mean)] that surge now and were not
    told today. A paused link is not told -- nobody reaches its target."""
    out = []
    for link in links or []:
        if not isinstance(link, dict) or not link.get("id") or link.get("disabled"):
            continue
        lid = str(link["id"])
        if (told or {}).get(lid) == today:
            continue
        calls = int(link.get("today_calls") or 0)
        if calls < SURGE_MIN:
            continue                       # cheap: most links, most minutes
        mean = mean_before(days, lid, today)
        if surging(calls, mean):
            out.append((link, calls, mean))
    return out


def told_trim(told, today):
    """Only today's marks matter (once per link and day)."""
    return {k: v for k, v in (told or {}).items() if v == today}


def alive(status):
    """A target that answers 2xx or 3xx is alive: a redirect to a login is
    a page that exists. 4xx, 5xx and no answer (0) are not."""
    return 200 <= int(status or 0) < 400


def to_check(links, limit=CHECK_MAX):
    """The daily check's list: active links with an https target, at most
    `limit` -- the oldest first, so a tenant over the limit always checks
    the same 200 (and says so) rather than a different set each day."""
    act = [x for x in links or [] if isinstance(x, dict) and x.get("id")
           and not x.get("disabled")
           and str(x.get("target_url") or "").startswith("https://")]
    act.sort(key=lambda x: (str(x.get("created_at") or ""), str(x.get("id"))))
    return act[:limit], max(0, len(act) - limit)


def record(prev, target, day, status, err="", now_iso=""):
    """One check of one link -> its new record. A new target starts
    afresh (a retarget is a new page). A second check on the same day
    does not count twice; it only replaces the day's answer -- an alive
    answer always resets the count (a retarget closes at once)."""
    prev = prev if isinstance(prev, dict) else {}
    same = prev.get("target") == target
    fails = int(prev.get("fails") or 0) if same else 0
    since = (prev.get("since") or "") if same else ""
    if alive(status):
        fails, since = 0, ""
    elif not (same and prev.get("day") == day and not alive(prev.get("status"))):
        fails += 1
        since = since or now_iso or day
    return {"target": target, "day": day, "status": int(status or 0),
            "err": str(err or "")[:200], "fails": fails, "since": since}


def checks_trim(checks, live_ids):
    """Forget links that are gone from the platform's area."""
    live = {str(i) for i in live_ids}
    return {k: v for k, v in (checks or {}).items() if k in live}


def answer_words(rec):
    st = int((rec or {}).get("status") or 0)
    if st:
        return {404: "404 (nicht gefunden)", 410: "410 (entfernt)",
                500: "500 (Fehler des Servers)", 502: "502 (Server dahinter antwortet nicht)",
                503: "503 (nicht verfügbar)"}.get(st, str(st))
    return "keine Antwort" + (f" ({rec.get('err')})" if (rec or {}).get("err") else "")


def dead(links, checks, owner_of):
    """The `link.dead` conditions of one tenant -> {key: condition}: active
    links whose last DEAD_AFTER daily checks failed, for the target they
    point to NOW (a retarget that the check has not seen yet is not
    dead). `owner_of(link)` -> the instance the matter is about."""
    out = {}
    for link in links or []:
        if not isinstance(link, dict) or not link.get("id") or link.get("disabled"):
            continue
        rec = (checks or {}).get(str(link["id"])) or {}
        if rec.get("target") != link.get("target_url") or int(rec.get("fails") or 0) < DEAD_AFTER:
            continue
        name = link.get("title") or link.get("key") or link["id"]
        out["link.dead/" + str(link["id"])] = {
            "type": "link.dead", "instanz": owner_of(link),
            "kurz": str(link.get("key") or link["id"])[:40], "began": rec.get("since") or "",
            "text": (f"Der Kurzlink {link.get('url') or link['id']} („{name}“) führt seit "
                     f"{rec.get('fails')} täglichen Prüfungen ins Leere.\n"
                     f"Ziel: {link.get('target_url')}\n"
                     f"Antwort zuletzt: {answer_words(rec)}\n"
                     "Ein gedruckter Link lässt sich nicht neu drucken, aber umleiten: im Portal "
                     "(Reiter „Kurzlinks“ der Instanz) oder am Handy unter „Kampagnen“. "
                     "Die Meldung endet, sobald das Ziel wieder antwortet.")}
    return out


def surge_text(link, calls, mean):
    name = link.get("title") or link.get("key") or link.get("id")
    camp = f", Kampagne „{link.get('campaign')}“" if link.get("campaign") else ""
    return (f"Der Kurzlink {link.get('url') or link.get('id')} („{name}“{camp}) hat heute "
            f"schon {calls} Aufrufe -- im Mittel der letzten {SURGE_DAYS} Tage waren es "
            f"{mean:.1f} am Tag.\nZiel: {link.get('target_url') or '-'}\n"
            "Gezählt werden Menschen, keine Vorschauen von Messengern und Suchmaschinen. "
            "Diese Meldung kommt einmal am Tag je Link.")
