"""RFC-0144 stage 2: a tenant's short-link counts over time.

The node pulls the provider's `GET stats?day=` once per day (one call per
day for all links of the platform's area, W3) and keeps per tenant:

    apps/shortlinks/<tenant>.json   0600
      days      {day: {pulled, links: {id: {c, v, k, ch, o, ref, dev}}}}  90 days (D4)
      weeks     {YYYY-Www: {links: {id: c}, campaigns: {key: c}}}          then a year
      tree      {key: {parent, title, archived, starts_on, ends_on, depth}}
      meta      {id: {key, title, owner, channel, campaign, disabled}}
      arrivals  {day: {campaign key: [arrivals, stayed]}}  90 days, then in weeks
                (the follow-through, §4/D5: page views at the tenant's
                instances that came with utm_campaign, and the visits among
                them with more than one page)
      summary   what the view and the report read (summarize())
      listed    the provider's link ids at the last pull (the twin mirror's
                links; one it no longer lists is marked removed there)
      twin_through, twin_at, twin_error   the mirror into the tenant's
                twin (RFC-0144 §11): the last day written, when, why not

Counts only (§4): calls, the provider's per-day estimate of visitors,
referrer hosts and device classes -- no address, no client. Days are the
provider's days (UTC, as the Wegweiser counts them).

Pure functions: no file, no network -- the node reads and writes, this
module folds, trims, rolls up and summarizes.
"""

import datetime

SCHEMA = 1
DAYS = 90                 # D4: per day for 90 days ...
WEEKS = 53                # ... then per week for a year
SERIES = 30               # the chart in the portal: the last 30 days
MAX_LINKS = 500           # links kept per day; beyond, not counted (a tenant's area)
MAX_KEYS = 8              # referrer hosts / device classes kept per link and day
TOP_LINKS = 5             # the weekly report's top links
QUIET_MIN = 5             # a campaign with >= 5 calls the week before and none now is "quiet"


def empty(tid=""):
    return {"schema": SCHEMA, "tenant": tid, "days": {}, "weeks": {}, "tree": {},
            "meta": {}, "arrivals": {}, "pulled_through": "", "pulled_at": "", "tried_at": "",
            "error": ""}


def _arr_day(store, day):
    """{key: [arrivals, stayed]} of one day, numbers only."""
    out = {}
    for k, v in ((store.get("arrivals") or {}).get(day) or {}).items():
        if isinstance(v, (list, tuple)) and len(v) >= 2:
            out[str(k)] = [int(v[0] or 0), int(v[1] or 0)]
    return out


def rollup_pairs(per_key, tree):
    """rollup() for [arrivals, stayed] pairs."""
    out = {}
    for key, (a, m) in per_key.items():
        if not key:
            continue
        for k in ancestors(key, tree) if key in tree else [key]:
            e = out.setdefault(k, [0, 0])
            e[0] += a
            e[1] += m
    return out


def _date(day):
    return datetime.date.fromisoformat(day)


def day_add(day, n):
    return (_date(day) + datetime.timedelta(days=n)).isoformat()


def days_back(last, n):
    """The n days ending with `last`, oldest first."""
    return [day_add(last, -i) for i in range(n - 1, -1, -1)]


def week_of(day):
    y, w, _ = _date(day).isocalendar()
    return f"{y}-W{w:02d}"


def days_to_pull(pulled_through, yesterday, backfill):
    """The days still missing up to yesterday: after the last pulled one,
    at most `backfill` (and never more than DAYS) back."""
    first = day_add(yesterday, -(min(backfill, DAYS) - 1))
    if pulled_through and day_add(pulled_through, 1) > first:
        first = day_add(pulled_through, 1)
    out, d = [], first
    while d <= yesterday:
        out.append(d)
        d = day_add(d, 1)
    return out


def _top(d):
    if not isinstance(d, dict):
        return {}
    items = sorted(((str(k)[:120], int(v or 0)) for k, v in d.items() if str(k)),
                   key=lambda kv: (-kv[1], kv[0]))
    return dict(items[:MAX_KEYS])


def day_entry(stats_links, pulled_at=""):
    """One day from the provider's answer `links` -> {pulled, links}."""
    links = {}
    for x in stats_links or []:
        if not isinstance(x, dict) or not x.get("id") or len(links) >= MAX_LINKS:
            continue
        links[str(x["id"])] = {"c": int(x.get("calls") or 0), "v": int(x.get("visitors") or 0),
                               "k": str(x.get("campaign") or ""),
                               "ch": str(x.get("channel") or ""), "o": str(x.get("owner") or ""),
                               "ref": _top(x.get("by_referer")), "dev": _top(x.get("by_class"))}
    return {"pulled": pulled_at, "links": links}


def tree_of(campaigns):
    """The provider's `GET campaigns` -> {key: {parent, title, ...}}; the
    parent is the key before the own one in `key_path`."""
    out = {}
    for c in campaigns or []:
        if not isinstance(c, dict) or not c.get("key"):
            continue
        path = [str(k) for k in (c.get("key_path") or [c["key"]])]
        out[str(c["key"])] = {"parent": path[-2] if len(path) > 1 else "",
                              "title": str(c.get("title") or c["key"])[:200],
                              "archived": bool(c.get("archived")),
                              "starts_on": str(c.get("starts_on") or ""),
                              "ends_on": str(c.get("ends_on") or ""),
                              "depth": int(c.get("depth") or len(path))}
    return out


def ancestors(key, tree):
    """key and every campaign above it, nearest first; a loop ends it."""
    out, seen = [], set()
    while key and key not in seen:
        out.append(key)
        seen.add(key)
        key = (tree.get(key) or {}).get("parent") or ""
    return out


def rollup(per_key, tree):
    """{campaign key: n} of the own links -> {key: n} including every level
    below (§10: counting rolls up). A key the tree does not know counts for
    itself only."""
    out = {}
    for key, n in per_key.items():
        if not key:
            continue
        for k in ancestors(key, tree) if key in tree else [key]:
            out[k] = out.get(k, 0) + n
    return out


def trim(store, last_day):
    """Days older than DAYS become weeks; weeks beyond WEEKS go."""
    keep_from = day_add(last_day, -(DAYS - 1))
    for day in sorted(d for d in store["days"] if d < keep_from):
        entry = store["days"].pop(day)
        w = store["weeks"].setdefault(week_of(day), {"links": {}, "campaigns": {}})
        per_key = {}
        for lid, x in (entry.get("links") or {}).items():
            w["links"][lid] = w["links"].get(lid, 0) + x.get("c", 0)
            per_key[x.get("k", "")] = per_key.get(x.get("k", ""), 0) + x.get("c", 0)
        for k, n in rollup(per_key, store.get("tree") or {}).items():
            w["campaigns"][k] = w["campaigns"].get(k, 0) + n
    for day in sorted(d for d in (store.get("arrivals") or {}) if d < keep_from):
        per = _arr_day(store, day)
        store["arrivals"].pop(day, None)
        w = store["weeks"].setdefault(week_of(day), {"links": {}, "campaigns": {}})
        wa = w.setdefault("arrivals", {})
        for k, (a, m) in rollup_pairs(per, store.get("tree") or {}).items():
            e = wa.setdefault(k, [0, 0])
            e[0] += a
            e[1] += m
    for w in sorted(store["weeks"])[:-WEEKS] if len(store["weeks"]) > WEEKS else []:
        store["weeks"].pop(w)
    return store


def _stats(series, days):
    """first day with a call, the best day, the last 7 against the 7 before."""
    first = next((d for d, n in zip(days, series) if n), "")
    best_n = max(series) if series else 0
    best = [days[series.index(best_n)], best_n] if best_n else ["", 0]
    return {"total": sum(series), "last7": sum(series[-7:]), "prev7": sum(series[-14:-7]),
            "first": first, "best": best, "series": series[-SERIES:]}


def summarize(store, last_day):
    """What the view and the report read: per link and per campaign
    (rolled up), and per owner instance its own campaigns -- an instance's
    tab shows only what its own links did."""
    days = days_back(last_day, DAYS)
    tree = store.get("tree") or {}
    per_link, per_key, per_owner = {}, {}, {}
    for i, d in enumerate(days):
        for lid, x in ((store["days"].get(d) or {}).get("links") or {}).items():
            per_link.setdefault(lid, [0] * DAYS)[i] += x.get("c", 0)
            if x.get("k"):
                for k in ancestors(x["k"], tree) if x["k"] in tree else [x["k"]]:
                    per_key.setdefault(k, [0] * DAYS)[i] += x.get("c", 0)
                    if x.get("o"):
                        per_owner.setdefault(x["o"], {}).setdefault(k, [0] * DAYS)[i] += x.get("c", 0)

    # §4 follow-through: arrivals per campaign, rolled up -- the tenant's
    # numbers (an arrival carries the campaign, not the link or its owner)
    arr7, arr90 = {}, {}
    for i, d in enumerate(days):
        for k, pair in rollup_pairs(_arr_day(store, d), tree).items():
            for agg in ([arr90, arr7] if i >= DAYS - 7 else [arr90]):
                e = agg.setdefault(k, [0, 0])
                e[0] += pair[0]
                e[1] += pair[1]
    for k in arr90:
        per_key.setdefault(k, [0] * DAYS)

    def camp(k, s, arrivals=True):
        t = tree.get(k) or {}
        out = dict(_stats(s, days), title=t.get("title") or k, depth=t.get("depth") or 1,
                   archived=bool(t.get("archived")), parent=t.get("parent") or "")
        if arrivals:
            # never in an owner's rows: arrivals are the tenant's, not one link's
            out.update(arrived=(arr90.get(k) or [0, 0])[0], stayed=(arr90.get(k) or [0, 0])[1],
                       arrived7=(arr7.get(k) or [0, 0])[0], stayed7=(arr7.get(k) or [0, 0])[1])
        return out

    order = _tree_order(tree)
    rank = {k: i for i, k in enumerate(order)}
    sort = lambda d: sorted(d.items(), key=lambda kv: (rank.get(kv[0], len(rank)), kv[0]))  # noqa: E731
    return {"through": last_day, "days": DAYS,
            "links": {lid: _stats(s, days) for lid, s in per_link.items()},
            "campaigns": [dict(camp(k, s), key=k) for k, s in sort(per_key)],
            "owners": {o: [dict(camp(k, s, arrivals=False), key=k) for k, s in sort(cs)]
                       for o, cs in per_owner.items()}}


def _tree_order(tree):
    """Keys parents first, siblings by title -- the provider's order."""
    kids = {}
    for k, t in tree.items():
        p = t.get("parent") if t.get("parent") in tree else ""
        kids.setdefault(p, []).append(k)
    out = []

    def walk(p, depth):
        for k in sorted(kids.get(p, []), key=lambda k: (tree[k]["title"].lower(), k)):
            out.append(k)
            if depth < 16:
                walk(k, depth + 1)
    walk("", 1)
    return out


def week_part(store, week_days, prev_days):
    """The weekly report's section *Kampagnen* for one scope: the week's
    calls and visitors against the week before, the top links, the
    campaigns (rolled up) by channel, the quiet ones (§5: a campaign that
    goes quiet is a line in the report, not a mail). None when nothing was
    pulled for the week."""
    have = [d for d in week_days if d in store.get("days", {})]
    if not have:
        return None
    tree = store.get("tree") or {}
    meta = store.get("meta") or {}

    def fold(days):
        links, per_key, per_key_ch, channels = {}, {}, {}, {}
        calls = visitors = 0
        for d in days:
            for lid, x in ((store["days"].get(d) or {}).get("links") or {}).items():
                c, v = x.get("c", 0), x.get("v", 0)
                calls += c
                visitors += v
                e = links.setdefault(lid, {"c": 0, "v": 0, "ch": x.get("ch", ""),
                                           "k": x.get("k", ""), "o": x.get("o", "")})
                e["c"] += c
                e["v"] += v
                ch = x.get("ch") or ""
                channels[ch] = channels.get(ch, 0) + c
                if x.get("k"):
                    per_key[x["k"]] = per_key.get(x["k"], 0) + c
                    per_key_ch.setdefault(x["k"], {})
                    per_key_ch[x["k"]][ch] = per_key_ch[x["k"]].get(ch, 0) + c
        return links, per_key, per_key_ch, channels, calls, visitors

    links, per_key, per_key_ch, channels, calls, visitors = fold(have)
    arr = {}
    for d in have:
        for k, (a, m) in _arr_day(store, d).items():
            e = arr.setdefault(k, [0, 0])
            e[0] += a
            e[1] += m
    arr_rolled = rollup_pairs(arr, tree)
    _, prev_key, _, _, prev_calls, _ = fold([d for d in prev_days if d in store["days"]])
    rolled, prev_rolled = rollup(per_key, tree), rollup(prev_key, tree)
    by_ch = {}
    for k, chs in per_key_ch.items():
        for a in ancestors(k, tree) if k in tree else [k]:
            for ch, n in chs.items():
                by_ch.setdefault(a, {})[ch] = by_ch.get(a, {}).get(ch, 0) + n
    top = sorted(links.items(), key=lambda kv: (-kv[1]["c"], kv[0]))[:TOP_LINKS]
    order = _tree_order(tree)
    camps = [{"key": k, "title": (tree.get(k) or {}).get("title") or k,
              "depth": (tree.get(k) or {}).get("depth") or 1,
              "calls": rolled.get(k, 0), "prev": prev_rolled.get(k, 0),
              "by_channel": by_ch.get(k, {}),
              "arrived": (arr_rolled.get(k) or [0, 0])[0], "stayed": (arr_rolled.get(k) or [0, 0])[1]}
             for k in order + sorted((set(rolled) | set(arr_rolled)) - set(order))
             if rolled.get(k) or prev_rolled.get(k) or arr_rolled.get(k)]
    quiet = [(tree.get(k) or {}).get("title") or k for k in order + sorted(set(prev_rolled) - set(order))
             if prev_rolled.get(k, 0) >= QUIET_MIN and not rolled.get(k)
             and not (tree.get(k) or {}).get("archived")]
    top_arr = [k for k in arr_rolled if not (tree.get(k) or {}).get("parent")]
    return {"days": len(have), "of": len(week_days), "calls": calls, "visitors": visitors,
            "arrived": sum(arr_rolled[k][0] for k in top_arr),
            "stayed": sum(arr_rolled[k][1] for k in top_arr),
            "prev_calls": prev_calls if any(d in store["days"] for d in prev_days) else None,
            "links": len([1 for x in links.values() if x["c"]]),
            "top": [{"title": (meta.get(lid) or {}).get("title") or "",
                     "key": (meta.get(lid) or {}).get("key") or lid,
                     "owner": x["o"], "channel": x["ch"],
                     "campaign": (tree.get(x["k"]) or {}).get("title") or x["k"],
                     "calls": x["c"], "visitors": x["v"]} for lid, x in top if x["c"]],
            "campaigns": camps, "channels": channels, "quiet": quiet}


# ------------------------------------------------------------- twin mirror
# RFC-0144 §11 (stage 2): what the node writes into the tenant's twin after
# a pull. The twin's series keep a day raw for 31 days (policy `long`), so
# the mirror reaches MIRROR_DAYS back -- a first run as much, later only
# the days after the last one written.
MIRROR_DAYS = 30


def mirror_plan(store, since="", mirror_days=MIRROR_DAYS):
    """The plan shortlinks_run.py writes, or None before the first pull:
    {through, days, campaigns: [tree entry + key], links: [meta + id],
    calls: {"campaign:<key>"|"link:<id>": {day: n}} (a campaign rolled up
    the tree, §10), arrivals: {key: {day: [arrived, stayed]}} (rolled up)}.
    The links are those the provider listed at the last pull (`listed`);
    a link it no longer lists is left out, and the mirror marks it
    removed. Counts only: nothing of `ref`/`dev`, no target, no address."""
    through = str(store.get("pulled_through") or "")
    if not through:
        return None
    first = day_add(through, -(max(1, mirror_days) - 1))
    if since and day_add(since, 1) > first:
        first = day_add(since, 1)
    days = sorted(d for d in store.get("days") or {} if first <= d <= through)
    tree = store.get("tree") or {}
    meta = store.get("meta") or {}
    listed = store.get("listed")
    ids = sorted(meta) if not isinstance(listed, list) else sorted(
        str(i) for i in listed if str(i) in meta)
    calls, arrivals = {}, {}
    for d in days:
        per_key = {}
        for lid, x in ((store["days"].get(d) or {}).get("links") or {}).items():
            n = int(x.get("c") or 0)
            calls.setdefault("link:" + lid, {})[d] = n
            if x.get("k"):
                per_key[x["k"]] = per_key.get(x["k"], 0) + n
        for k, n in rollup(per_key, tree).items():
            if k in tree:
                calls.setdefault("campaign:" + k, {})[d] = n
        for k, pair in rollup_pairs(_arr_day(store, d), tree).items():
            if k in tree:
                arrivals.setdefault(k, {})[d] = pair
    campaigns = [dict(tree[k], key=k) for k in _tree_order(tree) if k in tree]
    campaigns += [dict(v, key=k) for k, v in sorted(tree.items())
                  if k not in {c["key"] for c in campaigns}]
    links = [{"id": i, "key": str(meta[i].get("key") or ""),
              "title": str(meta[i].get("title") or "")[:200],
              "owner": str(meta[i].get("owner") or ""),
              "channel": str(meta[i].get("channel") or ""),
              "campaign": str(meta[i].get("campaign") or ""),
              "disabled": bool(meta[i].get("disabled"))} for i in ids]
    return {"through": through, "days": days, "campaigns": campaigns, "links": links,
            "calls": calls, "arrivals": arrivals}
