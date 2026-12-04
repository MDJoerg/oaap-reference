"""The campaign mirror's writer (RFC-0144 §11, stage 2): writes what the
node's daily pull kept of a tenant's campaigns and short links into that
tenant's twin.

Run by the host after a pull, inside the twin's container, which holds the
tenants' twin and time-series credentials (/platform-apps/twin-secrets.json,
read-only) and the write rules (twin_write):

    docker exec -i oaap-twin-1 python shortlinks_run.py < plan.json

The plan (JSON on stdin) is the host's (shortlinks_stats.mirror_plan):
    {"now": epoch, "tenant": tid, "plan": {"through", "days", "campaigns",
     "links", "calls", "arrivals"}}

One JSON line on stdout: {"ok", "error", "rows", "points", "campaigns",
"links", "removed"}. Never prints a credential.

Rules (the asset reader's): objects found by source key under origin
`platform:shortlinks`; an unchanged value writes nothing; what the plan no
longer names is `removed` and its relations closed, history stays. A
point already written is not written twice (the series' own rule).
"""
import calendar
import json
import os
import sys
import time

import psycopg2
import psycopg2.extras

import shortlinks_model as sm
import timeseries as ts
import twin_write as tw

STORE_HOST = os.environ.get("STORE_HOST", "store")
STORE_PORT = int(os.environ.get("STORE_PORT", "5432"))
SECRETS_FILE = "/platform-apps/twin-secrets.json"
BY = "shortlinks"


def _secrets():
    try:
        with open(SECRETS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def day_epoch(day):
    return calendar.timegm(time.strptime(day, "%Y-%m-%d"))


class Writer:
    def __init__(self, conn, drv, now):
        self.conn, self.drv, self.now = conn, drv, now
        self.iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        self.ids = {}
        self.rows = 0
        self.points = 0

    def obj(self, type_key, key, title, core):
        oid = self.ids.get(key)
        if oid is None:
            oid, made = tw.ensure_object(self.conn, type_key, key, title, sm.ORIGIN, BY, core)
            if not made:
                self.retitle(oid, title)
            self.ids[key] = oid
        return oid

    def retitle(self, oid, title):
        """A renamed campaign or link keeps its object; the old title is
        kept in `renames` as the twin's own rename does."""
        with self.conn.cursor() as cur:
            cur.execute("SELECT title FROM objects WHERE id = %s", (oid,))
            row = cur.fetchone()
            if not row or row["title"] == title:
                return
            cur.execute("INSERT INTO renames (object_id, old_title, new_title, recorded_by) "
                        "VALUES (%s, %s, %s, %s)", (oid, row["title"], title, BY))
            cur.execute("UPDATE objects SET title = %s WHERE id = %s", (title, oid))
        tw.record_event(self.conn, "object.renamed", oid, "", sm.ORIGIN)
        self.rows += 1

    def group(self, oid, group, values):
        self.rows += tw.write_group(self.conn, oid, group, sm.ORIGIN, BY,
                                    {"attributes": sm.attrs(values)})

    def sync_rel(self, oid, group, rel, targets):
        """The open relations `rel` of `group` are exactly `targets`."""
        rk = sm.sk(rel)
        targets = sorted({str(t) for t in targets if t})
        with self.conn.cursor() as cur:
            cur.execute("SELECT target_id, valid_from FROM current_relations WHERE object_id = %s "
                        "AND group_key = %s AND rel_key = %s AND valid_to IS NULL",
                        (oid, group, rk))
            current = cur.fetchall()
        rels = [{"key": rk, "target": t} for t in targets]
        rels += [{"key": rk, "target": str(r["target_id"]), "valid_from": r["valid_from"],
                  "valid_to": self.iso} for r in current if str(r["target_id"]) not in targets]
        self.rows += tw.write_group(self.conn, oid, group, sm.ORIGIN, BY, {"relations": rels})

    def known(self):
        with self.conn.cursor() as cur:
            cur.execute("SELECT object_id, source_key FROM source_keys WHERE origin = %s",
                        (sm.ORIGIN,))
            return {r["source_key"]: str(r["object_id"]) for r in cur.fetchall()}

    def series(self, oid, measure, points):
        """points: [(day, n)] -- one point per UTC day at its 00:00."""
        if self.drv is None or not points:
            return
        s, _made = self.drv.ensure_series(oid, measure, kind="number", unit="",
                                          policy=sm.POLICY, expected_s=sm.EVERY_S)
        pts = [(day_epoch(d), int(n)) for d, n in points]
        self.drv.admit(len(pts), self.now)
        res = self.drv.write(s["id"], pts, self.now)
        self.points += int((res or {}).get("written") or 0)

    def mirror(self, plan):
        days = [str(d) for d in plan.get("days") or []]
        calls = plan.get("calls") or {}
        arrivals = plan.get("arrivals") or {}
        camps = plan.get("campaigns") or []
        links = plan.get("links") or []
        coid = {}
        for c in camps:
            key = sm.campaign_key(c["key"])
            oid = self.obj(sm.CAMPAIGN, key, c.get("title") or c["key"], sm.G_CAMPAIGN)
            coid[c["key"]] = oid
            self.group(oid, sm.G_CAMPAIGN, {
                "key": c["key"], "state": "archived" if c.get("archived") else "active",
                "startsOn": c.get("starts_on") or None, "endsOn": c.get("ends_on") or None,
                "depth": int(c.get("depth") or 1)})
        for c in camps:
            self.sync_rel(coid[c["key"]], sm.G_CAMPAIGN, "partOf",
                          [coid.get(c.get("parent") or "")])
            per = calls.get(sm.campaign_key(c["key"])) or {}
            self.series(coid[c["key"]], sm.M_CALLS, [(d, per.get(d, 0)) for d in days])
            arr = arrivals.get(c["key"]) or {}
            self.series(coid[c["key"]], sm.M_ARRIVED,
                        [(d, (arr.get(d) or [0, 0])[0]) for d in days])
            self.series(coid[c["key"]], sm.M_STAYED,
                        [(d, (arr.get(d) or [0, 0])[1]) for d in days])
        for li in links:
            key = sm.link_key(li["id"])
            oid = self.obj(sm.LINK, key, li.get("title") or li.get("key") or li["id"], sm.G_LINK)
            self.group(oid, sm.G_LINK, {
                "key": li.get("key") or None, "state": "paused" if li.get("disabled") else "active",
                "owner": li.get("owner") or None, "channel": li.get("channel") or None})
            self.sync_rel(oid, sm.G_LINK, "belongsTo", [coid.get(li.get("campaign") or "")])
            per = calls.get(key) or {}
            self.series(oid, sm.M_CALLS, [(d, per.get(d, 0)) for d in days])
        seen = {sm.campaign_key(c["key"]) for c in camps} | {sm.link_key(li["id"]) for li in links}
        removed = 0
        for key, oid in self.known().items():
            if key in seen:
                continue
            if key.startswith("campaign:"):
                self.group(oid, sm.G_CAMPAIGN, {"state": sm.REMOVED})
                self.sync_rel(oid, sm.G_CAMPAIGN, "partOf", [])
            elif key.startswith("link:"):
                self.group(oid, sm.G_LINK, {"state": sm.REMOVED})
                self.sync_rel(oid, sm.G_LINK, "belongsTo", [])
            removed += 1
        return len(camps), len(links), removed


def run(tid, plan, now, secrets_map):
    res = {"ok": False, "error": "", "rows": 0, "points": 0, "campaigns": 0, "links": 0,
           "removed": 0}
    twin, tsc = secrets_map.get(f"twin_{tid}"), secrets_map.get(f"ts_{tid}")
    if not twin:
        res["error"] = "no twin credential"
        return res
    conn = drv = None
    try:
        conn = psycopg2.connect(host=STORE_HOST, port=STORE_PORT, dbname="postgres",
                                user=twin["role"], password=twin["password"],
                                options=f"-c search_path=twin_{tid}", connect_timeout=5,
                                cursor_factory=psycopg2.extras.RealDictCursor)
        if tsc:
            drv = ts.PostgresDriver(
                psycopg2.connect(host=STORE_HOST, port=STORE_PORT, dbname="postgres",
                                 user=tsc["role"], password=tsc["password"], connect_timeout=5),
                f"ts_{tid}")
        w = Writer(conn, drv, now)
        with conn:
            res["campaigns"], res["links"], res["removed"] = w.mirror(plan)
        res["rows"], res["points"], res["ok"] = w.rows, w.points, True
        if drv is None:
            res["error"] = "no time-series credential -- objects written, no counts"
    except Exception as exc:  # noqa: BLE001 -- said in the result, the next pull tries again
        res["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    finally:
        for c in (conn, getattr(drv, "conn", None)):
            try:
                if c is not None:
                    c.close()
            except Exception:  # noqa: BLE001
                pass
    return res


def main():
    doc = json.load(sys.stdin)
    now = float(doc.get("now") or time.time())
    print(json.dumps(run(str(doc.get("tenant") or ""), doc.get("plan") or {}, now, _secrets())))


if __name__ == "__main__":
    main()
