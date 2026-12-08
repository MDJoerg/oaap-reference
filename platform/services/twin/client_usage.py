"""Usage of the integration clients (RFC-0147 §5, D6; oaap.data.twin 0.28 §2.37).

What a client did at the door /twin/v1, counted per day, client, face
(`rest`, `mcp`), operation (the route or the tool) and result class
(`2xx`, `4xx`, `429`, `5xx`) -- never arguments, bodies, object ids or
addresses. Plus the client's last refusal in words, so the portal can say
why a partner's calls fail. The base for limits (stage 2) and billing.

The limit (stage 2, D7) is not counted here in memory: gunicorn has several
workers, and a minute's budget must be one -- `over_limit` counts it in the
tenant's store (an UNLOGGED table, one row per client and minute).

Counted in memory per process and written every FLUSH_SECONDS by a small
thread of that process (started with its first count), or at once when the
buffer grows -- so a call costs no extra connection, and a worker that gets
no further call still writes what it counted (oaap-test, 2026-12-08: of two
gunicorn workers one kept its counts until its next call). A restart
loses at most those seconds -- counts are for overview and billing, not an
audit trail. Counting never fails a request: a missing table (a schema not
yet migrated) or a store hiccup is logged once and forgotten."""
import datetime
import logging
import threading
import time

FLUSH_SECONDS = 10
FLUSH_ENTRIES = 200
KEEP_DAYS = 400
SENTENCE_MAX = 200
FACES = ("rest", "mcp")
RATE_DEFAULT = 120   # D7: calls per minute, REST and MCP together
RATE_MAX = 6000

log = logging.getLogger("twin.usage")
_lock = threading.Lock()
_counts = {}      # (tenant, day, principal, face, operation, result) -> n
_refusals = {}    # (tenant, principal) -> (at, face, operation, status, sentence)
_last_flush = time.monotonic()
_last_prune = {}  # tenant -> day pruned
_warned = set()
_thread = None


def result_class(status):
    if status >= 500:
        return "5xx"
    if status == 429:
        return "429"
    return "4xx" if status >= 400 else "2xx"


def count(tenant, principal, face, operation, status, sentence=None, connect=None):
    """One call. `status` an HTTP status or a class string; `sentence` the
    refusal in words (kept only for 4xx/429/5xx). `connect(tenant)` gives a
    connection to flush with; without it nothing is written yet."""
    if face not in FACES or not tenant or not principal:
        return
    cls = status if isinstance(status, str) else result_class(int(status))
    now = datetime.datetime.now(datetime.timezone.utc)
    key = (tenant, now.date(), principal, face, (operation or "?")[:120], cls)
    if connect is not None:
        _ensure_thread(connect)
    with _lock:
        _counts[key] = _counts.get(key, 0) + 1
        if cls != "2xx":
            code = status if isinstance(status, int) else 0
            _refusals[(tenant, principal)] = (
                now, face, (operation or "?")[:120], code,
                " ".join(str(sentence or cls).split())[:SENTENCE_MAX])
        due = (time.monotonic() - _last_flush >= FLUSH_SECONDS
               or len(_counts) >= FLUSH_ENTRIES)
    if due and connect is not None:
        flush(connect)


def _ensure_thread(connect):
    """One daemon thread per process that writes the buffer every
    FLUSH_SECONDS; started lazily, so a fork after import gets its own."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    with _lock:
        if _thread is not None and _thread.is_alive():
            return

        def loop():
            while True:
                time.sleep(FLUSH_SECONDS)
                try:
                    if _counts or _refusals:
                        flush(connect)
                except Exception:  # noqa: BLE001 -- the thread must not die
                    log.exception("usage flush failed")

        _thread = threading.Thread(target=loop, name="twin-usage-flush", daemon=True)
        _thread.start()


def _take():
    global _last_flush
    with _lock:
        counts, refusals = dict(_counts), dict(_refusals)
        _counts.clear()
        _refusals.clear()
        _last_flush = time.monotonic()
    return counts, refusals


def flush(connect):
    """Write what is buffered, per tenant. A tenant whose write fails loses
    its buffered counts (logged once) -- never retried into a loop."""
    counts, refusals = _take()
    tenants = {k[0] for k in counts} | {k[0] for k in refusals}
    for tenant in tenants:
        rows = [(k[1], k[2], k[3], k[4], k[5], n) for k, n in counts.items() if k[0] == tenant]
        last = [(k[1],) + v for k, v in refusals.items() if k[0] == tenant]
        conn = None
        try:
            conn = connect(tenant)
            if conn is None:
                continue
            with conn:
                with conn.cursor() as cur:
                    for day, principal, face, op, cls, n in rows:
                        cur.execute(
                            "INSERT INTO client_usage (day, principal, face, operation, result, calls) "
                            "VALUES (%s, %s, %s, %s, %s, %s) "
                            "ON CONFLICT (day, principal, face, operation, result) "
                            "DO UPDATE SET calls = client_usage.calls + EXCLUDED.calls",
                            (day, principal, face, op, cls, n))
                    for principal, at, face, op, code, sentence in last:
                        cur.execute(
                            "INSERT INTO client_refusals (principal, at, face, operation, status, sentence) "
                            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (principal) DO UPDATE SET "
                            "at = EXCLUDED.at, face = EXCLUDED.face, operation = EXCLUDED.operation, "
                            "status = EXCLUDED.status, sentence = EXCLUDED.sentence",
                            (principal, at, face, op, code, sentence))
                    today = datetime.date.today()
                    if _last_prune.get(tenant) != today:
                        cur.execute("DELETE FROM client_usage WHERE day < %s",
                                    (today - datetime.timedelta(days=KEEP_DAYS),))
                        _last_prune[tenant] = today
        except Exception as e:  # noqa: BLE001 -- counting never fails a call
            if tenant not in _warned:
                _warned.add(tenant)
                log.warning("usage of tenant %s not written (%s); counts of this flush dropped",
                            tenant, type(e).__name__)
        finally:
            if conn is not None:
                conn.close()


def summary(conn, days=30, principals=None):
    """Per client: calls of the last `days` days per face and result class,
    calls per day, the operations most used, and the last refusal.
    `principals` limits the answer (None = every client of the tenant)."""
    since = datetime.date.today() - datetime.timedelta(days=days - 1)
    out = {}
    with conn.cursor() as cur:
        cur.execute("SELECT day, principal, face, operation, result, calls FROM client_usage "
                    "WHERE day >= %s ORDER BY day", (since,))
        rows = cur.fetchall()
        cur.execute("SELECT principal, at, face, operation, status, sentence FROM client_refusals")
        last = {r["principal"]: r for r in cur.fetchall()}
    for r in rows:
        p = r["principal"]
        if principals is not None and p not in principals:
            continue
        c = out.setdefault(p, {"client": p, "days": days, "total": 0,
                               "faces": {f: {"calls": 0, "refused": 0} for f in FACES},
                               "per_day": {}, "operations": {}, "limited": 0})
        n = int(r["calls"])
        c["total"] += n
        if r["result"] == "429":
            c["limited"] += n         # stage 2: calls above the client's limit
        f = c["faces"].setdefault(r["face"], {"calls": 0, "refused": 0})
        f["calls"] += n
        if r["result"] != "2xx":
            f["refused"] += n
        d = r["day"].isoformat()
        c["per_day"][d] = c["per_day"].get(d, 0) + n
        op = f'{r["face"]} {r["operation"]}'
        c["operations"][op] = c["operations"].get(op, 0) + n
    for p, r in last.items():
        if principals is not None and p not in principals:
            continue
        c = out.setdefault(p, {"client": p, "days": days, "total": 0,
                               "faces": {f: {"calls": 0, "refused": 0} for f in FACES},
                               "per_day": {}, "operations": {}, "limited": 0})
        c["last_refusal"] = {"at": r["at"].isoformat(), "face": r["face"],
                             "operation": r["operation"], "status": r["status"],
                             "sentence": r["sentence"]}
    for c in out.values():
        c["operations"] = dict(sorted(c["operations"].items(), key=lambda kv: -kv[1])[:8])
    return sorted(out.values(), key=lambda c: c["client"])


_rate_pruned = {}   # tenant -> the minute its old rate rows were deleted


def over_limit(tenant, principal, limit, connect):
    """0 when this call stays within `limit` calls of the current minute,
    else the seconds until the next minute (Retry-After). One budget for all
    workers: the counter is a row of the tenant's `client_rate`. A refused
    call counts too (a client that hammers stays refused). A store that
    does not answer, or a schema not yet migrated, lets the call through --
    the limit protects, it never breaks the door (logged once)."""
    try:
        conn = connect(tenant)
        if conn is None:
            return 0
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO client_rate (principal, minute, calls) "
                    "VALUES (%s, date_trunc('minute', now()), 1) "
                    "ON CONFLICT (principal, minute) DO UPDATE "
                    "SET calls = client_rate.calls + 1 "
                    "RETURNING calls, ceil(extract(epoch FROM date_trunc('minute', now()) "
                    "+ interval '1 minute' - now()))::int AS wait", (principal,))
                row = cur.fetchone()
                minute = int(time.time() // 60)
                if _rate_pruned.get(tenant) != minute:
                    _rate_pruned[tenant] = minute
                    cur.execute("DELETE FROM client_rate "
                                "WHERE minute < now() - interval '5 minutes'")
        finally:
            conn.close()
    except Exception as e:  # noqa: BLE001 -- the limit never fails the door
        if ("rate", tenant) not in _warned:
            _warned.add(("rate", tenant))
            log.warning("client rate of tenant %s not counted: %s", tenant, e)
        return 0
    if row is None:
        return 0
    calls, wait = (row["calls"], row["wait"]) if isinstance(row, dict) else (row[0], row[1])
    return 0 if calls <= limit else max(1, int(wait or 1))
