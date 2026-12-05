"""Guest stacks (RFC-0122, oaap.apps.stacks) -- the rules, without Docker.

A guest stack is a Compose project on the node that OAAP did not create
and does not keep. This module holds what can be decided from Docker's
own report (`docker inspect` of every container) and the platform's own
record (stacks.json): which projects are foreign, what a stack consists
of, and whether an exposure may be made. appctl does the I/O.

The contract is Docker's report, not Portainer (D7): containers, volumes
and networks carry `com.docker.compose.project` / `.service`. OAAP's own
containers are told apart by what OAAP knows, never by a name prefix
anyone can choose (§1.5 M5): the compose project `oaap`, the label
`oaap.instance` that OAAP puts on every app container since 0.1.440,
and the container names the registry records.

Everything a stack reports -- names, labels, image names -- is foreign
content (§10.8): it is returned as plain strings and never interpreted.
"""
import re

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
OWN_LABEL = "oaap.instance"
OWN_PROJECT = "oaap"

# The mark every tile and page of a guest stack carries (§4, §10.10).
MARK = ("Gast-Stack — gepflegt vom Betreiber dieses Knotens, "
        "nicht von der Plattform")

ACCESS = ("tenant", "roles", "public")
# `tenant`: any signed-in person of the owning tenant -- every platform
# role a person of a tenant can hold; the tenant check itself is the
# gateway's `tenant=` (site_body), as for an instance.
TENANT_ROLES = ["user", "keyuser", "admin"]
ROLE_NAMES = ("user", "keyuser", "admin", "support")

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")
SOCKET_PATHS = ("/var/run/docker.sock", "/run/docker.sock")


class StackRefused(ValueError):
    """A request about a guest stack that is refused; the text is for people."""


def _labels(c):
    return ((c.get("Config") or {}).get("Labels") or {})


def _name(c):
    return (c.get("Name") or "").lstrip("/")


def is_own(c, own_containers):
    """True for a container OAAP made: core service, app, or one the
    registry names. Never by name prefix alone (§1.5 M5)."""
    lab = _labels(c)
    if lab.get(PROJECT_LABEL) == OWN_PROJECT or lab.get(OWN_LABEL):
        return True
    return _name(c) in own_containers


def _published(c):
    """Host ports bound on all interfaces: 'offen am Gateway vorbei' (§3)."""
    out = []
    binds = ((c.get("HostConfig") or {}).get("PortBindings") or {})
    for cport, hosts in sorted(binds.items()):
        for h in hosts or []:
            ip = (h or {}).get("HostIp") or ""
            if ip in ("", "0.0.0.0", "::"):
                out.append(f"{h.get('HostPort', '?')}->{cport}")
    return out


def _mounts(c):
    vols, binds, socket = [], [], False
    for m in c.get("Mounts") or []:
        if m.get("Type") == "volume" and m.get("Name"):
            vols.append(m["Name"])
        elif m.get("Type") == "bind":
            src = m.get("Source") or ""
            if src in SOCKET_PATHS:
                socket = True
            elif src.startswith("/"):
                binds.append(src)
    return vols, binds, socket


def ran_seconds(state):
    """Seconds between start and finish of a container that finished, else
    None -- Docker writes 0001-01-01 for "never"."""
    from datetime import datetime
    try:
        a = datetime.strptime((state.get("StartedAt") or "")[:19], "%Y-%m-%dT%H:%M:%S")
        b = datetime.strptime((state.get("FinishedAt") or "")[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    if a.year < 2000 or b.year < 2000 or b < a:
        return None
    return int((b - a).total_seconds())


def discover(containers, own_containers=()):
    """Found stacks and single containers from `docker inspect` output.

    Returns (stacks, singles): stacks = {project: {"services": {service:
    {...}}, "volumes": [...], "binds": [...], "open": [...]}}, singles =
    [container name] for foreign containers without a compose project
    (listed, not adoptable in stage 1, §3)."""
    own = set(own_containers or ())
    stacks, singles = {}, []
    for c in containers or []:
        if is_own(c, own):
            continue
        lab = _labels(c)
        proj = lab.get(PROJECT_LABEL)
        name = _name(c)
        if not proj:
            singles.append(name)
            continue
        st = stacks.setdefault(proj, {"services": {}, "volumes": [], "binds": [],
                                      "open": []})
        svc = lab.get(SERVICE_LABEL) or name
        vols, binds, socket = _mounts(c)
        nets = sorted(((c.get("NetworkSettings") or {}).get("Networks") or {}).keys())
        state = (c.get("State") or {})
        status = state.get("Status") or "?"
        if state.get("Restarting"):
            status = "restarting"
        health = ((state.get("Health") or {}).get("Status") or "")
        image = (c.get("Config") or {}).get("Image") or ""
        opened = _published(c)
        prev = st["services"].get(svc)
        # A scaled service has several containers; the first by name is
        # the one an exposure is routed to (a container NAME, §1.5 M6).
        if prev is None or name < prev["container"]:
            st["services"][svc] = {"container": name, "image": image, "state": status,
                                   "health": health, "networks": nets,
                                   "socket": socket, "open": opened,
                                   # stage 3, the eye (§7): what tells a finished
                                   # job from an outage, and a restart loop
                                   "exit": state.get("ExitCode"),
                                   "restarts": c.get("RestartCount") or 0,
                                   "policy": (((c.get("HostConfig") or {}).get("RestartPolicy")
                                               or {}).get("Name") or ""),
                                   "image_id": c.get("Image") or "",
                                   "ran": ran_seconds(state),
                                   "mounts": sorted(set(vols))}
        for v in vols:
            if v not in st["volumes"]:
                st["volumes"].append(v)
        for b in binds:
            if b not in st["binds"]:
                st["binds"].append(b)
        st["open"] += [f"{svc}: {p}" for p in opened]
    for st in stacks.values():
        st["volumes"].sort()
        st["binds"].sort()
    return stacks, sorted(singles)


def stack_network(found_stack, service):
    """The network the gateway joins to reach `service` -- the project's
    own network (`<project>_...`), never Docker's shared `bridge`."""
    svc = (found_stack.get("services") or {}).get(service) or {}
    nets = [n for n in svc.get("networks") or [] if n not in ("bridge", "host", "none")]
    return nets[0] if nets else ""


def check_name(name):
    if not NAME_RE.match(name or ""):
        raise StackRefused("Name: nur Kleinbuchstaben, Ziffern und Bindestriche, "
                           "höchstens 40 Zeichen")
    return name


def check_exposure(found_stack, service, port, access, roles=(), confirm_public=False):
    """Refuse what an exposure may never be (§5.2 rule 4, §10.3, §10.5).

    Returns the normalised (service, port, access, roles)."""
    if not found_stack:
        raise StackRefused("Der Stack läuft gerade nicht -- eine Freigabe braucht "
                           "seine Dienste, wie Docker sie meldet")
    svc = (found_stack.get("services") or {}).get(service)
    if svc is None:
        raise StackRefused(f"'{service}' ist kein Dienst dieses Stacks")
    img = (svc.get("image") or "").lower()
    if svc.get("socket") or img.startswith("portainer/") or "/portainer" in img:
        raise StackRefused("Dieser Dienst hält den Docker-Socket (oder ist Portainer) "
                           "-- er wird nie freigegeben")
    if not stack_network(found_stack, service):
        raise StackRefused(f"'{service}' hängt in keinem eigenen Netz des Stacks -- "
                           "das Gateway käme nur über einen offenen Port hin")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise StackRefused("Port: eine Zahl")
    if not 1 <= port <= 65535:
        raise StackRefused("Port: 1 bis 65535")
    if access not in ACCESS:
        raise StackRefused("Zugang: tenant, roles oder public")
    roles = [r for r in (roles or []) if r]
    if access == "roles":
        bad = [r for r in roles if r not in ROLE_NAMES]
        if not roles or bad:
            raise StackRefused("Zugang 'roles' braucht Rollen aus "
                               + ", ".join(ROLE_NAMES))
    else:
        roles = []
    if access == "public" and not confirm_public:
        raise StackRefused("Ohne Anmeldung (public) braucht eine zweite Bestätigung "
                           "(--confirm-public)")
    return service, port, access, roles


def route_roles(exposure):
    """The gateway route's roles for an exposure (site_body's format)."""
    acc = exposure.get("access")
    if acc == "public":
        return ["public"]
    if acc == "roles":
        return list(exposure.get("roles") or [])
    return list(TENANT_ROLES)


def stack_state(found_stack):
    """'running' | 'partial' | 'down' | 'gone' -- what a tile says (§7)."""
    if not found_stack:
        return "gone"
    states = [s.get("state") for s in found_stack["services"].values()]
    if states and all(s == "running" for s in states):
        return "running"
    if any(s == "running" for s in states):
        return "partial"
    return "down"


# ------------------------------------------------ the adapter `portainer`
#
# Reading only (RFC-0122 §8, stage 1): what Portainer knows that Docker
# does not -- the stack's id, whether it comes from Git and from which
# commit, and the NAMES of its variables. A variable's value is a secret
# (§10.7): it never leaves this function. Portainer names a stack; Compose
# runs it as the project of the same name in lower case.

def portainer_summary(api_stacks, endpoint_id=None):
    """{project: {...}} from Portainer's `GET /api/stacks`. Stacks of
    another environment (another Docker) are left out: they are not on
    this node."""
    out = {}
    for s in api_stacks or []:
        if not isinstance(s, dict) or not s.get("Name"):
            continue
        if endpoint_id is not None and s.get("EndpointId") != endpoint_id:
            continue
        git = s.get("GitConfig") or None
        out[str(s["Name"]).lower()] = {
            "id": s.get("Id"),
            "name": str(s["Name"]),
            # 1 active, 2 inactive (stopped in Portainer)
            "status": {1: "active", 2: "inactive"}.get(s.get("Status"), "?"),
            "git": ({"url": str(git.get("URL") or ""),
                     "ref": str(git.get("ReferenceName") or ""),
                     "path": str(git.get("ConfigFilePath") or ""),
                     "commit": str(git.get("ConfigHash") or "")[:40]}
                    if isinstance(git, dict) and git.get("URL") else None),
            "env": sorted(str(e.get("name")) for e in (s.get("Env") or [])
                          if isinstance(e, dict) and e.get("name")),
            "updated": s.get("UpdateDate") or s.get("CreationDate") or 0,
        }
    return out


# ------------------------------------------------ the backup set (stage 2)
#
# RFC-0122 §6, oaap.apps.stacks §9: the server_admin ticks volumes and
# paths of an adopted stack; the definition is always in. What may be
# ticked is decided here, from Docker's report and the record alone.

MODES = ("stop", "live", "hook")      # hook: stage 5 (§6.3), check_hook
# Places a bind path may never be, nor contain (§6.1): copying `/var`
# would copy Docker's own data and the platform's, so an ANCESTOR of a
# refused place is refused as well.
REFUSED_PLACES = ("/etc", "/var/lib/docker", "/proc", "/sys", "/dev", "/boot",
                  "/usr", "/bin", "/sbin", "/lib", "/run", "/var/run")
# Characters the archive's path rewriting cannot carry safely.
_BAD_PATH = re.compile(r"[,\n\r\\&\x00]")
DEPENDS_LABEL = "com.docker.compose.depends_on"


def norm_path(path):
    import posixpath
    p = posixpath.normpath(path or "")
    return "/" if p in ("/", "//") else p


def path_refused(path, data_dir="/var/lib/oaap"):
    """'' when a bind path may be ticked, else the reason (for people)."""
    if not isinstance(path, str) or not path.startswith("/"):
        return "nur absolute Pfade"
    if _BAD_PATH.search(path):
        return "Pfad mit Zeichen, die die Sicherung nicht tragen kann"
    p = norm_path(path)
    if p == "/":
        return "das ganze Dateisystem"
    if p in SOCKET_PATHS:
        return "der Docker-Socket"
    for place in REFUSED_PLACES + (norm_path(data_dir),):
        if p == place or p.startswith(place + "/") or place.startswith(p + "/"):
            return f"{place} gehört nicht in die Sicherung eines Gast-Stacks"
    return ""


def check_backup_set(found_stack, volumes, paths, mode, data_dir="/var/lib/oaap"):
    """(volumes, paths, mode) checked against the stack as Docker reports
    it, or StackRefused. Only what the stack itself mounts can be ticked."""
    if not found_stack:
        raise StackRefused("Der Stack ist gerade nicht da -- die Auswahl braucht "
                           "seine Volumes, wie Docker sie meldet")
    if mode not in MODES:
        raise StackRefused("Modus ist stop, live oder hook")
    vols = sorted({str(v) for v in volumes or [] if str(v)})
    pths = sorted({norm_path(str(p)) for p in paths or [] if str(p)})
    for v in vols:
        if v not in found_stack.get("volumes", []):
            raise StackRefused(f"Volume '{v}' gehört nicht zu diesem Stack")
    binds = {norm_path(b) for b in found_stack.get("binds", [])}
    for p in pths:
        why = path_refused(p, data_dir)
        if why:
            raise StackRefused(f"{p}: {why}")
        if p not in binds:
            raise StackRefused(f"Pfad '{p}' bindet dieser Stack nicht ein")
    return vols, pths, mode


def backup_news(rec, found_stack):
    """What the page reports about the backup set (D11): volumes and paths
    that appeared since the last decision -- not ticked by themselves --
    and ticked ones Docker no longer reports."""
    b = (rec or {}).get("backup") or {}
    fs = found_stack or {}
    seen = set(b.get("seen") or [])
    vols, binds = fs.get("volumes", []), [norm_path(x) for x in fs.get("binds", [])]
    return {"decided": bool(b),
            "new": [v for v in vols if v not in seen] + [p for p in binds if p not in seen],
            "missing": ([v for v in b.get("volumes") or [] if v not in vols]
                        + [p for p in b.get("paths") or [] if p not in binds])
                       if fs else []}


def parse_depends(label):
    """Service names from `com.docker.compose.depends_on`
    ("db:service_healthy:false,cache:service_started:true")."""
    out = []
    for part in str(label or "").split(","):
        name = part.split(":", 1)[0].strip()
        if name and name not in out:
            out.append(name)
    return out


def start_order(services):
    """Containers in start order from {service: {"containers": [...],
    "depends": [service...]}} -- dependencies first; a cycle or an unknown
    name does not stop the list, the rest follows by name. Stopping goes
    the other way round (§1.5 M10)."""
    done, order = set(), []

    def visit(svc, path):
        if svc in done or svc not in services or svc in path:
            return
        for d in services[svc].get("depends") or []:
            visit(d, path | {svc})
        done.add(svc)
        order.extend(sorted(services[svc].get("containers") or []))

    for svc in sorted(services):
        visit(svc, frozenset())
    return order


def archive_dir(tenant_id, project):
    """Where a stack lies in an archive (§6.2)."""
    return f"tenants/{tenant_id}/stacks/{project}"


def _ere(text):
    return re.sub(r"([.\[\]()*+?{}|^$])", r"\\\1", text)


def tar_rewrite(member, target, dot=True):
    """A GNU tar --transform that files `./<member>` under `target` in the
    archive. The `./` keeps it apart from the platform's own members
    (`data/...`, `tenants/...`): a stack binding `/data` must not carry
    the platform's `data/identity` away. `S`: symlink targets stay as
    they are; `x`: extended regex. With dot=False the other way round,
    for a restore: an archive member back to its place."""
    m = member.strip("/")
    if _BAD_PATH.search(m) or _BAD_PATH.search(target):
        raise StackRefused("Pfad mit Zeichen, die die Sicherung nicht tragen kann")
    lead = "\\./" if dot else ""
    return f"s,^{lead}{_ere(m)}(/|$),{target}\\1,xS"


PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


# ------------------------------------------------------- the eye (stage 3)
#
# RFC-0122 §7, oaap.apps.stacks §10. What the node watches of an ADOPTED
# stack (a found one gets nothing, §10.4): whether its services run, the
# image each runs and whether upstream moved on, and what is open inside
# it. Pure: appctl feeds Docker's report, the clock and the last reading.

GRACE = 180          # s a trouble must hold before it is a matter: a
                     # redeploy recreates the containers within seconds
LOOP_WINDOW = 900    # s in which LOOP_RESTARTS restarts are a loop
LOOP_RESTARTS = 3
HOLD_MAX = 2 * 3600  # s a backup's hold on a stack counts at most
JOB_MAX = 600        # s: what ran longer and then ended was a service, not a job
TROUBLE_DE = {"down": "läuft nicht", "restarting": "startet immer wieder neu",
              "unhealthy": "meldet sich selbst als krank (Health-Check)",
              "gone": "keine Container mehr — der Stack ist übernommen, aber nicht mehr da"}
# a finished job is no outage: exit 0 under a policy that does not restart,
# after a short run. A service without a policy that ran for hours ends
# with 0 too -- at a reboot or a `docker stop` -- and stays down: that IS
# an outage (thought through before the measurement, 05.12.).
_ONE_SHOT = ("", "no", "on-failure")


def service_trouble(svc, grew=0):
    """'' or one word of TROUBLE_DE for one service of Docker's report.
    `grew`: restarts within the window (restart_history)."""
    st = svc.get("state") or "?"
    if st == "restarting" or grew >= LOOP_RESTARTS:
        return "restarting"
    if st == "running":
        return "unhealthy" if svc.get("health") == "unhealthy" else ""
    if (st == "exited" and svc.get("exit") == 0 and (svc.get("policy") or "") in _ONE_SHOT
            and svc.get("ran") is not None and svc["ran"] < JOB_MAX):
        return ""
    return "down"


def restart_history(prev, found, now, window=LOOP_WINDOW):
    """prev {container: [[epoch, restarts], ...]} -> (history, {container:
    restarts within the window}). Docker counts restarts per container;
    a recreated container starts at 0 again, so a fall is no growth."""
    hist, grew = {}, {}
    for fs in (found or {}).values():
        for s in fs.get("services", {}).values():
            c = s.get("container") or ""
            if not c:
                continue
            n = int(s.get("restarts") or 0)
            pts = [p for p in (prev or {}).get(c, [])
                   if isinstance(p, list) and len(p) == 2 and now - p[0] <= window]
            pts = (pts + [[now, n]])[-30:]
            hist[c] = pts
            grew[c] = max(0, n - min(p[1] for p in pts))
    return hist, grew


def stack_troubles(found_stack, grew=None):
    """{service: word} of one adopted stack; {"": "gone"} without any
    container."""
    if not found_stack or not found_stack.get("services"):
        return {"": "gone"}
    out = {}
    for name, s in sorted(found_stack["services"].items()):
        w = service_trouble(s, (grew or {}).get(s.get("container"), 0))
        if w:
            out[name] = w
    return out


def held(since, troubles, now, grace=GRACE):
    """since {service: epoch first seen} -> (new since, troubles that held
    for `grace`). A service that is fine again starts from zero."""
    new = {svc: (since or {}).get(svc, now) for svc in troubles}
    return new, {svc: w for svc, w in troubles.items() if now - new[svc] >= grace}


def on_hold(holds, project, now, limit=HOLD_MAX):
    """True while a backup in mode stop holds the stack (§6.3) -- its own
    stop is no outage. A hold older than `limit` is a crashed copy and
    counts no more."""
    at = (holds or {}).get(project)
    return isinstance(at, (int, float)) and 0 <= now - at <= limit


def trouble_text(project, title, tenant_label, troubles, services):
    """The body of the matter `stack.down` (plain text; names are foreign
    content, §10.8 -- shown, never interpreted)."""
    lines = [f"Gast-Stack „{title or project}“ ({project}), Mandant {tenant_label}:"]
    for svc, w in sorted(troubles.items()):
        if not svc:
            lines.append(f"  - {TROUBLE_DE[w]}")
            continue
        s = (services or {}).get(svc) or {}
        extra = ""
        if w == "down" and s.get("exit") not in (None, 0):
            extra = f" (Exit-Code {s.get('exit')})"
        lines.append(f"  - {svc}: {TROUBLE_DE[w]}{extra}")
    lines += ["", MARK + ". Nachsehen in Portainer oder mit docker; "
              "OAAP startet nichts von selbst."]
    return "\n".join(lines)


def eye_rows(adopted, found):
    """The image rows of the adopted stacks for images.refresh: a guest
    image is always foreign -- it is its own base, compared with upstream
    directly. Found but not adopted: no row (§10.4)."""
    rows = []
    for project in sorted(adopted or {}):
        fs = (found or {}).get(project) or {}
        for svc, s in sorted((fs.get("services") or {}).items()):
            img = s.get("image") or ""
            if not img:
                continue
            rows.append({"instance": "", "stack": project, "service": svc,
                         "container": s.get("container", ""), "image": img,
                         "foreign": True, "base_ref": img, "base_digest": "",
                         "built": "", "pulled": "", "upgrades": None})
    return rows


SLASH = "∕"   # DIVISION SLASH: '/' separates the parts of a twin source key


def asset_name(ref):
    """An image reference as an asset name: without a pinned digest (the
    digest is its own attribute), '/' as a look-alike, at most 80."""
    return (ref or "").split("@", 1)[0].replace("/", SLASH)[:80]


def stack_assets(project, rec, found_stack, image_info=None, troubles=None):
    """The tenant reader's answer (RFC-0088 door format, assets model
    0.3.0) for one adopted stack -> {"v": 1, "assets": [...]}: the stack,
    its containers, the images they run, the volumes they mount (§7).
    `image_info` {image ref: {"digest", "behind"}}. No variable, no
    count of vulnerabilities (D13: the tenant's twin is the tenant's)."""
    fs = found_stack or {}
    troubles = troubles if troubles is not None else stack_troubles(fs)
    ticked = set(((rec or {}).get("backup") or {}).get("volumes") or [])
    good = stack_state(fs) == "running" and not troubles
    out = [{"kind": "stack", "name": project, "state": "ok" if good else "down",
            "light": "green" if good else "red",
            "destination": ((rec or {}).get("title") or project)[:80]}]
    imgs, vols = {}, set()
    for svc, s in sorted((fs.get("services") or {}).items()):
        c = s.get("container") or ""
        if not c:
            continue
        out.append({"kind": "container", "name": c, "service": svc,
                    "state": "down" if troubles.get(svc) else "ok",
                    "stack": project, "image": asset_name(s.get("image")),
                    "volumes": list(s.get("mounts") or [])})
        if s.get("image"):
            imgs[s["image"]] = (image_info or {}).get(s["image"]) or {}
        vols.update(s.get("mounts") or [])
    for ref, inf in sorted(imgs.items()):
        out.append({"kind": "image", "name": asset_name(ref),
                    "digest": inf.get("digest") or "",
                    "newer": inf.get("behind")})
    for v in sorted(vols):
        out.append({"kind": "volume", "name": v, "backup": v in ticked})
    return {"v": 1, "assets": out}



# ------------------------------------- what is already there (stage 4)
#
# RFC-0122 §8, stage 4: Nginx Proxy Manager. OAAP reads its proxy hosts
# from its own data (the SQLite database, or the nginx files it writes),
# never through its login; it proposes an exposure for every host whose
# target is a container of a stack on this node, and says plainly which
# hosts it cannot take (another machine, an ambiguous name). Taking over
# ports 80 and 443 is one planned step of the admin's with a way back;
# the rules for it are here, the doing is in appctl.

NPM_IMAGE = "nginx-proxy-manager"
NPM_DATA = "/data"
TAKE_PORTS = (80, 443)
# Hosts that mean "this machine" in a proxy target: a published port
LOCAL_TARGETS = ("127.0.0.1", "localhost", "::1", "host.docker.internal",
                 "host-gateway", "172.17.0.1")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
                     r"[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def is_npm(c):
    img = ((c.get("Config") or {}).get("Image") or "").lower()
    return NPM_IMAGE in img


def npm_data_source(c):
    """(kind, host path) of the container's /data mount: ('volume', name)
    or ('bind', path); ('', '') when it has none."""
    for m in c.get("Mounts") or []:
        if (m.get("Destination") or "").rstrip("/") == NPM_DATA:
            if m.get("Type") == "volume" and m.get("Name"):
                return "volume", m["Name"]
            if m.get("Type") == "bind" and (m.get("Source") or "").startswith("/"):
                return "bind", m["Source"]
    return "", ""


def _as_list(v):
    if isinstance(v, list):
        return v
    try:
        import json
        x = json.loads(v or "[]")
    except (TypeError, ValueError):
        return []
    return x if isinstance(x, list) else []


def npm_hosts_from_rows(rows):
    """Rows of NPM's table `proxy_host` (dicts) -> hosts. Deleted rows are
    dropped; a disabled host is kept and says so."""
    out = []
    for r in rows or []:
        if int(r.get("is_deleted") or 0):
            continue
        domains = [str(d).lower().strip().rstrip(".") for d in _as_list(r.get("domain_names"))
                   if str(d).strip()]
        if not domains:
            continue
        try:
            port = int(r.get("forward_port") or 0)
        except (TypeError, ValueError):
            port = 0
        out.append({"id": int(r.get("id") or 0), "domains": domains,
                    "scheme": str(r.get("forward_scheme") or "http").lower(),
                    "host": str(r.get("forward_host") or "").strip(),
                    "port": port,
                    "enabled": bool(int(r.get("enabled") if r.get("enabled") is not None
                                        else 1)),
                    "access_list": bool(int(r.get("access_list_id") or 0)),
                    "certificate": bool(int(r.get("certificate_id") or 0)),
                    "websockets": bool(int(r.get("allow_websocket_upgrade") or 0)),
                    "advanced": bool(str(r.get("advanced_config") or "").strip())})
    return sorted(out, key=lambda h: h["id"])


_CONF_SET = re.compile(r"^\s*set\s+\$(forward_scheme|server|port)\s+\"?([^\";\s]+)\"?\s*;",
                       re.M)
_CONF_NAME = re.compile(r"^\s*server_name\s+([^;]+);", re.M)


def npm_hosts_from_conf(files):
    """{file name: text} of NPM's nginx/proxy_host/<id>.conf -> hosts; for an
    installation whose database is not SQLite. A file NPM disabled is
    not served by it and not read here."""
    out = []
    for fname, text in sorted((files or {}).items()):
        m = re.match(r"^(\d+)\.conf$", fname)
        if not m:
            continue
        sets = dict(_CONF_SET.findall(text or ""))
        names = _CONF_NAME.search(text or "")
        domains = [d.lower().rstrip(".") for d in (names.group(1).split() if names else [])]
        try:
            port = int(sets.get("port") or 0)
        except ValueError:
            port = 0
        if not domains or not sets.get("server"):
            continue
        out.append({"id": int(m.group(1)), "domains": domains,
                    "scheme": sets.get("forward_scheme", "http").lower(),
                    "host": sets["server"], "port": port, "enabled": True,
                    "access_list": "auth_basic" in (text or "")
                                   or "allow " in (text or ""),
                    "certificate": "ssl_certificate" in (text or ""),
                    "websockets": "$http_upgrade" in (text or ""),
                    "advanced": False})
    return sorted(out, key=lambda h: h["id"])


def _nets(c):
    return ((c.get("NetworkSettings") or {}).get("Networks") or {})


def npm_target(host, containers, own_containers=(), npm_networks=(), host_addrs=()):
    """Where an NPM proxy host leads, in Docker's words.

    Returns {"kind": "stack", "project", "service", "container", "port",
    "via"} or {"kind": "none", "why"}. `via` says how it was matched:
    container name, ip, service name (only when exactly one container of
    that name shares a network with NPM -- §1.5 M6: a bare service name is
    ambiguous), or a published port of this machine."""
    target = (host.get("host") or "").strip().lower()
    port = host.get("port") or 0
    own = set(own_containers or ())
    foreign = [c for c in containers or [] if not is_own(c, own) and not is_npm(c)]

    def hit(c, p, via):
        lab = _labels(c)
        proj = lab.get(PROJECT_LABEL)
        if not proj:
            return {"kind": "none",
                    "why": f"Container {_name(c)} gehört zu keinem Compose-Projekt "
                           "(einzelner Container, nicht übernehmbar)"}
        return {"kind": "stack", "project": proj,
                "service": lab.get(SERVICE_LABEL) or _name(c), "container": _name(c),
                "port": p, "via": via}

    if not target:
        return {"kind": "none", "why": "kein Ziel eingetragen"}
    for c in foreign:
        if _name(c).lower() == target:
            return hit(c, port, "Containername")
    for c in foreign:
        if any((n or {}).get("IPAddress") == target for n in _nets(c).values()):
            return hit(c, port, "Adresse im Docker-Netz")
    if target in LOCAL_TARGETS or target in {a.lower() for a in host_addrs or ()}:
        for c in foreign:
            for cport, binds in ((c.get("HostConfig") or {}).get("PortBindings") or {}).items():
                for b in binds or []:
                    if str((b or {}).get("HostPort") or "") == str(port):
                        try:
                            inner = int(cport.split("/", 1)[0])
                        except ValueError:
                            continue
                        return hit(c, inner, f"offener Port {port} dieses Rechners")
        own_hit = any(str((b or {}).get("HostPort") or "") == str(port)
                      for c in containers or [] if is_own(c, own)
                      for bs in ((c.get("HostConfig") or {}).get("PortBindings") or {}).values()
                      for b in bs or [])
        return {"kind": "none",
                "why": (f"Port {port} dieses Rechners gehört OAAP selbst" if own_hit
                        else f"kein Container dieses Rechners veröffentlicht Port {port}")}
    shared = set(npm_networks or ())
    same = [c for c in foreign
            if (_labels(c).get(SERVICE_LABEL) or "").lower() == target
            and shared & set(_nets(c).keys())]
    if len(same) == 1:
        return hit(same[0], port, "Dienstname")
    if len(same) > 1:
        return {"kind": "none",
                "why": f"Dienstname '{target}' ist mehrdeutig ("
                       + ", ".join(sorted(_name(c) for c in same)) + ")"}
    return {"kind": "none", "why": f"'{target}' ist kein Container dieses Rechners "
                                   "(ein anderer Rechner oder ein Name im Netz)"}


def npm_proposals(hosts, targets, adopted):
    """One proposal per NPM host: {"id", "domains", "target", "state",
    "notes", "command"}. `targets` {id: npm_target(...)}, `adopted`
    {project: record}. state: "taken" (every domain is an own address of
    an exposure of that stack), "ready" (adopted, exposure to make),
    "adopt" (the stack is not adopted yet), "foreign" (OAAP cannot take
    it), "off" (disabled in NPM)."""
    out = []
    for h in hosts or []:
        t = targets.get(h["id"]) or {"kind": "none", "why": "?"}
        notes = []
        if h.get("access_list"):
            notes.append("NPM-Zugriffsliste wird nicht übernommen: OAAP setzt die "
                         "Anmeldung des Mandanten davor (Zugang tenant)")
        if h.get("advanced"):
            notes.append("eigene nginx-Zeilen in NPM werden nicht übernommen")
        if h.get("scheme") == "https":
            notes.append("Ziel spricht https -- das Gateway spricht http zum Container")
        p = {"id": h["id"], "domains": h["domains"], "target": t, "notes": notes,
             "command": ""}
        if not h.get("enabled", True):
            p["state"] = "off"
        elif t["kind"] != "stack":
            p["state"] = "foreign"
        else:
            rec = (adopted or {}).get(t["project"])
            if rec is None:
                p["state"] = "adopt"
                p["command"] = (f"sudo oaap stacks adopt {t['project']} --tenant <mandant>")
            else:
                have = {a for e in rec.get("exposures") or []
                        for a in e.get("addresses") or []}
                missing = [d for d in h["domains"] if d not in have]
                if not missing:
                    p["state"] = "taken"
                else:
                    p["state"] = "ready"
                    label = re.sub(r"[^a-z0-9-]", "-", h["domains"][0].split(".")[0])[:40]
                    label = label.strip("-") or f"npm{h['id']}"
                    p["command"] = (
                        f"sudo oaap stacks expose {t['project']} --name {label} "
                        f"--service {t['service']} --port {t['port']} "
                        + " ".join(f"--address {d}" for d in missing))
        out.append(p)
    return out


def check_address(host):
    """An own address of an exposure: a full host name (RFC-0009 shape)."""
    h = (host or "").lower().strip().rstrip(".")
    if not HOST_RE.match(h):
        raise StackRefused(f"'{host}' ist kein vollständiger Name (z. B. wiki.example.org)")
    return h


def port_holders(containers, ports=TAKE_PORTS):
    """{port: [container names]} of the containers publishing `ports` on
    the host, on any address."""
    out = {p: [] for p in ports}
    for c in containers or []:
        for _cport, binds in ((c.get("HostConfig") or {}).get("PortBindings") or {}).items():
            for b in binds or []:
                try:
                    hp = int((b or {}).get("HostPort") or 0)
                except ValueError:
                    continue
                if hp in out and _name(c) not in out[hp]:
                    out[hp].append(_name(c))
    return out


def switch_refusal(npm_names, holders, other_listeners, gateway_ports, proposals, leave=()):
    """Why the switch of ports 80/443 to the gateway may not start, or ''.

    The switch stops exactly NPM; it refuses when anything else holds a
    port (another container, a process outside Docker), when the gateway
    already holds them, and while a proposal that OAAP could take is
    neither taken nor deliberately left (`leave`: NPM ids)."""
    if not npm_names:
        return "kein Nginx Proxy Manager auf diesem Rechner gefunden"
    if set(TAKE_PORTS) <= {int(p) for p in gateway_ports if str(p).isdigit()}:
        return "das Gateway hält 80 und 443 schon"
    for p in TAKE_PORTS:
        alien = [n for n in holders.get(p) or [] if n not in npm_names]
        if alien:
            return f"Port {p} hält auch {', '.join(alien)} -- nicht Nginx Proxy Manager"
    if other_listeners:
        return ("Ports 80/443 hält ein Prozess außerhalb von Docker: "
                + ", ".join(sorted(other_listeners)))
    left = {int(x) for x in leave or ()}
    open_ = [p for p in proposals or []
             if p["state"] in ("ready", "adopt", "foreign") and p["id"] not in left]
    if open_:
        # a host OAAP cannot take answers nowhere once NPM is stopped: that
        # is said and decided, never found out afterwards
        return ("noch nicht übernommen: "
                + "; ".join(f"#{p['id']} {p['domains'][0]}" for p in open_)
                + " -- übernehmen oder bewusst zurücklassen (--leave <nr>); "
                  "was zurückbleibt, antwortet nach dem Wechsel nicht mehr")
    return ""


# ------------------------------------------------- stage 5 (RFC-0122 §9)
#
# oaap.apps.stacks §12. Mode `hook`: a command the server_admin declares
# runs in one running container of the stack before the copy (a dump);
# its standard output goes into the archive beside the definition, the
# stack keeps running. Private networks: a remote access (RFC-0044) into
# ONE network of an adopted stack, instead of a public name.

HOOK_SECONDS = 900          # s a hook may run; then it counts as failed
HOOK_CMD_MAX = 400          # characters of the declared command
_HOOK_BAD = re.compile(r"[\r\n\x00]")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


def check_hook(found_stack, service, command):
    """{"service", "command": argv} for mode `hook`, or StackRefused.

    The command is split like a shell would split it (shlex) but never
    given to a shell: whoever wants pipes writes `sh -c '...'` and sees
    that they did. The service must be one of the stack's own."""
    import shlex
    service = str(service or "").strip()
    command = str(command or "").strip()
    if not found_stack:
        raise StackRefused("Der Stack ist gerade nicht da -- der Hook braucht seine Dienste")
    if not service or not _SERVICE_RE.match(service):
        raise StackRefused("Modus hook braucht den Dienst, in dem der Befehl läuft "
                           "(--hook-service)")
    if service not in (found_stack.get("services") or {}):
        raise StackRefused(f"Dienst '{service}' gehört nicht zu diesem Stack")
    if not command:
        raise StackRefused("Modus hook braucht den Befehl (--hook), z. B. "
                           "pg_dump -U app app")
    if len(command) > HOOK_CMD_MAX or _HOOK_BAD.search(command):
        raise StackRefused(f"Befehl höchstens {HOOK_CMD_MAX} Zeichen, eine Zeile")
    try:
        argv = shlex.split(command)
    except ValueError as e:
        raise StackRefused(f"Befehl nicht lesbar: {e}")
    if not argv:
        raise StackRefused("Modus hook braucht den Befehl (--hook)")
    return {"service": service, "command": argv, "text": shlex.join(argv)}


def hook_file(service):
    """The archive's file name of a hook's output (service checked above)."""
    return f"{service}.out"


ACCESS_PREFIX = "stack."    # an access's `instance` for a guest stack; instance
                            # names carry no dot, so the two never meet


def access_key(project):
    return ACCESS_PREFIX + project


def access_project(key):
    """The project of a stack access key, '' for an instance's."""
    key = str(key or "")
    if key.startswith(ACCESS_PREFIX) and PROJECT_RE.match(key[len(ACCESS_PREFIX):]):
        return key[len(ACCESS_PREFIX):]
    return ""


def access_network(found_stack, service=""):
    """The ONE network an access reaches: the service's own network, or --
    without a service -- the stack's only network. Docker's shared
    networks never; several networks need the service to choose."""
    if not found_stack:
        raise StackRefused("Der Stack ist gerade nicht da -- der Zugang braucht sein Netz")
    svcs = found_stack.get("services") or {}
    if service:
        if service not in svcs:
            raise StackRefused(f"Dienst '{service}' gehört nicht zu diesem Stack")
        net = stack_network(found_stack, service)
        if not net:
            raise StackRefused(f"Dienst '{service}' hängt in keinem eigenen Netz")
        return net
    nets = sorted({n for s in svcs.values() for n in s.get("networks") or []
                   if n not in ("bridge", "host", "none")})
    if not nets:
        raise StackRefused("Der Stack hat kein eigenes Netz")
    if len(nets) > 1:
        raise StackRefused("Der Stack hat mehrere Netze (" + ", ".join(nets)
                           + ") -- --service wählt das des Dienstes")
    return nets[0]


def foreign_members(members, stack_containers, allowed=()):
    """Containers on a stack's network that are neither the stack's own nor
    allowed (the gateway, the connect service): a WireGuard peer reaches
    the whole network, so a foreign one there refuses the tunnel."""
    own = set(stack_containers) | set(allowed)
    return sorted(m for m in members if m and m not in own)
