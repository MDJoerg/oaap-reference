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
                                   "socket": socket, "open": opened}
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
