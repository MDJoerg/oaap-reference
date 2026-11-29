"""A tenant's short links, RFC-0144 stage 1 (reference 0.1.410).

Without containers:
  1. the manifest: the need `shortlinks: {create: true}` and the offer
     `provides: [shortlinks]` (Manifest 0.24);
  2. the key and the door /platform/shortlinks on an asking instance's site:
     identity asks exactly this instance's scope, then the gateway speaks to
     the tenant's provider AS the platform and names the instance as source;
  3. which provider a site reaches (same tenant, still offering, never for a
     rehearsal), and that the marker follows it;
  4. the tenant's setting `oaap tenant shortlinks`: every refusal, the check
     against the contract's `about`, the record, the log, `off`.

What this file cannot check: the gateway and the Wegweiser running -- measured
on oaap-test (RFC-0144 §12). The Wegweiser's half has its own tests
(oaap-apps/apps/wegweiser/test_wegweiser.py).

Run: python3 test/test_shortlinks.py
"""
import inspect
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.join(HERE, "..", "platform")
os.environ["OAAP_DATA_DIR"] = tempfile.mkdtemp(prefix="oaap-shortlinks-")
sys.path.insert(0, PLATFORM)
import appctl as a                                             # noqa: E402

fails = 0


def ok(label, cond, detail=""):
    global fails
    if cond:
        print(f"  PASS  {label}")
    else:
        fails += 1
        print(f"  FAIL  {label} {detail}")


print("=== Manifest 0.24 ===")
ok("shortlinks_wanted nur bei create: true",
   a.shortlinks_wanted({"shortlinks": {"create": True}})
   and not a.shortlinks_wanted({"shortlinks": {"create": "yes"}})
   and not a.shortlinks_wanted({"shortlinks": True}) and not a.shortlinks_wanted({}))
ok("provides_of: nur bekannte Angebote, sortiert; Unbekanntes ueberhoert",
   a.provides_of({"provides": ["shortlinks", "teleport"]}) == ["shortlinks"]
   and a.provides_of({"provides": "shortlinks"}) == [] and a.provides_of({}) == [])
ok("die Plattform liest Manifest 0.24", a.MANIFEST_MINOR >= 24)
ok("open_of: Manifest 0.25, Pfad und Rollen",
   a.open_of({"open": [{"path": "/admin", "roles": ["admin"]}, {"path": "/manage"}]})
   == [{"path": "/admin", "roles": ["admin"]}, {"path": "/manage", "roles": []}]
   and a.open_of({}) == [])
ok("open_errors: keine Adresse, kein '..', keine fremde Rolle, keine leere Liste",
   bool(a.open_errors([{"path": "https://x.de/"}])) and bool(a.open_errors([{"path": "/a/../b"}]))
   and bool(a.open_errors([{"path": "/a", "roles": ["server_admin"]}])) and bool(a.open_errors([]))
   and bool(a.open_errors([{"path": "/a", "host": "x"}])) and not a.open_errors([{"path": "/manage"}]))
ok("open_of nimmt nichts Fehlerhaftes", a.open_of({"open": [{"path": "/../x"}]}) == [])
vsrc = inspect.getsource(a.validate_manifest)
ok("validate_manifest prueft beide Bloecke (create nur true/false, provides nur Liste von Namen)",
   "shortlinks.create: true or false" in vsrc and "shortlinks: an object with 'create' only" in vsrc
   and "provides: a list of names" in vsrc)
src_all = open(os.path.join(PLATFORM, "appctl.py"), encoding="utf-8").read()
ok("die Registry merkt sich Bedarf und Angebot bei jeder Installation",
   '"shortlinks_create": shortlinks_wanted(m)' in src_all and '"provides": provides_of(m)' in src_all
   and '"open": open_of(m)' in src_all and 'errs.extend(open_errors(m["open"]))' in src_all)

print("\n=== Schluessel und Tuer ===")
ok("Scope, Adresse, reserviert, Instanzschluessel",
   a.shortlinks_scope("shop") == "oaap.shortlinks:shop"
   and a.shortlinks_url(8123).endswith(":8123/platform/shortlinks")
   and {"OAAP_SHORTLINKS_KEY", "OAAP_SHORTLINKS_URL"} <= a.RESERVED_ENV
   and "OAAP_SHORTLINKS_KEY" in a.INSTANCE_KEY_VARS)
inst_src = src_all[src_all.index("if shortlinks_wanted(m) and not is_artefact and not rehearsal:"):][:900]
ok("Installation: Schluessel einmal, nie fuer Probe oder Artefakt, URL zum eigenen Port; ohne Bedarf weg",
   '"OAAP_SHORTLINKS_KEY" not in env' in inst_src and "shortlinks_url(port)" in inst_src
   and 'env.pop("OAAP_SHORTLINKS_KEY", None)' in inst_src)
ksrc = inspect.getsource(a._shortlinks_issue_key)
ok("der Schluessel gehoert instance:<name>, auf genau diesen Scope, Rolle user",
   "shortlinks_scope(name)" in ksrc and "f\"instance:{name}\"" in ksrc and "['user']" in ksrc)

T = "T-bec"
INSTS = {
    "bec-shop": {"tenant": T, "app_id": "shop", "version": "1.0.0", "channel": "production",
                 "container": "oaap-app-bec-shop", "svc_port": 8000, "shortlinks_create": True},
    "bec-go": {"tenant": T, "app_id": "wegweiser", "version": "0.8.0", "channel": "production",
               "container": "oaap-app-bec-go", "svc_port": 8000, "provides": ["shortlinks"]},
    "bec-old": {"tenant": T, "app_id": "wegweiser", "version": "0.7.0", "channel": "production",
                "container": "oaap-app-bec-old", "svc_port": 8000},
    "bec-shop-probe": {"tenant": T, "app_id": "shop", "version": "1.0.0", "channel": "production",
                       "container": "oaap-app-bec-shop-probe", "svc_port": 8000,
                       "shortlinks_create": True, "rehearsal": {"of": "bec-shop"}},
    "x-go": {"tenant": "T-x", "app_id": "wegweiser", "version": "0.8.0", "channel": "production",
             "container": "oaap-app-x-go", "svc_port": 8000, "provides": ["shortlinks"]},
    "bec-plain": {"tenant": T, "app_id": "site", "version": "1.0.0", "channel": "production",
                  "container": "oaap-app-bec-plain", "svc_port": 8000},
}
TENANTS = {T: {"label": "bec", "shortlinks": {"instance": "bec-go"}}, "T-x": {"label": "x"}}
a._cases_registry = lambda: INSTS
a.load_tenants = lambda: TENANTS
a.instance_tenant_ref = lambda inst: (inst or {}).get("tenant", "")

print("\n=== Welcher Dienst ===")
ok("der benannte Dienst des Mandanten", a.shortlinks_target(INSTS, "bec-shop") == "oaap-app-bec-go:8000")
ok("eine Probe erreicht keinen (ihre Links waeren echte aus einer Kopie)",
   a.shortlinks_target(INSTS, "bec-shop-probe") == "")
TENANTS[T]["shortlinks"] = {"instance": "x-go"}
ok("nie der Dienst eines anderen Mandanten, auch wenn die Einstellung ihn nennt",
   a.shortlinks_target(INSTS, "bec-shop") == "")
TENANTS[T]["shortlinks"] = {"instance": "bec-old"}
ok("nie eine Instanz, die nichts anbietet (Wegweiser 0.7)", a.shortlinks_target(INSTS, "bec-shop") == "")
TENANTS[T]["shortlinks"] = {"instance": "weg"}
ok("eine entfernte Instanz: keiner", a.shortlinks_target(INSTS, "bec-shop") == "")
TENANTS[T]["shortlinks"] = {"instance": "bec-go"}

print("\n=== Die Tuer im Gateway ===")
site = "\n".join(a._platform_site_lines([], [], "bec-shop", T, False))
blk = site[site.index("handle /platform/shortlinks/* {"):]
blk = blk[:blk.index("\n\t}") + 3]
ok("zwei Matcher: die Tuer und alles darunter",
   "\thandle /platform/shortlinks {" in site and "\thandle /platform/shortlinks/* {" in site)
ok("identity fragt genau den Scope dieser Instanz, ohne Rollen",
   f"uri /verify?roles=&tenant={T}&instance=oaap.shortlinks:bec-shop" in blk, blk)
ok("dann der Vertrag beim Dienst: /api/v1{uri}, direkt an seinen Container",
   "uri strip_prefix /platform/shortlinks" in blk and "rewrite * /api/v1{uri}" in blk
   and "reverse_proxy oaap-app-bec-go:8000 {" in blk)
ok("als Plattform, nie als die App: Name, Id, nur Rolle user",
   "header_up X-OAAP-User platform:shortlinks" in blk and "header_up X-OAAP-User-Id platform:shortlinks" in blk
   and "header_up X-OAAP-Roles user" in blk)
ok("die uebrigen Identitaets-Kopfzeilen der App gehen nicht mit (Zusicherung, E-Mail, IdP)",
   all(f"header_up -{h}" in blk for h in ("X-OAAP-User-Assertion", "X-OAAP-Email", "X-OAAP-User-Idp")))
ok("die Instanz als Quelle: der Besitzer jedes Links, den sie anlegt",
   "header_up X-OAAP-Source-Instance bec-shop" in blk and f"header_up X-OAAP-Source-Tenant {T}" in blk)
ok("alles in `route`, damit die Reihenfolge haelt", '\t\troute {' in blk)
ok("eine Site streicht von Clients gesendete Quell-Kopfzeilen (Ebene der Site)",
   "\trequest_header -X-OAAP-Source-Instance" in site)
TENANTS[T]["shortlinks"] = {}
none = "\n".join(a._platform_site_lines([], [], "bec-shop", T, False))
nb = none[none.index("handle /platform/shortlinks/* {"):]
ok("ohne Dienst: dieselbe Pruefung, dann 404 -- kein Weg irgendwohin",
   "instance=oaap.shortlinks:bec-shop" in nb and "respond 404" in nb[:nb.index("\n\t}")]
   and "reverse_proxy" not in nb[:nb.index("\n\t}")])
TENANTS[T]["shortlinks"] = {"instance": "bec-go"}
plain = "\n".join(a._platform_site_lines([], [], "bec-plain", T, False))
ok("eine App ohne Bedarf hat keine Tuer", "/platform/shortlinks" not in plain)
probe = "\n".join(a._platform_site_lines([], [], "bec-shop-probe", T, False))
ok("eine Probe hat keine Tuer", "/platform/shortlinks" not in probe)

print("\n=== Der Marker folgt dem Dienst ===")
m1 = a.cases_marker(INSTS, "bec-shop")
TENANTS[T]["shortlinks"] = {"instance": "weg"}
m2 = a.cases_marker(INSTS, "bec-shop")
TENANTS[T]["shortlinks"] = {"instance": "bec-go"}
ok("sl:<Ziel> im Marker; ein anderer Dienst macht die Site veraltet",
   " sl:oaap-app-bec-go:8000" in m1 and " sl:-" in m2 and m1 != m2)
ok("... nur bei Instanzen mit Bedarf (sonst schreibt keine Einstellung alle Sites neu)",
   " sl:" not in a.cases_marker(INSTS, "bec-plain"))

print("\n=== oaap tenant shortlinks ===")
REG = {"instances": {
    "bec-go": dict(INSTS["bec-go"]), "bec-old": dict(INSTS["bec-old"]),
    "x-go": dict(INSTS["x-go"]),
    "bec-go-test": dict(INSTS["bec-go"], channel="test", container="oaap-app-bec-go-test"),
}}
saved, logs, resites = [], [], []
a.load_registry = lambda *x, **k: REG
a.resolve_tenant_arg = lambda label: {"bec": T, "x": "T-x"}.get(label, label)
a.instance_key = lambda tid, local: {"T-bec": "bec-", "T-x": "x-"}[tid] + local
a.save_tenants = lambda t: saved.append({k: dict(v) for k, v in t.items()})
a.audit_tenant = lambda action, tid, subject="", result="ok", **k: logs.append((action, tid, subject, result))
a._shortlinks_resite = lambda: resites.append(1)
ABOUT = {"contract": "oaap.work.shortlinks", "app": "wegweiser", "version": "0.8.0", "area": "k",
         "hosts": ["https://go.example.org"]}
asked = []


def ask_good(inst, path):
    asked.append((inst["container"], path))
    return 200, ABOUT


TENANTS[T] = {"label": "bec"}
okk, msg = a.tenant_shortlinks_apply("bec", "x-go", ask=ask_good)
ok("ein anderer Mandant: abgelehnt", not okk and "another tenant" in msg and not saved, msg)
okk, msg = a.tenant_shortlinks_apply("bec", "go-test", ask=ask_good)
ok("eine Test-Instanz: abgelehnt", not okk and "not a production instance" in msg, msg)
okk, msg = a.tenant_shortlinks_apply("bec", "old", ask=ask_good)
ok("ohne provides: abgelehnt, mit dem Grund", not okk and "provides: [shortlinks]" in msg, msg)
okk, msg = a.tenant_shortlinks_apply("bec", "nix", ask=ask_good)
ok("unbekannt: abgelehnt", not okk and "no instance" in msg, msg)
okk, msg = a.tenant_shortlinks_apply("bec", "go", ask=lambda i, p: (200, {"contract": "etwas"}))
ok("antwortet about nicht mit dem Vertrag: abgelehnt, im Log als failed",
   not okk and "does not answer the contract" in msg and logs[-1][3] == "failed" and not saved, msg)
okk, msg = a.tenant_shortlinks_apply("bec", "go", ask=lambda i, p: (None, None))
ok("antwortet gar nicht: abgelehnt", not okk and "no answer" in msg, msg)
ok("bis hier nichts gespeichert und keine Site neu geschrieben", not saved and not resites)
okk, msg = a.tenant_shortlinks_apply("bec", "go", who="joerg", ask=ask_good)
rec = (saved[-1].get(T) or {}).get("shortlinks") if saved else None
ok("gilt: Instanz, seit, von; about am Container des Dienstes gefragt",
   okk and rec and rec["instance"] == "bec-go" and rec["by"] == "joerg" and rec["since"]
   and asked[-1] == ("oaap-app-bec-go", "about"), (msg, rec))
ok("... im Log tenant.shortlinks, die Sites folgen, der Satz nennt Area und Adresse",
   logs[-1][:4] == ("tenant.shortlinks", T, "bec-go", "ok") and resites
   and "area 'k'" in msg and "https://go.example.org" in msg, msg)
TENANTS[T] = saved[-1][T]
okk, msg = a.tenant_shortlinks_apply("bec", "off")
ok("off: Einstellung weg, Log, Sites folgen", okk and "shortlinks" not in saved[-1][T]
   and logs[-1][:3] == ("tenant.shortlinks", T, "off") and len(resites) == 2, msg)
csrc = inspect.getsource(a._tenant_shortlinks_cli)
ok("die Kommandozeile: show fuer alle, setzen nur als root", "geteuid() != 0" in csrc and 'want == "show"' in csrc)
ok("die Kommandozeile kennt das Verb", '"shortlinks"])' in src_all and 'args.action == "shortlinks"' in src_all)
asrc = inspect.getsource(a.shortlinks_ask)
ok("about fragt als Plattform, durch das Gateway, mit Frist",
   "X-OAAP-User: {SHORTLINKS_PRINCIPAL}" in asrc and "GATEWAY_CONTAINER" in asrc and '"-T"' in asrc)

print()
print("all shortlinks checks passed" if not fails else f"{fails} check(s) FAILED")
sys.exit(1 if fails else 0)
