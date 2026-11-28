"""OAAP web portal (oaap.core.portal, skeleton).

Serves the first-run wizard (/setup, protected by the one-time setup
token, validated by the identity service), the role-and-group-filtered
launchpad, user management (server_admin only, list report + object
page floorplans), app-instance visibility (RFC-0007) and configuration
(both server_admin only) and the platform health page
(server_admin/support).
Authentication is entirely the gateway's job: the portal trusts the
X-OAAP-User / X-OAAP-Roles headers set after forward auth.

Look & feel follows oaap-design/docs/design-guidelines.md v0.1 —
blue palette, hexagon mark, German UI, floorplans, no external
resources.
"""

import json
import os
import re
import sys
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote
from urllib.parse import parse_qsl as _parse_qsl, urlencode as _urlencode

import requests
from flask import (Flask, g, make_response, redirect, render_template_string,
                   has_request_context, request, send_file)
from markupsafe import Markup

import build_view
import recipe_view
import cohort_view
import disk_view
import fleet_view
import fleet_links
# place.py sits BESIDE this file in the image (the build context is
# services/, see docker-compose.yml) and one level up in the
# repository, where a test runs app.py straight from the tree. Both
# are true at once only if we say so.
_SIBLING = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.isfile(os.path.join(_SIBLING, "place.py")):
    sys.path.insert(0, _SIBLING)
import place  # noqa: E402
import idp  # noqa: E402
import user_filter  # noqa: E402
import relay_view
import twin_view
import metrics_view
import nav_view
import gates_view
import coupling  # noqa: E402  (RFC-0136, beside app.py in the image)
import qr  # noqa: E402  (RFC-0136 F6: the browser link as a QR code)
import base64
from werkzeug.security import generate_password_hash
import tenant_health_view as thv
import traffic  # noqa: E402  (the hour per host, for the tenant health page)
import instance_metrics  # noqa: E402  (RFC-0108: the history per instance)
import site_stats  # noqa: E402  (I-81: page statistics per instance)
import site_check  # noqa: E402  (RFC-0141: the weekly site check)
import bindings  # noqa: E402  (RFC-0143: people bound to an instance, shared with the host)
# The host's care state (oaap.core.updates 2.6): kernel, auto-updates,
# gateway listeners -- measured on the machine, read here. The module
# renders the same facts for the CLI, so the two can never disagree.
import host_care  # noqa: E402
# RFC-0080: the catalogue of message types, the same module the host routes with.
import notify  # noqa: E402
import connect_fresh  # noqa: E402  (0.1.286: a state.json left behind is no state)
import report  # noqa: E402  (RFC-0083: the weekly report's renderer)

IDENTITY = "http://identity:8000"
TWIN = "http://twin:8000"
GATEWAY = "http://gateway:80"
# Internal health-probe listener on the gateway (RFC-0016): the portal
# cannot reach isolated app containers directly, so it asks the gateway
# — the only core service on every app network — to probe them. Only
# reachable container-to-container on the platform network.
GATEWAY_HEALTH = "http://gateway:8099"

# Every call to identity's /internal/* API carries this key (RFC-0015
# addendum A4). Reaching identity over the container network is no longer
# proof of anything — every app instance sits on that same network — so
# the portal now proves it is the portal. The key is only in the env of
# these two containers; app instances get their own env file and never
# see it. Identity refuses /internal/* without it.
INTERNAL = requests.Session()
INTERNAL.headers[
    "X-OAAP-Internal-Key"] = os.environ.get("INTERNAL_API_KEY", "")

# Same key, a third holder (RFC-0031 Bauplan Schritt 5, the twin
# browser): 'twin' also refuses '/internal/*' without it. Person
# headers are per-request (they name THIS caller, not a fixed
# identity), so they are passed at call time, not set on the session.
TWIN_INTERNAL = requests.Session()
TWIN_INTERNAL.headers["X-OAAP-Internal-Key"] = os.environ.get("INTERNAL_API_KEY", "")


def _twin_call(method, path, **kw):
    """One call to the twin service's person-facing API, on behalf of
    THIS request's already-verified caller (RFC-0031 §6: "the twin
    browser uses the same API with a person's session instead of an
    instance credential") — twin never sees the browser directly, the
    portal relays who is asking, exactly as it already does calling
    identity's own '/internal/*' (this file's own top comment)."""
    headers = kw.pop("headers", {})
    headers["X-OAAP-Person-User"] = caller_name()
    headers["X-OAAP-Person-Tenant"] = caller_scope()[1]
    headers["X-OAAP-Person-Roles"] = ",".join(caller_roles())
    return TWIN_INTERNAL.request(method, f"{TWIN}{path}", headers=headers,
                                 timeout=kw.pop("timeout", 8), **kw)


def _relay_report():
    """The outbox relay's progress per tenant (twin '/internal/twin/outbox',
    oaap.data.twin 0.3), or None when the twin does not answer. No person
    headers: a node-wide count for the health page, not a tenant's read."""
    try:
        r = TWIN_INTERNAL.get(f"{TWIN}/internal/twin/outbox", timeout=4)
        return r.json() if r.status_code == 200 else None
    except (requests.RequestException, ValueError):
        return None


VERSION = os.environ.get("OAAP_VERSION", "unknown")
REGISTRY = "/apps-registry/registry.json"

ALL_ROLES = ("server_admin", "tenant_admin", "support", "admin", "keyuser",
             "user", "guest", "partner")
# Roles whose authority reaches past a tenant: server_admin administers
# the node, and support sees the health page — which lists every
# instance on the machine. A tenant_admin may hand out neither, or the
# boundary has a second door (oaap.core.tenant 2.3 rule 1). Kept in
# step with the same list in identity, which does the refusing.
#
# RFC-0039: `partner` stood here until the node-wide read moved to
# `support`. It is now app-facing only, and therefore appears in the
# list a tenant_admin may hand out.
NODE_WIDE_ROLES = ("server_admin", "support")
CHANNEL_LABELS = {"test": "Test", "production": "Produktiv"}

# Hexagon mark per design guidelines (assets/logo.svg, white for the
# dark header) — inline, because OAAP UIs load nothing from outside.
LOGO_SVG = Markup(
    '<svg viewBox="0 0 100 100" width="34" height="34" aria-hidden="true">'
    # currentColor, not white: a tenant theme may give this header a pale
    # background, and then its text -- and this mark with it -- flips to
    # dark (RFC-0042 T3, services/place.readable_on).
    '<polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill="none" '
    'stroke="currentColor" stroke-width="6" stroke-linejoin="round"/>'
    '<polygon points="50,28 69,39 69,61 50,72 31,61 31,39" fill="currentColor"/></svg>'
)
FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E"
    "%3Cpolygon points='50,4 90,27 90,73 50,96 10,73 10,27' fill='%232563eb'/%3E%3C/svg%3E"
)

STYLE = """
<style>
  :root{
    --oaap-blue-950:#172554; --oaap-blue-900:#1e3a8a; --oaap-blue-700:#1d4ed8;
    --oaap-blue-600:#2563eb; --oaap-blue-100:#dbeafe;
    --oaap-bg:#f4f6fa; --oaap-surface:#fff; --oaap-text:#1f2937;
    --oaap-muted:#6b7280; --oaap-border:#e5e7eb;
    /* RFC-0042 T3: the four values a tenant theme redefines, and the
       three the platform DERIVES from them so that a chosen colour
       cannot make text vanish into its own background. A club picks
       the hue; keeping the page readable stays our job. Unthemed,
       these are exactly the values the page always had. */
    --oaap-header-text:#ffffff; --oaap-accent-text:#ffffff;
    --oaap-ink:#1e3a8a;
    --ok:#15803d; --err:#b91c1c; --warn:#b45309;
  }
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
       margin:0;background:var(--oaap-bg);color:var(--oaap-text)}
  /* Layout (design guidelines §5): the header carries only the mark and
     the user menu and stays fixed; administration lives in the side bar
     on the left; the work area gets the width. --hdr-h is what every
     other sticky bar (jump marks, tabs) has to stay below. */
  :root{--hdr-h:3.6rem}
  header.oaap{background:linear-gradient(135deg,var(--oaap-blue-900),var(--oaap-blue-950));
       color:var(--oaap-header-text);display:flex;align-items:center;gap:1rem;
       padding:0 1.2rem;min-height:var(--hdr-h);position:sticky;top:0;z-index:20}
  .brand{display:flex;align-items:center;gap:.6rem;text-decoration:none;
       color:var(--oaap-header-text)}
  .brand img{height:34px;width:auto;max-width:10rem;border-radius:.25rem;
       background:rgba(255,255,255,.9);padding:.15rem}
  .brand b{font-size:1.15rem;letter-spacing:.08em}
  .brand small{display:block;font-size:.62rem;opacity:.75;letter-spacing:.02em}
  /* User menu: a <details>, so it opens without JavaScript. The grey
     veil, not white: a theme with a pale primary makes the header light,
     and a white veil on a white header is invisible. */
  .usermenu{margin-left:auto;position:relative;font-size:.9rem}
  /* The node's name in the federation (RFC-0082), for the operator: which
     node am I on? Right-aligned, left of the user menu. */
  .nodename{margin-left:auto;font-size:.85rem;opacity:.85;letter-spacing:.03em;
       white-space:nowrap}
  .nodename + .usermenu{margin-left:.6rem}
  .tenantmenu + .usermenu{margin-left:.6rem}
  .tenantmenu .menu{max-height:70vh;overflow-y:auto}
  .usermenu summary{list-style:none;cursor:pointer;display:flex;align-items:center;
       gap:.5rem;min-height:44px;padding:0 .9rem;border-radius:.4rem;
       background:rgba(127,127,127,.22);border:1px solid rgba(127,127,127,.45)}
  .usermenu summary::-webkit-details-marker{display:none}
  .usermenu summary:hover{background:rgba(127,127,127,.38)}
  .usermenu .menu{position:absolute;right:0;top:calc(100% + .4rem);min-width:15rem;
       background:var(--oaap-surface);color:var(--oaap-text);
       border:1px solid var(--oaap-border);border-radius:.5rem;
       box-shadow:0 6px 20px rgba(23,37,84,.18);padding:.3rem 0;z-index:30}
  .usermenu .rolesline{padding:.6rem 1rem;font-size:.8rem;color:var(--oaap-muted);
       border-bottom:1px solid var(--oaap-border);word-break:break-word}
  .usermenu .menu a,.usermenu .menu button{display:flex;align-items:center;width:100%;
       min-height:44px;padding:0 1rem;margin:0;color:var(--oaap-text);
       text-decoration:none;background:none;border:0;border-radius:0;
       font-size:.95rem;text-align:left}
  .usermenu .menu a:hover,.usermenu .menu button:hover{background:var(--oaap-bg)}
  .usermenu form{margin:0;border-top:1px solid var(--oaap-border)}
  /* Side bar toggle for narrow screens: a checkbox and its label, so it
     works without JavaScript. Hidden on wide screens. */
  .navtoggle{position:absolute;opacity:0;width:1px;height:1px}
  .navbtn{display:none}
  .shell{display:flex;align-items:flex-start}
  /* The side bar scrolls on its own; 100dvh, not 100vh, so a phone's
     address bar does not hide the last entries. The script below sets
     --hdr-h from the header's real height (a long tenant title wraps). */
  nav.side{flex:none;width:15rem;position:sticky;top:var(--hdr-h);
       height:calc(100vh - var(--hdr-h));height:calc(100dvh - var(--hdr-h));
       display:flex;flex-direction:column;
       background:var(--oaap-surface);border-right:1px solid var(--oaap-border)}
  nav.side .links{flex:1;min-height:0;overflow-y:auto;overscroll-behavior:contain;
       padding:.8rem 0 1rem}
  nav.side .navfoot{flex:none;padding:.6rem 1.2rem;font-size:.75rem;
       color:var(--oaap-muted);border-top:1px solid var(--oaap-border)}
  /* Groups fold (a <details>, works without JavaScript); the group of the
     active page is always open, the others remember their state. */
  nav.side summary{font-size:.7rem;font-weight:600;text-transform:uppercase;
       letter-spacing:.06em;color:var(--oaap-muted);margin:.9rem 0 .2rem;
       padding:.3rem 1.2rem;cursor:pointer;list-style:none;display:flex;
       align-items:center;gap:.4rem;user-select:none}
  nav.side summary::-webkit-details-marker{display:none}
  nav.side summary::before{content:"▸";font-size:.8rem;transition:transform .15s}
  nav.side details[open]>summary::before{transform:rotate(90deg)}
  nav.side summary:hover{color:var(--oaap-text)}
  nav.side details:first-child>summary{margin-top:.1rem}
  nav.side a{display:flex;align-items:center;min-height:44px;padding:0 1.2rem;
       color:var(--oaap-text);text-decoration:none;border-left:3px solid transparent}
  nav.side a:hover{background:var(--oaap-bg)}
  nav.side a.active{background:var(--oaap-blue-100);color:var(--oaap-ink);
       border-left-color:var(--oaap-blue-600);font-weight:600}
  .work{flex:1;min-width:0}
  main{max-width:80rem;margin:1.6rem auto;padding:0 1.6rem}
  /* Wider work area for tables -- running text stays readable. */
  .card > p,.card > ul,.objhead .sub{max-width:75ch}
  /* Jump marks (guidelines 6.2.3): one sticky bar per page. */
  nav.jumps{position:sticky;top:var(--hdr-h);z-index:5;background:var(--oaap-bg);
       /* offsetLeft of the marks is measured from here */
       display:flex;gap:.2rem;overflow-x:auto;margin:0 0 1.2rem;
       border-bottom:1px solid var(--oaap-border)}
  nav.jumps a{flex:none;display:flex;align-items:center;min-height:44px;padding:0 .9rem;
       color:var(--oaap-muted);text-decoration:none;white-space:nowrap;
       border-bottom:3px solid transparent}
  nav.jumps a:hover{color:var(--oaap-text);background:rgba(37,99,235,.06)}
  nav.jumps a.active{color:var(--oaap-blue-700);font-weight:600;
       border-bottom-color:var(--oaap-blue-600)}
  /* Wide screens: the marks wrap onto a second row instead of a scroll
     bar nobody sees the end of (health page, 12 sections). A phone keeps
     the one swipeable row -- two sticky rows would eat its screen. */
  @media (min-width:900px){
    nav.jumps{flex-wrap:wrap;overflow-x:visible;row-gap:0}
    nav.jumps a{padding:0 .7rem;min-height:40px}
  }
  h2[id^="abschnitt-"]{scroll-margin-top:calc(var(--hdr-h) + 4rem)}
  h1{font-size:1.35rem;margin:.2rem 0 1rem}
  h2{font-size:1.02rem;margin:0 0 .8rem}
  .pagehead{display:flex;align-items:center;justify-content:space-between;gap:1rem;
       flex-wrap:wrap;margin-bottom:1rem}
  .pagehead h1{margin:0}
  .back{display:inline-block;margin-bottom:.8rem;color:var(--oaap-blue-600);text-decoration:none}
  .back:hover{text-decoration:underline}
  .card{background:var(--oaap-surface);border:1px solid var(--oaap-border);
       border-radius:.6rem;padding:1.4rem;box-shadow:0 1px 3px rgba(23,37,84,.06);
       margin-bottom:1.6rem}
  /* Sections set apart (guidelines 6.2): the heading of a card is its
     title bar, ruled off from the content. */
  .card > h2:first-child{padding-bottom:.6rem;margin-bottom:1rem;
       border-bottom:1px solid var(--oaap-border);color:var(--oaap-ink)}
  /* a card that is asking for a decision, not merely reporting */
  .card.warn{border-color:var(--warn);border-left-width:4px}
  /* Objektkopf + Reiter (design guidelines 6.2.1/6.2.2): a page with a
     dozen cards is a scroll hunt. The head answers "what is this?", the
     tabs group the rest. Tabs are LINKS and the server picks the active
     one — no JavaScript, and every section stays in the document so a
     missing stylesheet makes the page long, not broken. */
  .objhead{background:var(--oaap-surface);border:1px solid var(--oaap-border);
       border-radius:.6rem;padding:1.1rem 1.4rem;margin-bottom:1rem;
       box-shadow:0 1px 3px rgba(23,37,84,.06)}
  .objhead .titleline{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
  .objhead h1{margin:0}
  .objhead .sub{color:var(--oaap-muted);font-size:.9rem;margin:.35rem 0 0}
  .facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));
       gap:.7rem 1.4rem;margin-top:1rem;border-top:1px solid var(--oaap-border);
       padding-top:.9rem}
  .facts .k{display:block;font-size:.72rem;text-transform:uppercase;
       letter-spacing:.04em;color:var(--oaap-muted)}
  .facts .v{display:block;font-size:.95rem;word-break:break-word}
  .tabs{display:flex;gap:.2rem;flex-wrap:wrap;margin-bottom:1.2rem;
       border-bottom:1px solid var(--oaap-border);position:sticky;top:var(--hdr-h);
       background:var(--oaap-bg);z-index:5}
  .tabs a{display:flex;align-items:center;padding:.7rem 1rem;min-height:44px;
       text-decoration:none;color:var(--oaap-muted);
       border-bottom:3px solid transparent}
  .tabs a:hover{color:var(--oaap-text);background:rgba(37,99,235,.06)}
  .tabs a.active{color:var(--oaap-blue-700);font-weight:600;
       border-bottom-color:var(--oaap-blue-600)}
  .tabs a.danger.active{color:var(--err);border-bottom-color:var(--err)}
  .panel{display:none}
  .panel.active{display:block}
  h2.section{font-size:.95rem;font-weight:600;color:var(--oaap-muted);
       margin:1.6rem 0 .3rem;text-transform:uppercase;letter-spacing:.04em}
  .tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(15rem,1fr));gap:1rem;margin:1rem 0}
  .tile{display:block;background:var(--oaap-surface);border:1px solid var(--oaap-border);
       border-radius:.6rem;padding:1rem 1.1rem;text-decoration:none;color:inherit;
       box-shadow:0 1px 3px rgba(23,37,84,.06);min-height:44px}
  .tile:hover{border-color:var(--oaap-blue-600);box-shadow:0 2px 8px rgba(37,99,235,.18)}
  .tile .top{display:flex;align-items:center;gap:.55rem}
  .tile h3{margin:0;font-size:1.02rem;flex:1}
  .tile p{color:var(--oaap-muted);font-size:.9rem;margin:.5rem 0}
  .tile .meta{color:var(--oaap-muted);font-size:.8rem}
  .apptile{position:relative;display:flex;flex-direction:column;min-height:9.5rem}
  .apptile .tilecover{position:absolute;inset:0;border-radius:inherit;z-index:1}
  .apptile .tilecover:focus-visible{outline:2px solid var(--oaap-blue-600);outline-offset:2px}
  .apptile p.desc{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:3;
       line-clamp:3;overflow:hidden;margin-bottom:.2rem}
  .apptile.open p.desc{display:block;-webkit-line-clamp:unset;line-clamp:none}
  .apptile .more{position:relative;z-index:2;align-self:flex-start;background:none;border:0;
       padding:0;margin:0 0 .4rem;color:var(--oaap-blue-600);font-size:.8rem;cursor:pointer;
       min-height:0;box-shadow:none}
  .apptile .meta{margin-top:auto}
  table.thv tr.active td{background:var(--oaap-bg)}
  svg.spark{display:block;margin-top:.15rem}
  .apptile:has(.tilecover:hover){border-color:var(--oaap-blue-600);box-shadow:0 2px 8px rgba(37,99,235,.18)}
  .hexdot{flex:none}
  .badge{font-size:.72rem;padding:.15rem .55rem;border-radius:1rem;
       background:var(--oaap-blue-100);color:var(--oaap-ink);white-space:nowrap}
  .badge.test{background:#fef3c7;color:#92400e}
  .badge.off{background:#f3f4f6;color:#6b7280}
  .badge.todo{background:#fee2e2;color:#991b1b}
  .dot{display:inline-block;width:.65rem;height:.65rem;border-radius:50%;margin-right:.45rem}
  ul.care{list-style:none;padding:0;margin:.4rem 0} ul.care li{margin:.3rem 0}
  .dot.ok{background:var(--ok)} .dot.err{background:var(--err)}
  .dot.warn{background:var(--warn)} .dot.unknown{background:#9ca3af}
  a.btn{display:inline-block;padding:.6rem 1.3rem;border-radius:.4rem;
       background:var(--oaap-blue-600);color:var(--oaap-accent-text);
       text-decoration:none;min-height:44px}
  a.btn:hover{background:var(--oaap-blue-700)}
  input,select{width:100%;padding:.55rem;margin:.25rem 0 1rem;
       border:1px solid var(--oaap-border);border-radius:.4rem;font-size:.95rem}
  button{padding:.6rem 1.3rem;border:0;border-radius:.4rem;background:var(--oaap-blue-600);
       color:var(--oaap-accent-text);font-size:.95rem;cursor:pointer;min-height:44px}
  button:hover{background:var(--oaap-blue-700)}
  .err{color:var(--err)}.ok{color:var(--ok)}.muted{color:var(--oaap-muted);font-size:.9rem}
  table{width:100%;border-collapse:collapse}
  th,td{text-align:left;padding:.6rem .5rem;border-bottom:1px solid var(--oaap-border);vertical-align:middle}
  th{font-size:.82rem;text-transform:uppercase;letter-spacing:.04em;color:var(--oaap-muted)}
  tr.rowlink:hover td{background:#f8fafc}
  td a.rowaction{color:var(--oaap-blue-600);text-decoration:none;white-space:nowrap}
  td a.rowaction:hover{text-decoration:underline}
  .roles label{display:inline-block;margin-right:.8rem;font-size:.95rem;white-space:nowrap}
  .roles input,.checkline input{width:auto;margin:0 .3rem 0 0}
  .checkline{display:block;margin:.3rem 0 1rem}
  /* I-45: a checkbox beside its text and a colour field that shows its
     colour -- on every page, not only where a page brought its own rule
     (the cohort page did; the build pages did not, so the global
     "inputs are 100% wide" stretched both). */
  .seatopt{display:flex;align-items:flex-start;gap:.5rem;cursor:pointer;margin:.25rem 0}
  .seatopt input{width:auto;margin:.2rem 0 0;flex:none}
  input[type=checkbox],input[type=radio]{width:auto}
  input[type=color]{width:4.5rem;height:2.6rem;padding:.15rem;cursor:pointer;
       display:block}
  /* Diagnose (RFC-0038 D2): Log-Zeilen. Umbruch statt Abschneiden -- eine
     abgeschnittene Fehlermeldung ist die falsche Haelfte -- und eine feste
     Hoehe, damit 200 Zeilen die Seite nicht unlesbar machen. */
  .logbox{background:#0b1220;color:#e5e7eb;padding:.7rem .8rem;border-radius:.4rem;
       font-size:.8rem;line-height:1.45;max-height:26rem;overflow:auto;
       white-space:pre-wrap;word-break:break-word;margin:.3rem 0 1rem}
  table.mini th,table.mini td{padding:.35rem .5rem;font-size:.9rem;vertical-align:top}
  /* Konfiguration (portal 2.4, 0.3.15): ein umrandeter Block je Wert, damit
     Name, Erklaerung und Feld sichtbar zusammengehoeren */
  .cfgfield{border:1px solid var(--oaap-border);border-radius:.5rem;
       padding:.8rem 1rem;margin:0 0 .9rem}
  .cfgfield label{display:block;font-weight:600}
  .cfgfield:target{outline:3px solid var(--oaap-accent,#2563eb);outline-offset:2px}
  .cfgfield.cfgchanged{border-left:4px solid var(--oaap-accent,#2563eb)}
  .cfgtools{display:flex;flex-wrap:wrap;gap:.6rem 1.5rem;align-items:flex-end}
  .cfgtools form{margin:0}
  .cfgfield .hint{margin:.1rem 0 .45rem;font-size:.82rem}
  .cfgfield input,.cfgfield textarea{margin:0;box-sizing:border-box}
  .cfgfield p.gen{margin:.6rem 0 0}
  .cfgsave{border-top:1px solid var(--oaap-border);margin-top:1.2rem;padding-top:1rem}
  .cfgsave p{margin:0 0 .8rem}
  .cfgdefault{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
  footer.oaap{max-width:80rem;margin:2rem auto 1.2rem;padding:0 1.6rem;
       color:var(--oaap-muted);font-size:.8rem;display:flex;gap:.5rem;align-items:center}
  /* Narrow screens (tablet portrait, phone): the header scrolls away,
     so the sticky bars sit at the top; the side bar folds behind the
     menu button and opens above the content. */
  @media (max-width:900px){
    :root{--hdr-h:0px}
    header.oaap{position:static;padding:.4rem 1rem;min-height:3.4rem}
    .navbtn{display:flex;align-items:center;gap:.4rem;min-height:44px;padding:0 .8rem;
         border-radius:.4rem;cursor:pointer;border:1px solid rgba(127,127,127,.45)}
    .navtoggle:focus-visible + header .navbtn{outline:2px solid currentColor}
    .shell{display:block}
    nav.side{display:none;position:static;width:auto;height:auto;
         border-right:0;border-bottom:1px solid var(--oaap-border)}
    .navtoggle:checked ~ .shell nav.side{display:block}
    main,footer.oaap{padding:0 1rem}
  }
  @media (max-width:640px){
    .brand small,.usermenu .who{display:none}
  }
</style>
"""

LAYOUT = STYLE + """
<!doctype html><html lang="de"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href=\"""" + FAVICON + """\">
<title>{{ title }} | {% if node_name %}{{ node_name }} | {% endif %}{{ place.title if at_place else "OAAP" }}</title>
{{ theme_style }}
{% if show_side %}<input type="checkbox" id="navtoggle" class="navtoggle" aria-label="Menü ein- und ausblenden">{% endif %}
<header class="oaap">
  {% if show_side %}<label for="navtoggle" class="navbtn" title="Menü">&#9776; Menü</label>{% endif %}
  {# RFC-0042 T3, rule two. The face a tenant chose is the TITLE and the
     picture; the anchor beside it is the ADDRESS, which is built from
     the label and can therefore not be chosen freely -- a label is
     unique on this node and public by construction. So a theme can look
     like anything and still cannot claim to be somebody else, and the
     word OAAP never leaves the header. #}
  <a class="brand" href="/">
    {% if show_face and place.logo_url %}<img src="{{ place.logo_url }}" alt="">
    {% else %}{{ logo }}{% endif %}
    {% if at_place %}
    <span><b>{{ place.title }}</b><small>{{ place.address }} ·
      {{ "Betreibersicht" if not show_face else "OAAP" }}</small></span>
    {% else %}
    <span><b>OAAP</b><small>Open Application &amp; Automation Platform</small></span>
    {% endif %}
  </a>
  {% if node_name %}<span class="nodename" title="Name im Verbund">{{ node_name }}</span>{% endif %}
  {# Jörg 20.11.: der server_admin wechselt den Mandanten über die Kopfzeile und
     kommt von dort auch auf die Adresse des Knotens zurück. Nur Verweise auf
     Adressen, die es ohnehin gibt -- jede Seite dort prüft selbst. #}
  {% if tenant_switch %}
  <details class="usermenu tenantmenu">
    <summary title="Mandant wechseln"><span class="who">{{ tenant_switch.current }}</span>
      <span aria-hidden="true">&#9662;</span></summary>
    <div class="menu">
      <div class="rolesline">Wechseln zu</div>
      {% for t in tenant_switch.targets %}
      <a href="{{ t.url }}"{% if t.here %} aria-current="page"{% endif %}>
        {% if t.here %}&#10003;&nbsp;{% endif %}{{ t.title }}{% if t.label %}
        <span class="muted">&nbsp;{{ t.label }}</span>{% endif %}</a>
      {% endfor %}
    </div>
  </details>
  {% endif %}
  <details class="usermenu">
    <summary><span class="who">{{ user }}</span> <span aria-hidden="true">&#9662;</span></summary>
    <div class="menu">
      <div class="rolesline">{{ user }}<br>{{ roles }}</div>
      <a href="/auth/profile" title="Anzeigenamen ändern">Profil</a>
      <a href="/auth/password" title="Passwort ändern">Passwort</a>
      <form method="post" action="/auth/logout"><button>Abmelden</button></form>
    </div>
  </details>
</header>
<div class="shell">
  {% if show_side %}
  <nav class="side" aria-label="Verwaltung">
    <div class="links">
    {% for g in nav_groups %}
    <details open data-group="{{ g.title }}"{% if g.links|selectattr('active')|list %} data-active="1"{% endif %}>
    <summary>{{ g.title }}</summary>
    {% for l in g.links %}<a href="{{ l.href }}" class="{{ 'active' if l.active }}">{{ l.label }}</a>
    {% endfor %}</details>{% endfor %}
    </div>
    <div class="navfoot">OAAP-Plattform {{ version }}</div>
  </nav>
  <script>
  (function(){var h=document.querySelector('header.oaap');
    function fit(){if(innerWidth>900)document.documentElement.style.setProperty('--hdr-h',h.offsetHeight+'px');
      else document.documentElement.style.removeProperty('--hdr-h');}
    fit();addEventListener('resize',fit);
    var K='oaap.nav.folded',f=[];try{f=JSON.parse(localStorage.getItem(K)||'[]')}catch(e){}
    document.querySelectorAll('nav.side details').forEach(function(d){
      if(!d.dataset.active&&f.indexOf(d.dataset.group)>=0)d.open=false;
      d.addEventListener('toggle',function(){
        var i=f.indexOf(d.dataset.group);
        if(d.open&&i>=0)f.splice(i,1);else if(!d.open&&i<0)f.push(d.dataset.group);
        try{localStorage.setItem(K,JSON.stringify(f))}catch(e){}});});})();
  </script>
  {% endif %}
  <div class="work">
    <main>{{ body }}</main>
    <footer class="oaap">
      <svg viewBox="0 0 100 100" width="14" height="14" aria-hidden="true">
        <polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill="#2563eb"/></svg>
      OAAP-Plattform {{ version }}
    </footer>
  </div>
</div>
{% if jumps %}
{# The marks work as plain anchors; this only lights the one whose
   section is on screen. Without it the page loses nothing. #}
<script>
(function(){
  var bar=document.querySelector('nav.jumps');
  if(!bar||!('IntersectionObserver' in window))return;
  var links={};
  bar.querySelectorAll('a').forEach(function(a){links[a.getAttribute('href').slice(1)]=a;});
  var obs=new IntersectionObserver(function(es){es.forEach(function(e){
    if(!e.isIntersecting)return;
    for(var k in links)links[k].classList.remove('active');
    var a=links[e.target.id];
    if(!a)return;
    a.classList.add('active');
    if(a.offsetLeft<bar.scrollLeft||a.offsetLeft+a.offsetWidth>bar.scrollLeft+bar.clientWidth)
      bar.scrollLeft=a.offsetLeft-16;
  });},{rootMargin:'-15% 0px -70% 0px'});
  Object.keys(links).forEach(function(id){var el=document.getElementById(id);if(el)obs.observe(el);});
})();
</script>
{% endif %}
</html>
"""

# Der Ort eines Mandanten, den es hier nicht gibt (RFC-0042 T2). Sagt,
# dass es ihn hier nicht gibt -- nicht, ob es ihn anderswo gibt.
REFUSAL_BODY = """
<h1>Nicht gefunden</h1>
<div class="card"><p>{{ message }}</p></div>
"""

DASHBOARD_BODY = """
<h1>{{ place_title or "Apps" }}</h1>
{# RFC-0042 T3: Der Anker -- Name und Adresse des Mandanten -- steht
   seit 0.1.117 in der Kopfzeile, also auf JEDER Seite und nicht nur
   auf dieser. Hier bleibt der Satz, der erklaert, warum die Liste hier
   kuerzer ist als an der Wurzel. #}
{% if place_title %}
<p class="muted">Die Apps dieses Mandanten, so weit Ihre Rollen reichen.</p>
{% endif %}
{# oaap.core.updates 2.7.5: a planned reboot concerns everybody on the
   node, so every signed-in person sees it on their place -- time and
   urgency, the reason only in the operator's words. #}
{% if plan_text %}
<div class="card warn">
  <h2>Geplanter Neustart dieses Knotens</h2>
  <p>{{ plan_text }}</p>
  <p class="muted">Ein Neustart des Knotens trifft jede App darauf; offene Arbeit
     vorher sichern. Ein Schutz je Instanz: auf der Seite der Instanz, Reiter
     „Diagnose“, Karte „Neustart-Schutz“ (Mandanten- oder Server-Admin) — oder
     am Knoten (<code>sudo oaap node care protect &lt;instanz&gt; --reason …</code>).</p>
</div>
{% endif %}
{# oaap.core.updates 2.6.2: the care band -- only a server_admin, only
   when something needs a hand (a reboot, auto-updates, the gateway). #}
{% if care %}
<div class="card warn">
  <h2>Pflegestand des Knotens</h2>
  <ul class="care">
  {% for s, t in care %}<li><span class="dot {{ s }}"></span>{{ t }}</li>{% endfor %}
  </ul>
  <p class="muted">Gemessen {{ care_when }} UTC auf der Maschine · mehr unter
     <a href="/health">Gesundheit</a>.</p>
</div>
{% endif %}
{% if sections %}
  {% for label, tiles in sections %}
  {# RFC-0036 D2: the label a developer's manifest suggested
     (launchpad.group). "" is the pre-existing, unlabelled bucket —
     no heading, so an app that never sets it looks unchanged. #}
  {% if label %}<h2 class="section">{{ label }}</h2>{% endif %}
  <div class="tiles">
    {% for t in tiles %}
    {# Apps öffnen im neuen Tab (Jörg, 2026-08-23): das Portal bleibt
       als Ausgangspunkt offen — der "Rückweg" ist der Tab-Wechsel,
       ohne Eingriff in fremde App-Seiten. Direkteinstieg per URL
       bleibt unberührt. #}
    {# Jörg 20.11.: gleich hohe Kacheln -- die Beschreibung steht in drei
       Zeilen, „mehr“ blendet sie auf, der Mauszeiger zeigt sie ganz. Darum
       ist die Kachel kein <a> mehr (ein Knopf in einem Link ist keiner):
       der Link liegt als Decke darüber, der Knopf über der Decke. #}
    <div class="tile apptile">
      <a class="tilecover" href="{{ t.url }}" target="_blank" rel="noopener"
         aria-label="{{ t.name }} öffnen"></a>
      <div class="top">
        <svg class="hexdot" viewBox="0 0 100 100" width="20" height="20" aria-hidden="true">
          <polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill="none"
                   stroke="#2563eb" stroke-width="8" stroke-linejoin="round"/></svg>
        <h3>{{ t.name }}</h3>
        <span class="badge {{ t.channel }}">{{ t.channel_label }}</span>
        {# RFC-0030: Hier klickt der Mensch. Eine Generalprobe darf an
           dieser Stelle nie wie die Produktion aussehen — sie traegt
           eine Kopie echter Kundendaten und verschwindet wieder. #}
        {% if t.rehearsal %}<span class="badge todo">{{ t.rehearsal.badge }} ·
           {{ t.rehearsal.left_short }}</span>{% endif %}
      </div>
      {% if t.description %}<p class="desc" title="{{ t.description }}">{{ t.description }}</p>
      <button type="button" class="more" hidden>mehr</button>{% endif %}
      <span class="meta">Version {{ t.version }}</span>
    </div>
    {% endfor %}
  </div>
  {% endfor %}
{% else %}
  <div class="card"><p class="muted">Noch keine Apps installiert — oder für
  Ihre Rollen ist keine sichtbar. Apps installiert die Administration mit
  <code>oaap app install</code>.</p></div>
{% endif %}
<script>
(function(){document.querySelectorAll('.apptile').forEach(function(t){
  var p=t.querySelector('p.desc'),b=t.querySelector('button.more');
  if(!p||!b)return;
  if(p.scrollHeight>p.clientHeight+1)b.hidden=false;
  b.addEventListener('click',function(){var o=t.classList.toggle('open');
    b.textContent=o?'weniger':'mehr';});});})();
</script>
{% if hidden_count %}
<p class="muted">{{ hidden_count }}
   {{ "weitere Instanz läuft" if hidden_count == 1 else "weitere Instanzen laufen" }}
   ohne Kachel — Hintergrunddienste, die von anderer Software benutzt
   werden. Zu sehen und umzustellen unter
   <a href="/instances">Instanzen</a>.</p>
{% endif %}
"""

# Floorplan "Listenbericht" (design guidelines 6.1): read-only list,
# one global action, one row action (navigate to the object page).
USERS_LIST_BODY = """
<div class="pagehead">
  <h1>Benutzer</h1>
  <span><a class="btn" href="/users/new">Benutzer anlegen</a>
        <a class="btn" href="/users/new?kind=machine">Maschine anlegen</a></span>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if scope_note %}<p class="muted">Mandant <strong>{{ scope_note }}</strong> —
   Du siehst und verwaltest die Benutzer dieses Mandanten.</p>{% endif %}
{% if total %}
<form class="card" method="get" action="/users">
<style>.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));
   gap:.2rem .8rem;align-items:end}
  .filters label{font-size:.82rem;color:var(--oaap-muted);display:block}
  .filters select,.filters input{margin:.2rem 0 .6rem}</style>
  <div class="filters">
    <div style="grid-column:1/-1"><label for="q">Suche</label>
      <input id="q" name="q" value="{{ f.q }}" placeholder="Benutzername, Anzeigename oder E-Mail"></div>
    {% if show_tenant %}<div><label for="tenant">Mandant</label>
      <select id="tenant" name="tenant"><option value="">alle</option>
      {% for t in opt_tenant %}<option value="{{ t }}"
        {{ 'selected' if f.tenant == t }}>{{ t }}</option>{% endfor %}</select></div>{% endif %}
    <div><label for="state">Status</label>
      <select id="state" name="state"><option value="">alle</option>
      {% for v, l in opt_state.items() %}<option value="{{ v }}"
        {{ 'selected' if f.state == v }}>{{ l }}</option>{% endfor %}</select></div>
    <div><label for="role">Rolle</label>
      <select id="role" name="role"><option value="">alle</option>
      {% for r in opt_role %}<option value="{{ r }}"
        {{ 'selected' if f.role == r }}>{{ r }}</option>{% endfor %}</select></div>
    <div><label for="kind">Art</label>
      <select id="kind" name="kind"><option value="">alle</option>
      {% for v, l in opt_kind.items() %}<option value="{{ v }}"
        {{ 'selected' if f.kind == v }}>{{ l }}</option>{% endfor %}</select></div>
  </div>
  <button>Filtern</button>
  {% if filtered %}<a class="rowaction" href="/users" style="margin-left:.8rem">Zurücksetzen</a>{% endif %}
  <span class="muted" style="margin-left:.8rem">{{ matched }} von {{ total }}</span>
</form>
{% endif %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Benutzername</th><th>Anzeigename</th>{% if show_tenant %}<th>Mandant</th>{% endif %}<th>Rollen</th><th>Gruppen</th><th>Status</th><th></th></tr>
  {% for u in users %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/users/{{ u.username }}">{{ u.username }}</a></td>
    <td>{{ u.display_name }}{% if u.kind == 'machine' %}
        <span class="badge">Maschine</span>{% endif %}</td>
    {% if show_tenant %}<td class="muted">{{ labels.get(u.tenant or default_tenant, "?") }}</td>{% endif %}
    <td>{{ u.roles|join(", ") }}</td>
    <td class="muted">{{ u.groups|join(", ") if u.groups else "–" }}</td>
    <td><span class="badge {{ '' if u.active else 'off' }}">{{ 'aktiv' if u.active else 'inaktiv' }}</span>{% if u.active and (u.deactivate_at or u.delete_at) %}
        <span class="badge todo" title="{{ u.schedule_reason }}">bis {{ (u.deactivate_at or u.delete_at)[:10] }}</span>{% endif %}{% if not u.roles %}
        <span class="badge">Eingang</span>{% endif %}</td>
    <td><a class="rowaction" href="/users/{{ u.username }}">Bearbeiten</a></td>
  </tr>
  {% else %}
  <tr><td colspan="7" class="muted">Kein Benutzer passt zu diesem Filter.</td></tr>
  {% endfor %}
</table>
{% if pages|default(1) > 1 %}<p>
  {% if pg > 1 %}<a class="rowaction" href="/users?{{ dict(query, page=pg-1)|urlencode }}">← zurück</a>{% endif %}
  <span class="muted">Seite {{ pg }} von {{ pages }}</span>
  {% if pg < pages %}<a class="rowaction" href="/users?{{ dict(query, page=pg+1)|urlencode }}">weiter →</a>{% endif %}
</p>{% endif %}
</div>
<p class="muted">Benutzer werden nicht gelöscht, sondern deaktiviert —
Apps können sie in ihren Daten referenzieren. Eine <strong>Maschine</strong>
ist ein Konto ohne Passwort: ein Terminal, ein Leser, eine Automatisierung.
Sie meldet sich nur mit einem Schlüssel an, den Du unter
<a href="/keys">Zugänge</a> ausstellst — und deaktivieren entwertet
augenblicklich jeden ihrer Schlüssel.</p>
"""

# Floorplan "Objektseite" (design guidelines 6.2).
USER_EDIT_BODY = """
<a class="back" href="/users">← Zurück zur Liste</a>
<div class="pagehead">
  <h1>{{ u.username }}{% if u.display_name %} <span class="muted">({{ u.display_name }})</span>{% endif %}</h1>
  <span class="badge {{ '' if u.active else 'off' }}">{{ 'aktiv' if u.active else 'inaktiv' }}</span>
  {% if u.must_change_password %}<span class="badge off">Passwort muss beim nächsten Anmelden geändert werden</span>{% endif %}
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
<form method="post" action="/users/{{ u.username }}/update">
  <div class="card">
    <h2>Stammdaten</h2>
    <label>Anzeigename <input type="text" name="display_name" value="{{ u.display_name }}"></label>
    <label>E-Mail-Adresse <input type="email" name="email" value="{{ u.email }}"
           placeholder="name@beispiel.de"></label>
    <label class="checkline"><input type="checkbox" name="email_verified"
        {{ 'checked' if u.email_verified }}>Diese Adresse ist geprüft</label>
    <p class="muted">Setz das Häkchen nur, wenn Du <em>weißt</em>, dass die
       Adresse der Person gehört — Apps bekommen eine Adresse erst dann zu
       sehen, und was in einer Plattform-Kopfzeile steht, gilt dort als
       bewiesen. <strong>Änderst Du die Adresse, fällt das Häkchen</strong>:
       eine geänderte Adresse hat niemand geprüft. Häkchen setzen ist dann
       ein zweites, bewusstes Speichern.</p>
    {% if u.id %}
    <p class="muted">Kennung: <code>{{ u.id }}</code> — daran hängen Apps
       ihre Berechtigungen (<code>X-OAAP-User-Id</code>). Sie ändert sich
       nie und wird nie wieder vergeben; der Benutzername ist ein Name.</p>
    {% endif %}
    {% if tenant_of %}
    <p class="muted">Mandant: <strong>{{ tenant_of }}</strong> — steht beim
       Anlegen fest und ändert sich nicht. Jemanden in einen anderen Mandanten
       zu versetzen heißt, ihn zu einem anderen Kunden zu versetzen; die
       ehrliche Form davon ist ein neues Konto.</p>
    {% endif %}
  </div>
  <div class="card">
    <h2>Rollen</h2>
    <p class="roles">
      {% for r in all_roles %}
      <label><input type="checkbox" name="roles" value="{{ r }}"
             {{ 'checked' if r in u.roles }}>{{ r }}{% if u.role_source and u.role_source[r] %}
             <span class="badge" title="bei jeder Anmeldung aus der Gruppe des Anmeldedienstes abgeglichen">über Gruppe {{ u.role_source[r] }}</span>{% endif %}</label>
      {% endfor %}
    </p>
    {% if u.role_source %}<p class="muted">Rollen „über Gruppe“ kommen aus dem
      Anmeldedienst und werden bei jeder Anmeldung abgeglichen: Wer die Gruppe
      verlässt, verliert sie. Wird eine solche Rolle hier entfernt, kommt sie
      mit der nächsten Anmeldung zurück, solange die Gruppe sie trägt.</p>{% endif %}
    <p class="muted">Rollenänderungen wirken ab der nächsten Anfrage des Benutzers.</p>
  </div>
  <div class="card">
    <h2>Gruppen</h2>
    <label>Sichtbarkeits-Gruppen (kommagetrennt)
      <input type="text" name="groups" value="{{ u.groups|join(', ') }}"
             placeholder="z. B. buero, finanzen"></label>
    <p class="muted">Freie Stichworte — steuern zusätzlich zur Rolle, welche
      App-Instanzen mit eingeschränkter Sichtbarkeit dieser Benutzer sieht
      (Instanzen-Seite). server_admin sieht immer alles.</p>
  </div>
  <div class="card">
    <h2>Status</h2>
    <label class="checkline"><input type="checkbox" name="active"
        {{ 'checked' if u.active }}>Benutzer ist aktiv (abwählen deaktiviert die Anmeldung sofort)</label>
    <label>Deaktivieren am (Datum, UTC)
      <input type="date" name="deactivate_at" value="{{ (u.deactivate_at or '')[:10] }}"></label>
    <label>Löschen am (Datum, UTC)
      <input type="date" name="delete_at" value="{{ (u.delete_at or '')[:10] }}"></label>
    <label>Grund der Termine
      <input type="text" name="schedule_reason" maxlength="80"
             value="{{ u.schedule_reason or '' }}" placeholder="z. B. Kohorte kurs-2026-10"></label>
    <p class="muted">Ein Lauf am Tag setzt die Termine um; leer lassen heißt
       „kein Termin“. Gelöscht wird nur, wenn nichts von dieser Person mehr
       da ist — sonst wartet der Termin und es wird protokolliert.
       Für einen server_admin gibt es keine Termine.</p>
    <button>Speichern</button>
  </div>
</form>
<div class="card">
  <h2>Passwort setzen</h2>
  <form method="post" action="/users/{{ u.username }}/password">
    <label>Neues Passwort (mind. 8 Zeichen)
      <input type="password" name="password" minlength="8" required
             autocomplete="new-password"></label>
    <button>Passwort setzen</button>
  </form>
  <p class="muted">Die Person wählt beim nächsten Anmelden ein eigenes
     Passwort — das hier kennt ja jemand anderes.</p>
</div>
<div class="card">
  <h2>Benutzer löschen</h2>
  <p class="muted">Der Datensatz verschwindet endgültig. Das Protokoll behält
     Namen und Kennung (<code>{{ u.id }}</code>). Verweigert wird es für
     einen server_admin, für den letzten tenant_admin und
     solange der Benutzer einen gültigen API-Schlüssel hat.</p>
  <form method="post" action="/users/{{ u.username }}/delete">
    <label>Zur Bestätigung den Benutzernamen eintippen
      <input type="text" name="confirm" autocomplete="off" required
             placeholder="{{ u.username }}"></label>
    <button class="secondary">Benutzer löschen</button>
  </form>
</div>
"""

USER_NEW_BODY = """
<a class="back" href="/users">← Zurück zur Liste</a>
<h1>{{ 'Maschine anlegen' if form.kind == 'machine' else 'Benutzer anlegen' }}</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if form.kind == 'machine' %}
<p class="muted">Eine Maschine ist ein Konto <strong>ohne Passwort</strong> —
ein Terminal, ein RFID-Leser, eine Automatisierung. Sie kann sich am
Anmeldeformular nicht anmelden; sie weist sich mit einem Schlüssel aus, den
Du gleich danach ausstellst. Gib ihr <strong>so wenige Rollen wie möglich</strong>:
was sie darf, darf jeder, der an ihr steht oder ihren Schlüssel hat.</p>
{% endif %}
<form method="post" action="/users/create">
  <input type="hidden" name="kind" value="{{ form.kind }}">
  <div class="card">
    <h2>Stammdaten</h2>
    <label>{{ 'Name der Maschine' if form.kind == 'machine' else 'Benutzername' }}
           <input type="text" name="username" required
           value="{{ form.username }}" pattern="[a-z0-9][a-z0-9._-]{1,39}"
           title="Kleinbuchstaben/Ziffern/._- (2–40 Zeichen)"></label>
    <label>Anzeigename <input type="text" name="display_name" value="{{ form.display_name }}"></label>
    {% if form.kind != 'machine' %}
    <label>E-Mail-Adresse (optional) <input type="email" name="email"
           value="{{ form.email }}" placeholder="name@beispiel.de"></label>
    <p class="muted">Wird als <strong>ungeprüft</strong> gespeichert und
       Apps deshalb noch nicht gezeigt. Das Häkchen „geprüft" setzt Du
       danach auf der Benutzerseite — bewusst ein eigener Schritt.</p>
    <label>Startpasswort (mind. 8 Zeichen) <input type="password" name="password"
           minlength="8" required autocomplete="new-password"></label>
    {% endif %}
    {% if tenants %}
    <label>Mandant
      <select name="tenant">
        {% for t in tenants %}
        <option value="{{ t.id }}" {{ 'selected' if t.id == form.tenant }}>{{ t.name }}{% if t.name != t.label %} ({{ t.label }}){% endif %}</option>
        {% endfor %}
      </select></label>
    <p class="muted">Der Mandant steht mit dem Anlegen fest und lässt sich
       danach nicht mehr ändern.</p>
    {% endif %}
  </div>
  <div class="card">
    <h2>Rollen</h2>
    <p class="roles">
      {% for r in all_roles %}
      <label><input type="checkbox" name="roles" value="{{ r }}"
             {{ 'checked' if r in form.roles }}>{{ r }}</label>
      {% endfor %}
    </p>
  </div>
  <div class="card">
    <h2>Gruppen</h2>
    <label>Sichtbarkeits-Gruppen (kommagetrennt)
      <input type="text" name="groups" value="{{ form.groups|join(', ') if form.groups else '' }}"
             placeholder="z. B. buero, finanzen"></label>
    <button>Anlegen</button>
  </div>
</form>
"""

# Floorplan "Listenbericht" (design guidelines 6.2).
KEYS_LIST_BODY = """
<div class="pagehead">
  <h1>Zugänge</h1>
  <span><a class="btn" href="/keys/new">Schlüssel ausstellen</a>
  <a class="btn" href="/zugaenge/integration">Integration (Zwilling)</a>
        <a class="btn" href="/terminal/new">Dieses Gerät zum Terminal machen</a></span>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if scope_note %}<p class="muted">Mandant <strong>{{ scope_note }}</strong> —
   Du siehst die Schlüssel dieses Mandanten.</p>{% endif %}
{% if keys %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Kennung</th><th>Art</th><th>Prinzipal</th><th>Wofür</th><th>Rollen</th>
      <th>Gilt für</th><th>Gültig bis</th><th>Zuletzt benutzt</th><th></th></tr>
  {% for k in keys %}
  {% set kind = k.kind or "tenant" %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/keys/{{ k.id }}"><code>{{ k.id }}</code></a></td>
    <td>{% if kind == "node" %}<span class="badge">Knoten</span>
        {% elif kind == "operator" %}<span class="badge">Betreiber</span>
        {% else %}Mandant{% endif %}</td>
    <td>{{ k.principal if kind == "tenant" else "–" }}</td>
    <td class="muted">{{ k.label or "–" }}</td>
    <td>{{ k.roles|join(", ") if kind == "tenant" else "–" }}</td>
    <td class="muted">{% if kind == "node" %}schreibt <code>{{ root or "oaap-node" }}/{{ k.node }}/#</code>
        {% elif kind == "operator" %}{{ k.grants|length }} Recht{{ "" if k.grants|length == 1 else "e" }} am Broker
        {% else %}{{ k.instance or "alle Instanzen" }}{% endif %}{% if k.terminal %}
        <span class="badge">Terminal</span>{% endif %}</td>
    <td>{% if k.revoked %}<span class="badge off">entzogen</span>
        {% elif k.expired %}<span class="badge off">abgelaufen</span>
        {% else %}{{ k.expires[:10] }}{% endif %}</td>
    <td class="muted">{{ k.last_used[:10] if k.last_used else "nie" }}</td>
    <td><a class="rowaction" href="/keys/{{ k.id }}">Ansehen</a></td>
  </tr>
  {% endfor %}
</table>
</div>
{% else %}
<div class="card"><p>Noch kein Schlüssel ausgestellt.</p>
<p class="muted">Ein Schlüssel lässt etwas, das kein Mensch ist, mit der
Plattform sprechen: ein Terminal, ein Leser, eine Automatisierung. Er
beantwortet dieselbe Frage wie eine Anmeldung — <em>wer bist du</em> — und
bekommt deshalb auch nicht mehr Rechte als der Prinzipal, für den er
ausgestellt ist.</p></div>
{% endif %}
<p class="muted">Ein Schlüssel wird nicht gelöscht, sondern entzogen — was
mit ihm geschah, bleibt nachlesbar. Entziehen wirkt sofort.</p>
"""

# Floorplan "Dialogseite" (design guidelines 6.2).
KEY_NEW_BODY = """
<a class="back" href="/keys">← Zurück zur Liste</a>
<h1>Schlüssel ausstellen</h1>
{% if is_server_admin %}
<p class="muted">Wofür: <strong>Zugang zur Plattform</strong> (diese Seite) ·
  <a href="/keys/new?kind=node">Knoten (Metriken senden)</a> ·
  <a href="/keys/new?kind=operator">Betreiber (MQTT-Rechte)</a></p>
{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if not principals %}
<div class="card"><p>Es gibt hier noch keinen Prinzipal, für den sich ein
Schlüssel ausstellen ließe.</p>
<p class="muted">Lege zuerst unter <a href="/users">Benutzer</a> eine
<strong>Maschine</strong> an — ein Konto ohne Passwort für ein Terminal, einen
Leser oder eine Automatisierung.</p></div>
{% else %}
<form method="post" action="/keys/create">
  <div class="card">
    <h2>Für wen</h2>
    <label>Prinzipal
      <select name="principal">
        {% for u in principals %}
        <option value="{{ u.username }}" {{ 'selected' if u.username == form.principal }}>{{ u.username }}{% if u.kind == 'machine' %} (Maschine){% endif %} — {{ u.roles|join(", ") }}</option>
        {% endfor %}
      </select></label>
    <p class="muted">Der Schlüssel kann nie mehr als der Prinzipal selbst.
       Nimmst Du ihm später eine Rolle, verliert der Schlüssel sie im selben
       Augenblick.</p>
    <label>Wofür ist er <input type="text" name="label" value="{{ form.label }}"
           placeholder="z. B. Terminal Packstation 3"></label>
  </div>
  <div class="card">
    <h2>Rollen</h2>
    <p class="roles">
      {% for r in all_roles %}
      <label><input type="checkbox" name="roles" value="{{ r }}"
             {{ 'checked' if r in form.roles }}>{{ r }}</label>
      {% endfor %}
    </p>
    <p class="muted">server_admin steht hier nicht zur Wahl und wird auch
       abgelehnt, wenn jemand es versucht: ein durchgesickerter Schlüssel mit
       dieser Rolle ist der ganze Server, und ein Schlüssel liegt in einer
       Datei, nicht in einem Kopf.</p>
  </div>
  <div class="card">
    <h2>Reichweite</h2>
    <label>Auf eine Instanz begrenzen
      <select name="instance">
        <option value="">— keine Begrenzung —</option>
        {% for i in instances %}
        <option value="{{ i.key }}" {{ 'selected' if i.key == form.instance }}>{{ i.name }}</option>
        {% endfor %}
      </select></label>
    <p class="muted">Begrenze ihn, wann immer es geht. Jede App, die er
       erreicht, <strong>sieht</strong> ihn auch — genau wie sie heute schon
       das Sitzungs-Cookie sieht. Ein begrenzter Schlüssel gibt einer App
       damit nichts, was sie nicht ohnehin hätte; ein unbegrenzter gibt ihr
       seine ganze Reichweite.</p>
    <label>Gültig für (Tage, 1–365)
      <input type="number" name="days" min="1" max="365"
             value="{{ form.days }}"></label>
    <p class="muted">„Nie ablaufen" gibt es nicht. Ein Schlüssel ohne Ablauf
       überlebt die Menschen, die ihn ausgestellt haben, und die Gründe, aus
       denen es ihn gab.</p>
    <button>Schlüssel ausstellen</button>
  </div>
</form>
{% endif %}
"""

# Floorplan "Dialogseite" (design guidelines 6.2). RFC-0054 stage 4: a key
# for the MQTT broker. The rules are identity's; this page names them and
# decides none of them.
KEY_BROKER_NEW_BODY = """
<a class="back" href="/keys">← Zurück zur Liste</a>
<h1>{{ "Knotenschlüssel" if kind == "node" else "Betreiberschlüssel" }} ausstellen</h1>
<p class="muted">Wofür:
  <a href="/keys/new">Zugang zur Plattform</a> ·
  {% if kind == "node" %}<strong>Knoten (Metriken senden)</strong>{% else %}<a href="/keys/new?kind=node">Knoten (Metriken senden)</a>{% endif %} ·
  {% if kind == "operator" %}<strong>Betreiber (MQTT-Rechte)</strong>{% else %}<a href="/keys/new?kind=operator">Betreiber (MQTT-Rechte)</a>{% endif %}</p>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post" action="/keys/create-broker">
  <input type="hidden" name="kind" value="{{ kind }}">
  <div class="card">
    <h2>Wer</h2>
    <label>Name des Schlüssels <input type="text" name="name" value="{{ form.name }}"
           pattern="[a-z0-9][a-z0-9._-]{1,39}" required
           placeholder="{{ 'z. B. oaapx02' if kind == 'node' else 'z. B. haus' }}"></label>
    {% if kind == "node" %}
    <label>Name des Knotens im Broker <input type="text" name="node" value="{{ form.node }}"
           pattern="[a-z0-9][a-z0-9-]{1,39}" required placeholder="z. B. oaapx02"></label>
    <p class="muted">Der Schlüssel darf nur unter
       <code>{{ root }}/&lt;Knotenname&gt;/</code> schreiben und nichts lesen.
       Ein zweiter Knoten kann ihn nicht unter seinem Namen benutzen — der
       Broker lehnt das Veröffentlichen ab.</p>
    {% endif %}
    <label>Wofür ist er <input type="text" name="label" value="{{ form.label }}"
           placeholder="z. B. Metriken von oaapx02"></label>
    <label>Gültig für (Tage, 1–365)
      <input type="number" name="days" min="1" max="365" value="{{ form.days }}"></label>
    <p class="muted">„Nie ablaufen" gibt es nicht.</p>
  </div>
  {% if kind == "operator" %}
  <div class="card">
    <h2>Rechte</h2>
    <table>
      <tr><th>Themenfilter</th><th>Recht</th></tr>
      {% for g in form.grants %}
      <tr><td><input type="text" name="filter" value="{{ g.filter }}"
                     placeholder="z. B. home/#"></td>
          <td><select name="access">
            {% for v, t in [("read", "lesen"), ("write", "schreiben"), ("readwrite", "lesen und schreiben")] %}
            <option value="{{ v }}" {{ 'selected' if v == g.access }}>{{ t }}</option>
            {% endfor %}</select></td></tr>
      {% endfor %}
    </table>
    <p><button name="more" value="1" formnovalidate>Weitere Zeile</button></p>
    <p class="muted">Eine Zeile ohne Filter wird ignoriert. Ein Filter darf
       <code>+</code> und <code>#</code> enthalten (<code>#</code> nur am
       Ende). Nicht erlaubt: alles, was in die Bäume der Mandanten
       (<code>oaap/…</code>) reicht, und <strong>Schreiben</strong> im
       Metrik-Zweig <code>{{ root }}/…</code> — den beschreibt nur der Knoten
       selbst. Lesen dort ist erlaubt. Die Regeln prüft die Plattform beim
       Ausstellen; diese Seite zeigt nur ihre Antwort.</p>
  </div>
  {% endif %}
  <div class="card"><button>Schlüssel ausstellen</button>
    <p class="muted">Rechte lassen sich später nicht ändern: ein anderes Recht
       ist ein neuer Schlüssel, der alte wird entzogen.</p></div>
</form>
"""

# Floorplan "Objektseite" (design guidelines 6.2).
KEY_DETAIL_BODY = """
<a class="back" href="/keys">← Zurück zur Liste</a>
<div class="pagehead">
  <h1>Schlüssel {{ k.id }}</h1>
  <span class="badge {{ 'off' if k.revoked or k.expired else '' }}">
    {{ 'entzogen' if k.revoked else ('abgelaufen' if k.expired else 'gültig') }}</span>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<div class="card">
  <h2>Was er ist</h2>
  <table>
    {% if (k.kind or "tenant") == "tenant" %}
    <tr><td>Prinzipal</td><td><strong>{{ k.principal }}</strong></td></tr>
    <tr><td>Wofür</td><td>{{ k.label or "–" }}</td></tr>
    <tr><td>Rollen</td><td>{{ k.roles|join(", ") }}</td></tr>
    <tr><td>Gilt für</td><td>{{ k.instance or "alle Instanzen dieses Mandanten" }}</td></tr>
    {% else %}
    <tr><td>Art</td><td><strong>{{ "Knoten" if k.kind == "node" else "Betreiber" }}</strong>
        — {{ k.principal.split(":", 1)[1] }}; nur für den MQTT-Broker, keine Seite, keine API</td></tr>
    <tr><td>Wofür</td><td>{{ k.label or "–" }}</td></tr>
    {% if k.kind == "node" %}
    <tr><td>Darf</td><td>schreiben unter <code>{{ root or "oaap-node" }}/{{ k.node }}/#</code>,
        nichts lesen</td></tr>
    {% else %}
    <tr><td>Darf</td><td>
      <table>
        <tr><th>Themenfilter</th><th>Recht</th></tr>
        {% for g in k.grants %}
        <tr><td><code>{{ g.filter }}</code></td>
            <td>{{ {"read": "lesen", "write": "schreiben", "readwrite": "lesen und schreiben"}[g.access] }}</td></tr>
        {% endfor %}
      </table></td></tr>
    {% endif %}
    {% endif %}
    <tr><td>Ausgestellt</td><td>{{ k.created[:10] }} von {{ k.created_by }}</td></tr>
    <tr><td>Gültig bis</td><td>{{ k.expires[:10] }}</td></tr>
    <tr><td>Zuletzt benutzt</td>
        <td>{{ k.last_used[:10] if k.last_used else "nie" }}</td></tr>
  </table>
  <p class="muted">Das Geheimnis lässt sich nicht erneut anzeigen — gespeichert
     ist nur ein Hash. Wurde es verloren, ist der Weg: neuen ausstellen, diesen
     entziehen.</p>
</div>
{% if not k.revoked %}
<div class="card warn">
  <h2>Entziehen</h2>
  <p>Das wirkt <strong>sofort</strong> und lässt sich nicht rückgängig machen.
     Alles, was diesen Schlüssel benutzt, hört im selben Augenblick auf zu
     funktionieren{% if k.last_used %} — zuletzt war das am
     {{ k.last_used[:10] }}{% endif %}.</p>
  <form method="post" action="/keys/{{ k.id }}/revoke">
    <label>Zur Sicherheit die Kennung <code>{{ k.id }}</code> eintippen
      <input type="text" name="confirm" autocomplete="off" required></label>
    <button>Endgültig entziehen</button>
  </form>
</div>
{% endif %}
"""

# Floorplan "Dialogseite" (design guidelines 6.2).
TERMINAL_NEW_BODY = """
<a class="back" href="/keys">← Zurück zu den Zugängen</a>
<h1>Dieses Gerät zum Terminal machen</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<p class="muted">Danach meldet sich <strong>dieser Browser</strong> selbst an —
auch nach einem Neustart — und niemand muss mehr ein Administratorpasswort in
eine Halle tragen. Wer davorsteht, arbeitet mit den Rechten des Terminals; es
gibt an dieser Stelle keine zweite Anmeldung. <strong>Gib ihm deshalb so wenig
wie möglich.</strong></p>
<form method="post" action="/terminal/create">
  <div class="card">
    <h2>Das Gerät</h2>
    <label>Wo steht es <input type="text" name="label" required
           value="{{ form.label }}" placeholder="z. B. Packstation 3"></label>
    <p class="muted">Dieser Text steht später in der Liste der Zugänge. Er ist
       das, woran Du das richtige Gerät erkennst, wenn Du eines entziehen
       musst.</p>
  </div>
  <div class="card">
    <h2>Als wer meldet es sich an</h2>
    <label>Prinzipal
      <select name="principal">
        <option value="">— einen neuen anlegen (empfohlen) —</option>
        {% for u in machines %}
        <option value="{{ u.username }}" {{ 'selected' if u.username == form.principal }}>{{ u.username }} — {{ u.roles|join(", ") }}</option>
        {% endfor %}
      </select></label>
    <p class="muted">Jedes Gerät bekommt <strong>immer seinen eigenen
       Schlüssel</strong> — ein verlorenes Gerät wird also allein entzogen,
       auch wenn mehrere sich einen Prinzipal teilen. Geteilt wird nur, was
       das Terminal <em>darf</em>: Rollen und Sichtbarkeit hängen am
       Prinzipal. Sollen zwei Orte Unterschiedliches sehen, brauchen sie
       zwei.</p>
    <label>Name des neuen Prinzipals
      <input type="text" name="new_principal" value="{{ form.new_principal }}"
             pattern="[a-z0-9][a-z0-9._-]{1,39}" placeholder="z. B. terminal-3">
    </label>
    <p class="roles">
      {% for r in all_roles %}
      <label><input type="checkbox" name="roles" value="{{ r }}"
             {{ 'checked' if r in form.roles }}>{{ r }}</label>
      {% endfor %}
    </p>
    <label>Sichtbarkeits-Gruppen (kommagetrennt)
      <input type="text" name="groups" value="{{ form.groups }}"
             placeholder="z. B. packstation"></label>
    <p class="muted">Rollen und Gruppen gelten nur beim Anlegen eines neuen
       Prinzipals. Wählst Du oben einen vorhandenen, bleibt dessen
       Ausstattung, wie sie ist.</p>
  </div>
  <div class="card">
    <h2>Reichweite</h2>
    <label>Auf eine Instanz begrenzen
      <select name="instance">
        <option value="">— keine Begrenzung —</option>
        {% for i in instances %}
        <option value="{{ i.key }}" {{ 'selected' if i.key == form.instance }}>{{ i.name }}</option>
        {% endfor %}
      </select></label>
    <label>Gültig für (Tage, 1–365)
      <input type="number" name="days" min="1" max="365" value="{{ form.days }}"></label>
    <p class="muted">Auch ein Terminal läuft ab. Vor dem Ablauf richtest Du es
       einmal neu ein — das ist der Preis dafür, dass ein vergessenes Gerät
       nicht jahrelang offen steht.</p>
    <button>Weiter</button>
  </div>
</form>
"""

TERMINAL_HANDOFF_BODY = """
<div class="pagehead"><h1>Letzter Schritt</h1></div>
<div class="card warn">
  <h2>Jetzt wird dieser Browser zum Terminal</h2>
  <p>Der Schlüssel für <strong>{{ k.label }}</strong> ist ausgestellt und wird
     mit dem Knopf unten direkt an dieses Gerät übergeben. Er wird
     <strong>nicht angezeigt</strong> und lässt sich später nicht abrufen — er
     muss auch nirgends notiert werden, er bleibt in diesem Browser.</p>
  <p>Mit dem Klick endet Deine eigene Anmeldung auf diesem Gerät. Danach ist es
     <strong>{{ k.principal }}</strong>, dauerhaft, auch nach einem Neustart.</p>
  <form method="post" action="/auth/terminal">
    <input type="hidden" name="key" value="{{ secret }}">
    <button>Dieses Gerät jetzt zum Terminal machen</button>
  </form>
</div>
<div class="card">
  <h2>Wenn Du es Dir anders überlegst</h2>
  <p>Klickst Du nicht, bleibt der Schlüssel <code>{{ k.id }}</code> ausgestellt,
     ohne dass ihn jemand benutzt. Entziehe ihn dann unter
     <a href="/keys">Zugänge</a> — ein ungenutzter Schlüssel ist der, an den
     sich später niemand erinnert.</p>
</div>
"""

KEY_SHOWN_BODY = """
<div class="pagehead"><h1>Schlüssel {{ k.id }}</h1></div>
<div class="card warn">
  <h2>Das Geheimnis — jetzt oder nie</h2>
  <p>Dies ist der einzige Moment, in dem es zu sehen ist. Gespeichert wird
     nur ein Hash; niemand kann es später erneut anzeigen, auch diese
     Maschine nicht.</p>
  <p><code style="display:block;word-break:break-all;padding:.7rem;
     font-size:1.05rem">{{ secret }}</code></p>
  {% if (k.kind or "tenant") == "tenant" %}
  <p class="muted">Verwendung: als Kopfzeile
     <code>Authorization: Bearer &lt;Geheimnis&gt;</code></p>
  {% else %}
  <p class="muted">Verwendung am MQTT-Broker: Benutzername
     <code>{{ k.id }}</code>, Passwort ist das Geheimnis, Verbindung nur
     über TLS (Port 8883; der Knoten braucht dafür das Profil
     <code>exposed</code>).</p>
  {% if k.kind == "node" %}
  <p class="muted">Auf dem sendenden Knoten (das Geheimnis über die
     Standardeingabe, nie in die Zeile):</p>
  <p><code style="display:block;padding:.5rem">oaap metrics sender set --url mqtts://&lt;broker&gt;:8883 --user {{ k.id }} --ca ca.crt</code></p>
  <p class="muted">Die <code>ca.crt</code> holt man auf dem Broker-Knoten mit
     <code>oaap broker ca</code>.</p>
  {% endif %}
  {% endif %}
</div>
<div class="card">
  <h2>Was ausgestellt wurde</h2>
  <table>
    {% if (k.kind or "tenant") == "tenant" %}
    <tr><td>Prinzipal</td><td><strong>{{ k.principal }}</strong></td></tr>
    <tr><td>Rollen</td><td>{{ k.roles|join(", ") }}</td></tr>
    <tr><td>Gilt für</td><td>{{ k.instance or "alle Instanzen dieses Mandanten" }}</td></tr>
    {% elif k.kind == "node" %}
    <tr><td>Knoten</td><td><strong>{{ k.node }}</strong> — schreibt unter
        <code>{{ root or "oaap-node" }}/{{ k.node }}/#</code>, liest nichts</td></tr>
    {% else %}
    <tr><td>Betreiber</td><td><strong>{{ k.principal.split(":", 1)[1] }}</strong>
        — {% for g in k.grants %}<code>{{ g.filter }}</code>
        ({{ {"read": "lesen", "write": "schreiben", "readwrite": "lesen und schreiben"}[g.access] }}){{ ", " if not loop.last }}{% endfor %}</td></tr>
    {% endif %}
    <tr><td>Gültig bis</td><td>{{ k.expires[:10] }}</td></tr>
  </table>
  <p class="muted">Verloren? Stelle einen neuen aus und entziehe diesen —
     das ist der ganze Weg, es gibt kein Nachreichen.</p>
  <a class="btn" href="/keys">Fertig</a>
</div>
"""

TENANT_HEALTH_BODY = """
<div class="pagehead"><h1>Gesundheit · {{ tenant }}</h1>
  {% if node_url %}<span><a class="rowaction" href="{{ node_url }}">Gesundheit des Knotens</a></span>{% endif %}</div>
<p class="muted">Nur was diesen Mandanten angeht: seine Instanzen, ihre Daten und ihr
   Verkehr. Knotenweite Werte (CPU, Speicher, Platte des Rechners) sieht der
   Server-Admin an der Adresse des Knotens.</p>
<div class="facts card">
  <div><span class="k">Instanzen</span><span class="v">
    <span class="dot {{ 'ok' if sum.ok == sum.total else 'warn' }}"></span>{{ sum.ok }} von {{ sum.total }} gesund</span></div>
  <div><span class="k">Daten des Mandanten</span><span class="v">{{ size_h(trend.now) }}
    {% if trend.day %}<span class="muted">(gemessen {{ trend.day }})</span>{% endif %}</span></div>
  <div><span class="k">Veränderung</span><span class="v">7 Tage {{ trend.d7 }} · 30 Tage {{ trend.d30 }}</span></div>
  <div><span class="k">Anfragen, letzte Stunde</span><span class="v">
    {% if sum.req is none %}<span class="muted">keine gezählt</span>{% else %}{{ sum.req }}{% if sum.err %}
    <span class="badge todo">{{ sum.err }} Fehler (5xx)</span>{% endif %}{% endif %}</span></div>
  <div><span class="k">Neustarts</span><span class="v">{{ sum.restarts }}{% if sum.oom %}
    <span class="badge todo">{{ sum.oom }} × Speicher voll</span>{% endif %}</span></div>
  {% if place_url %}<div><span class="k">Adresse</span><span class="v"><a href="{{ place_url }}/">{{ place_url[8:] }}</a></span></div>{% endif %}
  {% if dom %}<div><span class="k">Eigene Domain</span><span class="v">
    <span class="dot {{ 'ok' if dom.state == 'active' else 'warn' }}"></span>{{ dom.name }} · {{ dom.word }}
    {% if dom.checked %}<span class="muted">(geprüft {{ dom.checked }} UTC{% if dom.state != 'active' and dom.said %}: {{ dom.said }}{% endif %})</span>{% endif %}</span></div>{% endif %}
  {% if dom_ask %}<div><span class="k">Eigene Domain</span><span class="v">
    {% if dom_ask.open %}angefragt: {{ dom_ask.open }} <span class="muted">(Stand auf <a href="/einrichten#anfragen">Einrichten</a>)</span>
    {% else %}<form method="post" action="/domain/anfrage" class="inline">
      <input name="domain" placeholder="z. B. firma.example" required maxlength="200" style="max-width:16rem">
      <input name="text" placeholder="Hinweis an den Betreiber (optional)" maxlength="500" style="max-width:18rem">
      <button class="quiet">Beim Betreiber anfragen</button></form>
    <span class="muted">Vorher im DNS der Domain: <code>A</code>/<code>AAAA</code> für die Domain und
      <code>*.</code>Domain auf dieselben Adressen wie {{ dom_ask.ext }}. Der Betreiber bindet sie dann.</span>{% endif %}
  </span></div>{% endif %}
  <div><span class="k">Sicherung</span><span class="v">{{ bk.word }}{% if bk.last %} ·
    zuletzt {{ bk.last.when }}{% if bk.last.size %}, {{ bk.last.size }}{% endif %}{% elif bk.node_last %} ·
    Knoten zuletzt {{ bk.node_last.when }}{% endif %}</span></div>
</div>

{{ mx_style }}
{{ total }}
<div class="card">
  <h2 style="margin-top:0">Datengröße im Verlauf</h2>
  {{ chart }}
  <p class="muted">Alle Daten des Mandanten auf diesem Knoten, einmal am Tag gemessen
     (dieselbe Zahl wie im Wochenbericht), die letzten 90 Messtage.</p>
</div>

{{ detail }}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Instanzen</h2>
{% if rows %}
<table class="thv">
  <tr><th>Instanz</th><th>Status</th><th>App</th><th>Daten</th><th>Anfragen/h</th>
      <th>Ø Dauer</th><th>Raus/h</th><th>CPU</th><th>Speicher</th><th>Neustarts</th></tr>
  {% for r in rows %}
  <tr class="rowlink{{ ' active' if r.key == chosen }}">
    <td><a class="rowaction" href="/instances/{{ r.key }}">{{ r.name }}</a><br>
        <a class="muted" href="/health?i={{ r.key|urlencode }}#verlauf-instanz">Verlauf</a></td>
    <td title="{{ r.detail }}"><span class="dot {{ r.state }}"></span>{{ r.label }}</td>
    <td>{{ r.app_name }} <span class="muted">v{{ r.version }}</span>
        {% if r.channel == 'test' %}<span class="badge test">Test</span>{% endif %}</td>
    <td>{{ r.data }}<br>{{ r.spark_disk|safe }}</td>
    <td>{% if r.req is none %}<span class="muted">—</span>{% else %}{{ r.req }}{% if r.err %}
        <span class="badge todo" title="Antworten 5xx">{{ r.err }}</span>{% endif %}{% endif %}<br>{{ r.spark_req|safe }}</td>
    <td>{% if r.ms is none %}<span class="muted">—</span>{% else %}{{ r.ms }} ms{% endif %}</td>
    <td>{{ r.out }}</td>
    <td>{% if r.cpu is none %}<span class="muted">—</span>{% else %}{{ r.cpu }} %{% endif %}<br>{{ r.spark_cpu|safe }}</td>
    <td>{% if r.mem is none %}<span class="muted">—</span>{% else %}{{ r.mem }} MB{% endif %}<br>{{ r.spark_mem|safe }}</td>
    <td>{{ r.restarts }}{% if r.oom %} <span class="badge todo">Speicher voll</span>{% endif %}</td>
  </tr>
  {% endfor %}
</table>
{% else %}<p class="muted">Dieser Mandant hat keine Instanzen.</p>{% endif %}
<p class="muted">Anfragen, Dauer und „Raus“: die letzte Stunde über die öffentlichen
   Adressen{% if traffic_at %}, Stand {{ traffic_at }} UTC{% endif %} — Aufrufe über das LAN zählt der
   Knoten nicht. CPU (in % eines Kerns), Speicher und Daten: die letzte Messung
   des Verlaufs je Instanz (jede Minute, die Daten alle 15 Minuten, RFC-0108);
   die kleinen Kurven zeigen die letzten 24 Stunden. „Verlauf“ öffnet die
   Diagramme einer Instanz.</p>
</div>
"""

HEALTH_BODY = """
<h1>Gesundheit</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{{ mx_style }}{{ mx }}
{% if ranked and (ranked.cpu or ranked.mem or ranked.growth) %}
<div class="card" id="kosten">
  <h2>Was kostet am meisten</h2>
  <p class="muted">Je Instanz über das Fenster „{{ window_label }}“ (die Knöpfe oben):
     mittlere CPU in % eines Kerns, mittlerer Speicher, Wachstum der Daten (RFC-0108).</p>
  <div class="vl-row">
  {% for field, head in (("cpu", "CPU"), ("mem", "Speicher"), ("growth", "Daten-Wachstum")) %}
  <div class="vl-cell">
    <div class="vl-head"><span>{{ head }}</span></div>
    {% if ranked[field] %}
    <table class="vl-tab">
      {% for r in ranked[field] %}<tr><td><a href="/instances/{{ r.key }}?tab=diagnose#verlauf">{{ r.name }}</a>
        <span class="muted">{{ r.tenant }}</span></td>
        <td>{{ fmt_i("disk" if field == "growth" else field, r[field]) }}</td></tr>{% endfor %}
    </table>
    {% else %}<p class="muted">noch keine Werte</p>{% endif %}
  </div>
  {% endfor %}
  </div>
</div>
{% endif %}
<div class="card">
  <h2>Knoten</h2>
  <table>
    <tr><th>Wert</th><th>Status</th><th>Details</th></tr>
    {% for n in node %}
    <tr><td>{{ n.name }}</td>
        <td><span class="dot {{ n.state }}"></span>{{ n.label }}</td>
        <td class="muted">{{ n.detail }}</td></tr>
    {% endfor %}
  </table>
  {% if is_server_admin %}
  <details><summary>Name im Verbund ändern</summary>
  <form method="post" action="/node/identity">
    <p class="muted">Wie wir diesen Knoten intern führen — nicht extern bekannt. Der Alias steht in
       Betreffzeilen der Meldungen (<code>[alias] …</code>), in Archivnamen und im Flottenstatus;
       der Ort ist das Präfix im Topic-Baum (<code>de/datacenter1/group3</code>), Tags gruppieren quer
       dazu. Leer = Rechnername bzw. nichts.</p>
    <p><label>Alias <input name="alias" value="{{ ident.alias if ident.alias_set else '' }}"
         placeholder="{{ ident.default }}" pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]" style="max-width:14rem"></label>
       <label>Ort <input name="place" value="{{ ident.place }}" placeholder="de/datacenter1/group3"
         style="max-width:20rem"></label>
       <label>Tags <input name="tags" value="{{ ident.tags|join(', ') }}" placeholder="kunde-x, test"
         style="max-width:20rem"></label></p>
    <button class="btn">Speichern</button>
  </form>
  </details>
  {% endif %}
</div>
{# oaap.core.updates 2.6.2: the same three lines the CLI prints, with
   the recommendation on every line that is not fine. #}
<div class="card{% if care_warn %} warn{% endif %}">
  <h2>Pflegestand</h2>
  <ul class="care">
  {% for s, t in care %}<li><span class="dot {{ s }}"></span>{{ t }}</li>{% endfor %}
  </ul>
  <p class="muted">{% if care_when %}Gemessen {{ care_when }} UTC auf der Maschine
     (der Minutenlauf misst alle zehn Minuten neu).{% endif %}
     Einstellungen an der Maschine: <code>sudo oaap node care auto-updates on</code>,
     <code>sudo oaap node care reboot-window HH:MM | off</code>,
     <code>sudo oaap node care protect &lt;instanz&gt; --reason …</code>,
     <code>sudo oaap node care reboot at 'YYYY-MM-DD HH:MM' --reason …</code>.</p>
</div>
{% if upg %}
{# RFC-0139 stage 3 (D8): server_admin at the node's own address only. #}
<div class="card" id="updates">
  <h2>Updates</h2>
  {% if job %}<p class="{{ 'err' if job.failed else 'ok' if job.done else 'muted' }}" style="white-space:pre-wrap">{{ job.text }}</p>{% endif %}
  {% if upg.running %}
  <p><b>Ein Update läuft</b> (seit {{ upg.run.started }}, von {{ upg.run.who }}{% if upg.run.docker %}, mit Docker{% endif %}).
     Zuerst die Sicherung, dann apt, dann die Prüfung, ob alle Apps wieder laufen.
     {% if upg.run.docker %}Während Docker neu startet, ist auch dieses Portal etwa eine Minute weg — die Seite versucht es weiter.{% endif %}</p>
  {% if upg.log %}<pre style="max-height:18rem;overflow:auto;font-size:.85rem">{{ upg.log }}</pre>{% endif %}
  {% elif upg.run and upg.run.text %}
  <p class="{{ 'ok' if upg.run.result == 'ok' else 'err' }}">Letzter Lauf {{ upg.run.finished }} von {{ upg.run.who }}: {{ upg.run.text }}</p>
  {% endif %}
  {% if not upg.running %}
  {% if upg.packages %}
  <p>{{ upg.packages|length }} Paket(e) warten{% if upg.measured %} (gezählt {{ upg.measured }}){% endif %}.
     Sicherheitsupdates spielt der Knoten ohnehin selbst ein; hier geht alles Wartende auf einmal.</p>
  {% for g in upg.groups %}
  <details{% if g.kind != 'other' or upg.packages|length < 15 %} open{% endif %}><summary>{{ g.title }} ({{ g.rows|length }})</summary>
  <table><tr><th>Paket</th><th>installiert</th><th>neu</th><th>Quelle</th></tr>
  {% for r in g.rows %}<tr><td><code>{{ r.package }}</code></td><td class="muted">{{ r.installed }}</td><td>{{ r.version }}</td><td class="muted">{{ r.archive }}</td></tr>{% endfor %}
  </table></details>
  {% endfor %}
  <form method="post" action="/health/upgrade/run"
        onsubmit="var d=this.docker&&this.docker.checked;return confirm('Updates jetzt einspielen? Zuerst läuft eine Sicherung (einige Minuten).'+(d?' Mit Docker starten ALLE Apps dieses Servers einmal neu, etwa eine Minute — auch dieses Portal.':''))">
    {% if upg.docker_count %}
    <p><label><input type="checkbox" name="docker" value="1">
       Docker mit aktualisieren ({{ upg.docker_count }} Paket(e)) — alle Apps starten dabei einmal neu (etwa eine Minute)</label></p>
    {% endif %}
    <button class="btn">Jetzt einspielen</button>
  </form>
  {% else %}
  <p>Keine Pakete warten{% if upg.measured %} (gezählt {{ upg.measured }}){% endif %}.</p>
  {% endif %}
  <form method="post" action="/health/upgrade/measure" style="margin-top:.5rem"><button class="secondary">Neu zählen</button></form>
  <p class="muted">Dasselbe an der Maschine: <code>sudo oaap node care upgrade [--docker]</code>.
     Ein neuer Kernel startet den Server nicht sofort neu — das übernimmt die Neustartplanung (Pflegestand).</p>
  {% endif %}
  {% if upg.running or (job and not job.done) %}<script>setTimeout(function(){location.reload();}, 5000);</script>{% endif %}
</div>
{% endif %}
<div class="card">
  <h2>Kernservices</h2>
  <table>
    <tr><th>Service</th><th>Status</th><th>Details</th></tr>
    {% for s in core %}
    <tr><td>{{ s.name }}</td>
        <td><span class="dot {{ s.state }}"></span>{{ s.label }}</td>
        <td class="muted">{{ s.detail }}</td></tr>
    {% endfor %}
  </table>
</div>
<div class="card">
  <h2>Apps</h2>
  {% if apps %}
  <table>
    <tr><th>App</th><th>Instanz</th><th>Kanal</th><th>Status</th><th>Details</th></tr>
    {% for a in apps %}
    <tr><td>{{ a.name }} <span class="muted">v{{ a.version }}</span></td>
        <td>{{ a.instance }}</td>
        <td><span class="badge {{ a.channel }}">{{ a.channel_label }}</span></td>
        <td><span class="dot {{ a.state }}"></span>{{ a.label }}</td>
        <td class="muted">{{ a.detail }}</td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Keine Apps installiert.</p>{% endif %}
</div>
{% if dns and dns.rows %}
<div class="card">
  <h2>Veröffentlichte Namen</h2>
  <table>
    <tr><th>Name</th><th>Gehört zu</th><th>Löst auf nach</th><th>Status</th></tr>
    {% for d in dns.rows %}
    <tr><td>{{ d.name }}</td>
        <td class="muted">{{ d.what }}</td>
        <td class="muted">{{ d.resolved }}</td>
        <td><span class="dot {{ d.state }}"></span>{{ d.label }}</td></tr>
    {% endfor %}
  </table>
  {% if dns.note %}<p class="muted">{{ dns.note }}</p>{% endif %}
  {% if dns.public_ip %}
  <p class="muted">Öffentliche Adresse dieses Knotens: <strong>{{ dns.public_ip }}</strong>
     — ermittelt über {{ dns.source }}. Diese eine Anfrage nach außen ist
     nötig, um „zeigt der Name noch hierher?" beantworten zu können; sie
     entfällt, sobald der Knoten keinen Namen mehr veröffentlicht.</p>
  {% elif not dns.note %}
  <p class="muted">Die eigene öffentliche Adresse war nicht zu ermitteln —
     ohne sie lässt sich nur sagen, ob die Namen überhaupt auflösen.</p>
  {% endif %}
  <p class="muted">Zuletzt geprüft: {{ dns.when[:19].replace("T", " ") }} UTC
     (höchstens halbstündlich). „Zeigt woanders hin" heißt fast immer:
     Die öffentliche Adresse hat sich geändert und der DynDNS-Eintrag
     hinkt hinterher.</p>
</div>
{% endif %}
{% if is_server_admin and not (cx and (cx.tunnels or cx.connectors or cx.exposures)) %}
<div class="card" id="tunnel-einrichten">
  <h2>Tunnel (Connector)</h2>
  <p class="muted">Kein Tunnel eingerichtet. Ein innerer Knoten (ohne öffentliche Adresse) kann über
     einen Tunnel Ziele für einen äußeren anbieten. <a href="/connector">Einrichten →</a></p>
</div>
{% endif %}
{% if cx and (cx.tunnels or cx.connectors or cx.exposures) %}
<div class="card" id="freigaben">
  <h2>Tunnel (Connector)</h2>
  {% if is_server_admin %}<p><a href="/connector">Schlüssel, Connectoren und Angebote einrichten →</a></p>{% endif %}
  <p class="muted">Ein <strong>innerer</strong> Knoten baut von sich aus einen
     Tunnel zu einem <strong>äußeren</strong> auf und bietet dort benannte
     Ziele an. Der äußere Knoten sieht nur die Namen der Angebote, nie ihre
     Adressen (oaap.net.connector).</p>
  {% if not cx.reported %}<p class="err">Der Verbindungsdienst meldet {% if cx.stale %}seit
     {{ cx.stale|replace("T", " ")|replace("Z", " UTC") }} nichts mehr — was zuletzt
     verbunden war, gilt als getrennt{% else %}keinen Zustand{% endif %} — läuft
     <code>oaap-connect-1</code>?</p>{% endif %}
  {% if cx.connectors %}
  <h3>Dieser Knoten wählt hinaus</h3>
  <table class="mini">
    <tr><th>Connector</th><th>Zustand</th><th>Angebote</th></tr>
    {% for c in cx.connectors %}
    <tr>
      <td><code>{{ c.label }}</code><br><span class="muted">{{ c.endpoint }}</span>
          {% if c.plain %}<br><strong>unverschlüsselt (http)</strong>{% endif %}</td>
      <td>{% if c.paused %}<span class="dot warn"></span>pausiert
          {% elif not c.key %}<span class="dot err"></span>Schlüssel fehlt
          {% elif c.connected %}<span class="dot ok"></span>verbunden seit {{ c.since }}
          {% else %}<span class="dot err"></span>nicht verbunden
            {% if c.last_error %}<br><span class="muted">{{ c.last_error }}</span>{% endif %}
            {% if c.next_attempt %}<br><span class="muted">nächster Versuch {{ c.next_attempt }}</span>{% endif %}
          {% endif %}</td>
      <td>{% for o in c.offers %}<code>{{ o.name }}</code> → {{ o.to }}
            {% if o.path %}<span class="muted">nur unter {{ o.path }}</span>{% endif %}
            {% if o.methods %}<span class="muted">{{ o.methods|join(", ") }}</span>{% endif %}<br>
          {% else %}<span class="muted">bietet nichts an</span>{% endfor %}</td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted">Pausieren schließt den Tunnel sofort, und der äußere Knoten
     kann ihn nicht wieder öffnen: <code>oaap connector pause &lt;label&gt;</code></p>
  <h3>Freigaben, die dieser Knoten angefragt hat</h3>
  {% set asked = [] %}
  {% for c in cx.connectors %}{% for x in c.exposures %}{% if asked.append((c, x)) %}{% endif %}{% endfor %}{% endfor %}
  {% if asked %}
  <table class="mini">
    <tr><th>Ziel</th><th>Adresse</th><th>Zugriff</th><th>Bis (UTC)</th>{% if cx.can_edit %}<th></th>{% endif %}</tr>
    {% for c, x in asked %}
    <tr>
      <td><code>{{ x.target }}</code><br><span class="muted">über {{ c.label }}, {{ x.ref }}{% if x.by %}, von {{ x.by }}{% endif %}</span></td>
      <td>{% if x.url %}<code>{{ x.url }}</code>
          {% elif x.error %}<span class="dot err"></span>abgelehnt: {{ x.error }}
          {% elif x.ended %}<span class="dot warn"></span>beendet ({{ x.ended }})
          {% else %}<span class="dot warn"></span><span class="muted">noch keine Antwort des äußeren Knotens</span>{% endif %}</td>
      <td>{% if x.public %}<span class="dot warn"></span><strong>öffentlich</strong> (ohne Anmeldung)
          {% else %}<span class="dot ok"></span>hinter der Anmeldung{% endif %}</td>
      <td>{{ x.expires }}</td>
      {% if cx.can_edit %}
      <td>
        <form method="post" action="/exposures" style="display:inline">
          <input type="hidden" name="connector" value="{{ c.label }}">
          <input type="hidden" name="ref" value="{{ x.ref }}">
          <select name="ttl" aria-label="Neue Frist ab jetzt">
            <option value="2h">2 Stunden</option><option value="8h" selected>8 Stunden</option>
            <option value="1d">1 Tag</option><option value="7d">7 Tage</option></select>
          <button name="op" value="extend" class="secondary">Verlängern</button>
          <button name="op" value="unexpose" class="secondary">Beenden</button>
        </form>
      </td>
      {% endif %}
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="muted">Keine. Eine Freigabe gibt <strong>ein</strong> Ziel für begrenzte
     Zeit unter einem zufälligen Namen ins Internet — der äußere Knoten wählt den
     Namen und erfährt die Adresse des Ziels nie.</p>
  {% endif %}
  {% if cx.can_edit %}
  {% set live = cx.connectors|rejectattr("paused")|list %}
  {% if live %}
  <form method="post" action="/exposures" style="margin-top:1rem">
    <input type="hidden" name="op" value="open">
    <label>Ziel (Adresse, die <em>dieser</em> Knoten erreicht)
      <input type="text" name="target" placeholder="http://192.168.178.20:3000" required
             style="max-width:22rem"></label>
    <label>Über den Connector
      <select name="connector">{% for c in live %}<option value="{{ c.label }}">{{ c.label }}</option>{% endfor %}</select></label>
    <label>Frist
      <select name="ttl">
        <option value="30m">30 Minuten</option><option value="2h">2 Stunden</option>
        <option value="8h" selected>8 Stunden</option><option value="1d">1 Tag</option>
        <option value="7d">7 Tage</option></select></label>
    <label><input type="checkbox" name="public" value="1">
      <strong>Öffentlich</strong> — ohne Anmeldung, jeder mit dem Link</label>
    <p class="muted">Ohne Haken kommt nur hinein, wer sich beim äußeren Knoten als
       Mitglied des Mandanten dieses Connectors anmeldet. Eine öffentliche Freigabe
       ist gebremst (120 Aufrufe je Minute und Adresse) und läuft in jedem Fall ab.
       Nicht freigegeben werden können die Dienste dieser Plattform und
       <code>localhost</code>. Die Zeile im Protokoll des Mandanten nennt dich, die
       Adresse des Ziels steht nicht darin.</p>
    <button>Freigabe öffnen</button>
  </form>
  {% else %}
  <p class="muted">Ohne einen Connector, der nicht pausiert ist, gibt es nichts, worüber
     eine Freigabe geöffnet werden könnte.</p>
  {% endif %}
  {% endif %}
  {% endif %}
  {% if cx.exposures %}
  <h3>Freigaben (öffentliche Zufallsnamen)</h3>
  <table class="mini">
    <tr><th>Adresse</th><th>Mandant</th><th>Zugriff</th><th>Geöffnet von</th><th>Bis (UTC)</th>{% if cx.can_edit %}<th></th>{% endif %}</tr>
    {% for e in cx.exposures %}
    <tr>
      <td><code>{{ cx.scheme }}://{{ e.host }}/</code>
          {% if not e.connected %}<br><span class="muted">Gegenstelle gerade nicht verbunden</span>{% endif %}</td>
      <td>{{ e.tenant }}</td>
      <td>{% if e.public %}<span class="dot warn"></span><strong>öffentlich</strong> (ohne Anmeldung, gebremst)
          {% else %}<span class="dot ok"></span>hinter der Anmeldung{% endif %}
          <br><span class="muted">{{ e.calls }} Aufrufe</span></td>
      <td>{{ e.by }}</td>
      <td>{{ e.expires }}</td>
      {% if cx.can_edit %}
      <td>
        <form method="post" action="/exposures" style="display:inline">
          <input type="hidden" name="op" value="close">
          <input type="hidden" name="name" value="{{ e.name }}">
          <button class="secondary">Schließen</button>
        </form>
      </td>
      {% endif %}
    </tr>
    {% endfor %}
  </table>
  <p class="muted">{{ cx.certs_week }} Namen in den letzten 7 Tagen geöffnet; Let's
     Encrypt stellt höchstens {{ cx.certs_limit }} Zertifikate je Domain und
     Woche aus. „Schließen" beendet die Freigabe und hält den Namen davon ab,
     wiederaufgenommen zu werden (auch: <code>oaap connect exposure close &lt;name&gt;</code>).</p>
  {% endif %}
  {% if cx.tunnels %}
  <h3>Hier wählen innere Knoten ein</h3>
  <table class="mini">
    <tr><th>Tunnel</th><th>Zustand</th><th>Angebote</th><th>Genutzt von</th></tr>
    {% for t in cx.tunnels %}
    <tr>
      <td><code>{{ t.label }}</code><br><span class="muted">Mandant {{ t.tenant }}</span></td>
      <td>{% if t.connected %}<span class="dot ok"></span>verbunden seit {{ t.since }}
            <br><span class="muted">von {{ t.remote }}</span>
          {% else %}<span class="dot err"></span>nicht verbunden{% endif %}</td>
      <td>{% for o in t.offers %}<code>{{ o }}</code> {% else %}<span class="muted">–</span>{% endfor %}</td>
      <td>{% for d in t.used_by %}<code>{{ d }}</code> {% else %}<span class="muted">keine Destination</span>{% endfor %}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}
</div>
{% endif %}
{% if reach and reach.rows %}
<div class="card">
  <h2>Direkte Ports (Erreichbarkeit)</h2>
  <table>
    <tr><th>Endpunkt</th><th>Instanz</th><th>Port</th><th>Prüfung</th><th>Status</th></tr>
    {% for r in reach.rows %}
    <tr><td>{{ r.name or "–" }}</td>
        <td class="muted">{{ r.instance }}</td>
        <td class="muted">{{ r.host_port }}/{{ r.protocol }}</td>
        <td class="muted">{% if r.how %}{{ r.how }}{% else %}–{% endif %}</td>
        <td><span class="dot {{ r.state }}"></span>{{ r.label }}</td></tr>
    {% endfor %}
  </table>
  {% if reach.note %}<p class="muted">{{ reach.note }}</p>{% endif %}
  <p class="muted">Geprüft wird per <strong>Selbstverbindung</strong> zur eigenen
     öffentlichen Adresse{% if reach.public_ip %} ({{ reach.public_ip }}, ermittelt
     über {{ reach.source }}){% endif %} — TCP direkt, UDP per STUN-Anfrage
     (die jeder WebRTC-Medienserver beantwortet). <strong>„Erreichbar"</strong>
     heißt: Der Port antwortet an der öffentlichen Adresse. <strong>„Von hier
     nicht bestätigt"</strong> ist bewusst <em>kein</em> Fehler — ein Router,
     der Verbindungen zur eigenen öffentlichen Adresse nicht zurückschleift
     (kein Hairpin), lässt eine funktionierende Freigabe von hier aus stumm
     erscheinen. Die endgültige Bestätigung von außen liefert erst der
     Reflektor (RFC-0015, Stufe 2); bis dahin gilt: mit einem echten Client
     gegentesten.</p>
  <p class="muted">Zuletzt geprüft: {{ reach.when[:19].replace("T", " ") }} UTC
     (höchstens halbstündlich).</p>
</div>
{% endif %}
{% if braked %}
<div class="card">
  <h2>Gebremste Anfragen ({{ braked.hours }} Stunden)</h2>
  {% if braked.error %}
  <p class="muted">Der Zähler war nicht abrufbar.</p>
  {% else %}
  <table>
    <tr><th>Instanz</th><th>Abgewiesen</th><th>Wer, wann</th><th>Zuletzt</th></tr>
    {% for b in braked.rows %}
    <tr><td>{{ b.instance }}</td>
        <td>{% if b.count %}<span class="dot warn"></span>{{ b.count }}{% else %}<span class="dot ok"></span>0{% endif %}</td>
        <td class="muted">{{ b.who }}</td>
        <td class="muted">{{ b.last }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}
  <p class="muted">Gezählt wird, wie oft die Mengenbremse eine Anfrage an
     eine öffentliche Route abgewiesen hat (HTTP 429). Das ist eine
     Mengenbremse und <strong>keine Zugangskontrolle</strong> — dauerhaft
     hohe Zahlen heißen: nachsehen, wer da klopft, und die App selbst
     absichern. Wenige Adressen in wenigen Minuten sind meist ein Scanner,
     viele Adressen über Stunden echte Last. Adressen werden nicht
     gespeichert, nur gezählt. Einstellbar je Instanz auf deren Objektseite.</p>
</div>
{% endif %}
{% if guarded %}
<div class="card{% if guarded.found %} warn{% endif %}">
  <h2>Geheimnisdateien</h2>
  {% if guarded.found %}
  <p class="err">{{ guarded.found|length }} Instanz{{ "en geben" if guarded.found|length > 1 else " gibt" }}
     auf direkte Anfrage eine Datei heraus, die nie öffentlich sein darf:</p>
  <ul>{% for f in guarded.found %}<li><strong>{{ f.instance }}</strong> {{ f.path }} — {{ f.why }}</li>{% endfor %}</ul>
  <p class="muted">Das Gateway weist diese Pfade ab, aber die Datei liegt im Auslieferungsverzeichnis
     der App: aus Abbild bzw. Speicher entfernen, neu ausrollen, Zugangsdaten darin austauschen.</p>
  {% else %}
  <p><span class="dot ok"></span>Keine Instanz gibt eine Geheimnisdatei heraus{% if guarded.when %}
     <span class="muted">— geprüft {{ guarded.when }}, {{ guarded.n }} Instanzen</span>{% endif %}.</p>
  {% endif %}
  {% if guarded.rows %}
  <table>
    <tr><th>Instanz</th><th>Abgewiesen (24 h)</th><th>Wer, wann</th></tr>
    {% for b in guarded.rows %}<tr><td>{{ b.instance }}</td><td>{{ b.count }}</td><td class="muted">{{ b.who }}</td></tr>{% endfor %}
  </table>
  {% endif %}
  <p class="muted">Anfragen nach <code>.env</code>, <code>.git/</code>, Schlüsseln, Zugangsdateien,
     Datenbank-Abzügen u. a. beantwortet das Gateway selbst mit 404 — für jede Instanz, ob die Datei
     existiert oder nicht. Einmal täglich fragt der Knoten jede Instanz direkt nach diesen Dateien
     (<code>sudo oaap guard status</code>). Ausnahmen je Instanz: <code>sudo oaap guard allow</code>.</p>
</div>
{% endif %}
{% if deploys %}
<div class="card">
  <h2>KI-Deployments (Deploy-Hook)</h2>
  <table>
    <tr><th>Zeit (UTC)</th><th>Instanz</th><th>Version</th><th>Commit</th><th>Ergebnis</th></tr>
    {% for d in deploys %}
    <tr><td>{{ d.when }}</td>
        <td>{{ d.instance }}</td>
        <td>{{ d.version }}</td>
        <td class="muted">{{ d.revision or "–" }}</td>
        <td><span class="dot {{ 'ok' if d.ok else 'err' }}"></span>{{ d.message }}</td></tr>
    {% endfor %}
  </table>
</div>
{% endif %}
{% if ext %}
<div class="card">
  <h2>Externer Zugriff</h2>
  <p><strong>{{ ext.host }}</strong> <span class="muted">— Portal:
  https://{{ ext.host }}/ · Apps: https://&lt;instanz&gt;.{{ ext.host }}/</span></p>
  {% if ext.last %}
  <p><span class="dot ok"></span>Letzter Aufruf: <strong>{{ ext.last.when }}</strong>
     <span class="muted">— {{ ext.last.host }} (HTTP {{ ext.last.status }})
     von {{ ext.last.ip }}</span></p>
  {% else %}
  <p><span class="dot unknown"></span><span class="muted">Noch kein Aufruf
  protokolliert — Zertifikate und Erreichbarkeit brauchen die
  Portfreigaben 80 und 443 im Router auf diesen Knoten.</span></p>
  {% endif %}
</div>
{% endif %}
<div class="card">
  <h2>Sicherung</h2>
  {% if bk.cls.class %}<p><span class="dot {{ 'warn' if bk.cls.class != 'offsite' else 'ok' }}"></span>Art:
     <strong>{{ bk.cls.word }}</strong>{% if bk.cls.reason %} <span class="muted">— Grund:
     {{ bk.cls.reason }}</span>{% endif %}</p>{% endif %}
  {% if bk.cls.skip_test %}<p class="muted">Test-Instanzen werden nicht gesichert und stehen
     während des Kopierens nicht still.</p>{% endif %}
  {% if bk.running %}
  <p><span class="dot warn"></span><strong>Läuft seit {{ bk.running.since }}</strong>
     <span class="muted">— währenddessen stehen die Apps dieses Knotens für
     die Dauer des Kopierens still.</span></p>
  {% elif bk.last and bk.last.ok %}
  <p><span class="dot ok"></span>Zuletzt <strong>{{ bk.last.when }}</strong>
     <span class="muted">— {{ bk.last.size }}, {{ bk.last.instances }} Instanz(en),
     Apps standen <strong>{{ bk.last.downtime }}</strong> still
     (Lauf insgesamt {{ bk.last.total }}).</span></p>
  {% elif bk.last %}
  <p><span class="dot err"></span><strong>Fehlgeschlagen</strong>
     {{ bk.last.when }} <span class="muted">— {{ bk.last.message }}</span></p>
  <p class="muted">Ein fehlgeschlagener Lauf hinterlässt kein Archiv — es gibt
     also nichts, was fälschlich nach einer Sicherung aussieht. Die vorige
     Sicherung liegt unverändert da.</p>
  {% else %}
  <p><span class="dot unknown"></span><strong>Auf diesem Knoten wurde noch nie
     gesichert.</strong></p>
  {% endif %}

  {% if bk.schedule %}
  <p><span class="dot {{ 'ok' if bk.schedule.next else 'warn' }}"></span>Geplant:
     täglich <strong>{{ bk.schedule.at }}</strong>
     {% if bk.schedule.next %}<span class="muted">— nächster Lauf
     {{ bk.schedule.next }}</span>{% else %}<span class="muted">— aber der
     Zeitgeber meldet keinen nächsten Lauf; bitte nachsehen</span>{% endif %}</p>
  <p class="muted">Ziel <code>{{ bk.schedule.target }}</code>, die
     {{ bk.schedule.keep }} neuesten Archive bleiben hier liegen.</p>
  {% elif bk.off %}
  <p><span class="dot warn"></span><strong>Zeitplan ist ausgeschaltet</strong>
     <span class="muted">— es läuft nichts von allein.</span></p>
  {% else %}
  <p><span class="dot unknown"></span><span class="muted">Kein Zeitplan
     eingerichtet — es läuft nichts von allein. Eingerichtet wird er an der
     Maschine mit <code>sudo bash ops/install-backup-timer.sh</code>.</span></p>
  {% endif %}

  {% if bk.can_edit %}
  <form method="post" action="/backup/schedule" style="margin-top:1rem">
    <label>Uhrzeit (24 h)
      <input type="text" name="at" value="{{ bk.at }}" pattern="[0-2][0-9]:[0-5][0-9]"
             placeholder="03:30" style="max-width:8rem"></label>
    <p class="muted"><strong>Zu dieser Uhrzeit stehen alle Apps dieses
       Knotens still.</strong>
       {% if bk.downtime %}Beim letzten Lauf <em>auf dieser Maschine</em>
       waren das <strong>{{ bk.downtime }}</strong>{% if bk.instances %} für
       {{ bk.instances }} Instanz(en){% endif %} — mit wachsenden Daten wird
       es mehr.{% else %}Wie lange, weiß dieser Knoten noch nicht: Er hat
       noch nie gesichert. Die Zahl steht nach dem ersten Lauf hier, und nur
       seine eigene zählt.{% endif %}</p>
    <label>Archive, die auf diesem Knoten liegen bleiben
      <input type="number" name="keep" value="{{ bk.keep }}" min="1" max="30"
             style="max-width:6rem"></label>
    <p class="muted">Nicht null: Ein Archiv, das sofort nach der Übertragung
       verschwindet, lässt bei einer stillen Beschädigung der Kopie nichts
       übrig.</p>
    <button>Zeitplan speichern</button>
    <button name="op" value="{{ 'on' if bk.off else 'off' }}" class="secondary"
            >{{ 'Wieder einschalten' if bk.off else 'Ausschalten' }}</button>
  </form>
  <p class="muted"><strong>Nicht einstellbar, und das mit Absicht:</strong>
     wohin gesichert wird. Ein Archiv enthält jedes Geheimnis dieser
     Maschine — wo es landet, wird an der Maschine entschieden, nicht in
     einem Formular im Netz.</p>
  {% endif %}

  {% if bk.pulls %}
  <h3 style="margin:1.2rem 0 .4rem;font-size:1rem">Von hier abgeholt</h3>
  <p class="muted" style="margin:0 0 .6rem">Was dieser Knoten von anderen
     geholt hat. Ob eine Kopie ankam und ob die Prüfsumme stimmte, weiß nur
     die abholende Seite — deshalb steht es hier und nicht dort.</p>
  <table>
    <tr><th>Knoten</th><th>Zuletzt</th><th>Prüfsumme</th><th>Generationen</th></tr>
    {% for p in bk.pulls %}
    <tr><td><strong>{{ p.node }}</strong></td>
        <td><span class="dot {{ 'ok' if p.ok else 'err' }}"></span>{{ p.when }}
            <span class="muted">— {{ p.message }}</span></td>
        <td>{{ p.checksum }}</td>
        <td class="muted">{{ p.generations }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if bk.elsewhere %}
  <p class="muted" style="margin-top:1rem">Ob die Sicherungen dieses Knotens
     woanders angekommen sind, steht auf dem Knoten, der sie abholt — dieser
     hier kann es nicht wissen und behauptet es deshalb nicht.</p>
  {% endif %}
</div>
<p class="muted">Geprüft wird aus Sicht des Portals über das interne
Netz. Landschafts-Gesundheit (Worker-Knoten) folgt mit RFC-0003.</p>
"""

# Floorplan "Listenbericht" — one catalogue across all enabled sources,
# with the source and its trust class on every entry (RFC-0012 §6).
STORE_BODY = """
<style>
  .filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));
       gap:.2rem .8rem;align-items:end}
  .filters label{font-size:.82rem;color:var(--oaap-muted);display:block}
  .filters select,.filters input{margin:.2rem 0 .6rem}
  .storecard{display:flex;flex-direction:column}
  .storecard .badges{display:flex;gap:.3rem;flex-wrap:wrap;margin:.5rem 0 0}
  .storecard .src{margin-top:auto;padding-top:.6rem;font-size:.78rem;
       color:var(--oaap-muted)}
  .icon{width:2rem;height:2rem;border-radius:.35rem;object-fit:contain;flex:none}
</style>
<div class="pagehead"><h1>Store</h1>
  <span><span class="muted" style="margin-right:.8rem">{{ apps|length }} von
    {{ total }} Apps</span>{% if can_sources %}<a class="btn"
    href="/store/sources">Quellen</a>{% endif %}</span></div>
{% if msg %}
<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>
{% endif %}
{% for e in errors %}
<div class="card"><p class="err" style="margin:0"><strong>{{ e.name }}</strong>
  nicht lesbar: {{ e.error }}</p>
  <p class="muted" style="margin:.3rem 0 0">{{ e.url }}</p></div>
{% endfor %}
{% if care_counts.newer or care_counts.security %}
<div class="card warn"><p style="margin:0">Deine Instanzen:
  {% if care_counts.newer %}<a href="/store?care=update">{{ care_counts.newer }}
    App{{ 's' if care_counts.newer != 1 }} mit Update</a>{% endif %}
  {% if care_counts.newer and care_counts.security %} · {% endif %}
  {% if care_counts.security %}<a href="/store?care=security">{{ care_counts.security }}
    App{{ 's' if care_counts.security != 1 }} mit offenen Sicherheitsmeldungen</a>{% endif %}
  {% if f.care %} — <a class="rowaction" href="/store">alle zeigen</a>{% endif %}</p></div>
{% endif %}
<div class="card"><p style="margin:0">Alle auf einmal:
  <a class="rowaction" href="/store/alle/update">Alle aktualisieren …</a> ·
  <a class="rowaction" href="/store/alle/promote">Alle getesteten übernehmen …</a> ·
  <a class="rowaction" href="/store/alle/rebuild">Alle neu bauen …</a> ·
  <a class="rowaction" href="/store/laeufe">Läufe</a>
  <span class="muted">— erst kommt der Plan, gestartet wird mit einem eigenen Knopf.</span></p></div>

<form class="card" method="get" action="/store">
  <div class="filters">
    <div style="grid-column:1/-1"><label for="q">Suche</label>
      <input id="q" name="q" value="{{ f.q }}"
             placeholder="Name, Kurztext, Beschreibung oder Hashtag"></div>
    <div><label for="categories">Kategorie</label>
      <select id="categories" name="categories"><option value="">alle</option>
      {% for o in opt_categories %}<option value="{{ o.value }}"
        {{ 'selected' if f.categories == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="app_class">Art</label>
      <select id="app_class" name="app_class"><option value="">alle</option>
      {% for o in opt_class %}<option value="{{ o.value }}"
        {{ 'selected' if f.app_class == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="audience">Zielgruppe</label>
      <select id="audience" name="audience"><option value="">alle</option>
      {% for o in opt_audience %}<option value="{{ o.value }}"
        {{ 'selected' if f.audience == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="maturity">Reifegrad</label>
      <select id="maturity" name="maturity"><option value="">alle</option>
      {% for o in opt_maturity %}<option value="{{ o.value }}"
        {{ 'selected' if f.maturity == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="trust">Vertrauen</label>
      <select id="trust" name="trust"><option value="">alle</option>
      {% for o in trusts %}<option value="{{ o.value }}"
        {{ 'selected' if f.trust == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="source">Quelle</label>
      <select id="source" name="source"><option value="">alle</option>
      {% for o in sources %}<option value="{{ o.value }}"
        {{ 'selected' if f.source == o.value }}>{{ o.label }}</option>{% endfor %}
      </select></div>
    <div><label for="license">Lizenz</label>
      <select id="license" name="license"><option value="">alle</option>
      {% for l in licenses %}<option value="{{ l }}"
        {{ 'selected' if f.license == l }}>{{ l }}</option>{% endfor %}
      </select></div>
    <div><label for="installed">Installiert</label>
      <select id="installed" name="installed"><option value="">egal</option>
        <option value="yes" {{ 'selected' if f.installed == 'yes' }}>ja</option>
        <option value="no" {{ 'selected' if f.installed == 'no' }}>nein</option>
      </select></div>
    <div><label for="care">Pflege</label>
      <select id="care" name="care"><option value="">egal</option>
      {% for k, l in care_labels.items() %}<option value="{{ k }}"
        {{ 'selected' if f.care == k }}>{{ l }}</option>{% endfor %}
      </select></div>
  </div>
  <label class="checkline"><input type="checkbox" name="all_profiles" value="1"
    {{ 'checked' if f.all_profiles }}> Auch Apps zeigen, die ein Profil
    erwarten, das dieser Knoten nicht hat{% if hidden_profile %}
    ({{ hidden_profile }}){% endif %}</label>
  <label class="checkline"><input type="checkbox" name="all_status" value="1"
    {{ 'checked' if f.all_status }}> Auch archivierte Apps zeigen{% if hidden_archived %}
    ({{ hidden_archived }}){% endif %}</label>
  <button>Filtern</button>
  {% if f.q or filtered %}<a class="rowaction" href="/store"
     style="margin-left:.8rem">Zurücksetzen</a>{% endif %}
</form>

{% if can_sideload %}
<div class="card">
  {% if sideload_on %}
  <p style="margin:0"><strong>Paket hochladen</strong> — eine App als
    ZIP-Datei direkt in eine Produktiv-Instanz, ohne Store-Liste
    (RFC-0037).</p>
  <p class="muted" style="margin:.3rem 0 .6rem">Geprüft wird vor dem
    Installieren: App, Version, Prüfsumme und der vollständige Rahmen.</p>
  <a class="btn" href="/sideload">Paket hochladen</a>
  {% else %}
  <p class="muted" style="margin:0">Ein eigenes ZIP-Paket ließe sich hier
    direkt in eine Produktiv-Instanz installieren — dieser Knoten hat das
    Profil <code>sideload</code> aber nicht. Eingeschaltet wird es an der
    Maschine mit <code>sudo oaap node add-profile sideload</code>
    (RFC-0037). Eine abwesende Möglichkeit wird erklärt, nicht
    versteckt.</p>
  {% endif %}
</div>
{% endif %}

{% if not apps %}
<div class="card"><p class="muted" style="margin:0">
  {% if total %}Kein Treffer — mit „Zurücksetzen" siehst Du wieder alles.
  {% else %}Keine App gefunden.{% if can_sources %} Store-Quellen verwaltet
  die Administration auf der Maschine: <code>sudo oaap store list</code>.
  {% endif %}{% endif %}</p></div>
{% endif %}
<div class="tiles">
  {% for a in apps %}
  <a class="tile storecard" href="/store/{{ a.source.id }}/{{ a.id }}">
    <div class="top">
      {% if a.icon %}<img class="icon" src="{{ a.icon }}" alt="">
      {% else %}
      <svg class="hexdot" viewBox="0 0 100 100" width="24" height="24" aria-hidden="true">
        <polygon points="50,6 71,18 71,42 50,54 29,42 29,18" fill="#2563eb"/>
        <polygon points="28,44 49,56 49,80 28,92 7,80 7,56" fill="none" stroke="#2563eb" stroke-width="5"/>
        <polygon points="72,44 93,56 93,80 72,92 51,80 51,56" fill="none" stroke="#2563eb" stroke-width="5"/></svg>
      {% endif %}
      <h3>{{ a.name }}</h3>
    </div>
    <p>{{ a.summary }}</p>
    <div class="badges">
      <span class="badge">v{{ a.version }}</span>
      {% if a.is_new %}<span class="badge">neu</span>{% endif %}
      {% if a.installed %}<span class="badge test">installiert ({{ a.installed }})</span>{% endif %}
      {% if a.update_count %}<span class="badge todo">Update für {{ a.update_count }}
        Instanz{{ 'en' if a.update_count != 1 }}</span>{% endif %}
      {% if a.open_count %}<span class="badge todo">{{ a.open_count }}
        Sicherheitsmeldung{{ 'en' if a.open_count != 1 }}</span>{% endif %}
      {% if a.maturity and a.maturity != 'stable' %}<span class="badge test">{{ a.maturity_label }}</span>{% endif %}
      {% if a.status == 'deprecated' %}<span class="badge test">veraltet</span>{% endif %}
      {% if a.status == 'archived' %}<span class="badge off">archiviert</span>{% endif %}
      {% if a.expert %}<span class="badge test">nur für Experten</span>{% endif %}
      {% if a.app_class == 'service' %}<span class="badge off">{{ a.class_label }}</span>{% endif %}
      {% if not a.profile_fit %}<span class="badge off">Profil {{ a.profiles|join(', ') }}</span>{% endif %}
      {% for c in a.category_labels %}<span class="badge off">{{ c }}</span>{% endfor %}
    </div>
    <div class="src">{{ a.source.name }} · {{ a.source.trust_label }}</div>
  </a>
  {% endfor %}
</div>
<p class="muted">Nennen mehrere Quellen dieselbe App, gewinnt die höchste
Vertrauensklasse — nicht die zuerst eingetragene Quelle (RFC-0012 §3).
{% if can_sources %}Quellen verwaltet die Administration auf der Maschine mit
<code>sudo oaap store list|add-source|remove-source|enable|disable|trust</code>.
{% else %}Welche Quellen dieser Knoten führt, entscheidet der Betreiber.{% endif %}</p>
"""

# Floorplan "Listenbericht" — store sources (RFC-0012 §7). server_admin
# only; every change goes through the host-side worker, like every other
# portal-side registry write.
STORE_SOURCES_BODY = """
<a class="back" href="/store?back=1">← Zurück zum Store</a>
<h1>Store-Quellen</h1>
{% if msg %}
<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>
{% endif %}
<div class="card">
  <table>
    <tr><th>Quelle</th><th>Vertrauen</th><th>Status</th><th></th></tr>
    {% for s in sources %}
    <tr>
      <td><strong>{{ s.name }}</strong>
        {% if s.shipped %}<span class="badge off">mitgeliefert</span>{% endif %}
        {% if s.review %}<span class="badge test">bitte prüfen</span>{% endif %}
        <br><span class="muted">{{ s.url }}</span>
        {% if s.origin %}<br><span class="muted">Herkunft: {{ s.origin }}</span>{% endif %}
        <br><span class="muted"><code>{{ s.id }}</code></span></td>
      <td><span class="badge {{ 'test' if s.trust != 'platform' }}">{{ s.trust_label }}</span></td>
      <td><span class="badge {{ '' if s.enabled else 'off' }}">{{ 'an' if s.enabled else 'aus' }}</span></td>
      <td>
        <form method="post" action="/store/sources" style="display:inline">
          <input type="hidden" name="op" value="{{ 'disable' if s.enabled else 'enable' }}">
          <input type="hidden" name="source_id" value="{{ s.id }}">
          <button style="padding:.35rem .8rem;min-height:0;font-size:.85rem">
            {{ 'Ausschalten' if s.enabled else 'Einschalten' }}</button>
        </form>
        <details style="margin-top:.4rem"><summary class="muted">Ändern</summary>
          <form method="post" action="/store/sources" style="margin:.5rem 0 0">
            <input type="hidden" name="op" value="rename">
            <input type="hidden" name="source_id" value="{{ s.id }}">
            <label>Anzeigename <input type="text" name="name" value="{{ s.name }}"></label>
            <button style="padding:.35rem .8rem;min-height:0;font-size:.85rem">Umbenennen</button>
          </form>
          {% if s.trust != 'platform' %}
          <form method="post" action="/store/sources" style="margin:.8rem 0 0">
            <input type="hidden" name="op" value="trust">
            <input type="hidden" name="source_id" value="{{ s.id }}">
            <label>Vertrauensklasse
              <select name="trust">
                <option value="verified" {{ 'selected' if s.trust == 'verified' }}>geprüft</option>
                <option value="unverified" {{ 'selected' if s.trust == 'unverified' }}>muss bestätigt werden</option>
              </select></label>
            <p class="muted" style="margin:0 0 .5rem">Auf „geprüft" zu heben
              heißt: Apps von hier installieren <strong>ohne Bestätigung</strong>,
              und diese Quelle sticht ungeprüfte, wenn mehrere dieselbe App
              führen. „Von uns" bleibt dem vorbehalten, was die Installation
              mitbringt.</p>
            <button style="padding:.35rem .8rem;min-height:0;font-size:.85rem">Klasse setzen</button>
          </form>
          {% else %}
          <p class="muted" style="margin:.5rem 0 0">„Von uns" ist nicht
            umstellbar — die Klasse gehört zur Auslieferung. Ausschalten oder
            entfernen geht.</p>
          {% endif %}
          <form method="post" action="/store/sources" style="margin:.8rem 0 0"
                onsubmit="return confirm('Quelle {{ s.id }} entfernen?')">
            <input type="hidden" name="op" value="remove">
            <input type="hidden" name="source_id" value="{{ s.id }}">
            <input type="hidden" name="confirm" value="{{ s.id }}">
            <button style="padding:.35rem .8rem;min-height:0;font-size:.85rem">Entfernen</button>
            {% if s.shipped %}<p class="muted" style="margin:.3rem 0 0">Diese
              Quelle wird mitgeliefert; die Entfernung wird gemerkt und von
              Updates nicht rückgängig gemacht.</p>{% endif %}
          </form>
        </details>
      </td>
    </tr>
    {% else %}
    <tr><td colspan="4" class="muted">Noch keine Quelle eingetragen.</td></tr>
    {% endfor %}
  </table>
</div>

<form method="post" action="/store/sources">
  <div class="card">
    <h2>Quelle hinzufügen</h2>
    <input type="hidden" name="op" value="add">
    <label>URL der Liste <input type="text" name="url" required
           placeholder="https://…/oaap-store.json"></label>
    <label>Anzeigename <input type="text" name="name"
           placeholder="z. B. Liste von Firma X"></label>
    <label>Herkunft <input type="text" name="origin"
           placeholder="wer sie veröffentlicht — wird unverändert angezeigt"></label>
    <label>Vertrauensklasse
      <select name="trust">
        <option value="unverified">muss bestätigt werden (Standard)</option>
        <option value="verified">geprüft — ich stehe für diese Liste ein</option>
      </select></label>
    <button>Hinzufügen</button>
  </div>
</form>
<p class="muted">Führen mehrere Quellen dieselbe App, gewinnt die höchste
Vertrauensklasse — innerhalb einer Klasse die Reihenfolge oben (RFC-0012 §3).
Dieselben Regeln prüft der Server noch einmal selbst; dieselbe Verwaltung
gibt es auf der Maschine mit <code>sudo oaap store …</code>.</p>
"""

# Floorplan "Objektseite" — one app in full. This page is the reason the
# list format carries presentation fields at all; without it they would
# be decoration (RFC-0012 §6).
STORE_APP_BODY = """
<style>
  .shots{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:.8rem}
  .shots figure{margin:0}
  .shots img{width:100%;border:1px solid var(--oaap-border);border-radius:.4rem}
  .shots figcaption{font-size:.8rem;color:var(--oaap-muted);margin-top:.3rem}
  .facts{display:grid;grid-template-columns:auto 1fr;gap:.45rem 1rem;font-size:.92rem}
  .facts dt{color:var(--oaap-muted)}
  .facts dd{margin:0}
  .icon-lg{width:3rem;height:3rem;object-fit:contain;flex:none}
</style>
<a class="back" href="/store?back=1">← Zurück zum Store</a>
{% if need and need.kind != 'tun' %}
<div class="card warn" id="bestaetigen">
  <h2 style="margin-top:0">Diese App verwaltet Rechte — bitte bestätigen</h2>
  <p>„{{ a.name }}“ bittet darum, die <strong>fachlichen Berechtigungen ihres
    Mandanten zu verwalten</strong> (<code>authorization.administer: true</code>).
    Der Knoten hat deshalb noch nichts gebaut.</p>
  <p><strong>Ihr Schlüssel kann</strong> — für <em>einen</em> Mandanten, im Namen
    des Mandanten-Admins, der sie benutzt: Rollen und Berechtigungspakete anlegen,
    Zuordnungen geben und beenden, Gruppen zuordnen.</p>
  <p><strong>Er kann nie</strong>: eine Plattform-Rolle vergeben oder lesen,
    Benutzer anlegen, ändern oder löschen, eine Deklaration registrieren oder
    einen anderen Mandanten erreichen. Jeder Schritt steht mit der handelnden
    Person im Protokoll des Mandanten.</p>
  <p class="muted">Wer den Container hält, hält diese Macht über die Rechte —
    deshalb fragt der Knoten einmal, beim ersten Installieren. Ein späteres
    Update derselben Instanz fragt nicht noch einmal (oaap.core.authorization
    2.10).</p>
  {% if need.can_confirm %}
  <form method="post" action="/store/install"
        onsubmit="this.querySelector('button').disabled=true;
                  this.querySelector('button').textContent='Wird installiert …'">
    <input type="hidden" name="app_id" value="{{ a.id }}">
    <input type="hidden" name="source_id" value="{{ a.source.id }}">
    {% if need['update'] %}<input type="hidden" name="update" value="{{ need['update'] }}">{% endif %}
    {% if need.new_name %}<input type="hidden" name="new" value="1">
    <input type="hidden" name="name" value="{{ need.new_name }}">{% endif %}
    {% if need.channel %}<input type="hidden" name="channel" value="test">{% endif %}
    {% if need.tenant %}<input type="hidden" name="tenant" value="{{ need.tenant }}">{% endif %}
    {% if need.tun_too %}<input type="hidden" name="confirm_tun" value="{{ a.id }}">{% endif %}
    {% if need.confirm_source %}<input type="hidden" name="confirm_source" value="{{ need.confirm_source }}">{% endif %}
    <label class="checkline"><input type="checkbox" name="confirm_administer"
           value="{{ a.id }}" required> Ich bestätige als Server-Admin: diese App
           darf die Rechte ihres Mandanten verwalten.</label>
    <button>Mit Bestätigung installieren</button>
    <a class="rowaction" href="/store/{{ a.source.id }}/{{ a.id }}" style="margin-left:.8rem">Abbrechen</a>
  </form>
  {% else %}
  <p style="margin:0">Das bestätigt der <strong>Server-Admin</strong> des Knotens —
    bitte ihn, die App hier im Store zu installieren.</p>
  {% endif %}
</div>
{% endif %}
{% if need and need.kind == 'tun' %}
<div class="card warn" id="tunnel">
  <h2 style="margin-top:0">Diese App baut einen Netzwerk-Tunnel — bitte bestätigen</h2>
  <p>Ihr Container bekommt das Gerät <code>/dev/net/tun</code> und das Recht
    <code>NET_ADMIN</code>: Er darf einen Tunnel aufbauen und Routen, Adressen und
    Paketfilter <strong>in seinem eigenen Container</strong> ändern — nicht auf diesem
    Rechner, nicht in einem anderen Container. Was durch den Tunnel geht, verspricht
    die App, nicht die Plattform (RFC-0060).</p>
  <p class="muted">Ein Tunnel ist eine Tür, die der Betreiber des Knotens kennen muss —
    deshalb fragt der Knoten einmal, beim ersten Installieren, und nur der Server-Admin
    darf ja sagen. Ein späteres Update fragt nicht noch einmal.</p>
  {% if need.can_confirm %}
  <form method="post" action="/store/install"
        onsubmit="this.querySelector('button').disabled=true;
                  this.querySelector('button').textContent='Wird installiert …'">
    <input type="hidden" name="app_id" value="{{ a.id }}">
    <input type="hidden" name="source_id" value="{{ a.source.id }}">
    {% if need.new_name %}<input type="hidden" name="new" value="1">
    <input type="hidden" name="name" value="{{ need.new_name }}">{% endif %}
    {% if need.channel %}<input type="hidden" name="channel" value="test">{% endif %}
    {% if need.tenant %}<input type="hidden" name="tenant" value="{{ need.tenant }}">{% endif %}
    {% if need.confirm_source %}<input type="hidden" name="confirm_source" value="{{ need.confirm_source }}">{% endif %}
    {% if need.administer_too %}<input type="hidden" name="confirm_administer" value="{{ a.id }}">{% endif %}
    <label class="checkline"><input type="checkbox" name="confirm_tun"
           value="{{ a.id }}" required> Ich bestätige als Server-Admin: diese App
           darf in ihrem Container einen Tunnel aufbauen.</label>
    <button>Mit Bestätigung installieren</button>
    <a class="rowaction" href="/store/{{ a.source.id }}/{{ a.id }}" style="margin-left:.8rem">Abbrechen</a>
  </form>
  {% else %}
  <p style="margin:0">Das bestätigt der <strong>Server-Admin</strong> des Knotens —
    bitte ihn, die App hier im Store zu installieren.</p>
  {% endif %}
</div>
{% endif %}
{% if envelope %}
<div class="card warn" id="rahmen">
  <h2 style="margin-top:0">Dieses Update erweitert den Rahmen — bitte bestätigen</h2>
  <p>Die Produktiv-Instanz <strong>{{ envelope.update_name }}</strong> dürfte danach
    mehr als heute. Der Knoten hat deshalb noch nichts gebaut. Erweitert wird:</p>
  <ul>{% for n in envelope.notes %}<li>{{ n }}</li>{% endfor %}</ul>
  <p class="muted">Der Haken gilt genau für diese Liste. Bringt ein neueres Paket etwas
    anderes mit, fragt der Knoten noch einmal. Der andere Weg bleibt: erst eine
    Test-Instanz aktualisieren, ansehen, dann übernehmen (RFC-0050).</p>
  <form method="post" action="/store/install"
        onsubmit="this.querySelector('button').disabled=true;
                  this.querySelector('button').textContent='Wird aktualisiert …'">
    <input type="hidden" name="app_id" value="{{ a.id }}">
    <input type="hidden" name="source_id" value="{{ a.source.id }}">
    {# ['update'], nicht .update: bei einem dict ist .update in Jinja die Methode
       (0.1.320, test_administer_portal). Ebenso need['update'] oben. #}
    <input type="hidden" name="update" value="{{ envelope['update'] }}">
    {% if envelope.confirm_source %}<input type="hidden" name="confirm_source" value="{{ envelope.confirm_source }}">{% endif %}
    {% if envelope.confirm_administer %}<input type="hidden" name="confirm_administer" value="{{ envelope.confirm_administer }}">{% endif %}
    <label class="checkline"><input type="checkbox" name="confirm_envelope"
           value="{{ envelope.fingerprint }}" required> Ich habe die Erweiterung gelesen
           und will sie für diese Produktiv-Instanz.</label>
    <button>Mit Bestätigung aktualisieren</button>
    <a class="rowaction" href="/store/{{ a.source.id }}/{{ a.id }}" style="margin-left:.8rem">Abbrechen</a>
  </form>
</div>
{% endif %}
{% if msg %}
<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>
{% endif %}
<div class="card">
  <div style="display:flex;gap:.9rem;align-items:flex-start">
    {% if a.icon %}<img class="icon-lg" src="{{ a.icon }}" alt="">{% endif %}
    <div style="flex:1">
      <h1 style="margin:0">{{ a.name }}</h1>
      <p class="muted" style="margin:.3rem 0 0">{{ a.summary }}</p>
      <div style="display:flex;gap:.3rem;flex-wrap:wrap;margin-top:.7rem">
        <span class="badge">v{{ a.version }}</span>
        {% if a.is_new %}<span class="badge">neu</span>{% endif %}
        {% if a.installed %}<span class="badge test">installiert ({{ a.installed }})</span>{% endif %}
        {% if a.maturity %}<span class="badge {{ 'test' if a.maturity != 'stable' }}">{{ a.maturity_label }}</span>{% endif %}
        {% if a.status != 'active' %}<span class="badge test">{{ a.status_label }}</span>{% endif %}
        {% if a.expert %}<span class="badge test">nur für Experten</span>{% endif %}
        {% for c in a.category_labels %}<span class="badge off">{{ c }}</span>{% endfor %}
      </div>
    </div>
  </div>
</div>

{% if not a.profile_fit %}
<div class="card"><p style="margin:0"><span class="badge test">Hinweis</span>
  Diese App erwartet ein Knoten-Profil ({{ a.profiles|join(', ') }}), das dieser
  Knoten nicht hat{% if profiles %} (hier: {{ profiles|join(', ') }}){% else %}
  (hier: keines){% endif %}. Der Store <strong>warnt nur</strong> — installieren
  kannst Du sie trotzdem (RFC-0011).</p></div>
{% endif %}
{% if a.status == 'deprecated' %}
<div class="card"><p style="margin:0"><span class="badge test">Veraltet</span>
  Diese App wird nicht mehr empfohlen. Installierbar bleibt sie.</p></div>
{% endif %}

<div class="card">
  <h2>{% if instances %}Deine Instanzen dieser App{% else %}Installieren{% endif %}</h2>
  {% if a.pending %}
  <p class="muted" style="margin:0">⏳ Installation läuft — das Ergebnis
  erscheint hier und im Deploy-Protokoll auf der Gesundheitsseite.</p>
  {% else %}
  {% if instances %}
  <table>
    <tr><th>Instanz</th><th>Kanal</th><th>Version</th><th></th></tr>
    {% for r in instances %}
    <tr>
      <td><a href="/instances/{{ r.key }}">{{ r.name }}</a>{% if r.tenant %}
        <span class="muted">({{ r.tenant }})</span>{% endif %}</td>
      <td>{{ 'Test' if r.channel == 'test' else 'Produktiv' }}</td>
      <td>v{{ r.version }}</td>
      <td>
      {% if r.version == a.version %}<span class="ok">aktuell</span>
      {% elif r.ahead %}<span class="muted">neuer als der Store (dort v{{ a.version }}) –
        kommt über den Deploy-Hook; nichts zu tun</span>
      {% elif r.via_test %}
        <span class="muted">Erst die Test-Instanz
        <a href="/instances/{{ r.via_test.key }}">{{ r.via_test.name }}</a>
        aktualisieren, dann „Nach Produktiv übernehmen“.</span>
      {% else %}
        <form method="post" action="/store/install" style="display:inline"
              onsubmit="this.querySelector('button').disabled=true;
                        this.querySelector('button').textContent='Wird aktualisiert …'">
          <input type="hidden" name="app_id" value="{{ a.id }}">
          <input type="hidden" name="source_id" value="{{ a.source.id }}">
          <input type="hidden" name="update" value="{{ r.key }}">
          {% if a.source.trust == 'unverified' %}
          <label class="checkline"><input type="checkbox" name="confirm_source"
                 value="{{ a.source.id }}" required> bewusst aus dieser Quelle</label>
          {% endif %}
          <button>Auf v{{ a.version }} aktualisieren</button>
        </form>
      {% endif %}
      </td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted" style="margin:.6rem 0 0">Eine Instanz behält ihren Kanal.
  Gibt es zu einer Produktiv-Instanz eine Test-Instanz derselben App, geht das
  Update über die Test-Instanz und dann „Nach Produktiv übernehmen“.</p>
  <h2 style="margin-top:1.2rem">Weitere Instanz anlegen</h2>
  {% endif %}
  <form method="post" action="/store/install"
        onsubmit="this.querySelector('button').disabled=true;
                  this.querySelector('button').textContent='Wird installiert …'">
    <input type="hidden" name="app_id" value="{{ a.id }}">
    <input type="hidden" name="source_id" value="{{ a.source.id }}">
    {% if a.source.trust == 'unverified' %}
    <p class="muted">„{{ a.source.name }}" ist eine <strong>ungeprüfte
    Quelle</strong>. Die Bestätigung wird mit Deinem Namen protokolliert.</p>
    <label class="checkline"><input type="checkbox" name="confirm_source"
           value="{{ a.source.id }}" required>
      Ich installiere bewusst aus dieser Quelle.</label>
    {% endif %}
    {% if a.expert %}
    <p class="muted">Diese App ist als <strong>nur für Experten</strong>
    gekennzeichnet — sie verlangt Wissen, das über die Bedienung hinausgeht.</p>
    {% endif %}
    {% if target.choose %}
    <label for="tenant">Mandant</label>
    <select id="tenant" name="tenant">
      {% for t in target.options %}<option value="{{ t.id }}"{% if t.id == target.preset %} selected{% endif %}>{{ t.label }}{% if t.name %} ({{ t.name }}){% endif %}</option>{% endfor %}
    </select>
    {% elif target.label %}
    <p class="muted" style="margin:.2rem 0 .6rem">Wird im Mandanten
       <strong>{{ target.label }}</strong> installiert.</p>
    {% endif %}
    {# I-61 (2026-11-18): the name counts INSIDE the chosen tenant. The
       node-wide key is derived (<tenant>-<name>), never typed. Until
       0.1.302 this field became mandatory with "<app>-2" as soon as the
       caller could see ANY instance of the app -- for a server_admin one
       in another tenant was enough, and keys like bec-bec-help followed. #}
    <label for="new_name">Name im Mandanten <span class="muted">(leer = {{ a.id }})</span></label>
    <input id="new_name" name="name" pattern="[a-z0-9][a-z0-9-]*" placeholder="{{ a.id }}">
    <input type="hidden" name="new" value="1">
    <p class="muted" style="margin:.1rem 0 .6rem">Der Name gilt nur im Mandanten und steht in
       der Adresse: <code>&lt;Name&gt;.&lt;Mandant&gt;.…</code>. Derselbe Name darf in
       mehreren Mandanten vorkommen; auf dem Knoten heißt die Instanz dann
       <code>&lt;Mandant&gt;-&lt;Name&gt;</code>, das setzt der Knoten selbst.
       Ein unauffälliger Name lockt weniger Scanner an als der Name der App.</p>
    {% if instances %}
    <p class="muted" style="margin:0 0 .6rem">Schon vergeben:
      {% for i in instances %}<code>{{ i.name }}</code>{% if i.tenant %} (in {{ i.tenant }}){% endif %}{% if not loop.last %}, {% endif %}{% endfor %}
      — im selben Mandanten braucht eine weitere Instanz einen anderen Namen.</p>
    {% endif %}
    <p style="margin:.2rem 0 .4rem"><strong>Wohin?</strong></p>
    <label class="checkline"><input type="radio" name="channel" value="production" checked>
      Direkt in Produktion</label>
    <label class="checkline"><input type="radio" name="channel" value="test">
      Mit einer Test-Instanz (<code>{% if instances %}&lt;Name&gt;{% else %}{{ a.id }}{% endif %}-test</code>) — später
      „nach Produktiv übernehmen“</label>
    <button>Installieren</button>
  </form>
  <p class="muted" style="margin:.6rem 0 0">Du entscheidest je App:
  eine Webseite braucht eine Test-Instanz, ein Kurzlink-Dienst nicht.
  Welches Paket geholt wird, entscheidet der Server selbst anhand der
  eingetragenen Quellen — nicht diese Seite.</p>
  {% endif %}
</div>

{% if a.description and a.description != a.summary %}
<div class="card"><h2>Beschreibung</h2>
  <p style="margin:0;white-space:pre-line">{{ a.description }}</p></div>
{% endif %}

{% if a.screenshots %}
<div class="card"><h2>Bilder</h2>
  <div class="shots">
    {% for s in a.screenshots %}
    <figure><img src="{{ s.src }}" alt="{{ s.caption }}">
      {% if s.caption %}<figcaption>{{ s.caption }}</figcaption>{% endif %}</figure>
    {% endfor %}
  </div></div>
{% endif %}

<div class="card">
  <h2>Fakten</h2>
  <dl class="facts">
    <dt>Kennung</dt><dd><code>{{ a.id }}</code></dd>
    <dt>Version</dt><dd>{{ a.version }}{% if a.released %} vom {{ a.released }}{% endif %}</dd>
    {% if a.type %}<dt>Verpackung</dt><dd>{{ a.type }}</dd>{% endif %}
    {% if a.class_label %}<dt>Art</dt><dd>{{ a.class_label }}{% if a.app_class == 'service' %}
      <br><span class="muted">Wird von anderer Software benutzt und bekommt
      deshalb keine Kachel im Launchpad. Umstellen lässt sich das nach der
      Installation auf der Instanzseite.</span>{% endif %}</dd>{% endif %}
    {% if a.audience_labels %}<dt>Zielgruppe</dt><dd>{{ a.audience_labels|join(', ') }}</dd>{% endif %}
    {% if a.roles %}<dt>Rollen</dt><dd>{{ a.roles|join(', ') }}</dd>{% endif %}
    {% if a.license %}<dt>Lizenz</dt><dd>{{ a.license }}</dd>{% endif %}
    <dt>Quelle</dt><dd>{{ a.source.name }} — {{ a.source.trust_label }}{% if a.source.origin %}
      <br><span class="muted">Herkunft: {{ a.source.origin }}</span>{% endif %}</dd>
    {% if a.also_in %}<dt>Auch gelistet in</dt>
      <dd>{{ a.also_in|join(', ') }} <span class="muted">— installiert wird
      aus der Quelle mit der höchsten Vertrauensklasse</span></dd>{% endif %}
    <dt>Paket</dt><dd>
      {% if a.pinned %}festgelegt auf <code>{{ a.ref }}</code>
      {% else %}<span class="badge test">nicht festgelegt</span>
      <span class="muted">— installiert wird, was der Standard-Zweig gerade
      enthält</span>{% endif %}</dd>
    {% if a.tags %}<dt>Hashtags</dt><dd class="muted">{{ a.tags|join(' · ') }}</dd>{% endif %}
  </dl>
</div>

{% if a.links %}
<div class="card"><h2>Links</h2>
  <ul style="margin:0;padding-left:1.1rem">
    {% for l in a.links %}
    <li><a href="{{ l.url }}" target="_blank" rel="noopener">{{ l.label }} ↗</a></li>
    {% endfor %}
  </ul></div>
{% endif %}

{% if a.command %}
<div class="card"><h2>Installation von Hand</h2>
  <code style="display:block;background:#f8fafc;border:1px solid var(--oaap-border);
               border-radius:.4rem;padding:.5rem .7rem;overflow-x:auto;white-space:pre">{{ a.command }}</code>
</div>
{% endif %}
"""

# Floorplan "Listenbericht" — installed app instances and their
# visibility setting (RFC-0007). server_admin only.
# Floorplan "Listenbericht". Shown only where there is more than one
# tenant — the menu entry that leads here is hidden otherwise, and the
# route says the same thing again for anyone who typed the address.
TENANT_BODY = """
<h1>{{ "Mandanten" if is_server_admin else "Mandant" }}</h1>
{% if msg %}
<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>
{% endif %}
{% if not is_server_admin %}
<div class="card">
  <h2>{{ me.name }}</h2>
  <p class="muted">Kürzel <code>{{ me.label }}</code>, angelegt {{ me.created }}.</p>
  <p>{{ me.users }} Benutzer, {{ me.instances }} Instanz(en).</p>
  {% if host %}
  <p class="muted">Apps dieses Mandanten sind erreichbar unter
     <code>&lt;instanz&gt;.{{ me.label }}.{{ host }}</code>, dieser Mandant
     selbst unter <code>{{ me.label }}.{{ host }}</code>.</p>
  {% endif %}
  <p><a class="btn" href="/tenant/face">Das Gesicht aendern</a>
     <a class="btn" href="/tenant/egress">Abfluss: jeder Weg hinaus</a>
     <a class="btn" href="/tenant/backup">Sicherung</a></p>
</div>
{% if me.rights_url %}
<div class="card">
  <h2>Rollen und Rechte</h2>
  <p>Wer darf was in den Apps dieses Mandanten: Rollen, Sammlungen,
     Zuordnungen und Gruppen des Anmeldedienstes.</p>
  <p><a class="btn" href="{{ me.rights_url }}" rel="noopener">Rollen &amp; Rechte
     öffnen</a></p>
  <p class="muted">Der Link gibt kein Recht: die App fragt bei jedem Aufruf
     den Identity-Dienst, und der prüft, ob Sie Administrator dieses
     Mandanten sind.</p>
</div>
{% endif %}
<div class="card">
  <h2>Der Weg herein</h2>
  {% if me.idp.issuer %}
  <p>Mitglieder melden sich über <strong>{{ me.idp.label }}</strong> an
     (<code>{{ me.idp.issuer }}</code>).</p>
  {% else %}
  <p>Mitglieder melden sich mit einem Konto dieses Knotens an. Ein eigener
     Anmeldedienst ist nicht hinterlegt.</p>
  {% endif %}
  <p>Wer sich zum <em>ersten Mal</em> anmeldet, bekommt:
     <strong>{{ me.idp.first_login_text }}</strong></p>
  {% if me.idp.role_map %}
  <p>Rollen je Gruppe im Anmeldedienst, bei <em>jeder</em> Anmeldung
     abgeglichen:</p>
  <ul>
  {% for g, r in me.idp.role_map %}
    <li>Gruppe <code>{{ g }}</code> → Rolle <strong>{{ r }}</strong></li>
  {% endfor %}
  </ul>
  <p class="muted">Wer die Gruppe verlässt, verliert die Rolle bei der
     nächsten Anmeldung. Eine Rolle, die hier jemand von Hand vergeben
     hat, bleibt davon unberührt. Ändern kann die Tabelle nur der
     Betreiber des Knotens.</p>
  {% endif %}
  {% if me.idp.self_registration %}
  <p class="muted">Selbstregistrierung im Anmeldedienst ist eingeschaltet:
     Wer die Seite erreicht, bekommt hier eine Identität — und genau das,
     was oben steht, und nicht mehr.</p>
  {% endif %}
  {% if me.idp.second_factor == 'required' %}
  <p class="muted">Der Anmeldedienst verlangt einen zweiten Faktor. Geprüft
     wird er dort, nicht hier: OAAP erfährt nur, dass die Anmeldung
     geklappt hat, und schreibt auf, was dabei behauptet wurde.</p>
  {% endif %}
  {% if me.idp.realm_read %}
  <p class="muted">Zuletzt am Ort <code>{{ me.idp.realm_space }}</code>
     nachgelesen: {{ me.idp.realm_read }}.</p>
  {% endif %}
  {% if me.idp.brokers %}
  <p>Weitere Türen in den Anmeldedienst (Broker):</p>
  <ul>
  {% for b in me.idp.brokers %}
    <li><code>{{ b.alias }}</code> ({{ b.product or '?' }}):
      {% if not b.enabled %}abgeschaltet{% elif b.open %}<strong>offen</strong>
      — jedes Konto, das dieser Dienst kennt, kommt herein{% else %}geschlossen{% endif %}
      {% if b.trust_email %}<br><span class="muted">Achtung: übernimmt die
        E-Mail-Adresse ungeprüft als bestätigt.</span>{% endif %}
      {% if not b.flow_default %}<br><span class="muted">Achtung: eigener
        Ablauf für die erste Anmeldung ({{ b.first_login_flow }}).</span>{% endif %}
    </li>
  {% endfor %}
  </ul>
  {% elif me.idp.realm_read and me.idp.brokers is none %}
  <p class="muted">Ob weitere Türen (Broker) vor dem Anmeldedienst stehen,
     wurde nicht gelesen.</p>
  {% endif %}
  {% for line in me.idp.drift %}
  <p class="muted"><strong>Unterschied:</strong> {{ line }}</p>
  {% endfor %}
  {% if me.idp.console_url %}
  <p><a class="btn" href="{{ me.idp.console_url }}" rel="noopener">Benutzer im
     Anmeldedienst verwalten</a></p>
  <p class="muted">Dort melden Sie sich mit Ihrem Konto im Anmeldedienst an,
     nicht mit dem Konto dieser Plattform. Sehen und ändern können Sie
     Personen und Gruppen, wenn Sie in der Gruppe <code>oaap-verwalter</code>
     dieses Anmeldedienstes sind — die Plattform legt diese Gruppe an, aber
     keine Person.</p>
  {% endif %}
  <p class="muted">Diese Einstellungen ändert nur der Betreiber dieses
     Knotens, nicht der Mandant. Der Grund steht im Protokoll unten: Auf
     dieser Maschine liegen mehrere Kunden, und wer sich selbst eine Tür
     öffnen könnte, öffnete sie auf einer Maschine, die ihm nicht allein
     gehört. Jede Änderung daran steht hier im Protokoll.</p>
</div>
{% else %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Kürzel</th><th>Name</th><th>Benutzer</th><th>Instanzen</th>
      <th>Anmeldung</th><th>Erster Login</th><th>Angelegt</th><th></th></tr>
  {% for t in tenants %}
  <tr><td><code>{{ t.label }}</code></td><td>{{ t.name }}</td>
      <td>{{ t.users }}</td><td>{{ t.instances }}</td>
      <td>{{ t.idp.where }}{% if t.idp.console_url %}
        · <a href="{{ t.idp.console_url }}" rel="noopener">Benutzer</a>{% endif %}</td>
      <td class="muted">{{ t.idp.first_login }}</td>
      <td class="muted">{{ t.created }}</td>
      <td>{% if not t.is_default %}<a class="rowaction"
          href="/tenant/face?tenant={{ t.label }}">Gesicht</a>{% endif %}
          <a class="rowaction" href="/tenant/egress?tenant={{ t.label }}">Abfluss</a>
          {% if not t.is_default %}<a class="rowaction"
          href="/tenant/backup?tenant={{ t.label }}">Sicherung</a>
          <a class="rowaction" href="/tenant/domain?tenant={{ t.label }}">Domain</a>
          {% if t.idp.issuer %}<a class="rowaction"
          href="/tenant/first-login?tenant={{ t.label }}">Erster Login</a>{% endif %}{% endif %}</td></tr>
  {% endfor %}
</table>
</div>
<div class="card">
  <h2>Mandant anlegen</h2>
  <p class="muted">Ein neuer Mandant ist leer: kein Benutzer, keine Instanz,
     keine Adresse. Er bekommt seinen ersten Verwalter danach unter
     <a href="/users">Benutzer</a> — ein Benutzer mit diesem Mandanten und der
     Rolle <code>tenant_admin</code>. Ab dort verwaltet sich der Mandant
     selbst.</p>
  <p class="err" style="font-weight:600">Das Kürzel wird öffentlich.</p>
  <p class="muted">Es steht in den Hostnamen dieses Mandanten
     (<code>&lt;instanz&gt;.&lt;kürzel&gt;.{{ host or "&lt;knoten&gt;" }}</code>)
     und erscheint damit im Certificate-Transparency-Log, das jeder lesen
     kann. Für einen vertraulichen Kunden also ein Kürzel wählen, das nichts
     über ihn verrät — der Klarname daneben bleibt im Haus.</p>
  <p class="muted"><strong>Rückgängig gibt es nicht.</strong> Ein Mandant kann
     umbenannt werden (<code>sudo oaap tenant rename</code>, der alte Name
     antwortet noch eine Weile), gelöscht wird er nicht: Er hält Benutzer,
     Instanzen und deren Daten, und das wäre Exportieren-dann-Vernichten.</p>
  <p class="muted">Den Anmeldedienst eines Mandanten und das, was ein
     erster Login bedeutet, setzt der Betreiber an der Maschine:
     <code>sudo oaap tenant idp &lt;kürzel&gt; --issuer … --client-id …
     --client-secret …</code> und <code>sudo oaap tenant policy
     &lt;kürzel&gt; --first-login …</code>. Absichtlich nicht hier: Das
     Geheimnis gehört in kein Formular, das durch einen Browser läuft.</p>
  <form method="post" action="/tenant/create">
    <label>Kürzel
      <input type="text" name="label" required pattern="[a-z0-9][a-z0-9-]{0,30}"
             placeholder="z. B. kunde-meier" autocomplete="off"></label>
    <p class="muted" style="margin:.2rem 0 .8rem">Kleinbuchstaben, Ziffern und
       Bindestriche, höchstens 31 Zeichen.</p>
    <label>Klarname <input type="text" name="title"
             placeholder="z. B. Kunde Meier GmbH" autocomplete="off"></label>
    <p class="muted" style="margin:.2rem 0 .8rem">Frei wählbar, nur für
       Menschen im Portal — steht in keinem Hostnamen.</p>
    <button>Mandant anlegen</button>
  </form>
  <p class="muted" style="margin-bottom:0">An der Maschine geht dasselbe mit
     <code>sudo oaap tenant create &lt;kürzel&gt;</code>; umbenannt wird dort.</p>
</div>
{% endif %}

<h2>Protokoll</h2>
<p class="muted">Jede Zustandsänderung an {{ "einem Mandanten" if is_server_admin
   else "diesem Mandanten" }} — wer, wann, was, mit welchem Ergebnis.
   <strong>Auch die des Betreibers.</strong> Ein <code>server_admin</code> darf
   auf diesem Knoten alles; das Gegengewicht ist nicht eine Schranke, die es
   nicht gibt, sondern dass hier steht, was getan wurde. Lesen wird nicht
   protokolliert, nur Ändern.</p>
{% if entries %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Wann</th>{% if is_server_admin %}<th>Mandant</th>{% endif %}<th>Wer</th><th>Rolle</th><th>Was</th><th>Betrifft</th><th>Ergebnis</th></tr>
  {% for e in entries %}
  <tr>
    <td class="muted">{{ e.when }}</td>
    {% if is_server_admin %}<td>{{ e.tenant_label or "–" }}</td>{% endif %}
    <td>{{ e.who }}</td><td class="muted">{{ e.role }}</td>
    <td><code>{{ e.action }}</code></td>
    <td>{{ e.subject }}</td>
    <td>{{ e.result }}{% if e.detail %} <span class="muted">— {{ e.detail }}</span>{% endif %}</td>
  </tr>
  {% endfor %}
</table>
</div>
{% else %}
<div class="card"><p class="muted">Noch keine Einträge.</p></div>
{% endif %}
"""

# RFC-0042 T3. Bewusst vier Felder und kein Stylesheet: Wer eigenes CSS
# mitbringen darf, kann jedes Bedienelement auf einer Seite verschieben,
# verstecken oder faelschen, fuer die die Plattform geradesteht.
FACE_BODY = """
<a class="back" href="/tenant">&larr; Mandant</a>
<h1>Das Gesicht von {{ t.label }}</h1>
{% if msg %}
<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>
{% endif %}
<div class="card">
  <p>So sieht dieser Mandant unter seiner eigenen Adresse aus
     {% if address %}(<code>{{ address }}</code>){% endif %} &mdash;
     <strong>auch auf der Anmeldeseite</strong>, und die ist die erste
     Seite, die ein Mitglied dieses Mandanten je sieht.</p>
  <p class="err" style="font-weight:600">Titel und Logo sind oeffentlich.</p>
  <p class="muted">Die Anmeldeseite verlangt keine Anmeldung &mdash; wer die
     Adresse kennt, sieht beides. Der <strong>Klarname</strong> des Mandanten
     ({{ t.name or "nicht gesetzt" }}) ist ein anderes Feld und bleibt im
     Haus; er steht auf keiner oeffentlichen Seite.</p>
  <p class="muted">Vier Werte, kein Stylesheet: Farben und Bild, sonst
     nichts. Was auf der Seite steht und wo es steht, bleibt Sache der
     Plattform &mdash; sonst koennte ein Design ein Bedienelement
     verschieben, verstecken oder faelschen.</p>
</div>

<div class="card">
  <h2>Heute</h2>
  <table class="mini">
    <tr><th>Oeffentlicher Titel</th>
        <td>{% if face.title != t.label %}{{ face.title }}{% else %}
            <span class="muted">nicht gesetzt &mdash; es steht das Kuerzel
            <code>{{ t.label }}</code></span>{% endif %}</td></tr>
    <tr><th>Hauptfarbe</th><td>
        <span style="display:inline-block;width:1.1rem;height:1.1rem;
              vertical-align:-.2rem;border:1px solid var(--oaap-border);
              border-radius:.2rem;background:{{ face.color_primary }}"></span>
        <code>{{ face.color_primary }}</code>
        {% if not set_primary %}<span class="muted">(die der Plattform)</span>{% endif %}</td></tr>
    <tr><th>Akzentfarbe</th><td>
        <span style="display:inline-block;width:1.1rem;height:1.1rem;
              vertical-align:-.2rem;border:1px solid var(--oaap-border);
              border-radius:.2rem;background:{{ face.color_accent }}"></span>
        <code>{{ face.color_accent }}</code>
        {% if not set_accent %}<span class="muted">(die der Plattform)</span>{% endif %}</td></tr>
    <tr><th>Logo</th><td>
        {% if face.logo_url %}<img src="{{ face.logo_url }}" alt=""
             style="max-height:3rem;max-width:12rem">{% else %}
        <span class="muted">keins &mdash; es steht das Plattform-Zeichen</span>{% endif %}</td></tr>
  </table>
</div>

<div class="card">
  <h2>Vorschau</h2>
  <p class="muted">Zeigt, was Du gerade eingibst &mdash; <strong>ohne zu
     speichern</strong>. Gerechnet wird auf dem Server mit derselben
     Rechnung wie auf der Seite selbst (Lesbarkeit der Schrift, Abdunkeln
     von Text); ein Nachbau im Browser w&uuml;rde etwas anderes zeigen.</p>
  <div id="face-preview">{{ preview|safe }}</div>
</div>

<div class="card">
  <h2>Aendern</h2>
  <form id="face-form" method="post" action="/tenant/face" enctype="multipart/form-data">
    {% if label_param %}<input type="hidden" name="tenant" value="{{ t.label }}">{% endif %}
    <div class="cfgfield">
      <label for="f-title">Oeffentlicher Titel</label>
      <p class="hint muted">Wie dieser Mandant sich selbst nennt. Leer
         lassen heisst: es steht das Kuerzel. Hoechstens 60 Zeichen.</p>
      <input id="f-title" type="text" name="title" maxlength="60"
             value="{{ theme.title or '' }}" autocomplete="off">
    </div>
    <div class="cfgfield">
      <label for="f-primary">Hauptfarbe</label>
      <p class="hint muted">Die Farbe, die die Marke traegt &mdash; sie faerbt
         die Kopfzeile. Sechs Hex-Ziffern mit <code>#</code>, z. B.
         <code>#1f4e79</code>. Leer lassen: die der Plattform.</p>
      <input id="f-primary" type="text" name="color_primary"
             pattern="#[0-9a-fA-F]{6}" placeholder="#1f4e79"
             value="{{ theme.color_primary or '' }}" autocomplete="off">
      <input id="p-primary" class="pick" type="color" hidden
             value="{{ theme.color_primary or plat_primary }}"
             aria-label="Hauptfarbe wählen">
      <button type="button" class="reset" data-for="primary" hidden>Zurücksetzen</button>
    </div>
    <div class="cfgfield">
      <label for="f-accent">Akzentfarbe</label>
      <p class="hint muted">Die zweite Farbe, fuer Schalter und
         Hervorhebungen.</p>
      <input id="f-accent" type="text" name="color_accent"
             pattern="#[0-9a-fA-F]{6}" placeholder="#e07b00"
             value="{{ theme.color_accent or '' }}" autocomplete="off">
      <input id="p-accent" class="pick" type="color" hidden
             value="{{ theme.color_accent or plat_accent }}"
             aria-label="Akzentfarbe wählen">
      <button type="button" class="reset" data-for="accent" hidden>Zurücksetzen</button>
    </div>
    <div class="cfgfield">
      <label for="f-logo">Logo</label>
      <p class="hint muted">PNG, JPEG, WebP oder GIF, hoechstens
         {{ max_kb }} KB. <strong>Kein SVG</strong>: Es wird unter der
         Adresse dieser Plattform ausgeliefert, und ein Bild, das ein
         Skript tragen kann, sitzt dort neben der Sitzung jedes Benutzers.</p>
      <input id="f-logo" type="file" name="logo"
             accept="image/png,image/jpeg,image/webp,image/gif">
      {% if face.logo_url %}
      <label class="checkline"><input type="checkbox" name="clear_logo" value="1">
         Logo entfernen</label>
      {% endif %}
    </div>
    <div class="cfgsave">
      <p class="muted">Die Plattform haelt die Seite lesbar: Zu einer hellen
         Hauptfarbe wird die Schrift der Kopfzeile dunkel, und Text auf
         weissem Grund wird so weit abgedunkelt, dass er lesbar bleibt.
         Die Farbe waehlt der Mandant, die Lesbarkeit die Plattform.</p>
      <button>Speichern</button>
    </div>
  </form>
</div>
<style>
  .facepv{border:1px solid var(--oaap-border);border-radius:.5rem;overflow:hidden;
          max-width:34rem;background:#fff}
  .facepv .pvhead{display:flex;align-items:center;gap:.6rem;padding:.6rem .9rem;
          background:var(--oaap-blue-900);color:var(--oaap-header-text)}
  .facepv .pvmark{display:inline-flex;align-items:center;min-width:1.4rem}
  .facepv .pvmark img{max-height:1.8rem;max-width:6rem}
  .facepv .pvaddr{margin-left:auto;font-size:.8rem;opacity:.8}
  .facepv .pvbody{padding:.8rem .9rem}
  .facepv .pvtext{color:var(--oaap-ink);margin:0 0 .6rem}
  .facepv .pvbtn{display:inline-block;padding:.35rem .8rem;border-radius:.3rem;
          background:var(--oaap-blue-600);color:var(--oaap-accent-text)}
  .facepv .pvpale{display:inline-block;margin-left:.6rem;padding:.2rem .5rem;
          border-radius:.3rem;background:var(--oaap-blue-100);color:var(--oaap-blue-700)}
  .cfgfield .pick{width:2.6rem;height:2rem;padding:0;vertical-align:middle;margin-left:.4rem}
  .cfgfield .reset{margin-left:.4rem}
</style>
<script>
(function () {
  var form = document.getElementById("face-form"),
      box = document.getElementById("face-preview");
  if (!form || !box || !window.fetch) { return; }
  var logoUrl = null, timer = null;
  var HEX = /^#[0-9a-fA-F]{6}$/;
  function field(id) { return document.getElementById(id); }
  var pairs = [["primary", "{{ plat_primary }}"], ["accent", "{{ plat_accent }}"]];
  function go() {
    var q = new URLSearchParams({
      title: field("f-title").value,
      color_primary: field("f-primary").value,
      color_accent: field("f-accent").value
    });
    var t = form.querySelector('input[name="tenant"]');
    if (t) { q.set("tenant", t.value); }
    var c = form.querySelector('input[name="clear_logo"]');
    if (c && c.checked) { q.set("clear_logo", "1"); }
    fetch("/tenant/face/preview?" + q.toString(), {credentials: "same-origin"})
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (h) {
        if (h === null) { return; }
        box.innerHTML = h;
        if (logoUrl) {
          var m = box.querySelector(".pvmark");
          if (m) { m.innerHTML = ""; var i = new Image(); i.src = logoUrl; i.alt = ""; m.appendChild(i); }
        }
      });
  }
  function soon() { clearTimeout(timer); timer = setTimeout(go, 150); }
  pairs.forEach(function (p) {
    var text = field("f-" + p[0]), pick = field("p-" + p[0]);
    pick.hidden = false;
    form.querySelector('.reset[data-for="' + p[0] + '"]').hidden = false;
    pick.addEventListener("input", function () { text.value = pick.value; soon(); });
    text.addEventListener("input", function () {
      if (HEX.test(text.value)) { pick.value = text.value.toLowerCase(); }
      soon();
    });
    form.querySelector('.reset[data-for="' + p[0] + '"]').addEventListener("click", function () {
      text.value = ""; pick.value = p[1]; soon();
    });
  });
  field("f-title").addEventListener("input", soon);
  field("f-logo").addEventListener("change", function () {
    if (logoUrl) { URL.revokeObjectURL(logoUrl); logoUrl = null; }
    var f = this.files && this.files[0];
    if (f) { logoUrl = URL.createObjectURL(f); }
    soon();
  });
  var cl = form.querySelector('input[name="clear_logo"]');
  if (cl) { cl.addEventListener("change", soon); }
})();
</script>
"""

# The fragment the preview asks for -- the same variables the real pages
# use (place.theme_inline), put on one element.
FACE_PREVIEW = """
<div class="facepv" style="{{ inline }}">
  <div class="pvhead">
    <span class="pvmark">{% if logo_url %}<img src="{{ logo_url }}" alt="">{% else %}&#9670;{% endif %}</span>
    <strong>{{ title }}</strong>
    <span class="pvaddr">{{ address }}</span>
  </div>
  <div class="pvbody">
    <p class="pvtext">So liest sich ein Absatz auf der Seite dieses Mandanten.</p>
    <span class="pvbtn">Schaltfläche</span><span class="pvpale">Hervorhebung</span>
  </div>
</div>
{% if problem %}<p class="err" style="margin:.5rem 0 0">{{ problem }}</p>{% endif %}
"""

INSTANCES_LIST_BODY = """
<h1>Instanzen</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if can_create %}
<p style="display:flex;align-items:center;gap:.8rem;flex-wrap:wrap">
   <a class="btn" href="/instances/new">Test-Instanz anlegen</a>
   <span class="muted">möglich, weil dieser Knoten das Profil
   <code>dev</code> trägt (RFC-0011)</span></p>
{% endif %}
{% if scope_note %}<p class="muted">Mandant <strong>{{ scope_note }}</strong> —
   Du siehst und verwaltest die Instanzen dieses Mandanten.</p>{% endif %}
{% if installing %}
<div class="card"><meta http-equiv="refresh" content="15">
  <p style="margin:0"><strong>⏳ Installation läuft:</strong>
  {% for p in installing %}<code>{{ p.name }}</code>
    <span class="muted">({{ 'wartet' if p.state == 'queued' else ('hängt' if p.state == 'stale' else 'läuft') }}
    seit {{ (p.since // 60) }} Min.)</span>{% if not loop.last %}, {% endif %}{% endfor %}
  <br><span class="muted">Ein großes Abbild braucht mehrere Minuten. Die Seite lädt sich
  alle 15 Sekunden neu; das Ergebnis steht danach im Deploy-Protokoll.</span></p></div>
{% endif %}
{% if care_counts.newer or care_counts.security %}
<div class="card warn"><p style="margin:0">
  {% if care_counts.newer %}<a href="/instances?care=update">{{ care_counts.newer }}
    Instanz{{ 'en' if care_counts.newer != 1 }} mit Update im Store</a>{% endif %}
  {% if care_counts.newer and care_counts.security %} · {% endif %}
  {% if care_counts.security %}<a href="/instances?care=security">{{ care_counts.security }}
    Instanz{{ 'en' if care_counts.security != 1 }} mit offenen Sicherheitsmeldungen</a>{% endif %}
  {% if f.care %} — <a class="rowaction" href="/instances">alle zeigen</a>{% endif %}</p></div>
{% endif %}
{% if total %}
<form class="card" method="get" action="/instances">
{% if sort != "name" or desc %}<input type="hidden" name="sort" value="{{ sort }}">
{% if desc %}<input type="hidden" name="dir" value="desc">{% endif %}{% endif %}
<style>.sorthead{color:inherit;text-decoration:none;white-space:nowrap}
  .sorthead:hover{text-decoration:underline}.sorthead.on{color:var(--oaap-accent, inherit)}
  .filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));
   gap:.2rem .8rem;align-items:end}
  .filters label{font-size:.82rem;color:var(--oaap-muted);display:block}
  .filters select,.filters input{margin:.2rem 0 .6rem}</style>
  <div class="filters">
    <div style="grid-column:1/-1"><label for="q">Suche</label>
      <input id="q" name="q" value="{{ f.q }}" placeholder="Instanz oder App"></div>
    <div><label for="state">Status</label>
      <select id="state" name="state"><option value="">alle</option>
      {% for v, l in opt_state %}<option value="{{ v }}"
        {{ 'selected' if f.state == v }}>{{ l }}</option>{% endfor %}</select></div>
    <div><label for="channel">Kanal</label>
      <select id="channel" name="channel"><option value="">alle</option>
      {% for v, l in opt_channel %}<option value="{{ v }}"
        {{ 'selected' if f.channel == v }}>{{ l }}</option>{% endfor %}</select></div>
    {% if show_tenant %}<div><label for="tenant">Mandant</label>
      <select id="tenant" name="tenant"><option value="">alle</option>
      {% for t in opt_tenant %}<option value="{{ t }}"
        {{ 'selected' if f.tenant == t }}>{{ t }}</option>{% endfor %}</select></div>{% endif %}
    <div><label for="care">Pflege</label>
      <select id="care" name="care"><option value="">egal</option>
      {% for k, l in care_labels.items() %}<option value="{{ k }}"
        {{ 'selected' if f.care == k }}>{{ l }}</option>{% endfor %}</select></div>
  </div>
  <button>Filtern</button>
  {% if filtered %}<a class="rowaction" href="/instances" style="margin-left:.8rem">Zurücksetzen</a>
  <span class="muted" style="margin-left:.8rem">{{ instances|length }} von {{ total }}</span>{% endif %}
</form>
{% endif %}
{% if instances %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  {# Jörg 27.11.: sortierte Liste -- ein Klick auf eine Spalte sortiert,
     ein zweiter dreht die Richtung; die Wahl bleibt wie der Filter erhalten. #}
  <tr>{% for col in ["name", "status", "app", "tenant", "channel", "care"] %}{% if col in sort_cols %}
    <th aria-sort="{{ ('descending' if desc else 'ascending') if heads[col].active else 'none' }}"><a
      class="sorthead{{ ' on' if heads[col].active }}" href="{{ heads[col].href }}"
      title="Nach {{ sort_cols[col] }} sortieren">{{ sort_cols[col] }}{% if heads[col].arrow %}
      <span aria-hidden="true">{{ heads[col].arrow }}</span>{% endif %}</a></th>{% endif %}{% endfor %}
    <th>Sichtbarkeit</th><th>Kachel</th><th></th></tr>
  {% for i in instances %}
  <tr class="rowlink">
    {# Jörg 20.11.: vorn die Seite der Instanz (neues Fenster), hinten das Bearbeiten --
       vorher führten beide auf dieselbe Objektseite. #}
    <td>{% if i.url %}<a class="rowaction" href="{{ i.url }}" target="_blank" rel="noopener"
           title="{{ i.url }} in neuem Fenster öffnen">{{ i.name }} <span aria-hidden="true">&#8599;</span></a>
        {% else %}{{ i.name }}{% endif %}</td>
    <td title="{{ i.status.detail }}"><span class="dot {{ i.status.state }}"></span>{{ i.status.label }}
        {% if i.maintenance %}<span class="badge todo">Wartung</span>{% endif %}</td>
    <td>{{ i.app_name }} <span class="muted">v{{ i.version }}</span></td>
    {% if show_tenant %}<td class="muted">{{ i.tenant or "?" }}</td>{% endif %}
    <td><span class="badge {{ i.channel }}">{{ i.channel_label }}</span>
        {% if i.rehearsal %}<span class="badge todo"
           title="{{ i.rehearsal.left }}">{{ i.rehearsal.badge }} ·
           {{ i.rehearsal.left_short }}</span>{% endif %}</td>
    <td>{% if i.care.newer %}<a class="badge todo" href="/store/{{ i.care.update_source }}/{{ i.app_id }}"
           title="Im Store steht v{{ i.care.newer }}">Update v{{ i.care.newer }}</a>{% endif %}
        {% if i.care.open %}<a class="badge todo" href="/instances/{{ i.key }}?tab=diagnose#abbild"
           title="Die Abbild-Lesung meldet offene Sicherheitsmeldungen">{{ i.care.open }}
           Sicherheitsmeldung{{ 'en' if i.care.open != 1 }}</a>
        {% elif i.care.behind %}<a class="badge off" href="/instances/{{ i.key }}?tab=diagnose#abbild"
           title="Die Basis des Abbilds ist upstream weitergezogen">Basis weitergezogen</a>{% endif %}
        {% if not i.care.newer and not i.care.open and not i.care.behind %}<span class="muted">—</span>{% endif %}</td>
    <td>{{ i.visibility_label }}</td>
    <td>{{ "ja" if i.tile_visible else "nein" }}{% if i.tile_mode != "auto" %}
        <span class="muted">(fest)</span>{% endif %}</td>
    <td><a class="rowaction" href="/instances/{{ i.key }}">Bearbeiten</a></td>
  </tr>
  {% endfor %}
</table>
</div>
{% elif total %}
<div class="card"><p class="muted" style="margin:0">Kein Treffer — mit
  „Zurücksetzen" siehst Du wieder alle {{ total }} Instanzen.</p></div>
{% else %}
<div class="card"><p class="muted">Noch keine Apps installiert.</p></div>
{% endif %}
<p class="muted"><strong>Pflege</strong>: „Update" heißt, der Store führt eine
neuere Version dieser App; „Sicherheitsmeldungen" kommen aus der Abbild-Lesung
des Knotens (RFC-0071) — was dort hilft, Neubau oder neue Version, sagt die
Karte „Abbild" der Instanz.</p>
<p class="muted">Sichtbarkeit schränkt zusätzlich zur Rolle ein, wer eine
installierte Instanz sehen und öffnen darf (RFC-0007) — <code>server_admin</code>
sieht immer alle Instanzen, unabhängig davon.</p>
<p class="muted"><strong>Kachel</strong> sagt nur, ob die Instanz im Launchpad
erscheint. Hintergrunddienste bekommen von sich aus keine; „fest" heißt, dass
jemand das ausdrücklich umgestellt hat. Das ist reine Anzeige — Adresse,
Routen und Rollen der Instanz bleiben davon unberührt.</p>
{% if can_create %}
<div class="card">
  <h2>Anlege-Erlaubnis fürs Studio</h2>
  <p class="muted">Eine Test-Instanz legst Du oben selbst an. Soll sie
     stattdessen <strong>aus dem Studio heraus</strong> entstehen — dort liegt
     das Paket schon —, dann stellst Du hier eine <strong>einmalige
     Erlaubnis</strong> für <em>einen</em> Instanznamen aus. Sie gilt
     {{ grant_minutes }} Minuten, wird beim Anlegen verbraucht und lässt sich
     bis dahin widerrufen. Das Studio bewahrt sie nicht auf — wie beim
     Deploy-Token gibt der Mensch sie im Augenblick der Handlung ein
     (RFC-0019).</p>
  {% if grants %}
  <table class="mini">
    <tr><th>Offen für</th>{% if show_tenant %}<th>Mandant</th>{% endif %}<th>Läuft ab in</th><th></th></tr>
    {% for gr in grants %}
    <tr>
      <td><code>{{ gr.instance }}</code></td>
      {% if show_tenant %}<td class="muted">{{ gr.tenant or "?" }}</td>{% endif %}
      <td>{{ gr.minutes }} Minuten</td>
      <td><form method="post" action="/instances/grant">
        <input type="hidden" name="op" value="revoke">
        <input type="hidden" name="name" value="{{ gr.instance }}">
        <button class="secondary">Widerrufen</button>
      </form></td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}
  <form method="post" action="/instances/grant">
    <label>Name der künftigen Instanz <input type="text" name="name"
           placeholder="z. B. bdt-app-test" autocomplete="off"></label>
    <button>Erlaubnis ausstellen</button>
  </form>
  <p class="muted">Die Erlaubnis gilt <strong>nur für diesen Namen</strong> und
     <strong>nur für den Test-Kanal</strong>. Sie erlaubt genau ein Anlegen —
     kein Ausrollen einer bestehenden Instanz, keinen Zugriff auf Daten. Für
     spätere Aktualisierungen erzeugst Du danach ein normales Deploy-Token auf
     der Instanzseite.</p>
</div>
{% endif %}
"""

# Floorplan "Dialogseite": like the deploy token, the grant is readable
# exactly once, and deliberately NOT after a redirect — a redirect would
# put it in a URL, and the gateway logs full URIs including their query.
GRANT_SHOW_BODY = """
<a class="back" href="/instances?back=1">← Zurück zur Liste</a>
<h1>Anlege-Erlaubnis für {{ name }}</h1>
<div class="card">
  <p class="ok">Erlaubnis ausgestellt. <strong>Sie wird nur dieses eine Mal
     angezeigt.</strong> Gespeichert ist davon nur eine Prüfsumme.</p>
  <p><code style="display:block;padding:.7rem;word-break:break-all;font-size:1.05rem">{{ grant }}</code></p>
  <p>Gültig {{ minutes }} Minuten, <strong>einmal verwendbar</strong>, gebunden
     an den Namen <code>{{ name }}</code> und den Test-Kanal.</p>
  <h2>So wird sie benutzt</h2>
  <p class="muted">Im Studio beim Vorhaben: Instanzname <code>{{ name }}</code>,
     Hook-Adresse <code>{{ hook_url }}</code>, Paket wählen, und diese Erlaubnis
     in das Token-Feld eintragen. Das Studio meldet das Paket an und lädt es
     hoch — dieselben drei Schritte wie bei jedem Deployment.</p>
  <p class="muted">Danach ist die Erlaubnis verbraucht. Für spätere
     Aktualisierungen erzeugst Du auf der Instanzseite ein Deploy-Token.</p>
  <p><a href="/instances?back=1">Fertig — zurück zur Liste</a></p>
</div>
"""

# Floorplan "Dialogseite" — create a test instance. Only reachable on a
# node with profile `dev` (RFC-0011); the store's one-click install
# remains the way to production instances on every node.
INSTANCE_NEW_BODY = """
<a class="back" href="/instances?back=1">← Zurück zur Liste</a>
<h1>Test-Instanz anlegen</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<div class="card">
  <p><span class="badge test">Profil dev</span> Dieser Knoten ist als
  <strong>Entwicklungsknoten</strong> gekennzeichnet. Deshalb darf hier
  aus dem Portal heraus angelegt werden — auf einem Produktivknoten
  bleibt das der Kommandozeile vorbehalten (RFC-0011).</p>
</div>
<form method="post" action="/instances/new" enctype="multipart/form-data">
  <div class="card">
    <h2>Was soll installiert werden?</h2>
    <label class="checkline"><input type="radio" name="from" value="store" checked>
      Eine App aus dem Store</label>
    <label>App
      <select name="app_id">
        {% for a in store_apps %}
        <option value="{{ a.id }}">{{ a.name }} (v{{ a.version }}) — {{ a.source }} [{{ a.trust_label }}]</option>
        {% else %}
        <option value="">— keine Store-Quelle lesbar —</option>
        {% endfor %}
      </select></label>
    {% if store_apps | selectattr('trust', 'equalto', 'unverified') | list %}
    <label class="checkline"><input type="checkbox" name="confirm_source" value="yes">
      Ich installiere bewusst aus einer ungeprüften Quelle (nur nötig, wenn
      die gewählte App aus einer solchen stammt).</label>
    {% endif %}
    <label class="checkline"><input type="radio" name="from" value="git">
      Aus einem Git-Repository, das noch in keiner Liste steht</label>
    <label>Git-URL <input type="text" name="url"
           placeholder="https://github.com/… oder git@github.com:…"></label>
    <label>Pfad im Repository (optional) <input type="text" name="path"
           placeholder="z. B. apps/hub"></label>
    <label>Branch oder Tag (optional) <input type="text" name="ref"
           placeholder="z. B. v0.3.0 — leer = Standardbranch"></label>
    <p class="muted">Der freie Git-Weg ist der Grund für das Profil: Eine
    brandneue App steht in keiner Store-Liste. Auf einem Knoten ohne
    <code>dev</code> gilt weiterhin, dass nur installiert wird, was eine
    konfigurierte Quelle listet.</p>
    <label class="checkline"><input type="radio" name="from" value="artifact">
      Aus einem hochgeladenen Paket (ZIP)</label>
    <label>Paket <input type="file" name="artifact" accept=".zip"></label>
    <label>Pfad im Paket (optional) <input type="text" name="artifact_path"
           placeholder="leer = Wurzel oder einziger Oberordner"></label>
    <p class="muted">Für Quellen, auf die dieser Knoten keinen Zugriff hat
    oder haben soll: ein privates Repository, ein Rechner ohne Internet,
    eine Datei vom Stick. Der Knoten bekommt damit ein <strong>Paket statt
    eines Zugangsrechts</strong> — er muss keine fremden Zugangsdaten
    speichern (RFC-0019). Das Paket bleibt hier liegen, damit spätere
    Deployments und ein Rückschritt eine echte Quelle haben.</p>
  </div>
  <div class="card">
    <h2>Name der Instanz</h2>
    <label>Instanzname (optional) <input type="text" name="name"
           placeholder="leer = Kennung der App"></label>
    <p class="muted">Der Name ist die Adresse der Instanz. Er muss nicht
    der Kennung der App entsprechen und lässt sich später auf der
    Instanzseite umbenennen (der alte Name antwortet dann noch eine
    Weile weiter). Kleinbuchstaben, Ziffern und Bindestriche.</p>
    <p class="muted"><strong>Kanal: Test.</strong> Aus dem Portal
    angelegte Instanzen landen immer auf dem Test-Kanal — sie dürfen ein
    Deploy-Token bekommen, und ein erneutes Deployment derselben Version
    ist erlaubt. Produktiv installiert weiterhin der Store.</p>
    <button>Anlegen</button>
  </div>
</form>
"""

# Floorplan "Objektseite" mit Objektkopf und Reitern (design guidelines
# 6.2.1/6.2.2). Diese Seite trägt ein Dutzend Karten — ohne Gruppierung
# ist sie eine Scroll-Jagd. Reihenfolge der Reiter: erst lesen
# (Überblick), dann das Tägliche, zuletzt das Gefährliche.
#
# Alle Abschnitte stehen IMMER im Dokument, nur der gewählte ist
# sichtbar. Das kostet ein paar Kilobyte und spart JavaScript, einen
# zweiten Zustand und die Frage, was ohne Stylesheet passiert.
# RFC-0069 stage 5 (oaap.core.updates 2.7.2): the instance's own door to
# protect. The page reads the care file the node writes and offers what the
# worker accepts: protect (a reason, an end), extend (the same, again),
# release. The host judges role and tenant again from the actor's record.
CARE_CARD = """
<div class="card{% if i.care.held %} warn{% endif %}">
  <h2>Neustart-Schutz</h2>
  {% if not i.care.known %}
  <p class="muted">Der Knoten hat seinen Pflegestand noch nicht gemessen; die
     Karte kommt mit dem nächsten Minutenlauf.</p>
  {% endif %}
  {% if i.care.held %}
  <p><span class="badge todo">GESCHÜTZT</span> bis {{ i.care.held.until }}
     (einschließlich): {{ i.care.held.reason }}</p>
  {% if i.care.overridden %}
  <p class="err">Der Schutz hält nicht: der geplante Neustart ist dringend
     (Sicherheits-Kernel auf einem exponierten Knoten) und überstimmt ihn.
     {{ i.care.plan_text }}</p>
  {% elif i.care.plan_text %}
  <p>{{ i.care.plan_text }}</p>
  {% else %}
  <p class="muted">Zurzeit ist kein Neustart geplant. Kommt einer, der warten
     kann, wartet er auf das Ende dieses Schutzes.</p>
  {% endif %}
  <form method="post" action="/instances/{{ i.key }}/care/protect">
    <input type="hidden" name="tab" value="diagnose">
    <label>Verlängern — Begründung (noch einmal)
      <input type="text" name="reason" maxlength="300" required
             value="{{ i.care.held.reason }}"></label>
    <label>Bis (einschließlich; leer = {{ i.care.default_days }} Tage ab heute, höchstens {{ i.care.max_days }})
      <input type="date" name="until" min="{{ i.care.today }}" max="{{ i.care.max_day }}"></label>
    <button class="secondary">Schutz verlängern</button>
  </form>
  <form method="post" action="/instances/{{ i.key }}/care/release">
    <input type="hidden" name="tab" value="diagnose">
    <button>Schutz aufheben</button>
  </form>
  {% else %}
  <p>Ein Schutz hält einen geplanten Neustart des Knotens auf, der warten
     kann — bis zu einem Tag, den Du nennst, mit einer Begründung, die im
     Protokoll des Mandanten steht. Einen <strong>dringenden</strong> Neustart
     (Sicherheits-Kernel auf einem exponierten Knoten) hält er nicht; diese
     Karte sagt es dann.</p>
  {% if i.care.plan_text %}<p>{{ i.care.plan_text }}</p>{% endif %}
  <form method="post" action="/instances/{{ i.key }}/care/protect">
    <input type="hidden" name="tab" value="diagnose">
    <label>Begründung, in Worten, die der Mandant lesen kann
      <input type="text" name="reason" maxlength="300" required
             placeholder="z. B. Schulung bis Freitag, offene Sitzungen"></label>
    <label>Bis (einschließlich; leer = {{ i.care.default_days }} Tage ab heute, höchstens {{ i.care.max_days }})
      <input type="date" name="until" min="{{ i.care.today }}" max="{{ i.care.max_day }}"></label>
    <button>Schützen</button>
  </form>
  {% endif %}
  <p class="muted">Am Knoten dasselbe: <code>sudo oaap node care protect {{ i.key }}
     --reason … [--until JJJJ-MM-TT]</code> und <code>release {{ i.key }}</code>.</p>
</div>
"""

# RFC-0071 stage 1: what the instance's image stands on and what is open in
# it -- read by the node, shown here; the rebuild comes with stage 2.
IMAGE_CARD = """
<div class="card{% if i.imgcare.state == 'open' %} warn{% endif %}" id="abbild">
  <h2>Abbild</h2>
  {% if not i.imgcare.services %}
  <p class="muted">Der Knoten hat die Abbilder noch nicht gelesen; die Karte
     kommt mit dem nächsten Minutenlauf.</p>
  {% else %}
  <p><span class="badge {% if i.imgcare.state == 'open' %}todo{% elif i.imgcare.state == 'fresh' %}ok{% else %}muted{% endif %}">{{ i.imgcare.word }}</span>
     <span class="muted">gelesen {{ i.imgcare.computed }} UTC</span></p>
  {% for s in i.imgcare.services %}
  <p>{% if s.service %}<strong>{{ s.service }}</strong>: {% endif %}<code>{{ s.image }}</code><br>
     {% if s.open is none %}Sicherheitsmeldungen im Abbild: {% if s.unknown_de %}{{ s.unknown_de }}{% else %}nicht lesbar{% if s.why %} ({{ s.why }}){% endif %}.{% endif %}
     {% elif s.open %}<span class="err">{{ s.open }} offene Sicherheitsmeldung(en) im Abbild, die älteste seit {{ s.oldest }}.</span>
     {% else %}Keine offene Sicherheitsmeldung im Abbild.{% if s.unknown_de %} <span class="muted">{{ s.unknown_de }}</span>{% endif %}{% endif %}<br>
     {% if s.pkgs %}<span class="muted">Betroffen:
       {% for it in s.pkgs %}<code>{{ it.package }}</code> ({{ it.dsa }} vom {{ it.published }};
       im Abbild {{ it.installed }}, bei Debian korrigiert in {{ it.fixed }}){{ "; " if not loop.last }}{% endfor %}.</span><br>{% endif %}
     {% if s.base %}Basis <code>{{ s.base }}</code>{% if s.built %}, gebaut {{ s.built }}{% endif %}{% if s.behind %} — Upstream ist weitergezogen{% elif s.behind == false %} — entspricht Upstream{% endif %}.
     {% else %}<span class="muted">Basis nicht aufgezeichnet (gebaut vor 0.1.227) — der nächste Bau zeichnet sie auf.</span>{% endif %}</p>
  {% endfor %}
  {% set rb = i.imgcare.rebuild or {} %}{% if rb.text %}
  <p{% if rb.state in ("fallback", "build-failed", "error") %} class="err"{% endif %}>
     {{ rb.text }} <span class="muted">({{ rb.at }} UTC{% if rb.by %}, {{ rb.by }}{% endif %})</span>
     {% if rb.why %}<br><span class="muted">{{ rb.why }}</span>{% endif %}</p>
  {% endif %}
  <p>Selbstheilung: {{ i.imgcare.self_heal_text }}</p>
  {% if i.imgcare.helps %}<p class="{{ 'muted' if i.imgcare.helps == 'likely' }}">Hilft ein Neubau?
     {{ i.imgcare.helps_text }}</p>{% endif %}
  {% if i.imgcare.rebuildable %}
  <p>Neu bauen nimmt dieselben Bytes {{ i.imgcare.source_text }}{% if i.imgcare.commit %}
     (<code>{{ i.imgcare.commit }}</code>){% endif %} auf einer frisch geholten Basis; das
     laufende Abbild bleibt als Vorgänger. Antwortet der neue Container nicht,
     läuft die Instanz von selbst wieder auf dem Vorgänger. Gibt es eine
     Testinstanz derselben App, kommt sie zuerst dran.</p>
  {% if rb.state != "running" %}
  <form method="post" action="/instances/{{ i.key }}/rebuild/start">
    <input type="hidden" name="tab" value="diagnose">
    <button>Neu bauen</button>
  </form>
  {% endif %}
  {% if rb.state in ("done", "fallback", "back") %}
  <form method="post" action="/instances/{{ i.key }}/rebuild/back">
    <input type="hidden" name="tab" value="diagnose">
    <button class="secondary">Zurück auf das vorige Abbild</button>
  </form>
  {% endif %}
  {% else %}
  <p class="muted">{{ i.imgcare.why_not }}</p>
  {% endif %}
  <p class="muted">Am Knoten: <code>sudo oaap node care images</code> (mit Paketnamen),
     <code>sudo oaap app rebuild {{ i.key }} [--back]</code>.</p>
  {% endif %}
</div>
"""

# MCP (Portal 2.16, RFC-0073 Stufe 3): eigene Konstante wie CARE_CARD, damit
# ein Test sie ohne Flask rendern kann.
MCP_CARD = """
{% if i.mcp %}
<div class="card" id="mcp">
  <h2>MCP</h2>
  {% if i.mcp.rehearsal %}
  <p class="muted">Eine Generalprobe ist keine MCP-Quelle und liest keine Quellen
     (RFC-0073).</p>
  {% else %}
  {% if i.mcp.door %}
  <p>Diese App ist eine <strong>MCP-Quelle</strong>: Tür <code>{{ i.mcp.door }}</code>,
     geschützt von den Rollen ihrer Route.</p>
  {% if i.mcp.readers %}
  <p>Gelesen von: {% for r in i.mcp.readers %}<a href="/instances/{{ r }}#mcp">{{ r }}</a>{{ ", " if not loop.last }}{% endfor %}.
     In einer Sicht erscheint sie erst, wenn der Betreiber des Gateways freigibt.</p>
  {% else %}
  <p class="muted">Noch kein Gateway des Mandanten liest diese Quelle.</p>
  {% endif %}
  {% if i.mcp.store %}
  <h3 id="chat">Für den Chat</h3>
  {% if i.mcp.store.done %}
  <p>Freigegeben am {{ i.mcp.store.at }}{% if i.mcp.store.by %} von {{ i.mcp.store.by }}{% endif %}:
     im Gateway <a href="/instances/{{ i.mcp.store.gateway }}#mcp">{{ i.mcp.store.gateway }}</a>
     das Ablagesystem <code>{{ i.mcp.store.name }}</code> ({{ i.mcp.store.kind }}), Ablagetür an für
     {{ i.mcp.store.doors|join(", ") or "—" }}.</p>
  <p class="muted">Im Chat wählt jede Person einen Arbeitsraum und hängt die Ablage dort ein.
     Was sie sieht und ändert, entscheidet diese App selbst.</p>
  {% else %}
  <p>Diese App bringt einen <strong>Ablagen-Konnektor</strong> ({{ i.mcp.store.kind }}) mit: Im Chat
     kann sie Teil eines Arbeitsraums werden.</p>
  {% endif %}
  {% if i.mcp.store.can %}
  <form method="post" action="/instances/{{ i.key }}/chat-store" class="inline">
    <button type="submit"{% if i.mcp.store.done %} class="secondary"{% endif %}>
      {{ "Erneut freigeben" if i.mcp.store.done else "Für den Chat freigeben" }}</button>
    <span class="muted">Das Gateway {{ i.mcp.store.target }} liest die Quelle ein, gibt ihr die Ampel gelb
       (nur, wenn sie noch rot ist), trägt sie als Ablagesystem ein und schaltet die Ablagetür für
       alle seine Zugangsprofile ein, nie für einen Schlüssel.</span>
  </form>
  {% elif i.mcp.store.why_not %}
  <p class="muted">{{ i.mcp.store.why_not }}</p>
  {% endif %}
  {% endif %}
  {% endif %}
  {% if i.mcp.reads %}
  <p>Dieses Gateway liest die <strong>MCP-Quellen seines Mandanten</strong> auf diesem Knoten.</p>
  {% if i.mcp.sources %}
  <table class="mini">
    <tr><th>Quelle</th><th>Pfad</th><th>Tür für Personen</th></tr>
    {% for q in i.mcp.sources %}
    <tr><td><a href="/instances/{{ q.name }}#mcp">{{ q.name }}</a></td><td><code>{{ q.path }}</code></td>
        <td>{{ "ja" if q.door else "nein" }}</td></tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="muted">Keine Quelle: keine App des Mandanten auf diesem Knoten erklärt eine MCP-Tür.</p>
  {% endif %}
  <h3>Anmeldung von Personen</h3>
  {% if i.mcp.idp.state == "on" %}
  <p>Eingerichtet am {{ i.mcp.idp.at }} von {{ i.mcp.idp.by }} über den Konnektor
     <code>{{ i.mcp.idp.connector }}</code>, Realm <code>{{ i.mcp.idp.space }}</code>.</p>
  <table class="mini">
    <tr><td>Issuer</td><td><code>{{ i.mcp.idp.issuer }}</code></td></tr>
    <tr><td>Gateway-Client (vertraulich, nur Tausch)</td><td><code>{{ i.mcp.idp.audience }}</code></td></tr>
    <tr><td>Anmelde-Client (öffentlich, für <code>--client-id</code>)</td><td><code>{{ i.mcp.idp.signin }}</code></td></tr>
    <tr><td>Tausch zum Plattform-Client</td><td><code>{{ i.mcp.idp.platform_audience }}</code></td></tr>
  </table>
  <p class="muted">Das Geheimnis des Gateway-Clients steht nur in der Umgebung der Instanz.
     Von Hand gesetzte Werte (MCPGW_*) gewinnen.</p>
  {% elif i.mcp.idp.state == "off" %}
  <p>Abgeschaltet am {{ i.mcp.idp.off_at }}{% if i.mcp.idp.off_by %} ({{ i.mcp.idp.off_by }}){% endif %}:
     <code>{{ i.mcp.idp.audience }}</code> und <code>{{ i.mcp.idp.signin }}</code> sind im Realm
     deaktiviert, nicht gelöscht.</p>
  {% else %}
  <p class="muted">Nicht eingerichtet. Ohne Anmeldung erreicht dieses Gateway Quellen nur mit
     Agentenschlüsseln (Verfahren T).</p>
  {% endif %}
  {% if i.mcp.can_manage %}
  <form method="post" action="/instances/{{ i.key }}/mcp-idp" class="inline">
    {% if i.mcp.idp.state == "on" %}
    <input type="hidden" name="op" value="off">
    <button type="submit" class="secondary">Anmeldung abschalten</button>
    <span class="muted">Deaktiviert beide Clients im Realm; gelöscht wird nichts.</span>
    {% else %}
    <input type="hidden" name="op" value="on">
    <button type="submit">Anmeldung einrichten</button>
    <span class="muted">Legt im Realm des Mandanten zwei Clients an (oder schaltet sie wieder ein)
       und gibt dem Gateway die Werte.</span>
    {% endif %}
  </form>
  {% elif i.mcp.why_not %}
  <p class="muted">{{ i.mcp.why_not }}</p>
  {% endif %}
  {% endif %}
  {% endif %}
</div>
{% endif %}
"""


# Portal 2.20: eine App, die Personen selbst über den Realm des Mandanten
# anmeldet (identity.oidc_client) -- der Knopf macht, was `oaap idp app` macht.
SIGNIN_CARD = """
{% if i.signin %}
<div class="card" id="anmeldung">
  <h2>Anmeldung über den Realm</h2>
  {% if i.signin.state == "on" %}
  <p>Eingerichtet am {{ i.signin.at }}{% if i.signin.by %} von {{ i.signin.by }}{% endif %}:
     Die App meldet Personen über den Realm <code>{{ i.signin.space }}</code> an, als Client
     <code>{{ i.signin.client }}</code>{% if i.signin.groups %}, mit den Gruppen der Person{% endif %}.</p>
  <table class="mini">
    <tr><td>Issuer</td><td><code>{{ i.signin.issuer }}</code></td></tr>
    {% for u in i.signin.uris %}<tr><td>Rücksprung</td><td><code>{{ u }}</code></td></tr>{% endfor %}
  </table>
  <p class="muted">Das Geheimnis des Clients steht nur in der Umgebung der Instanz. Bekommt die
     Instanz später einen weiteren Namen, hier erneut einrichten.</p>
  {% elif i.signin.state == "off" %}
  <p>Abgeschaltet am {{ i.signin.off_at }}{% if i.signin.off_by %} ({{ i.signin.off_by }}){% endif %}:
     <code>{{ i.signin.client }}</code> ist im Realm deaktiviert, nicht gelöscht.</p>
  {% else %}
  <p class="muted">Noch nicht eingerichtet: Die App benutzt ihre eigenen Konten.</p>
  {% endif %}
  {% if i.signin.can %}
  <form method="post" action="/instances/{{ i.key }}/app-idp" class="inline">
    {% if i.signin.state == "on" %}
    <input type="hidden" name="op" value="on">
    <button type="submit" class="secondary">Erneut einrichten</button>
    <span class="muted">Trägt alle heutigen Namen der Instanz als Rücksprung ein.</span>
    </form>
    <form method="post" action="/instances/{{ i.key }}/app-idp" class="inline">
    <input type="hidden" name="op" value="off">
    <button type="submit" class="secondary">Abschalten</button>
    <span class="muted">Deaktiviert den Client im Realm; gelöscht wird nichts.</span>
    {% else %}
    <input type="hidden" name="op" value="on">
    <button type="submit">Anmeldung über den Realm verbinden</button>
    <span class="muted">Legt im Realm des Mandanten einen Client für diese App an (oder schaltet
       ihn wieder ein) und gibt der App die Werte; der Container startet dafür neu.</span>
    {% endif %}
  </form>
  {% elif i.signin.why_not %}
  <p class="muted">{{ i.signin.why_not }}</p>
  {% endif %}
</div>
{% endif %}
"""


# RFC-0143 stage 3 of the page: the parts the administrators' instance page
# and the bound people's page share. `may` holds the spool actions whose
# forms are offered (the admin page: all of them), `tab_keys` the tabs a
# link may point to.
SITE_PANEL = """
{# I-81 Idee 2+3 (Jörg 27.11.: "Bau die Seitenstatistik aus I-81") #}
<style>.st-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.6rem;margin:.4rem 0 .8rem}
  .st-tile{border:1px solid var(--oaap-border, #ddd);border-radius:8px;padding:.5rem .7rem}
  .st-tile .v{font-size:1.4rem;font-weight:600;display:block}
  .st-tile .k{font-size:.8rem;color:var(--oaap-muted)}
  .st-bars{display:flex;align-items:flex-end;gap:2px;height:7rem;margin:.6rem 0 .2rem}
  .st-bars span{flex:1;background:var(--oaap-accent, #3b6fd8);min-height:1px;border-radius:2px 2px 0 0;opacity:.85}
  .st-bars span.zero{background:var(--oaap-border, #ddd)}
  .st-bars.st-small{height:3rem;margin-top:.2rem}
  .st-axis{display:flex;justify-content:space-between;font-size:.75rem;color:var(--oaap-muted)}
  .st-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));gap:.8rem}
  .st-grid td.n{text-align:right;white-space:nowrap}
  .st-grid td.p{word-break:break-all}</style>
<div class="card">
  <h2>Seitenstatistik</h2>
  <p style="margin:.2rem 0 .6rem">Zeitraum:
    {% for d in (7, 30, 90) %}{% if i.site_days == d %}<strong>{{ d }} Tage</strong>{% else %}<a
      href="/instances/{{ i.key }}?tab=statistik&amp;sd={{ d }}">{{ d }} Tage</a>{% endif %}{% if not loop.last %} · {% endif %}{% endfor %}
    <span class="muted">(Tage nach UTC)</span></p>
  {% set s = i.site %}
  {% if not s %}
  <p class="muted" style="margin:0">Noch nichts gezählt. Gezählt wird, was über die
     Adressen dieser Instanz <strong>von außen</strong> kommt (eigener Name, Alias,
     automatische Adresse) — nicht der LAN-Port. Die Zählung beginnt mit dieser
     Version; frühere Tage gibt es nicht.</p>
  {% else %}
  <div class="st-tiles">
    <div class="st-tile"><span class="v">{{ s.views }}</span><span class="k">Seitenaufrufe</span></div>
    <div class="st-tile"><span class="v">{{ (s.views / i.site_days)|round(1) }}</span><span class="k">pro Tag im Mittel</span></div>
    <div class="st-tile"><span class="v">{{ s.nf|sum(attribute=1) }}</span><span class="k">Seite nicht gefunden (404)</span></div>
    <div class="st-tile"><span class="v">{{ s.bots|selectattr(1, "equalto", "search")|sum(attribute=2) }}</span><span class="k">Anfragen von Suchmaschinen</span></div>
    <div class="st-tile"><span class="v">{{ s.bots|selectattr(1, "equalto", "ai")|sum(attribute=2) }}</span><span class="k">Anfragen von KI-Abrufern</span></div>
  </div>
  {# 0.1.399: Besuche (Tagessalz, 30 Min Pause) #}
  {% set vz = s.visits %}
  {% if vz and vz.n %}
  {% set mean = (vz.dur / vz.multi)|int if vz.multi else 0 %}
  <div class="st-tiles">
    <div class="st-tile"><span class="v">{{ vz.n }}</span><span class="k">Besuche</span></div>
    <div class="st-tile"><span class="v">{{ (vz.multi * 100 / vz.n)|round|int }} %</span><span class="k">mit mehr als einer Seite</span></div>
    <div class="st-tile"><span class="v">{% if vz.multi %}{{ mean // 60 }} Min {{ mean % 60 }} s{% else %}—{% endif %}</span><span class="k">Dauer im Mittel (ab zwei Seiten)</span></div>
    <div class="st-tile"><span class="v">{{ (vz.pages / vz.n)|round(1) }}</span><span class="k">Seiten je Besuch</span></div>
  </div>
  {% elif vz and vz.from %}
  <p class="muted" style="margin:.4rem 0 0">Besuche werden seit {{ vz.from }} gezählt — ein Besuch
     zählt, sobald 30 Minuten nichts mehr von ihm kam.</p>
  {% endif %}
  {% set peak = s.days|map(attribute=1)|max %}
  <div class="st-bars" role="img" aria-label="Seitenaufrufe je Tag">
    {% for day, v in s.days %}<span class="{{ 'zero' if not v }}" title="{{ day }}: {{ v }} Aufruf{{ 'e' if v != 1 }}"
      style="height:{{ ((v / peak * 100) if peak else 0)|round(1) }}%"></span>{% endfor %}
  </div>
  <div class="st-axis"><span>{{ s.days[0][0] }}</span><span>{{ s.days[-1][0] }}</span></div>
  {# I-81 Idee 5: zwei weitere Zeitreihen je Tag #}
  {% for key, label, unit in (("search", "Anfragen von Suchmaschinen je Tag", "Anfrage"),
                               ("nf", "Seite nicht gefunden (404) je Tag", "404")) %}
  {% set row = s.series[key] %}{% set top = row|map(attribute=1)|max %}
  <p class="muted" style="margin:.7rem 0 0">{{ label }}{% if top %} — höchstens {{ top }}{% endif %}</p>
  <div class="st-bars st-small" role="img" aria-label="{{ label }}">
    {% for day, v in row %}<span class="{{ 'zero' if not v }}" title="{{ day }}: {{ v }} {{ unit }}{{ 'n' if unit == 'Anfrage' and v != 1 }}"
      style="height:{{ ((v / top * 100) if top else 0)|round(1) }}%"></span>{% endfor %}
  </div>
  {% endfor %}
  {% endif %}
</div>
{% set ai = i.mode.ai %}
<div class="card" id="ki-abrufer">
  <h2>KI-Abrufer</h2>
  {# gateway 0.2.27 (Jörg 27.11.: „Ok 2“ -- robots.txt-Schalter für KI-Bots) #}
  <p style="margin:.2rem 0 .5rem">Jetzt: <strong>{{ ai.title }}</strong>{% if ai.level %}{% if ai.since %},
     seit {{ ai.since }} UTC{% endif %}{% if ai.by %} (gesetzt von <strong>{{ ai.by }}</strong>){% endif %}.{% if ai.reason %}
     Grund: {{ ai.reason }}{% endif %}{% else %} — die Plattform greift nicht ein; eine
     eigene <code>robots.txt</code> der App geht unverändert hinaus.{% endif %}</p>
  {% if ai.level %}<p class="muted" style="margin:0 0 .5rem">Die Plattform beantwortet
     <code>/robots.txt</code> selbst und weist diese Kennungen mit 403 ab:
     {{ ai.names|join(", ") }}. Suchmaschinen (Google, Bing, …) sind nie betroffen.</p>{% endif %}
  {% if 'ai-fetchers' in may %}
  <form method="post" action="/instances/{{ i.key }}/ai-fetchers">
    <input type="hidden" name="tab" value="statistik">
    {% for lv, title, text in ai.choices %}
    <label style="display:block;margin:.2rem 0"><input type="radio" name="level" value="{{ lv }}"
      {{ 'checked' if lv == ai.level }}> <strong>{{ title }}</strong> — <span class="muted">{{ text }}</span></label>
    {% endfor %}
    <label>Grund (steht im Mandantenlog)
      <input type="text" name="reason" maxlength="300"></label>
    <button class="secondary">Übernehmen</button>
  </form>
  {% endif %}
  <p class="muted" style="margin:.5rem 0 0">Eine <code>robots.txt</code> ist eine Bitte;
     die 403 gilt auch für Abrufer, die sie nicht lesen. Wer sich mit falscher Kennung
     ausgibt, kommt durch — erkannt wird nur, was der Abrufer selbst angibt. Ob die
     Sperre wirkt, zeigt die Tabelle „Suchmaschinen und KI“ in der Spalte „abgewiesen“.</p>
</div>
{% set sw = i.mode.watch %}
<div class="card" id="hinweise">
  <h2>Hinweise zur Webseite</h2>
  {# I-81 Idee 5 (Jörg 27.11.: „Idee 5“) -- oaap.core.notifications 0.17 #}
  <p style="margin:.2rem 0 .5rem">{% if sw.on %}<strong>An</strong>{% if sw.since %}, seit
     {{ sw.since }} UTC{% endif %}{% if sw.by %} (gesetzt von <strong>{{ sw.by }}</strong>){% endif %}.
     {% else %}<strong>Aus.</strong>{% endif %} Ist es an, schickt die Plattform über die
     Verteiler des Mandanten (Nachrichten → Verteiler, Kategorie „Betrieb“) eine Mail, wenn</p>
  <ul style="margin:0 0 .5rem">
    <li><strong>Google lange nicht da war:</strong> Googlebot hat die Seite
        {{ sw.google_days }} Tage nicht abgerufen — gezählt ab dem letzten Besuch, frühestens ab
        dem Einschalten;</li>
    <li><strong>die 404-Fehler steigen:</strong> Besucher (keine Automaten) riefen in den
        letzten 7 Tagen mindestens 20-mal eine Seite auf, die es nicht gibt, und doppelt so oft
        wie sonst je Woche (Vergleich mit bis zu vier Wochen davor; geurteilt wird erst nach
        zwei Wochen Zählung).</li>
  </ul>
  <p class="muted" style="margin:0 0 .5rem">Je Lage eine Mail, wenn sie beginnt, und eine,
     wenn sie vorbei ist — keine tägliche Erinnerung. Wer sie lieber nur im Wochenbericht
     liest, stellt das am Verteiler ein.{% if not sw.production %} <strong>Diese Instanz ist
     eine Test-Instanz</strong> — sie sendet <code>noindex</code>, Google bleibt zu Recht
     weg; gemeldet wird erst, wenn sie produktiv ist.{% endif %}</p>
  {% if 'site-watch' in may %}
  <form method="post" action="/instances/{{ i.key }}/site-watch">
    <input type="hidden" name="tab" value="statistik">
    <input type="hidden" name="op" value="{{ 'off' if sw.on else 'on' }}">
    <button class="secondary">{{ 'Hinweise ausschalten' if sw.on else 'Hinweise einschalten' }}</button>
  </form>
  {% endif %}
</div>
{% set scm = i.mode.check or {} %}{% set ck = i.check or {} %}
<div class="card" id="seiten-check">
  <h2>Seiten-Check</h2>
  {# RFC-0141 Stufen 1–3 (Jörg 28.11.: „Ok i-83“, D1–D7 wie empfohlen) #}
  <style>.sc-lights{display:flex;flex-wrap:wrap;gap:.5rem;margin:.4rem 0 .7rem}
    .sc-light{display:flex;align-items:center;gap:.4rem;border:1px solid var(--oaap-border, #ddd);border-radius:999px;padding:.2rem .7rem;font-size:.9rem}
    .sc-dot{width:.8rem;height:.8rem;border-radius:50%;display:inline-block}
    .sc-red{background:#c62828}.sc-yellow{background:#f2b600}.sc-green{background:#2e7d32}.sc-grey{background:#9e9e9e}
    .sc-rows{list-style:none;padding:0;margin:0}
    .sc-rows>li{border-top:1px solid var(--oaap-border, #eee);padding:.45rem 0}
    .sc-rows .sc-why,.sc-rows .sc-todo{display:block;font-size:.88rem}
    .sc-rows .sc-why{color:var(--oaap-muted)}
    .sc-tag{font-size:.75rem;border:1px solid var(--oaap-border, #ddd);border-radius:4px;padding:0 .3rem;margin-left:.3rem;white-space:nowrap}
    .sc-rows details ul{margin:.3rem 0 0 .2rem;padding-left:1rem}
    .sc-new{font-size:.75rem;background:#1565c0;color:#fff;border-radius:4px;padding:0 .3rem;margin-left:.3rem}
    .sc-hist{display:block;margin:.5rem 0 .2rem}
    .sc-hist .r{fill:#c62828}.sc-hist .y{fill:#f2b600}.sc-hist .g{fill:#9e9e9e}</style>
  <p style="margin:.2rem 0 .5rem">{% if scm.on %}<strong>An</strong>{% if scm.since %}, seit
     {{ scm.since }} UTC{% endif %}{% if scm.by %} (gesetzt von <strong>{{ scm.by }}</strong>){% endif %}.
     Geprüft wird jeden <strong>{{ ck.weekday }}</strong>.{% else %}<strong>Aus.</strong>{% endif %}
     Ist es an, liest dieser Knoten einmal pro Woche die öffentliche Startseite so, wie ein
     Browser sie liest — die Seite, ihre eigenen Skripte, Styles und Bilder, <code>robots.txt</code>
     und Sitemap, dazu bis zu zehn Unterseiten aus Sitemap und Links, ein paar Dutzend Anfragen
     nacheinander. Er probiert nichts aus, ruft keine geheimen Pfade auf und speichert keinen
     Text der Seite.</p>
  {% if not sw.production %}<p class="muted" style="margin:0 0 .5rem"><strong>Diese Instanz
     ist eine Test-Instanz</strong> — geprüft werden nur Produktivinstanzen.</p>{% endif %}
  {% set last = ck.last %}
  {% if last %}
  <p class="muted" style="margin:0 0 .2rem">Zuletzt geprüft: {{ last.at }} UTC
     ({{ 'Wochenlauf' if last.by == 'wochenlauf' else ('Knopf' if last.by == 'knopf' else last.by) }}),
     <code>{{ last.host }}</code> — {{ last.n.requests }} Anfragen, {{ last.n.seconds }} s,
     {{ last.n.kb }} KB.</p>
  <div class="sc-lights">
    {% for area, lv in (ck.lights or last.lights).items() %}{% if lv %}<span class="sc-light"><span class="sc-dot sc-{{ lv }}"
      aria-hidden="true"></span>{{ area }}: <strong>{{ {'red': 'rot', 'yellow': 'gelb', 'green': 'grün', 'grey': 'grau'}[lv] }}</strong></span>{% else %}<span class="sc-light"><span class="sc-dot sc-grey"
      aria-hidden="true"></span>{{ area }}: <span class="muted">beim nächsten Lauf</span></span>{% endif %}{% endfor %}
  </div>
  {% if ck.history and ck.history|length > 1 %}
  <svg class="sc-hist" width="{{ ck.history|length * 14 }}" height="44" role="img"
       aria-label="Verlauf der letzten {{ ck.history|length }} Läufe: rote und gelbe Punkte je Lauf">
    {% for h in ck.history %}<g><title>{{ h.at }} UTC: {% if h.grey %}nicht erreichbar{% else %}{{ h.red }} rot, {{ h.yellow }} gelb{% endif %}</title>
      {% if h.grey %}<rect class="g" x="{{ h.x }}" y="36" width="10" height="4"></rect>{% else %}
      {% if h.hy %}<rect class="y" x="{{ h.x }}" y="{{ h.yy }}" width="10" height="{{ h.hy }}"></rect>{% endif %}
      {% if h.hr %}<rect class="r" x="{{ h.x }}" y="{{ h.yr }}" width="10" height="{{ h.hr }}"></rect>{% endif %}
      {% if not h.hr and not h.hy %}<rect class="g" x="{{ h.x }}" y="39" width="10" height="1"></rect>{% endif %}{% endif %}</g>{% endfor %}
  </svg>
  <p class="muted" style="margin:0 0 .4rem;font-size:.85rem">Verlauf der letzten {{ ck.history|length }} Läufe — je Lauf ein Balken, rot unten, gelb darüber.</p>
  {% endif %}
  {% if last.grey %}<p><strong>{{ last.grey }}</strong> Das ist kein Fehler der Seite: Der Weg
     von diesem Knoten zum öffentlichen Namen und zurück ist versperrt (Rückschleife am Router).</p>
  {% elif not ck.rows %}<p>Keine Punkte — in allen Bereichen ist alles grün.</p>
  {% else %}
  <p style="margin:.2rem 0 .3rem">{% if ck.red %}<strong>{{ ck.red }} roter Punkt{{ 'e' if ck.red != 1 }}</strong> — das schadet
     jetzt. {% endif %}{{ ck.yellow }} gelbe{{ 'r' if ck.yellow == 1 }} Punkt{{ 'e' if ck.yellow != 1 }} — lohnt sich.
     {% if ck.compared and ck.new %}<strong>{{ ck.new }} neu</strong> seit dem letzten Lauf. {% endif %}
     <span class="muted">„Plattform“ heißt: ein Schalter hier im Portal; „Seite“: die Autorin oder der Autor der Seite.
     Recht: Hinweise, keine Rechtsberatung.</span></p>
  <ul class="sc-rows">
    {% for row in ck.rows %}
    {% if row.group %}
    <li><details><summary><span class="sc-dot sc-yellow" aria-hidden="true"></span>
      <strong>{{ row.title }}</strong> <span class="sc-tag">{{ row.area }}</span><span class="sc-tag">{{ {'plattform': 'Plattform', 'seite': 'Seite'}.get(row.fix, '—') }}</span>{% if ck.compared and row.new %}<span class="sc-new">{{ row.new }} neu</span>{% endif %}</summary>
      <ul>{% for f in row.points %}<li>{% for t, c in f.found_parts %}{% if c %}<code>{{ t }}</code>{% else %}{{ t }}{% endif %}{% endfor %}{% if ck.compared and f.new %}<span class="sc-new">neu</span>{% endif %} <span class="muted">— {% for t, c in f.todo_parts %}{% if c %}<code>{{ t }}</code>{% else %}{{ t }}{% endif %}{% endfor %}</span></li>{% endfor %}</ul>
    </details></li>
    {% else %}{% set f = row.f %}
    <li><span class="sc-dot sc-{{ f.level }}" aria-hidden="true"></span>
      <strong>{% for t, c in f.found_parts %}{% if c %}<code>{{ t }}</code>{% else %}{{ t }}{% endif %}{% endfor %}</strong> <span class="sc-tag">{{ f.area }}</span><span class="sc-tag">{{ {'plattform': 'Plattform', 'seite': 'Seite'}.get(f.fix, '—') }}</span>{% if ck.compared and f.new %}<span class="sc-new">neu</span>{% endif %}
      <span class="sc-why">{{ f.why }}</span>
      <span class="sc-todo">Was tun: {% for t, c in f.todo_parts %}{% if c %}<code>{{ t }}</code>{% else %}{{ t }}{% endif %}{% endfor %}{% if f.link and f.link in tab_keys %} <a href="/instances/{{ i.key }}?tab={{ f.link }}">Zum Reiter</a>{% endif %}</span></li>
    {% endif %}
    {% endfor %}
  </ul>
  {% endif %}
  {% if ck.compared and ck.fixed %}<p style="margin:.5rem 0 .2rem"><strong>Seit dem letzten Lauf behoben:</strong></p>
  <ul style="margin:0 0 .3rem">{% for f in ck.fixed %}<li>{% for t, c in f.found_parts %}{% if c %}<code>{{ t }}</code>{% else %}{{ t }}{% endif %}{% endfor %} <span class="muted">({{ f.area }})</span></li>{% endfor %}</ul>{% endif %}
  {% if last.notes %}<p class="muted" style="margin:.4rem 0 0">{{ last.notes|join(" ") }}</p>{% endif %}
  {% elif scm.on %}<p class="muted">Noch kein Ergebnis — der erste Lauf dauert etwa eine Minute.</p>
  {% endif %}
  <div style="display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.6rem">
  {% if scm.on and 'site-check:run' in may %}
  <form method="post" action="/instances/{{ i.key }}/site-check">
    <input type="hidden" name="tab" value="statistik"><input type="hidden" name="op" value="run">
    <button {{ 'disabled' if ck.button_wait }}>Jetzt prüfen</button>
  </form>
  {% endif %}
  {% if (scm.on or sw.production) and 'site-check' in may %}
  <form method="post" action="/instances/{{ i.key }}/site-check">
    <input type="hidden" name="tab" value="statistik">
    <input type="hidden" name="op" value="{{ 'off' if scm.on else 'on' }}">
    <button class="secondary">{{ 'Seiten-Check ausschalten' if scm.on else 'Seiten-Check einschalten' }}</button>
  </form>
  {% endif %}
  </div>
  {% if scm.on and ck.button_wait %}<p class="muted" style="margin:.3rem 0 0">„Jetzt prüfen“ geht
     wieder in {{ ck.button_wait }} Minute{{ 'n' if ck.button_wait != 1 }} — höchstens einmal pro Stunde.</p>{% endif %}
  <p class="muted" style="margin:.5rem 0 0">Eine Mail gibt es nur, wenn auch die „Hinweise zur
     Webseite“ an sind, und nur bei einem neuen roten Punkt — eine, wenn er auftaucht, eine, wenn
     ein Lauf ohne Rot ihn beendet. Gelbe Punkte stehen hier und im Wochenbericht. In der
     Seitenstatistik zählt der Check als Automat „Seiten-Check (OAAP)“, nie als Besuch.</p>
</div>
{% if s %}
<div class="st-grid">
  <div class="card"><h2>Seiten</h2>
    {% if s.pages %}<table>{% for p, n in s.pages[:15] %}<tr><td class="p"><code>{{ p }}</code></td><td class="n">{{ n }}</td></tr>{% endfor %}</table>
    {% if s.pages|length > 15 %}<p class="muted">… und {{ s.pages|length - 15 }} weitere</p>{% endif %}
    {% else %}<p class="muted">Keine Seitenaufrufe im Zeitraum.</p>{% endif %}</div>
  <div class="card"><h2>Herkunft</h2>
    {% if s.ref %}<table>{% for h, n in s.ref[:15] %}<tr><td class="p">{{ h }}</td><td class="n">{{ n }}</td></tr>{% endfor %}</table>
    {% else %}<p class="muted">Kein Aufruf kam mit einem fremden Verweis — direkt
      eingegeben, aus einem Lesezeichen oder ohne Referer.</p>{% endif %}</div>
  <div class="card"><h2>Geräte</h2>
    {% if s.dev %}<table>{% for d, n in s.dev %}<tr><td>{{ device_titles.get(d, d) }}</td>
      <td class="n">{{ n }} <span class="muted">({{ (n * 100 / s.views)|round|int if s.views else 0 }} %)</span></td></tr>{% endfor %}</table>
    {% else %}<p class="muted">—</p>{% endif %}</div>
  <div class="card"><h2>Suchmaschinen und KI</h2>
    {% if s.bots %}<table><tr><th>Wer</th><th>Art</th><th class="n">Anfragen</th><th class="n">abgewiesen</th><th class="n">nicht echt</th><th>zuletzt</th></tr>
    {% for name, kind, n, last in s.bots %}<tr><td>{{ name }}</td><td class="muted">{{ kind_titles.get(kind, kind) }}</td>
      <td class="n">{{ n }}</td><td class="n">{{ s.denied.get(name, 0) or "—" }}</td><td class="n">{{ (s.fake or {}).get(name, 0) or "—" }}</td><td class="muted">{{ last or "—" }}</td></tr>{% endfor %}</table>
    {% else %}<p class="muted">Noch keine Suchmaschine und kein KI-Abrufer.</p>{% endif %}
    <p class="muted" style="margin:.5rem 0 0">Erkannt an der Kennung (User-Agent), die
      jeder Abrufer selbst angibt. Google, Bing, Apple, Yandex und Baidu werden zusätzlich
      per Rückwärts-DNS geprüft: Wer sich nur als eine von ihnen ausgibt, steht unter
      „angebliche Suchmaschine“ und in der Spalte „nicht echt“. KI-Abrufer sind ungeprüft.
      „Zuletzt“ gilt über alle gespeicherten Tage.</p></div>
  <div class="card"><h2>Nicht gefunden (404)</h2>
    {% if s.nf %}<table>{% for p, n in s.nf[:15] %}<tr><td class="p"><code>{{ p }}</code></td><td class="n">{{ n }}</td></tr>{% endfor %}</table>
    {% else %}<p class="muted">Keine 404 im Zeitraum.</p>{% endif %}</div>
</div>
{% endif %}
<p class="muted">Gezählt wird aus dem Zugriffsprotokoll des Gateways, <strong>ohne
Cookie und ohne Skript</strong> — beim Besucher wird nichts gespeichert. Ein Aufruf
ist eine HTML-Seite, die mit Erfolg ausgeliefert wurde (keine Bilder, Skripte,
Anmeldeseiten der Plattform). Abgelegt werden nur Zahlen je Tag: keine IP-Adresse,
kein Benutzer, kein Suchteil der Adresse. Aufbewahrt werden {{ site_keep_days }} Tage.
Ein <strong>Besuch</strong> sind die Aufrufe eines Browsers mit höchstens 30 Minuten
Pause. Wiedererkannt wird er nur an einem Prüfwert aus Adresse und Browserkennung mit
einem Zufallssalz, das jeden Tag neu ist und nur im Arbeitsspeicher des Servers liegt —
niemand lässt sich über Tage verfolgen, und abgelegt wird nur die Zahl. Die Dauer reicht
von der ersten bis zur letzten Seite; wie lange die letzte gelesen wurde, sieht kein
Protokoll. Mehrere Menschen hinter einem Anschluss mit demselben Browser zählen als
einer.</p>
"""


DIAG_FACTS = """
<div class="card">
  <h2>Zustand</h2>
  {% if not i.diag.state_known %}
  <p class="muted">Der Knoten hat dem Portal noch nicht mitgeteilt, wie es
     den Containern dieser Instanz geht. Das sagt <em>nichts</em> darüber,
     ob die App läuft — nur, dass diese Seite es nicht weiß. Die Angabe
     wird jede Minute erneuert.</p>
  {% else %}
  <table class="mini">
    <tr><th>Dienst</th><th>Zustand</th><th>Seit</th><th>Neustarts</th></tr>
    {% for s in i.diag.state %}
    <tr>
      <td><code>{{ s.service or "(einziger)" }}</code></td>
      <td>{{ s.label }}{% if s.state == 'exited' %} (Exit-Code {{ s.exit_code }}){% endif %}
          {% if s.oom %} <span class="badge todo">Speichermangel</span>{% endif %}
          {% if s.health %}<br><span class="muted">{{ s.health }}</span>{% endif %}</td>
      <td>{{ s.since or "—" }}</td>
      <td>{{ s.restarts }}</td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted">Das sind Tatsachen über den Container, nicht Inhalte der
     App — deshalb brauchen sie keine Freischaltung. Stand:
     {{ i.diag.state_written or "unbekannt" }} UTC.</p>
  {% endif %}
</div>

<div class="card" id="neustarts">
  <h2>Neustarts</h2>
  {% if i.restarts %}
  <table class="mini">
    <tr><th>Zeit (UTC)</th><th>Ursache</th><th>Dienst</th><th>Wer</th><th>Hinweis</th></tr>
    {% for r in i.restarts %}
    <tr>
      <td style="white-space:nowrap">{{ r.when }}</td>
      <td>{% if r.outside %}<span class="badge todo">{{ r.label }}</span>{% else %}{{ r.label }}{% endif %}</td>
      <td>{% if r.service %}<code>{{ r.service }}</code>{% else %}<span class="muted">alle</span>{% endif %}</td>
      <td>{{ r.by or "—" }}</td>
      <td>{{ r.detail }}</td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted">Jeder Neustart durch die Plattform steht hier mit Grund und
     Person. Starts von außen — ein Absturz, den Docker neu gestartet hat, ein
     Neustart des Knotens, ein <code>docker restart</code> — findet der
     Minutentakt und markiert sie. Die letzten {{ i.restarts|length }} Einträge.</p>
  {% else %}
  <p class="muted">Noch nichts aufgezeichnet. Der Knoten schreibt jeden Neustart
     ab Version 0.1.374 auf; frühere kennt diese Seite nicht.</p>
  {% endif %}
</div>

"""


BOUND_BODY = """
<a class="back" href="/meine-instanzen">← Meine Instanzen</a>
<div class="objhead">
  <div class="titleline">
    <h1>{{ i.name }}</h1>
    <span class="badge {{ 'test' if i.is_test else 'off' }}">{{ i.channel_label }}</span>
    <span class="badge">{{ i.title }}</span>
  </div>
  <p class="sub">{{ i.app_name }} {{ i.version }}{% if i.via_name %} · zuständig über die
     Produktivinstanz <strong>{{ i.via_name }}</strong>{% endif %}</p>
  <div class="facts">
    <div><span class="k">Adresse</span><span class="v">
      {% if i.address_url %}<a href="{{ i.address_url }}" target="_blank" rel="noopener">{{ i.address_host }} <span aria-hidden="true">&#8599;</span></a>
      {% else %}— <span class="muted">(kein externer Name)</span>{% endif %}</span></div>
    {% if i.diag %}<div><span class="k">Zustand</span><span class="v">
      {% if not i.diag.state_known %}<span class="muted">unbekannt</span>
      {% else %}{% for s in i.diag.state %}{{ "" if loop.first else " · " }}{{
        s.label }}{% if s.service %} ({{ s.service }}){% endif %}{% endfor %}
      {% endif %}</span></div>{% endif %}
    <div><span class="k">Zuletzt gestartet</span><span class="v">
      {% if i.last_start %}<a href="?tab=diagnose#neustarts">{{ i.last_start }}</a>
      {% else %}<span class="muted">noch nichts aufgezeichnet</span>{% endif %}</span></div>
    <div><span class="k">Wartung</span><span class="v">{{ "an" if i.mode.maintenance else "aus" }}</span></div>
  </div>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if i.diag and i.diag.warning %}
<div class="card warn">
  <h2>Der Zustand dieser Instanz</h2>
  <p>{{ i.diag.warning }}</p>
  <p><a class="btn" href="/instances/{{ i.key }}?tab=diagnose">Zur Diagnose</a></p>
</div>
{% endif %}
<nav class="tabs">
  {% for key, label in tabs %}
  <a href="/instances/{{ i.key }}?tab={{ key }}" class="{{ 'active' if key == tab }}">{{ label }}</a>
  {% endfor %}
</nav>

<section class="panel {{ 'active' if tab == 'ueberblick' }}">
<div class="card">
  <h2>Was du hier tun kannst</h2>
  <p class="muted">Du bist für diese Instanz <strong>{{ i.title }}</strong>.
  {% if i.role == 'observer' %}Als Beobachter siehst du Zustand, Seitenstatistik und Diagnose,
     schalten kannst du hier nichts.{% else %}Konfiguration, Adressen, Zugriff und das Entfernen
     bleiben bei der Mandantenverwaltung; sie hat dich gebunden und ändert deine Rolle.{% endif %}</p>
  {% if 'wake' in may and i.mode.state %}
  <hr>
  <p><span class="badge todo">Standby</span> Die Instanz schläft{% if i.mode.since %}
     seit {{ i.mode.since }} UTC{% endif %}.</p>
  <form method="post" action="/instances/{{ i.key }}/wake">
    <input type="hidden" name="tab" value="ueberblick">
    <button {{ 'disabled' if i.mode.state == 'waking' }}>{{ 'Wird geweckt …' if i.mode.state == 'waking' else 'Jetzt aufwecken' }}</button>
  </form>
  {% endif %}
  {% if 'maintenance' in may %}
  <hr>
  {% if i.mode.maintenance %}
  <p><span class="badge todo">Wartung</span> Nur Verwalter kommen hinein{% if i.mode.m_since %},
     seit {{ i.mode.m_since }} UTC{% endif %}{% if i.mode.m_by %} (gesetzt von
     <strong>{{ i.mode.m_by }}</strong>){% endif %}. Alle anderen sehen:
     „{{ i.mode.m_message or 'Wir sind in Kürze wieder da.' }}“</p>
  <form method="post" action="/instances/{{ i.key }}/maintenance">
    <input type="hidden" name="tab" value="ueberblick">
    <input type="hidden" name="op" value="off">
    <button>Wartungsmodus beenden</button>
  </form>
  {% else %}
  <p>Im <strong>Wartungsmodus</strong> läuft die Instanz weiter, aber nur
     Verwalter kommen hinein. Alle anderen sehen den Text unten.</p>
  <form method="post" action="/instances/{{ i.key }}/maintenance">
    <input type="hidden" name="tab" value="ueberblick">
    <input type="hidden" name="op" value="on">
    <label>Text für Besucher
      <input type="text" name="message" maxlength="500" placeholder="Wir sind in Kürze wieder da."></label>
    <button class="secondary">Wartungsmodus einschalten</button>
  </form>
  {% endif %}
  {% endif %}
  {% if 'login-required' in may and not i.mode.rehearsal %}
  <hr>
  {% if i.mode.strict %}
  <p><span class="badge todo">Nur mit Anmeldung</span> Jede Route verlangt
     eine Anmeldung, auch die öffentlichen des Pakets{% if i.mode.s_since %},
     seit {{ i.mode.s_since }} UTC{% endif %}.{% if i.mode.s_reason %}
     Grund: {{ i.mode.s_reason }}{% endif %}</p>
  <form method="post" action="/instances/{{ i.key }}/login-required">
    <input type="hidden" name="tab" value="ueberblick">
    <input type="hidden" name="op" value="off">
    <button>Wieder wie im Paket</button>
  </form>
  {% elif i.mode.public_routes %}
  <p><strong>Anmeldung auf allen Routen:</strong> Danach ohne Anmeldung nicht mehr erreichbar:
     {% for p in i.mode.public_routes %}<code>{{ p }}</code>{{ ', ' if not loop.last }}{% endfor %}.</p>
  <form method="post" action="/instances/{{ i.key }}/login-required">
    <input type="hidden" name="tab" value="ueberblick">
    <input type="hidden" name="op" value="on">
    <label>Grund (steht im Mandantenlog)
      <input type="text" name="reason" maxlength="300"></label>
    <button class="secondary">Anmeldung auf allen Routen einschalten</button>
  </form>
  {% endif %}
  {% endif %}
  {% if 'restart' in may %}
  <hr>
  <p><strong>Neu starten:</strong> Die App ist einige Sekunden nicht erreichbar; Daten,
     Adresse, Version und Konfiguration bleiben.</p>
  <form method="post" action="/instances/{{ i.key }}/restart">
    <input type="hidden" name="tab" value="ueberblick">
    <button class="secondary" {{ 'disabled' if i.diag and i.diag.deploy_running }}>Jetzt neu starten</button>
  </form>
  {% endif %}
</div>
{% if ('promote' in may and i.promote) or ('rollback' in may and i.packages) %}
<div class="card" id="version">
  <h2>Version</h2>
  {% if 'promote' in may and i.promote %}{% set p = i.promote %}
  <p><strong>Getestete Version übernehmen:</strong> Die Test-Instanz
     <strong>{{ p.from_name }}</strong> läuft Version <strong>{{ p.from_version }}</strong>{% if
     p.commit %} (Commit <code>{{ p.commit }}</code>){% endif %}, die Produktivinstanz
     <strong>{{ p.to_name }}</strong> Version <strong>{{ p.to_version }}</strong>.
     „Übernehmen“ installiert in {{ p.to_name }} <strong>genau das, was in der
     Test-Instanz läuft</strong> — dieselben Bytes, nichts Neueres.</p>
  {% if p.same %}<p class="muted">Beide laufen dieselbe Version; Übernehmen baut sie noch einmal.</p>{% endif %}
  <form method="post" action="/instances/{{ p.from_key }}/promote">
    <input type="hidden" name="tab" value="ueberblick">
    <input type="hidden" name="target" value="{{ p.to_name }}">
    <button class="secondary">Nach {{ p.to_name }} übernehmen</button>
  </form>
  <p class="muted">Darf die neue Version mehr als die laufende (andere Rechte,
     Netze, Datenzugriffe), bricht die Übernahme ab und nennt jeden Grund.
     Bestätigen kann das nur die Mandantenverwaltung.</p>
  {% endif %}
  {% if 'rollback' in may and i.packages %}
  {% if 'promote' in may and i.promote %}<hr>{% endif %}
  <p><strong>Zurück auf eine frühere Version:</strong> Diese Instanz läuft aus
     einem Paket, das hier liegt. Jedes frühere Paket lässt sich wieder
     ausrollen; Daten und Konfiguration bleiben.</p>
  <table>
    <tr><th>Paket</th><th>Empfangen</th><th></th></tr>
    {% for a in i.packages %}
    <tr>
      <td><code>{{ a.file }}</code>{% if a.running %} <span class="badge">in Betrieb</span>{% endif %}</td>
      <td>{{ a.received }}</td>
      <td>{% if not a.running %}
        <form method="post" action="/instances/{{ i.key }}/rollback" style="display:inline">
          <input type="hidden" name="tab" value="ueberblick">
          <input type="hidden" name="artifact" value="{{ a.file }}">
          <button class="secondary">Hierauf zurück</button>
        </form>{% endif %}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}
</div>
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'statistik' }}">
""" + SITE_PANEL + """
</section>

<section class="panel {{ 'active' if tab == 'diagnose' }}">
{% if i.history %}{{ i.mx_style }}{{ i.history }}{% endif %}
{% if i.diag %}
""" + DIAG_FACTS + """
{% endif %}
</section>
"""


INSTANCE_EDIT_BODY = """
<a class="back" href="/instances?back=1">← Zurück zur Liste</a>
<div class="objhead">
  <div class="titleline">
    <h1>{{ i.name }}</h1>
    <span class="badge {{ 'test' if i.is_test else 'off' }}">{{ i.channel_label }}</span>
    {% if i.rehearsal %}<span class="badge todo">{{ i.rehearsal.badge }} ·
       {{ i.rehearsal.left }}</span>{% endif %}
    {% if i.pending %}<span class="badge todo">Bestätigung offen</span>{% endif %}
  </div>
  {% if i.rehearsal %}<p class="sub">{{ i.rehearsal_note }}</p>{% endif %}
  <p class="sub">{{ i.app_name }} {{ i.version }} · Kennung <code>{{ i.app_id }}</code></p>
  <div class="facts">
    <div><span class="k">Adresse</span><span class="v">
      {% if i.address_url %}<a href="{{ i.address_url }}" target="_blank" rel="noopener">{{ i.address_host }} <span aria-hidden="true">&#8599;</span></a>
      {% else %}— <span class="muted">(kein externer Name)</span>{% endif %}</span></div>
    <div><span class="k">Sichtbar für</span><span class="v">{{ i.visibility_label }}</span></div>
    <div><span class="k">Kachel</span><span class="v">{{ "im Launchpad" if i.tile_visible else "ausgeblendet" }}</span></div>
    <div><span class="k">Herkunft</span><span class="v">{{ i.source_label }}</span></div>
    <div><span class="k">Zuletzt gestartet</span><span class="v">
      {% if i.last_start %}<a href="?tab=diagnose#neustarts">{{ i.last_start }}</a>
      {% else %}<span class="muted">noch nichts aufgezeichnet</span>{% endif %}</span></div>
    <div><span class="k">Deploy-Token</span><span class="v">
      {% if not i.is_test %}<span class="muted">nur für Test-Instanzen</span>
      {% elif i.token_created %}seit {{ i.token_created }}
      {% else %}<span class="muted">keins</span>{% endif %}</span></div>
    <div><span class="k">Verbindungen</span><span class="v">
      {% if i.links %}{{ i.links|length }} zu {{ i.links|join(", ") }}
      {% else %}<span class="muted">keine — isoliert</span>{% endif %}</span></div>
    {# RFC-0038 D1: immer sichtbar, ohne Freischaltung — es sind
       Tatsachen ueber einen Container, nichts, was die App schrieb. #}
    {% if i.diag %}<div><span class="k">Zustand</span><span class="v">
      {% if not i.diag.state_known %}<span class="muted">unbekannt</span>
      {% else %}{% for s in i.diag.state %}{{ "" if loop.first else " · " }}{{
        s.label }}{% if s.service %} ({{ s.service }}){% endif %}{% endfor %}
      {% endif %}</span></div>{% endif %}
  </div>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if i.diag and i.diag.warning %}
{# Ueber den Reitern, wie die offene Bestaetigung darunter: ein
   Container, der immer wieder neu startet, darf nicht in einem Reiter
   verborgen sein, den niemand oeffnet (RFC-0038 D1). #}
<div class="card warn">
  <h2>Der Zustand dieser Instanz</h2>
  <p>{{ i.diag.warning }}</p>
  <p><a class="btn" href="/instances/{{ i.key }}?tab=diagnose">Zur Diagnose</a></p>
</div>
{% endif %}
{% if i.pending %}
{# Über den Reitern, nicht in einem: eine anstehende Entscheidung darf
   die Gruppierung nicht verstecken (design guidelines 6.2.2). #}
<div class="card warn">
  <h2>Deployment wartet auf Bestätigung</h2>
  <p>Eine Anmeldung für <strong>Version {{ i.pending.version }}</strong> würde
     erweitern, was diese Instanz erreichen darf oder wer sie erreichen darf.
     Deshalb ist sie abgelehnt worden, bis Du zustimmst:</p>
  <ul>{% for r in i.pending.reasons %}<li>{{ r }}</li>{% endfor %}</ul>
  <p class="muted">Die Bestätigung gilt für <em>genau dieses</em> Manifest, nicht
     für das nächste Deployment. Nach dem Zustimmen meldet die KI dieselbe
     Version erneut an und lädt hoch.</p>
  <form method="post" action="/instances/{{ i.key }}/envelope" style="display:inline">
    <input type="hidden" name="tab" value="{{ tab }}">
    <input type="hidden" name="op" value="confirm">
    <input type="hidden" name="manifest_sha" value="{{ i.pending.manifest_sha }}">
    <button>Erweiterung bestätigen</button>
  </form>
  <form method="post" action="/instances/{{ i.key }}/envelope" style="display:inline">
    <input type="hidden" name="tab" value="{{ tab }}">
    <input type="hidden" name="op" value="reject">
    <button class="secondary">Verwerfen</button>
  </form>
</div>
{% endif %}
<nav class="tabs">
  {% for key, label in tabs %}
  <a href="/instances/{{ i.key }}?tab={{ key }}"
     class="{{ 'active' if key == tab }}{{ ' danger' if key == 'verwaltung' }}">{{ label }}</a>
  {% endfor %}
</nav>

<section class="panel {{ 'active' if tab == 'ueberblick' }}">
{% if i.setup_recipes %}
<div class="card" id="einrichten">
  <h2>Einrichten…</h2>
  <p class="muted">Rezepte, die mit dieser App arbeiten. „Was fehlt noch?“ fragt die Apps und ändert nichts.</p>
  <ul>{% for r in i.setup_recipes %}
    <li><a href="/einrichten/rezept/{{ r.id }}?{{ r.need }}={{ i.name|urlencode }}">{{ r.title }}</a></li>{% endfor %}
  </ul>
</div>
{% endif %}
""" + MCP_CARD + SIGNIN_CARD + """
<div class="card">
  <h2>Was die App mitbringt</h2>
  {% if i.description %}<p>{{ i.description }}</p>{% endif %}
  <p class="muted">Das hier ist die Selbstauskunft der App aus ihrem Manifest —
     sie kann sich mit dem nächsten Deployment ändern. Was <em>Du</em>
     entscheidest, steht in den anderen Reitern.</p>
  <h3>Routen</h3>
  <table class="mini">
    <tr><th>Pfad</th><th>Wer darf hinein</th></tr>
    {% for r in i.route_rows %}
    <tr><td><code>{{ r.path }}</code></td><td>{{ r.who }}</td></tr>
    {% endfor %}
  </table>
  <p class="muted">Die Rollen erzwingt das Gateway bei jeder Anfrage — nicht
     diese Seite und nicht die App.</p>
  {% if i.services|length > 1 %}
  <h3>Dienste</h3>
  <ul class="muted">
    {% for s in i.services %}
    <li><code>{{ s.service or "(einziger)" }}</code> — Port {{ s.port }}{{ " (Hauptdienst)" if loop.first }}</li>
    {% endfor %}
  </ul>
  {% endif %}
  <h3>Datenablage</h3>
  {% if i.storage %}
  <ul class="muted">
    {% for s in i.storage %}<li><code>{{ s.name }}</code> im Container unter <code>{{ s.mount }}</code></li>{% endfor %}
  </ul>
  {% if i.backup_out %}<p class="muted">Nur hier darf die App schreiben. <strong>Nicht im
     Backup (Test-Instanz)</strong> — der Betreiber lässt Test-Instanzen aus.</p>
  {% else %}<p class="muted">Nur hier darf die App schreiben, und nur das ist im Backup.</p>{% endif %}
  {% else %}
  <p class="muted">Diese App erklärt keine Ablage — sie hält nichts fest, was
     einen Neustart überlebt.</p>
  {% endif %}
</div>
<div class="card">
  <h2>Herkunft</h2>
  <p>{{ i.source_label }}</p>
  {% if i.source_lines %}
  <ul class="muted">{% for l in i.source_lines %}<li>{{ l }}</li>{% endfor %}</ul>
  {% endif %}
  <p class="muted">Aus dieser Quelle wird die Instanz neu ausgerollt und
     wiederhergestellt. Kanal <strong>{{ i.channel_label }}</strong>:
     {% if i.is_test %}Test-Instanzen dürfen ein Deploy-Token bekommen, und
     dieselbe Version darf erneut ausgerollt werden.
     {% else %}Produktiv-Instanzen bekommen kein Deploy-Token; sie werden über
     den Store aktualisiert.{% endif %}</p>
</div>
</section>

<section class="panel {{ 'active' if tab == 'zugang' }}">
{% if i.people is defined %}{% set pp = i.people %}
<div class="card" id="zustaendige">
  <h2>Zuständige</h2>
  {# RFC-0143 Stufe 1 (Jörg 28.11.: D1–D7 wie empfohlen) #}
  <p class="muted" style="margin:.2rem 0 .5rem">Personen des Mandanten, die sich um
     <strong>{{ i.name }}</strong> kümmern, ohne Mandanten-Admin zu sein.
     <strong>Beobachter</strong> sehen nur. <strong>Betreuer</strong> schalten zusätzlich
     Wartung, Anmeldepflicht und KI-Abrufer, starten neu und lösen „Jetzt prüfen“ aus.
     <strong>Verantwortliche</strong> setzen außerdem die Test-Instanz produktiv, gehen
     zur vorigen Version zurück und schalten Seiten-Check und Hinweise.
     Löschen, Konfiguration, Adressen und Zugang bleiben beim Mandanten-Admin.
     Eine Bindung an die Produktivinstanz gilt auch für ihre Test-Instanz.</p>
  {% if pp.rows %}
  <table class="mini">
    <tr><th>Person</th><th>Rolle</th><th>Seit</th><th>Von</th><th></th></tr>
    {% for p in pp.rows %}
    <tr>
      <td>{{ p.person }}{% if p.dead %} <span class="badge todo"
          title="kein aktives Konto des Mandanten">wirkt nicht</span>{% endif %}</td>
      <td>
        <form method="post" action="/instances/{{ i.key }}/people" style="display:flex;gap:.3rem;margin:0">
          <input type="hidden" name="tab" value="zugang">
          <input type="hidden" name="op" value="set">
          <input type="hidden" name="person" value="{{ p.person }}">
          <select name="role" aria-label="Rolle von {{ p.person }}">
            {% for r, t in pp.roles %}<option value="{{ r }}" {{ 'selected' if r == p.role }}>{{ t }}</option>{% endfor %}
          </select>
          <button class="secondary">Ändern</button>
        </form>
      </td>
      <td style="white-space:nowrap">{{ p.since }}</td>
      <td>{{ p.by }}</td>
      <td>
        <form method="post" action="/instances/{{ i.key }}/people" style="margin:0">
          <input type="hidden" name="tab" value="zugang">
          <input type="hidden" name="op" value="remove">
          <input type="hidden" name="person" value="{{ p.person }}">
          <button class="secondary">Beenden</button>
        </form>
      </td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p><strong>Niemand gebunden.</strong></p>
  {% endif %}
  {% for p in pp.through %}
  <p class="muted" style="margin:.3rem 0 0">{{ p.person }} ist <strong>{{ p.title }}</strong>
     über die Produktivinstanz <a href="/instances/{{ p.via }}?tab=zugang">{{ p.via_name }}</a>.</p>
  {% endfor %}
  {% if pp.candidates %}
  <form method="post" action="/instances/{{ i.key }}/people"
        style="display:flex;flex-wrap:wrap;gap:.4rem;align-items:end;margin-top:.6rem">
    <input type="hidden" name="tab" value="zugang">
    <input type="hidden" name="op" value="add">
    <label>Person <select name="person">
      {% for c in pp.candidates %}<option value="{{ c }}">{{ c }}</option>{% endfor %}
    </select></label>
    <label>Rolle <select name="role">
      {% for r, t in pp.roles %}<option value="{{ r }}" {{ 'selected' if r == 'caretaker' }}>{{ t }}</option>{% endfor %}
    </select></label>
    <button>Binden</button>
  </form>
  {% elif not pp.rows %}
  <p class="muted">Der Mandant hat noch keine weiteren Personen — erst unter
     Benutzer anlegen, dann hier binden.</p>
  {% endif %}
</div>
{% endif %}
<div class="card">
  <h2>API-Schlüssel</h2>
  <p class="muted">Ein Schlüssel für ein Skript, ein Terminal oder eine
     andere App, die <strong>{{ i.name }}</strong> automatisiert
     anspricht — mit <code>Authorization: Bearer …</code> statt Anmeldung
     im Browser (RFC-0027). Auf diese Instanz begrenzt, sieht er nichts
     anderes auf diesem Knoten.</p>
  <a class="btn" href="/keys/new?instance={{ i.key }}">Schlüssel für diese Instanz ausstellen</a>
</div>
<form method="post" action="/instances/{{ i.key }}/visibility">
  <input type="hidden" name="tab" value="zugang">
  <div class="card">
    <h2>Sichtbarkeit</h2>
    <label class="checkline"><input type="radio" name="mode" value="all"
           {{ 'checked' if not i.groups }}>Für alle mit passender Rolle sichtbar (Standard)</label>
    <label class="checkline"><input type="radio" name="mode" value="groups"
           {{ 'checked' if i.groups }}>Nur für bestimmte Gruppen</label>
    <label>Gruppen (kommagetrennt) <input type="text" name="groups"
           value="{{ i.groups|join(', ') }}" placeholder="z. B. buero, finanzen"></label>
    <p class="muted"><code>server_admin</code> sieht diese Instanz immer,
       unabhängig von dieser Einstellung. Rollen legt weiterhin das
       App-Manifest fest ({{ i.roles|join(", ") if i.roles else "keine Einschränkung" }}).</p>
    <button>Speichern</button>
  </div>
</form>
<form method="post" action="/instances/{{ i.key }}/tile">
  <input type="hidden" name="tab" value="zugang">
  <div class="card">
    <h2>Kachel im Launchpad</h2>
    <p class="muted">{{ i.tile_reason }}</p>
    <label class="checkline"><input type="radio" name="mode" value="auto"
           {{ 'checked' if i.tile_mode == 'auto' }}>Der App folgen (Standard)</label>
    <label class="checkline"><input type="radio" name="mode" value="on"
           {{ 'checked' if i.tile_mode == 'on' }}>Immer zeigen</label>
    <label class="checkline"><input type="radio" name="mode" value="off"
           {{ 'checked' if i.tile_mode == 'off' }}>Nie zeigen</label>
    <p class="muted">Das ist reine Anzeige und <strong>keine
       Zugriffskontrolle</strong>: Die Instanz behält ihre Adresse, ihre Routen
       und ihre Rollen, und das Gateway prüft weiter wie bisher. Wer eine App
       vor bestimmten Leuten verbergen will, nimmt die Sichtbarkeit oben.</p>
    <button>Speichern</button>
  </div>
</form>
{% if i.has_public_route %}
<form method="post" action="/instances/{{ i.key }}/throttle">
  <input type="hidden" name="tab" value="zugang">
  <div class="card">
    <h2>Drosselung öffentlicher Routen</h2>
    <p class="muted">Diese App hat mindestens eine Route, die <strong>ohne
       Anmeldung</strong> erreichbar ist. Dort begrenzt die Plattform die
       Anfragen je Client-Adresse, und zwar <strong>für jede öffentliche Route
       getrennt</strong>: Was auf der einen Route los ist, nimmt der anderen
       nichts weg. Jede Route hat ein Budget über alle Zugänge dieser Instanz.</p>
    <label class="checkline"><input type="radio" name="mode" value="default"
           {{ 'checked' if i.throttle_mode == 'default' }}>Standard ({{ i.throttle_default }})</label>
    <label class="checkline"><input type="radio" name="mode" value="custom"
           {{ 'checked' if i.throttle_mode == 'custom' }}>Eigener Wert</label>
    <label>Anfragen pro Sekunden <input type="text" name="rate" value="{{ i.throttle_rate }}"
           placeholder="z. B. 600/60 für 600 Anfragen pro Minute"></label>
    <label class="checkline"><input type="radio" name="mode" value="off"
           {{ 'checked' if i.throttle_mode == 'off' }}>Aus — keine Bremse</label>
    {% if i.throttle_routes %}
    <p class="muted">Eigene Werte je Route (gesetzt vom Server-Admin mit
       <code>oaap app throttle set {{ i.key }} &lt;Anfragen&gt;/&lt;Sekunden&gt; --route &lt;Pfad&gt;</code>;
       sie bleiben, egal was oben gewählt ist):</p>
    <ul>
      {% for r in i.throttle_routes %}
      <li><code>{{ r.path }}</code> — {{ r.text }}{% if not r.live %} <em>(keine
          öffentliche Route mehr, wirkt nicht)</em>{% endif %}</li>
      {% endfor %}
    </ul>
    {% endif %}
    <p class="muted">Das ist eine Mengenbremse, keine Zugangskontrolle: Sie
       begrenzt pro Adresse und hält niemanden auf, der viele Adressen hat.
       Die App muss ihre eigenen Zugangsschlüssel weiterhin selbst schützen.
       Alle Geräte hinter einem Internetanschluss zählen als ein Client.</p>
    <button>Speichern</button>
  </div>
</form>
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'netz' }}">
<div class="card">
  <h2>Eigene Adresse</h2>
  <p class="muted">Automatisch erreichbar unter
     <code>{{ i.auto_address or "— (dieser Knoten hat keinen externen Namen)" }}</code>.
     Zusätzlich kann diese Instanz eigene öffentliche Namen tragen —
     einen <strong>Hauptnamen</strong> (den man in ausgelieferte Software
     einbaut und der einen Umzug überlebt) und beliebig viele
     <strong>Aliasse</strong>, die gleichwertig erreichbar sind. Alle Namen
     stehen unter demselben Schutz — ein Alias ist kein Schlupfloch.</p>
  <form method="post" action="/instances/{{ i.key }}/address">
    <input type="hidden" name="tab" value="netz">
    <label>Hauptname <input type="text" name="hostname" value="{{ i.address }}"
           placeholder="z. B. hub.meine-domain.de"></label>
    <p class="muted">Der Name muss selbst auf diesen Knoten zeigen (DNS-Eintrag
       und Portfreigabe bleiben Deine Sache). Das Zertifikat holt die Plattform
       beim ersten Zugriff. Die automatische Adresse bleibt gültig —
       <strong>sie gehört nicht in dieses Feld</strong>: Namen unter dem
       Knotennamen entstehen von selbst und werden hier abgelehnt.
       Hierher gehört ein <em>eigener</em> Name (z. B. eine Produkt-Domain).</p>
    <button>Hauptnamen speichern</button>
    {% if i.address and not i.aliases %}<button name="op" value="remove" class="secondary"
        onclick="return confirm('Hauptnamen {{ i.address }} wirklich entfernen? Dieser Name kann in ausgelieferte Software eingebaut sein — er ist danach sofort nicht mehr erreichbar. Die automatische Adresse bleibt bestehen.')">Hauptnamen entfernen</button>{% endif %}
  </form>
  {% if i.address %}
  <h3>Aliasse</h3>
  {% if i.aliases %}
  <ul class="muted">
    {% for a in i.aliases %}
    <li><code>{{ a }}</code>
      <form method="post" action="/instances/{{ i.key }}/address" style="display:inline">
        <input type="hidden" name="tab" value="netz">
        <input type="hidden" name="op" value="alias-remove">
        <input type="hidden" name="hostname" value="{{ a }}">
        <button class="secondary">entfernen</button>
      </form>
    </li>
    {% endfor %}
  </ul>
  <form method="post" action="/instances/{{ i.key }}/address">
    <input type="hidden" name="tab" value="netz">
    <input type="hidden" name="op" value="alias-mode">
    {% if i.alias_redirect %}
    <p class="muted"><strong>Aliasse leiten um:</strong> wer einen Alias aufruft,
       landet mit einer dauerhaften Umleitung (301) auf <code>{{ i.address }}</code>.
       So sieht eine Suchmaschine nur eine Adresse statt derselben Seite zweimal.</p>
    <input type="hidden" name="mode" value="serve">
    <button class="secondary">Aliasse selbst ausliefern lassen</button>
    {% else %}
    <p class="muted"><strong>Aliasse liefern selbst aus:</strong> jeder Alias zeigt
       dieselbe Seite wie <code>{{ i.address }}</code>. Für eine Webseite ist eine
       Umleitung auf den Hauptnamen meist besser — eine Suchmaschine wertet
       dieselbe Seite unter zwei Namen sonst doppelt.</p>
    <input type="hidden" name="mode" value="redirect">
    <button class="secondary">Aliasse auf den Hauptnamen umleiten</button>
    {% endif %}
  </form>
  {% else %}
  <p class="muted">Noch keine Aliasse.</p>
  {% endif %}
  <form method="post" action="/instances/{{ i.key }}/address">
    <input type="hidden" name="tab" value="netz">
    <input type="hidden" name="op" value="alias-add">
    <label>Alias hinzufügen <input type="text" name="hostname"
           placeholder="z. B. bdt-hub-test.joomp.de"></label>
    <button>Alias hinzufügen</button>
  </form>
  {% else %}
  <p class="muted">Aliasse sind erst möglich, wenn ein Hauptname gesetzt ist.</p>
  {% endif %}
</div>
{% if i.endpoints %}
<div class="card">
  <h2>Direkter Port (ohne Gateway)</h2>
  <p class="muted">Diese App möchte einen <strong>Nicht-HTTP-Port</strong> —
     etwa für Echtzeit-Medien. Ein solcher Port läuft <strong>am Gateway
     vorbei</strong>: <strong>keine Anmeldung, keine Rollenprüfung, keine
     Drosselung, kein Zugriffsprotokoll</strong>. Wer hereinkommt, entscheidet
     allein die App. Das ist die bewusste Ausnahme — Du gibst sie frei, nicht
     die App.</p>
  {% for e in i.endpoints %}
  <div class="subcard">
    <p><strong>{{ e.name }}</strong> — {{ e.protocol }}, App-Port {{ e.container_port }}{% if e.fixed %} <span class="muted">(fester Port {{ e.container_port }})</span>{% endif %}</p>
    <p class="muted">Begründung der App: {{ e.reason or '—' }}{% if e.fixed %} Dieser Port ist <strong>fest</strong>: Die App bewirbt ihn selbst bei ihren Clients, deshalb wird er unverändert veröffentlicht — ist er belegt, scheitert die Freigabe (statt einen anderen zu nehmen).{% endif %}</p>
    {% if e.granted %}
    <p>Freigegeben auf <strong>Host-Port {{ e.host_port }}</strong>. Leite diesen
       Port auf Deinem Router auf diesen Knoten weiter ({{ e.protocol }}
       {{ e.host_port }}). Die Adresse ist knotenlokal — der Edge trägt sie nicht,
       und eine Wiederherstellung auf einer anderen Maschine bringt sie nicht mit.</p>
    <form method="post" action="/instances/{{ i.key }}/endpoint">
      <input type="hidden" name="tab" value="netz">
      <input type="hidden" name="op" value="deny">
      <input type="hidden" name="endpoint" value="{{ e.name }}">
      <button class="secondary">Port schließen</button>
    </form>
    {% elif i.node_exposed %}
    <form method="post" action="/instances/{{ i.key }}/endpoint"
          onsubmit="return confirm('Dieser Port läuft am Gateway vorbei — keine Anmeldung, keine Drosselung, kein Protokoll. Wirklich freigeben?');">
      <input type="hidden" name="tab" value="netz">
      <input type="hidden" name="op" value="allow">
      <input type="hidden" name="endpoint" value="{{ e.name }}">
      <button>Port freigeben</button>
    </form>
    {% else %}
    <p class="muted">Dieser Knoten hat das Profil <code>exposed</code> nicht —
       einen solchen Port kann er nicht freigeben. Setze es bewusst auf der
       Maschine: <code>sudo oaap node add-profile exposed</code>.</p>
    {% endif %}
  </div>
  {% endfor %}
</div>
{% else %}
<div class="card">
  <h2>Direkter Port (ohne Gateway)</h2>
  <p class="muted">Diese App will keinen Port am Gateway vorbei. Alles, was sie
     anbietet, läuft über die Adresse oben — mit Anmeldung, Rollenprüfung,
     Drosselung und Protokoll.</p>
</div>
{% endif %}
<div class="card">
  <h2>Verbindungen zu anderen Apps</h2>
  <p class="muted">Standardmäßig ist jede App für sich — sie erreicht keine
     andere. Hier kannst Du dieser Instanz ausdrücklich erlauben, eine andere
     zu erreichen (über ein eigenes, getrenntes Netz). Das ist die einzige Art,
     wie zwei Apps miteinander sprechen, und sie ist jederzeit widerrufbar.</p>
  {% if i.links %}
  <table class="mini">
    <tr><th>Diese App darf erreichen</th><th></th></tr>
    {% for t in i.links %}
    <tr>
      <td><code>{{ t }}</code></td>
      <td><form method="post" action="/instances/{{ i.key }}/link">
        <input type="hidden" name="tab" value="netz">
        <input type="hidden" name="op" value="remove">
        <input type="hidden" name="target" value="{{ t }}">
        <button class="secondary">Trennen</button>
      </form></td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="muted">Keine Verbindung — diese App ist vollständig isoliert.</p>
  {% endif %}
  {% if i.link_candidates %}
  <form method="post" action="/instances/{{ i.key }}/link">
    <input type="hidden" name="tab" value="netz">
    <input type="hidden" name="op" value="add">
    <label>Verbindung erlauben zu
      <select name="target">
        {% for c in i.link_candidates %}<option value="{{ c }}">{{ c }}</option>{% endfor %}
      </select>
    </label>
    <button>Verbinden</button>
    <p class="muted">Die Ziel-App sieht dadurch nur den vereinbarten Draht, nicht
       das Innenleben dieser App. Die Verbindung übersteht ein Neu-Ausrollen.</p>
  </form>
  {% endif %}
</div>
<div class="card">
  <h2>Destinationen</h2>
  <p class="muted">Ziele außerhalb dieser App, etwa ein ERP oder ein
     Mailserver. Die App erreicht eines nur, wenn es ihr ausdrücklich
     zugeordnet ist. Bei <strong>Proxy</strong> ruft sie das Gateway, und die
     Plattform ergänzt die Anmeldung: Die App sieht das Passwort nie. Bei
     <strong>Übergabe</strong> (Mailserver, Datenbank) liegen Adresse und
     Zugangsdaten in der Umgebung der App.</p>
  {% if i.destinations %}
  <table class="mini">
    <tr><th>Bedarf</th><th>Zugeordnet</th><th>Art</th></tr>
    {% for d in i.destinations %}
    <tr>
      <td><code>{{ d.need }}</code>{% if d.purpose %}<br><span class="muted">{{ d.purpose }}</span>{% endif %}
          {% if not d.declared %}<br><span class="muted">nicht im Manifest erklärt</span>{% endif %}</td>
      <td>{% if d.missing %}<code>{{ d.destination }}</code> — <strong>fehlt auf diesem Knoten</strong>
          {% elif d.destination %}<code>{{ d.destination }}</code><br><span class="muted">{{ d.target }}</span>
          {% elif d.family %}<span class="muted">beliebig viele — jede unter ihrem eigenen Namen</span>
          {% else %}<span class="muted">nicht zugeordnet</span>{% endif %}
          {% if d.family %}
          {% if d.options and not i.rehearsal %}
          <form method="post" action="/instances/{{ i.key }}/destination">
            <input type="hidden" name="tab" value="netz">
            <input type="hidden" name="op" value="bind">
            <input type="hidden" name="need" value="{{ d.need }}">
            <input type="hidden" name="family" value="1">
            <select name="destination" aria-label="Weitere Destination für {{ d.need }}">
              {% for o in d.options %}<option value="{{ o }}">{{ o }}</option>{% endfor %}
            </select>
            <button>Zuordnen</button>
            {% if d.pp_options %}<br><label class="checkline"><input type="checkbox" name="propagate" value="1">
              trägt die angemeldete Person (nur bei {{ d.pp_options | join(", ") }})</label>{% endif %}
          </form>
          {% elif not i.rehearsal %}<br><span class="muted">Keine weitere http-Destination in diesem Mandanten.</span>{% endif %}
          {% elif d.bound %}
          {% if d.carries %}<br>{% if d.granted %}<span class="badge">trägt die angemeldete Person</span>{% else %}<span class="muted">trägt die Person nicht — Aufrufe werden mit 403 abgewiesen</span>{% endif %}
          {% if not i.rehearsal %}<form method="post" action="/instances/{{ i.key }}/destination">
            <input type="hidden" name="tab" value="netz">
            <input type="hidden" name="op" value="grant">
            <input type="hidden" name="need" value="{{ d.need }}">
            <input type="hidden" name="propagate" value="{{ '0' if d.granted else '1' }}">
            <button class="secondary">{{ "Nicht mehr durchreichen" if d.granted else "Person durchreichen erlauben" }}</button>
          </form>{% endif %}{% endif %}
          <form method="post" action="/instances/{{ i.key }}/destination">
            <input type="hidden" name="tab" value="netz">
            <input type="hidden" name="op" value="unbind">
            <input type="hidden" name="need" value="{{ d.need }}">
            <button class="secondary">Lösen</button>
          </form>
          {% elif d.options and not i.rehearsal %}
          <form method="post" action="/instances/{{ i.key }}/destination">
            <input type="hidden" name="tab" value="netz">
            <input type="hidden" name="op" value="bind">
            <input type="hidden" name="need" value="{{ d.need }}">
            <select name="destination" aria-label="Destination für {{ d.need }}">
              {% for o in d.options %}<option value="{{ o }}">{{ o }}</option>{% endfor %}
            </select>
            <button>Zuordnen</button>
            {% if d.pp_options %}<br><label class="checkline"><input type="checkbox" name="propagate" value="1">
              trägt die angemeldete Person (nur bei {{ d.pp_options | join(", ") }})</label>{% endif %}
            {% if d.kind == "tcp" %}<br><span class="muted"><strong>Übergabe:</strong>
              Adresse und Zugangsdaten liegen danach in der Umgebung der App.</span>{% endif %}
          </form>
          {% elif d.declared and not d.options and not i.rehearsal %}
          <br><span class="muted">Dein Mandant hat keine Destination der Art {{ d.kind }}. Anlegen
             kann sie der Betreiber des Knotens.</span>
          {% endif %}</td>
      <td>{% if d.mode == "Proxy" %}Proxy<br><span class="muted"><code>{{ d.env }}</code></span>
          {% elif d.mode %}<strong>Übergabe</strong><br><span class="muted">Zugangsdaten im Container</span>
          {% else %}{{ d.kind }}{% endif %}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="muted">Diese App erklärt keinen Bedarf und hat keine Zuordnung.</p>
  {% endif %}
  {% if i.rehearsal %}
  <p class="muted">Das ist eine Generalprobe: Sie erreicht kein Ziel nach außen. Wer
     ihr trotzdem eines zuordnen muss, tut das am Knoten mit
     <code>oaap destination bind {{ i.key }} &lt;destination&gt; --rehearsal-exception</code>;
     das Protokoll des Mandanten vermerkt es.</p>
  {% else %}
  <p class="muted">Zuordnen und Lösen dauert einen Moment: Die App wird dabei mit der
     neuen Umgebung neu gestartet. Neue Destinationen entstehen auf der Seite
     <a href="/destinationen">Destinationen</a> -- durch den Server-Admin, oder durch die
     Verwaltung des Mandanten, wenn er es ihr erlaubt hat. Auf der Kommandozeile heißt
     Zuordnen <code>oaap destination bind</code>. Ein Bedarf, den das Manifest nicht nennt, läuft
     über die Kommandozeile:
     <code>oaap destination bind {{ i.key }} &lt;destination&gt; --as &lt;bedarf&gt;</code></p>
  {% endif %}
</div>
</section>

<section class="panel {{ 'active' if tab == 'deployment' }}">
{% if i.deploy_now %}
<div class="card">
  <h2>{% if i.deploy_now.state == "running" %}Deployment läuft
      {% elif i.deploy_now.state == "stale" %}Deployment abgebrochen
      {% else %}Deployment wartet{% endif %}</h2>
  <p>{% if i.deploy_now.state == "running" %}⏳ Seit
     <strong>{{ i.deploy_now.ago }}</strong> in Arbeit
     ({{ i.deploy_now.label }}). Das Ergebnis erscheint im Deploy-Protokoll
     auf der Gesundheitsseite.
     {% elif i.deploy_now.state == "stale" %}⚠️ Vor
     <strong>{{ i.deploy_now.ago }}</strong> angefangen
     ({{ i.deploy_now.label }}) und nie abgeschlossen — der Deploy-Worker ist
     mittendrin ausgefallen. Beim nächsten Deployment wird das als
     fehlgeschlagen verbucht; es läuft nichts mehr.
     {% else %}⏳ Seit <strong>{{ i.deploy_now.ago }}</strong> in der
     Warteschlange ({{ i.deploy_now.label }}) — der Deploy-Worker hat sie
     noch nicht angefasst.{% endif %}</p>
  {% if i.deploy_now.state == "queued" %}
  <form method="post" action="/instances/{{ i.key }}/deploy/cancel">
    <input type="hidden" name="tab" value="deployment">
    <input type="hidden" name="deployment" value="{{ i.deploy_now.id }}">
    <button class="secondary">Abbrechen</button>
  </form>
  {% elif i.deploy_now.state == "running" %}
  <p class="muted">Ein angelaufenes Deployment wird nicht abgebrochen — ein
     halb gebauter Stand ist schlimmer als warten. Es endet spätestens nach
     {{ i.deploy_limit }} Minuten, dann steht das Ergebnis im Protokoll.</p>
  {% endif %}
</div>
{% endif %}
{% if i.is_test %}
<div class="card">
  <h2>Deploy-Token</h2>
  {% if i.token_created %}
  <p>Ein Token für diese Instanz besteht seit <strong>{{ i.token_created }}</strong>.
     Der Wert selbst ist nirgends gespeichert — nur seine Prüfsumme. Wenn er
     verloren ging, erzeuge einen neuen; der alte gilt dann nicht mehr.</p>
  {% else %}
  <p class="muted">Für diese Instanz besteht kein Token.</p>
  {% endif %}
  <p class="muted">Adresse für den Hook (an die KI weitergeben, sie ist nicht
     geheim):<br><code>{{ i.hook_url }}</code></p>
  <form method="post" action="/instances/{{ i.key }}/token" style="display:inline">
    <input type="hidden" name="tab" value="deployment">
    <input type="hidden" name="op" value="create">
    <button>{{ "Neues Token erzeugen" if i.token_created else "Token erzeugen" }}</button>
  </form>
  {% if i.token_created %}
  <form method="post" action="/instances/{{ i.key }}/token" style="display:inline">
    <input type="hidden" name="tab" value="deployment">
    <input type="hidden" name="op" value="revoke">
    <button class="secondary">Widerrufen</button>
  </form>
  {% endif %}
  <p class="muted">Ein Deploy-Token erlaubt genau eines: diese Test-Instanz aus
     ihrer hinterlegten Quelle neu zu deployen. Keine Anmeldung, kein Zugriff
     auf Daten, keine Änderung an Routen oder Rollen. Produktiv-Instanzen
     bekommen grundsätzlich kein Token.</p>
  <p class="muted">Bringt das Deployment sein Paket selbst mit (RFC-0019), sind
     es zwei Schritte mit demselben Token:<br>
     <code>POST {{ i.hook_url }}/announce</code> mit Manifest, Prüfsumme und
     Größe — die Antwort enthält ein Einmal-Token —, dann
     <code>PUT {{ i.hook_url }}/artifact</code> mit dem Paket.</p>
  <p class="muted">Dauert der Bau länger als zwei Minuten, antwortet der Hook
     mit <code>202</code> und nennt im Feld <code>deployment</code> die
     Kennung dieses Deployments. Damit fragt die KI den Ausgang ab:<br>
     <code>GET {{ i.hook_url }}/status?deployment=&lt;Kennung&gt;</code> —
     die Antwort trägt <code>state</code> mit <code>queued</code>,
     <code>running</code> oder <code>done</code>. <strong>Ohne</strong>
     Kennung antwortet derselbe Aufruf über die Instanz, meldet aber ebenfalls
     ein noch laufendes Deployment als solches statt das vorige Ergebnis.<br>
     Ein Deployment, das noch wartet, lässt sich zurückziehen mit
     <code>POST {{ i.hook_url }}/cancel?deployment=&lt;Kennung&gt;</code>;
     ein angelaufenes nicht (RFC-0024).</p>
</div>
{% else %}
<div class="card">
  <h2>Deploy-Token</h2>
  <p class="muted">Diese Instanz läuft auf dem Kanal <strong>Produktiv</strong>
     und bekommt deshalb grundsätzlich kein Deploy-Token: Was hier läuft,
     wechselt über den Store, nicht auf Zuruf einer Maschine. Zum Erproben
     einer neuen Fassung gehört eine Test-Instanz.</p>
</div>
{% endif %}
{% if i.promote %}
<div class="card">
  <h2>Nach Produktiv übernehmen</h2>
  <p class="muted">Diese Test-Instanz läuft {% if i.promote.commit %}aus Git, Commit
     <code>{{ i.promote.commit }}</code>{% else %}aus einem hochgeladenen Paket{% endif %}
     (Version <strong>{{ i.version }}</strong>). „Übernehmen" installiert
     <strong>genau {{ "diesen Commit" if i.promote.commit else "dieses Paket" }}</strong> in einer Produktiv-Instanz:
     <strong>dieselben Bytes</strong>{% if i.promote.commit %} — der Knoten holt genau
     diesen Commit noch einmal, nie den neueren Stand des Zweigs{% else %}, keine erneute
     Übertragung, keine Zugangsdaten{% endif %}. Was produktiv geht, ist damit nachweislich das, was Du
     getestet hast (RFC-0020).</p>
  <form method="post" action="/instances/{{ i.key }}/promote">
    <input type="hidden" name="tab" value="deployment">
    {% if i.promote.targets %}
    <label>Bestehende Produktiv-Instanz
      <select name="target">
        <option value="">— neue Instanz anlegen —</option>
        {% for t in i.promote.targets %}
        <option value="{{ t.name }}">{{ t.name }} (läuft {{ t.version }})</option>
        {% endfor %}
      </select>
    </label>
    {% endif %}
    <label>Oder neuer Name für die Produktiv-Instanz
      <input type="text" name="new_target" placeholder="{{ i.promote.suggestion }}"
             autocomplete="off"></label>
    {% if i.promote.tenant %}
    <p class="muted">Der Name gilt <strong>innerhalb des Mandanten
       {{ i.promote.tenant }}</strong> — genau wie beim Anlegen. Das
       Mandanten-Kürzel <strong>gehört nicht in das Feld</strong>: der Knoten
       setzt es selbst davor, damit sich Namen verschiedener Mandanten nicht in
       die Quere kommen. Aus <code>{{ i.promote.suggestion }}</code> wird also
       <code>{{ i.promote.tenant }}-{{ i.promote.suggestion }}</code> als
       interne Kennung, während Du überall <code>{{ i.promote.suggestion }}</code>
       liest. Die Produktiv-Instanz gehört demselben Mandanten wie diese
       Test-Instanz.</p>
    {% endif %}
    <label class="checkline"><input type="checkbox" name="confirm" value="1">
      Rahmenerweiterung bestätigen — nur ankreuzen, wenn der erste Versuch
      eine gemeldet hat</label>
    <button>Übernehmen</button>
  </form>
  <p class="muted">Erweitert das Paket den Rahmen der Produktiv-Instanz, bricht
     der erste Versuch ab und <strong>nennt jeden Grund</strong>. Erst dann
     kreuzt Du an und übernimmst. So steht die Erweiterung vor der Zustimmung,
     nicht dahinter.</p>
  <p class="muted">Die Produktiv-Instanz behält dabei
     <strong>ihre eigenen Daten</strong>, ihre Konfigurationswerte, ihre
     Adresse, Gruppen und Freigaben — übernommen wird das Paket, sonst nichts.
     Aus dem Test wandert nichts mit. Die vorige Fassung bleibt aufgehoben:
     der Weg zurück ist der Rückschritt auf der Produktiv-Instanz.</p>
  <p class="muted">Produktiv nimmt nur eine <strong>höhere Version</strong> an,
     und eine Erweiterung des Rahmens (neue öffentliche Route, neuer Speicher,
     neuer Port) wird oben angezeigt und muss ausdrücklich bestätigt werden.
     Ein Deploy-Token bekommt die Produktiv-Instanz dadurch nicht.</p>
</div>
{% endif %}
{% if i.catalog_put %}
<div class="card">
  <h2>In den Katalog übernehmen</h2>
  <p class="muted">Legt <strong>genau das Paket, das hier läuft</strong>
     ({{ i.catalog_put.app_id }} {{ i.catalog_put.version }}) in den Paketkatalog —
     ohne Herunter- und Hochladen. Von dort installieren und aktualisieren
     <strong>andere Mandanten</strong> es über ihren Store (RFC-0050).</p>
  <form method="post" action="/instances/{{ i.key }}/catalog-put">
    <input type="hidden" name="tab" value="deployment">
    {% if i.catalog_put.catalogs|length > 1 %}
    <label>Katalog
      <select name="catalog">
        {% for c in i.catalog_put.catalogs %}
        <option value="{{ c.id }}">{{ c.name }}</option>
        {% endfor %}
      </select>
    </label>
    {% else %}
    <input type="hidden" name="catalog" value="{{ i.catalog_put.catalogs[0].id }}">
    {% endif %}
    <button>In den Katalog übernehmen</button>
  </form>
  {% set jp = i.catalog_put.just_put %}
  {% if jp and jp.package %}
  <p class="ok" style="margin:.6rem 0">Das Paket liegt in „{{ jp.name }}“ —
     <a class="btn" href="{{ jp.package }}" target="_blank" rel="noopener"
        title="{{ jp.package }}">Jetzt im Katalog freigeben <span aria-hidden="true">&#8599;</span></a></p>
  {% endif %}
  {% for c in i.catalog_put.catalogs if c.home %}
  <p style="margin:.4rem 0">{% if i.catalog_put.catalogs|length > 1 %}{{ c.name }}: {% endif %}<a
     href="{{ c.home }}" target="_blank" rel="noopener" title="{{ c.home }}">{{ i.catalog_put.app_id }}
     im Katalog öffnen <span aria-hidden="true">&#8599;</span></a>
     <span class="muted">— dort Freigeben und „Sichtbar für“</span></p>
  {% endfor %}
  <p class="muted">Das Paket kommt <strong>nicht freigegeben</strong> an: Was
     andere Mandanten sehen, entscheidest Du im Katalog — dort auch, für
     welche Mandanten („Sichtbar für“). Eine Version, die der Katalog schon hat,
     lehnt er ab; eine Version wird nie überschrieben.</p>
</div>
{% endif %}
{% if i.sideload %}
<div class="card">
  <h2>Neues Paket hochladen</h2>
  {% if i.sideload.on %}
  <p class="muted">Diese Produktiv-Instanz läuft aus einem hochgeladenen
     Paket. Ein neues ZIP lässt sich hier direkt einspielen — geprüft wird
     vorher: App, Version, <strong>Prüfsumme</strong> und jede Erweiterung
     des Rahmens (RFC-0037).</p>
  <p class="muted">Liegt dasselbe Paket schon in einer Test-Instanz dieses
     Knotens, sagt die Prüfseite es — dann ist die
     <strong>Übernahme</strong> der bessere Weg, weil sie die Herkunft
     beweist statt sie zu behaupten.</p>
  <a class="btn" href="/sideload?name={{ i.sideload.name }}">Paket hochladen</a>
  {% elif i.sideload.why == 'profile' %}
  <p class="muted">Dieser Knoten hat das Profil <code>sideload</code>
     nicht. Eingeschaltet wird es an der Maschine mit
     <code>sudo oaap node add-profile sideload</code> (RFC-0037).</p>
  {% else %}
  <p class="muted">Diese Instanz bekommt ihre Aktualisierungen aus
     {{ i.sideload.source }}. Sie auf hochgeladene Pakete umzustellen ist
     eine <strong>strukturelle</strong> Änderung und geschieht an der
     Maschine, nicht im Browser — sonst böte die andere Quelle später ein
     „Update" an, das den hochgeladenen Code überschreibt (RFC-0037 D3).</p>
  {% endif %}
</div>
{% endif %}
{% if i.rehearse %}
<div class="card">
  <h2>Generalprobe anlegen</h2>
  <p class="muted">Eine <strong>Generalprobe</strong> trägt den Code einer
     Test-Instanz auf einer <strong>Kopie der Daten dieser Produktiv-Instanz</strong>
     aus der letzten Sicherung. Sie beantwortet die eine Frage, die keine
     Test-Instanz beantworten kann: <em>Kommt diese Version auf DIESEN Daten
     hoch?</em> Zehn selbst angelegte Zeilen sagen nichts über vierzigtausend
     gewachsene (RFC-0030).</p>
  {% if not i.rehearse.candidates %}
  <p class="muted">Für diese App gibt es in diesem Mandanten <strong>keine
     Test-Instanz</strong> mit einem hochgeladenen Paket. Eine Generalprobe
     läuft mit <em>denselben Bytes</em>, die auch übernommen würden — und die
     hält nur eine Test-Instanz.</p>
  {% elif not i.rehearse.newest %}
  <p class="err">Dieser Knoten hat <strong>keine Sicherung</strong>. Ohne
     Sicherung keine Generalprobe — die Daten kommen aus dem letzten Archiv,
     und es gibt keines.</p>
  {% else %}
  <form method="post" action="/instances/{{ i.key }}/rehearse">
    <input type="hidden" name="tab" value="deployment">
    <label>Name der Generalprobe
      <input type="text" name="to" placeholder="{{ i.rehearse.suggestion }}"
             autocomplete="off" required></label>
    <label>Code aus
      <select name="code_from">
        {% for c in i.rehearse.candidates %}
        <option value="{{ c.key }}"{{ ' disabled' if not c.ready }}>{{ c.name }}
          ({{ c.version }}){{ ' — kein Paket aufgehoben' if not c.ready }}</option>
        {% endfor %}
      </select>
    </label>
    <label>Laufzeit
      <select name="days">
        <option value="7" selected>7 Tage</option>
        <option value="14">14 Tage</option>
        <option value="21">21 Tage</option>
      </select>
    </label>
    <button>Generalprobe anlegen</button>
  </form>
  {# Der Satz, den die Seite schuldet: die Zahlen DIESES Knotens, nicht
     die aus einem Handbuch. Ein Knoten, der noch nie gemessen hat, sagt
     das und leiht sich keine Zahl. #}
  <p class="{{ 'err' if i.rehearse.tight else 'muted' }}">
    {% if i.rehearse.size %}
    Die Kopie belegt etwa <strong>{{ i.rehearse.size }}</strong>; frei sind
    <strong>{{ i.rehearse.free }}</strong>, danach noch
    <strong>{{ i.rehearse.after }}</strong>.
    {% if i.rehearse.tight %}Das reicht nicht — der Knoten wird ablehnen.{% endif %}
    <span class="muted">(gemessen {{ i.rehearse.measured }})</span>
    {% else %}
    Wie groß die Kopie wird, hat dieser Knoten noch nicht gemessen — die Zahl
    steht nach der nächsten Änderung hier. Geliehen wird keine: eine Zahl aus
    einem Handbuch ist immer die Maschine von jemand anderem.
    {% endif %}
  </p>
  <p class="muted">Die Daten kommen aus der <strong>neuesten Sicherung</strong>
     ({{ i.rehearse.newest }}, {{ i.rehearse.newest_age }}). Alles, was seitdem
     eingegeben wurde, ist <strong>nicht</strong> in der Generalprobe. Die
     Produktion wird dafür nicht angehalten.</p>
  <p class="muted">Was die Generalprobe <strong>nicht</strong> bekommt: keine
     eigene Adresse, keine öffentliche Route (auch eine als öffentlich erklärte
     verlangt Anmeldung), keine App-Verknüpfungen und
     <strong>keine Geheimnisse</strong> — die Felder kommen leer hoch. Eine
     App, die ohne ihr Geheimnis nicht startet, sagt das laut; das ist das
     richtige Ergebnis, nicht der Fehler. Nach Ablauf wird sie
     <strong>mitsamt ihren Daten gelöscht</strong>.</p>
  {% endif %}
</div>
{% endif %}
{% if i.rehearsal %}
<div class="card">
  <h2>Diese Generalprobe</h2>
  <p>{{ i.rehearsal_note }}</p>
  <table class="mini">
    <tr><td>Daten von</td><td><code>{{ i.rehearsal.of }}</code></td></tr>
    <tr><td>aus der Sicherung</td><td>{{ i.rehearsal.archive }}<br>
        <span class="muted">geschrieben {{ i.rehearsal.archive_created }}</span></td></tr>
    <tr><td>Code von</td><td><code>{{ i.rehearsal.code_from }}</code></td></tr>
    <tr><td>Läuft ab</td><td>{{ i.rehearsal.expires }}
        <strong>({{ i.rehearsal.left }})</strong></td></tr>
    {% if i.rehearsal.extensions %}
    <tr><td>Verlängert</td><td>{{ i.rehearsal.extensions }}×
        <span class="muted">— eine oft verlängerte Generalprobe ist keine
        mehr</span></td></tr>
    {% endif %}
  </table>
  <form method="post" action="/instances/{{ i.key }}/rehearsal-extend">
    <input type="hidden" name="tab" value="deployment">
    <label>Verlängern um
      <select name="days">
        <option value="7" selected>7 Tage</option>
        <option value="14">14 Tage</option>
      </select>
    </label>
    <button class="secondary">Verlängern</button>
  </form>
  <p class="muted">Jede Verlängerung steht im Mandantenprotokoll. Erneut
     ausrollen lässt sich eine Generalprobe nicht und übernehmen aus ihr auch
     nicht: Die getesteten Bytes kommen aus der Test-Instanz — eine
     Generalprobe ist ein <strong>Urteil, keine Quelle</strong>. Falsches
     Paket heißt löschen und neu bauen.</p>
</div>
{% endif %}
{% if i.artifacts %}
<div class="card">
  <h2>Hochgeladene Pakete</h2>
  <p class="muted">Diese Instanz läuft aus einem hochgeladenen Paket. Es bleibt
     hier liegen — deshalb kann sie neu ausgerollt und zurückgesetzt werden,
     und deshalb ist ihr Backup vollständig.</p>
  <table>
    <tr><th>Paket</th><th>Größe</th><th>Empfangen</th><th></th></tr>
    {% for a in i.artifacts %}
    <tr>
      <td><code>{{ a.file }}</code>{% if a.running %}
          <span class="badge">in Betrieb</span>{% endif %}</td>
      <td class="muted">{{ a.size }}</td>
      <td>{{ a.received }}</td>
      <td>
        <form method="post" action="/instances/{{ i.key }}/rollback"
              style="display:inline">
          <input type="hidden" name="tab" value="deployment">
          <input type="hidden" name="artifact" value="{{ a.file }}">
          <button class="secondary">{{ "Erneut ausrollen" if a.running
                                       else "Hierauf zurück" }}</button>
        </form>
        {% if i.can_export %}
        <a class="btn secondary"
           href="/instances/{{ i.key }}/artifact-download?artifact={{ a.file }}"
           >Herunterladen</a>
        {% endif %}
        {% if not a.running %}
        <form method="post" action="/instances/{{ i.key }}/artifact-delete"
              style="display:inline"
              onsubmit="return confirm('{{ a.file }} endgültig löschen? Auf dieses Paket kann danach nicht mehr zurückgesetzt werden.');">
          <input type="hidden" name="tab" value="deployment">
          <input type="hidden" name="artifact" value="{{ a.file }}">
          <button class="secondary">Löschen</button>
        </form>
        {% endif %}
      </td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted"><strong>In Betrieb</strong> heißt: aus diesem Paket läuft
     die Instanz gerade. „Erneut ausrollen" baut genau diese Bytes noch
     einmal — kein neues Paket, keine neue Übertragung. Gelöscht werden kann
     jedes Paket außer dem in Betrieb: Backup, Rückschritt und die Übernahme
     nach Produktiv lesen genau diese Datei.</p>
  {% if i.can_export %}
  <p class="muted">„Herunterladen" gibt Dir <strong>genau diese Bytes</strong>
     heraus — das ist der Weg, ein hier getestetes Paket auf einem
     <em>anderen</em> Knoten produktiv zu setzen. Innerhalb dieses Knotens
     brauchst Du ihn nicht: dafür gibt es die Übernahme. Der Download ist
     <code>server_admin</code> vorbehalten und wird im Mandantenprotokoll
     vermerkt.</p>
  {% endif %}
</div>
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'konfiguration' }}">
{% if not i.config_known %}
{# Unbekannt ist nicht leer (0.1.100). Bis dahin zeigte diese Karte leere
   Felder, wenn sie die Werte nicht lesen konnte -- und Speichern schrieb
   sie leer zurueck. Ohne Ansicht des Knotens gibt es deshalb kein
   Formular. #}
<div class="card warn">
  <h2>Konfiguration</h2>
  <p>Die aktuellen Werte dieser Instanz liegen dem Portal gerade nicht vor.
     Damit kein Wert versehentlich überschrieben wird, lässt sich hier im
     Moment nichts speichern.</p>
  <p class="muted">Der Knoten schreibt die Übersicht bei jeder Änderung und
     bei <code>sudo oaap update</code> neu. Bis dahin ändert man Werte an der
     Maschine: <code>sudo oaap app config list {{ i.key }}</code> und
     <code>sudo oaap app config set {{ i.key }} SCHLÜSSEL WERT</code>.</p>
</div>
{% elif i.config %}
{% if i.tunnel %}
<div class="card">
  <h2>Tunnel</h2>
  <p><span class="dot {{ i.tunnel.state }}"></span>{{ i.tunnel.label }}{% if i.tunnel.detail %}
     <span class="muted">— {{ i.tunnel.detail }}</span>{% endif %}</p>
  {% if not i.tunnel.config_set %}<p class="err">Noch keine Tunnel-Datei hinterlegt — unten
     bei <em>Konfiguration</em> hochladen.</p>{% endif %}
  {% if i.tunnel.targets %}
  <p>Ziele hinter dem Tunnel — als Destination mit dem Ziel:</p>
  <ul>{% for t in i.tunnel.targets %}<li><code>through:{{ i.tunnel.through_name }}/{{ t }}</code></li>{% endfor %}</ul>
  {% if i.tunnel.named_hosts %}<p class="err">{% for t in i.tunnel.named_hosts %}<code>{{ t }}</code>{% if not loop.last %}, {% endif %}{% endfor %}:
     das Ziel ist ein Rechnername, keine IP-Adresse. Der Tunnel leitet nur IP-Adressen weiter und
     übernimmt keine Namensauflösung der Gegenseite — so kommt keine Antwort. Trage die Adresse des
     Rechners im VPN ein und den Port des Dienstes, nicht den des VPN-Servers (1194).</p>{% endif %}
  <p class="muted">Anlegen unter <a href="/destinationen{% if i.tunnel.tenant_label %}?tenant={{ i.tunnel.tenant_label|urlencode }}{% endif %}">Destinationen</a> (Server-Admin). Den Schlüssel
     des Ziels trägt die Destination, nicht diese App (RFC-0060 D5).</p>
  {% else %}<p class="muted">Noch keine Ziele — unten bei <em>Konfiguration</em> eintragen,
     eines je Zeile, z. B. <code>gamingpc = http://10.8.0.1:11434</code>: ein Name für das Ziel,
     dann die IP-Adresse des Rechners im VPN und der Port des Dienstes (hier Ollama).</p>{% endif %}
</div>
{% endif %}
<div class="card" id="cfgtools">
  <h2>Parameter suchen, Datei</h2>
  <div class="cfgtools">
    <form method="get" action="/instances/{{ i.key }}#cfgtools">
      <input type="hidden" name="tab" value="konfiguration">
      <label for="cfg-q">Parameter suchen</label>
      <input type="search" name="q" id="cfg-q" value="{{ i.cfg_q }}"
             placeholder="Schlüssel, Bezeichnung oder Wert">
      <button class="secondary">Suchen</button>
    </form>
    <p style="margin:0"><a class="rowaction" href="/instances/{{ i.key }}/config.json">Konfiguration herunterladen (JSON)</a></p>
    <form method="post" action="/instances/{{ i.key }}/config-upload" enctype="multipart/form-data">
      <input type="hidden" name="tab" value="konfiguration">
      <label for="cfg-upload">Datei hochladen</label>
      <input type="file" name="file" id="cfg-upload" accept=".json,application/json">
      <button class="secondary">Ins Formular übernehmen</button>
    </form>
  </div>
  {% if i.cfg_q %}
  {% if i.cfg_hits %}
  <ul>{% for h in i.cfg_hits %}<li><a href="?tab=konfiguration&q={{ i.cfg_q|urlencode }}#feld-{{ h.key }}">{{ h.label }}</a>
      <code>{{ h.key }}</code> <span class="muted">— gefunden in {{ h.where }}</span></li>{% endfor %}</ul>
  {% else %}<p class="muted">Kein Parameter passt zu „{{ i.cfg_q }}“.</p>{% endif %}
  {% endif %}
  {% if i.cfg_unknown %}<p class="err">Diese Schlüssel aus der Datei kennt die App nicht; sie wurden
     übergangen: {% for k in i.cfg_unknown %}<code>{{ k }}</code>{% if not loop.last %}, {% endif %}{% endfor %}.</p>{% endif %}
  <p class="muted">Die Datei enthält alle Werte außer vertraulichen und Dateien —
     diese stehen nur mit Namen unter <code>omitted</code>. Hochladen setzt die
     Werte ins Formular, markiert, was sich ändert, und speichert noch nichts.
     Ein vertraulicher Wert, der in der Datei fehlt, bleibt, wie er ist.</p>
</div>
<form method="post" action="/instances/{{ i.key }}/config"{% if i.config|selectattr('file')|list %} enctype="multipart/form-data"{% endif %}>
  <input type="hidden" name="tab" value="konfiguration">
  {# Enter in einem Feld loest den ERSTEN Absendeknopf des Formulars aus.
     Stuende dort „Wert erzeugen", erzeugte Enter einen Wert, statt zu
     speichern. Deshalb steht dieser unsichtbare Speichern-Knopf vorn —
     aus dem Bild geschoben, nicht display:none, das nicht jeder Browser
     als Standardknopf nimmt. #}
  <button class="cfgdefault" tabindex="-1" aria-hidden="true">Speichern</button>
  <div class="card">
    <h2>Konfiguration</h2>
    <p class="muted">Diese Werte deklariert die App in ihrem Manifest; andere
       lassen sich hier nicht setzen.</p>
    {% for c in i.config %}
    {# Ein Block je Wert: Name, Erklaerung, Feld. Die Erklaerung stand
       frueher UNTER dem Feld und damit direkt ueber dem Namen des
       naechsten — sie las sich wie dessen Ueberschrift (Joergs Befund,
       2026-09-15). #}
    <div class="cfgfield{{ ' cfgchanged' if c.key in i.cfg_changed }}" id="feld-{{ c.key }}">
      <label for="cfg-{{ c.key }}">{{ c.label }}{% if c.key in i.cfg_changed %}
        <span class="badge todo">aus Datei, geändert</span>{% endif %}</label>
      <p class="muted hint"><code>{{ c.key }}</code>{% if c.multiline %} — eine Angabe
         je Zeile{% endif %}{% if c.secret %} — vertraulich,
         wird nie angezeigt{% endif %}{% if c.generate %} — diesen Wert
         bestimmt die App selbst, der Knoten kann ihn erzeugen{% endif %}</p>
      {% if c.file %}
      <input type="file" name="cfgfile-{{ c.key }}" id="cfg-{{ c.key }}">
      <p class="muted" style="margin:.2rem 0 0">{{ 'Eine Datei ist hinterlegt — nur wählen, um sie zu ersetzen.' if c.is_set else 'Noch keine Datei hinterlegt.' }}
         Der Knoten speichert sie unverändert (als eine base64-Zeile){% if c.secret %} und zeigt sie nie wieder an{% endif %}.</p>
      {% elif c.multiline %}
      <textarea name="cfg-{{ c.key }}" id="cfg-{{ c.key }}" rows="4" spellcheck="false"
                style="width:100%;font-family:ui-monospace,monospace;font-size:.9rem"
                placeholder="{{ ('gesetzt — leer lassen, um ihn zu behalten' if c.is_set else 'noch nicht gesetzt') if c.secret else 'eine Angabe je Zeile' }}">{{ c.value }}</textarea>
      {% elif c.secret and not c.fresh %}
      {# Nur ein vertraulicher Wert, den der Anwender gerade selbst aus
         seiner Datei hochgeladen hat, steht im Feld (0.3.61) -- nie einer
         vom Knoten. #}
      <input type="password" name="cfg-{{ c.key }}" value="{{ c.value if c.key in i.cfg_changed else '' }}" id="cfg-{{ c.key }}"
             autocomplete="new-password"
             placeholder="{{ 'gesetzt — leer lassen, um ihn zu behalten' if c.is_set else 'noch nicht gesetzt' }}">
      {% else %}
      {# Ein frisch erzeugter Wert steht LESBAR da: ein Geheimnis, das
         direkt in schreibgeschuetzten Speicher wandert, ist fuer den
         verloren, der es der Gegenseite geben muss. #}
      <input type="text" name="cfg-{{ c.key }}" value="{{ c.value }}" id="cfg-{{ c.key }}"
             autocomplete="off" spellcheck="false"
             {% if c.fresh %}style="font-family:ui-monospace,monospace"{% endif %}>
      {% endif %}
      {% if c.generate %}
      <p class="gen"><button name="generate" value="{{ c.key }}" class="secondary"
         >{{ 'Push-Schlüssel (VAPID) erzeugen' if c.generate == 'vapid' else 'Wert erzeugen' }}</button>
         {% if c.fresh %}<span class="muted"><strong>Jetzt kopieren</strong> —
         gespeichert ist er noch nicht, und nach dem Speichern wird er
         <strong>nicht mehr angezeigt</strong>.</span>{% endif %}</p>
      {% endif %}
    </div>
    {% endfor %}
    {# Der Neustart wird dort gesagt, wo entschieden wird: am Knopf. Als
       grauer Satz unter allen Feldern hat ihn niemand gelesen. #}
    <div class="cfgsave">
      <p><strong>Speichern startet die App neu.</strong> Hat sich ein Wert
         geändert, wird der Container mit den neuen Werten neu erzeugt — die
         App ist dabei einige Sekunden nicht erreichbar. Daten, Adresse und
         Version bleiben unverändert. Ändert sich nichts, bleibt die App
         unberührt.</p>
      <button>Speichern und App neu starten</button>
    </div>
  </div>
</form>
{% else %}
<div class="card">
  <h2>Konfiguration</h2>
  <p class="muted">Diese App erklärt in ihrem Manifest keine Konfigurationswerte
     — es gibt hier nichts einzustellen. Andere Werte lassen sich nicht
     nachreichen: Was eine App braucht, sagt sie selbst.</p>
</div>
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'statistik' }}">
""" + SITE_PANEL + """
</section>

<section class="panel {{ 'active' if tab == 'diagnose' }}">
{% if i.history %}{{ i.mx_style }}{{ i.history }}{% endif %}
{% if i.diag %}
""" + DIAG_FACTS + """
<div class="card">
  <h2>Standby und Wartung</h2>
  {% if i.mode.state %}
  <p><span class="badge todo">Standby</span> Die Instanz schläft{% if i.mode.since %}
     seit {{ i.mode.since }} UTC{% endif %}{% if i.mode.by %} (gelegt von
     <strong>{{ i.mode.by }}</strong>){% endif %}. Daten, Adresse und Benutzer
     bleiben; auch ein Update oder Neustart des Knotens weckt sie nicht.
     Besucher sehen eine Weckseite.</p>
  <form method="post" action="/instances/{{ i.key }}/wake">
    <input type="hidden" name="tab" value="diagnose">
    <button {{ 'disabled' if i.mode.state == 'waking' }}>{{ 'Wird geweckt …' if i.mode.state == 'waking' else 'Jetzt aufwecken' }}</button>
  </form>
  {% else %}
  <p>Im <strong>Standby</strong> ruhen die Container, bis jemand die
     Instanz aufweckt. <strong>Dateien und Einstellungen bleiben</strong>;
     was gerade im Arbeitsspeicher lief (offene Fenster, ungespeicherte
     Arbeit), geht verloren.</p>
  <form method="post" action="/instances/{{ i.key }}/standby">
    <input type="hidden" name="tab" value="diagnose">
    <button class="secondary" {{ 'disabled' if i.diag and i.diag.deploy_running }}>In den Standby legen</button>
  </form>
  {% endif %}
  <hr>
  {% if i.mode.maintenance %}
  <p><span class="badge todo">Wartung</span> Nur Verwalter kommen hinein{% if i.mode.m_since %},
     seit {{ i.mode.m_since }} UTC{% endif %}{% if i.mode.m_by %} (gesetzt von
     <strong>{{ i.mode.m_by }}</strong>){% endif %}. Alle anderen sehen:
     „{{ i.mode.m_message or 'Wir sind in Kürze wieder da.' }}“</p>
  <form method="post" action="/instances/{{ i.key }}/maintenance">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="off">
    <button>Wartungsmodus beenden</button>
  </form>
  {% else %}
  <p>Im <strong>Wartungsmodus</strong> läuft die Instanz weiter, aber nur
     Verwalter kommen hinein. Alle anderen — auch Maschinen und
     Anonyme — sehen den Text unten.</p>
  <form method="post" action="/instances/{{ i.key }}/maintenance">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="on">
    <label>Text für Besucher
      <input type="text" name="message" maxlength="500" placeholder="Wir sind in Kürze wieder da."></label>
    <button class="secondary">Wartungsmodus einschalten</button>
  </form>
  {% endif %}
  {% if not i.mode.rehearsal %}
  <hr>
  {% if i.mode.strict %}
  <p><span class="badge todo">Nur mit Anmeldung</span> Jede Route verlangt
     eine Anmeldung, auch die öffentlichen des Pakets{% if i.mode.s_since %},
     seit {{ i.mode.s_since }} UTC{% endif %}{% if i.mode.s_by %} (gesetzt von
     <strong>{{ i.mode.s_by }}</strong>){% endif %}.{% if i.mode.s_reason %}
     Grund: {{ i.mode.s_reason }}{% endif %}</p>
  <form method="post" action="/instances/{{ i.key }}/login-required">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="off">
    <button>Wieder wie im Paket</button>
  </form>
  {% else %}
  <p><strong>Anmeldung auf allen Routen:</strong> Dann fragt jede Route die
     Anmeldung ab, auch die, die das Paket öffentlich macht. Das Paket
     ändert sich nicht.
  {% if i.mode.public_routes %}Danach ohne Anmeldung nicht mehr erreichbar:
     {% for p in i.mode.public_routes %}<code>{{ p }}</code>{{ ', ' if not loop.last }}{% endfor %}.
     Maschinen, die diese Routen ohne Anmeldung aufrufen (Webhooks,
     Anzeigen, Statusseiten), werden dann abgewiesen.
  {% else %}Dieses Paket erklärt keine öffentliche Route; der Schalter
     ändert nichts.{% endif %}</p>
  <form method="post" action="/instances/{{ i.key }}/login-required">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="on">
    <label>Grund (steht im Mandantenlog)
      <input type="text" name="reason" maxlength="300"></label>
    <button class="secondary">Anmeldung auf allen Routen einschalten</button>
  </form>
  {% endif %}
  {% endif %}
</div>

""" + CARE_CARD + IMAGE_CARD + """
<form method="post" action="/instances/{{ i.key }}/restart">
  <input type="hidden" name="tab" value="diagnose">
  <div class="card">
    <h2>App neu starten</h2>
    <p>Die App ist dabei <strong>einige Sekunden nicht erreichbar</strong>.
       <strong>Daten, Adresse, Version und Konfiguration bleiben</strong> —
       es ist genau der Vorgang, den das Speichern der Konfiguration
       ohnehin ausführt: Die Container werden neu erzeugt.</p>
    <p class="muted">Das holt auch einen Container zurück, der „läuft“,
       aber seine Netzverbindung oder seinen Port verloren hat. Was die
       App außerhalb ihrer erklärten Ablage in den Container geschrieben
       hat, ist danach weg — das gilt bei jedem Deployment genauso.</p>
    {% if i.diag and i.diag.deploy_running %}
    <p class="err">Für diese Instanz läuft gerade ein Deployment. Ein
       Neustart würde damit kollidieren und wird abgelehnt, statt sich
       einzureihen.</p>
    {% endif %}
    <button class="secondary" {{ 'disabled' if i.diag and i.diag.deploy_running }}>Jetzt neu starten</button>
  </div>
</form>

{% if i.diag.window %}
<div class="card">
  <h2>Diagnose-Fenster offen</h2>
  <p>Geöffnet von <strong>{{ i.diag.window.by }}</strong> für
     {{ i.diag.window.minutes }} Minuten, noch
     <strong>{{ i.diag.window.left }}</strong> (bis
     {{ i.diag.window.until[11:19] }} UTC). Verlängern gibt es nicht —
     erneutes Öffnen ist ein neuer Vorgang und steht wieder im
     Mandantenprotokoll.</p>
  <p class="muted">{{ i.diag.log_warning }}</p>
  <form method="post" action="/instances/{{ i.key }}/diagnose" style="display:inline">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="refresh">
    <button>Aktualisieren</button>
  </form>
  <form method="post" action="/instances/{{ i.key }}/diagnose" style="display:inline">
    <input type="hidden" name="tab" value="diagnose">
    <input type="hidden" name="op" value="close">
    <button class="secondary">Fenster schließen</button>
  </form>
</div>

<div class="card">
  <h2>Was das Gateway sieht</h2>
  {% if i.diag.cors_note %}<p class="err">{{ i.diag.cors_note }}</p>{% endif %}
  {% if not i.diag.gateway %}
  <p class="muted">Noch keine Anfrage aufgezeichnet.
     {{ i.diag.collect_note }}</p>
  {% else %}
  <table class="mini">
    <tr><th>Zeit</th><th>Anfrage</th><th>Status</th><th>Wer hat geantwortet</th>
        <th>Herkunft / CORS</th></tr>
    {% for r in i.diag.gateway|reverse %}
    <tr>
      <td>{{ r.when }}</td>
      <td><code>{{ r.method }} {{ r.path }}</code><br>
          <span class="muted">{{ "mit Nachweis" if r.credentials else "ohne Nachweis" }},
          {{ r.ms }} ms</span></td>
      <td>{{ r.status }}</td>
      <td>{{ r.verdict }}</td>
      <td>
        {% if r.origin %}<code>{{ r.origin }}</code>{% else %}<span class="muted">gleiche Herkunft</span>{% endif %}
        {% for n, v in r.resp_headers %}<br><span class="muted">{{ n }}: {{ v }}</span>{% endfor %}
        {% if r.origin and not r.acao %}<br><span class="err">keine
           Access-Control-Allow-Origin in der Antwort</span>{% endif %}
      </td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}
  <p class="muted">Aufgezeichnet werden Zeit, Methode, Pfad <strong>ohne
     Query</strong>, Status, Dauer und die CORS-Kopfzeilen hin und zurück.
     <strong>Nie</strong> aufgezeichnet werden Query-Parameter, der Wert
     von <code>Authorization</code>, Cookies, die Identitäts-Kopfzeilen
     oder Inhalte — nur, <em>ob</em> ein Nachweis dabei war. Beim
     Schließen wird die Aufzeichnung gelöscht.</p>
</div>

<div class="card">
  <h2>Was die App schreibt</h2>
  {% if not i.diag.log %}
  <p class="muted">Noch nichts aufgenommen — „Aktualisieren" holt die
     letzten Zeilen.</p>
  {% else %}
  <p class="muted">Aufgenommen {{ i.diag.log.written[11:19] }} UTC, die
     letzten {{ i.diag.log.tail }} Zeilen je Dienst, älteste oben.</p>
  {% for s in i.diag.log.services %}
  <h3>{{ s.service or "(einziger Dienst)" }}</h3>
  {% if s.lines %}
  <pre class="logbox">{% for l in s.lines %}{{ l }}
{% endfor %}</pre>
  {% else %}
  <p class="muted">Dieser Dienst hat nichts geschrieben.</p>
  {% endif %}
  {% endfor %}
  {% endif %}
</div>
{% else %}
<form method="post" action="/instances/{{ i.key }}/diagnose">
  <input type="hidden" name="tab" value="diagnose">
  <div class="card">
    <h2>Diagnose-Fenster öffnen</h2>
    <p>Solange das Fenster offen ist, zeigt diese Seite zwei Dinge, die es
       sonst nicht gibt: die <strong>letzten Log-Zeilen</strong> jedes
       Containers dieser App und die <strong>Sicht des Gateways</strong> auf
       die Anfragen an sie — Methode, Pfad, Status und die
       CORS-Kopfzeilen.</p>
    <p class="muted">{{ i.diag.log_warning }} Das Öffnen, das Schließen und
       das Ablaufen stehen im Mandantenprotokoll — die Inhalte nie.
       {{ i.diag.collect_note }}</p>
    <label>Wie lange
      <select name="minutes">
        {% for m in i.diag.durations %}
        <option value="{{ m }}" {{ 'selected' if m == i.diag.default_minutes }}>{{ m }} Minuten</option>
        {% endfor %}
      </select></label>
    <button>Fenster öffnen</button>
  </div>
</form>
{% endif %}
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'fernzugang' }}">
<div class="card">
  <h2>Fernzugang</h2>
  <p>Ein Zugang öffnet ein Zeitfenster für <strong>einen Menschen, in
     genau dieses Instanznetz</strong> (RFC-0044) — für eine
     Portweiterleitung auf einen Dienst dieser App, oder als
     WireGuard-Zugang ins ganze Netz.</p>
  <p class="muted"><strong>Portweiterleitung trägt Verkehr.</strong> Nach dem
     Öffnen läuft beim Inhaber:in <code>oaap-expose.py forward --access
     &lt;Id&gt; --server &lt;dieser Knoten&gt; --local-port &lt;frei
     wählbar&gt;</code> mit dem <strong>eigenen</strong> API-Schlüssel — nicht
     dem der Person, die den Zugang geöffnet hat. <strong>WireGuard ist noch
     nicht gebaut</strong> — die Firewall-Regel dafür wird zuerst an einem
     echten Knoten gemessen, bevor irgendwo eine WireGuard-Datei ausgegeben
     wird.</p>
</div>

{% if i.access %}
{% if i.access.rows %}
<div class="card">
  <h2>Offene Zugänge</h2>
  <table class="mini">
    <tr><th>Id</th><th>Für</th><th>Form</th><th>Ziel</th><th>Bis</th><th></th></tr>
    {% for a in i.access.rows %}
    <tr>
      <td><code>{{ a.id }}</code></td>
      <td>{{ a.holder }}</td>
      <td>{{ "Portweiterleitung" if a.shape == "forward" else "WireGuard" }}</td>
      <td>{% if a.shape == "forward" and a.target %}<code>{{ a.target.service }}:{{ a.target.port }}</code>{% else %}<span class="muted">ganzes Netz</span>{% endif %}</td>
      <td>{{ a.expires[:16].replace("T", " ") }} UTC</td>
      <td>
        <form method="post" action="/instances/{{ i.key }}/access" style="display:inline">
          <input type="hidden" name="tab" value="fernzugang">
          <input type="hidden" name="op" value="close">
          <input type="hidden" name="ref" value="{{ a.id }}">
          <button class="secondary">Schließen</button>
        </form>
      </td>
    </tr>
    {% endfor %}
  </table>
</div>
{% endif %}

<form method="post" action="/instances/{{ i.key }}/access">
  <input type="hidden" name="tab" value="fernzugang">
  <div class="card">
    <h2>Zugang öffnen</h2>
    <label>Form
      <select name="shape">
        <option value="forward">Portweiterleitung (ein Dienst, ein Port)</option>
        <option value="wireguard">WireGuard (ganzes Netz) — noch nicht gebaut</option>
      </select></label>
    <label>Dienst
      <input name="service" list="access-services" placeholder="{{ i.access.services[0] if i.access.services else 'db' }}"></label>
    <datalist id="access-services">
      {% for s in i.access.services %}<option value="{{ s }}">{% endfor %}
    </datalist>
    <label>Port
      <input name="port" type="number" min="1" max="65535"></label>
    <label>Für wen (Name, leer = du selbst)
      <input name="holder" placeholder="Zugangs-Inhaber"></label>
    <label>Wie lange
      <select name="hours">
        {% for h in i.access.hours %}
        <option value="{{ h }}" {{ 'selected' if h == i.access.default_hours }}>{{ h }} Stunden</option>
        {% endfor %}
      </select></label>
    <button>Zugang öffnen</button>
  </div>
</form>
{% endif %}
</section>

<section class="panel {{ 'active' if tab == 'verwaltung' }}">
{% if i.disk_grants %}
<div class="card">
  <h2>Datenträger</h2>
  <p>{% for g in i.disk_grants %}<code>{{ g.grant }}</code> ({{ g.mode }}{{ ', optional' if g.optional }})
     <span class="badge {{ '' if g.tone == 'ok' else 'off' }}">{{ g.arrived }}</span>{{ ", " if not loop.last }}{% endfor %}</p>
  <p class="muted">Im Container unter <code>/oaap/disks/&lt;Name&gt;</code>. Freigaben
     gibt und entzieht der Betreiber des Knotens auf der Seite „Datenträger“.</p>
</div>
{% endif %}
{% if i.can_limit %}
<form method="post" action="/instances/{{ i.key }}/resources">
  <input type="hidden" name="tab" value="verwaltung">
  <div class="card">
    <h2>Ressourcen-Grenzen</h2>
    <p>Wie viel Arbeitsspeicher, Rechenzeit und wie viele Prozesse ein
       Container dieser Instanz höchstens bekommt. Ohne Grenze läuft die
       Instanz wie bisher; mit einer kann sie den Rechner nicht mehr allein
       leerfressen. Aktuell: <strong>{{ i.resources_text }}</strong>.</p>
    <label>Speicher <input type="text" name="memory" value="{{ i.resources.memory or '' }}"
           placeholder="z. B. 3g oder 512m"></label>
    <label>Rechenkerne <input type="text" name="cpus" value="{{ i.resources.cpus or '' }}"
           placeholder="z. B. 1.5"></label>
    <label>Prozesse <input type="text" name="pids" value="{{ i.resources.pids or '' }}"
           placeholder="z. B. 512"></label>
    <label class="checkline"><input type="checkbox" name="clear" value="1">Alle
       Grenzen entfernen</label>
    <p class="muted">Die App wird dabei <strong>neu gestartet</strong> (Sekunden);
       Daten und Adresse bleiben. Die Summe aller Grenzen steht auf der
       Gesundheitsseite.</p>
    <button>Speichern</button>
  </div>
</form>
{% endif %}
<form method="post" action="/instances/{{ i.key }}/rename">
  <input type="hidden" name="tab" value="verwaltung">
  <div class="card">
    <h2>Instanz umbenennen</h2>
    <p>Der Name steht in der Adresse dieser Instanz. Ein neuer Name
       aendert sie: <code>{{ i.auto_address }}</code> wird
       <code>&lt;neuer Name&gt;{{ i.auto_suffix }}</code>. Der alte Name
       antwortet noch <strong>{{ i.rename_grace }} Tage</strong> weiter —
       die Adresse und die Deploy-Adresse.</p>
    <p class="muted">Die App wird dabei <strong>neu gebaut und startet
       neu</strong> (Sekunden). Ihre <strong>Daten werden nicht bewegt</strong>
       und nicht angefasst: Sie haengen an der Kennung der Instanz, nicht
       an ihrem Namen.{% if i.address %} Der eigene Hostname
       <code>{{ i.address }}</code> bleibt unveraendert.{% endif %}</p>
    <label>Neuer Name
      <input type="text" name="new" autocomplete="off"
             pattern="[a-z0-9][a-z0-9-]*" value="{{ rename_wanted }}"
             placeholder="{{ i.name }}"></label>
    <label>Zum Bestaetigen den heutigen Namen eintippen:
      <code>{{ i.name }}</code>
      <input type="text" name="confirm" autocomplete="off"
             placeholder="{{ i.name }}"></label>
    <button class="secondary">Umbenennen</button>
  </div>
</form>

<form method="post" action="/instances/{{ i.key }}/remove">
  <input type="hidden" name="tab" value="verwaltung">
  <div class="card">
    <h2>Instanz entfernen</h2>
    <p>Entfernt Container, Adresse und Kachel dieser Instanz. Der Vorgang
       lässt sich nicht rückgängig machen — eine erneute Installation legt
       eine frische Instanz an.</p>
    <label class="checkline"><input type="radio" name="purge" value=""
           {{ '' if purge_wanted else 'checked' }}>Daten behalten (liegen
           weiter auf dem Server und werden bei einer Neuinstallation
           gleichen Namens wiederverwendet)</label>
    <label class="checkline"><input type="radio" name="purge" value="1"
           {{ 'checked' if purge_wanted }}>Daten ebenfalls
           <strong>unwiderruflich löschen</strong></label>
    {% if purge_wanted %}<p class="err" style="margin:.2rem 0 0">Die Wahl
    <strong>Daten löschen</strong> steht noch — sie wurde durch die
    Fehlermeldung nicht zurückgesetzt.</p>{% endif %}
    <label>Zum Bestätigen den Instanznamen eintippen: <code>{{ i.name }}</code>
      <input type="text" name="confirm" autocomplete="off" placeholder="{{ i.name }}"></label>
    <button class="secondary">Entfernen</button>
  </div>
</form>
</section>
"""

# Floorplan "Dialogseite": the one and only time the token is readable.
# Deliberately NOT a redirect — a Post/Redirect/Get would have to carry
# the token in the URL, and the gateway logs full URIs including their
# query string.
TOKEN_SHOW_BODY = """
<a class="back" href="/instances/{{ name }}">← Zurück zur Instanz</a>
<h1>Deploy-Token für {{ name }}</h1>
<div class="card">
  <p class="ok">Token erzeugt. <strong>Es wird nur dieses eine Mal
     angezeigt.</strong> Die Plattform speichert davon nur eine Prüfsumme —
     wir können es Dir später nicht noch einmal zeigen.</p>
  <p><code style="display:block;padding:.7rem;word-break:break-all;font-size:1.05rem">{{ token }}</code></p>
  <p>Weitergabe an die KI: über den vereinbarten Postkasten oder einen
     anderen Kanal, den nur ihr beide lest — <strong>nicht ins
     Repository, nicht in einen Brief, nicht in ein Ticket.</strong></p>
  <h2>So wird es benutzt</h2>
  <p class="muted">Nach jedem Push auf die hinterlegte Quelle:</p>
  <p><code style="display:block;padding:.7rem;word-break:break-all">curl -X POST {{ hook_url }} -H "Authorization: Bearer &lt;token&gt;"</code></p>
  <p class="muted">Antwort 202 heißt „läuft noch"; den Ausgang danach unter
     <code>{{ hook_url }}/status</code> abfragen.</p>
  <p><a href="/instances/{{ name }}">Fertig — zurück zur Instanz</a></p>
</div>
"""

SETUP_PAGE = STYLE + """
<!doctype html><html lang="de"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href=\"""" + FAVICON + """\">
<title>Einrichtung | OAAP</title>
<body style="display:grid;place-items:center;min-height:100vh">
<main style="width:min(26rem,92vw);margin:0">
  <div class="card">
  <p style="text-align:center">
    <svg viewBox="0 0 100 100" width="52" height="52" aria-hidden="true">
      <polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill="none"
               stroke="#2563eb" stroke-width="6" stroke-linejoin="round"/>
      <polygon points="50,28 69,39 69,61 50,72 31,61 31,39" fill="#2563eb"/></svg>
  </p>
  <h1 style="text-align:center">Willkommen bei OAAP</h1>
  {% if done %}
    <p class="ok">Die Einrichtung ist bereits abgeschlossen.</p>
    <p><a href="/">Zum Portal</a> (Anmeldung erforderlich).</p>
  {% else %}
    <p class="muted">Legen Sie das erste Administrator-Konto an. Dazu
    brauchen Sie das Setup-Token aus der Installationsausgabe.</p>
    {% if error %}<p class="err">{{ error }}</p>{% endif %}
    <form method="post" action="/setup">
      <label>Setup-Token <input name="token" required></label>
      <label>Admin-Benutzername <input name="username" required autocomplete="username"></label>
      <label>Passwort (mind. 8 Zeichen)
        <input name="password" type="password" minlength="8" required autocomplete="new-password"></label>
      <p class="muted" style="margin:1.2rem 0 .2rem">Wofür ist dieser Knoten da?</p>
      <label class="checkline"><input type="checkbox" name="profile_dev" value="1">
        Entwicklungsknoten (Profil <code>dev</code>)</label>
      <p class="muted" style="margin:.2rem 0 0">Auf einem Entwicklungsknoten
      darf das Portal Test-Instanzen anlegen — auch aus einem Repository,
      das in keiner Store-Liste steht. Für eine Maschine mit echten
      Daten: nicht ankreuzen. Später änderbar mit
      <code>sudo oaap node add-profile dev</code>.</p>
      <button style="width:100%">Administrator anlegen</button>
    </form>
  {% endif %}
  </div>
</main></body></html>
"""

app = Flask(__name__)


def caller_roles():
    """Verified roles from the gateway (forward auth, RFC-0002)."""
    return set(filter(None, request.headers.get("X-OAAP-Roles", "").split(",")))


def caller_groups():
    """The caller's own visibility groups (RFC-0007).

    Deliberately NOT a header — the App Deployment Contract stays
    unchanged (no X-OAAP-Groups). Looked up from identity by the
    verified username instead, same trust boundary as roles.
    """
    username = request.headers.get("X-OAAP-User", "")
    if not username:
        return set()
    u = next((x for x in identity_users() if x["username"] == username), None)
    return set(u.get("groups") or []) if u else set()


# Accounts and tenants of this node (oaap.core.tenant). The portal
# READS both files and writes neither: the registry mount is read-only,
# and the audit log is mounted read-only on purpose -- the portal shows
# it, appctl and identity write it.
TENANTS_FILE = "/apps-registry/tenants.json"
AUDIT_LOG = "/audit/tenant-log.jsonl"


def caller_name():
    return request.headers.get("X-OAAP-User", "")


def load_tenants():
    try:
        with open(TENANTS_FILE, encoding="utf-8") as f:
            return (json.load(f) or {}).get("tenants") or {}
    except (OSError, ValueError):
        return {}


def default_tenant_id():
    for tid, t in sorted(load_tenants().items()):
        if t.get("label") == "default":
            return tid
    return ""


def resolve_tenant(ref):
    """Absent means the default tenant; UNKNOWN never does (spec 2.5)."""
    ref = (ref or "").strip()
    if not ref:
        return default_tenant_id() or ""
    return ref if ref in load_tenants() else None


def tenant_label(tid):
    return (load_tenants().get(tid or "") or {}).get("label", "")


def tenant_name(tid):
    t = load_tenants().get(tid or "") or {}
    return t.get("name") or t.get("label", "")


def multi_tenant():
    """Whether this node uses tenants at all.

    Everything tenant-shaped in this file asks first. On a node with one
    tenant nothing may appear: no column, no menu entry, no sentence.
    That is not politeness, it is the acceptance criterion the
    capability was built against.
    """
    return len(load_tenants()) > 1


def caller_record():
    """The calling user's own record, from identity.

    Scoped by identity itself: a caller who is no kind of administrator
    gets exactly one record back, their own.
    """
    name = caller_name()
    if not name:
        return None
    return next((u for u in identity_users() if u["username"] == name), None)


def caller_scope():
    """(role, tenant) for the caller -- the two facts every page needs.

    role is "server_admin" (the node), "tenant_admin" (one tenant) or ""
    (neither). The tenant always comes from the caller's OWN record, so
    there is no request in which a caller can name a different one.
    """
    roles = caller_roles()
    u = caller_record() or {}
    mine = resolve_tenant(u.get("tenant")) or ""
    if "server_admin" in roles:
        return "server_admin", mine
    if "tenant_admin" in roles:
        return "tenant_admin", mine
    return "", mine


def require_user_admin():
    """User administration: the node's administrator, or a tenant's."""
    if not (caller_roles() & {"server_admin", "tenant_admin"}):
        return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
                "tenant_admin."), 403
    return None


def visible_instances():
    """The instances this caller may administer.

    A server_admin sees the node. A tenant_admin sees their own tenant
    and learns nothing about the existence of any other -- not a count,
    not a name. Everyone else sees nothing here; the launchpad is a
    different question and asks it separately.
    """
    role, mine = caller_scope()
    everything = load_instances()
    if role == "server_admin":
        return everything
    if role != "tenant_admin":
        return {}
    return {n: i for n, i in everything.items()
            if (resolve_tenant(i.get("tenant")) or "") == mine}


def read_audit(tenant=None, limit=200):
    """The tenant audit log (oaap.core.tenant 1.7), newest first.

    A damaged line is skipped rather than fatal: this is a record, and
    a record that refuses to be read because of one bad byte protects
    nobody.
    """
    out = []
    try:
        with open(AUDIT_LOG, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if tenant is not None and e.get("tenant") != tenant:
                    continue
                out.append(e)
    except OSError:
        return []
    return list(reversed(out[-limit:]))


def _has_cohorts():
    """Whether the Cohorts menu entry shows: for everyone who may use the
    page. Not only where a cohort exists -- the FIRST one is made from this
    very page, and an entry that appears only after it would hide the way
    to it (found by Jörg, 2026-10-01, before the first hands-on test)."""
    if not (caller_roles() & {"server_admin", "tenant_admin"}):
        return False
    return _cohort_scope()[0] is not None


def tenant_switch(at):
    """The header's tenant menu for a server_admin (Jörg 20.11.): the node's
    own address first, then every tenant's place, the current one ticked.

    None where it would point nowhere: no external name (a LAN-only node has
    no tenant addresses) or a single tenant. The default tenant's place IS
    the node's address (place.host_place), so it is the first entry."""
    ext = external_host()
    tenants = load_tenants()
    if not ext or len(tenants) < 2:
        return None
    default = default_tenant_id()
    targets = [{"title": "Knoten", "label": ext, "url": f"https://{ext}/", "here": not at}]
    for tid, t in sorted(tenants.items(), key=lambda kv: (kv[1].get("name") or kv[1].get("label") or "").lower()):
        label = t.get("label") or ""
        if not label or tid == default:
            continue
        targets.append({"title": t.get("name") or label, "label": label,
                        "url": f"https://{label}.{ext}/", "here": tid == at})
    here = next((x for x in targets if x["here"]), targets[0])
    return {"current": "Knoten" if here is targets[0] else here["label"], "targets": targets}


def page(body_template, title, active, status=200, **ctx):
    body = render_template_string(body_template, **ctx)
    roles = request.headers.get("X-OAAP-Roles", "")
    caller = caller_roles()
    multi = multi_tenant()
    # RFC-0042 T3, rule one: a caller who holds node-wide power sees the
    # PLATFORM's chrome, on every address including a customer's. An
    # operator has to be able to tell by looking that they are on a page
    # where they can act on the whole node, and a themed node
    # administration is a page that can be mistaken for a customer's.
    #
    # They still see WHOSE place they are on -- the header says so, and
    # says "Betreibersicht" where a club would read "OAAP". What they
    # do not get is the club's colours.
    at, face = request_place()
    show_face = bool(at and face["themed"] and not place.platform_chrome(caller))
    # Who sees which entry -- ONE place for the rule, read by the side
    # bar (nav_view sorts the entries into groups, guidelines §5). The
    # filter is UX only; every route checks again (spec §4).
    flags = {
        # User administration and the instance list -- the node's
        # administrator or a tenant's. On a single-tenant node nobody
        # holds tenant_admin, so this reads exactly as before.
        "is_user_admin": bool(caller & {"server_admin", "tenant_admin"}),
        # Jörg 20.11.: a tenant_admin gets the health of THEIR tenant
        "can_health": bool(caller & {"server_admin", "support", "tenant_admin"}),
        # The catalogue is for whoever may install into a tenant
        # (RFC-0022 §4); the SOURCES stay the node operator's
        # (oaap.core.portal 2.6). Two rights, therefore two flags.
        "can_store": bool(caller & {"server_admin", "tenant_admin"}),
        # The twin browser (RFC-0031 Bauplan Schritt 5): every tenant
        # role sees it ("user sieht"); a server_admin with no tenant
        # role of their own does not, because there is no tenant whose
        # twin they would be looking at.
        "can_twin": bool(caller & {"user", "keyuser", "admin", "tenant_admin"}),
        # The tenant build pages (RFC-0055 stage 3): an operator at the
        # node's own address, nobody else, nowhere else.
        "can_build": _can_build(),
        # RFC-0109 stage 2: the page Einrichten, in a tenant's context --
        # its tenant_admin, or the operator at the tenant's place.
        "can_setup": _recipe_scope() is not None,
        "has_cohorts": _has_cohorts(),
        "show_tenant_admin": multi and bool(caller & {"server_admin", "tenant_admin"}),
        # The page "Flotte" (RFC-0087 §4): the ceiling is the server_admin's,
        # a tenant's level its tenant_admin's.
        "can_fleet": bool(caller & {"server_admin", "tenant_admin"}),
        # The page "Assets" (RFC-0088 §5): the tenant's own universe.
        "can_assets": bool(caller & {"server_admin", "tenant_admin"}),
        # The page "Ereignisse" (oaap.events.bus 0.6): who grants events
        "can_events": bool(caller & {"server_admin", "tenant_admin"}),
        # RFC-0143 stage 2: "Meine Instanzen" for whoever is bound to one
        "has_bindings": _has_bindings(),
    }
    groups = nav_view.nav_groups(flags, active)
    # Long pages without tabs: jump marks from what THIS caller sees (6.2.3).
    body, jumps = nav_view.jump_sections(body)
    # The node's name in the federation (RFC-0082) in the header and the
    # page title -- for the node's operators only: it is how WE call the
    # node, not known outside, so a tenant's people do not see it.
    node_name = node_identity_view()["alias"] if caller & {"server_admin", "support"} else ""
    switch = tenant_switch(at) if "server_admin" in caller and multi else None
    return render_template_string(
        LAYOUT,
        nav_groups=groups, show_side=nav_view.show_side(groups), jumps=jumps,
        title=title, active=active, body=Markup(body), logo=LOGO_SVG,
        node_name=node_name, tenant_switch=switch, place=face, at_place=bool(at), show_face=show_face,
        theme_style=Markup(place.theme_style(face) if show_face else ""),
        user=request.headers.get("X-OAAP-User", "?"), roles=roles or "?",
        is_server_admin="server_admin" in caller,
        show_tenant=multi,
        can_twin_write=bool(caller & {"admin", "keyuser", "tenant_admin"}),
        can_twin_admin="tenant_admin" in caller,
        **flags,
        version=VERSION,
    ), status


def load_instances():
    try:
        with open(REGISTRY, encoding="utf-8") as f:
            return json.load(f).get("instances", {})
    except (OSError, ValueError):
        return {}


# Destinations (oaap.net.destinations 0.1, RFC-0033 stage 1). The
# objects only -- the secrets live in a directory no container mounts,
# this one included. Shown, not changed: in 0.1 binding is the CLI's
# (spec 2.7).
DESTINATIONS_FILE = "/apps-registry/destinations.json"


def _dest_target_label(target, tunnels):
    """The direct address, or `via` with the tunnel's state -- an app
    cannot tell the two apart (oaap.net.connector 1), its operator must."""
    if target.get("through"):
        return f"über Tunnel-App {target['through']}"
    via = target.get("via")
    if not via:
        return target.get("direct", "")
    up = (tunnels.get(via.split("/")[0]) or {}).get("connected")
    return f"über Tunnel {via} ({'verbunden' if up else 'NICHT verbunden'})"


def _destination_view(inst):
    """What the instance page says about destinations: every declared
    need and every binding, and for each whether the proxy holds or the
    credential was handed into the container. `handover` is said on
    every surface that shows a binding (spec 2.4)."""
    try:
        with open(DESTINATIONS_FILE, encoding="utf-8") as f:
            dests = (json.load(f) or {}).get("destinations") or {}
    except (OSError, ValueError):
        dests = {}
    own = dests.get(resolve_tenant(inst.get("tenant")) or "") or {}
    binds = inst.get("destinations") or {}
    needs = {d.get("name"): d for d in inst.get("declared_destinations") or []}
    # `any: true` (oaap.net.destinations 0.3, 0.1.277): the app takes any
    # number of http destinations, each bound under its own name. The
    # family is one row with a choice; what is bound under it counts as
    # declared, under the family's purpose.
    families = {n: d for n, d in needs.items() if d.get("any") and d.get("kind") == "http"}
    tunnels = ((_connect_data()[1] or {}).get("tunnels") or {})
    rows = []
    fam_purpose = next((d.get("purpose", "") for d in families.values()), "")
    for need in sorted(set(binds) | (set(needs) - set(families))):
        decl = needs.get(need) or {}
        if not decl and families and binds.get(need) and (
                (own.get(binds[need]) or {}).get("kind") == "http"):
            decl = {"name": need, "kind": "http", "purpose": fam_purpose}
        dname = binds.get(need, "")
        d = own.get(dname) if dname else None
        rows.append({
            "need": need, "purpose": decl.get("purpose", ""),
            "declared": bool(decl), "kind": (d or decl).get("kind", ""),
            "destination": dname, "missing": bool(dname) and not d,
            "target": _dest_target_label((d or {}).get("target") or {}, tunnels),
            "mode": ("" if not d else "Proxy" if d["kind"] == "http"
                     else "Übergabe"),
            "env": ("OAAP_DESTINATION_" + need.upper().replace("-", "_") + "_URL"
                    if d and d["kind"] == "http" else ""),
            # what the form may offer: an unbound, DECLARED need can be
            # satisfied by this tenant's destinations of the same kind.
            # An undeclared name stays with the CLI (--as): only the
            # manifest says what an app reads.
            "options": ([] if dname or not decl else
                        sorted(n for n, o in own.items()
                               if o.get("kind") == decl.get("kind"))),
            "bound": bool(dname),
            # 0.13 (L22, spec 2.9 item 7): does this binding carry the person?
            "carries": ((d or {}).get("auth") or {}).get("type") == "principal_propagation",
            "granted": need in (inst.get("propagate") or []),
        })
    pp_names = {n for n, o in own.items()
                if (o.get("auth") or {}).get("type") == "principal_propagation"}
    for r_ in rows:
        r_["pp_options"] = [o for o in r_["options"] if o in pp_names]
    taken = set(binds.values())
    for fname, decl in sorted(families.items()):
        rows.append({
            "need": fname, "purpose": decl.get("purpose", ""), "declared": True,
            "kind": "http", "destination": "", "missing": False, "target": "",
            "mode": "", "env": "", "bound": False, "family": True,
            # every http destination of the tenant not bound yet, and whose
            # name is not a need of its own (it would take that need's place)
            "options": sorted(n for n, o in own.items()
                              if o.get("kind") == "http" and n not in taken
                              and n not in needs and n not in binds),
        })
        rows[-1]["pp_options"] = [o for o in rows[-1]["options"] if o in pp_names]
    return rows


# oaap.net.connector 2.7: the objects from the registry mount, the state
# from the connector service's own directory. Never the keys: those live
# in data/connect/secrets, which this container does not mount.
CONNECT_FILE = "/apps-registry/connect.json"
CONNECT_STATE = "/connect-state/state.json"


def _connect_data():
    """(connect.json, state or None). A state the service stopped
    rewriting is None, as if nothing had been written: every tunnel then
    reads as not connected (connect_fresh.py, 0.1.286)."""
    conf = _read_json(CONNECT_FILE) or {}
    st, _since = connect_fresh.judge(_read_json(CONNECT_STATE))
    return conf, st


def _connect_stale_since():
    return connect_fresh.stale_since(_read_json(CONNECT_STATE))


def _load_destinations_all():
    try:
        with open(DESTINATIONS_FILE, encoding="utf-8") as f:
            return (json.load(f) or {}).get("destinations") or {}
    except (OSError, ValueError):
        return {}


def _via_users(label, dests=None):
    dests = _load_destinations_all() if dests is None else dests
    return [name for _tid, own in sorted(dests.items())
            for name, d in sorted(own.items())
            if (((d.get("target") or {}).get("via") or "").split("/")[0] == label)]


def connect_view():
    conf, st = _connect_data()
    keys = conf.get("keys") or {}
    conns = conf.get("connectors") or {}
    live = ((st or {}).get("exposures") or {})
    if not keys and not conns and not live:
        return None
    st_t = (st or {}).get("tunnels") or {}
    st_c = (st or {}).get("connectors") or {}
    dests = _load_destinations_all()
    tunnels = []
    for label, rec in sorted(keys.items()):
        t = st_t.get(label) or {}
        tunnels.append({"label": label, "tenant": tenant_label(rec.get("tenant", "")),
                        "connected": bool(t.get("connected")), "since": t.get("since", ""),
                        "remote": t.get("remote", ""),
                        "offers": [o.get("name", "") for o in t.get("offers") or []],
                        "used_by": _via_users(label, dests)})
    connectors = []
    for label, c in sorted(conns.items()):
        s_ = st_c.get(label) or {}
        # what THIS node asked the outer node for (oaap.net.connector
        # 2.8.9): the request from connect.json, the answer from the
        # service's state. One that has run out is not shown.
        asked = []
        for ref, w in sorted((c.get("exposures") or {}).items()):
            end = float(w.get("expires_at") or 0)
            if end < _time.time():
                continue
            x = (s_.get("exposures") or {}).get(ref) or {}
            asked.append({
                "ref": ref, "target": w.get("target", ""), "public": bool(w.get("public")),
                "url": x.get("url", ""), "error": x.get("error", ""),
                "ended": x.get("expired", ""), "by": w.get("created_by", ""),
                "expires": (x.get("expires") or "")[:16].replace("T", " ")
                           or datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%d %H:%M")})
        connectors.append({
            "exposures": asked,
            "label": label, "endpoint": c.get("endpoint", ""), "plain": bool(c.get("plain")),
            "paused": bool(c.get("paused")), "key": bool(s_.get("key", True)),
            "connected": bool(s_.get("connected")), "since": s_.get("since", ""),
            "last_error": s_.get("last_error", ""), "next_attempt": s_.get("next_attempt", ""),
            "offers": [{"name": n, "to": o.get("to", ""), "path": o.get("path", ""),
                        "methods": o.get("methods") or []}
                       for n, o in sorted((c.get("offers") or {}).items())]})
    exposures = [{"name": n, "host": e.get("host", ""), "tenant": tenant_label(e.get("tenant", "")),
                  "public": bool(e.get("public")), "by": e.get("opened_by", ""),
                  "expires": (e.get("expires") or "")[:16].replace("T", " "),
                  "calls": e.get("calls", 0), "connected": bool(e.get("connected"))}
                 for n, e in sorted(live.items(), key=lambda kv: kv[1].get("opened", ""))]
    # `support` sees the page and changes nothing; the worker asks for
    # server_admin again, so this only decides whether the forms are shown
    return {"tunnels": tunnels, "connectors": connectors, "reported": st is not None,
            "stale": _connect_stale_since(),
            "can_edit": "server_admin" in caller_roles(),
            "exposures": exposures, "scheme": (st or {}).get("scheme") or "https",
            "certs_week": int((st or {}).get("certs_week") or 0),
            "certs_limit": int((st or {}).get("certs_limit") or 50)}


def connect_attention():
    """oaap.fleet.status: `connector_down` (inner, not paused, not
    connected) and `tunnel_down` (outer, a tunnel a destination uses is
    not connected). Nothing when this node has neither role."""
    conf, st = _connect_data()
    items = []
    st_t = (st or {}).get("tunnels") or {}
    st_c = (st or {}).get("connectors") or {}
    for label, c in sorted((conf.get("connectors") or {}).items()):
        if not c.get("paused") and not (st_c.get(label) or {}).get("connected"):
            items.append({"kind": "connector_down", "detail": label})
    dests = _load_destinations_all()
    # every tunnel a destination points at -- also one whose key is gone:
    # after a revoke the destination still exists and answers 502, and
    # that is exactly the moment somebody should be told
    used = {((d.get("target") or {}).get("via") or "").split("/")[0]
            for own in dests.values() for d in own.values()} - {""}
    for label in sorted(used):
        if not (st_t.get(label) or {}).get("connected"):
            items.append({"kind": "tunnel_down", "detail": label})
    return items


EXTERNAL_FILE = "/apps-registry/external.json"
EDGE_FILE = "/apps-registry/edge.json"
NODE_FILE = "/apps-registry/node.json"
ACCESS_LOG = "/gateway-logs/external-access.log"

# What this node is for (RFC-0011). The portal READS profiles and never
# writes them — the one exception is the first-run wizard, which is
# authorised by the setup token. Anything else would defeat the point:
# a profile that the portal can grant itself is not a per-node decision.
# ACHTUNG: Diese Tabelle muss dieselben Schlüssel tragen wie `PROFILES`
# in appctl.py — `node_profiles()` verwirft alles, was hier fehlt. Ein
# hier vergessenes Profil ist deshalb kein Schönheitsfehler: Der Knoten
# hat es, das Portal sieht es nicht, und jede App, die es erwartet,
# bleibt im Store gefiltert. `test_store_view.py` prüft den Abgleich.
PROFILE_LABELS = {
    "dev": "Entwicklungsknoten — das Portal darf Test-Instanzen anlegen "
           "und aus einer noch nicht gelisteten Quelle installieren",
    "exposed": "Exponierter Knoten — der Betreiber darf einer App einen "
               "Nicht-HTTP-Port am Gateway vorbei freigeben (RFC-0015). "
               "Sinnvoll nur, wo die Portweiterleitung des Routers steht.",
    "store": "Datenplattform-Knoten — trägt das verwaltete Postgres von "
             "oaap.data.store (RFC-0031 Schritt 1). Ohne dieses Profil "
             "sind Digitaler Zwilling und Typregister hier nicht verfügbar.",
    "sideload": "Sideload-Knoten — ein server_admin darf ein "
                "HOCHGELADENES Paket direkt in eine Produktiv-Instanz "
                "installieren (RFC-0037). Ab Werk aus. Der Preis, offen "
                "gesagt: auf einem solchen Knoten kann ein gekapertes "
                "Portal oder eine gestohlene Admin-Sitzung beliebigen "
                "Code in Produktion bringen.",
    "broker": "Echtzeit-Knoten — trägt den MQTT-Broker von "
              "oaap.events.broker (RFC-0032 D2), unabhängig von 'store'. "
              "Der rohe Geräte-Port wird nur zusätzlich mit 'exposed' "
              "veröffentlicht.",
    "broker-plain": "Klartext-MQTT im Intranet — veröffentlicht Port 1883 "
                    "des Brokers (OHNE TLS: ein dort gesendeter Schlüssel "
                    "ist für jeden im Netz lesbar) nur auf der privaten "
                    "LAN-Adresse dieses Knotens, für Geräte, die kein TLS "
                    "sprechen (RFC-0054 §3). Braucht 'broker'. Ab Werk aus.",
    "fleet-hub": "Zentrale der Flotte — startet den Dienst 'fleet', der "
                 "Lebenszeichen, Status und Meldungen aller Knoten liest "
                 "und über die Verteiler dieses Knotens meldet, wenn ein "
                 "Knoten schweigt oder eine Brücke fehlt (RFC-0085 §8). "
                 "Braucht 'broker' und 'store'.",
    "gateway-only":"Nur-Gateway-Knoten — die Instanz-Ports 8100-8199 sind "
                    "von außen nicht erreichbar; Apps nur über Namen am "
                    "Gateway (80/443).",
    "remote-access": "Fernzugang-Knoten — trägt den WireGuard-Zugang von "
                     "oaap.net.remote-access 0.3 (RFC-0044 D4). Startet "
                     "einen echten Dienst auf dem Knoten, keinen "
                     "Container. Die Firewall-Regel, auf die sich dieses "
                     "Profil stützt, ist noch nicht an einem echten "
                     "Knoten gemessen — dieses Profil gehört nur "
                     "gesetzt, um genau das zu messen.",
}


def node_profiles():
    try:
        with open(NODE_FILE, encoding="utf-8") as f:
            stored = json.load(f).get("profiles") or []
    except (OSError, ValueError):
        return []
    return sorted(p for p in stored if p in PROFILE_LABELS)


def external_host():
    try:
        with open(EXTERNAL_FILE, encoding="utf-8") as f:
            return json.load(f).get("host", "")
    except (OSError, ValueError):
        return ""


def tenant_id_by_label(label):
    """The tenant answering to this label, current or former, or None."""
    return place.tenant_id_by_label(
        label, load_tenants(),
        datetime.now(timezone.utc).isoformat(timespec="seconds"))


def host_tenant_scope(host):
    """Which tenant this HOST names: (tenant_id_or_None, resolved).

    RFC-0042 T2, and the judgement itself lives in `services/place.py`
    because IDENTITY has to reach the same answer for the login page.
    Two readings of one host is how a login page ends up wearing one
    club's colours in front of another club's portal -- which is the
    impersonation T3 forbids in so many words, arrived at by accident.
    """
    return place.host_place(
        host, external_host(), load_tenants(), default_tenant_id(),
        datetime.now(timezone.utc).isoformat(timespec="seconds"))


def request_place():
    """(tenant_id or None, face) for the host this request came in on.

    Always a complete face, even at the node's own address: there is no
    "unthemed" branch anywhere above this line, only a face that happens
    to carry the platform's own values (RFC-0042 T3).
    """
    tid = host_tenant_scope(request.host)[0]
    t = (load_tenants().get(tid) or {}) if tid else {}
    return tid, place.theme_of(t, t.get("label", ""), external_host())


def local_name(key, inst):
    """What an instance is called inside its tenant (RFC-0025 8.1).

    The registry KEY carries the tenant's short name so identifiers
    cannot collide between customers; this is the word the customer
    typed, and the only one they should ever have to read. An instance
    from before 0.1.58 has no stored name and its key IS its name.
    """
    return (inst or {}).get("name") or key


def instance_auto_host(name, inst):
    """The automatic address of an instance — the I/O around
    `instance_view.auto_host`, where the rule (and the reason for it)
    lives. Every place that prints or links an instance's generated
    address goes through here: the tenant label belongs in that name
    (oaap.core.tenant 2.4), and leaving it out names a host that
    answers nowhere.
    """
    return iv.auto_host(name, inst, load_tenants(), external_host())


@app.get("/edge/tls-ask")
def edge_tls_ask():
    """Approve on-demand TLS for edge-routed names (gateway spec, edge).

    The edge terminates TLS for foreign platforms' hostnames, but their
    app subdomains are unknown here and wildcard certificates are not
    obtainable via HTTP challenge — so the gateway asks per requested
    name at handshake time. Approved: a routed hostname or any name
    below it. Only the gateway can reach this endpoint (internal
    network; /edge/* is no declared client route).
    """
    domain = (request.args.get("domain") or "").lower().strip(".")
    if not domain:
        return "missing domain", 400
    try:
        with open(EDGE_FILE, encoding="utf-8") as f:
            routes = json.load(f).get("routes", [])
    except (OSError, ValueError):
        routes = []
    for r in routes:
        h = r.get("host", "")
        if h and (domain == h or domain.endswith("." + h)):
            return "ok", 200
    # oaap.net.connector 2.8.7: the exposure zone. Exactly the name of an
    # exposure that is alive NOW -- not the zone, not any other name under
    # it, not one whose time just ran out. The service writes the state
    # within a second of a change; the certificate is asked for at the
    # first handshake, which is after the exposure exists.
    ext = external_host()
    if ext and domain.endswith(".t." + ext):
        import time as _time
        now = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())
        for e in ((_connect_data()[1] or {}).get("exposures") or {}).values():
            if e.get("host") == domain and (e.get("expires") or "") > now:
                return "ok", 200
    return "not an edge-routed name", 404


# Whether an installed instance belongs on the launchpad is an RFC
# decision (RFC-0012 §1.2 with its §1.3 addendum, oaap.apps.runtime
# 2.10), so it lives outside this file for the same reason the catalogue
# rules do — readable and testable without Flask. Imported as a module:
# it carries a CLASS_LABEL of its own, about instances rather than store
# entries.
import instance_view as iv  # noqa: E402
import diagnose_view as dv  # noqa: E402
import restart_view as rv  # noqa: E402  (portal 0.3.61)
import config_file as cfgf  # noqa: E402  (portal 0.3.61)


def launchpad_tiles(user_roles, user_groups, host, user_tenant=None,
                    host_tenant=None):
    """Role- and group-filtered app tiles from the instance registry
    (spec 2.5, RFC-0007). The filter is UX only — the gateway enforces
    both on every request regardless of what the portal shows (mirrored
    exactly: no bypass here that the gateway's /verify does not also
    grant, and vice versa — server_admin bypasses the group check only,
    same as /verify).

    Returns (tiles, hidden): `hidden` counts the instances this caller
    passed both filters for but which carry no tile (runtime spec 2.10).
    The launchpad reports that number to a server_admin, because a page
    that is empty for a good reason looks exactly like one that is empty
    for a bad one.
    """
    # Where is the caller? The LAN listener ports only work from inside;
    # from outside only 80/443 are forwarded. Deciding this by "is the
    # host exactly our external name" was too narrow: a platform can be
    # entered under any public name that resolves here — an instance's
    # own hostname (RFC-0009), an operator's CNAME — and every one of
    # those got LAN-port links that are dead from outside. Ask the
    # opposite question instead: does this look like a LAN address?
    ext = external_host()
    on_lan = not ext or _looks_like_lan(host)
    is_server_admin = "server_admin" in user_roles
    tiles, hidden = [], 0
    for name, inst in sorted(load_instances().items()):
        # The HOST scopes, and it scopes everybody (RFC-0042 T2). This
        # sits ABOVE the server_admin bypass on purpose: a server_admin
        # who asked for a tenant's place asked for that tenant's page,
        # not for the node's. The node view is one hostname away, and
        # a page that silently answers a wider question than the
        # address asked is how an operator mistakes whose screen they
        # are looking at.
        if (host_tenant is not None
                and (resolve_tenant(inst.get("tenant")) or "") != host_tenant):
            continue
        # The tenant boundary, before role and group: an app of another
        # tenant is not "hidden" from this caller, it is none of their
        # business, and the gateway would refuse them anyway (spec 3.1).
        # A server_admin sees the node, as everywhere (RFC-0022 D5).
        if (user_tenant is not None and not is_server_admin
                and (resolve_tenant(inst.get("tenant")) or "") != user_tenant):
            continue
        allowed = set(inst.get("roles") or [])
        if allowed and not user_roles & allowed:
            continue
        vis_groups = set((inst.get("visibility") or {}).get("groups") or [])
        if vis_groups and not is_server_admin and not user_groups & vis_groups:
            continue
        # Counted AFTER the two filters above, never before: the number
        # must not tell a caller that instances exist which they may not
        # see anyway. Display only — nothing here grants or denies access.
        if not iv.tile_visible(inst):
            hidden += 1
            continue
        channel = inst.get("channel", "production")
        tiles.append({
            "name": inst.get("app_name", name),
            "instance": local_name(name, inst),
            "version": inst.get("version", "?"),
            "channel": channel,
            "channel_label": CHANNEL_LABELS.get(channel, channel),
            "description": inst.get("description", ""),
            # RFC-0095 D10: a caller whom the root would refuse opens the
            # route their role reaches (the MCP gateway's /me), not a 403.
            "url": _tile_url(name, inst, host, ext, on_lan) + iv.tile_entry(inst, user_roles),
            "rehearsal": iv.rehearsal_view(inst),
            # RFC-0036 D2: a developer-suggested section label, re-read
            # from the manifest at install time like app_class — never
            # from a foreign list, for the same offline-answer reason.
            # Blank means "no section", the status quo before this field
            # existed.
            "group": (inst.get("launchpad") or {}).get("group") or "",
        })
    return tiles, hidden


_LAN_SUFFIXES = (".local", ".lan", ".home", ".internal", ".oaap.internal")


def _looks_like_lan(host):
    """Rough check: is this host a LAN-only way to reach the node?

    A bare IP address or a single-label name (`oaap-demo`) can only come
    from inside; anything with a public-looking domain is treated as
    "from outside", where LAN listener ports are not forwarded. Erring
    towards "outside" is the safe direction: an external link shown on
    the LAN still works, the reverse does not.
    """
    host = host.lower()
    if host.startswith("[") or ":" in host:          # IPv6 literal
        return True
    if host.replace(".", "").isdigit():              # IPv4 literal
        return True
    return "." not in host or host.endswith(_LAN_SUFFIXES)


def _tile_url(name, inst, host, ext, on_lan):
    # A gateway-only node does not answer on the instance port from the
    # network at all, so a name wins even on the LAN when there is one.
    if on_lan and "gateway-only" in node_profiles():
        if inst.get("address"):
            return f"https://{inst['address']}/"
        auto = instance_auto_host(name, inst)
        if auto:
            return f"https://{auto}/"
    if on_lan:
        return f"http://{host}:{inst['port']}/"
    # entered from outside: prefer the instance's own public hostname
    # (RFC-0009), otherwise its subdomain of this node
    if inst.get("address"):
        return f"https://{inst['address']}/"
    auto = instance_auto_host(name, inst)
    # No automatic name means the record names a tenant this node does
    # not have (see instance_auto_host). Inside, the port still answers;
    # a link to a hostname that resolves nowhere would not.
    return f"https://{auto}/" if auto else f"http://{host}:{inst['port']}/"


def setup_done() -> bool:
    return INTERNAL.get(f"{IDENTITY}/internal/status", timeout=5).json()["setup_done"]


@app.before_request
def _refuse_unknown_place():
    """A host naming a tenant this node does not have serves NOTHING.

    At the door rather than on the launchpad, because "serves nothing"
    has to mean the whole portal: an unknown place must not answer the
    instance list, the store or the deploy hook either. Falling back to
    the operator's own view is the one thing this must never do
    (RFC-0042 T2, and the same fail-closed direction as spec 2.5).

    Every other host — the apex, a LAN name, an operator's CNAME —
    resolves to "no tenant in the host" and passes straight through, so
    a single-tenant node never notices this exists.
    """
    if not host_tenant_scope(request.host)[1]:
        return page(REFUSAL_BODY, "Nicht gefunden", "apps", status=404,
                    message="Diesen Ort gibt es auf diesem Knoten nicht.")


@app.get("/")
def dashboard():
    roles = caller_roles()
    # Which tenant this caller belongs to — asked once, here, and only
    # where it can change what is shown. On a node with one tenant it
    # is the same answer for everybody and changes nothing.
    mine = caller_scope()[1] if multi_tenant() else None
    # Only "which tenant" is asked here; "is this host a place at all"
    # was already answered at the door (_refuse_unknown_place), and
    # asking it twice is how a rule ends up in two places.
    place = host_tenant_scope(request.host)[0]
    tiles, hidden = launchpad_tiles(roles, caller_groups(),
                                    request.host.split(":")[0],
                                    user_tenant=mine, host_tenant=place)
    # Only a server_admin is told about tileless instances: they are the
    # only ones who can do anything about it, and everybody else would
    # be told to miss something they were never meant to operate.
    place_title = tenant_name(place) if place else ""
    # The care band (oaap.core.updates 2.6.2): the operator's machine, so
    # only server_admin -- and only when a line asks for a hand.
    care, care_when = ([], "")
    if "server_admin" in roles:
        care, care_when = care_state()
        if host_care.worst(care) not in ("warn", "err"):
            care = []
    # 2.7.5: the plan, for everybody on the node.
    plan_text = host_care.plan_text((care_facts() or {}).get("plan"), de=True)
    return page(DASHBOARD_BODY, place_title or "Apps", "apps",
                sections=iv.grouped_tiles(tiles),
                place_title=place_title, care=care, care_when=care_when,
                plan_text=plan_text,
                hidden_count=hidden if "server_admin" in roles else 0)


# ---------------------------------------------------------------------------
# User management (spec oaap.core.identity 2.4) — server_admin for the
# node, tenant_admin for one tenant (RFC-0008 + oaap.core.tenant 2.3),
# floorplans "Listenbericht" and "Objektseite". The gateway has already
# authenticated the caller; the portal checks the role and delegates the
# operations to identity's internal API — which checks the tenant
# boundary again, on its own store, because that is where the actor's
# record is and a rule kept in two places eventually disagrees.

def require_instance_may(name, act):
    """RFC-0143 §4: an administrator (require_instance_admin), or a person
    whose binding allows `act` (a spool action, see `bindings.action`).
    The same rule the host's `may()` applies -- one file, services/
    bindings.py; the host judges the request again. A no is answered
    exactly as require_instance_admin answers it."""
    denied = require_instance_admin(name)
    if not denied:
        return None
    me = caller_name()
    if me and bindings.judge(me, name, act, load_instances(), identity_users(),
                             resolve_tenant)[0]:
        return None
    return denied


def require_instance_admin(name):
    """The node's administrator, or the tenant_admin of THIS instance.

    An instance of another tenant is answered as one that does not
    exist. "Forbidden" would confirm that the name is taken on this
    node, and that is already an answer across the boundary
    (oaap.core.tenant 2.3 rule 2).
    """
    if "server_admin" in caller_roles():
        return None
    if "tenant_admin" not in caller_roles():
        return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
                "tenant_admin."), 403
    if name in visible_instances():
        return None
    return "Instanz nicht gefunden.", 404


def identity_users():
    """The users this caller may see — identity does the filtering.

    The actor travels with the request because identity, not the portal,
    owns the boundary: a tenant_admin gets their tenant, a server_admin
    gets the node, anybody else gets their own record. Filtering here
    instead would put the same rule in two places, and the day the two
    disagree the more generous one wins.
    """
    name = caller_name()
    if not name:
        # No verified caller (a public surface): there is nobody to
        # scope to, and asking identity would only get a 400.
        return []
    # Cached for the duration of ONE request: several helpers on the
    # same page ask this question, and the answer cannot change halfway
    # through rendering.
    cached = g.get("identity_users")
    if cached is None:
        cached = INTERNAL.get(f"{IDENTITY}/internal/users",
                              params={"actor": name},
                              timeout=5).json().get("users", [])
        g.identity_users = cached
    return cached


def _parse_groups(raw):
    """Free-form group tags (RFC-0007) from a comma-separated form field."""
    return sorted({g.strip().lower() for g in raw.split(",") if g.strip()})


def _key_role_choices():
    """Roles offerable ON A KEY -- never server_admin (RFC-0027 D2).

    Identity refuses it regardless; leaving it out of the form is so
    that nobody is invited to try, the same reasoning as _role_choices
    and the node-wide roles.
    """
    return [r for r in _role_choices() if r != "server_admin"]


def _instance_choices():
    """Instances this caller may scope a key to -- their own tenant's."""
    return [{"key": key, "name": local_name(key, inst)}
            for key, inst in sorted(visible_instances().items())]


def _role_choices():
    """Which roles this caller may hand out.

    A tenant_admin never sees the node-wide roles in the list — not as
    a disabled checkbox either. Identity refuses them regardless (spec
    2.3 rule 1); leaving them out of the form is so that nobody is
    invited to try.
    """
    if "server_admin" in caller_roles():
        return ALL_ROLES
    return tuple(r for r in ALL_ROLES if r not in NODE_WIDE_ROLES)


def _tenant_choices():
    """The tenants a new user may be created into.

    Empty on a single-tenant node and for a tenant_admin: in both cases
    there is exactly one answer and no question to ask. Only a
    server_admin on a node with several tenants gets a choice, and
    identity checks the answer again.
    """
    role, _mine = caller_scope()
    if role != "server_admin" or not multi_tenant():
        return []
    return sorted(({"id": tid, "label": t.get("label", ""),
                    "name": t.get("name") or t.get("label", "")}
                   for tid, t in load_tenants().items()),
                  key=lambda t: t["label"])


def _new_user_form():
    return {"username": "", "display_name": "", "roles": ["user"],
            "groups": [], "tenant": "", "email": ""}


def _key_form(**over):
    form = {"principal": "", "roles": ["user"], "instance": "",
            "label": "", "days": 90}
    form.update(over)
    return form


def is_server_admin():
    return "server_admin" in caller_roles()


def broker_root():
    """The metrics root, as identity has it (its setting, not ours)."""
    try:
        r = INTERNAL.get(f"{IDENTITY}/internal/broker-info", timeout=5)
        return (r.json() or {}).get("root") or "oaap-node"
    except Exception:
        return "oaap-node"


def _broker_form(**over):
    form = {"name": "", "node": "", "label": "", "days": 365,
            "grants": [{"filter": "", "access": "read"} for _ in range(3)]}
    form.update(over)
    return form


def identity_keys():
    """The keys this caller may see -- identity decides, not the portal.

    Same shape as identity_users(): the portal says who is asking and
    is told the answer. A portal that filtered the list itself would be
    a second place where the tenant boundary lives.
    """
    try:
        r = INTERNAL.get(f"{IDENTITY}/internal/keys",
                         params={"actor": caller_name()}, timeout=5)
        return (r.json() or {}).get("keys", []) if r.status_code == 200 else []
    except Exception:
        return []


@app.get("/keys")
def keys_list():
    denied = require_user_admin()
    if denied:
        return denied
    role, mine = caller_scope()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    keys = identity_keys()
    for k in keys:
        k["expired"] = bool(k.get("expires")) and k["expires"] <= now
    keys.sort(key=lambda k: (k["revoked"] or k["expired"], k["principal"]))
    return page(KEYS_LIST_BODY, "Zugänge", "keys", keys=keys,
                root=broker_root() if any((k.get("kind") or "tenant")
                                          != "tenant" for k in keys) else "",
                scope_note=(tenant_name(mine) if role == "tenant_admin"
                            and multi_tenant() else ""),
                msg=request.args.get("msg"), error=request.args.get("err"))


# RFC-0120 stage 0 (D2): Zugaenge -> Integration. A tenant admin makes the
# integration clients of their own tenant (a job: the host keeps the record
# the twin trusts) and issues each one's key here, straight from identity --
# shown once, never written into a job's files.
TWIN_CLIENTS = "/apps-registry/twin-clients.json"
CLIENT_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$")

INTEGRATION_BODY = """
<div class="pagehead"><h1>Integration</h1></div>
<p class="muted">Programme außerhalb der Plattform -- ein Graph-Viewer, ein Modellierungswerkzeug,
ein Dashboard -- lesen und pflegen den Zwilling von <strong>{{ label }}</strong> über die Tür
<code>/twin/v1</code>. Jeder Client liest genau die Typen, die du ihm gibst. Schreiben darf er nur
in Typen, die du ihm zum Schreiben gibst, und nur in seine eigenen Gruppen -- was eine Person, eine
App oder die Plattform pflegt, überschreibt er nie. „Modelliert“ heißt: er darf eigene Typen dieses
Mandanten anlegen (RFC-0120). Die Beschreibung der Tür liefert <code>/twin/v1/openapi.json</code>.</p>
{% if job %}<div class="card {{ 'warn' if job.state == 'failed' else '' }}"><p>
{% if job.state == 'done' %}{{ job.message }}{% elif job.state == 'failed' %}Nicht ausgeführt: {{ job.message }}
{% else %}Der Auftrag läuft … <a href="?job={{ job.id }}">neu laden</a>{% endif %}</p></div>{% endif %}
<div class="card">
<h2>Clients</h2>
{% if clients %}
<table><tr><th>Client</th><th>liest</th><th>schreibt</th><th>Schlüssel</th><th></th></tr>
{% for c in clients %}<tr><td><code>client:{{ c.label }}</code></td><td>{{ c.reads|join(', ') or '–' }}</td>
<td>{{ c.writes|join(', ') or '–' }}{% if c.models %}<br><span class="muted">modelliert</span>{% endif %}{% if c.events %}<br><span class="muted">nur Ereignisse</span>{% endif %}</td>
<td>{% if c.client_keys %}{% for k in c.client_keys %}{{ k.id }} bis {{ k.expires[:10] }}<br>{% endfor %}{% else %}<span class="muted">keiner</span>{% endif %}</td>
<td><form method="post" action="/zugaenge/integration/{{ c.label }}/schluessel" style="display:inline">
<input name="days" value="90" size="3"> Tage <button class="btn">Schlüssel ausstellen</button></form>
<form method="post" action="/zugaenge/integration/{{ c.label }}/entfernen" style="display:inline"
onsubmit="return confirm('Client und alle seine Schlüssel entfernen?')"><button class="rowaction">Entfernen</button></form></td></tr>
{% endfor %}</table>
{% else %}<p class="muted">Noch kein Client.</p>{% endif %}
</div>
{% if hooks %}<div class="card">
<h2>Webhooks</h2>
<p class="muted">Ein Client meldet hier eine Adresse an; jede Änderung, die er lesen darf, geht
signiert dorthin. Nach zehn Fehlversuchen in Folge hält die Zustellung an, bis der Client sie
wieder aufnimmt.</p>
<table><tr><th>Client</th><th>Adresse</th><th>Zustand</th><th>zugestellt</th><th>zuletzt</th></tr>
{% for h in hooks %}<tr><td><code>{{ h.client }}</code></td><td><code>{{ h.url }}</code>
{% if h.types %}<br><span class="muted">{{ h.types|join(', ') }}</span>{% endif %}</td>
<td>{% if h.state == 'stopped' %}<strong>angehalten</strong> seit {{ h.stopped[:16]|replace('T', ' ') }}
{% elif h.state == 'retrying' %}<strong>Fehler</strong>, {{ h.failures }}. Versuch{% else %}läuft{% endif %}
{% if h.last_error %}<br><span class="muted">{{ h.last_error }}</span>{% endif %}</td>
<td>{{ h.delivered }}</td><td>{{ (h.last_ok or '–')[:16]|replace('T', ' ') }}</td></tr>
{% endfor %}</table></div>{% endif %}
{% if receivers %}<div class="card">
<h2>Eingehende Webhooks</h2>
<p class="muted">Ein System, das nur Webhooks kann, schickt seine Änderungen an einen Empfänger
eines Clients. Die Zuordnung macht daraus Schreibschritte mit den Rechten des Clients -- dieselbe
Schreibregel, alles oder nichts. Der Client legt Empfänger über <code>/twin/v1/receivers</code> an.</p>
<table><tr><th>Client</th><th>Empfänger</th><th>Zustand</th><th>empfangen</th><th>abgewiesen</th><th>zuletzt</th></tr>
{% for r in receivers %}<tr><td><code>{{ r.client }}</code></td><td><code>{{ r.url }}</code>
<br><span class="muted">Signatur {{ r.signature.scheme }}{% if r.signature.header %} ({{ r.signature.header }}){% endif %}</span></td>
<td>{% if r.state == 'failing' %}<strong>Fehler</strong>{% else %}bereit{% endif %}
{% if r.state == 'failing' and r.last_error %}<br><span class="muted">{{ r.last_error }}</span>{% endif %}</td>
<td>{{ r.received }} ({{ r.written }} Schritte)</td><td>{{ r.refused }}</td>
<td>{{ (r.last_ok_at or '–')[:16]|replace('T', ' ') }}</td></tr>
{% endfor %}</table></div>{% endif %}
<div class="card">
<h2>Neuer Client</h2>
<form method="post" action="/zugaenge/integration/neu">
<p><label>Name <input name="label" placeholder="graph-viewer" pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]" required></label>
<span class="muted">klein, Ziffern und Bindestriche</span></p>
<p><label>Liest die Typen <input name="reads" placeholder="FleetNode, FleetInstance" style="min-width:24rem"></label>
<br><span class="muted">Schlüssel der Typen, mit Komma getrennt; nur Typen, die in diesem Mandanten aktiv sind.</span></p>
<p><label>Schreibt die Typen <input name="writes" placeholder="leer = liest nur" style="min-width:24rem"></label>
<br><span class="muted">legt Objekte dieser Typen an und schreibt seine eigenen Gruppen darauf.</span></p>
<p><label><input type="checkbox" name="models" value="ja"> Modelliert</label>
<span class="muted">darf eigene Typen dieses Mandanten anlegen (Objekttypen heißen dann
<code>t.{{ label }}.&lt;Name&gt;</code>) und schreibt Objekte dieser Typen.</span></p>
<p><label><input type="checkbox" name="events" value="ja"> Nur Ereignisse</label>
<span class="muted">liest und schreibt nichts im Zwilling; bekommt freigegebene Ereignistypen
(<a href="/ereignisse">Ereignisse</a>) per Webhook und reicht über Empfänger eigene herein.
Dann bleiben die Felder oben leer.</span></p>
<p><button class="btn">Anlegen</button> <span class="muted">Danach stellst du hier den Schlüssel aus.</span></p>
</form></div>
"""


def _integration_scope():
    sc = _recipe_scope()
    return sc if sc else None


def _integration_clients(tid):
    doc = _read_json(TWIN_CLIENTS) or {}
    keys = [k for k in identity_keys() if str(k.get("principal", "")).startswith("client:")
            and not k.get("revoked")]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    for label, c in sorted((doc.get("clients") or {}).items()):
        if c.get("tenant") != tid:
            continue
        out.append({"label": label, "reads": c.get("reads") or [],
                    "writes": c.get("writes") or [], "models": c.get("models") is True,
                    "events": c.get("events") is True,
                    "client_keys": [k for k in keys if k["principal"] == "client:" + label
                             and str(k.get("expires") or "") > now]})
    return out


def _integration_job(rid):
    if not rid or not re.fullmatch(r"[0-9a-f]{32}", rid):
        return None
    st = management_api.job_status(management_api.SPOOL_DIR, rid)
    if st != "done":
        return {"id": rid, "state": st or "queued", "message": ""}
    res = management_api.read_json(os.path.join(management_api.SPOOL_DIR, "jobs", rid,
                                                "result.json")) or {}
    return {"id": rid, "state": "done" if res.get("ok") else "failed",
            "message": res.get("message", "")}


def _integration_twin(tid, what):
    """The webhooks (RFC-0120 stage 3) or receivers (D13) of this tenant's
    clients (twin '/internal/twin/<what>'), or [] when the twin does not
    answer."""
    try:
        r = TWIN_INTERNAL.get(f"{TWIN}/internal/twin/{what}", timeout=4, headers={
            "X-OAAP-Person-User": caller_name(), "X-OAAP-Person-Tenant": tid,
            "X-OAAP-Person-Roles": ",".join(caller_roles())})
        return (r.json() or {}).get(what) or [] if r.status_code == 200 else []
    except (requests.RequestException, ValueError):
        return []


def _integration_hooks(tid):
    return _integration_twin(tid, "webhooks")


@app.get("/zugaenge/integration")
def integration_page():
    sc = _integration_scope()
    if sc is None:
        return _recipe_denied()
    tid, label, _role = sc
    clients = _integration_clients(tid)
    known = {c["label"] for c in clients}
    return page(INTEGRATION_BODY, "Integration", "keys", label=label,
                clients=clients, hooks=_integration_hooks(tid),
                receivers=[r for r in _integration_twin(tid, "receivers")
                           if r.get("client") in known],
                job=_integration_job(request.args.get("job", "")))


@app.post("/zugaenge/integration/neu")
def integration_new():
    sc = _integration_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    name = (request.form.get("label") or "").strip().lower()[:40]
    reads = (request.form.get("reads") or "").replace(" ", "")[:600]
    writes = (request.form.get("writes") or "").replace(" ", "")[:600]
    jid = management_api.enqueue(tid, role, "twin-client-add",
                                 {"tenant": label, "label": name, "reads": reads,
                                  "writes": writes,
                                  "models": request.form.get("models") == "ja",
                                  "events": request.form.get("events") == "ja"},
                                 action="tenant-recipe")
    return redirect(f"/zugaenge/integration?job={jid}")


@app.post("/zugaenge/integration/<name>/entfernen")
def integration_remove(name):
    sc = _integration_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    if not CLIENT_LABEL_RE.match(name or ""):
        return "Unbekannter Client.", 404
    jid = management_api.enqueue(tid, role, "twin-client-remove",
                                 {"tenant": label, "label": name}, action="tenant-recipe")
    return redirect(f"/zugaenge/integration?job={jid}")


@app.post("/zugaenge/integration/<name>/schluessel")
def integration_key(name):
    sc = _integration_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, _role = sc
    if not any(c["label"] == name for c in _integration_clients(tid)):
        return "Diesen Client gibt es in diesem Mandanten nicht.", 404
    resp = INTERNAL.post(f"{IDENTITY}/internal/keys", json={
        "actor": caller_name(), "principal": "client:" + name, "roles": ["user"],
        "instance": "oaap.twin", "label": f"Integration {name} (RFC-0120)",
        "days": (request.form.get("days") or "90").strip()[:3]}, timeout=5)
    if resp.status_code == 201:
        body = resp.json()
        # The secret is rendered ONCE, straight from identity's response.
        return page(KEY_SHOWN_BODY, "Schlüssel ausgestellt", "keys",
                    k=body["key"], secret=body["secret"])
    return page(INTEGRATION_BODY, "Integration", "keys", label=label,
                clients=_integration_clients(tid),
                job={"id": "", "state": "failed",
                     "message": (resp.json() or {}).get("error", "Ausstellen fehlgeschlagen.")})


@app.get("/keys/new")
def keys_new():
    denied = require_user_admin()
    if denied:
        return denied
    # ?instance= lets an instance's own page ("Zugang" tab) link straight
    # here with its scope already chosen -- an unknown or invisible key
    # simply matches no <option> and the field falls back to "keine
    # Begrenzung", so nothing needs validating on the way in; identity
    # decides for real at creation time regardless.
    kind = request.args.get("kind", "")
    if kind in ("node", "operator") and is_server_admin():
        return page(KEY_BROKER_NEW_BODY, "Schlüssel ausstellen", "keys",
                    kind=kind, root=broker_root(), form=_broker_form(),
                    error=None)
    return page(KEY_NEW_BODY, "Schlüssel ausstellen", "keys",
                principals=identity_users(), all_roles=_key_role_choices(),
                instances=_instance_choices(), is_server_admin=is_server_admin(),
                form=_key_form(instance=request.args.get("instance", "")),
                msg=request.args.get("msg"), error=None)


@app.post("/keys/create")
def keys_create():
    denied = require_user_admin()
    if denied:
        return denied
    form = _key_form(
        principal=request.form.get("principal", "").strip(),
        roles=request.form.getlist("roles"),
        instance=request.form.get("instance", "").strip(),
        label=request.form.get("label", "").strip(),
        days=request.form.get("days", "90"))
    resp = INTERNAL.post(f"{IDENTITY}/internal/keys",
                         json={**form, "actor": caller_name()}, timeout=5)
    if resp.status_code == 201:
        body = resp.json()
        # The secret is rendered ONCE, straight from this response, and
        # never put in a URL: a redirect would leave it in the browser
        # history, the access log and anything the operator pastes.
        return page(KEY_SHOWN_BODY, "Schlüssel ausgestellt", "keys",
                    k=body["key"], secret=body["secret"])
    return page(KEY_NEW_BODY, "Schlüssel ausstellen", "keys",
                status=resp.status_code, principals=identity_users(),
                all_roles=_key_role_choices(), instances=_instance_choices(),
                form=form, msg=None,
                error=(resp.json() or {}).get("error",
                                              "Ausstellen fehlgeschlagen."))


@app.post("/keys/create-broker")
def keys_create_broker():
    """A node key or an operator key (RFC-0054 stage 4). Identity decides
    and says why; this route only carries the form there and back."""
    denied = require_user_admin()
    if denied:
        return denied
    if not is_server_admin():
        return ("Zugriff verweigert: Knoten- und Betreiberschlüssel stellt "
                "nur ein server_admin aus."), 403
    kind = request.form.get("kind", "")
    if kind not in ("node", "operator"):
        return "Unbekannte Art.", 400
    rows = [{"filter": f.strip(), "access": a}
            for f, a in zip(request.form.getlist("filter"),
                            request.form.getlist("access"))]
    form = _broker_form(name=request.form.get("name", "").strip(),
                        node=request.form.get("node", "").strip(),
                        label=request.form.get("label", "").strip(),
                        days=request.form.get("days", "365"))
    filled = [g for g in rows if g["filter"]]
    if request.form.get("more"):
        form["grants"] = rows + [{"filter": "", "access": "read"}]
        return page(KEY_BROKER_NEW_BODY, "Schlüssel ausstellen", "keys",
                    kind=kind, root=broker_root(), form=form, error=None)
    form["grants"] = filled + [{"filter": "", "access": "read"}] * max(
        0, 3 - len(filled))
    resp = INTERNAL.post(f"{IDENTITY}/internal/keys/broker",
                         json={"kind": kind, "name": form["name"],
                               "node": form["node"], "label": form["label"],
                               "days": form["days"], "grants": filled,
                               "actor": caller_name()}, timeout=5)
    if resp.status_code == 201:
        body = resp.json()
        # Once, from this response, never in a URL (as for every key).
        return page(KEY_SHOWN_BODY, "Schlüssel ausgestellt", "keys",
                    k=body["key"], secret=body["secret"],
                    root=body.get("root", ""))
    return page(KEY_BROKER_NEW_BODY, "Schlüssel ausstellen", "keys",
                status=resp.status_code, kind=kind, root=broker_root(),
                form=form,
                error=(resp.json() or {}).get("error",
                                              "Ausstellen fehlgeschlagen."))


def _find_key(kid):
    """One key from the list identity says this caller may see.

    Deliberately filtered through the SAME call as the list: a lookup
    that read every key and then checked would be a second place where
    the boundary lives, and the second place is the one that rots.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for k in identity_keys():
        if k["id"] == kid:
            k["expired"] = bool(k.get("expires")) and k["expires"] <= now
            return k
    return None


@app.get("/keys/<kid>")
def keys_detail(kid):
    denied = require_user_admin()
    if denied:
        return denied
    k = _find_key(kid)
    if k is None:
        return redirect("/keys?err=" + quote(
            "Diesen Schlüssel gibt es hier nicht."), code=303)
    return page(KEY_DETAIL_BODY, "Schlüssel " + kid, "keys", k=k,
                root=broker_root() if (k.get("kind") or "tenant") != "tenant"
                else "", error=request.args.get("err"))


@app.post("/keys/<kid>/revoke")
def keys_revoke(kid):
    denied = require_user_admin()
    if denied:
        return denied
    # The same guard the instance page uses for its irreversible
    # actions (design guidelines 6.2.2): the operator types the thing's
    # own identifier. Checked here and not only in the browser, because
    # a required attribute is a courtesy, not a control.
    if request.form.get("confirm", "").strip() != kid:
        return redirect(f"/keys/{kid}?err=" + quote(
            "Die eingetippte Kennung stimmt nicht — es wurde nichts "
            "entzogen."), code=303)
    resp = INTERNAL.post(f"{IDENTITY}/internal/keys/{kid}/revoke",
                         json={"actor": caller_name()}, timeout=5)
    if resp.status_code == 200:
        return redirect("/keys?msg=" + quote(
            f"Schlüssel {kid} ist entzogen. Jede Anfrage damit scheitert ab "
            "sofort."), code=303)
    return redirect("/keys?err=" + quote(
        (resp.json() or {}).get("error", "Entziehen fehlgeschlagen.")),
        code=303)


def _terminal_form(**over):
    form = {"label": "", "principal": "", "new_principal": "",
            "roles": ["user"], "groups": "", "instance": "", "days": 365}
    form.update(over)
    return form


def _machine_principals():
    return [u for u in identity_users() if u.get("kind") == "machine"]


@app.get("/terminal/new")
def terminal_new():
    denied = require_user_admin()
    if denied:
        return denied
    return page(TERMINAL_NEW_BODY, "Terminal einrichten", "keys",
                machines=_machine_principals(), all_roles=_key_role_choices(),
                instances=_instance_choices(), form=_terminal_form(),
                error=None)


@app.post("/terminal/create")
def terminal_create():
    """Create (or reuse) the principal, issue this device its own key,
    and hand it to the browser (RFC-0028 4.2).

    The key never travels in a URL and is never displayed: it goes into
    a hidden field on a page rendered once, for the administrator
    standing at this machine, and from there straight into identity.
    """
    denied = require_user_admin()
    if denied:
        return denied
    form = _terminal_form(
        label=request.form.get("label", "").strip(),
        principal=request.form.get("principal", "").strip(),
        new_principal=request.form.get("new_principal", "").strip().lower(),
        roles=request.form.getlist("roles") or ["user"],
        groups=request.form.get("groups", ""),
        instance=request.form.get("instance", "").strip(),
        days=request.form.get("days", "365"))

    def again(err):
        return page(TERMINAL_NEW_BODY, "Terminal einrichten", "keys",
                    status=400, machines=_machine_principals(),
                    all_roles=_key_role_choices(),
                    instances=_instance_choices(), form=form, error=err)

    if not form["label"]:
        return again("Sag bitte, wo das Gerät steht — daran erkennst Du es "
                     "später in der Liste.")
    principal = form["principal"]
    if not principal:
        if not form["new_principal"]:
            return again("Wähle einen vorhandenen Prinzipal oder gib dem "
                         "neuen einen Namen.")
        r = INTERNAL.post(f"{IDENTITY}/internal/users", json={
            "username": form["new_principal"], "display_name": form["label"],
            "kind": "machine", "roles": form["roles"],
            "groups": _parse_groups(form["groups"]),
            "actor": caller_name()}, timeout=5)
        if r.status_code != 201:
            return again((r.json() or {}).get(
                "error", "Der Prinzipal ließ sich nicht anlegen."))
        principal = form["new_principal"]
        roles = form["roles"]
    else:
        # A shared principal keeps the roles it has. Taking them from
        # this form would let the second terminal quietly widen or
        # narrow what the first one may do -- the page says roles apply
        # only when creating, and the code has to mean it.
        chosen = next((u for u in _machine_principals()
                       if u["username"] == principal), None)
        if chosen is None:
            return again("Diesen Prinzipal gibt es hier nicht.")
        roles = chosen["roles"]
    resp = INTERNAL.post(f"{IDENTITY}/internal/keys", json={
        "principal": principal, "roles": roles,
        "instance": form["instance"], "label": form["label"],
        "days": form["days"], "terminal": True,
        "actor": caller_name()}, timeout=5)
    if resp.status_code != 201:
        return again((resp.json() or {}).get(
            "error", "Der Schlüssel ließ sich nicht ausstellen."))
    body = resp.json()
    return page(TERMINAL_HANDOFF_BODY, "Terminal einrichten", "keys",
                k=body["key"], secret=body["secret"])


@app.get("/users")
def users_list():
    denied = require_user_admin()
    if denied:
        return denied
    role, mine = caller_scope()
    users = identity_users()
    labels = {t: tenant_label(t) for t in load_tenants()}
    default = default_tenant_id()
    show_tenant = multi_tenant() and role == "server_admin"
    # I-55: filters in the link, so a filtered view can be shared. The
    # list is already what this caller may see; the filter only narrows.
    f = user_filter.normalise(request.args,
                              tenants=set(labels.values()) if show_tenant
                              else ())
    if not show_tenant:
        f["tenant"] = ""
    total = len(users)
    rows = [u for u in users if user_filter.matches(
        u, f, tenant_of=lambda u: labels.get(u.get("tenant") or default, ""))]
    shown, pg, pages = user_filter.page_of(rows, request.args.get("page", 1))
    return page(USERS_LIST_BODY, "Benutzer", "users", users=shown,
                total=total, matched=len(rows), f=f, filtered=any(f.values()),
                pg=pg, pages=pages,
                query={k: v for k, v in f.items() if v},
                opt_state=user_filter.STATES, opt_kind=user_filter.KINDS,
                opt_role=sorted({r for u in users for r in u.get("roles") or []}),
                opt_tenant=sorted({labels.get(u.get("tenant") or default, "")
                                   for u in users} - {""}),
                # Named only where there is more than one to name.
                show_tenant=show_tenant,
                labels=labels,
                default_tenant=default,
                scope_note=(tenant_name(mine) if role == "tenant_admin"
                            and multi_tenant() else ""),
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.get("/users/new")
def users_new():
    denied = require_user_admin()
    if denied:
        return denied
    kind = "machine" if request.args.get("kind") == "machine" else "human"
    return page(USER_NEW_BODY,
                "Maschine anlegen" if kind == "machine" else "Benutzer anlegen",
                "users",
                all_roles=(_key_role_choices() if kind == "machine"
                           else _role_choices()),
                tenants=_tenant_choices(), error=None,
                form=dict(_new_user_form(), kind=kind))


@app.post("/users/create")
def users_create():
    denied = require_user_admin()
    if denied:
        return denied
    form = {
        "username": request.form.get("username", "").strip(),
        "display_name": request.form.get("display_name", ""),
        "email": request.form.get("email", "").strip(),
        "roles": request.form.getlist("roles"),
        "groups": _parse_groups(request.form.get("groups", "")),
        "tenant": request.form.get("tenant", ""),
        "kind": ("machine" if request.form.get("kind") == "machine"
                 else "human"),
    }
    # The tenant travels as a WISH. Identity decides: a server_admin may
    # name one, anybody else is put in their own whatever this form
    # says. The rule lives there, once, where the actor's own record is.
    resp = INTERNAL.post(f"{IDENTITY}/internal/users", json={
        **form, "actor": caller_name(),
        "password": request.form.get("password", ""),
    }, timeout=5)
    if resp.status_code == 201:
        if form["kind"] == "machine":
            return redirect("/keys/new?msg=" + quote(
                "Maschine " + form["username"] + " ist angelegt. Sie braucht "
                "jetzt einen Schlüssel."), code=303)
        created = quote("Benutzer " + form["username"] + " wurde angelegt.")
        return redirect(f"/users?msg={created}", code=303)
    # Validation error: stay on the page, keep the inputs (guidelines 6.2)
    return page(USER_NEW_BODY,
                "Maschine anlegen" if form["kind"] == "machine"
                else "Benutzer anlegen",
                "users", status=resp.status_code,
                all_roles=(_key_role_choices() if form["kind"] == "machine"
                           else _role_choices()),
                tenants=_tenant_choices(), form=form,
                error=resp.json().get("error", "Anlegen fehlgeschlagen."))


@app.get("/users/<username>")
def users_detail(username):
    denied = require_user_admin()
    if denied:
        return denied
    # identity_users() is already scoped to what this caller may see, so
    # a user of another tenant is simply not in the list — the same
    # answer as one who does not exist, deliberately.
    u = next((x for x in identity_users() if x["username"] == username), None)
    if not u:
        return redirect(f"/users?err={quote('Benutzer nicht gefunden.')}", code=303)
    return page(USER_EDIT_BODY, f"Benutzer {username}", "users", u=u,
                all_roles=_role_choices(),
                tenant_of=(tenant_name(resolve_tenant(u.get("tenant")))
                           if multi_tenant() else ""),
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.post("/users/<username>/update")
def users_update(username):
    denied = require_user_admin()
    if denied:
        return denied
    email = request.form.get("email", "").strip()
    asserted = request.form.get("email_verified") == "on"
    resp = INTERNAL.put(f"{IDENTITY}/internal/users/{username}", json={
        "display_name": request.form.get("display_name", ""),
        "email": email,
        "email_verified": asserted,
        "roles": request.form.getlist("roles"),
        "groups": _parse_groups(request.form.get("groups", "")),
        "active": request.form.get("active") == "on",
        # RFC-0046 §6.3. Always sent: this form shows the stored values,
        # and an empty field is the administrator saying "no date".
        "deactivate_at": request.form.get("deactivate_at", "").strip(),
        "delete_at": request.form.get("delete_at", "").strip(),
        "schedule_reason": request.form.get("schedule_reason", "").strip(),
        "actor": caller_name(),
    }, timeout=5)
    if resp.status_code == 200:
        # Identity refuses to carry an assertion across a CHANGED
        # address (RFC-0040 §3.2). Say so here rather than let the
        # administrator leave the page believing the tick took: a
        # silently dropped "this address is proven" is exactly the kind
        # of quiet no this platform keeps getting caught by.
        done = next((x for x in identity_users()
                     if x["username"] == username), None)
        msg = "Gespeichert."
        if asserted and done is not None and not done.get("email_verified"):
            msg = ("Gespeichert. Das Häkchen „geprüft“ wurde NICHT "
                   "übernommen, weil sich die Adresse geändert hat — "
                   "setz es jetzt noch einmal.")
        return redirect(f"/users/{username}?msg={quote(msg)}", code=303)
    return redirect(f"/users/{username}?err={quote(resp.json().get('error', 'Speichern fehlgeschlagen.'))}", code=303)


@app.post("/users/<username>/password")
def users_password(username):
    denied = require_user_admin()
    if denied:
        return denied
    resp = INTERNAL.post(f"{IDENTITY}/internal/users/{username}/password", json={
        "password": request.form.get("password", ""),
        "actor": caller_name(),
    }, timeout=5)
    if resp.status_code == 200:
        return redirect(f"/users/{username}?msg={quote('Passwort wurde gesetzt.')}", code=303)
    return redirect(f"/users/{username}?err={quote(resp.json().get('error', 'Passwort setzen fehlgeschlagen.'))}", code=303)


@app.post("/users/<username>/delete")
def users_delete(username):
    denied = require_user_admin()
    if denied:
        return denied
    # Typing the name is the confirmation (RFC-0046 §10: everything that
    # deletes says what it deletes and asks). Checked here, where the
    # form is; identity has no notion of a confirmation and should not.
    if request.form.get("confirm", "").strip() != username:
        return redirect(f"/users/{username}?err=" + quote(
            "Zur Bestätigung den Benutzernamen genau eintippen — nichts "
            "wurde gelöscht."), code=303)
    resp = INTERNAL.delete(f"{IDENTITY}/internal/users/{username}", json={
        "actor": caller_name()}, timeout=5)
    if resp.status_code == 200:
        return redirect("/users?msg=" + quote(
            f"Benutzer {username} wurde gelöscht."), code=303)
    return redirect(f"/users/{username}?err=" + quote(
        resp.json().get("error", "Löschen fehlgeschlagen.")), code=303)


# --- the tenant page (oaap.core.tenant 2.1/1.7) ----------------------------
# Two readings of one page: a tenant_admin sees their own tenant and its
# log; a server_admin sees every tenant and every entry. Nobody sees a
# tenant they are not in — not its name, not its size, not that it
# exists.

@app.get("/tenant")
def tenant_page():
    denied = require_user_admin()
    if denied:
        return denied
    role, mine = caller_scope()
    if not multi_tenant():
        # The invisibility rule (spec: on a node with one tenant nothing
        # about tenants may be visible) and "create the second one in the
        # portal" pull against each other -- the page that would carry
        # the button does not exist until the button has been pressed.
        #
        # Resolved by keeping the rule where it protects somebody and
        # dropping it where it protects nobody: the MENU entry stays
        # hidden (nav asks show_tenant, which is still false), so Bernd's
        # workshop and a home lab never meet the word. A server_admin who
        # types this address is the operator, deciding to have a second
        # tenant; the concept is not news to them. Everyone else, here as
        # before: there is nothing to see.
        if role != "server_admin":
            return redirect("/", code=303)
    tenants = load_tenants()
    users = identity_users()
    instances = load_instances()

    def counts(tid):
        return (sum(1 for u in users
                    if (resolve_tenant(u.get("tenant")) or "") == tid),
                sum(1 for i in instances.values()
                    if (resolve_tenant(i.get("tenant")) or "") == tid))

    if role == "server_admin":
        rows = []
        for tid, t in sorted(tenants.items(), key=lambda kv: kv[1].get("label", "")):
            n_users, n_inst = counts(tid)
            rows.append({"label": t.get("label", "?"),
                         "idp": _idp_view(t),
                         "name": t.get("name") or "—",
                         "created": t.get("created", "?"),
                         # The node's own tenant has no place of its own
                         # -- its address IS the apex -- so it has no
                         # face to change (RFC-0042 T1/T3).
                         "is_default": tid == default_tenant_id(),
                         "users": n_users, "instances": n_inst})
        return page(TENANT_BODY, "Mandanten", "tenant", tenants=rows, me=None,
                    is_server_admin=True, host=external_host(),
                    entries=read_audit(),
                    msg=request.args.get("msg"),
                    msg_ok=request.args.get("err") is None)
    t = tenants.get(mine) or {}
    n_users, n_inst = counts(mine)
    me = {"label": t.get("label", "?"), "name": t.get("name") or t.get("label", "?"),
          "created": t.get("created", "?"), "users": n_users,
          "instances": n_inst, "idp": _idp_view(t),
          "rights_url": _rights_app_url(mine)}
    # The tenant is taken from the caller's own record, so the log they
    # get is theirs by construction — there is no parameter to tamper
    # with and therefore no other tenant's log to ask for.
    return page(TENANT_BODY, "Mandant", "tenant", tenants=[], me=me,
                is_server_admin=False, host=external_host(),
                entries=read_audit(mine),
                msg=request.args.get("msg"),
                msg_ok=request.args.get("err") is None)


RIGHTS_APP_ID = "rollen-rechte"


def _rights_app_url(tid):
    """Where a tenant's "Rollen & Rechte" app lives, or '' if it has none.

    RFC-0045 A7: the portal only LINKS to the administration app; it
    shows no rights of its own. The link is no permission -- the app asks
    identity, which checks the person on every call."""
    host = request.host.split(":")[0]
    ext = external_host()
    on_lan = not ext or _looks_like_lan(host)
    for name, inst in sorted(load_instances().items()):
        if (inst.get("app_id") == RIGHTS_APP_ID
                and (resolve_tenant(inst.get("tenant")) or "") == (tid or "")):
            return _tile_url(name, inst, host, ext, on_lan)
    return ""


def _idp_view(t):
    """A tenant's way in, in words, for a page that may not change it.

    RFC-0041 3 says a tenant_admin SEES `first_login`, self-registration
    and 2FA and cannot move them. Seeing is not a courtesy here: it is
    what makes "only the operator changes this" honest rather than
    merely quiet. The client secret is not in this view and cannot be
    -- the portal does not even mount the file it lives in.
    """
    provider = idp.provider_of(t)
    policy = idp.policy_of(t)
    words = {
        "eingang": "eine Identität und keine Rechte, sichtbar im Eingang",
        "role": f"die Rolle {policy['default_role']}",
        "groups": (f"die Rolle {policy['default_role']} und die "
                   "zugeordneten Sichtbarkeitsgruppen"),
    }
    return {
        "issuer": provider.get("issuer", ""),
        "label": provider.get("label") or "den eigenen Anmeldedienst",
        "where": (provider.get("issuer", "").split("//")[-1].split("/")[0]
                  or "lokal"),
        "first_login": policy["first_login"],
        "first_login_text": words.get(policy["first_login"], "nichts"),
        # Both halves of K7's switches, and deliberately not merged into
        # one number. What the record says is what somebody wrote down;
        # what the space says is what happens at the registration page.
        # A tenant_admin who may not MOVE these has all the more right
        # to see which of the two they are reading (step 6).
        "self_registration": idp.self_registration_open(policy),
        "self_registration_recorded": policy["self_registration"],
        "second_factor": policy["second_factor"],
        "realm_read": (policy["realm"] or {}).get("read", "")[:16],
        "realm_space": (policy["realm"] or {}).get("space", ""),
        "drift": idp.drift_lines(policy),
        # RFC-0091 §3: the other doors -- None when never read, which
        # the page says instead of showing an empty list as "none".
        "brokers": idp.brokers_judged(policy),
        # oaap.core.tenant 2.8.1: [(realm group, role)], synced at every
        # provider login. Shown to the tenant, moved by the operator.
        "role_map": sorted(policy["role_map"].items()),
        # RFC-0056: the way to the people of this tenant's own realm.
        "console_url": idp.realm_console_url(provider),
    }


TENANT_WAIT_SECONDS = 20   # a small JSON file plus one DNS lookup

# --- Sicherung je Mandant (RFC-0081 Stufe 2, oaap.data.backup 2.7) ------------

BACKUP_EXCLUSIONS_FILE = "/apps-registry/backup-exclusions.json"
BACKUP_TENANTS_DIR = "/apps-registry/backup-tenants"
TENANT_BACKUP_WAIT = 30
TENANT_BACKUP_WORDS = {
    "node": "im Knoten-Backup",
    "own": "eigenes Archiv",
    "none": "keine Sicherung",
}


def _tenant_backup_facts(tid):
    """The same three answers the host gives (tenant_backup_class), read
    from the files the portal mounts. The host judges every change again."""
    t = load_tenants().get(tid) or {}
    b = t.get("backup") or {}
    ex = (_read_json(BACKUP_EXCLUSIONS_FILE) or {}).get(tid)
    cls = ("none" if ex and ex.get("class", "none") == "none"
           else "own" if b.get("class") == "own" else "node")
    last = _read_json(os.path.join(BACKUP_TENANTS_DIR, tid + ".json")) or {}
    node_last = _read_json(BACKUP_LAST) or {}
    return {"label": t.get("label", ""), "class": cls, "word": TENANT_BACKUP_WORDS[cls],
            "reason": (ex or {}).get("reason", ""), "at": b.get("at", "02:30"),
            "keep": b.get("keep", 2), "keep_max": b.get("keep_max", 3),
            "last": {"state": last.get("state", ""),
                     "when": _when(last.get("finished") or last.get("started")),
                     "size": _bytes_h(last.get("bytes")) if last.get("bytes") else "",
                     "message": last.get("message", "")} if last else None,
            "node_last": {"ok": node_last.get("state", "ok") == "ok",
                          "when": _when(node_last.get("finished"))} if node_last else None,
            "node_cls": _backup_class()}


TENANT_BACKUP_BODY = """
<div class="pagehead"><h1>Sicherung: {{ f.label }}</h1></div>
{% if msg %}<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0">{{ msg }}</p></div>{% endif %}
<div class="card">
  <h2>Wie dieser Mandant gesichert wird</h2>
  <p><span class="dot {{ 'err' if f.class == 'none' else 'ok' }}"></span><strong>{{ f.word }}</strong>
  {% if f.class == 'none' and f.reason %}<span class="muted">— Grund: {{ f.reason }}</span>{% endif %}</p>
  {% if f.class == 'node' %}
  <p class="muted">Seine Daten liegen im nächtlichen Archiv des ganzen Knotens{% if f.node_cls.word %}
     ({{ f.node_cls.word }}){% endif %}.{% if f.node_last %} Zuletzt {{ f.node_last.when }}{% if not f.node_last.ok %},
     <span class="err">fehlgeschlagen</span>{% endif %}.{% endif %}</p>
  {% elif f.class == 'own' %}
  <p class="muted">Ein eigenes Archiv, täglich <strong>{{ f.at }}</strong>; die {{ f.keep }} neuesten bleiben
     auf diesem Knoten. Beim Kopieren stehen nur die Apps dieses Mandanten still. Das Archiv sichert, dass
     die Daten existieren — es lässt sich auf einen leeren Knoten übernehmen (<code>oaap tenant adopt</code>),
     nicht in einen laufenden zurückspielen.</p>
  {% if f.last %}<p>Letzter Lauf: {% if f.last.state == 'ok' %}<span class="dot ok"></span>{{ f.last.when }}{% if f.last.size %},
     {{ f.last.size }}{% endif %}{% elif f.last.state == 'running' %}<span class="dot warn"></span>läuft seit {{ f.last.when }}{% else %}<span
     class="dot err"></span><span class="err">fehlgeschlagen</span> {{ f.last.when }} <span class="muted">— {{ f.last.message }}</span>{% endif %}</p>
  {% else %}<p class="muted">Noch kein Lauf.</p>{% endif %}
  {% else %}
  <p class="muted">Der Betreiber sichert die Daten dieses Mandanten nicht. Das steht auch im Protokoll des
     Mandanten.</p>
  {% endif %}
</div>
{% if f.class == 'own' %}
<div class="card">
  <h2>Uhrzeit und Anzahl</h2>
  <form method="post" action="/tenant/backup{{ q }}">
    <input type="hidden" name="op" value="schedule">
    <p><label>Uhrzeit (24 h) <input name="at" value="{{ f.at }}" pattern="[0-2][0-9]:[0-5][0-9]" style="max-width:8rem"></label>
       <label>Archive, die liegen bleiben <input type="number" name="keep" value="{{ f.keep }}" min="1"
         max="{{ f.keep_max }}" style="max-width:6rem"></label></p>
    <p class="muted">Zu dieser Uhrzeit stehen die Apps dieses Mandanten kurz still. Höchstens
       {{ f.keep_max }} Archive (vom Betreiber festgelegt).</p>
    <button class="btn">Speichern</button>
  </form>
</div>
{% endif %}
{% if is_server_admin %}
<div class="card">
  <h2>Art der Sicherung ändern</h2>
  <form method="post" action="/tenant/backup{{ q }}">
    <input type="hidden" name="op" value="class">
    <p>{% for k, w in words.items() %}<label class="seatopt"><input type="radio" name="class" value="{{ k }}"{% if k == f.class %}
       checked{% endif %}> {{ w }}</label> {% endfor %}</p>
    <p><label>Grund (nötig für „keine Sicherung“; steht im Protokoll des Mandanten)
       <input name="reason" maxlength="300" value="{{ f.reason }}"></label></p>
    <p><label>Höchstzahl Archive, die der Mandant wählen darf
       <input type="number" name="keep_max" value="{{ f.keep_max }}" min="1" max="30" style="max-width:6rem"></label></p>
    <p class="muted">„Eigenes Archiv“ nimmt den Mandanten aus dem Knotenarchiv; sein Archiv läuft zu
       eigener Uhrzeit und hält nur seine Apps an. Nie laufen zwei Sicherungen zugleich.</p>
    <button class="btn">Speichern</button>
  </form>
</div>
{% endif %}
<p><a href="/tenant">Zurück zu {{ "den Mandanten" if is_server_admin else "Mandant" }}</a></p>
"""


def _tenant_backup_target():
    role, mine = caller_scope()
    want = (request.values.get("tenant") or "").strip().lower()
    if role == "server_admin":
        tid = tenant_id_by_label(want) if want else ""
    else:
        tid = mine if not want or tenant_id_by_label(want) == mine else ""
    if not tid or tid not in load_tenants():
        return None, role
    return tid, role


@app.get("/tenant/backup")
def tenant_backup_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, role = _tenant_backup_target()
    if not tid:
        return redirect("/tenant?err=1&msg=" + quote("Welcher Mandant? Die Sicherung gibt es je "
                                                     "Mandant (Mandanten → Sicherung)."), code=303)
    f = _tenant_backup_facts(tid)
    q = f"?tenant={quote(f['label'])}" if role == "server_admin" else ""
    return page(TENANT_BACKUP_BODY, "Sicherung", "tenant", f=f, q=q,
                is_server_admin=role == "server_admin", words=TENANT_BACKUP_WORDS,
                msg=request.args.get("msg"), msg_ok=request.args.get("err") is None)


@app.post("/tenant/backup")
def tenant_backup_post():
    """One request through the spool (action backup-tenant); the host
    judges role, tenant and the ceiling again from the actor's record."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, role = _tenant_backup_target()
    if not tid:
        return redirect("/tenant", code=303)
    label = (load_tenants().get(tid) or {}).get("label", "")
    back = "/tenant/backup" + (f"?tenant={quote(label)}&" if role == "server_admin" else "?")
    args = {}
    if role == "server_admin":
        args["tenant"] = tid
    if request.form.get("op") == "class" and role == "server_admin":
        args.update({"class": (request.form.get("class") or "")[:8],
                     "reason": (request.form.get("reason") or "").strip()[:300],
                     "keep_max": (request.form.get("keep_max") or "").strip()[:3]})
    else:
        args.update({"at": (request.form.get("at") or "").strip()[:5],
                     "keep": (request.form.get("keep") or "").strip()[:3]})
    res = _queue_with_id(_uuid.uuid4().hex, "", {"action": "backup-tenant", "args": args},
                         TENANT_BACKUP_WAIT)
    if res is None:
        return redirect(back + "err=1&msg=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    return redirect(back + ("" if res.get("ok") else "err=1&") + "msg="
                    + quote(str(res.get("message") or "")[:600]), code=303)
TENANT_DOMAIN_BODY = """
<div class="pagehead"><h1>Domain: {{ label }}</h1></div>
{% if msg %}<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0;white-space:pre-line">{{ msg }}</p></div>{% endif %}
<div class="card">
  <h2>Eigene Domain des Mandanten</h2>
  {% if dom %}
  <p><span class="dot {{ 'ok' if dom.state == 'active' else 'warn' }}"></span><strong>{{ dom.name }}</strong> · {{ dom.word }}
     {% if dom.checked %}<span class="muted">(geprüft {{ dom.checked }} UTC)</span>{% endif %}</p>
  {% if dom.said %}<p class="muted">{{ dom.said }}</p>{% endif %}
  <form method="post" action="/tenant/domain?tenant={{ label }}" style="display:inline">
    <input type="hidden" name="op" value="domain">
    <button class="btn" name="what" value="check">DNS prüfen</button>
    {% if dom.state != 'off' %}<button class="btn" name="what" value="off">Abschalten</button>{% endif %}
    <button class="btn" name="what" value="remove" onclick="return confirm('Domain entfernen? Die Namen darunter antworten danach nicht mehr.')">Entfernen</button>
  </form>
  {% else %}<p class="muted">Dieser Mandant hat keine eigene Domain. Er antwortet unter
     <code>{{ label }}.{{ host }}</code> und seine Apps unter <code>&lt;app&gt;.{{ label }}.{{ host }}</code>.</p>{% endif %}
  <form method="post" action="/tenant/domain?tenant={{ label }}">
    <input type="hidden" name="op" value="domain">
    <p><label>{{ 'Andere Domain zuordnen' if dom else 'Domain zuordnen' }}
       <input name="what" placeholder="z. B. bec.beispiel.de" maxlength="200" required
              pattern="[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"></label></p>
    <p class="muted">Vorher im DNS: <code>&lt;domain&gt;</code> und <code>*.&lt;domain&gt;</code> auf dieselbe Adresse
       wie <code>{{ host }}</code>. Die Domain gilt erst, wenn das stimmt; bis dahin wartet sie und der Knoten
       prüft sie jeden Morgen. Die Namen unter <code>{{ host }}</code> antworten weiter.</p>
    <button class="btn">Zuordnen und prüfen</button>
  </form>
</div>
{% if dom %}
<div class="card">
  <h2>Apps unter der Domain</h2>
  <p class="muted">Eine verborgene App antwortet nur unter dem Namen des Knotens, unter der Domain gar nicht.</p>
  <table>
    <tr><th>App</th><th>unter der Domain</th><th>unter dem Knoten</th><th></th></tr>
    {% for r in insts %}<tr>
      <td>{{ r.name }}</td>
      <td>{% if r.hidden %}<span class="muted">verborgen</span>{% else %}<code>{{ r.local }}.{{ dom.name }}</code>{% endif %}</td>
      <td><code>{{ r.local }}.{{ label }}.{{ host }}</code></td>
      <td><form method="post" action="/tenant/domain?tenant={{ label }}" style="display:inline">
        <input type="hidden" name="op" value="instance"><input type="hidden" name="key" value="{{ r.key }}">
        <input type="hidden" name="hidden" value="{{ '0' if r.hidden else '1' }}">
        <button class="rowaction">{{ 'Unter der Domain zeigen' if r.hidden else 'Unter der Domain verbergen' }}</button></form></td>
    </tr>{% endfor %}
  </table>
</div>
{% endif %}
<p><a href="/tenant">Zurück zu den Mandanten</a></p>
"""
TENANT_DOMAIN_WAIT = 30    # DNS lookups plus a gateway reload


def _tenant_domain_target():
    """(tid, label) for a server_admin naming a tenant other than the default, else (None, "")."""
    role, _mine = caller_scope()
    want = (request.values.get("tenant") or "").strip().lower()
    tid = tenant_id_by_label(want) if want else None
    if role != "server_admin" or not tid or tid == default_tenant_id() or tid not in load_tenants():
        return None, ""
    return tid, want


@app.get("/tenant/domain")
def tenant_domain_page():
    """RFC-0115 §15 (Jörg 2026-11-21): bind a tenant's own domain and hide single
    instances under it -- the server_admin's, in the tenant settings. The host
    judges every request again (the spool is data, not trust)."""
    denied = require_user_admin()
    if denied:
        return denied
    tid, label = _tenant_domain_target()
    if not tid:
        return redirect("/tenant?err=1&msg=" + quote(
            "Eine eigene Domain ordnet der Server-Admin einem Mandanten zu (Mandanten → Domain)."), code=303)
    insts = [{"key": k, "name": i.get("app_name") or i.get("name") or k, "local": i.get("name") or k,
              "hidden": bool(i.get("domain_hidden"))}
             for k, i in sorted(load_instances().items())
             if (resolve_tenant(i.get("tenant")) or "") == tid]
    return page(TENANT_DOMAIN_BODY, "Domain", "tenant", label=label, host=external_host(),
                dom=_tenant_domain_facts(tid), insts=insts,
                msg=request.args.get("msg"), msg_ok=request.args.get("err") is None)


@app.post("/tenant/domain")
def tenant_domain_post():
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label = _tenant_domain_target()
    if not tid:
        return redirect("/tenant", code=303)
    back = f"/tenant/domain?tenant={quote(label)}&"
    if request.form.get("op") == "instance":
        key = (request.form.get("key") or "").strip()
        inst = load_instances().get(key)
        if not inst or (resolve_tenant(inst.get("tenant")) or "") != tid:
            return redirect(back + "err=1&msg=" + quote("Diese App gehört nicht zu diesem Mandanten."), code=303)
        payload = {"action": "instance-domain", "hidden": request.form.get("hidden") == "1"}
        res = _queue_with_id(_uuid.uuid4().hex, key, payload, TENANT_DOMAIN_WAIT)
    else:
        what = (request.form.get("what") or "").strip().lower()[:200]
        payload = {"action": "tenant-domain", "tenant": tid, "what": what}
        res = _queue_with_id(_uuid.uuid4().hex, "", payload, TENANT_DOMAIN_WAIT)
    if res is None:
        return redirect(back + "err=1&msg=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    return redirect(back + ("" if res.get("ok") else "err=1&") + "msg="
                    + quote(str(res.get("message") or "")[:1500]), code=303)


TENANT_POLICY_BODY = """
<div class="pagehead"><h1>Erster Login: {{ label }}</h1></div>
{% if msg %}<div class="card"><p class="{{ 'ok' if msg_ok else 'err' }}" style="margin:0;white-space:pre-line">{{ msg }}</p></div>{% endif %}
{% if confirm %}
<div class="card">
  <h2>Bestätigen</h2>
  <p>Wer sich ab jetzt zum ersten Mal über den Anmeldedienst anmeldet, bekommt
     <strong>{{ confirm.text }}</strong>.</p>
  <form method="post" action="/tenant/first-login?tenant={{ label }}" style="display:inline">
    <input type="hidden" name="first_login" value="{{ confirm.first }}">
    <input type="hidden" name="default_role" value="{{ confirm.role }}">
    <button class="btn">Jetzt umstellen</button>
  </form>
  <a class="btn" href="/tenant/first-login?tenant={{ label }}">Abbrechen</a>
  <p class="muted">Wer schon im Eingang wartet, bleibt dort: die Einstellung gilt
     für die nächste erste Anmeldung, nicht rückwirkend.</p>
</div>
{% endif %}
<div class="card">
  <h2>Was eine erste Anmeldung bekommt</h2>
  {% if not idp.issuer %}
  <p class="muted">Dieser Mandant hat keinen eigenen Anmeldedienst. Eine erste
     Anmeldung über einen solchen kann es hier nicht geben.</p>
  {% else %}
  <p>Heute: <strong>{{ idp.first_login_text }}</strong></p>
  <p class="muted">Anmeldedienst: {{ idp.label }} (<code>{{ idp.issuer }}</code>).
     {% if idp.realm_read %}Zuletzt am Ort <code>{{ idp.realm_space }}</code>
     nachgelesen: {{ idp.realm_read }}.{% endif %}
     Selbstregistrierung: <strong>{{ 'offen' if idp.self_registration else 'aus' }}</strong>.</p>
  {% if idp.custom %}
  <p class="err">Hier gilt eine Einstellung, die das Portal nicht abbildet
     ({{ idp.first_login }}{% if idp.role_map %}, Rollen je Gruppe{% endif %}).
     Sie bleibt der Kommandozeile vorbehalten: <code>sudo oaap tenant policy {{ label }}</code>.</p>
  {% endif %}
  <form method="post" action="/tenant/first-login?tenant={{ label }}">
    <input type="hidden" name="check" value="1">
    <p><label><input type="radio" name="first_login" value="eingang"
       {% if idp.first_login == 'eingang' %}checked{% endif %}>
       Eingang — eine Identität und keine Rechte, bis jemand freischaltet</label></p>
    <p><label><input type="radio" name="first_login" value="role"
       {% if idp.first_login == 'role' %}checked{% endif %}>
       Sofort die Rolle</label>
       <select name="default_role">
       {% for r in roles %}<option value="{{ r }}" {% if r == (idp.default_role or 'user') %}selected{% endif %}>{{ r }}</option>{% endfor %}
       </select></p>
    <button class="btn">Prüfen</button>
  </form>
  <p class="muted">Prüfen liest den Anmeldedienst sofort neu und ändert noch
     nichts. Eine Rolle vergibt das Portal nur, wenn dort keine Tür offen ist:
     keine Selbstregistrierung und kein offener fremder Anmeldedienst (Broker).
     Mit offener Tür geht das nur bewusst mit Begründung auf der Kommandozeile.
     Jede Änderung steht im Protokoll des Mandanten.</p>
  {% endif %}
</div>
<p><a href="/tenant">Zurück zu den Mandanten</a></p>
"""
TENANT_POLICY_WAIT = 30    # one read at the provider, one small JSON file


def _tenant_policy_text(first, role):
    return f"die Rolle {role}" if first == "role" else "eine Identität und keine Rechte (Eingang)"


@app.get("/tenant/first-login")
def tenant_policy_page():
    """oaap.core.tenant 2.8 (Jörg 2026-11-23): what a first login becomes --
    the operator's switch, in the portal. Check first, then confirm; the host
    reads the realm fresh and judges every request again."""
    denied = require_user_admin()
    if denied:
        return denied
    tid, label = _tenant_domain_target()
    if not tid:
        return redirect("/tenant?err=1&msg=" + quote(
            "Was eine erste Anmeldung bekommt, stellt der Server-Admin ein "
            "(Mandanten → Erster Login)."), code=303)
    t = load_tenants().get(tid) or {}
    view = _idp_view(t)
    pol = idp.policy_of(t)
    view["default_role"] = pol["default_role"]
    view["custom"] = (pol["first_login"] not in idp.PORTAL_FIRST_LOGIN
                      or bool(pol["role_map"]))
    confirm = None
    want = (request.args.get("confirm") or "")
    if want:
        first, _sep, role = want.partition(":")
        if first in idp.PORTAL_FIRST_LOGIN and (
                first == "eingang" or role in idp.GRANTABLE_AT_FIRST_LOGIN):
            confirm = {"first": first, "role": role if first == "role" else "",
                       "text": _tenant_policy_text(first, role)}
    return page(TENANT_POLICY_BODY, "Erster Login", "tenant", label=label,
                idp=view, roles=idp.GRANTABLE_AT_FIRST_LOGIN, confirm=confirm,
                msg=request.args.get("msg"), msg_ok=request.args.get("err") is None)


@app.post("/tenant/first-login")
def tenant_policy_post():
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label = _tenant_domain_target()
    if not tid:
        return redirect("/tenant", code=303)
    first = (request.form.get("first_login") or "").strip().lower()[:20]
    role = (request.form.get("default_role") or "").strip().lower()[:40]
    check = request.form.get("check") == "1"
    payload = {"action": "tenant-policy", "tenant": tid, "first_login": first,
               "default_role": role if first == "role" else "", "check": check}
    res = _queue_with_id(_uuid.uuid4().hex, "", payload, TENANT_POLICY_WAIT)
    back = f"/tenant/first-login?tenant={quote(label)}&"
    if res is None:
        return redirect(back + "err=1&msg=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    said = str(res.get("message") or "")[:1500]
    if not res.get("ok"):
        return redirect(back + "err=1&msg=" + quote(said), code=303)
    if check and "nothing to change" not in said:
        return redirect(back + "confirm=" + quote(f"{first}:{role if first == 'role' else ''}")
                        + "&msg=" + quote(said), code=303)
    return redirect(back + "msg=" + quote(said), code=303)


FACE_WAIT_SECONDS = 20     # a small JSON file, one small picture, no docker


def _face_target():
    """(tenant_id, tenant_record, None) or (None, None, refusal redirect).

    A tenant_admin dresses their OWN place and may not name another;
    only a server_admin may, and then it has to be a tenant this node
    actually has. Checked here so the refusal is a page, and checked
    AGAIN on the host, because the spool is data and not trust.
    """
    role, mine = caller_scope()
    want = (request.values.get("tenant") or "").strip().lower()
    # The SAME function the host worker asks (services/place.face_target).
    # Here it makes the refusal a page instead of a spool round trip;
    # there it is the one that counts, because the spool is data and
    # not trust.
    tid, refusal = place.face_target(role, mine,
                                     tenant_id_by_label(want) if want else "")
    if refusal:
        return None, None, redirect(
            "/tenant?err=1&msg=" + quote("Ein Mandant verwaltet nur seinen "
                                         "eigenen Ort."), code=303)
    t = load_tenants().get(tid or "")
    if not t:
        return None, None, redirect(
            "/tenant?err=1&msg=" + quote("Diesen Mandanten gibt es auf "
                                         "diesem Knoten nicht."), code=303)
    if tid == default_tenant_id():
        return None, None, redirect(
            "/tenant?err=1&msg=" + quote(
                "Der Standard-Mandant ist dieser Knoten selbst — sein "
                "Gesicht IST das der Plattform."), code=303)
    # The third item is the REFUSAL slot both callers test (`if refusal:
    # return refusal`); it used to carry "was a tenant named", which is true
    # exactly when a server_admin names one -- and the route then returned
    # True instead of a page.
    return tid, t, None


@app.get("/tenant/face")
def tenant_face_form():
    """The four values a tenant may choose about how its place looks."""
    denied = require_user_admin()
    if denied:
        return denied
    tid, t, refusal = _face_target()
    if refusal:
        return refusal
    host = external_host()
    theme = t.get("theme") or {}
    face = place.theme_of(t, t.get("label", ""), host)
    return page(FACE_BODY, "Gesicht", "tenant",
                t={"label": t.get("label", "?"), "name": t.get("name") or ""},
                face=face, theme=theme,
                plat_primary=place.PLATFORM_PRIMARY,
                plat_accent=place.PLATFORM_ACCENT,
                preview=_face_preview(t, {}, host),
                set_primary=bool(theme.get("color_primary")),
                set_accent=bool(theme.get("color_accent")),
                address=f"{t.get('label', '')}.{host}" if host else "",
                max_kb=place.LOGO_MAX_BYTES // 1024,
                label_param=bool(request.args.get("tenant")),
                msg=request.args.get("msg"),
                msg_ok=request.args.get("err") is None)


def _face_preview(t, given, host):
    """The preview fragment for a tenant and what is being typed.

    `given` holds only what the form has now (title, two colours, whether
    the logo is to go); nothing is read from the request here and nothing
    is written anywhere. A value that would be refused on saving is shown
    with the platform's own value and the refusal beside it.
    """
    saved = dict(t.get("theme") or {})
    if given:
        problem = place.theme_refusal(given.get("title", ""),
                                      given.get("color_primary", ""),
                                      given.get("color_accent", ""))
        saved["title"] = given.get("title", "")
        saved["color_primary"] = given.get("color_primary", "")
        saved["color_accent"] = given.get("color_accent", "")
        if given.get("clear_logo"):
            saved.pop("logo", None)
            saved.pop("logo_type", None)
    else:
        problem = ""
    face = place.theme_of(dict(t, theme=saved), t.get("label", ""), host)
    return render_template_string(
        FACE_PREVIEW, inline=place.theme_inline(face), title=face["title"],
        address=face["address"], logo_url=face["logo_url"], problem=problem)


@app.get("/tenant/face/preview")
def tenant_face_preview():
    """What the form would look like if it were saved. Changes nothing.

    The same rights as saving: `require_user_admin` and `_face_target`,
    so a tenant administrator never gets a look at another tenant's
    face by naming it.
    """
    denied = require_user_admin()
    if denied:
        return denied
    tid, t, refusal = _face_target()
    if refusal:
        return refusal
    given = {"title": request.args.get("title", ""),
             "color_primary": request.args.get("color_primary", ""),
             "color_accent": request.args.get("color_accent", ""),
             "clear_logo": bool(request.args.get("clear_logo"))}
    return _face_preview(t, given, external_host())


@app.post("/tenant/face")
def tenant_face_post():
    """Hand the change to the host worker (the registry mount is read-only).

    The picture travels as a FILE beside the request, the way an
    artifact package already does -- a spool entry is a small JSON
    document and has no business carrying half a megabyte of base64.
    """
    denied = require_user_admin()
    if denied:
        return denied
    tid, t, refusal = _face_target()
    if refusal:
        return refusal
    back = "/tenant/face" + (f"?tenant={t.get('label', '')}"
                             if request.form.get("tenant") else "")

    def done(text, ok=True):
        joiner = "&" if "?" in back else "?"
        return redirect(f"{back}{joiner}msg={quote(text)}"
                        + ("" if ok else "&err=1"), code=303)

    rid = _uuid.uuid4().hex
    payload = {"action": "tenant-face",
               "title": request.form.get("title", ""),
               "color_primary": request.form.get("color_primary", ""),
               "color_accent": request.form.get("color_accent", "")}
    if request.form.get("tenant"):
        # Only a tenant the caller NAMED travels in the request (a
        # server_admin choosing one). Otherwise the worker takes the
        # tenant from the caller's own account, as every other action
        # does -- sending one's own tenant every time made a
        # tenant_admin look like somebody naming a stranger (I-32).
        payload["tenant"] = tid
    if request.form.get("clear_logo"):
        payload["clear_logo"] = True
    upload = request.files.get("logo")
    if upload is not None and upload.filename:
        data = upload.read(place.LOGO_MAX_BYTES + 1)
        # Refused here only to save the round trip and to answer in
        # German; the host refuses it again, with the same sentence
        # from the same function (services/place.logo_refusal).
        if place.logo_refusal(data):
            return done("Das Bild wurde nicht angenommen: "
                        + place.logo_refusal(data), ok=False)
        os.makedirs(SPOOL_UPLOADS, exist_ok=True)
        tmp = os.path.join(SPOOL_DIR, f".logo-{rid}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(SPOOL_UPLOADS, f"{rid}.logo"))
        payload["logo"] = True
    res = _queue_with_id(rid, "", payload, FACE_WAIT_SECONDS)
    if res is None:
        return done("Der Server hat nicht rechtzeitig geantwortet — die "
                    "Anzeige oben zeigt den tatsächlichen Stand.",
                    ok=False)
    text = res.get("message", "unbekanntes Ergebnis")
    return done(text[0].upper() + text[1:], ok=bool(res.get("ok")))


@app.post("/tenant/create")
def tenant_create_post():
    """Create a tenant (oaap.core.tenant 2.2), server_admin only.

    The portal's registry mount is read-only, so — like a store source
    — the host-side worker applies it. Every rule is re-checked there;
    what happens here is the gate that keeps a tenant_admin out, so the
    refusal is a page and not a spool round trip.
    """
    denied = require_user_admin()
    if denied:
        return denied
    role, _mine = caller_scope()
    if role != "server_admin":
        return redirect("/tenant?err=1&msg="
                        + quote("Mandanten anlegen darf nur ein "
                                "server_admin."), code=303)
    label = request.form.get("label", "").strip().lower()
    res = _queue_and_wait("", {"action": "tenant", "op": "create",
                               "label": label,
                               "title": request.form.get("title", "").strip()},
                          TENANT_WAIT_SECONDS)
    if res is None:
        return redirect("/tenant?err=1&msg="
                        + quote("Der Server hat nicht rechtzeitig geantwortet "
                                "— die Liste oben zeigt den tatsächlichen "
                                "Stand."), code=303)
    text = res.get("message", "unbekanntes Ergebnis")
    return redirect(f"/tenant?msg={quote(text[0].upper() + text[1:])}"
                    + ("" if res.get("ok") else "&err=1"), code=303)


# ---------------------------------------------------------------------------
# Health (design guidelines: visible for admin and support) — checked
# live from the portal over the internal container network.

def _gb(n_bytes):
    return f"{n_bytes / 1024**3:.1f}".replace(".", ",") + " GB"


CARE_FILE = "/apps-registry/host-care.json"


def care_facts():
    """The node's last care measurement (oaap.core.updates 2.6), or None."""
    return _read_json(CARE_FILE)


def care_state():
    """([(state, text)], measured-at) -- the German lines of 2.6.2."""
    facts = care_facts()
    when = ((facts or {}).get("measured") or "")[:16].replace("T", " ")
    return host_care.status_lines(facts, de=True), when


def care_rows(facts):
    """The facts of the care state as rows of the node table."""
    if not facts:
        return []
    k = facts.get("kernel", {})
    a = facts.get("auto_updates", {})
    g = facts.get("gateway", {})
    win = facts.get("reboot_window", "off")
    rows = [{
        "name": "Kernel",
        "state": "warn" if k.get("reboot_required") else "ok",
        "label": k.get("running", "?"),
        "detail": (f"installiert ist {k.get('installed')} — Neustart nötig"
                   if k.get("reboot_required") else "der neueste installierte"),
    }, {
        "name": "Automatische Updates",
        "state": {"ok": "ok", "warn": "warn", "error": "err"}.get(a.get("state"), "unknown"),
        "label": {"ok": "an", "warn": "aus", "error": "nicht installiert"}.get(
            a.get("state"), "unbekannt"),
        "detail": (a.get("detail", "")
                   + (f"; letzter Lauf {(a.get('last_run') or '')[:16].replace('T', ' ')} UTC"
                      if a.get("last_run") else "")
                   + (f"; Neustart-Fenster {win}" if win != "off" else "; kein Neustart-Fenster")),
    }]
    plan = facts.get("plan")
    if plan:
        rows.append({
            "name": "Neustart-Plan",
            "state": {"overdue": "err"}.get(plan.get("state"), "warn"),
            "label": plan.get("at_local", ""),
            "detail": host_care.plan_text(plan, de=True),
        })
    if facts.get("protections"):
        rows.append({
            "name": "Neustart-Schutz",
            "state": "ok",
            "label": f"{len(facts['protections'])} Instanz(en)",
            "detail": host_care.protections_text(facts["protections"], de=True),
        })
    # 2.8.2: the advisories, with the names -- this table is server_admin's.
    adv = facts.get("advisories")
    st, text = host_care.advisory_line(adv, de=True)
    names = ", ".join(f"{i['package']} ({i['dsa']}, {i['published']})"
                      for i in (adv or {}).get("items") or [])
    rows.append({
        "name": "Sicherheitsmeldungen",
        "state": {"ok": "ok", "warn": "warn"}.get(st, "unknown"),
        "label": ("unbekannt" if not adv or adv.get("open") is None
                  else f"{adv['open']} offen" + (" (veraltet)" if adv.get("stale") else "")),
        "detail": text + (f" — offen: {names}" if names else ""),
    })
    # RFC-0139 Stufe 1: die wartenden Pakete, gezählt
    if facts.get("updates") is not None:
        upd = facts["updates"]
        ust, utext = host_care.updates_line(facts.get("updates"), facts.get("kernel"), de=True)
        rows.append({
            "name": "Updates",
            "state": {"ok": "ok", "warn": "warn"}.get(ust, "unknown"),
            "label": f"{upd.get('waiting', 0)} warten",
            "detail": utext,
        })
    # 2.9 (RFC-0071 Stufe 1): die Abbilder der Instanzen, in Zahlen.
    il = host_care.images_line(facts.get("images"), de=True)
    if il:
        c = facts["images"]["counts"]
        rows.append({
            "name": "Abbilder",
            "state": il[0],
            "label": f"{c.get('open', 0)} von {c['instances']} offen",
            "detail": il[1] + " — je Instanz auf ihrer Seite, Karte „Abbild“",
        })
    rows += [{
        "name": "Gateway-Listener",
        "state": {"off": "ok", "on": "warn"}.get(g.get("mptcp"), "unknown"),
        "label": {"off": "reines TCP", "on": "MPTCP"}.get(g.get("mptcp"), "unbekannt"),
        "detail": g.get("detail", ""),
    }]
    return rows


# --- what the node calls itself (RFC-0082) -----------------------------------

NODE_IDENTITY_FILE = "/apps-registry/node-identity.json"
NODE_IDENTITY_WAIT = 20
_ALIAS_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,38}[a-z0-9]")
_SEG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")


def node_identity_view():
    """The host's declaration, read with the host's rules (appctl
    node_identity); `default` is the host's normalized hostname, which the
    minute job keeps current -- this container cannot see that name."""
    rec = _read_json(NODE_IDENTITY_FILE) or {}
    alias = str(rec.get("alias") or "")
    alias = alias if _ALIAS_RE.fullmatch(alias) else ""
    segs = rec.get("place") if isinstance(rec.get("place"), list) else []
    if len(segs) > 6 or not all(isinstance(x, str) and _SEG_RE.fullmatch(x) for x in segs):
        segs = []
    tags = sorted({t for t in (rec.get("tags") if isinstance(rec.get("tags"), list) else [])
                   if isinstance(t, str) and _SEG_RE.fullmatch(t)})[:10]
    default = str(rec.get("default") or "")
    default = default if _ALIAS_RE.fullmatch(default) else ""
    return {"alias": alias or default, "alias_set": bool(alias), "default": default,
            "place": "/".join(segs), "tags": tags}


@app.post("/node/identity")
def node_identity_post():
    """Alias, place, tags (RFC-0082 D6) -- server_admin; the host judges
    the role again from the actor's record."""
    if "server_admin" not in caller_roles():
        return "Zugriff verweigert: den Namen des Knotens setzt der server_admin.", 403
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    payload = {"action": "node-identity",
               "alias": (request.form.get("alias") or "").strip()[:40],
               "place": (request.form.get("place") or "").strip()[:200],
               "tags": (request.form.get("tags") or "").strip()[:400]}
    res = _queue_and_wait("", payload, NODE_IDENTITY_WAIT)
    if res is None:
        return redirect("/health?err=" + quote("Die Änderung läuft noch — bitte gleich neu laden."),
                        code=303)
    key = "msg" if res.get("ok") else "err"
    return redirect(f"/health?{key}=" + quote(res.get("message", "")), code=303)


def node_values():
    """Host-level readings, visible from inside the container.

    Disk: statvfs on the registry mount — it lives on the platform's
    data filesystem. Memory/load/uptime: /proc is not namespaced for
    these readings, so they are host values.
    """
    rows = []
    ident = node_identity_view()
    rows.append({"name": "Name im Verbund", "state": "ok",
                 "label": ident["alias"] or "(noch nicht gemessen)",
                 "detail": "; ".join(x for x in (
                     "" if ident["alias_set"] else "der Rechnername — kein eigener Alias gesetzt",
                     f"Ort {ident['place']}" if ident["place"] else "",
                     "Tags " + ", ".join(ident["tags"]) if ident["tags"] else "") if x)})
    rows.append({"name": "Plattformversion", "state": "ok", "label": VERSION,
                 "detail": ""})
    # oaap.core.updates 2.6: what the NODE measured on the machine (a
    # container cannot read the package database) -- facts here, the
    # recommendations in the care card below the table.
    rows.extend(care_rows(care_facts()))
    # RFC-0011: nobody should have to guess why this node behaves
    # differently from its neighbour.
    profiles = node_profiles()
    rows.append({
        "name": "Knoten-Profil", "state": "ok",
        "label": ", ".join(profiles) if profiles else "(keins)",
        "detail": "; ".join(PROFILE_LABELS[p] for p in profiles) if profiles
                  else "verhält sich wie ein normaler Produktivknoten; "
                       "gesetzt wird das auf der Maschine mit "
                       "'sudo oaap node add-profile'",
    })
    try:
        up = float(open("/proc/uptime").read().split()[0])
        d, rest = divmod(int(up), 86400)
        h, rest = divmod(rest, 3600)
        rows.append({"name": "Betriebszeit", "state": "ok",
                     "label": f"{d} Tage, {h} Std., {rest // 60} Min.", "detail": ""})
    except OSError:
        pass
    try:
        l1, l5, l15 = open("/proc/loadavg").read().split()[:3]
        rows.append({"name": "CPU-Last", "state": "ok",
                     "label": f"{l1} / {l5} / {l15}",
                     "detail": "Durchschnitt über 1 / 5 / 15 Minuten"})
    except OSError:
        pass
    try:
        mem = {}
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            mem[k] = int(v.strip().split()[0]) * 1024
        total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        if total:
            state = "warn" if avail < total * 0.1 else "ok"
            rows.append({"name": "Arbeitsspeicher", "state": state,
                         "label": f"{_gb(avail)} von {_gb(total)} verfügbar",
                         "detail": "wird knapp" if state == "warn" else ""})
            lim = _limits_row(total)
            if lim:
                rows.append(lim)
    except OSError:
        pass
    try:
        vs = os.statvfs("/apps-registry")
        free, total = vs.f_frsize * vs.f_bavail, vs.f_frsize * vs.f_blocks
        state = "warn" if free < 2 * 1024**3 else "ok"
        rows.append({"name": "Datenträger", "state": state,
                     "label": f"{_gb(free)} von {_gb(total)} frei",
                     "detail": "Dateisystem des Plattform-Datenverzeichnisses"
                               + ("; unter 2 GB frei" if state == "warn" else "")})
    except OSError:
        pass
    return rows


def _mem_bytes(text):
    """`3g` / `512m` -> bytes, or 0 (mirrors appctl.memory_bytes)."""
    m = _re.fullmatch(r"(\d+(?:\.\d+)?)([mMgG])", str(text or "").strip())
    if not m:
        return 0
    return int(float(m.group(1)) * (1024 ** 3 if m.group(2) in "gG"
                                    else 1024 ** 2))


def _limits_row(ram_total):
    """The health row for the sum of instance memory limits (RFC-0046 §7).

    Said BEFORE the twelfth container is OOM-killed: twelve seats of 3 GB
    on an 8 GB machine is a sentence the trainer can read while creating
    them. An instance without a limit is counted apart, never as zero.
    """
    total, limited, free = 0, 0, 0
    for inst in load_instances().values():
        per = _mem_bytes((inst.get("resources") or {}).get("memory"))
        if not per:
            free += 1
            continue
        total += per * max(1, len(inst.get("services") or [1]))
        limited += 1
    if not limited:
        return None
    over = total > ram_total
    detail = ("die Grenzen zusammen sind mehr, als die Maschine hat — laufen "
              "alle voll, beendet der Kernel Container" if over else
              "Summe der Speicher-Grenzen aller Instanzen gegen den "
              "Arbeitsspeicher der Maschine")
    if free:
        detail += f"; {free} Instanz(en) ohne Grenze zählen nicht mit"
    return {"name": "Speicher-Grenzen", "state": "warn" if over else "ok",
            "label": f"{_gb(total)} in {limited} Instanz(en) von "
                     f"{_gb(ram_total)}", "detail": detail}


def external_access():
    """Registered external hostname + the most recent gateway hit."""
    host = external_host()
    if not host:
        return None
    info = {"host": host, "last": None}
    try:
        with open(ACCESS_LOG, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            lines = f.read().decode("utf-8", "replace").strip().splitlines()
    except OSError:
        return info
    for line in reversed(lines):
        try:
            e = json.loads(line)
            when = datetime.fromtimestamp(float(e["ts"]), timezone.utc)
        except (ValueError, TypeError, KeyError):
            continue
        req = e.get("request", {})
        info["last"] = {
            "when": when.strftime("%d.%m.%Y %H:%M:%S UTC"),
            "host": req.get("host", "?"),
            "ip": req.get("remote_ip", "?"),
            "status": e.get("status", "?"),
        }
        break
    return info


# --------------------------------------------------------------------------
# Do the published names still point here? (RFC-0009 decision 2)
#
# The DuckDNS incident is what this is for: a node was off the internet
# for days and nothing said so — its DynDNS entry quietly kept an old
# address. With an instance address baked into shipped clients
# (RFC-0009) the consequence is worse.
#
# The price is stated rather than hidden: to compare, the node must ask
# an OUTSIDE service for its own public address. So this runs only when
# the node actually publishes a name — a LAN-only platform never
# reaches out, and the installer's promise of an offline-capable
# platform stands. Which service was asked is shown on the page.

DNS_CACHE = "/deploy-spool/.dns-check.json"  # SPOOL_DIR, defined further down
DNS_CHECK_TTL = 1800  # seconds; one outside request per half hour at most
PUBLIC_IP_SERVICES = ("https://api.ipify.org", "https://checkip.amazonaws.com")


def published_names():
    """Names this node has in DNS, with their origin — the node hostname
    plus every instance's REGISTERED canonical name and its aliases
    (RFC-0018).

    Deliberately without the automatic names `<instance>.<node>`: they
    are served by the wildcard record that already covers the node
    hostname, so a lookup on one of them answers for every name under
    it — including names nobody ever installed. There is nothing to
    compare, and a green verdict would be worthless. What can actually
    fail for an automatic name is the ROUTE, and that is reported per
    instance as `auto_state` in the fleet document (spec 0.3, rule 7).
    """
    names = []
    host = external_host()
    if host:
        names.append({"name": host, "what": "Knoten"})
    for inst_name, inst in sorted(load_instances().items()):
        canon = inst.get("address")
        if not canon:
            continue
        names.append({"name": canon, "what": f"Instanz {inst_name}"})
        for alias in inst.get("aliases") or []:
            if alias and alias != canon:
                names.append({"name": alias,
                              "what": f"Instanz {inst_name} (Alias)"})
    return names


def _behind_edge():
    try:
        with open(EXTERNAL_FILE, encoding="utf-8") as f:
            return json.load(f).get("edge", "")
    except (OSError, ValueError):
        return ""


def _public_ip():
    for url in PUBLIC_IP_SERVICES:
        try:
            r = requests.get(url, timeout=4)
            r.raise_for_status()
            ip = r.text.strip()
            if _re.fullmatch(r"[0-9.]{7,15}", ip):
                return ip, url
        except (requests.RequestException, ValueError):
            continue
    return "", ""


def _resolve(name):
    """All addresses, IPv4 AND IPv6 (AF_UNSPEC). A name that resolves only
    over IPv6 — e.g. a Fritzbox rebind-protected CNAME seen from inside the
    LAN, which strips the IPv4 answer — must not read as 'does not resolve'.
    That IPv4-only false negative is exactly what this dual-stack lookup
    fixes (RFC-0009 follow-up)."""
    import socket
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_UNSPEC)})
    except OSError:
        return []


def _dns_check_run():
    names = published_names()
    now = datetime.now(timezone.utc)
    result = {"when": now.isoformat(), "rows": [], "public_ip": "",
              "source": "", "note": ""}
    if not names:
        return result
    if _behind_edge():
        # The names resolve to the EDGE's public address, which this
        # node cannot know. Saying "unknown" is honest; guessing is not.
        result["note"] = ("Dieser Knoten steht hinter einem Edge-Knoten — die "
                          "veröffentlichten Namen zeigen auf dessen öffentliche "
                          "Adresse, die von hier aus nicht feststellbar ist. "
                          "Geprüft wird nur, ob sie überhaupt auflösen.")
    else:
        result["public_ip"], result["source"] = _public_ip()
    for entry in names:
        ips = _resolve(entry["name"])
        v4 = [a for a in ips if ":" not in a]
        row = dict(entry, resolved=", ".join(ips) or "–")
        if not ips:
            row["state"], row["label"] = "err", "Löst nicht auf"
        elif result["note"]:
            row["state"], row["label"] = "unknown", "Löst auf"
        elif not result["public_ip"]:
            row["state"], row["label"] = "unknown", "Nicht vergleichbar"
        elif result["public_ip"] in ips:
            row["state"], row["label"] = "ok", "Zeigt hierher"
        elif not v4:
            # Resolves only over IPv6. Our public address is IPv4 (ipify),
            # so there is nothing to compare against — say so honestly
            # instead of raising a false "points elsewhere" alarm.
            row["state"], row["label"] = "unknown", "Nur IPv6 (nicht vergleichbar)"
        else:
            row["state"], row["label"] = "warn", "Zeigt woanders hin"
        result["rows"].append(row)
    return result


def dns_check():
    """Cached verdict; refreshed at most every DNS_CHECK_TTL seconds."""
    try:
        age = _time.time() - os.path.getmtime(DNS_CACHE)
        if age < DNS_CHECK_TTL:
            with open(DNS_CACHE, encoding="utf-8") as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    result = _dns_check_run()
    try:
        os.makedirs(SPOOL_DIR, exist_ok=True)
        tmp = DNS_CACHE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(result, f)
        os.replace(tmp, DNS_CACHE)
    except OSError:
        pass
    return result


# --------------------------------------------------------------------------
# Do the granted direct ports still reach here? (RFC-0015 decision Q4)
#
# The sibling of the DNS watchdog above, and it shares that mechanism as
# RFC-0015 asked: RFC-0009 asks "does the published NAME still point here",
# this asks "does the published PORT still reach here". The forgotten
# router forward is the failure it exists for — silent, and until now
# indistinguishable from a broken app.
#
# Two honest limits, both stated rather than hidden:
#   * A home router that does not hairpin (loop a connection to its own
#     public address back inside) makes a working forward look unreachable
#     FROM HERE. So a failed probe is never a red "broken" — it is a grey
#     "could not confirm from here". Only a SUCCESS is asserted.
#   * This is stage 1 (RFC-0015): the probe runs from the node itself, so a
#     router that answers the public address locally can show "reachable"
#     even with no forward. The stage-2 reflector (an outside vantage) is
#     the one that removes both caveats. The page says which one produced
#     the verdict.
#
# UDP cannot be confirmed by a bare datagram — answered and dropped look
# the same. For UDP we send a STUN binding request (RFC 5389): every WebRTC
# media server (LiveKit, mediasoup, coturn) answers it by standard, which
# is exactly what a declared UDP endpoint carries. A STUN reply is real
# proof; its absence is the same grey "not confirmed".

REACH_CACHE = "/deploy-spool/.reach-check.json"
REACH_CHECK_TTL = 1800  # seconds; matches the DNS watchdog's outside cadence
REACH_TIMEOUT = 3  # seconds per probe


def granted_endpoints():
    """Direct ports handed to the world, with instance and protocol."""
    eps = []
    for inst_name, inst in sorted(load_instances().items()):
        for ep in inst.get("endpoints") or []:
            if ep.get("host_port"):
                eps.append({"instance": inst_name, "name": ep.get("name", ""),
                            "protocol": ep.get("protocol", "tcp"),
                            "host_port": ep["host_port"]})
    return eps


def _probe_tcp(ip, port):
    """True only if a connection completes — a fact that cannot be faked."""
    import socket
    try:
        with socket.create_connection((ip, port), timeout=REACH_TIMEOUT):
            return True
    except OSError:
        return False


def _probe_stun(ip, port):
    """Send a STUN binding request; a reply on the transaction proves the
    UDP port reaches a WebRTC media server. RFC 5389: 20-byte header, type
    0x0001, magic cookie 0x2112A442, 12-byte transaction id echoed back."""
    import socket
    import struct
    txid = os.urandom(12)
    req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + txid
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(REACH_TIMEOUT)
    try:
        s.sendto(req, (ip, port))
        data, _ = s.recvfrom(1024)
    except OSError:
        return False
    finally:
        s.close()
    if len(data) < 20:
        return False
    _mtype, _mlen, cookie = struct.unpack(">HHI", data[:8])
    # Any answer carrying our magic cookie and transaction id is a STUN
    # speaker on that port — success or error class alike proves reach.
    return cookie == 0x2112A442 and data[8:20] == txid


def _reach_check_run():
    eps = granted_endpoints()
    now = datetime.now(timezone.utc)
    result = {"when": now.isoformat(), "rows": [], "public_ip": "",
              "source": "", "vantage": "self", "note": ""}
    if not eps:
        return result
    if _behind_edge():
        result["note"] = ("Dieser Knoten steht hinter einem Edge-Knoten — die "
                          "direkten Ports werden dort weitergeleitet und sind "
                          "von hier aus nicht prüfbar.")
        for ep in eps:
            result["rows"].append(dict(ep, state="unknown", label="Nicht prüfbar"))
        return result
    result["public_ip"], result["source"] = _public_ip()
    if not result["public_ip"]:
        for ep in eps:
            result["rows"].append(dict(ep, state="unknown", label="Nicht vergleichbar"))
        return result
    ip = result["public_ip"]
    for ep in eps:
        proto, port = ep["protocol"], ep["host_port"]
        ok_tcp = _probe_tcp(ip, port) if proto in ("tcp", "both") else False
        ok_udp = _probe_stun(ip, port) if proto in ("udp", "both") else False
        if ok_tcp or ok_udp:
            how = "STUN" if ok_udp and not ok_tcp else "TCP"
            result["rows"].append(dict(ep, state="ok", label="Erreichbar", how=how))
        else:
            result["rows"].append(dict(ep, state="unknown",
                                       label="Von hier nicht bestätigt", how=""))
    return result


def reach_check():
    """Cached verdict; refreshed at most every REACH_CHECK_TTL seconds."""
    try:
        age = _time.time() - os.path.getmtime(REACH_CACHE)
        if age < REACH_CHECK_TTL:
            with open(REACH_CACHE, encoding="utf-8") as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    result = _reach_check_run()
    try:
        os.makedirs(SPOOL_DIR, exist_ok=True)
        tmp = REACH_CACHE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(result, f)
        os.replace(tmp, REACH_CACHE)
    except OSError:
        pass
    return result


def _braked_words(c):
    """"1 Adresse · in 1 Minute (Spitze 2312 um 10:07 UTC)" -- RFC-0083 stage 1.
    Few addresses in few minutes reads as a scanner, many as real load."""
    parts = []
    n = c.get("clients") or 0
    if n:
        parts.append(("50+" if c.get("clients_more") else str(n))
                     + (" Adresse" if n == 1 and not c.get("clients_more") else " Adressen"))
    m = c.get("minutes") or 0
    if m:
        parts.append(f"in {m} Minute" + ("" if m == 1 else "n"))
    if c.get("peak_count") and m > 1:
        parts.append(f"Spitze {c['peak_count']} um "
                     + datetime.fromtimestamp(c["peak_at"], timezone.utc).strftime("%H:%M UTC"))
    return " · ".join(parts)


GUARD_SCAN_FILE = "/apps-registry/guard-scan.json"


def guard_state():
    """RFC-0084: the self-check's findings and the refused requests."""
    scan = _read_json(GUARD_SCAN_FILE) or {}
    insts = scan.get("instances") or {}
    found = [{"instance": n, "path": f.get("path", ""), "why": f.get("why", "")}
             for n, r in sorted(insts.items()) for f in r.get("findings") or []
             if not f.get("allowed")]
    rows = []
    try:
        data = INTERNAL.get(f"{IDENTITY}/internal/guard-denied", timeout=3).json()
        for name, c in sorted((data.get("instances") or {}).items(),
                              key=lambda x: -x[1].get("count", 0)):
            rows.append({"instance": name, "count": c.get("count", 0), "who": _braked_words(c)})
    except (requests.RequestException, ValueError):
        pass
    return {"found": found, "rows": rows, "n": len(insts),
            "when": _when(scan.get("scanned")) if scan.get("scanned") else ""}


def braked_requests():
    """Per-instance count of throttled requests (RFC-0010 decision 2)."""
    instances = load_instances()
    public = {n for n, i in instances.items()
              if any("public" in (r.get("roles") or []) for r in (i.get("routes") or []))}
    if not public:
        return None
    try:
        data = INTERNAL.get(f"{IDENTITY}/internal/throttle-braked", timeout=3).json()
    except (requests.RequestException, ValueError):
        return {"hours": 24, "rows": [], "error": True}
    counts = data.get("instances", {})
    rows = []
    for name in sorted(public):
        c = counts.get(name, {})
        rows.append({"instance": name, "count": c.get("count", 0),
                     "last": datetime.fromtimestamp(c["last_hour"] * 3600, timezone.utc)
                                     .strftime("%d.%m.%Y %H:00 UTC") if c else "–",
                     "who": _braked_words(c) if c else ""})
    return {"hours": data.get("hours", 24), "rows": rows, "error": False}


def _probe(url, ok_status=200, via=requests):
    """Health probe. `via` is the keyed session for /internal/* targets —
    without it identity answers 401 and a healthy node reads as broken."""
    try:
        r = via.get(url, timeout=2, allow_redirects=False)
    except requests.RequestException as e:
        return "err", "Nicht erreichbar", type(e).__name__
    if r.status_code == ok_status:
        return "ok", "Gesund", f"HTTP {r.status_code}"
    return "warn", "Antwortet unerwartet", f"HTTP {r.status_code}"


def _core_states():
    """Core-service probes — shared by the health page and /fleet/status."""
    core = []
    state, label, detail = _probe(f"{IDENTITY}/internal/status", via=INTERNAL)
    core.append({"name": "Identity", "state": state, "label": label, "detail": detail})
    # Full chain: gateway proxies the login page to identity.
    state, label, detail = _probe(f"{GATEWAY}/auth/login")
    core.append({"name": "Gateway", "state": state, "label": label, "detail": detail})
    core.append({"name": "Portal", "state": "ok", "label": "Gesund",
                 "detail": "liefert diese Seite"})
    core.append(deploy_worker_state())
    return core


def _sleep_status(inst):
    """(state, label, detail) when the record says the instance sleeps
    (RFC-0059), else None. A sleeping instance is not probed: the probe
    would read the waking page as a fault."""
    st = (inst or {}).get("state") or ""
    if st == "standby":
        sb = inst.get("standby") or {}
        by = sb.get("by", "")
        return ("warn", "Standby",
                "schläft seit " + str(sb.get("since", ""))[:16].replace("T", " ")
                + (f" ({by})" if by else ""))
    if st == "waking":
        return ("warn", "Wird geweckt", "startet gerade")
    return None


def _instance_probe(name, inst):
    """State/label/detail of one instance — shared by the health page
    and /fleet/status.

    RFC-0016: apps are isolated on their own networks and the portal
    can no longer reach them by container name. The gateway is the
    one core service on every app network, so we probe THROUGH it,
    via its internal health endpoint (appctl write_internal_health_
    caddy, gateway:8099/h/<name> -> the app's health path, no auth).
    """
    container, svc_port = inst.get("container"), inst.get("svc_port")
    health_path = inst.get("health_path")
    if container and svc_port and health_path:
        state, label, detail = _probe(f"{GATEWAY_HEALTH}/h/{name}")
        # Wrapped apps often answer their root with a redirect —
        # any response below 400 counts as alive.
        if state == "warn" and detail.startswith("HTTP 3"):
            state, label = "ok", "Gesund"
        # 0.1.294: a declared path the app never built -- ask its home page
        elif fleet_view.health_path_missing(state, detail) and health_path != "/":
            alt = fleet_view.root_fallback(health_path, detail,
                                           _probe(f"{GATEWAY_HEALTH}/r/{name}"))
            if alt:
                state, label, detail = alt
    elif container and svc_port:
        state, label, detail = _probe(f"{GATEWAY_HEALTH}/h/{name}")
        if state == "warn":  # any HTTP answer counts as reachable here
            state, label = "ok", "Erreichbar"
        if state == "ok":
            detail += ", App ohne erfassten Healthcheck"
    else:
        state, label = "unknown", "Unbekannt"
        detail = "vor der Gesundheits-Erfassung installiert — bei erneutem 'oaap app install' verfügbar"
    return state, label, detail


# Read-only view of what the host's sampler keeps (RFC-0051): the portal
# draws it and never writes it.
METRICS_DIR = os.environ.get("OAAP_METRICS_DIR", "/metrics")


@app.get("/health/verlauf")
def health_verlauf():
    """Just the history block, for the window buttons (RFC-0051 6)."""
    if not caller_roles() & {"server_admin", "support"}:
        return "Zugriff verweigert: Gesundheit erfordert die Rolle server_admin oder support.", 403
    return metrics_view.block(METRICS_DIR, request.args.get("w", ""))


def _health_scope():
    """Whose health this request asks for: (tenant_id or None, refusal or None).

    Jörg 20.11.: in a tenant's context the page is THAT tenant's -- at a
    tenant's address for everyone (a server_admin included, the same rule
    RFC-0042 T2 gives the place), and for a tenant_admin everywhere, since
    their own tenant is the only one they have. The node page stays the
    operator's at the node's own address."""
    roles = caller_roles()
    at = request_place()[0]
    role, mine = caller_scope()
    if at:
        if roles & {"server_admin", "support"} or (role == "tenant_admin" and mine == at):
            return at, None
        return None, ("Zugriff verweigert: die Gesundheit dieses Mandanten sieht sein "
                      "Mandanten-Admin oder der Server-Admin.", 403)
    if roles & {"server_admin", "support"}:
        return None, None
    if role == "tenant_admin" and mine:
        return mine, None
    return None, ("Zugriff verweigert: Gesundheit erfordert die Rolle server_admin, "
                  "support oder tenant_admin.", 403)


TENANT_LEDGER_DIR = "/apps-registry/report-ledger"


def _place_url(label, path=""):
    """The printed address of a tenant's place (RFC-0115 §5, place.canonical_place_host):
    its own domain while canonical, else `<label>.<node>`; "" without one."""
    ext = external_host()
    tid = tenant_id_by_label(label) if label else None
    if not ext or not tid:
        return ""
    at = place.canonical_place_host(tid, load_tenants(), ext, default_tenant_id())
    return f"https://{at}{path}" if at else ""


def _tenant_domain_facts(tid):
    """The tenant's own domain for the health page: name, state in words, when
    checked and what DNS said -- or None (RFC-0115 stage 2)."""
    d = (load_tenants().get(tid) or {}).get("domain") or {}
    if not d.get("name"):
        return None
    word = {"active": "aktiv", "pending": "wartet auf DNS", "off": "abgeschaltet"}.get(d.get("state"), d.get("state", ""))
    return {"name": d["name"], "state": d.get("state", ""), "word": word,
            "checked": str(d.get("checked") or "")[:16].replace("T", " "), "said": d.get("said") or ""}


def _tenant_domain_ask(tid):
    """RFC-0115 stage 3: for a tenant_admin without a domain, the way to ask the
    operator for one -- or the open request. None for everybody else."""
    if (load_tenants().get(tid) or {}).get("domain", {}).get("name"):
        return None
    role, mine = caller_scope()
    if role != "tenant_admin" or mine != tid or tid == default_tenant_id():
        return None
    reqs = (_recipe_view() or {}).get("requests") or []
    label = tenant_label(tid)
    open_ = next((r["domain"] for r in reqs
                  if r.get("label") == label and r.get("open") and r.get("domain")), "")
    return {"open": open_, "ext": external_host() or "der Knoten"}


@app.post("/domain/anfrage")
def tenant_domain_request_page():
    """RFC-0115 stage 3: a tenant_admin asks the operator for a domain (the host
    writes the request; the tenant is the actor's own)."""
    sc = _recipe_scope()
    if sc is None or sc[2] != "tenant_admin":
        return "Eine Domain fragt der tenant_admin an; der server_admin bindet sie unter Mandanten → Domain.", 403
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    domain = (request.form.get("domain") or "").strip()[:200]
    text = (request.form.get("text") or "").strip()[:500]
    if not domain:
        return redirect("/health")
    jid = management_api.enqueue(tid, role, "domain-request",
                                 {"tenant": label, "domain": domain, "text": text}, action="tenant-recipe")
    return redirect(f"/einrichten?job={jid}#anfragen")


def _tenant_hosts(key, inst):
    return [h for h in (inst.get("address"), instance_auto_host(key, inst),
                        *(inst.get("aliases") or [])) if h]


def tenant_health(tid):
    """The health page of ONE tenant (tenant_health_view says what and why)."""
    insts = {k: i for k, i in load_instances().items()
             if (resolve_tenant(i.get("tenant")) or "") == tid}
    probed = fleet_view.probe_all(
        [(n, i) for n, i in insts.items() if not _sleep_status(i)], _instance_probe)
    probed.update({n: _sleep_status(i) for n, i in insts.items() if _sleep_status(i)})
    state = (_read_json(STATE_VIEW) or {}).get("instances") or {}
    sizes = _rehearsal_options().get("instances") or {}
    snap = traffic.snapshot(METRICS_DIR)
    # RFC-0108: the history per instance -- the last minute for "now", a
    # day for the sparklines, the chosen window for the charts.
    wkey = metrics_view.clean_window(request.args.get("w", ""))
    now = int(_time.time())
    day = {k: instance_metrics.window(METRICS_DIR, tid, k, "24h", now=now) for k in insts}
    latest = {k: instance_metrics.latest(METRICS_DIR, tid, k) for k in insts}
    rows = thv.instance_rows(insts, probed, state, sizes, snap, _tenant_hosts,
                             latest=latest, windows=day)
    chosen = request.args.get("i", "")
    detail = ""
    if chosen in insts:
        detail = thv.history_block(
            instance_metrics.window(METRICS_DIR, tid, chosen, wkey, now=now), wkey, now,
            f"/health?i={quote(chosen)}&", "Verlauf: " + (insts[chosen].get("name") or chosen),
            "verlauf-instanz")
    wins = day if wkey == "24h" else {
        k: instance_metrics.window(METRICS_DIR, tid, k, wkey, now=now) for k in insts}
    total = thv.history_block(thv.sum_window(wins.values()), wkey, now, "/health?",
                              "Verlauf des Mandanten (Summe seiner Instanzen)", "verlauf",
                              names=("cpu", "mem", "req"))
    series = thv.tenant_bytes_series(
        report.read_ledger(os.path.join(TENANT_LEDGER_DIR, tid + ".jsonl")))
    at = snap.get("at")
    return page(TENANT_HEALTH_BODY, "Gesundheit", "health",
                tenant=tenant_name(tid) or tenant_label(tid), rows=rows,
                sum=thv.summary(rows), trend=thv.trend(series),
                size_h=thv.size, chart=Markup(thv.chart(series)),
                detail=Markup(detail), total=Markup(total), chosen=chosen,
                mx_style=Markup(metrics_view.STYLE),
                bk=_tenant_backup_facts(tid), dom=_tenant_domain_facts(tid),
                dom_ask=_tenant_domain_ask(tid),
                place_url=_place_url(tenant_label(tid)),
                traffic_at=(datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M")
                            if isinstance(at, (int, float)) else ""),
                node_url=_node_health_url())


def _node_health_url():
    """The way back to the node's own health page -- a server_admin's, and
    only from a tenant's address (at the node's address they are on it)."""
    ext = external_host()
    if not ext or "server_admin" not in caller_roles() or not request_place()[0]:
        return ""
    return f"https://{ext}/health"


@app.get("/health")
def health():
    tid, refusal = _health_scope()
    if refusal:
        return refusal
    if tid:
        return tenant_health(tid)

    core = _core_states()
    # The event relay (RFC-0032 §1.5, relay_view.py) -- health page only,
    # not in _core_states(): /fleet/status shares that list, and a fleet
    # document is not the place to grow a new row without its own spec.
    profiles = node_profiles()
    relay = relay_view.relay_state(
        profiles, _relay_report() if "store" in profiles else None)
    if relay:
        core.append(relay)

    apps = []
    insts = sorted(load_instances().items())
    probed = fleet_view.probe_all(
        [(n, i) for n, i in insts if not _sleep_status(i)], _instance_probe)
    for name, inst in insts:
        state, label, detail = _sleep_status(inst) or probed[name]
        channel = inst.get("channel", "production")
        apps.append({
            "name": inst.get("app_name", name), "instance": name,
            "version": inst.get("version", "?"), "channel": channel,
            "channel_label": CHANNEL_LABELS.get(channel, channel),
            "state": state, "label": label, "detail": detail,
        })
    care, care_when = care_state()
    # RFC-0108 §5: the instances that cost the most, over the chosen window.
    wkey = metrics_view.clean_window(request.args.get("w", ""))
    now = int(_time.time())
    ranked = thv.ranking(
        [(n, local_name(n, i), tenant_label(resolve_tenant(i.get("tenant"))),
          instance_metrics.window(METRICS_DIR, resolve_tenant(i.get("tenant")) or "", n, wkey, now=now))
         for n, i in insts if resolve_tenant(i.get("tenant"))], wkey)
    return page(HEALTH_BODY, "Gesundheit", "health", node=node_values(),
                ranked=ranked, fmt_i=thv.fmt_i, window_label=metrics_view.LABELS[wkey],
                ident=node_identity_view(),
                is_server_admin="server_admin" in caller_roles(),
                care=care, care_when=care_when,
                care_warn=host_care.worst(care) in ("warn", "err"),
                mx=Markup(metrics_view.block(METRICS_DIR,
                                             request.args.get("w", ""))),
                mx_style=Markup(metrics_view.STYLE),
                core=core, apps=apps, ext=external_access(),
                dns=dns_check(), reach=reach_check(), braked=braked_requests(),
                guarded=guard_state(),
                deploys=recent_deploys(), bk=backup_state(), cx=connect_view(),
                upg=_upgrade_section(),
                job=(_build_job_note(*_build_scope(), request.args.get("job", ""))
                     if _build_scope() else None),
                msg=request.args.get("msg"), error=request.args.get("err"))


# --- RFC-0139 stage 3: the section "Updates" --------------------------------
UPGRADE_VIEW_FILE = "/apps-registry/upgrade.json"
UPGRADE_OPS = ("run", "measure")
UPGRADE_GROUPS = (("security", "Sicherheit"), ("docker", "Docker"), ("other", "Sonstige"))


def _upgrade_view():
    try:
        with open(UPGRADE_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _upgrade_section():
    """The section for the server_admin at the node's own address, else
    None (D8: tenants and other places never see the names)."""
    if _build_scope() is None:
        return None
    v = _upgrade_view()
    rows = v.get("packages") or []
    run = dict(v.get("run") or {})
    for k in ("started", "finished"):
        if run.get(k):
            run[k] = build_view._when(run[k])
    return {"packages": rows, "measured": build_view._when(v.get("measured")) if v.get("measured") else "",
            "groups": [{"kind": k, "title": t, "rows": [r for r in rows if r.get("kind") == k]}
                       for k, t in UPGRADE_GROUPS if any(r.get("kind") == k for r in rows)],
            "docker_count": sum(1 for r in rows if r.get("kind") == "docker"),
            "run": run, "running": run.get("state") in ("starting", "running"),
            "log": "\n".join(v.get("log") or [])}


@app.post("/health/upgrade/<op>")
def health_upgrade(op):
    """One button, one request through the spool (as "Platz")."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if op not in UPGRADE_OPS:
        return redirect("/health#updates")
    args = {"docker": request.form.get("docker") == "1"} if op == "run" else {}
    rid = management_api.enqueue(sc[0], sc[1], op, args, action="upgrade")
    return redirect(f"/health?job={rid}#updates")


BACKUP_SCHEDULE_WAIT = 30


@app.post("/backup/schedule")
def backup_schedule_post():
    """Change the nightly schedule (RFC-0029 D1).

    `server_admin` only: this stops EVERY app on the node at the chosen
    hour, including the apps of tenants who did not choose it. The host
    re-checks it anyway -- this only decides whether the form is even
    offered a chance.

    The target directory is deliberately not a field. An archive holds
    every secret on this machine; where it is written is decided at the
    machine.
    """
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: den Sicherungs-Zeitplan zu ändern "
                "erfordert die Rolle server_admin."), 403
    op = request.form.get("op", "set")
    payload = {"action": "backup-schedule", "op": op}
    if op == "set":
        payload["at"] = request.form.get("at", "").strip()
        keep = request.form.get("keep", "").strip()
        if keep:
            try:
                payload["keep"] = int(keep)
            except ValueError:
                return redirect("/health?err=" + quote(
                    "Anzahl der Archive: bitte eine Zahl."), code=303)
    res = _queue_and_wait("", payload, BACKUP_SCHEDULE_WAIT)
    if res is None:
        return redirect("/health?err=" + quote(
            "Die Änderung läuft noch — bitte gleich neu laden."), code=303)
    key = "msg" if res.get("ok") else "err"
    return redirect(f"/health?{key}=" + quote(res.get("message", "")), code=303)


EXPOSURE_WAIT_SECONDS = 40  # the worker itself waits up to 20 s for the outer node


@app.post("/exposures")
def exposures_post():
    """Open, extend or end an exposure, or close one that lives here
    (oaap.net.connector 2.8.10).

    `server_admin` only, the same reason `destination add` is: the target
    is any address this node can reach. Queued through the spool worker,
    which asks for the role again and writes the tenant-log line -- the
    button is not the boundary. Nothing here reads or checks the target;
    the worker does, with the rule the CLI uses.
    """
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: eine Freigabe zu öffnen oder zu beenden "
                "erfordert die Rolle server_admin — ein tenant_admin gibt "
                "seinen Laptop mit dem Client frei."), 403
    op = request.form.get("op", "")
    if op not in ("open", "extend", "unexpose", "close"):
        return redirect("/health?err=" + quote("Unbekannte Aktion.") + "#freigaben", code=303)
    payload = {"action": "exposure", "op": op,
               "connector": (request.form.get("connector") or "").strip(),
               "ref": (request.form.get("ref") or "").strip(),
               "name": (request.form.get("name") or "").strip(),
               "target": (request.form.get("target") or "").strip(),
               "ttl": (request.form.get("ttl") or "").strip(),
               "public": request.form.get("public") == "1"}
    if op == "open" and not (payload["connector"] and payload["target"]):
        return redirect("/health?err=" + quote(
            "Bitte einen Connector und die Adresse des Ziels angeben.") + "#freigaben", code=303)
    res = _queue_and_wait("", payload, EXPOSURE_WAIT_SECONDS)
    if res is None:
        return redirect("/health?err=" + quote(
            "Die Anfrage läuft noch — bitte gleich neu laden.") + "#freigaben", code=303)
    if not res.get("ok"):
        return redirect("/health?err=" + quote(res.get("message", "Fehlgeschlagen."))
                        + "#freigaben", code=303)
    d = res.get("detail") or {}
    if d.get("url"):
        text = (f"Freigabe geöffnet: {d['url']} — bis {d.get('expires', '?')} UTC, "
                + ("öffentlich, ohne Anmeldung." if d.get("public")
                   else "hinter der Anmeldung."))
    elif d.get("pending"):
        text = ("Angefragt, aber der äußere Knoten hat noch nicht geantwortet — "
                "die Adresse steht hier, sobald der Connector verbunden ist.")
    else:
        text = {"extend": "Frist verlängert.", "unexpose": "Freigabe beendet — der "
                "äußere Knoten schließt sie in wenigen Sekunden.",
                "close": "Freigabe geschlossen; der Name kommt nicht wieder."}.get(
                    op, "Erledigt.")
    return redirect("/health?msg=" + quote(text) + "#freigaben", code=303)


# --- The connector set up in the portal (0.1.277, oaap.net.connector 0.4) ----
#
# Both sides on one page: the OUTER node issues a key for a tunnel label and a
# tenant; the INNER node adds a connector with that key and names what it
# offers. Every button queues one act (`connect-admin`); the worker asks for
# server_admin again from the actor's own record and runs the functions the
# CLI runs. The key is shown ONCE, from the response, never in a URL.
CONNECT_ADMIN_WAIT = 40
CONNECT_OPS = ("key-issue", "key-revoke", "add", "set-key", "remove", "pause",
               "resume", "offer-add", "offer-remove")

CONNECTOR_BODY = """
<div class="pagehead"><h1>Connector</h1></div>
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<div class="card">
  <p>Ein <strong>innerer</strong> Knoten (ohne öffentliche Adresse, etwa im Büro) baut von
     sich aus einen Tunnel zu einem <strong>äußeren</strong> auf und bietet dort benannte
     Ziele an. Der äußere Knoten sieht nur die Namen, nie die Adressen. So geht es:</p>
  <ol>
    <li><strong>Äußerer Knoten</strong>, hier unten bei <em>Zugangsschlüssel</em>: einen Schlüssel
        für den Tunnel ausstellen, mit dem Mandanten, dessen Destinationen ihn nutzen.</li>
    <li><strong>Innerer Knoten</strong>, bei <em>Connector anlegen</em>: die Adresse des äußeren
        Knotens und den Schlüssel eintragen, dann ein <em>Angebot</em> anlegen (Name und Adresse,
        die der innere Knoten erreicht).</li>
    <li><strong>Äußerer Knoten</strong>, auf der Seite <a href="/destinationen">Destinationen</a> des
        Mandanten: eine Destination mit dem Ziel <code>via:&lt;tunnel&gt;/&lt;angebot&gt;</code> — sie
        wird dort vorgeschlagen, sobald der Tunnel steht.</li>
  </ol>
  {% if not cx.reported %}<p class="err">Der Verbindungsdienst meldet {% if cx.stale %}seit
     {{ cx.stale|replace("T", " ")|replace("Z", " UTC") }} nichts mehr — was zuletzt
     verbunden war, gilt als getrennt{% else %}keinen Zustand{% endif %} — läuft
     <code>oaap-connect-1</code>?</p>{% endif %}
</div>

<div class="card" id="aussen">
  <h2>Zugangsschlüssel — hier wählen innere Knoten ein</h2>
  {% if cx.tunnels %}
  <table class="mini">
    <tr><th>Tunnel</th><th>Zustand</th><th>Angebote</th><th>Genutzt von</th>{% if can_edit %}<th></th>{% endif %}</tr>
    {% for t in cx.tunnels %}
    <tr>
      <td><code>{{ t.label }}</code><br><span class="muted">Mandant {{ t.tenant }}</span></td>
      <td>{% if t.connected %}<span class="dot ok"></span>verbunden seit {{ t.since }}
            <br><span class="muted">von {{ t.remote }}</span>
          {% else %}<span class="dot err"></span>nicht verbunden{% endif %}</td>
      <td>{% for o in t.offers %}<code>via:{{ t.label }}/{{ o }}</code><br>{% else %}<span class="muted">–</span>{% endfor %}</td>
      <td>{% for d in t.used_by %}<code>{{ d }}</code> {% else %}<span class="muted">keine Destination</span>{% endfor %}</td>
      {% if can_edit %}<td>
        <form method="post" action="/connector/key-revoke">
          <input type="hidden" name="label" value="{{ t.label }}">
          <label><input type="checkbox" name="confirm" value="1"> wirklich</label>
          <button class="secondary">Widerrufen</button></form></td>{% endif %}
    </tr>
    {% endfor %}
  </table>
  <p class="muted">Widerrufen wirkt sofort: Ein verbundener Tunnel schließt sich in 5 Sekunden, und
     jede Destination, die ihn nutzt, antwortet mit 502.</p>
  {% else %}<p class="muted">Noch kein Schlüssel — kein innerer Knoten kann hier einwählen.</p>{% endif %}
  {% if can_edit %}
  <h3>Zugangsschlüssel ausstellen</h3>
  <form method="post" action="/connector/key-issue">
    <p><label>Name des Tunnels (etwa der Name des inneren Knotens)
      <input name="label" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]" placeholder="oaapi01"></label></p>
    <p><label>Mandant, dessen Destinationen den Tunnel nutzen
      <select name="tenant">{% for t in tenants %}<option value="{{ t.label }}"{% if t.selected %} selected{% endif %}>{{ t.label }}</option>{% endfor %}</select></label></p>
    <button>Ausstellen</button>
  </form>
  <p class="muted">Der Schlüssel wird <strong>einmal</strong> angezeigt; der Knoten speichert nur
     seine Prüfsumme.</p>
  {% endif %}
</div>

<div class="card" id="innen">
  <h2>Connectoren — dieser Knoten wählt hinaus</h2>
  {% for c in cx.connectors %}
  <div style="border-top:1px solid var(--line, #ddd);padding-top:.6rem;margin-top:.6rem">
    <p><code>{{ c.label }}</code> → {{ c.endpoint }}
      {% if c.paused %}<span class="dot warn"></span>pausiert
      {% elif not c.key %}<span class="dot err"></span>Schlüssel fehlt
      {% elif c.connected %}<span class="dot ok"></span>verbunden seit {{ c.since }}
      {% else %}<span class="dot err"></span>nicht verbunden{% if c.last_error %} — <span class="muted">{{ c.last_error }}</span>{% endif %}{% endif %}</p>
    {% if c.offers %}
    <table class="mini">
      <tr><th>Angebot</th><th>Adresse (sieht nur dieser Knoten)</th>{% if can_edit %}<th></th>{% endif %}</tr>
      {% for o in c.offers %}
      <tr><td><code>{{ o.name }}</code></td>
          <td>{{ o.to }}{% if o.path %}<br><span class="muted">nur unter {{ o.path }}</span>{% endif %}
              {% if o.methods %}<br><span class="muted">{{ o.methods|join(", ") }}</span>{% endif %}</td>
          {% if can_edit %}<td><form method="post" action="/connector/offer-remove">
            <input type="hidden" name="label" value="{{ c.label }}"><input type="hidden" name="offer" value="{{ o.name }}">
            <button class="secondary">Entfernen</button></form></td>{% endif %}</tr>
      {% endfor %}
    </table>
    {% else %}<p class="muted">Bietet nichts an — der Tunnel trägt keinen Aufruf.</p>{% endif %}
    {% if can_edit %}
    <details><summary class="rowaction">Angebot anlegen</summary>
      <form method="post" action="/connector/offer-add">
        <input type="hidden" name="label" value="{{ c.label }}">
        <p><label>Name des Angebots (sieht der äußere Knoten)
          <input name="offer" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]" placeholder="mg"></label></p>
        <p><label>Adresse, die <em>dieser</em> Knoten erreicht
          <input name="to" required placeholder="https://mg.ais.{{ ext or 'knoten.example' }}/v1" style="max-width:28rem"></label></p>
        <p><label>Nur unter diesem Pfad (leer = alles)<input name="path" placeholder="/api/"></label></p>
        <p><label>Nur diese Methoden (leer = alle)<input name="methods" placeholder="GET,POST"></label></p>
        <button>Anlegen</button>
      </form>
      <p class="muted">Eine App dieses Knotens bietet man über ihre öffentliche Adresse an
         (<code>https://&lt;instanz&gt;.&lt;mandant&gt;.{{ ext or 'knoten' }}/…</code>); ihre
         eigene Anmeldung bleibt, etwa der API-Schlüssel eines KI-Gateways. Nicht angeboten
         werden können die Dienste der Plattform und <code>localhost</code>.</p>
    </details>
    <form method="post" action="/connector/{{ 'resume' if c.paused else 'pause' }}" style="display:inline">
      <input type="hidden" name="label" value="{{ c.label }}">
      <button class="secondary">{{ "Fortsetzen" if c.paused else "Pausieren" }}</button></form>
    <details style="display:inline-block"><summary class="rowaction">Schlüssel ersetzen</summary>
      <form method="post" action="/connector/set-key">
        <input type="hidden" name="label" value="{{ c.label }}">
        <input type="password" name="key" autocomplete="new-password" required aria-label="Neuer Schlüssel">
        <button>Ersetzen</button></form></details>
    <form method="post" action="/connector/remove" style="display:inline">
      <input type="hidden" name="label" value="{{ c.label }}">
      <label><input type="checkbox" name="confirm" value="1"> wirklich</label>
      <button class="secondary">Entfernen</button></form>
    {% endif %}
  </div>
  {% else %}<p class="muted">Kein Connector — dieser Knoten wählt nirgendwohin.</p>{% endfor %}
  {% if can_edit %}
  <h3>Connector anlegen</h3>
  <form method="post" action="/connector/add">
    <p><label>Name (derselbe wie beim Schlüssel auf dem äußeren Knoten)
      <input name="label" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]" placeholder="oaapi01"></label></p>
    <p><label>Adresse des äußeren Knotens<input name="endpoint" required pattern="https://.+" placeholder="https://oaap.example.org"></label></p>
    <p><label>Zugangsschlüssel (vom äußeren Knoten, beginnt mit <code>oaapc_</code>)
      <input type="password" name="key" autocomplete="new-password" required></label></p>
    <button>Anlegen</button>
  </form>
  <p class="muted">Pausieren schließt den Tunnel sofort, und der äußere Knoten kann ihn nicht wieder
     öffnen. Entfernen löscht den Connector samt Schlüssel.</p>
  {% endif %}
</div>
"""

CONNECT_KEY_SHOWN_BODY = """
<div class="pagehead"><h1>Zugangsschlüssel für {{ d.label }}</h1></div>
<div class="card warn">
  <h2>Der Schlüssel — jetzt oder nie</h2>
  <p>Er wird nur dieses eine Mal angezeigt. Dieser Knoten speichert nur seine Prüfsumme.</p>
  <p><code style="display:block;word-break:break-all;padding:.7rem;font-size:1.05rem">{{ d.secret }}</code></p>
  <h2>Auf dem inneren Knoten</h2>
  <p>Portal → <strong>Connector</strong> → <em>Connector anlegen</em>:</p>
  <ul>
    <li>Name: <code>{{ d.label }}</code></li>
    <li>Adresse des äußeren Knotens: <code>{{ d.endpoint }}</code></li>
    <li>Zugangsschlüssel: der Wert oben</li>
  </ul>
  <p class="muted">Oder an der Kommandozeile des inneren Knotens:
     <code>sudo oaap connector add {{ d.label }} --endpoint {{ d.endpoint }} --key-stdin</code></p>
  <p class="muted">Destinationen über diesen Tunnel legt der Mandant <code>{{ d.tenant }}</code> an, sobald
     der innere Knoten verbunden ist und etwas anbietet.</p>
  <p><a href="/connector">Fertig — zurück zum Connector</a></p>
</div>
"""


def _connect_view_full():
    """connect_view(), or the empty shape when this node has no role yet --
    the page is where the first one is made."""
    return connect_view() or {"tunnels": [], "connectors": [], "exposures": [],
                              "reported": _connect_data()[1] is not None,
                              "stale": _connect_stale_since(),
                              "can_edit": "server_admin" in caller_roles()}


@app.get("/connector")
def connector_page():
    roles = caller_roles()
    if not roles & {"server_admin", "support"}:
        return ("Zugriff verweigert: den Connector richtet der Server-Admin ein.", 403)
    here = request_place()[0] or default_tenant_id()
    tenants = [{"label": t.get("label", ""), "selected": tid == here}
               for tid, t in sorted(load_tenants().items(), key=lambda kv: kv[1].get("label", ""))]
    return page(CONNECTOR_BODY, "Connector", "health", cx=_connect_view_full(),
                can_edit="server_admin" in roles, tenants=tenants, ext=external_host(),
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.post("/connector/<op>")
def connector_post(op):
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: einen Tunnel einzurichten erfordert die Rolle "
                "server_admin (oaap.net.connector 2.2).", 403)
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if op not in CONNECT_OPS:
        return redirect("/connector?err=" + quote("Unbekannte Aktion."), code=303)
    f = request.form
    if op in ("key-revoke", "remove") and not f.get("confirm"):
        return redirect("/connector?err=" + quote("Bitte „wirklich“ ankreuzen."), code=303)
    payload = {"action": "connect-admin", "op": op,
               "label": (f.get("label") or "").strip()[:40]}
    if op == "key-issue":
        payload["tenant"] = (f.get("tenant") or "").strip()[:40]
    elif op in ("add", "set-key"):
        payload["key"] = (f.get("key") or "").strip()[:200]
        if op == "add":
            payload["endpoint"] = (f.get("endpoint") or "").strip()[:300]
    elif op in ("offer-add", "offer-remove"):
        payload["offer"] = (f.get("offer") or "").strip()[:40]
        if op == "offer-add":
            for k, mx in (("to", 500), ("path", 200), ("methods", 80)):
                payload[k] = (f.get(k) or "").strip()[:mx]
    res = _queue_and_wait("", payload, CONNECT_ADMIN_WAIT)
    if res is None:
        return redirect("/connector?err=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    if not res.get("ok"):
        return redirect("/connector?err=" + quote(str(res.get("message") or "Fehlgeschlagen.")[:600]),
                        code=303)
    d = res.get("detail") or {}
    if op == "key-issue" and d.get("secret"):
        # once, from this response -- never in a URL
        return page(CONNECT_KEY_SHOWN_BODY, "Zugangsschlüssel", "health", d=d)
    return redirect("/connector?msg=" + quote(str(res.get("message") or "Erledigt.")[:600]), code=303)


def _via_suggestions(tid):
    """`via:<tunnel>/<offer>` for every connected tunnel of one tenant whose
    inner node offers something -- what the destination form suggests."""
    conf, st = _connect_data()
    st_t = (st or {}).get("tunnels") or {}
    out = []
    for label, rec in sorted((conf.get("keys") or {}).items()):
        if rec.get("tenant") != tid:
            continue
        for o in (st_t.get(label) or {}).get("offers") or []:
            if o.get("name"):
                out.append(f"via:{label}/{o['name']}")
    return out


# --------------------------------------------- fleet status (RFC-0021)
# One read-only, machine-readable status document per node, guarded by
# a revocable fleet key instead of a session — the fleet overview app
# on the operator's inner node polls this. The key grants EXACTLY this
# one GET; the gateway strips identity headers on /fleet/* like on the
# deploy hook. Facts only, never secrets — the whitelist lives in
# fleet_view.instance_row.

FLEET_KEYS = "/apps-registry/fleet-keys.json"


def _fleet_keys():
    try:
        with open(FLEET_KEYS, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


FLEET_DISCLOSE_FILE = "/apps-registry/fleet-disclose.json"


def _link_reports(insts):
    """RFC-0087 §8.1: ask each tunnel app that declares a `link_state` door
    how its tunnel and its targets are -- through the gateway's internal
    endpoint (/l/<name>, platform network only), 2 s, as the health probe.
    An instance that sleeps or is in maintenance is not asked: its targets
    are `paused`, someone's decision. No usable answer: `unknown`."""
    out = {}
    for name, inst in insts:
        if not isinstance(inst.get("link_state"), dict) or not inst["link_state"].get("path"):
            continue
        if _sleep_status(inst) or inst.get("maintenance"):
            out[name] = fleet_links.PAUSED
            continue
        try:
            r = requests.get(f"{GATEWAY_HEALTH}/l/{name}", timeout=2, allow_redirects=False)
            got = fleet_links.read_link_answer(r.json()) if r.status_code == 200 else None
        except (requests.RequestException, ValueError):
            got = None
        out[name] = got if got is not None else fleet_links.UNKNOWN
    return out


def _asset_reports(insts):
    """RFC-0087 §8.2: ask each app that declares an `assets` door what its
    assets are -- /a/<name> at the gateway's internal endpoint, 2 s, as
    _link_reports. Standby or maintenance: not asked (`paused`); no usable
    answer: `unknown`. Neither carries a list; the hub keeps what it knew."""
    out = {}
    for name, inst in insts:
        if not isinstance(inst.get("assets"), dict) or not inst["assets"].get("path"):
            continue
        if _sleep_status(inst) or inst.get("maintenance"):
            out[name] = fleet_links.PAUSED
            continue
        try:
            r = requests.get(f"{GATEWAY_HEALTH}/a/{name}", timeout=2, allow_redirects=False)
            got = fleet_links.read_assets_answer(r.json()) if r.status_code == 200 else None
        except (requests.RequestException, ValueError):
            got = None
        out[name] = got if got is not None else fleet_links.UNKNOWN
    return out


def _fleet_links(insts, rows):
    """0.10 (RFC-0087): the half-edges and the tenants block, and each
    instance row's outward tenant -- built by fleet_links from what this
    portal already reads. (None, None) when anything fails: the document
    then says nothing about links rather than something half-built."""
    try:
        conf, st = _connect_data()
        if st is None and _connect_stale_since():
            # stale: nothing connected, but each half keeps its tunnel id,
            # or the hub sees one half only and says nothing (0.1.286)
            st = connect_fresh.disconnected(_read_json(CONNECT_STATE))
        tenants = load_tenants()
        hosts = {}
        for name, inst in insts:
            for h in (name, instance_auto_host(name, inst), inst.get("address"),
                      *(inst.get("aliases") or [])):
                if isinstance(h, str) and h:
                    hosts.setdefault(h.lower().strip("."), name)
        links, block, by_inst = fleet_links.build(
            conf, st, _load_destinations_all(), dict(insts), tenants,
            _read_json(FLEET_DISCLOSE_FILE) or {}, hosts, resolve_tenant,
            reports=_link_reports(insts), assets=_asset_reports(insts))
        for row in rows:
            t = by_inst.get(row.get("instance"))
            if t:
                row["tenant"] = t
        return links, block
    except Exception as exc:                            # noqa: BLE001
        app.logger.warning("fleet links not built: %s", exc)
        return None, None


@app.get("/fleet/status")
def fleet_status():
    # Same brake as the deploy hook (5 failures in 5 min → 1/min), with
    # its own throttle namespace so fleet guesses and deploy guesses
    # are counted apart.
    key = f"fleet:{_client_ip()}"
    if _deploy_blocked(key):
        return {"error": "too many attempts — wait a minute"}, 429
    auth = request.headers.get("Authorization", "")
    presented = auth[7:].strip() if auth.startswith("Bearer ") else ""
    if not fleet_view.valid_key(presented, _fleet_keys()):
        _deploy_failed(key)
        # One indistinguishable answer for every failure — no chatter
        # about which keys exist (same rule as the deploy hook).
        return {"error": "denied"}, 403
    _deploy_succeeded(key)

    instances, pending = [], []
    # The node's registered external hostname — the automatic names of
    # all instances hang off it (schema 0.3). Empty on a LAN-only node;
    # then instance rows carry no automatic name at all.
    ext = external_host()
    # ... and, outside the default tenant, the tenant's label (0.1.283)
    tenants = load_tenants()
    insts = sorted(load_instances().items())
    probed = fleet_view.probe_all(
        [(n, i) for n, i in insts if not _sleep_status(i)], _instance_probe)
    for name, inst in insts:
        # asleep (or waking) on purpose: its own state, not a fault (0.4)
        state = "standby" if _sleep_status(inst) else probed[name][0]
        instances.append(fleet_view.instance_row(name, inst, state, ext,
                                                    tenants))
        if _pending_envelope(name):
            pending.append(name)
    dns = dns_check() or {}
    # 0.5: the care state of the machine, whitelisted (oaap.core.updates
    # 2.6) -- the view that was missing on 2026-11-05; 0.6: the reboot
    # plan and the protections (2.7).
    facts = care_facts()
    links, tenants_block = _fleet_links(insts, instances)
    return fleet_view.build_document(
        links=links, tenants=tenants_block,
        host=host_care.fleet_host(facts),
        identity=node_identity_view(),
        node=ext or request.host.split(":")[0],
        version=VERSION,
        profiles=node_profiles(),
        now_iso=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        core=_core_states(),
        instances=instances,
        dns_rows=dns.get("rows"),
        pending_names=pending,
        public_ip=dns.get("public_ip", ""),
        extra_attention=list(connect_attention())
                        + host_care.fleet_attention(facts),
    )


# ---------------------------------------------------------------------------
# Deploy hook (oaap.apps.runtime 0.2 §2.5) — the protected channel for a
# project's AI coding agent: POST /deploy/<instance> with the instance's
# bearer token redeploys the TEST instance from its recorded package
# source. No session, no identity headers; the gateway strips them.
# The portal only validates and queues — the host-side worker
# (appctl.py process-deploys, triggered by a systemd path unit on the
# spool directory) does the actual docker work.

import hashlib
import hmac
import secrets
import re as _re
import time as _time
import uuid as _uuid

SPOOL_DIR = "/deploy-spool"
SPOOL_QUEUE = os.path.join(SPOOL_DIR, "queue")
SPOOL_RESULTS = os.path.join(SPOOL_DIR, "results")
# A request the worker has taken up, moved out of the queue by the
# worker itself (RFC-0024 §5). Reading it is how this side can say
# "running" rather than "not finished yet" — and how withdrawing a
# request that has not started can be offered without racing the worker.
SPOOL_CLAIMS = os.path.join(SPOOL_DIR, "claims")
DEPLOY_THROTTLE = os.path.join(SPOOL_DIR, ".throttle.json")
DEPLOY_TOKENS = "/apps-registry/deploy-tokens.json"
DEPLOY_LOG = "/apps-registry/deploy-log.jsonl"
DEPLOY_WAIT_SECONDS = 120
DENIED = {"error": "unknown instance or invalid token"}


def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() or request.remote_addr or "?"


# --------------------------------------- deployment state (RFC-0024 §2)
# The rules live in deploy_state.py, without Flask around them: what
# counts as a deployment, when a claim belongs to a worker that died,
# and what may still be withdrawn. Here only the paths of THIS node are
# put in front of them.
from deploy_state import (ACTION_LABEL, DEPLOY_ACTIONS,  # noqa: E402,F401
                          DEPLOY_MAX_MINUTES, TIMED_OUT, ago as _ago)
import deploy_state as _ds  # noqa: E402


def _in_flight(name=""):
    return _ds.in_flight(SPOOL_QUEUE, SPOOL_CLAIMS, name)


def _deploy_in_flight(name):
    """The one deployment this instance has under way, if any."""
    return _ds.deployment(_in_flight(name))


def _deploy_now(name):
    """The same, dressed for the instance page."""
    return _ds.for_page(_in_flight(name))


def _withdraw(name, rid):
    return _ds.withdraw(SPOOL_QUEUE, SPOOL_UPLOADS, name, rid,
                        _in_flight(name))


def _log_entry(name, rid=""):
    """The deploy-log line for one request id, or the instance's last."""
    for entry in recent_deploys(limit=200 if rid else 50):
        if name and entry.get("instance") != name:
            continue
        if not rid:
            return entry
        if entry.get("id") == rid:
            return entry
    return None


def _throttle_load():
    try:
        with open(DEPLOY_THROTTLE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _throttle_save(state):
    os.makedirs(SPOOL_DIR, exist_ok=True)
    tmp = DEPLOY_THROTTLE + f".{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, DEPLOY_THROTTLE)


def _deploy_blocked(key):
    entry = _throttle_load().get(key)
    return bool(entry) and entry.get("blocked_until", 0) > _time.time()


def _deploy_failed(key):
    """Like login throttling: 5 failures in 5 minutes → 1 attempt/minute."""
    state = _throttle_load()
    now = _time.time()
    entry = state.get(key) or {"fails": []}
    entry["fails"] = [t for t in entry["fails"] if now - t < 300] + [now]
    if len(entry["fails"]) >= 5:
        entry["blocked_until"] = now + 60
    state[key] = entry
    _throttle_save(state)


def _deploy_succeeded(key):
    state = _throttle_load()
    if key in state:
        del state[key]
        _throttle_save(state)


def _valid_deploy_token(name):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    try:
        with open(DEPLOY_TOKENS, encoding="utf-8") as f:
            entry = json.load(f).get(name) or {}
    except (OSError, ValueError):
        return False
    digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
    return hmac.compare_digest(entry.get("digest", ""), digest)


def _valid_creation_grant(name):
    """Is the presented bearer a live creation grant for this name?

    Only a pre-check, exactly like _valid_upload_grant: the host
    re-checks it and is the only place that SPENDS it. Returns the
    digest so the announcement can name the permission it is using.
    """
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return ""
    digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
    try:
        with open(ARTIFACT_GRANTS, encoding="utf-8") as f:
            entry = json.load(f).get(digest) or {}
    except (OSError, ValueError):
        return ""
    if entry.get("kind") != "create" or entry.get("instance") != name:
        return ""
    if entry.get("expires", 0) < _time.time():
        return ""
    return digest


def _former_keys(inst):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return [f.get("key", "") for f in (inst or {}).get("former_keys") or []
            if f.get("key") and str(f.get("until", "")) > now]


def deploy_target(given):
    """Which instance a deploy address names (RFC-0026 3.4).

    The current key, a key it answered under until recently, or its
    identity -- which never changes at all. Without the second, renaming
    anything would break every pipeline and every briefing carrying the
    address, which is the failure this platform has already paid for
    once (hub.bdt.joomp.de, 2026-08-23).

    Returns the given name unchanged when nothing matches: the caller's
    own checks then answer, and they answer the same way they always
    did for a name that is simply not here.
    """
    instances = load_instances()
    if given in instances:
        return given
    for key, inst in instances.items():
        if given == inst.get("id") or given in _former_keys(inst):
            return key
    return given


def _deploy_auth(name, allow_creation=False):
    """One indistinguishable answer for every failure (spec test 13).

    With `allow_creation` a live instance creation grant is accepted in
    place of a deploy token — the case where the instance does not exist
    yet and therefore cannot have a token (RFC-0019, Studio section).
    Returns (instance-or-{}, None) on success; the caller learns which
    of the two carried it from `g.creation_digest`.
    """
    key = _client_ip()
    if _deploy_blocked(key):
        return {"error": "too many attempts — wait a minute"}, 429
    named = bool(_re.fullmatch(r"[a-z0-9][a-z0-9-]*", name or ""))
    inst = load_instances().get(name) if named else None
    g.creation_digest = ""
    if inst and inst.get("channel") == "test" and _valid_deploy_token(name):
        _deploy_succeeded(key)
        return inst, None
    if allow_creation and named and not inst:
        digest = _valid_creation_grant(name)
        if digest:
            _deploy_succeeded(key)
            g.creation_digest = digest
            return {}, None
    _deploy_failed(key)
    return DENIED, 403


def _site_url(name, inst):
    """Where the instance itself answers, as the object page names it: its own
    name, else the automatic one, else the LAN port (`_entry_url`)."""
    address = (inst or {}).get("address", "")
    return f"https://{address}/" if address else _entry_url(name, inst)


def _entry_url(name, inst):
    auto = instance_auto_host(name, inst or {})
    if auto:
        return f"https://{auto}/"
    # `inst` can be empty when a creation failed — then there is no port
    # and no address to name, and saying so beats a 500
    port = (inst or {}).get("port")
    return (f"http://{request.host.split(':')[0]}:{port}/" if port else "")


# --------------------------------------------- backups (RFC-0029 D2)
# Read from three files beside the registry, which this container
# already mounts read-only. The rule they follow is the one D2 decided:
# each truth appears once, on the side that can verify it.
BACKUP_LAST = "/apps-registry/backup-last.json"
BACKUP_SCHEDULE = "/apps-registry/backup-schedule.json"
BACKUP_PULLS = "/apps-registry/backup-pulls"
BACKUP_CLASS = "/apps-registry/backup-class.json"
BACKUP_CLASS_WORDS = {
    "offsite": "außer Haus — Archive hier und eine Kopie auf einem anderen Gerät",
    "local": "nur lokal — die Archive liegen auf demselben Rechner; das schützt vor "
             "Bedienfehlern, nicht vor einem Plattenausfall",
    "none": "bewusst keine Sicherung",
}


def _backup_class():
    rec = _read_json(BACKUP_CLASS) or {}
    cls = rec.get("class") if rec.get("class") in BACKUP_CLASS_WORDS else ""
    return {"class": cls, "word": BACKUP_CLASS_WORDS.get(cls, ""),
            "reason": rec.get("reason", ""), "skip_test": bool(rec.get("skip_test"))}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _bytes_h(n):
    n = int(n or 0)
    return f"{n / 1048576:.0f} MB" if n >= 1048576 else f"{n / 1024:.0f} KB"


def _secs_h(n):
    n = int(n or 0)
    return f"{n} Sekunden" if n < 90 else f"{n // 60} Minuten {n % 60} Sekunden"


def _when(value):
    """A timestamp as a human reads it -- without mangling one that is
    not ISO.

    systemd reports its next run as "Sun 2026-09-06 03:36:00 UTC", and
    slicing that to 19 characters produced "Sun 2026-09-06 03:3" on the
    health page: a time cut off mid-minute, which is worse than no time
    at all because it looks like one.
    """
    s = str(value or "")
    if len(s) >= 19 and s[4] == "-" and s[7] == "-" and s[10] in "T ":
        return s[:19].replace("T", " ")
    return s


def backup_state():
    """What this node's backups are doing, for the health page.

    Deliberately says four different things, because they need four
    different answers: it is running, it worked, it failed, or nobody
    ever set this up. A page that only reports success cannot tell the
    last two apart -- and those are the two where somebody has to act.
    """
    last = _read_json(BACKUP_LAST) or {}
    sched = _read_json(BACKUP_SCHEDULE) or {}
    out = {"running": None, "last": None, "schedule": None, "pulls": [],
           "elsewhere": bool(sched),
           # RFC-0029 D1. The form appears only where there is a timer to
           # change: setting one up decides WHERE a copy of every secret
           # on this machine is written, and that stays a decision made
           # at the machine.
           "can_edit": bool(sched) and "server_admin" in caller_roles(),
           "at": sched.get("at", ""),
           "keep": sched.get("keep", 2),
           "off": bool(sched) and not sched.get("enabled"),
           # The sentence the schedule form owes its operator, and it
           # must carry THIS node's measured number -- never a general
           # one, which is always somebody else's machine (RFC-0029 D1,
           # Jörg's condition when he chose the fuller variant).
           "downtime": _secs_h(last.get("downtime_seconds"))
                       if last.get("downtime_seconds") is not None else "",
           "instances": last.get("instances"),
           "cls": _backup_class()}

    if last.get("state") == "running":
        started = last.get("started", "")
        try:
            began = datetime.fromisoformat(started)
            secs = (datetime.now(began.tzinfo) - began).total_seconds()
            out["running"] = {"since": _ago(secs)}
        except (TypeError, ValueError):
            out["running"] = {"since": "unbekannt"}
    elif last:
        # A record written before 0.1.74 has no `state` -- and it only
        # ever existed on success, because the old code recorded
        # nothing else. Defaulting to "ok" therefore reads such a file
        # correctly; defaulting to "failed" would have the page assert
        # a failure that never happened, which is precisely the kind of
        # claim D2 exists to prevent. (Seen on oaap-test the same day:
        # the card called a run "Fehlgeschlagen — kein Grund vermerkt"
        # that had in fact written an 1.6 GB archive.)
        out["last"] = {
            "ok": last.get("state", "ok") == "ok",
            "when": _when(last.get("finished")),
            "size": _bytes_h(last.get("bytes")),
            "instances": last.get("instances", "?"),
            "downtime": _secs_h(last.get("downtime_seconds")),
            "total": _secs_h(last.get("total_seconds")),
            "message": last.get("message", "kein Grund vermerkt"),
        }

    if sched.get("enabled"):
        out["schedule"] = {
            "at": sched.get("at", "?"),
            "next": _when(sched.get("next")),
            "target": sched.get("target", "?"),
            "keep": sched.get("keep", "?"),
        }

    try:
        names = sorted(os.listdir(BACKUP_PULLS))
    except OSError:
        names = []
    for fn in names:
        p = _read_json(os.path.join(BACKUP_PULLS, fn)) or {}
        if not p:
            continue
        gens = p.get("generations") or {}
        out["pulls"].append({
            "node": p.get("source_node", fn[:-5]),
            "ok": p.get("result") == "ok",
            "when": _when(p.get("finished")),
            "message": p.get("message", ""),
            "checksum": {"yes": "bestätigt", "already here": "unverändert"}.get(
                p.get("checksum_verified"), p.get("checksum_verified") or "–"),
            "generations": ", ".join(f"{k}: {v}" for k, v in gens.items()),
        })
    return out


def recent_deploys(limit=5):
    try:
        with open(DEPLOY_LOG, encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


@app.post("/deploy/<name>")
def deploy_hook(name):
    name = deploy_target(name)
    inst, err = _deploy_auth(name)
    if err:
        return inst, err
    rid = _uuid.uuid4().hex
    os.makedirs(SPOOL_QUEUE, exist_ok=True)
    tmp = os.path.join(SPOOL_DIR, f".req-{rid}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"id": rid, "instance": name,
                   "requested": datetime.now(timezone.utc).isoformat()}, f)
    os.replace(tmp, os.path.join(SPOOL_QUEUE, f"{rid}.json"))
    res_path = os.path.join(SPOOL_RESULTS, f"{rid}.json")
    deadline = _time.time() + DEPLOY_WAIT_SECONDS
    while _time.time() < deadline:
        if os.path.exists(res_path):
            try:
                with open(res_path, encoding="utf-8") as f:
                    res = json.load(f)
            finally:
                os.remove(res_path)
            body = {"ok": res.get("ok", False), "instance": name,
                    "deployment": rid, "state": "done",
                    "version": res.get("version", ""),
                    "revision": res.get("revision", ""),
                    "message": res.get("message", ""),
                    "url": _entry_url(name, inst)}
            return body, (200 if res.get("ok") else 502)
        _time.sleep(2)
    # The id is what makes the poll below answer about THIS deployment
    # rather than about whatever this instance did last (RFC-0024 §1).
    return {"ok": None, "instance": name, "deployment": rid, "state": "running",
            "message": "deployment is still running — poll GET "
                       f"/deploy/{name}/status?deployment={rid}"}, 202


# --------------------------------------- artifact deployment (RFC-0019)
# The deploy hook above fetches a recorded source. This pair lets a
# deployment bring its own package instead — for a private repository,
# that is the difference between the platform holding a foreign
# credential in cleartext and holding nothing at all.
#
# Three phases: announce (manifest + checksum + size) → the HOST decides
# and an upload grant is issued → the package is admitted only against
# that grant. The portal mints the upload token and sends only its
# digest to the host, exactly as it does for deploy tokens: the secret
# never reaches the spool.

ARTIFACT_GRANTS = "/apps-registry/artifact-grants.json"
ARTIFACT_MAX_BYTES = 256 * 1024 * 1024
SPOOL_UPLOADS = os.path.join(SPOOL_DIR, "uploads")


def _hook_base():
    ext = external_host()
    return f"https://{ext}" if ext else request.host_url.rstrip("/")


def _valid_upload_grant(name):
    """Is the presented bearer a live upload grant for this instance?

    Checked here only to refuse a stranger before 256 MB are streamed to
    disk. The authoritative check runs on the host, where the grant is
    also SPENT — the spool is data, not trust.
    """
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return ""
    digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
    try:
        with open(ARTIFACT_GRANTS, encoding="utf-8") as f:
            entry = json.load(f).get(digest) or {}
    except (OSError, ValueError):
        return ""
    if entry.get("kind") != "upload" or entry.get("instance") != name:
        return ""
    if entry.get("expires", 0) < _time.time():
        return ""
    return digest


@app.post("/deploy/<name>/announce")
def deploy_announce(name):
    name = deploy_target(name)
    # The one place that also accepts an instance creation grant: before
    # the instance exists there is no deploy token, so the operator's
    # single-use permission stands in for one (RFC-0019, Studio
    # section). Everything after this line is identical for both — the
    # creation is the same handshake, one level up.
    inst, err = _deploy_auth(name, allow_creation=True)
    if err:
        return inst, err
    data = request.get_json(silent=True) or {}
    manifest = data.get("manifest") or ""
    if not manifest.strip():
        return {"refused": "no_manifest",
                "message": "announce the complete oaap-app.yaml as 'manifest' "
                           "— the announcement is the contract the upload is "
                           "checked against"}, 422
    try:
        size = int(data.get("artifact_bytes") or 0)
    except (TypeError, ValueError):
        size = 0
    if size <= 0 or size > ARTIFACT_MAX_BYTES:
        return {"refused": "bad_size",
                "message": f"'artifact_bytes' must be the real ZIP size, at "
                           f"most {ARTIFACT_MAX_BYTES // (1024 * 1024)} MB"}, 422
    token = secrets.token_urlsafe(32)
    res = _queue_and_wait(name, {
        "action": "announce", "manifest": manifest,
        "artifact_sha256": (data.get("artifact_sha256") or "").strip().lower(),
        "artifact_bytes": size,
        "digest": hashlib.sha256(token.encode()).hexdigest(),
        "create_digest": g.get("creation_digest", ""),
    }, DEPLOY_WAIT_SECONDS)
    if res is None:
        return {"refused": "timeout",
                "message": "the node did not answer in time — try again"}, 504
    if not res.get("ok"):
        return {"refused": "rejected", "message": res.get("message", "")}, 422
    return {"ok": True,
            "upload_token": token,
            "upload_url": f"{_hook_base()}/deploy/{name}/artifact",
            "expires_in": 900,
            "message": res.get("message", "")}, 200


@app.put("/deploy/<name>/artifact")
def deploy_artifact(name):
    """Phase 3 — the package itself, admitted only by an upload grant."""
    key = _client_ip()
    if _deploy_blocked(key):
        return {"error": "too many attempts — wait a minute"}, 429
    digest = (_valid_upload_grant(name)
              if _re.fullmatch(r"[a-z0-9][a-z0-9-]*", name or "") else "")
    if not digest:
        _deploy_failed(key)
        return DENIED, 403
    _deploy_succeeded(key)
    declared = request.content_length or 0
    if declared > ARTIFACT_MAX_BYTES:
        return {"ok": False,
                "message": f"artifact exceeds "
                           f"{ARTIFACT_MAX_BYTES // (1024 * 1024)} MB"}, 413
    rid = _uuid.uuid4().hex
    os.makedirs(SPOOL_UPLOADS, exist_ok=True)
    up = os.path.join(SPOOL_UPLOADS, f"{rid}.zip")
    written = 0
    fd = os.open(up, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = request.stream.read(1 << 16)
                if not chunk:
                    break
                written += len(chunk)
                if written > ARTIFACT_MAX_BYTES:
                    raise ValueError("too large")
                out.write(chunk)
    except (ValueError, OSError):
        os.remove(up)
        return {"ok": False,
                "message": f"artifact exceeds "
                           f"{ARTIFACT_MAX_BYTES // (1024 * 1024)} MB"}, 413
    res = _queue_with_id(rid, name, {"action": "artifact", "digest": digest,
                                     "path": (request.args.get("path") or "").strip()},
                         DEPLOY_WAIT_SECONDS)
    if res is None:
        return {"ok": None, "instance": name, "deployment": rid,
                "state": "running",
                "message": "deployment is still running — poll GET "
                           f"/deploy/{name}/status?deployment={rid}"}, 202
    body = {"ok": res.get("ok", False), "instance": name,
            "deployment": rid, "state": "done",
            "version": res.get("version", ""),
            "revision": res.get("revision", ""),
            "message": res.get("message", ""),
            "url": _entry_url(name, load_instances().get(name) or {})}
    return body, (200 if res.get("ok") else 422)


@app.get("/deploy/<name>/status")
def deploy_status(name):
    """What became of a deployment (RFC-0024 §2).

    With `?deployment=<id>` this answers about THAT request. Without it,
    about the instance — but either way it now carries an explicit
    `state`, and a deployment still in flight is reported as such.

    That last part is the fix for a silent wrong answer: this endpoint
    used to return the instance's most recent log line, so a client
    polling after a 202 was handed the PREVIOUS deployment's success
    while its own was still building. It read `ok: true` and stopped
    looking.
    """
    name = deploy_target(name)
    inst, err = _deploy_auth(name)
    if err:
        return inst, err
    rid = (request.args.get("deployment") or "").strip()
    if rid and not _re.fullmatch(r"[0-9a-f]{6,64}", rid):
        return {"instance": name, "state": "unknown",
                "message": "malformed deployment id"}, 400

    for e in _in_flight(name):
        if rid and e["id"] != rid:
            continue
        if not rid and e["action"] not in DEPLOY_ACTIONS:
            continue
        if e["state"] == "stale":
            return {"instance": name, "deployment": e["id"], "ok": False,
                    "state": "done", "message": TIMED_OUT}, 200
        return {"instance": name, "deployment": e["id"], "state": e["state"],
                "since": e["since"],
                "message": ("deployment is running" if e["state"] == "running"
                            else "deployment is queued")}, 200

    entry = _log_entry(name, rid)
    if entry is None:
        return {"instance": name, "deployment": rid,
                "state": "unknown" if rid else "none",
                "message": ("no deployment with that id on this node" if rid
                            else "no deployment recorded yet")}, 200
    entry["state"] = "done"
    entry["url"] = _entry_url(name, inst)
    return entry, 200


@app.post("/deploy/<name>/cancel")
def deploy_cancel_hook(name):
    """Withdraw a deployment that has not started (RFC-0024 §5)."""
    name = deploy_target(name)
    inst, err = _deploy_auth(name)
    if err:
        return inst, err
    rid = (request.args.get("deployment") or "").strip()
    if not _re.fullmatch(r"[0-9a-f]{6,64}", rid or ""):
        return {"instance": name, "message": "name the deployment to withdraw "
                                             "as ?deployment=<id>"}, 400
    withdrawn, why, _started = _withdraw(name, rid)
    return ({"ok": withdrawn, "instance": name, "deployment": rid,
             "message": why}, 200 if withdrawn else 409)




# ---------------------------------------------------------------------------
# Store (admin only) — reads the configured source lists and offers
# one-click installation (runtime spec 2.6): the portal queues only the
# app id; the host-side worker resolves it against the configured
# sources itself and installs from what that lookup returns.

APPS_REGISTRY_DIR = "/apps-registry"
STORE_SOURCES_FILE = APPS_REGISTRY_DIR + "/store-sources.json"
INSTALL_WAIT_SECONDS = 120  # < gunicorn --timeout (150s)

# Store list rules live in store_view.py — merging, vocabulary, image
# paths and the filter defaults are decisions RFC-0012 makes, and they
# are readable and testable there without Flask around them.
from store_view import (AUDIENCE_LABEL, CATEGORY_LABEL, CLASS_LABEL,
                        MATURITY_LABEL, TRUST_LABEL, CARE_FILTER_LABEL,
                        annotate_care, care_matches, instance_care,
                        instance_matches, matches, merge_catalogue, options,
                        INSTANCE_SORT_LABEL, sort_instances, sort_links, sort_state)

def all_sources():
    """Every configured store source, in the object form of RFC-0012 §2.

    appctl.py is the authority — it migrates old {url, name} entries into
    this form and writes them back. The portal only reads, and reads
    tolerantly: an entry it cannot classify counts as unverified, which
    is the cautious direction to fall in.
    """
    try:
        with open(STORE_SOURCES_FILE, encoding="utf-8") as f:
            raw = json.load(f).get("sources", [])
    except (OSError, ValueError):
        return []
    out = []
    for i, s in enumerate(raw, 1):
        if not isinstance(s, dict) or not s.get("url"):
            continue
        trust = s.get("trust") if s.get("trust") in TRUST_LABEL else "unverified"
        out.append({"id": s.get("id") or f"quelle-{i}", "url": s["url"],
                    "name": s.get("name") or "", "trust": trust,
                    "trust_label": TRUST_LABEL[trust],
                    "origin": s.get("origin") or "",
                    "enabled": bool(s.get("enabled", True)),
                    "shipped": bool(s.get("shipped")),
                    "review": bool(s.get("review"))})
    return out


def configured_sources():
    """The enabled ones — what the store actually reads from."""
    return [s for s in all_sources() if s["enabled"]]


# A queued request is normally gone in a second or two; an install may
# take minutes while images are pulled. Anything still lying there after
# this long means nothing is draining the queue.
WORKER_STUCK_SECONDS = 600


def deploy_worker_state():
    """Is anything actually processing the spool? (oaap.core.host §2.4)

    The worker runs on the machine as a systemd path unit, so this
    container cannot ask systemd about it. It can see the symptom, and
    the symptom is the better test anyway: it catches a failed unit, a
    host without systemd, and a worker that dies on every request alike.

    Found on oaap-test, 2026-08-09: a burst of portal actions tripped
    systemd's start rate limit, the path unit went to 'failed', and the
    node kept accepting requests while processing none of them. Nothing
    anywhere said so — every page looked healthy, actions just quietly
    had no effect.
    """
    name = "Deploy-Worker"
    if not os.path.isdir(SPOOL_QUEUE):
        return {"name": name, "state": "unknown", "label": "Unbekannt",
                "detail": "Warteschlange nicht lesbar"}
    entries = _in_flight()
    if not entries:
        return {"name": name, "state": "ok", "label": "Gesund",
                "detail": "Warteschlange leer"}
    # Waiting and working are different symptoms and get different
    # verdicts (RFC-0024 §3). A request nobody picks up means the worker
    # is gone — that is the failure this check was built for. A build
    # that has been running for twelve minutes means the worker is fine
    # and busy; calling that "Steht" would send the operator to
    # systemctl for no reason.
    waiting = [e for e in entries if e["state"] == "queued"]
    running = [e for e in entries if e["state"] == "running"]
    stale = [e for e in entries if e["state"] == "stale"]
    if stale:
        return {"name": name, "state": "error", "label": "Steht",
                "detail": (f"{len(stale)} Anfrage(n) wurden angefangen und nie "
                           "abgeschlossen — der Worker ist mittendrin "
                           "ausgefallen. Sie werden beim nächsten Lauf als "
                           "fehlgeschlagen verbucht; auf der Maschine prüfen "
                           "mit 'systemctl status oaap-deployd.service'")}
    oldest_wait = max((e["since"] for e in waiting), default=0)
    if oldest_wait > WORKER_STUCK_SECONDS and not running:
        return {
            "name": name, "state": "error", "label": "Steht",
            "detail": (f"{len(waiting)} Anfrage(n) warten, die älteste seit "
                       f"{oldest_wait // 60} Minuten, und keine ist in "
                       "Arbeit — auf der Maschine prüfen mit 'systemctl "
                       "status oaap-deployd.path'; wieder in Gang bringen "
                       "mit 'systemctl reset-failed oaap-deployd.service "
                       "oaap-deployd.path && systemctl start "
                       "oaap-deployd.path'")}
    # Say WHAT is going on, not just how much: a running deployment is
    # the answer to "warum tut sich gerade nichts" (RFC-0024 §3).
    if running:
        r = running[0]
        detail = (f"{r['instance'] or 'Knoten'}: {r['action']} läuft seit "
                  f"{_ago(r['since'])}")
        if waiting:
            detail += f", {len(waiting)} weitere warten"
    else:
        detail = f"{len(waiting)} Anfrage(n) warten"
    return {"name": name, "state": "ok", "label": "Arbeitet", "detail": detail}


def pending_installs():
    """App ids with a queued/running store install (spool not yet done).

    Without this the store page offers "Installieren" again while the
    worker is still pulling images — a second click then fails
    (Jörgs Befund 2026-08-06)."""
    # Both directories: since RFC-0024 the worker moves a request it
    # has taken up out of the queue, so looking only there would call an
    # install "finished" the moment it actually STARTS.
    names = {e["instance"] for e in _in_flight() if e["action"] == "install"}
    # Same boundary as `installed` above. A name with no instance yet
    # cannot be attributed to a tenant and stays in: it is what keeps a
    # second click from colliding with a running install.
    known, mine = load_instances(), visible_instances()
    return {n for n in names if n not in known or n in mine}




def require_store():
    """Who may look at the catalogue and install from it.

    The node's administrator, or a tenant's — RFC-0022 §4 puts
    "install and remove app instances of their tenant" on
    `tenant_admin`, and a catalogue they cannot open makes that right
    unusable. What stays with the node operator is the SOURCE list
    (2.6): choosing where packages come from is a node decision, and a
    tenant may not add one.
    """
    if not (caller_roles() & {"server_admin", "tenant_admin"}):
        return ("Zugriff verweigert: der Store erfordert die Rolle "
                "server_admin oder tenant_admin."), 403
    return None


def require_store_sources():
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: Store-Quellen erfordern die Rolle "
                "server_admin."), 403
    return None


def _catalog_visible(apps):
    """A catalog's entries as THIS caller may see them (RFC-0050 §9).

    `visible_to` names tenants by label; absent = everybody. A
    tenant_admin sees what names their tenant, and nothing tells them
    that anything else exists (oaap.core.tenant 2.3 rule 2). A
    server_admin sees everything -- they install into any tenant -- with
    the filter shown; the host refuses an install into a tenant the
    entry does not name, whoever asks.
    """
    role, mine = caller_scope()
    if role == "server_admin":
        out = []
        for a in apps:
            if isinstance(a.get("visible_to"), list):
                a = dict(a, summary=("nur für " + ", ".join(a["visible_to"])
                                     + " · " + str(a.get("summary") or "")))
            out.append(a)
        return out
    label = tenant_label(mine) or "default"
    return [a for a in apps
            if not isinstance(a.get("visible_to"), list) or label in a["visible_to"]]


def store_catalogue():
    """Fetch every enabled source and merge it into one catalogue."""
    fetched, errors = [], []
    for src in configured_sources():
        try:
            if src["url"].startswith("catalog:"):
                # A catalog of this node (RFC-0050): the host copies its
                # list, without file paths, to where this container reads.
                # The id is checked, because it becomes a file name.
                if not _re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,62}[a-z0-9]",
                                     src["id"]):
                    raise ValueError("invalid source id")
                with open(os.path.join(APPS_REGISTRY_DIR,
                                       f"catalog-{src['id']}.json"),
                          encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("error"):
                    raise ValueError(str(data["error"]))
                data = dict(data, apps=_catalog_visible(data.get("apps") or []))
            else:
                r = requests.get(src["url"], timeout=4)
                r.raise_for_status()
                data = r.json()
        except (requests.RequestException, ValueError, OSError) as e:
            # Show the cause, not just the class — "ConnectionError"
            # alone hides whether it is DNS, routing, or TLS.
            errors.append({"name": src["name"] or src["id"], "url": src["url"],
                           "error": f"{type(e).__name__}: {str(e)[:300]}"})
            continue
        fetched.append((dict(src, name=src["name"] or data.get("name") or src["id"]),
                        data))
    # Through the boundary, like every other list in this portal: an
    # app installed in somebody else's tenant must not read as
    # "installed" here (oaap.core.tenant 2.3 rule 2). A server_admin
    # sees the node, so for them this is the whole registry.
    installed = {inst.get("app_id"): inst.get("version")
                 for inst in visible_instances().values()}
    entries = merge_catalogue(fetched, installed, pending_installs(),
                              node_profiles())
    # One read of the catalogue also serves the instance list for a while.
    _CATALOGUE_CACHE.update(at=_time.time(), versions={
        e["id"]: {"version": e["version"], "source_id": e["source"]["id"]}
        for e in entries})
    return entries, errors


# {app_id: {version, source_id}} -- what the instance list compares against.
# The versions are the same for every caller (only "installed" is not), so
# one copy serves all; it is refreshed by any store read and after a minute.
_CATALOGUE_CACHE = {"at": 0.0, "versions": {}}
CATALOGUE_CACHE_SECONDS = 60


def catalogue_versions():
    if _time.time() - _CATALOGUE_CACHE["at"] > CATALOGUE_CACHE_SECONDS:
        store_catalogue()
    return _CATALOGUE_CACHE["versions"]


def store_page(msg=None, msg_ok=True, status=200):
    entries, errors = store_catalogue()
    annotate_care(entries, visible_instances(),
                  (care_facts() or {}).get("images") or {})
    f = {
        "q": request.args.get("q", "").strip().lower(),
        "categories": request.args.get("categories", ""),
        "app_class": request.args.get("app_class", ""),
        "audience": request.args.get("audience", ""),
        "maturity": request.args.get("maturity", ""),
        "trust": request.args.get("trust", ""),
        "source": request.args.get("source", ""),
        "license": request.args.get("license", ""),
        "installed": request.args.get("installed", ""),
        "care": (request.args.get("care", "")
                 if request.args.get("care", "") in CARE_FILTER_LABEL else ""),
        "all_status": request.args.get("all_status") == "1",
        "all_profiles": request.args.get("all_profiles") == "1",
    }
    shown = [e for e in entries if matches(e, f)]
    care_counts = {"newer": sum(1 for e in entries if care_matches(e, "update")),
                   "security": sum(1 for e in entries if care_matches(e, "security"))}
    hidden_profile = sum(1 for e in entries if not e["profile_fit"])
    hidden_archived = sum(1 for e in entries if e["status"] == "archived")
    return page(STORE_BODY, "Store", "store", status=status,
                can_sources="server_admin" in caller_roles(),
                apps=shown, total=len(entries), errors=errors, f=f,
                filtered=any(v for k, v in f.items()
                             if k not in ("all_status", "all_profiles")),
                hidden_profile=hidden_profile, hidden_archived=hidden_archived,
                care_counts=care_counts, care_labels=CARE_FILTER_LABEL,
                opt_categories=options(entries, "categories", CATEGORY_LABEL),
                opt_class=options(entries, "app_class", CLASS_LABEL),
                opt_audience=options(entries, "audience", AUDIENCE_LABEL),
                opt_maturity=options(entries, "maturity", MATURITY_LABEL),
                trusts=[{"value": t, "label": TRUST_LABEL[t]}
                        for t in ("platform", "verified", "unverified")
                        if any(e["source"]["trust"] == t for e in entries)],
                sources=[{"value": s["id"], "label": s["name"]}
                         for s in {e["source"]["id"]: e["source"]
                                   for e in entries}.values()],
                licenses=sorted({e["license"] for e in entries if e["license"]}),
                profiles=node_profiles(),
                can_sideload="server_admin" in caller_roles(),
                sideload_on="sideload" in node_profiles(),
                msg=msg or request.args.get("msg"),
                msg_ok=msg_ok and request.args.get("err") is None)


STORE_FILTER_COOKIE = "oaap_store_filter"
STORE_FILTER_KEYS = ("q", "categories", "app_class", "audience", "maturity", "trust",
                     "source", "license", "installed", "care", "all_status",
                     "all_profiles")


@app.get("/store")
def store():
    """The store list. It remembers its filter (Jörg, 11.11.: "der Filter geht
    bei Rücksprüngen verloren") in a cookie of this browser; every way back
    from an app page goes to /store?back=1, which restores it. "alle zeigen"
    is a plain /store and clears it."""
    denied = require_store()
    if denied:
        return denied
    if request.args.get("back") == "1":
        saved = request.cookies.get(STORE_FILTER_COOKIE, "")
        keep = [(k, v) for k, v in _parse_qsl(saved) if k in STORE_FILTER_KEYS]
        extra = [(k, v) for k, v in request.args.items(multi=True)
                 if k in ("msg", "err")]
        q = _urlencode(keep + extra)
        return redirect("/store" + ("?" + q if q else ""), code=303)
    resp = make_response(store_page())
    cur = _urlencode([(k, v) for k, v in request.args.items(multi=True)
                      if k in STORE_FILTER_KEYS and v])
    resp.set_cookie(STORE_FILTER_COOKIE, cur, max_age=7 * 86400, path="/store",
                    httponly=True, samesite="Lax",
                    secure=request.headers.get("X-Forwarded-Proto", "https") == "https")
    return resp


SOURCE_WAIT_SECONDS = 20   # a small JSON file, no docker work


@app.get("/store/sources")
def store_sources():
    """Store sources in the portal (RFC-0012 §7) — closes step 4 of
    `portal-statt-cli.md`. The CLI keeps working unchanged."""
    denied = require_store_sources()
    if denied:
        return denied
    return page(STORE_SOURCES_BODY, "Store-Quellen", "store",
                sources=all_sources(), msg=request.args.get("msg"),
                msg_ok=request.args.get("err") is None)


@app.post("/store/sources")
def store_sources_change():
    denied = require_store_sources()
    if denied:
        return denied
    op = request.form.get("op", "")
    if op not in ("add", "remove", "enable", "disable", "rename", "trust"):
        return redirect("/store/sources?err=1&msg="
                        + quote("Unbekannte Aktion."), code=303)
    source_id = request.form.get("source_id", "").strip()
    # Removal names the source it claims to remove — a misdirected or
    # replayed request must not throw out a different list than the one
    # the operator was looking at (same rule as removing an instance).
    if op == "remove" and request.form.get("confirm", "") != source_id:
        return redirect("/store/sources?err=1&msg="
                        + quote("Entfernen nicht bestätigt."), code=303)
    res = _queue_and_wait("", {
        "action": "source", "op": op, "source_id": source_id,
        "url": request.form.get("url", "").strip(),
        "name": request.form.get("name", "").strip(),
        "origin": request.form.get("origin", "").strip(),
        "trust": request.form.get("trust", "").strip(),
    }, SOURCE_WAIT_SECONDS)
    if res is None:
        return redirect("/store/sources?err=1&msg="
                        + quote("Der Server hat nicht rechtzeitig geantwortet — "
                                "die Liste oben zeigt den tatsächlichen Stand."),
                        code=303)
    text = res.get("message", "unbekanntes Ergebnis")
    return redirect(f"/store/sources?msg={quote(text[0].upper() + text[1:])}"
                    + ("" if res.get("ok") else "&err=1"), code=303)


def _install_target():
    """Where a NEW instance from the store lands, said before the click.

    A server_admin on a multi-tenant node chooses, preset to the tenant
    whose address they are on (else `default`); a tenant_admin is told
    their own tenant. The host decides again (acting_tenant)."""
    if not multi_tenant():
        return {"choose": False, "label": ""}
    role, mine = caller_scope()
    tenants = load_tenants()
    if role == "server_admin":
        at, _face = request_place()
        opts = sorted(({"id": tid, "label": t.get("label", ""), "name": t.get("name", "")}
                       for tid, t in tenants.items()), key=lambda o: o["label"])
        return {"choose": True, "options": opts,
                "preset": at if at in tenants else default_tenant_id()}
    return {"choose": False, "label": tenant_label(mine) if mine else ""}


def _version_older(new, old):
    """Is `new` older than `old`? Numeric, 1.2.10 after 1.2.9, a release
    after its -pre (the host's rule, tenant_build.version_key)."""
    def key(v):
        core, _, pre = str(v).partition("-")
        nums = tuple(int(x) for x in core.split("."))
        parts = [(0, int(p), "") if p.isdigit() else (1, 0, p)
                 for p in (pre.split(".") if pre else [])]
        return nums + ((1,) if not pre else (0, tuple(parts)),)
    try:
        return key(new) < key(old)
    except (ValueError, TypeError):
        return False


def _app_instances(app_id, store_version=""):
    """The caller's own instances of one app, for the store's object page.

    Through the boundary like every other list (visible_instances), so a
    tenant sees its own and nothing of anybody else's. `via_test` is set
    for a production instance that has a test instance of the same app in
    the same tenant: its update goes through that one and then through
    promotion, and the host holds to the same rule.
    """
    mine = [(k, i) for k, i in sorted(visible_instances().items())
            if i.get("app_id") == app_id]
    rows = []
    for key, inst in mine:
        t = resolve_tenant(inst.get("tenant")) or ""
        via = None
        if inst.get("channel") == "production":
            for k2, i2 in mine:
                if (i2.get("channel") == "test" and not i2.get("rehearsal")
                        and (resolve_tenant(i2.get("tenant")) or "") == t):
                    via = {"key": k2, "name": local_name(k2, i2)}
                    break
        label = ("" if (not multi_tenant() or t == default_tenant_id())
                 else tenant_label(t))
        rows.append({"key": key, "name": local_name(key, inst),
                     "channel": inst.get("channel", ""),
                     "version": inst.get("version", "?"),
                     "tenant": label, "via_test": via,
                     # 0.1.328: newer than the store -- no "update" back
                     "ahead": bool(store_version) and _version_older(
                         store_version, inst.get("version", ""))})
    return rows


@app.get("/store/<source_id>/<app_id>")
def store_app(source_id, app_id, envelope=None):
    """Object page for one app (§6) — the reason the format carries
    presentation fields at all; without it they would be decoration."""
    denied = require_store()
    if denied:
        return denied
    entries, _errors = store_catalogue()
    a = next((e for e in entries
              if e["id"] == app_id and e["source"]["id"] == source_id), None)
    if not a:
        return redirect("/store?err=1&msg="
                        + quote("Diese App steht in keiner eingetragenen "
                                "Quelle (mehr)."), code=303)
    need = None
    if request.args.get("need") in ("administer", "tun"):
        upd = request.args.get("upd", "")
        nn = request.args.get("nn", "")
        own = visible_instances()
        need = {"update": upd if (upd and (own.get(upd) or {}).get("app_id") == a["id"]) else "",
                "new_name": nn if _re.fullmatch(r"[a-z0-9][a-z0-9-]*", nn or "") else "",
                "channel": "test" if request.args.get("ch") == "test" else "",
                "tenant": request.args.get("tn", "") if request.args.get("tn", "") in load_tenants() else "",
                "confirm_source": request.args.get("cs", "")
                if request.args.get("cs", "") == a["source"]["id"] else "",
                "can_confirm": "server_admin" in caller_roles(),
                "kind": request.args.get("need"),
                # the other question, already answered on the way here
                "administer_too": request.args.get("ca") == "1",
                "tun_too": request.args.get("ct") == "1"}
    return page(STORE_APP_BODY, a["name"], "store", a=a, need=need, envelope=envelope,
                instances=_app_instances(a["id"], a.get("version", "")),
                target=_install_target(),
                profiles=node_profiles(),
                msg=request.args.get("msg"),
                msg_ok=request.args.get("err") is None)


BULK_DIR_RO = APPS_REGISTRY_DIR + "/bulk"
BULK_ID = r"\d{8}-\d{6}-(update|promote|rebuild)"
BULK_TITLE = {"update": "Alle aktualisieren", "promote": "Alle getesteten übernehmen",
              "rebuild": "Alle neu bauen"}
BULK_INTRO = {
    "update": "Jede Instanz, für die der Store eine neuere Version hat — Test-Instanzen "
              "zuerst. Eine Produktiv-Instanz mit Test-Instanz wird nicht direkt "
              "aktualisiert: sie folgt mit „Alle getesteten übernehmen“, nachdem Du die "
              "Test-Instanz angesehen hast.",
    "promote": "Jede Produktiv-Instanz, deren Test-Instanz eine höhere Version läuft: "
               "genau die getesteten Bytes (Paket oder Commit) gehen produktiv.",
    "rebuild": "Jede Instanz, bei der die Karte „Abbild“ sagt, dass ein Neubau heilt — "
               "Test-Instanzen zuerst.",
}
BULK_STATE = {"planned": "geplant", "running": "läuft", "done": "fertig",
              "stopped": "angehalten", "failed": "fehlgeschlagen",
              "pending": "wartet", "ok": "erledigt"}
BULK_PLAN_WAIT = 90

BULK_PLAN_BODY = """
<a class="back" href="/store?back=1">← Zurück zum Store</a>
<div class="card">
  <h1 style="margin-top:0">{{ heading }}</h1>
  <p class="muted">{{ intro }} Der Lauf arbeitet eine Instanz nach der anderen ab,
     schreibt ein Protokoll und <strong>hält beim ersten Fehler an</strong> — auch wenn
     ein Update den Rahmen einer Produktiv-Instanz erweitern würde: das bestätigst Du
     einzeln im Store.</p>
  {% if err %}<p class="err">{{ err }}</p>{% endif %}
  {% if steps %}
  <table><tr><th>#</th><th>Instanz</th><th>Kanal</th><th>Version</th></tr>
  {% for st in steps %}<tr><td>{{ loop.index }}</td><td><a href="/instances/{{ st.instance }}">{{ st.name }}</a>
    {% if st.tenant %}<span class="badge muted">{{ st.tenant }}</span>{% endif %}
    {% if st.source_name %}<span class="muted">aus {{ st.source_name }}</span>{% endif %}</td>
    <td>{{ "Test" if st.channel == "test" else "Produktiv" }}</td>
    <td>{% if st.from != st.to %}{{ st.from }} → {{ st.to }}{% else %}{{ st.from }} (neu bauen){% endif %}</td></tr>{% endfor %}
  </table>
  <form method="post" action="/store/alle/{{ kind }}"
        onsubmit="this.querySelector('button').disabled=true">
    <button>{{ heading }} ({{ steps|length }}) starten</button>
  </form>
  {% elif not err %}<p>Nichts zu tun.</p>{% endif %}
  {% if notes %}<p class="muted">Nicht dabei:</p><ul class="muted">{% for n in notes %}<li>{{ n }}</li>{% endfor %}</ul>{% endif %}
</div>
"""

BULK_RUN_BODY = """
{% if job.state in ("planned", "running") %}<meta http-equiv="refresh" content="4">{% endif %}
<a class="back" href="/store/laeufe">← Alle Läufe</a>
<div class="card{% if job.state in ('stopped', 'failed') %} warn{% endif %}">
  <h1 style="margin-top:0">{{ heading }}</h1>
  <p><span class="badge {% if job.state == 'done' %}ok{% elif job.state in ('stopped', 'failed') %}todo{% else %}muted{% endif %}">{{ states.get(job.state, job.state) }}</span>
     <span class="muted">{{ done }}/{{ job.steps|length }} erledigt · gestartet {{ (job.started or job.created or '')[:16]|replace('T', ' ') }} UTC
     von {{ job.by }}{% if job.finished %} · beendet {{ job.finished[:16]|replace('T', ' ') }} UTC{% endif %}</span></p>
  {% if job.reason %}<p class="err">Angehalten bei {{ job.reason }}</p>{% endif %}
  <table><tr><th>#</th><th>Instanz</th><th>Version</th><th>Stand</th><th>Meldung</th></tr>
  {% for st in job.steps %}<tr><td>{{ loop.index }}</td>
    <td><a href="/instances/{{ st.instance }}">{{ st.name }}</a>{% if st.tenant %} <span class="badge muted">{{ st.tenant }}</span>{% endif %}</td>
    <td>{% if st.from != st.to %}{{ st.from }} → {{ st.to }}{% else %}{{ st.from }}{% endif %}</td>
    <td><span class="badge {% if st.state == 'ok' %}ok{% elif st.state == 'failed' %}todo{% else %}muted{% endif %}">{{ states.get(st.state, st.state) }}</span></td>
    <td class="muted">{{ st.message }}</td></tr>{% endfor %}
  </table>
  {% if job.state in ("planned", "running") %}
  <form method="post" action="/store/lauf/{{ job.id }}/stop"><button class="secondary">Nach dem laufenden Schritt anhalten</button></form>
  {% endif %}
</div>
"""

BULK_LIST_BODY = """
<a class="back" href="/store?back=1">← Zurück zum Store</a>
<div class="card"><h1 style="margin-top:0">Läufe</h1>
  {% if jobs %}<table><tr><th>Lauf</th><th>Art</th><th>Stand</th><th>Schritte</th><th>von</th></tr>
  {% for j in jobs %}<tr><td><a href="/store/lauf/{{ j.id }}">{{ j.id }}</a></td><td>{{ titles.get(j.kind, j.kind) }}</td>
    <td>{{ states.get(j.state, j.state) }}</td><td>{{ j.done }}/{{ j.total }}</td><td>{{ j.by }}</td></tr>{% endfor %}
  </table>{% else %}<p class="muted">Noch kein Lauf.</p>{% endif %}
</div>
"""


def _bulk_job_visible(job):
    return bool(job) and ("server_admin" in caller_roles()
                          or job.get("by") == request.headers.get("X-OAAP-User", ""))


@app.get("/store/alle/<kind>")
def store_bulk_plan(kind):
    """The plan of a bulk run -- made by the node, shown before anything runs."""
    denied = require_store()
    if denied:
        return denied
    if kind not in BULK_TITLE:
        return redirect("/store?back=1", code=303)
    res = _queue_and_wait("", {"action": "bulk", "op": "plan", "kind": kind},
                          BULK_PLAN_WAIT)
    d = (res or {}).get("detail") or {}
    err = ("Der Knoten hat nicht rechtzeitig geantwortet — gleich noch einmal versuchen."
           if res is None else ("" if res.get("ok") else res.get("message", "")))
    return page(BULK_PLAN_BODY, BULK_TITLE[kind], "store", kind=kind,
                heading=BULK_TITLE[kind], intro=BULK_INTRO[kind], err=err,
                steps=d.get("steps") or [], notes=d.get("notes") or [])


@app.post("/store/alle/<kind>")
def store_bulk_start(kind):
    denied = require_store()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if kind not in BULK_TITLE:
        return redirect("/store?back=1", code=303)
    res = _queue_and_wait("", {"action": "bulk", "op": "start", "kind": kind},
                          BULK_PLAN_WAIT)
    jid = str(((res or {}).get("detail") or {}).get("job") or "")
    if res and res.get("ok") and _re.fullmatch(BULK_ID, jid):
        return redirect(f"/store/lauf/{jid}", code=303)
    if _re.fullmatch(BULK_ID, jid):     # one is already running: show it
        return redirect(f"/store/lauf/{jid}", code=303)
    return page(BULK_PLAN_BODY, BULK_TITLE[kind], "store", kind=kind,
                heading=BULK_TITLE[kind], intro=BULK_INTRO[kind],
                err=(res or {}).get("message") or "Der Knoten hat nicht geantwortet.",
                steps=[], notes=((res or {}).get("detail") or {}).get("notes") or [])


@app.get("/store/lauf/<jid>")
def store_bulk_run(jid):
    denied = require_store()
    if denied:
        return denied
    job = (_read_json(f"{BULK_DIR_RO}/{jid}.json")
           if _re.fullmatch(BULK_ID, jid) else None)
    if not _bulk_job_visible(job):
        return redirect("/store/laeufe", code=303)
    done = sum(1 for st in job.get("steps") or [] if st.get("state") == "ok")
    return page(BULK_RUN_BODY, BULK_TITLE.get(job.get("kind"), "Lauf"), "store",
                job=job, done=done, states=BULK_STATE,
                heading=BULK_TITLE.get(job.get("kind"), "Lauf") + " — " + jid)


@app.post("/store/lauf/<jid>/stop")
def store_bulk_stop(jid):
    denied = require_store()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if _re.fullmatch(BULK_ID, jid):
        _queue_and_wait("", {"action": "bulk", "op": "stop", "job": jid}, 30)
    return redirect(f"/store/lauf/{jid}", code=303)


@app.get("/store/laeufe")
def store_bulk_list():
    denied = require_store()
    if denied:
        return denied
    jobs = []
    try:
        names = sorted(os.listdir(BULK_DIR_RO), reverse=True)
    except OSError:
        names = []
    for n in names:
        if not (n.endswith(".json") and _re.fullmatch(BULK_ID, n[:-5])):
            continue
        j = _read_json(f"{BULK_DIR_RO}/{n}")
        if _bulk_job_visible(j):
            steps = j.get("steps") or []
            jobs.append({"id": j.get("id"), "kind": j.get("kind"), "state": j.get("state"),
                         "by": j.get("by", ""), "total": len(steps),
                         "done": sum(1 for st in steps if st.get("state") == "ok")})
    return page(BULK_LIST_BODY, "Läufe", "store", jobs=jobs[:30], titles=BULK_TITLE,
                states=BULK_STATE)


@app.post("/store/install")
def store_install():
    denied = require_store()
    if denied:
        return denied
    app_id = request.form.get("app_id", "").strip()
    source_id = request.form.get("source_id", "").strip()

    def back(text, ok=True):
        where = f"/store/{source_id}/{app_id}" if source_id and app_id else "/store"
        return redirect(f"{where}?msg={quote(text)}"
                        + ("" if ok else "&err=1"), code=303)

    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", app_id):
        return store_page("Ungültige App-Kennung.", msg_ok=False, status=400)
    # Queue for the host worker. The request names the app id and the
    # source the user was looking at — never a package URL or a version:
    # the worker resolves both against the CONFIGURED sources on the
    # host (spec 2.6, RFC-0012 §3). Picking among the sources the
    # server_admin already chose is all a request can do; the spool is
    # data, not trust.
    confirm = request.form.get("confirm_source", "").strip()
    src = next((s for s in configured_sources() if s["id"] == source_id), None)
    if source_id and not src:
        return store_page("Diese Store-Quelle ist auf diesem Knoten nicht "
                          "(mehr) eingetragen.", msg_ok=False, status=400)
    if src and src["trust"] == "unverified" and confirm != source_id:
        return back("Nicht bestätigt: " + (src["name"] or source_id)
                    + " ist eine ungeprüfte Quelle. Bitte das Häkchen setzen.",
                    ok=False)
    # One instance to update, or a name for a new one -- never a guess
    # from the app id alone (that made a second instance instead of
    # updating the first). The host judges both again.
    update = request.form.get("update", "").strip()
    new_name = request.form.get("name", "").strip().lower()
    # I-61: the dialog always asks for a NEW instance; an empty name is the
    # app id, judged against the chosen tenant below and again on the host.
    if request.form.get("new") and not new_name and not update:
        new_name = app_id
    # A name on the FIRST install too: "mg" instead of the app id
    # (Jörg 2026-11-13) -- a name of its own is a new instance by name.
    wants_new = (bool(request.form.get("new"))
                 or bool(new_name and new_name != app_id)) and not update
    if not wants_new:
        new_name = ""
    # The tenant of a new instance: a server_admin's choice only; the
    # host judges it again. Anyone else installs into their own tenant.
    want_tenant = request.form.get("tenant", "").strip()
    if update or "server_admin" not in caller_roles() or want_tenant not in load_tenants():
        want_tenant = ""
    own = visible_instances()
    if want_tenant:
        own = {k: i for k, i in own.items() if resolve_tenant(i.get("tenant")) == want_tenant}
    if update:
        if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", update) \
                or (own.get(update) or {}).get("app_id") != app_id:
            return back("Diese Instanz gibt es nicht (mehr) oder sie gehört "
                        "zu einer anderen App.", ok=False)
    elif wants_new:
        if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", new_name):
            return back("Name der neuen Instanz: Kleinbuchstaben, Ziffern, "
                        "Bindestriche.", ok=False)
        if any(local_name(k, i) == new_name for k, i in own.items()):
            return back(f"Eine Instanz '{new_name}' gibt es schon — zum "
                        "Aktualisieren nimm den Knopf in der Liste.", ok=False)
    rid = _uuid.uuid4().hex
    os.makedirs(SPOOL_QUEUE, exist_ok=True)
    tmp = os.path.join(SPOOL_DIR, f".req-{rid}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"id": rid, "instance": new_name if wants_new else app_id,
                   "app_id": app_id,
                   **({"update": update} if update else {}),
                   **({"new": True} if wants_new else {}),
                   **({"tenant": want_tenant} if want_tenant else {}),
                   "action": "install",
                   "source_id": source_id, "confirm_source": confirm,
                   # oaap.core.authorization 2.10: the operator's yes to an
                   # app that administers its tenant's grants, naming the
                   # app. Sent only by a server_admin; the host checks the
                   # actor's record again and ignores it for anyone else.
                   **({"confirm_administer": app_id}
                      if (request.form.get("confirm_administer") == app_id
                          and "server_admin" in caller_roles()) else {}),
                   # RFC-0060 stage 4: the operator's yes to a tunnel, naming
                   # the app; the host checks the actor's record again.
                   **({"confirm_tun": app_id}
                      if (request.form.get("confirm_tun") == app_id
                          and "server_admin" in caller_roles()) else {}),
                   # I-43: the tick under the widenings, as their fingerprint.
                   **({"confirm_envelope": request.form.get("confirm_envelope")}
                      if update and _re.fullmatch(r"[0-9a-f]{16}",
                                                  request.form.get("confirm_envelope") or "")
                      else {}),
                   # Only "test" is a choice; anything else is production.
                   # The host decides again, and an existing instance keeps
                   # the channel it has (RFC-0050 4).
                   "channel": ("test" if request.form.get("channel") == "test"
                               else "production"),
                   "by": request.headers.get("X-OAAP-User", "?"),
                   "requested": datetime.now(timezone.utc).isoformat()}, f)
    os.replace(tmp, os.path.join(SPOOL_QUEUE, f"{rid}.json"))
    res_path = os.path.join(SPOOL_RESULTS, f"{rid}.json")
    deadline = _time.time() + INSTALL_WAIT_SECONDS
    while _time.time() < deadline:
        if os.path.exists(res_path):
            try:
                with open(res_path, encoding="utf-8") as f:
                    res = json.load(f)
            finally:
                os.remove(res_path)
            if res.get("ok"):
                v = res.get("version", "")
                return back(f"'{app_id}' wurde installiert"
                            + (f" (Version {v})" if v else "")
                            + " — die Kachel erscheint im Launchpad.")
            if res.get("needs") in ("confirm_administer", "confirm_tun"):
                # Not a failure to report, a question to ask: the object
                # page shows what the app's key can and cannot do, and --
                # to a server_admin -- the same install once more with the
                # tick box. The form state travels in the link.
                where = f"/store/{source_id}/{app_id}" if source_id else "/store"
                return redirect(where + "?need="
                                + ("tun" if res.get("needs") == "confirm_tun" else "administer")
                                + ("&ca=1" if request.form.get("confirm_administer") == app_id else "")
                                + ("&ct=1" if request.form.get("confirm_tun") == app_id else "")
                                + (f"&upd={quote(update)}" if update else "")
                                + (f"&nn={quote(new_name)}" if wants_new else "")
                                + (f"&tn={quote(want_tenant)}" if want_tenant else "")
                                + ("&ch=test" if request.form.get("channel") == "test" else "")
                                + (f"&cs={quote(confirm)}" if confirm else ""), code=303)
            if (res.get("needs") == "confirm_envelope" and update
                    and _re.fullmatch(r"[0-9a-f]{16}", str(res.get("fingerprint") or ""))):
                # I-43: the update would widen what a production instance
                # may do. Ask here, naming every widening; the tick sends
                # back the fingerprint of exactly these lines, so a yes
                # never covers a package that widens something else.
                return store_app(source_id, app_id, envelope={
                    "update": update, "update_name": local_name(update, own.get(update) or {}),
                    "notes": [str(n) for n in (res.get("notes") or [])][:30],
                    "fingerprint": res["fingerprint"], "confirm_source": confirm,
                    "confirm_administer": (app_id if request.form.get("confirm_administer")
                                           == app_id else "")})
            return back(f"Installation von '{app_id}' fehlgeschlagen: "
                        f"{res.get('message', 'unbekannter Fehler')}", ok=False)
        _time.sleep(2)
    return back(f"Die Installation von '{app_id}' läuft noch — das Ergebnis "
                "erscheint im Deploy-Protokoll auf der Gesundheitsseite.")


# ---------------------------------------------------------------------------
# App-instance visibility (RFC-0007) and configuration (spec 2.3/2.4.3)
# — server_admin only. /apps-registry
# is mounted read-only in this container (like the store install above),
# so a change is queued to the host-side worker (appctl.py
# process-deploys), which updates the registry, regenerates that
# instance's Caddy site(s) and reloads the gateway.

RENAME_WAIT_SECONDS = 90   # recreates the containers and the network
VISIBILITY_WAIT_SECONDS = 20  # registry+Caddy+reload only, no docker work
LINK_WAIT_SECONDS = 30  # creates/removes a network and connects containers
ENDPOINT_WAIT_SECONDS = 90  # recreates the instance's containers with a port map


def _instance_groups(inst):
    return (inst.get("visibility") or {}).get("groups") or []


RESERVED_ENV = {"OAAP_APP_SECRET"}  # platform-owned, never operator-editable


# The host's view of configuration values (appctl.CONFIG_VIEW).
#
# Until 0.1.100 this read `/apps-registry/<key>/instance.env` -- where the
# file lived until RFC-0026 moved instance data into the tenant tree. The
# portal has no mount there and must not get one, so every value read as
# EMPTY, and saving sent the empty fields back: whatever the operator did
# not retype was wiped (found 2026-09-15 on oaap-test; it had already
# emptied values on oaapx01). The fourth reader of a moved identifier --
# see ARTIFACT_INDEX for the third.
CONFIG_VIEW = "/apps-registry/config-values.json"


def _config_view(name):
    """What the host reported for this instance, or None if it did not.

    None is not "no values". A missing view must never render as empty
    fields that a save would then write back -- the card offers no save.
    """
    try:
        with open(CONFIG_VIEW, encoding="utf-8") as f:
            mine = (json.load(f).get("instances") or {}).get(name)
    except (OSError, ValueError, AttributeError):
        return None
    return mine if isinstance(mine, dict) else None


# What the platform's own storage can carry (spec oaap.apps.runtime 2.8).
#
# The alphabet is the whole point. A value typed by a person comes from
# wherever they got it, and a password generator's output routinely
# carries ';' (which a list-valued key refuses), '=' or whitespace
# (which the line-based env file cannot hold safely). 32 bytes of
# randomness in url-safe base64 has none of those: it is safe in an env
# file, in a ';'-list, in a URL and on a command line.
GENERATED_BYTES = 32
import gen_values  # noqa: E402  (RFC-0079: the host's build step uses it too)


def generated_value(kind="token"):
    """A fresh value of the kind the app's manifest declares (`token`,
    `vapid`); the same function the host's build step calls."""
    return gen_values.generate(gen_values.kind_of(kind) or "token")


def _instance_config(name, inst, fresh=None, typed=None):
    """Declared config keys with their current values (spec 2.4.3).

    Values come from the host's view (_config_view), never from a file
    in the tenant tree. Instances installed before config recording fall
    back to the keys the host found in instance.env and are treated as
    secret, so an unclassified value is never rendered into a page.

    `fresh` is (key, value) for a value the node has just produced. That
    ONE key is rendered readable, because a generated secret nobody can
    read is lost to whoever has to hand it to the other side; every
    other secret stays write-only. `typed` keeps the operator's other
    entries across the round trip.
    """
    fresh_key, fresh_value = fresh or ("", "")
    view = _config_view(name) or {}
    values = view.get("values") or {}
    is_set = set(view.get("set") or [])
    declared = inst.get("config")
    if declared is None:
        declared = [{"key": k, "label": k, "secret": True}
                    for k in (view.get("keys") or []) if k not in RESERVED_ENV]
    rows = []
    for c in declared:
        key = c["key"]
        if key in RESERVED_ENV:
            continue
        secret = bool(c.get("secret"))
        multiline = bool(c.get("multiline"))
        is_file = bool(c.get("file"))
        # The view carries no secret value at all, so there is nothing to
        # show for one and nothing to compare a submission against.
        stored = "" if secret else str(values.get(key, ""))
        shown = ("" if secret else
                 (iv.value_to_lines(stored) if multiline else stored))
        if typed is not None and key in typed and key != fresh_key:
            shown = typed[key]
        rows.append({
            "key": key, "label": c.get("label") or key, "secret": secret,
            "multiline": multiline, "file": is_file,
            # Only where the app said its value is its own to define
            # (spec 2.8) -- never on a field holding somebody else's
            # credential, where a generated value is a wrong answer.
            # RFC-0079: the kind, "" for no (`token`, `vapid`)
            "generate": gen_values.kind_of(c.get("generate")),
            "fresh": key == fresh_key,
            "is_set": key in is_set,
            # What is stored, as the host reported it. Saving sends only a
            # field whose submission differs from this (_config_changes).
            "stored": stored,
            # a secret value never leaves the server, not even prefilled
            "value": fresh_value if key == fresh_key else shown,
        })
    return rows


INSTANCES_FILTER_COOKIE = "oaap_instances_filter"
INSTANCES_FILTER_KEYS = ("q", "state", "channel", "tenant", "care", "sort", "dir")


@app.get("/instances")
def instances_list():
    """The instance list. Like the store it remembers its filter (Jörg,
    23.11.: "Filter wählen, Instanz bearbeiten, zurück -- Filter weg") in a
    cookie of this browser; every way back from an instance page and every
    redirect after an action goes to /instances?back=1, which restores it.
    A plain /instances (menu, "Zurücksetzen") clears it."""
    denied = require_user_admin()
    if denied:
        return denied
    if request.args.get("back") == "1":
        saved = request.cookies.get(INSTANCES_FILTER_COOKIE, "")
        keep = [(k, v) for k, v in _parse_qsl(saved) if k in INSTANCES_FILTER_KEYS]
        extra = [(k, v) for k, v in request.args.items(multi=True)
                 if k in ("msg", "err")]
        q = _urlencode(keep + extra)
        return redirect("/instances" + ("?" + q if q else ""), code=303)
    resp = make_response(instances_page())
    cur = _urlencode([(k, v) for k, v in request.args.items(multi=True)
                      if k in INSTANCES_FILTER_KEYS and v])
    resp.set_cookie(INSTANCES_FILTER_COOKIE, cur, max_age=7 * 86400, path="/instances",
                    httponly=True, samesite="Lax",
                    secure=request.headers.get("X-Forwarded-Proto", "https") == "https")
    return resp


def instances_page():
    role, mine = caller_scope()
    rows = []
    shown = sorted(visible_instances().items())
    # status: the record for the sleeping ones, one probe round for the rest
    probed = fleet_view.probe_all(
        [(n, i) for n, i in shown if not _sleep_status(i)], _instance_probe)
    catalogue = catalogue_versions()
    images = (care_facts() or {}).get("images") or {}
    for name, inst in shown:
        groups = _instance_groups(inst)
        channel = inst.get("channel", "production")
        st = _sleep_status(inst) or probed.get(name) or ("unknown", "Unbekannt", "")
        rows.append({
            "key": name, "name": local_name(name, inst),
            "url": _site_url(name, inst),
            "status": {"state": st[0], "label": st[1], "detail": st[2]},
            "maintenance": bool(inst.get("maintenance")),
            "app_name": inst.get("app_name", name),
            "version": inst.get("version", "?"),
            "channel": channel, "channel_label": CHANNEL_LABELS.get(channel, channel),
            "visibility_label": "Alle" if not groups else "Gruppen: " + ", ".join(groups),
            "tile_visible": iv.tile_visible(inst),
            "tile_mode": iv.tile_mode(inst),
            "tenant": tenant_label(resolve_tenant(inst.get("tenant"))),
            # RFC-0030: eine Generalprobe darf in einer Liste nie wie
            # eine gewoehnliche Produktiv-Instanz aussehen.
            "rehearsal": iv.rehearsal_view(inst),
            # Update im Store / offene Sicherheitsmeldungen im Abbild
            "app_id": inst.get("app_id", ""),
            "care": instance_care(name, inst, catalogue, images),
        })
    f = {"q": request.args.get("q", "").strip().lower(),
         "state": request.args.get("state", ""),
         "channel": request.args.get("channel", ""),
         "tenant": request.args.get("tenant", ""),
         "care": (request.args.get("care", "")
                  if request.args.get("care", "") in CARE_FILTER_LABEL else "")}
    opt_state = sorted({(r["status"]["state"], r["status"]["label"]) for r in rows},
                       key=lambda s: s[1])
    opt_channel = sorted({(r["channel"], r["channel_label"]) for r in rows})
    opt_tenant = sorted({r["tenant"] for r in rows if r["tenant"]})
    care_counts = {"newer": sum(1 for r in rows if r["care"]["newer"]),
                   "security": sum(1 for r in rows if r["care"]["open"])}
    total = len(rows)
    rows = [r for r in rows if instance_matches(r, f)]
    sort, desc = sort_state(request.args)
    rows = sort_instances(rows, sort, desc)
    if not (multi_tenant() and role == "server_admin"):
        sort_cols = {k: v for k, v in INSTANCE_SORT_LABEL.items() if k != "tenant"}
    else:
        sort_cols = INSTANCE_SORT_LABEL
    heads = sort_links(list(request.args.items(multi=True)), sort, desc)
    pending = pending_installs()
    installing = [{"name": e["instance"], "state": e["state"], "since": e["since"]}
                  for e in _in_flight() if e["action"] == "install" and e["instance"] in pending]
    return page(INSTANCES_LIST_BODY, "Instanzen", "instances", instances=rows,
                total=total, installing=installing, f=f, filtered=any(f.values()),
                opt_state=opt_state, opt_channel=opt_channel, opt_tenant=opt_tenant,
                care_counts=care_counts, care_labels=CARE_FILTER_LABEL,
                heads=heads, sort_cols=sort_cols, sort=sort, desc=desc,
                can_create="dev" in node_profiles(),
                show_tenant=multi_tenant() and role == "server_admin",
                scope_note=(tenant_name(mine) if role == "tenant_admin"
                            and multi_tenant() else ""),
                grants=_open_creation_grants(),
                grant_minutes=CREATE_GRANT_MINUTES,
                msg=request.args.get("msg"), error=request.args.get("err"))


# --- instance creation grant (RFC-0019, Studio section) --------------------
# Before an instance exists there is no deploy token, so the one step
# Studio cannot do with a pasted token is the first one. Instead of
# giving Studio a standing permission, `server_admin` hands it a
# single-use one for exactly one name — spendable, not held.

CREATE_GRANT_MINUTES = 30  # mirrors appctl.CREATE_GRANT_TTL


def _open_creation_grants():
    """Which creation grants are open, for the list page.

    Names and remaining time only — never the digest. What is shown here
    is what an administrator has to be able to revoke, not a credential.
    """
    try:
        with open(ARTIFACT_GRANTS, encoding="utf-8") as f:
            grants = json.load(f)
    except (OSError, ValueError):
        return []
    now = _time.time()
    role, mine = caller_scope()
    out = []
    for entry in grants.values():
        if entry.get("kind") != "create" or entry.get("expires", 0) <= now:
            continue
        # A permit names the tenant it was issued for (spec 1.4), which
        # is exactly what makes it filterable here: a tenant_admin must
        # not learn that a name is spoken for in somebody else's tenant.
        held = resolve_tenant((entry.get("payload") or {}).get("tenant"))
        if role != "server_admin" and held != mine:
            continue
        payload = entry.get("payload") or {}
        out.append({"instance": (payload.get("name")
                                 or entry.get("instance", "")),
                    "key": entry.get("instance", ""),
                    "minutes": max(1, int((entry["expires"] - now) // 60)),
                    "tenant": tenant_label(held)})
    return sorted(out, key=lambda e: e["instance"])


@app.post("/instances/grant")
def instance_grant():
    denied = require_user_admin()
    if denied:
        return denied
    name = (request.form.get("name") or "").strip().lower()
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        return redirect("/instances?back=1&err="
                        + quote("Instanzname: Kleinbuchstaben, Ziffern, Bindestriche."),
                        code=303)
    if request.form.get("op") == "revoke":
        res = _queue_and_wait(name, {"action": "grant", "op": "revoke"},
                              TOKEN_WAIT_SECONDS)
        if res is None:
            return redirect("/instances?back=1&err="
                            + quote("Der Widerruf läuft noch — bitte gleich erneut prüfen."),
                            code=303)
        return redirect(f"/instances?back=1&{'msg' if res.get('ok') else 'err'}="
                        + quote(res.get("message", "")), code=303)
    if name in load_instances():
        # Instance names are unique per NODE, not per tenant — a name
        # already taken cannot be hidden from a tenant_admin without
        # failing later and more confusingly. So it is said plainly, and
        # without saying whose it is: the collision is the fact, the
        # owner is not.
        if name in visible_instances():
            err = (f"Eine Instanz namens „{name}“ gibt es schon — "
                   "sie braucht ein Deploy-Token, keine Anlege-Erlaubnis.")
        else:
            err = (f"Der Name „{name}“ ist auf diesem Knoten schon vergeben — "
                   "bitte einen anderen wählen.")
        return redirect("/instances?back=1&err=" + quote(err), code=303)
    # Same shape as the deploy token: the portal mints the secret and
    # hands the host only its digest, so the readable value never
    # touches the spool or the filesystem.
    grant = secrets.token_urlsafe(32)
    # The tenant travels as a wish and is decided on the host from the
    # issuer's own record — the same rule as everywhere else, checked
    # where the user store actually is (spec 2.3 rule 3).
    res = _queue_and_wait(name, {
        "action": "grant", "op": "create",
        "digest": hashlib.sha256(grant.encode()).hexdigest(),
        "tenant": request.form.get("tenant", ""),
    }, TOKEN_WAIT_SECONDS)
    if res is None:
        return redirect("/instances?back=1&err="
                        + quote("Die Ausstellung läuft noch — bitte gleich erneut prüfen."),
                        code=303)
    if not res.get("ok"):
        return redirect("/instances?back=1&err="
                        + quote(res.get("message", "Erlaubnis konnte nicht ausgestellt werden.")),
                        code=303)
    # Rendered directly, NOT via Post/Redirect/Get — see TOKEN_SHOW_BODY.
    return page(GRANT_SHOW_BODY, f"Anlege-Erlaubnis {name}", "instances",
                name=name, grant=grant, minutes=CREATE_GRANT_MINUTES,
                hook_url=_hook_url(name))


# --- creating a test instance from the portal (RFC-0011, profile `dev`) ---
# The store's one-click install (2.6) stays untouched and available on
# every node. What the profile adds here is the development case: a test
# instance, optionally from a repository no store list carries yet.

CREATE_WAIT_SECONDS = 120  # clone + build + start, like a store install


def _store_apps():
    """Every app the configured store sources list, for the create form.

    Same catalogue as the store page, so both agree with the host on
    which source wins for an app id (RFC-0012 §3). Showing two entries
    for one id would only invite a choice the host would then overrule.
    """
    return [{"id": e["id"], "name": e["name"], "version": e["version"],
             "source": e["source"]["name"], "source_id": e["source"]["id"],
             "trust": e["source"]["trust"],
             "trust_label": e["source"]["trust_label"]}
            for e in store_catalogue()[0]]


def _require_dev_node():
    """Guard for the create path — the profile is checked twice.

    Here for a readable answer, and again on the host, where the
    decision actually is: the spool is data, not trust.

    A tenant_admin may create instances too (oaap.core.tenant 2.3) --
    the host puts the new one in THEIR tenant, so a workbench node with
    several tenants does not become a way into somebody else's.
    """
    denied = require_user_admin()
    if denied:
        return denied
    if "dev" not in node_profiles():
        return ("Dieser Knoten hat kein Profil 'dev'. Instanzen aus dem "
                "Portal anzulegen ist eine Entwicklungshandlung und deshalb "
                "an das Profil gebunden (RFC-0011) — setzen mit "
                "'sudo oaap node add-profile dev' auf der Maschine.", 403)
    return None


@app.get("/instances/new")
def instance_new_form():
    denied = _require_dev_node()
    if denied:
        return denied
    return page(INSTANCE_NEW_BODY, "Instanz anlegen", "instances",
                store_apps=_store_apps(), error=request.args.get("err"))


@app.post("/instances/new")
def instance_new():
    denied = _require_dev_node()
    if denied:
        return denied
    from_ = request.form.get("from", "store")
    app_id = request.form.get("app_id", "").strip()
    url = request.form.get("url", "").strip()
    name = request.form.get("name", "").strip().lower()
    if from_ == "store" and not app_id:
        return _new_error("Bitte eine App aus dem Store wählen.")
    if from_ == "git" and not url:
        return _new_error("Bitte die Git-URL des Repositories angeben.")
    upload = request.files.get("artifact") if from_ == "artifact" else None
    if from_ == "artifact":
        if not upload or not upload.filename:
            return _new_error("Bitte ein ZIP-Paket auswählen.")
        if not name:
            # the manifest inside would answer this, but reading it here
            # would mean unpacking an untrusted archive in the portal —
            # that job belongs to the host, which is why it asks instead
            return _new_error("Für den Paket-Weg bitte einen Instanznamen angeben.")
    # An instance name derived from a Git URL would be a guess; the app
    # id from the manifest is the honest default, so the host decides it
    # when the field is left empty.
    if name and not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        return _new_error("Instanzname: Kleinbuchstaben, Ziffern, Bindestriche.")
    # Only within what this caller may see: since RFC-0025 an instance
    # name belongs to a tenant, so another customer holding `viewer`
    # says nothing about whether this one may. The host decides for real
    # -- it composes the key and refuses a collision there -- but
    # answering here saves a round trip through the queue.
    if name and any(local_name(k, i) == name
                    for k, i in visible_instances().items()):
        return _new_error(f"Eine Instanz namens '{name}' gibt es bereits.")
    if not name and from_ == "store":
        name = app_id
    if not name:
        return _new_error("Für den Git-Weg bitte einen Instanznamen angeben.")
    # Which list the chosen app comes from, resolved the same way the
    # host will resolve it (RFC-0012 §3). An unverified source costs a
    # confirmation here too — the dev profile relaxes where a package
    # may come from, not whether the operator is told.
    source_id, confirm = "", ""
    if from_ == "store":
        chosen = next((a for a in _store_apps() if a["id"] == app_id), None)
        if chosen:
            source_id = chosen["source_id"]
            if chosen["trust"] == "unverified":
                if request.form.get("confirm_source") != "yes":
                    return _new_error(
                        f"'{chosen['name']}' stammt aus der ungeprüften Quelle "
                        f"{chosen['source']} — bitte die Bestätigung setzen.")
                confirm = source_id
    rid = _uuid.uuid4().hex
    if upload is not None:
        os.makedirs(SPOOL_UPLOADS, exist_ok=True)
        dest = os.path.join(SPOOL_UPLOADS, f"{rid}.zip")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        written = 0
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = upload.stream.read(1 << 16)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > ARTIFACT_MAX_BYTES:
                        raise ValueError("too large")
                    out.write(chunk)
        except (ValueError, OSError):
            os.remove(dest)
            return _new_error(
                f"Das Paket ist größer als "
                f"{ARTIFACT_MAX_BYTES // (1024 * 1024)} MB.")
    res = _queue_with_id(rid, name, {
        "action": "create", "from": from_, "app_id": app_id,
        "source_id": source_id, "confirm_source": confirm,
        "url": url, "path": (request.form.get("artifact_path", "").strip()
                             if from_ == "artifact"
                             else request.form.get("path", "").strip()),
        "ref": request.form.get("ref", "").strip(),
    }, CREATE_WAIT_SECONDS)
    if res is None:
        return redirect(f"/instances?back=1&msg={quote(f'Die Installation von {name} läuft noch — das Ergebnis steht im Deploy-Protokoll auf der Gesundheitsseite.')}", code=303)
    if res.get("ok"):
        # The key the host settled on, not the name that was typed: in a
        # tenant they differ, and a link to the name would 404.
        return redirect(f"/instances/{res.get('key') or name}"
                        f"?msg={quote('Test-Instanz angelegt.')}", code=303)
    return _new_error(f"Anlegen fehlgeschlagen: "
                      f"{res.get('message', 'unbekannter Fehler')}")


def _new_error(text):
    return page(INSTANCE_NEW_BODY, "Instanz anlegen", "instances", status=400,
                store_apps=_store_apps(), error=text)


# --- sideloading (RFC-0037) --------------------------------------------
# Two pages, because the act has two steps and the second one must not
# be reachable without the first: upload and review, then confirm and
# install. The portal itself decides nothing here -- it streams the file
# into the spool and shows what the HOST answered. Every rule is the
# host's, and the host applies them again at install time.

SIDELOAD_BODY = """
<div class="pagehead"><h1>Paket hochladen</h1>
  <a class="btn" href="/store?back=1">Zurück zum Store</a></div>
{% if not on %}
<div class="card">
  <p class="err" style="margin:0"><strong>Dieser Knoten hat das Profil
    <code>sideload</code> nicht.</strong></p>
  <p class="muted">Damit lässt sich ein hochgeladenes Paket nicht direkt
    in eine Produktiv-Instanz installieren. Eingeschaltet wird das an der
    Maschine: <code>sudo oaap node add-profile sideload</code>.</p>
  <p class="muted">Der Preis, offen gesagt: Auf einem solchen Knoten kann
    ein gekapertes Portal oder eine gestohlene Administrator-Sitzung
    beliebigen Code in Produktion bringen. Deshalb ist das eine
    Entscheidung je Knoten — und keine, die ein Assistent für Dich
    trifft.</p>
</div>
{% else %}
{% if error %}<div class="card"><p class="err" style="margin:0">{{ error }}</p></div>{% endif %}
<div class="card">
  <p class="muted" style="margin-top:0">Dieses Paket stammt aus keiner
    Store-Liste. Prüfe Herkunft und Prüfsumme, bevor Du es in Produktion
    installierst — OAAP-Pakete sind nicht signiert, die Plattform kann
    Dir die Herkunft also nicht bestätigen.</p>
  <form method="post" action="/sideload" enctype="multipart/form-data">
    <label for="artifact">ZIP-Paket</label>
    <input id="artifact" name="artifact" type="file" accept=".zip" required>
    <label for="name">Instanz</label>
    <input id="name" name="name" value="{{ preset }}" required
           placeholder="name der produktiv-instanz">
    <p class="muted" style="margin:.2rem 0 .8rem">Eine bestehende
      Produktiv-Instanz wird aktualisiert; ein freier Name legt eine neue
      an.</p>
    <label for="artifact_path">Pfad im Paket (optional)</label>
    <input id="artifact_path" name="artifact_path" value="" placeholder="z. B. app/">
    <button>Prüfen</button>
  </form>
</div>
{% endif %}
"""

SIDELOAD_REVIEW_BODY = """
<div class="pagehead"><h1>Prüfen und bestätigen</h1>
  <a class="btn" href="/sideload">Anderes Paket</a></div>
<div class="card">
  <h2 style="margin-top:0">{{ d.app_name }} {{ d.version }}</h2>
  <style>
    .sfacts{display:grid;grid-template-columns:auto 1fr;gap:.45rem 1rem;
         font-size:.92rem;margin:.6rem 0}
    .sfacts dt{color:var(--oaap-muted)}
    .sfacts dd{margin:0}
  </style>
  <dl class="sfacts">
    <dt>App-Kennung</dt><dd><code>{{ d.app_id }}</code></dd>
    <dt>Ziel</dt><dd>{% if d.target == 'update' %}Aktualisierung von
      <code>{{ d.name }}</code> (läuft {{ d.running }}){% else %}neue
      Produktiv-Instanz <code>{{ d.name }}</code>{% endif %}</dd>
    <dt>Größe</dt><dd>{{ (d.bytes / 1024) | round | int }} KB</dd>
    <dt>Prüfsumme (SHA-256)</dt><dd><code
      style="word-break:break-all">{{ d.sha256 }}</code></dd>
  </dl>
  <p class="muted">Vergleiche die Prüfsumme mit der des Pakets, das Du
    getestet hast. Sie ist das Einzige, was diesen Weg mit dem Knoten
    verbindet, auf dem es lief.</p>
</div>

{% if d.promotable_from %}
<div class="card">
  <p style="margin:0"><strong>Dieses Paket liegt schon auf diesem
    Knoten.</strong> Die Test-Instanz <code>{{ d.promotable_from }}</code>
    läuft mit derselben Prüfsumme.</p>
  <p class="muted" style="margin:.3rem 0 0">Die Übernahme (RFC-0020) tut
    dasselbe mit bewiesener Herkunft — sie nimmt die Bytes, die dieser
    Knoten bereits angenommen hat, statt einer Datei aus dem Browser.
    Wenn Du die Wahl hast, ist sie der bessere Weg.</p>
</div>
{% endif %}

<div class="card">
  <h2 style="margin-top:0">{% if d.target == 'update' %}Was sich am Rahmen
    ändert{% else %}Was diese App bekommt{% endif %}</h2>
  {% if d.notes %}
  <ul>{% for n in d.notes %}<li>{{ n }}</li>{% endfor %}</ul>
  <p class="muted">Das ist vollständig aufgezählt, nicht zusammengefasst.
    Mit dem Bestätigen erlaubst Du genau das.</p>
  {% else %}
  <p class="muted" style="margin:0">Keine Erweiterung gegenüber dem, was
    diese Instanz heute darf.</p>
  {% endif %}
</div>

<form class="card" method="post" action="/sideload/install">
  <input type="hidden" name="upload" value="{{ d.upload }}">
  <input type="hidden" name="name" value="{{ d.name }}">
  <input type="hidden" name="sha256" value="{{ d.sha256 }}">
  <input type="hidden" name="path" value="{{ path }}">
  <input type="hidden" name="confirmed" value="yes">
  <p class="muted" style="margin-top:0">Das geprüfte Paket liegt höchstens
    15 Minuten bereit. Danach lädst Du es neu hoch.</p>
  <button>In Produktion installieren</button>
  <a class="rowaction" href="/sideload" style="margin-left:.8rem">Abbrechen</a>
</form>
"""

SIDELOAD_WAIT_SECONDS = 40      # unpack, validate, compare — no build
SIDELOAD_INSTALL_WAIT = CREATE_WAIT_SECONDS


def _require_sideload_admin():
    """Only the node's administrator, and only here.

    Not `tenant_admin`: putting code into production inside a tenant is
    operator power (RFC-0037, *Who*). The host checks this again from
    its own user record — this is the door, not the lock.
    """
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: ein Paket in Produktion zu installieren "
                "erfordert die Rolle server_admin (RFC-0037)."), 403
    return None


@app.get("/sideload")
def sideload_form():
    denied = _require_sideload_admin()
    if denied:
        return denied
    return page(SIDELOAD_BODY, "Paket hochladen", "store",
                on="sideload" in node_profiles(),
                preset=request.args.get("name", "").strip().lower(),
                error=request.args.get("err"))


def _sideload_error(text):
    return page(SIDELOAD_BODY, "Paket hochladen", "store", status=400,
                on="sideload" in node_profiles(), preset="", error=text)


@app.post("/sideload")
def sideload_review_page():
    """Step one: the file goes into the spool, the HOST reads it.

    The portal deliberately does not unpack the archive to show a
    summary of its own. Unpacking an untrusted archive is exactly the
    job that belongs to the host (2.14), and a second reading would be
    a second answer — the one the person confirms has to be the one the
    installer will act on.
    """
    denied = _require_sideload_admin()
    if denied:
        return denied
    if "sideload" not in node_profiles():
        return _sideload_error(
            "Dieser Knoten hat das Profil 'sideload' nicht.")
    upload = request.files.get("artifact")
    name = request.form.get("name", "").strip().lower()
    path = request.form.get("artifact_path", "").strip()
    if not upload or not upload.filename:
        return _sideload_error("Bitte ein ZIP-Paket auswählen.")
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        return _sideload_error(
            "Instanzname: Kleinbuchstaben, Ziffern, Bindestriche.")
    rid = _uuid.uuid4().hex
    os.makedirs(SPOOL_UPLOADS, exist_ok=True)
    dest = os.path.join(SPOOL_UPLOADS, f"{rid}.zip")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    written = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = upload.stream.read(1 << 16)
                if not chunk:
                    break
                written += len(chunk)
                if written > ARTIFACT_MAX_BYTES:
                    raise ValueError("too large")
                out.write(chunk)
    except (ValueError, OSError):
        os.remove(dest)
        return _sideload_error(
            f"Das Paket ist größer als "
            f"{ARTIFACT_MAX_BYTES // (1024 * 1024)} MB.")
    res = _queue_with_id(rid, name, {"action": "sideload-review",
                                     "path": path}, SIDELOAD_WAIT_SECONDS)
    if res is None:
        return _sideload_error(
            "Die Prüfung dauert ungewöhnlich lange — das Ergebnis steht im "
            "Deploy-Protokoll auf der Gesundheitsseite.")
    if not res.get("ok"):
        return _sideload_error(res.get("message", "unbekannter Fehler"))
    return page(SIDELOAD_REVIEW_BODY, "Prüfen und bestätigen", "store",
                d=res.get("detail") or {}, path=path)


@app.post("/sideload/install")
def sideload_install_page():
    """Step two. Nothing from this form is trusted: the host re-derives
    the review from the file itself and compares the checksum the person
    saw against the file that is actually there."""
    denied = _require_sideload_admin()
    if denied:
        return denied
    name = request.form.get("name", "").strip().lower()
    res = _queue_with_id(_uuid.uuid4().hex, name, {
        "action": "sideload",
        "upload": request.form.get("upload", "").strip(),
        "sha256": request.form.get("sha256", "").strip().lower(),
        "path": request.form.get("path", "").strip(),
        "confirmed": request.form.get("confirmed") == "yes",
    }, SIDELOAD_INSTALL_WAIT)
    if res is None:
        return redirect(
            "/instances?back=1&msg=" + quote(
                f"Die Installation von {name} läuft noch — das Ergebnis "
                "steht im Deploy-Protokoll auf der Gesundheitsseite."),
            code=303)
    if res.get("ok"):
        return redirect(f"/instances/{res.get('key') or name}"
                        f"?msg={quote('Paket in Produktion installiert.')}",
                        code=303)
    return _sideload_error(
        f"Installation abgelehnt: {res.get('message', 'unbekannter Fehler')}")



def _tab(default=""):
    """Which section the caller is in — from the link (?tab=) or from the
    hidden field a form carried along, so a save comes back where it was
    triggered instead of dropping the user at the top of the page."""
    return iv.valid_tab(request.values.get("tab"), default)


def _inst_back(name, msg="", err="", keep=(), extra=()):
    """Post/Redirect/Get back to the instance page, same section.

    `keep` names form fields whose value has to survive the round trip.
    Post/Redirect/Get otherwise throws the whole submission away, and a
    form that comes back at its DEFAULT after a refused submission is
    not merely inconvenient: whoever fixes the field the message
    complains about then submits something they did not choose. Found
    2026-09-02 on the removal form, where "delete the data as well" fell
    back to "keep the data" after the confirmation field was left empty
    (Jörgs Befund).
    """
    q = []
    if msg:
        q.append("msg=" + quote(msg))
    if err:
        q.append("err=" + quote(err))
    for field in keep:
        value = (request.form.get(field) or "").strip()
        if value:
            q.append(f"{field}=" + quote(value))
    for field, value in extra:
        q.append(f"{field}=" + quote(value))
    if request.form.get("back") == "mine":
        # RFC-0143 stage 2: a bound person acted from "Meine Instanzen"
        return redirect("/meine-instanzen" + ("?" + "&".join(q) if q else "")
                        + f"#i-{quote(name, safe='')}", code=303)
    tab = _tab()
    if tab:
        q.append("tab=" + tab)
    return redirect(f"/instances/{name}" + ("?" + "&".join(q) if q else ""),
                    code=303)


class _Everything:
    """`may` of the administrators' page: every form is offered (the doors
    and the host judge each one again)."""

    def __contains__(self, _act):
        return True


_EVERYTHING = _Everything()


def _instance_numbers(name, inst, i):
    """What both instance pages show from the node's files: the restart
    history and the last start (Portal 0.3.61), the load history (RFC-0108),
    the page statistics (I-81) and the last site check (RFC-0141). Fills `i`,
    returns the tenant id ('' if none)."""
    i["restarts"] = rv.read(RESTARTS_DIR, name)
    i["last_start"] = rv.last_sentence(i["restarts"])
    tid = resolve_tenant(inst.get("tenant")) or ""
    if tid:
        wkey = metrics_view.clean_window(request.args.get("w", ""))
        now = int(_time.time())
        i["history"] = Markup(thv.history_block(
            instance_metrics.window(METRICS_DIR, tid, name, wkey, now=now), wkey, now,
            f"/instances/{quote(name)}?tab=diagnose&", "Verlauf", "verlauf"))
        i["mx_style"] = Markup(metrics_view.STYLE)
    try:
        sd = int(request.args.get("sd", "30"))
    except ValueError:
        sd = 30
    i["site_days"] = sd if sd in (7, 30, 90) else 30
    i["site"] = (site_stats.read(instance_metrics.instance_dir(METRICS_DIR, tid, name),
                                 i["site_days"]) if tid else None)
    i["check"] = site_check.view(instance_metrics.instance_dir(METRICS_DIR, tid, name)
                                 if tid else "", name)
    return tid


# RFC-0143 §5: the tabs a bound person reaches -- without Zugang, Netz &
# Adressen, Deployment, Konfiguration, Fernzugang, Verwaltung.
BOUND_TABS = (("ueberblick", "Überblick"), ("statistik", "Seitenstatistik"),
              ("diagnose", "Diagnose"))
BOUND_TAB_KEYS = tuple(k for k, _t in BOUND_TABS)


def _bound_role(name):
    """(binding, via) when the caller is a person bound to the instance
    whose binding works (active account, the instance's tenant) -- judged
    by the same rule as every door (`bindings.judge`); ({}, '') otherwise.
    `people:self` is the action every role has."""
    me = caller_name()
    if not me:
        return {}, ""
    insts = load_instances()
    ok, why = bindings.judge(me, name, "people:self", insts, identity_users(),
                             resolve_tenant)
    if not ok or not why.startswith("bound:"):
        return {}, ""
    return bindings.binding_of(insts, name, me, resolve_tenant)


def _bound_page(name, inst, binding, via):
    """RFC-0143 §5: the instance page of a bound person -- Überblick
    (state, the role's actions), Seitenstatistik (with the site check),
    Diagnose (load history, state, restarts). The forms are only those the
    role allows; each door asks again (`require_instance_may`), the host
    judges again (`may()`)."""
    address = inst.get("address", "")
    auto = instance_auto_host(name, inst)
    insts = load_instances()
    i = {"key": name, "name": local_name(name, inst),
         "app_name": inst.get("app_name", name),
         "version": inst.get("version", "?"),
         "channel_label": CHANNEL_LABELS.get(inst.get("channel", ""),
                                             inst.get("channel", "?")),
         "is_test": inst.get("channel") == "test",
         "address_host": address or auto,
         "address_url": f"https://{address or auto}" if (address or auto) else "",
         "role": binding["role"], "title": bindings.TITLES[binding["role"]],
         "via_name": local_name(via, insts.get(via) or {}) if via and via != name else "",
         "diag": _diagnose_page(name, inst),
         "mode": _mode_view(inst)}
    acts = bindings.ACTIONS[binding["role"]]
    i["promote"] = _bound_promote(name, inst) if "promote" in acts else None
    i["packages"] = _artifacts(name, inst) if "rollback" in acts else []
    _instance_numbers(name, inst, i)
    tab = request.values.get("tab") or ""
    return page(BOUND_BODY, f"Instanz {i['name']}", "mine", i=i,
                tabs=BOUND_TABS, tab=tab if tab in BOUND_TAB_KEYS else BOUND_TAB_KEYS[0],
                may=bindings.ACTIONS[binding["role"]], tab_keys=BOUND_TAB_KEYS,
                device_titles=site_stats.DEVICE_TITLES,
                kind_titles=site_stats.KIND_TITLES, site_keep_days=site_stats.DAYS,
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.get("/instances/<name>")
def instance_detail(name):
    denied = require_instance_admin(name)
    if denied:
        # RFC-0143 §5: a bound person gets the reduced page, everybody
        # else the same answer as before
        inst = load_instances().get(name)
        binding, via = _bound_role(name) if inst else ({}, "")
        if binding:
            return _bound_page(name, inst, binding, via)
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    return _instance_page(name, inst)


def _instance_page(name, inst, fresh=None, typed=None, msg=None, error=None,
                   cfg_changed=(), cfg_unknown=()):
    """The instance object page.

    `fresh` is (key, value) for a config value the node has just
    produced (spec oaap.apps.runtime 2.8): it is rendered READABLE and
    is not stored -- only saving the form stores it. `typed` carries the
    other fields the operator had already filled in, so producing one
    value does not throw away the rest of their work.
    """
    groups = _instance_groups(inst)
    address = inst.get("address", "")
    auto = instance_auto_host(name, inst)
    source_label, source_lines = iv.source_view(inst)
    i = {"key": name, "name": local_name(name, inst),
         "app_name": inst.get("app_name", name),
         "version": inst.get("version", "?"),
         # Objektkopf (design guidelines 6.2.1): the answers one would
         # otherwise have to hunt for across six sections
         "app_id": inst.get("app_id", ""),
         "description": inst.get("description", ""),
         "channel_label": CHANNEL_LABELS.get(inst.get("channel", ""),
                                             inst.get("channel", "?")),
         "address_host": address or auto,
         # For the rename card: what the address looks like today and
         # what stays after the name is swapped out of it.
         "auto_address": auto,
         "auto_suffix": auto[len(local_name(name, inst)):] if auto else "",
         "rename_grace": RENAME_GRACE_DAYS,
         "address_url": f"https://{address or auto}" if (address or auto) else "",
         "visibility_label": iv.visibility_label(inst),
         "tile_visible": iv.tile_visible(inst),
         "source_label": source_label, "source_lines": source_lines,
         "route_rows": iv.route_rows(inst),
         "storage": inst.get("storage") or [],
         "services": inst.get("services") or [],
         "groups": groups, "roles": inst.get("roles") or [],
         "config": _instance_config(name, inst, fresh, typed),
         "tunnel": _tunnel_view(name, inst),
         # Unknown is not empty (0.1.100): without the host's view the
         # card offers no form, instead of empty fields a save writes back.
         "config_known": _config_view(name) is not None,
         "is_test": inst.get("channel") == "test",
         # Generalprobe (Runtime-Spec 2.15): Abzeichen und Restlaufzeit
         # im Objektkopf, und der Satz, der sagt, was hier wirklich liegt.
         "rehearsal": iv.rehearsal_view(inst),
         "rehearsal_note": iv.rehearsal_note(iv.rehearsal_view(inst)),
         # ... und auf der PRODUKTIV-Instanz das Angebot, eine zu bauen
         # (RFC-0030 D5) — dort, weil dort die Daten herkommen.
         "rehearse": _rehearsal_offer(name, inst),
         "token_created": _token_created(name),
         "artifacts": _artifacts(name, inst),
         "deploy_now": _deploy_now(name),
         "deploy_limit": DEPLOY_MAX_MINUTES,
         "promote": _promote_view(name, inst),
         "catalog_put": _catalog_put_offer(name, inst),
         "sideload": _sideload_offer(name, inst),
         "pending": _pending_envelope(name),
         "hook_url": _hook_url(name),
         "address": address,
         "aliases": inst.get("aliases") or [],
         # RFC-0140 stage 3: absent = serve (existing), a first alias since 0.1.402 redirects
         "alias_redirect": inst.get("alias_mode") == "redirect",
         "auto_address": auto,
         "has_public_route": any("public" in (r.get("roles") or [])
                                 for r in inst.get("routes") or []),
         "tile_mode": iv.tile_mode(inst),
         "tile_reason": iv.tile_reason(inst),
         # app-to-app links (RFC-0016): the instances this one may reach,
         # and the other instances still available to link to
         "links": inst.get("links") or [],
         "destinations": _destination_view(inst),
         "link_candidates": sorted(n for n in load_instances()
                                   if n != name
                                   and n not in (inst.get("links") or [])),
         # non-HTTP endpoints (RFC-0015): what the app declares, which are
         # granted, and whether this node is even allowed to grant them
         "endpoints": _endpoint_view(inst),
         "node_exposed": "exposed" in node_profiles(),
         # Downloading a package is server_admin's alone (spec
         # oaap.apps.runtime 2.14). The host refuses it anyway -- this
         # only decides whether a button is offered that would be
         # refused.
         "can_export": "server_admin" in caller_roles(),
         # Resource limits are the node's protection (RFC-0046 §7): only
         # its administrator sees the card, and the host asks again.
         "can_limit": "server_admin" in caller_roles(),
         "resources": inst.get("resources") or {},
         "resources_text": _limits_text(inst.get("resources")),
         # Instanz-Diagnose (RFC-0038): Zustand, Fenster, Gateway-Sicht
         # und App-Log in einem Stueck, unter einem eigenen Schluessel --
         # so kann keiner der vier Namen mit einem Feld der Instanz
         # kollidieren.
         "diag": _diagnose_page(name, inst),
         # Standby und Wartung (RFC-0059 Stufe 2): der Zustand steht am
         # Instanz-Eintrag; die Karte zeigt ihn und bietet nur den Schritt an,
         # der jetzt möglich ist.
         "mode": _mode_view(inst),
         # Zuständige (RFC-0143 Stufe 1): wer sich um die Instanz kümmert;
         # die Tür ist der Spool (instance-people), der Knoten urteilt.
         "people": _people_view(name, inst),
         # Neustart-Schutz (RFC-0069 Stufe 5): der Plan des Knotens und der
         # Schutz dieser Instanz, aus der Pflegedatei; die Tür ist der Spool.
         "care": _care_view(name),
         # Abbild (RFC-0071 Stufe 1): worauf das Abbild steht und was darin
         # offen ist -- Zahlen und Worte, keine Paketnamen. Eigener Schlüssel:
         # "image" ist ein Feld der Instanz.
         "imgcare": _image_view(name),
         # Fernzugang (RFC-0044, oaap.net.remote-access 0.2): eigener
         # Schlüssel wie "diag" -- ein anderes Objekt, kein Feld der
         # Instanz.
         "access": _access_page(name, inst),
         # Datenträger (RFC-0063 §6): read-only here; the grants are the
         # operator's, on their own page.
         "disk_grants": disk_view.grants_of(_disk_view(), name,
                                            inst.get("disk_grants")),
         # MCP (Portal 2.16, RFC-0073 Stufe 3): Quelle und Leser, die
         # Quellen eines Gateways und seine Anmeldung -- aus dem Register.
         "mcp": iv.mcp_view(name, inst, load_instances(), load_tenants(),
                            manager=require_instance_admin(name) is None,
                            default_tid=default_tenant_id()),
         # Portal 2.20: die eigene Anmeldung einer App über den Realm
         "signin": iv.signin_view(inst, load_tenants(),
                                  manager=require_instance_admin(name) is None,
                                  default_tid=default_tenant_id()),
         # RFC-0081 2.2: a test instance the node archive leaves out says so.
         "backup_out": (_backup_class()["skip_test"]
                        and (inst.get("channel") == "test" or bool(inst.get("rehearsal")))),
         **_throttle_view(inst)}
    # Portal 0.3.61 (2.19): on the tab Konfiguration the search and the
    # upload's marks.
    i["cfg_q"] = (request.args.get("q") or "").strip()[:100]
    i["cfg_hits"] = cfgf.search(i["config"], i["cfg_q"])
    i["cfg_changed"] = list(cfg_changed)
    i["cfg_unknown"] = list(cfg_unknown)
    tid = _instance_numbers(name, inst, i)
    # RFC-0109 §7 (stage 3): "Einrichten…" -- the recipes that need this
    # app, for whoever may run them in this instance's tenant
    sc = _recipe_scope()
    i["setup_recipes"] = (recipe_view.recipes_needing(
        _recipe_view(), sc[1], sc[2], inst.get("app_id", ""))
        if sc and sc[0] == tid and not inst.get("rehearsal") else [])
    return page(INSTANCE_EDIT_BODY, f"Instanz {name}", "instances", i=i,
                tabs=iv.TABS, tab=_tab(iv.DEFAULT_TAB),
                may=_EVERYTHING, tab_keys=iv.TAB_KEYS,
                device_titles=site_stats.DEVICE_TITLES,
                kind_titles=site_stats.KIND_TITLES, site_keep_days=site_stats.DAYS,
                # Carried back by _inst_back after a refused removal, so
                # the destructive choice does not quietly revert to the
                # safe default while the operator fixes another field.
                purge_wanted=bool(request.args.get("purge")),
                rename_wanted=request.args.get("new", ""),
                msg=msg if msg is not None else request.args.get("msg"),
                error=error if error is not None else request.args.get("err"))


def _endpoint_view(inst):
    """Declared endpoints merged with their grant status, for the portal
    card (RFC-0015)."""
    granted = {e["name"]: e for e in (inst.get("endpoints") or [])}
    rows = []
    for d in inst.get("declared_endpoints") or []:
        g = granted.get(d["name"])
        rows.append({
            "name": d["name"], "protocol": d["protocol"],
            "container_port": d["container_port"], "wish": d.get("wish"),
            "fixed": bool(d.get("fixed")),
            "reason": (d.get("reason") or "").strip(),
            "granted": bool(g), "host_port": g["host_port"] if g else None,
        })
    return rows


@app.post("/instances/<name>/endpoint")
def instance_endpoint(name):
    """Grant or revoke a non-HTTP endpoint (RFC-0015). server_admin only,
    including for a tenant's own instance: a port on the host that
    bypasses the gateway is a NODE resource, not a tenant one — it is
    why the `exposed` profile stayed on the machine (RFC-0011). A
    tenant_admin administers what happens inside their tenant, and this
    happens outside it.

    Queued through the spool worker, which re-checks both the role and
    the 'exposed' node profile — the button is not the boundary."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: ein Port am Gateway vorbei ist eine "
                "Entscheidung über den Knoten und erfordert die Rolle "
                "server_admin."), 403
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = request.form.get("op", "allow")
    ep = (request.form.get("endpoint") or "").strip()
    if not ep:
        return _inst_back(name, err="Kein Endpunkt angegeben.")
    return _queue_and_redirect(name, {"action": "endpoint", "op": op, "endpoint": ep},
                               ENDPOINT_WAIT_SECONDS)


@app.post("/instances/<name>/link")
def instance_link(name):
    """Declare or drop an app-to-app link (RFC-0016). server_admin only;
    queued through the spool worker like every other instance write."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = request.form.get("op", "add")
    target = (request.form.get("target") or "").strip()
    if not target:
        return _inst_back(name, err="Bitte eine Ziel-Instanz wählen.")
    return _queue_and_redirect(name, {"action": "link", "op": op, "target": target},
                               LINK_WAIT_SECONDS)


DESTINATION_WAIT_SECONDS = 90  # a binding recreates the container, like a config save


@app.post("/instances/<name>/destination")
def instance_destination(name):
    """Bind or unbind a destination (oaap.net.destinations 2.7,
    RFC-0033 §1.2). server_admin, or the tenant_admin of THIS instance
    -- `require_instance_admin` answers another tenant's instance as one
    that does not exist. Queued through the spool worker, which runs the
    same checks again and writes the tenant-log line: the button is not
    the boundary."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = request.form.get("op", "bind")
    need = (request.form.get("need") or "").strip()
    dest = (request.form.get("destination") or "").strip()
    carry = request.form.get("propagate") == "1"
    if op not in ("bind", "unbind", "grant"):
        return _inst_back(name, err="Unbekannte Aktion.")
    if not need:
        return _inst_back(name, err="Kein Bedarf angegeben.")
    if op == "bind" and not dest:
        return _inst_back(name, err="Bitte eine Destination wählen.")
    if op == "bind" and request.form.get("family"):
        # `any: true` (0.1.277): bound under its OWN name, so the app reads
        # OAAP_DESTINATION_<DESTINATION>_URL -- only for a family the
        # manifest declares; the worker's checks run as for any binding.
        fam = next((d for d in (load_instances()[name].get("declared_destinations") or [])
                    if d.get("name") == need), {})
        if not (fam.get("any") and fam.get("kind") == "http"):
            return _inst_back(name, err="Diese App nimmt hier nicht beliebig viele Destinationen.")
        need = dest
    return _queue_and_redirect(
        name, {"action": "destination", "op": op, "need": need,
               "destination": dest if op == "bind" else "",
               # 0.13 (L22): "trägt die angemeldete Person" -- the host
               # refuses it for any destination that does not carry one
               "propagate": carry and op in ("bind", "grant")},
        DESTINATION_WAIT_SECONDS)


MCP_IDP_WAIT_SECONDS = 120  # the provider's calls, then the container is recreated


@app.post("/instances/<name>/mcp-idp")
def instance_mcp_idp(name):
    """A gateway's sign-in clients (oaap.core.portal 2.16, RFC-0073 stage 3).

    server_admin, or (0.1.309, L4) the tenant_admin of THIS instance: the
    request chooses nothing -- the connector is the one that made the
    tenant's space, the space is the tenant's own, the two client names
    follow from the instance (oaap.core.tenant 2.9.1). The credential stays
    the operator's and never leaves the node. Queued; the worker asks role
    and tenant again and runs the same function as `oaap idp mcp` -- the
    button is not the boundary."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = request.form.get("op", "")
    if op not in ("on", "off"):
        return _inst_back(name, err="Unbekannte Aktion.")
    res = _queue_and_wait(name, {"action": "mcp_idp", "op": op}, MCP_IDP_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Der Anmeldedienst antwortet noch — bitte gleich erneut prüfen.")
    if res.get("ok"):
        return _inst_back(name, msg=("Anmeldung eingerichtet." if op == "on"
                                     else "Anmeldung abgeschaltet: beide Clients deaktiviert, nichts gelöscht."))
    return _inst_back(name, err=res.get("message", "Fehlgeschlagen."))


APP_IDP_WAIT_SECONDS = 120     # the provider's calls, then the container is recreated
CHAT_STORE_WAIT_SECONDS = 90   # three setup calls to the gateway, one reads a catalog


@app.post("/instances/<name>/app-idp")
def instance_app_idp(name):
    """Portal 2.20: an app's own client in its tenant's realm -- what `oaap
    idp app` does. server_admin or the tenant_admin of THIS instance; the
    request chooses nothing but on/off. The worker asks role and tenant
    again -- the button is not the boundary."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = request.form.get("op", "")
    if op not in ("on", "off"):
        return _inst_back(name, err="Unbekannte Aktion.")
    res = _queue_and_wait(name, {"action": "app_idp", "op": op}, APP_IDP_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Der Anmeldedienst antwortet noch — bitte gleich erneut prüfen.")
    if res.get("ok"):
        return _inst_back(name, msg=("Anmeldung über den Realm eingerichtet; die App startet "
                                     "dafür einmal neu." if op == "on" else
                                     "Anmeldung abgeschaltet: Client deaktiviert, nichts gelöscht."))
    return _inst_back(name, err=res.get("message", "Fehlgeschlagen."))


@app.post("/instances/<name>/chat-store")
def instance_chat_store(name):
    """Portal 2.20: „Für den Chat freigeben“ -- the tenant's MCP gateway
    learns this app as a store and opens its store door for its access
    profiles. The worker decides gateway, name and profiles itself."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    res = _queue_and_wait(name, {"action": "chat_store", "op": "on"}, CHAT_STORE_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Das Gateway antwortet noch — bitte gleich erneut prüfen.")
    if res.get("ok"):
        return _inst_back(name, msg="Für den Chat freigegeben: Im Chat lässt sich die Ablage "
                                    "jetzt in einen Arbeitsraum einhängen.")
    return _inst_back(name, err=res.get("message", "Fehlgeschlagen."))


@app.post("/instances/<name>/visibility")
def instance_visibility(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    mode = request.form.get("mode", "all")
    groups = _parse_groups(request.form.get("groups", "")) if mode == "groups" else []
    if mode == "groups" and not groups:
        return _inst_back(
            name, err="Bitte mindestens eine Gruppe angeben oder Alle wählen.")
    return _queue_and_redirect(name, {"action": "visibility", "groups": groups},
                               VISIBILITY_WAIT_SECONDS)


@app.post("/instances/<name>/tile")
def instance_tile(name):
    """Launchpad tile override (runtime spec 2.10).

    Queued like every other write from here — the registry mount is
    read-only — even though this one touches nothing but one registry
    field. The host re-checks the mode: the spool is data, not trust.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    mode = request.form.get("mode", "auto")
    if mode not in iv.TILE_MODES:
        return _inst_back(name, err="Unbekannte Einstellung für die Kachel.")
    return _queue_and_redirect(name, {"action": "tile", "mode": mode},
                               TILE_WAIT_SECONDS)


TILE_WAIT_SECONDS = 20  # one registry field, no container and no gateway work


# Recreating the container takes noticeably longer than a registry edit.
CONFIG_WAIT_SECONDS = 90
TOKEN_WAIT_SECONDS = 20    # writes one small file, no container work
ADDRESS_WAIT_SECONDS = 30  # registry + Caddy regeneration + reload


def _token_created(name):
    """When the instance's deploy token was issued ('' = none)."""
    try:
        with open(DEPLOY_TOKENS, encoding="utf-8") as f:
            stamp = (json.load(f).get(name) or {}).get("created", "")
    except (OSError, ValueError):
        return ""
    return stamp.replace("T", " ").rstrip("Z")


# The host's listing of retained packages (appctl.ARTIFACT_INDEX).
#
# Until 0.1.76 this page listed `/apps-registry/<key>/artifacts` --
# where packages lived until RFC-0026 moved instance data into
# `tenants/<tid>/instances/<iid>/`. The portal has no mount there and
# must not get one (that tree holds every customer's instance.env), so
# the directory silently listed nothing: on every migrated node the
# card disappeared, and with it "erneut ausrollen", "hierauf zurück"
# and "löschen". Found on oaapx01, 2026-09-05 -- the same shape as the
# stale instance mounts fixed in 0.1.71 and the audit log missing from
# the archive in 0.1.72. Whoever moves an identifier has to enumerate
# its readers.
ARTIFACT_INDEX = "/apps-registry/artifacts.json"


def _artifacts(name, inst):
    """Retained packages of an artifact-deployed instance, newest first.

    A view, never the truth: the host wrote this file, and the download
    re-asks the host, which looks at the real directory again. A stale
    line therefore costs a refused download, not a wrong file.
    """
    src = inst.get("source") or {}
    if src.get("kind") != "artifact":
        return []
    try:
        with open(ARTIFACT_INDEX, encoding="utf-8") as f:
            files = (json.load(f).get("instances") or {}).get(name) or []
    except (OSError, ValueError):
        return []
    running = src.get("stored", "")
    return [{"file": a.get("file", ""),
             "running": a.get("file") == running,
             "size": _mb(a.get("bytes")),
             "received": _when_short(a.get("received"))}
            for a in files if a.get("file")]


def _mb(n):
    try:
        return f"{int(n) / (1024 * 1024):.1f} MB"
    except (TypeError, ValueError):
        return ""


def _when_short(value):
    """An ISO stamp as a human reads it -- and anything else unchanged."""
    s = str(value or "")
    if len(s) >= 16 and s[4] == "-" and s[7] == "-" and s[10] in "T ":
        return s[:16].replace("T", " ")
    return s


def _pending_envelope(name):
    """An announcement held back because it would widen the envelope."""
    try:
        with open(ARTIFACT_GRANTS, encoding="utf-8") as f:
            entry = json.load(f).get(f"pending:{name}") or {}
    except (OSError, ValueError):
        return None
    payload = entry.get("payload") or {}
    if not payload.get("reasons") or payload.get("confirmed"):
        return None
    return payload


DEFAULT_THROTTLE = {"limit": 300, "window": 60}  # mirrors appctl.DEFAULT_THROTTLE


def _throttle_view(inst):
    """Radio state and rate field for the throttle card (RFC-0010)."""
    t = inst.get("throttle")
    default = (f"{DEFAULT_THROTTLE['limit']} Anfragen pro "
               f"{DEFAULT_THROTTLE['window']} Sekunden")
    if t is None:                      # kein Override -> Plattform-Standard
        mode, rate = "default", ""
    elif not t:                        # ausdrücklich abgeschaltet
        mode, rate = "off", ""
    else:
        mode, rate = "custom", f"{t['limit']}/{t['window']}"
    # Per-route overrides (RFC-0010 amendment) are set on the command
    # line for now; the page SHOWS them, so nobody reads the instance
    # value above and believes it is what every route gets.
    public = {r.get("path") for r in inst.get("routes") or []
              if "public" in (r.get("roles") or [])}
    routes = [{"path": path,
               "text": (f"{v['limit']} Anfragen pro {v['window']} Sekunden"
                        if v else "aus — keine Bremse"),
               "live": path in public}
              for path, v in sorted((inst.get("throttle_routes") or {}).items())]
    return {"throttle_mode": mode, "throttle_rate": rate,
            "throttle_default": default, "throttle_routes": routes}


@app.post("/instances/<name>/address")
def instance_address(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = (request.form.get("op") or "").strip()
    hostname = (request.form.get("hostname") or "").strip()
    # Canonical name: an explicit remove, or an empty field, clears it.
    if op == "remove" or (not op and not hostname):
        return _queue_and_redirect(name, {"action": "address", "op": "remove"},
                                   ADDRESS_WAIT_SECONDS)
    if op == "alias-mode":
        mode = (request.form.get("mode") or "").strip()
        if mode not in ("serve", "redirect"):
            return _inst_back(name, err="Unbekannte Einstellung für die Aliasse.")
        return _queue_and_redirect(name, {"action": "address", "op": "alias-mode",
                                          "mode": mode}, ADDRESS_WAIT_SECONDS)
    if op in ("alias-add", "alias-remove"):
        if not hostname:
            return _inst_back(name, err="Kein Aliasname angegeben.")
        return _queue_and_redirect(name, {"action": "address", "op": op,
                                          "hostname": hostname},
                                   ADDRESS_WAIT_SECONDS)
    return _queue_and_redirect(name, {"action": "address", "hostname": hostname},
                               ADDRESS_WAIT_SECONDS)


@app.post("/instances/<name>/throttle")
def instance_throttle(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    return _queue_and_redirect(name, {
        "action": "throttle",
        "mode": request.form.get("mode", "default"),
        "rate": request.form.get("rate", ""),
    }, ADDRESS_WAIT_SECONDS)


def _limits_text(res):
    if not res:
        return "keine Grenzen"
    names = (("memory", "Speicher"), ("cpus", "Kerne"), ("pids", "Prozesse"))
    return ", ".join(f"{label} {res[k]}" for k, label in names if k in res)


@app.post("/instances/<name>/resources")
def instance_resources(name):
    """Ressourcen-Grenzen setzen (RFC-0046 §7) — nur der server_admin."""
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: erfordert die Rolle server_admin."), 403
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    if _deploy_now(name):
        return _inst_back(name, err="Für diese Instanz läuft gerade ein "
                                    "Deployment — warte, bis es fertig ist.")
    clear = bool(request.form.get("clear"))
    fields = {k: request.form.get(k, "").strip() for k in
              ("memory", "cpus", "pids")}
    if not clear and not any(fields.values()):
        return _inst_back(name, err="Nichts eingetragen.")
    return _queue_and_redirect(name, {"action": "resources", "clear": clear,
                                      **fields}, RESTART_WAIT_SECONDS)


REMOVE_WAIT_SECONDS = 60  # stops a container and rewrites gateway config


RENAME_GRACE_DAYS = 30   # mirrors appctl.RENAME_GRACE_DAYS


@app.post("/instances/<name>/rename")
def instance_rename(name):
    """Give an instance a different name (RFC-0026 3.3).

    Typing the CURRENT name to confirm, like removal does: this changes
    the address the app answers at, and an address this platform has
    already paid for losing once (hub.bdt.joomp.de, 2026-08-23).
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    new = (request.form.get("new") or "").strip().lower()
    shown = local_name(name, inst)
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", new):
        return _inst_back(name, keep=("new",),
                          err="Instanzname: Kleinbuchstaben, Ziffern, Bindestriche.")
    if (request.form.get("confirm") or "").strip() != shown:
        return _inst_back(name, keep=("new",),
                          err="Zum Umbenennen bitte den heutigen Namen eintippen.")
    res = _queue_and_wait(name, {"action": "rename", "new": new},
                          RENAME_WAIT_SECONDS)
    if res is None:
        return redirect(f"/instances?back=1&msg={quote('Das Umbenennen laeuft noch — die Liste zeigt gleich den tatsaechlichen Stand.')}",
                        code=303)
    if not res.get("ok"):
        return _inst_back(name, keep=("new",),
                          err=res.get("message", "Umbenennen fehlgeschlagen."))
    return redirect(f"/instances/{res.get('key') or name}"
                    f"?tab=verwaltung&msg={quote(res.get('message', 'Umbenannt.'))}",
                    code=303)


@app.post("/instances/<name>/remove")
def instance_remove(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    # Typing the name is the guard against a misclick on the one
    # destructive control in this UI; the host checks it a second time.
    # Typed against the name the page SHOWS -- the key is an
    # identifier, and asking someone to retype `cls-viewer` when the
    # heading says `viewer` would train them to copy without reading.
    shown = local_name(name, load_instances().get(name))
    if (request.form.get("confirm") or "").strip() != shown:
        return _inst_back(name,
                          err="Zum Entfernen bitte den Instanznamen eintippen.",
                          keep=("purge",))
    res = _queue_and_wait(name, {"action": "remove",
                                 "confirm": name,
                                 "purge": bool(request.form.get("purge"))},
                          REMOVE_WAIT_SECONDS)
    if res is None:
        return redirect(
            f"/instances?back=1&err={quote('Das Entfernen läuft noch — bitte die Liste gleich erneut prüfen.')}",
            code=303)
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Entfernen fehlgeschlagen."))
    # back to the list: the object page this came from no longer exists
    return redirect(f"/instances?back=1&msg={quote(res.get('message', 'Entfernt.'))}", code=303)


def _hook_url(name):
    """Where the deploy hook answers for this instance.

    The hook lives on the platform apex, not on an instance's own
    address — so this is always the node's external hostname, or the
    host the caller is using when the node has none.
    """
    ext = external_host()
    return f"https://{ext}/deploy/{name}" if ext else f"http://{request.host}/deploy/{name}"


@app.post("/instances/<name>/envelope")
def instance_envelope(name):
    """Confirm or discard a held-back deployment (RFC-0019 decision 5).

    Confirmation is deliberately bound to the announced manifest, not to
    the instance: it says yes to THIS change, never to whatever the next
    upload turns out to contain.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    op = "reject" if request.form.get("op") == "reject" else "confirm"
    return _queue_and_redirect(
        name, {"action": "envelope", "op": op,
               "manifest_sha": request.form.get("manifest_sha", "").strip()},
        TOKEN_WAIT_SECONDS)


def _sideload_offer(name, inst):
    """Whether this instance may be updated from an uploaded package.

    Three gates, and all three are the host's -- this only decides what
    to SHOW, so a person is not offered a button that will refuse them
    (RFC-0037 D1/D3). Returns a dict with the reason when the answer is
    "not here", because an absent possibility is explained, not hidden.
    """
    if inst.get("channel") != "production" or inst.get("rehearsal"):
        return None
    if "server_admin" not in caller_roles():
        return None
    if "sideload" not in node_profiles():
        return {"on": False, "why": "profile"}
    kind = ((inst.get("source") or {}).get("kind") or "")
    if kind != "artifact":
        # D3: an instance has one answer to "where do my updates come
        # from", and this one's answer is not "a package".
        return {"on": False, "why": "source",
                "source": {"git": "einem Git-Repository",
                           "store": "einer Store-Liste",
                           "local": "einem Verzeichnis auf der Maschine"}
                .get(kind, "einer anderen Quelle")}
    return {"on": True, "name": local_name(name, inst)}


def _promotable_commit(inst):
    """A test instance whose tested bytes can be promoted: '' for a
    retained package, the 40-hex commit of a Git install; None otherwise.
    A retained package, or (0.1.253) the recorded commit of a Git install:
    both prove "the same bytes". Without the Git case a store app with a
    test instance could not be updated at all (vorgaenge, 2026-11-11)."""
    if inst.get("channel") != "test":
        return None
    src = inst.get("source") or {}
    git_commit = (str(src.get("commit") or "") if src.get("kind") == "git" else "")
    if src.get("kind") != "artifact" and not _re.fullmatch(r"[0-9a-f]{40}", git_commit):
        return None
    return git_commit


def _bound_promote(name, inst):
    """RFC-0143 §13: the one promotion a bound Verantwortliche may make --
    the test instance a production instance was promoted from, into that
    production instance. Offered on both pages (the production instance's
    and, through it, the test instance's); never a new instance, never
    another target. None when the caller's binding does not allow it on
    the production instance -- that is where the host judges it."""
    insts = load_instances()
    if inst.get("channel") == "test":
        pkey, pinst = bindings.production_of(insts, name, resolve_tenant)
        if not pkey or (pinst.get("source") or {}).get("promoted_from") != name:
            return None
        tkey, tinst = name, inst
    else:
        pkey, pinst = name, inst
        tkey = str((inst.get("source") or {}).get("promoted_from") or "")
        tinst = insts.get(tkey)
        if (not tinst or resolve_tenant(tinst.get("tenant"))
                != resolve_tenant(inst.get("tenant"))):
            return None
    commit = _promotable_commit(tinst)
    me = caller_name()
    if (commit is None or not me
            or not bindings.judge(me, pkey, "promote", insts, identity_users(),
                                  resolve_tenant)[0]):
        return None
    return {"from_key": tkey, "from_name": local_name(tkey, tinst),
            "from_version": tinst.get("version", "?"),
            "to_name": local_name(pkey, pinst), "to_version": pinst.get("version", "?"),
            "commit": commit[:12], "same": tinst.get("version") == pinst.get("version")}


def _promote_view(name, inst):
    """The promotion offer for a test instance (RFC-0020), or None.

    Only for an instance that runs from a retained artifact — that is
    the only case where "the same bytes" is provable, which is the whole
    promise. The candidate list is deliberately narrow: production
    instances of the SAME app IN THE SAME TENANT, because promoting into
    a different app is the mistake this page must not make easy, and
    promoting across the tenant boundary is one it must not make
    possible — nor may it show what another tenant has named its
    instances (oaap.core.tenant 2.3 rule 2).

    Everything here is the tenant-local name, never the key: what the
    customer types is the word they read everywhere else, and the node
    composes `<slug>-<name>` itself (RFC-0025 8.1).
    """
    git_commit = _promotable_commit(inst)
    if git_commit is None:
        return None
    app_id = inst.get("app_id", "")
    mine = resolve_tenant(inst.get("tenant")) or ""
    targets = [{"name": local_name(n, i), "version": i.get("version", "?")}
               for n, i in sorted(visible_instances().items())
               if i.get("channel") == "production" and i.get("app_id") == app_id
               and (resolve_tenant(i.get("tenant")) or "") == mine]
    base = local_name(name, inst)
    suggestion = base[:-5] if base.endswith("-test") else f"{app_id}-prod"
    # The label only where it is TRUE: the default tenant has no short
    # name -- its instances are keyed by the bare word -- and a node
    # with one tenant must not read a single tenant sentence anywhere.
    label = ("" if (not multi_tenant() or mine == default_tenant_id())
             else tenant_label(mine))
    return {"targets": targets, "suggestion": suggestion,
            "tenant": label, "local": base, "commit": git_commit[:12]}


def _catalog_put_offer(name, inst):
    """"In den Katalog übernehmen" (RFC-0050 §9), or None.

    For the operator only (the catalog supplies other tenants), for an
    instance that runs from a retained package (only that proves the
    bytes), and only where a package catalog is a store source -- an
    offer that can only fail is not an offer.
    """
    if "server_admin" not in caller_roles():
        return None
    if (inst.get("source") or {}).get("kind") != "artifact":
        return None
    app_id, version = inst.get("app_id", ""), inst.get("version", "")
    insts = load_instances()
    just = request.args.get("put", "") if has_request_context() else ""
    cats = []
    for s in configured_sources():
        url = str(s.get("url") or "")
        if not url.startswith("catalog:") or url[len("catalog:"):] == name:
            continue
        cats.append(dict({"id": s["id"], "name": s.get("name") or s["id"],
                          "just_put": s["id"] == just},
                         **catalog_links(url[len("catalog:"):], insts, app_id, version)))
    if not cats:
        return None
    return {"catalogs": cats, "app_id": app_id, "version": version,
            "just_put": next((c for c in cats if c["just_put"]), None)}


def catalog_links(key, insts, app_id, version):
    """Where the catalog instance answers, for the jump from "In den Katalog
    übernehmen" to releasing it (Jörg, 27.11.: "ein Sprung in den Katalog aus
    den Details der Instanz -- so muss ich in die Instanzen-Liste und den
    Katalog suchen"). `home` searches the catalog for the app -- before the
    first hand-over its package page does not exist yet; `package` is the
    page of exactly this version, where "Freigeben" and "Sichtbar für" are.
    Empty when the catalog instance is not on this node or has no address."""
    site = _site_url(key, insts.get(key)) if insts.get(key) else ""
    if not site:
        return {"home": "", "package": ""}
    site = site if site.endswith("/") else site + "/"
    return {"home": site + "?" + _urlencode([("q", app_id)]),
            "package": (site + "paket/" + quote(app_id, safe="") + "?"
                        + _urlencode([("version", version)]))}


CATALOG_PUT_WAIT_SECONDS = 60   # the host waits up to 30 s for the catalog


PROMOTE_WAIT_SECONDS = 180  # builds an image, like any other installation


@app.post("/instances/<name>/promote")
def instance_promote(name):
    """Ship this test instance's tested artifact to production (RFC-0020).

    `server_admin` only, and deliberately no spendable permission: this
    is the one decision the grants of RFC-0019 are careful not to
    include. The portal only forwards it — the host re-checks channel,
    app id, version and envelope before it installs.
    """
    denied = require_instance_admin(name)
    bound = False
    if denied:
        # RFC-0143 §13: a bound Verantwortliche, into the production
        # instance this test instance was promoted into -- nothing else
        inst = load_instances().get(name)
        offer = _bound_promote(name, inst) if inst else None
        if not offer:
            return denied
        if ((request.form.get("new_target") or "").strip()
                or (request.form.get("target") or "").strip() != offer["to_name"]):
            return _inst_back(name, err="Als Verantwortliche übernimmst du nur in die "
                                        "Produktivinstanz, aus der diese Test-Instanz "
                                        "stammt.")
        bound = True
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    target = (request.form.get("target") or "").strip()
    new_target = (request.form.get("new_target") or "").strip().lower()
    if target and new_target and target != new_target:
        return _inst_back(name, err="Bitte entweder eine bestehende "
                                    "Produktiv-Instanz wählen oder einen neuen "
                                    "Namen eintragen — nicht beides.")
    target = target or new_target
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", target):
        return _inst_back(name, err="Ziel fehlt oder ist kein gültiger "
                                    "Instanzname (Kleinbuchstaben, Ziffern, "
                                    "Bindestriche).")
    if target == local_name(name, inst):
        return _inst_back(name, err="Eine Instanz kann nicht in sich selbst "
                                    "übernommen werden.")
    # The target is named the way its TENANT reads it, exactly like the
    # create form: the host composes the key from the tenant of the test
    # instance and answers with it (RFC-0025 8.1). Sending the key here
    # would be wrong twice over — it would file the production instance
    # under no tenant, and it would ask the customer to type a prefix
    # that is the node's business.
    res = _queue_and_wait(target, {"action": "promote", "from": name,
                                   "confirmed": bool(request.form.get("confirm"))
                                   and not bound},
                          PROMOTE_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Die Übernahme läuft noch — sieh gleich in "
                                    "der Instanzliste nach, ob sie durch ist.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Übernahme fehlgeschlagen."))
    return redirect(f"/instances/{res.get('key') or target}?msg="
                    + quote(res.get("message", "Übernommen.")), code=303)


@app.post("/instances/<name>/catalog-put")
def instance_catalog_put(name):
    """Hand this instance's retained package to the catalog, NOT released
    (RFC-0050 §9). The portal forwards; the host re-checks role, source
    and catalog, and the catalog re-checks the package."""
    if "server_admin" not in caller_roles():
        return ("Zugriff verweigert: der Paketkatalog ist Sache des "
                "Betreibers (server_admin)."), 403
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    catalog = (request.form.get("catalog") or "").strip()
    if catalog and not _re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", catalog):
        return _inst_back(name, err="Unbekannter Katalog.")
    res = _queue_and_wait(name, {"action": "catalog-put", "catalog": catalog},
                          CATALOG_PUT_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Die Übergabe läuft noch — sieh gleich im "
                                    "Katalog nach, ob das Paket angekommen ist.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Übergabe fehlgeschlagen."))
    return _inst_back(name, msg=res.get("message", "Übergeben.")
                      + " Freigeben im Katalog bleibt Deine Entscheidung.",
                      extra=[("put", catalog or res.get("catalog") or "")]
                      if (catalog or res.get("catalog")) else ())


@app.post("/instances/<name>/rollback")
def instance_rollback(name):
    """Reinstall a retained package (RFC-0019 §4) -- an administrator, or
    a bound Verantwortliche (RFC-0143 §13)."""
    denied = require_instance_may(name, "rollback")
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    artifact = request.form.get("artifact", "").strip()
    if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.zip", artifact):
        return _inst_back(name, err="Unbekanntes Paket.")
    return _queue_and_redirect(name, {"action": "rollback", "artifact": artifact},
                               CREATE_WAIT_SECONDS)


# A package may be a quarter of a gigabyte, but the wait here is only
# for the host's YES -- the file itself is then streamed straight from
# the spool.
EXPORT_WAIT_SECONDS = 60
SPOOL_EXPORTS = os.path.join(SPOOL_DIR, "exports")


@app.get("/instances/<name>/artifact-download")
def instance_artifact_download(name):
    """Download one retained package (spec oaap.apps.runtime 2.14).

    The portal does not decide this and cannot serve it on its own: it
    has no mount on the tenant tree where the packages live, and it must
    not get one -- that tree holds every customer's instance.env. So the
    host authorises the download, hard-links the one file into the spool
    it already shares with this process, and the answer is streamed from
    there and the link removed.

    Consequence worth stating: an authorisation is spent by exactly one
    download. Reloading the browser's download list asks again, and the
    audit log gains a second line — which is the honest record.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    artifact = request.args.get("artifact", "").strip()
    if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.zip", artifact):
        return _inst_back(name, err="Unbekanntes Paket.")
    rid = _uuid.uuid4().hex
    res = _queue_with_id(rid, name, {"action": "artifact-export",
                                     "artifact": artifact},
                         EXPORT_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Die Freigabe läuft noch — bitte gleich "
                                    "noch einmal versuchen.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Download abgelehnt."))
    path = os.path.join(SPOOL_EXPORTS, f"{rid}.zip")
    if not os.path.isfile(path):
        return _inst_back(name, err="Der Knoten hat das Paket freigegeben, "
                                    "aber es liegt nicht bereit — bitte noch "
                                    "einmal versuchen.")
    try:
        return send_file(path, as_attachment=True, download_name=artifact,
                         mimetype="application/zip")
    finally:
        # The copy in the spool is for THIS response. Removing the link
        # leaves the retained package where it is.
        try:
            os.remove(path)
        except OSError:
            pass


@app.post("/instances/<name>/artifact-delete")
def instance_artifact_delete(name):
    """Delete one retained package — never the one in service (RFC-0024 §6)."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    artifact = request.form.get("artifact", "").strip()
    if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.zip", artifact):
        return _inst_back(name, err="Unbekanntes Paket.")
    # The host decides: /apps-registry is mounted read-only here, and the
    # rule "not the one in service" has to be re-checked where the
    # registry is authoritative anyway.
    return _queue_and_redirect(name, {"action": "artifact-remove",
                                      "artifact": artifact},
                               VISIBILITY_WAIT_SECONDS)


@app.post("/instances/<name>/deploy/cancel")
def instance_deploy_cancel(name):
    """Withdraw a deployment that is still waiting (RFC-0024 §5)."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    rid = request.form.get("deployment", "").strip()
    if not _re.fullmatch(r"[0-9a-f]{6,64}", rid or ""):
        return _inst_back(name, err="Unbekanntes Deployment.")
    done, _why, started = _withdraw(name, rid)
    if done:
        return _inst_back(name, msg="Das Deployment wurde zurückgezogen, "
                                    "bevor es angefangen hat.")
    return _inst_back(
        name,
        err=("Das Deployment ist bereits angelaufen und wird nicht "
             "abgebrochen — ein halb gebauter Stand ist schlimmer als "
             f"warten. Es endet spätestens nach {DEPLOY_MAX_MINUTES} Minuten."
             if started else
             "Dieses Deployment wartet nicht (mehr) — sieh im Deploy-Protokoll "
             "auf der Gesundheitsseite nach, wie es ausgegangen ist."))


@app.post("/instances/<name>/token")
def instance_token(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    if inst.get("channel") != "test":
        return _inst_back(name, err="Deploy-Token gibt es nur für Test-Instanzen.")
    if request.form.get("op") == "revoke":
        return _queue_and_redirect(name, {"action": "token", "op": "revoke"},
                                   TOKEN_WAIT_SECONDS)
    # The portal mints the token and hands the host only its digest, so
    # the readable value never touches the filesystem — not the spool,
    # not the token store. Creating one is no more privilege than this
    # page already has: a token authorizes exactly the redeploy the
    # portal can trigger anyway (runtime spec 2.5).
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    res = _queue_and_wait(name, {"action": "token", "op": "create", "digest": digest},
                          TOKEN_WAIT_SECONDS)
    if res is None:
        return _inst_back(
            name, err="Die Ausstellung läuft noch — bitte gleich erneut prüfen.")
    if not res.get("ok"):
        return _inst_back(name,
                          err=res.get("message", "Token konnte nicht erzeugt werden."))
    # Rendered directly, NOT via Post/Redirect/Get: a redirect would put
    # the token into a URL, and the gateway logs full URIs.
    return page(TOKEN_SHOW_BODY, f"Deploy-Token {name}", "instances",
                name=name, token=token, hook_url=_hook_url(name))


CONFIG_FILE_MAX = 256 * 1024    # an .ovpn with certificates is a few kB


def _config_file_values(rows, files):
    """Uploaded files for `file` keys (runtime 2.8): one base64 line each.
    Returns (values, err). No file chosen = keep what is stored."""
    import base64
    values = {}
    for c in rows:
        if not c.get("file"):
            continue
        f = files.get(f"cfgfile-{c['key']}") if files else None
        if f is None or not getattr(f, "filename", ""):
            continue
        data = f.read(CONFIG_FILE_MAX + 1)
        if len(data) > CONFIG_FILE_MAX:
            return {}, f"{c['label']}: die Datei ist größer als {CONFIG_FILE_MAX // 1024} kB."
        if not data.strip():
            return {}, f"{c['label']}: die Datei ist leer."
        values[c["key"]] = base64.b64encode(data).decode("ascii")
    return values, ""


def _tunnel_entries(name):
    """(target name, url) from a tunnel app's VPN_TARGETS (not secret), as
    the host's config view reports it: `name = http://…`, one per entry."""
    view = _config_view(name) or {}
    raw = str((view.get("values") or {}).get("VPN_TARGETS", ""))
    out = []
    for line in iv.value_to_lines(raw).splitlines():
        left, _, right = line.partition("=") if "=" in line else ("", "", "")
        left = left.strip()
        if _re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}", left or ""):
            out.append((left, right.strip()))
    return out


def _tunnel_targets(name):
    return [t for t, _u in _tunnel_entries(name)]


def _tunnel_named_hosts(name):
    """Targets whose host is a NAME, not an IP address (0.1.277). The
    client routes only IP targets into the tunnel and takes no DNS from the
    far side (RFC-0060 2.3) -- a name resolves on the node, or nowhere, and
    the call times out. Seen on oaapi01: `gamingpc = http://<name>:1194`."""
    import ipaddress
    out = []
    for t, url in _tunnel_entries(name):
        from urllib.parse import urlparse as _urlparse
        try:
            host = _urlparse(url).hostname or ""
        except ValueError:
            host = ""
        try:
            ipaddress.ip_address(host)
        except ValueError:
            out.append(t)
    return out


def _through_suggestions(tid):
    """`through:<instance>/<target>` for every tunnel app of one tenant --
    the names the destination form offers (RFC-0060 stage 4). Only the
    tenant's own instances: a destination may not point into another."""
    out = []
    for key, inst in sorted(load_instances().items()):
        if resolve_tenant(inst.get("tenant")) != tid:
            continue
        if not any(isinstance(s, dict) and s.get("tun") is True
                   for s in (inst.get("services") or [])):
            continue
        out += [f"through:{local_name(key, inst)}/{t}" for t in _tunnel_targets(key)]
    return out


def _tunnel_view(name, inst):
    """The card for an instance that holds a tunnel (RFC-0060 stage 4),
    or None: its state (the app's health is 'up' only while the tunnel
    stands), its targets and the names a destination uses for them."""
    if not any(isinstance(s, dict) and s.get("tun") is True
               for s in (inst.get("services") or [])):
        return None
    st = _sleep_status(inst) or _instance_probe(name, inst)
    view = _config_view(name) or {}
    return {"state": st[0],
            # The app's health is 200 only while the tunnel stands (its
            # contract, RFC-0060 2.2) -- anything else IS "not standing";
            # the probe's own words go into the detail.
            "label": "Tunnel steht" if st[0] == "ok" else "Tunnel steht nicht",
            "detail": "" if st[0] == "ok" else " — ".join(x for x in (st[1], st[2]) if x),
            "config_set": "VPN_CONFIG" in set(view.get("set") or []),
            "targets": _tunnel_targets(name),
            "named_hosts": _tunnel_named_hosts(name),
            "tenant_label": (load_tenants().get(resolve_tenant(inst.get("tenant")) or "")
                             or {}).get("label", ""),
            "through_name": local_name(name, inst)}


def _config_changes(rows, form):
    """The values the operator actually changed, as the host stores them.

    Returns (values, err). Only a field whose submission differs from
    what the page showed is sent. That is the second half of the 0.1.100
    fix: a view that is stale or wrong can then cost a wrong display,
    never a value nobody touched. Before, every shown field was sent, and
    a field shown empty by mistake was written empty.
    """
    values = {}
    for c in rows:
        submitted = form.get(f"cfg-{c['key']}")
        if submitted is None:
            continue
        # an empty secret field means "keep the stored value" -- there is
        # nothing to prefill it with, so blank cannot mean "clear it"
        if c["secret"] and submitted.strip() == "":
            continue
        if c.get("multiline"):
            # Zeilen -> gespeicherte Listenform. Ein Eintrag mit ';' wird
            # abgelehnt statt zerschnitten (instance_view.lines_to_value).
            joined, err = iv.lines_to_value(submitted)
            if err:
                return {}, f"{c['label']}: {err}"
            submitted = joined
        if not c["secret"] and submitted == c.get("stored", ""):
            continue
        values[c["key"]] = submitted
    return values, ""


def _config_outcome(res):
    """The worker's verdict on a config save, in the words of the page.

    Returns (msg, err). A plain "Gespeichert." hid the one thing an
    operator needs to know after saving: whether the app was just
    restarted (portal 2.4, 0.3.15). The worker already says which --
    apply_config answers "changed: ..." or "no change".
    """
    if res is None:
        return "", ("Die Änderung läuft noch — ein Neustart kann einen "
                    "Moment dauern. Bitte gleich erneut prüfen.")
    if not res.get("ok"):
        return "", res.get("message") or "Speichern fehlgeschlagen."
    if (res.get("message") or "").endswith("no change"):
        return "Keine Änderung — die App läuft unverändert weiter.", ""
    return "Gespeichert — die App wurde mit den neuen Werten neu gestartet.", ""


@app.post("/instances/<name>/config")
def instance_config(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    rows = _instance_config(name, inst)
    # "Wert erzeugen" (spec oaap.apps.runtime 2.8). A plain submit
    # button, deliberately: this page carries no JavaScript, and the
    # value must not travel in a URL, where the gateway's access log and
    # the browser's history would both keep it.
    #
    # ERZEUGEN IST NICHT SPEICHERN. Nothing is written here, no audit
    # entry is made, and an abandoned page leaves no trace. What the
    # operator had already typed into the OTHER fields comes back with
    # the page, so producing one value does not cost them the rest.
    wanted = (request.form.get("generate") or "").strip()
    if wanted:
        row = next((c for c in rows if c["key"] == wanted), None)
        if not row or not row["generate"]:
            return _inst_back(name, err="Für diesen Wert kann der Knoten "
                                        "nichts erzeugen — er gehört einem "
                                        "anderen System.")
        typed = {c["key"]: request.form.get(f"cfg-{c['key']}", "")
                 for c in rows if request.form.get(f"cfg-{c['key']}") is not None}
        return _instance_page(name, inst,
                              fresh=(wanted, generated_value(row["generate"])),
                              typed=typed,
                              msg=f"Ein Wert für {row['label']} ist erzeugt — "
                                  "gespeichert wird er erst mit „Speichern\".")
    # Without the host's view the rows above carry no values, and saving
    # them wrote empty fields back -- the bug 0.1.100 fixes. Refuse before
    # anything reaches the host.
    if _config_view(name) is None:
        return _inst_back(name, err="Die aktuellen Werte dieser Instanz "
                                    "liegen dem Portal gerade nicht vor. "
                                    "Gespeichert wurde nichts, damit kein "
                                    "Wert versehentlich überschrieben wird.")
    values, err = _config_changes([c for c in rows if not c.get("file")], request.form)
    if err:
        return _inst_back(name, err=err)
    fvalues, err = _config_file_values(rows, request.files)
    if err:
        return _inst_back(name, err=err)
    values.update(fvalues)
    if not values:
        msg, err = _config_outcome({"ok": True, "message": "config no change"})
        return _inst_back(name, msg=msg, err=err)
    msg, err = _config_outcome(_queue_and_wait(
        name, {"action": "config", "values": values}, CONFIG_WAIT_SECONDS))
    return _inst_back(name, msg=msg, err=err)


# Portal 0.3.61 (2.19): the configuration as a file. The rows carry no
# secret value -- the host's view has none -- so the download cannot leak
# one; the upload only fills the form, saving stays the ordinary save.
RESTARTS_DIR = "/apps-registry/restarts"


@app.get("/instances/<name>/config.json")
def instance_config_download(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    if _config_view(name) is None:
        return _inst_back(name, err="Die aktuellen Werte dieser Instanz liegen "
                                    "dem Portal gerade nicht vor — es gibt "
                                    "nichts Verlässliches herunterzuladen.")
    doc = cfgf.export(name, inst, _instance_config(name, inst),
                      datetime.now(timezone.utc).isoformat(timespec="seconds"))
    fname = re.sub(r"[^A-Za-z0-9._-]", "_", name) + "-config.json"
    return app.response_class(json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                              mimetype="application/json",
                              headers={"Content-Disposition": f'attachment; filename="{fname}"',
                                       "Cache-Control": "no-store"})


@app.post("/instances/<name>/config-upload")
def instance_config_upload(name):
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    if _config_view(name) is None:
        return _inst_back(name, err="Die aktuellen Werte dieser Instanz liegen "
                                    "dem Portal gerade nicht vor — die Datei "
                                    "wurde nicht übernommen.")
    f = request.files.get("file")
    raw = f.read(cfgf.MAX_BYTES + 1) if f else None
    values, err = cfgf.parse(raw)
    if err:
        return _inst_back(name, err=err)
    rows = _instance_config(name, inst)
    typed, changed, unknown = cfgf.to_form(rows, values)
    if changed:
        msg = (f"{len(changed)} Wert{'e' if len(changed) != 1 else ''} aus der Datei "
               "eingesetzt und markiert — gespeichert ist noch nichts. "
               "Prüfen, dann „Speichern und App neu starten“.")
    else:
        msg = "Die Datei stimmt mit den gespeicherten Werten überein — nichts zu ändern."
    return _instance_page(name, inst, typed=typed, msg=msg,
                          cfg_changed=changed, cfg_unknown=unknown)


# --------------------------------------------------------------- Generalprobe
#
# RFC-0030 D5: Anlegen darf `server_admin` UND der `tenant_admin` des
# Mandanten der Produktiv-Instanz — es sind seine Daten und sein
# Go-Live. Der Knopf steht auf der Objektseite der PRODUKTIV-Instanz,
# weil dort die Daten herkommen.
#
# Diese Seite misst nichts selbst. Sie darf den Mandantenbaum nicht
# lesen (dort liegt jede `instance.env` jedes Kunden), also schreibt der
# Host die Zahlen daneben — dasselbe Muster wie `apps/artifacts.json`.
# Und der Host prüft beim Ausführen alles noch einmal: Der Spool ist
# Daten, kein Vertrauen.
REHEARSAL_VIEW = "/apps-registry/rehearsal-options.json"


def _rehearsal_options():
    try:
        with open(REHEARSAL_VIEW, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _rehearsal_offer(name, inst):
    """Das Angebot „Generalprobe anlegen" fuer eine Produktiv-Instanz.

    Die Regeln stehen in `instance_view` — ohne Flask, ohne Datei, damit
    sie sich pruefen lassen. Hier wird nur die Ansicht des Hosts gelesen
    und der Name uebergeben, den der Mandant liest.
    """
    return iv.rehearsal_offer(name, inst, _rehearsal_options(),
                              local_name(name, inst))


REHEARSE_WAIT_SECONDS = 300   # entpackt Daten und installiert ein Paket


@app.post("/instances/<name>/rehearse")
def instance_rehearse(name):
    """Eine Generalprobe dieser Produktiv-Instanz bauen (RFC-0030).

    `require_instance_admin` ist genau D5: der `server_admin` des
    Knotens oder der `tenant_admin` DIESER Instanz. Der Host prüft es
    erneut — hier wird nur weitergereicht.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    inst = load_instances().get(name)
    if not inst:
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    to = (request.form.get("to") or "").strip().lower()
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]*", to):
        return _inst_back(name, err="Name der Generalprobe fehlt oder ist "
                                    "keiner (Kleinbuchstaben, Ziffern, "
                                    "Bindestriche).")
    code_from = (request.form.get("code_from") or "").strip()
    try:
        days = int(request.form.get("days") or 7)
    except ValueError:
        days = 7
    res = _queue_and_wait(name, {"action": "rehearse", "to": to,
                                 "code_from": code_from, "days": days},
                          REHEARSE_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Die Generalprobe wird noch gebaut — sieh "
                                    "gleich in der Instanzliste nach.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message",
                                            "Generalprobe fehlgeschlagen."))
    return redirect(f"/instances/{res.get('key') or to}?msg="
                    + quote(res.get("message", "Generalprobe gebaut.")),
                    code=303)


@app.post("/instances/<name>/rehearsal-extend")
def instance_rehearsal_extend(name):
    """Die Restlaufzeit einer Generalprobe verlängern (RFC-0030 D4).

    Jede Verlängerung steht im Mandantenprotokoll — eine sechsmal
    verlängerte Generalprobe ist keine mehr, und das darf keine
    Gedächtnisfrage sein.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    try:
        days = int(request.form.get("days") or 7)
    except ValueError:
        days = 7
    return _queue_and_redirect(name, {"action": "rehearsal-extend",
                                      "days": days},
                               CONFIG_WAIT_SECONDS)


# --------------------------------------------- Instanz-Diagnose (RFC-0038)
#
# Drei Ansichten, in steigender Empfindlichkeit, und die Reihenfolge ist
# die Gestaltung: Zustand immer (D1), das App-Log nur bei ausdrücklich
# geöffnetem Fenster (D2), die Gateway-Sicht nur solange dieses Fenster
# offen ist (D3). Dazu der Neustart (D4) im Reiter Verwaltung.
#
# Die Regeln stehen in `diagnose_view.py`, ohne Flask — wie store_view
# und instance_view. Hier stehen nur die PFADE dieses Knotens und die
# Routen.
#
# Warum das Portal den Zustand nicht selbst ermittelt: Es hat keinen
# Zugang zur Container-Laufzeit und soll keinen bekommen. Also schreibt
# der Host die Tatsachen daneben (appctl.STATE_VIEW) — dasselbe Muster
# wie apps/artifacts.json und apps/config-values.json.
STATE_VIEW = "/apps-registry/instance-state.json"
DIAGNOSE_DIR = "/apps-registry/diagnose"
# Was das Gateway aufgezeichnet hat, liegt in demselben Mount, den die
# Gesundheitsseite für das externe Zugriffsprotokoll schon liest.
GATEWAY_LOG_DIR = "/gateway-logs"
# Wieviel der Datei gelesen wird. Ein offenes Fenster kann 2 MiB
# erzeugen; die Seite zeigt die letzten Anfragen, nicht alle.
GATEWAY_LOG_TAIL_BYTES = 512 * 1024

DIAGNOSE_WAIT_SECONDS = 60      # schreibt Caddy-Sites und lädt das Gateway neu
RESTART_WAIT_SECONDS = 120      # erzeugt die Container neu


def _state_view(name):
    """Die Zustandsansicht des Hosts für eine Instanz, oder None.

    None ist nicht „läuft nicht". Ohne Ansicht sagt die Karte
    „unbekannt" — dieselbe Regel wie bei der Konfigurationskarte seit
    0.1.100, und aus demselben Grund: Eine Seite darf keine Störung
    behaupten, nur weil sie nichts gelesen hat.
    """
    try:
        with open(STATE_VIEW, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError, AttributeError):
        return None, ""
    mine = (doc.get("instances") or {}).get(name)
    return (mine if isinstance(mine, dict) else None), doc.get("written", "")


def _diagnose_snapshot(name):
    try:
        with open(os.path.join(DIAGNOSE_DIR, f"{name}.json"),
                  encoding="utf-8") as f:
            doc = json.load(f)
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def _gateway_log(name):
    """Die letzten Zeilen des Instanz-Protokolls des Gateways.

    Nur der Schwanz der Datei, und die erste (möglicherweise
    angeschnittene) Zeile fliegt weg — `gateway_rows` würde sie
    ohnehin verwerfen, aber so steht der Grund hier.
    """
    path = os.path.join(GATEWAY_LOG_DIR, f"diagnose-{name}.log")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - GATEWAY_LOG_TAIL_BYTES))
            raw = f.read()
    except OSError:
        return ""
    text = raw.decode("utf-8", "replace")
    return text.split("\n", 1)[1] if size > GATEWAY_LOG_TAIL_BYTES else text


def _diagnose_page(name, inst):
    """Alles, was der Reiter Diagnose braucht — in einem Stück."""
    view, written = _state_view(name)
    rows = dv.state_rows(inst, view)
    win = dv.window(inst)
    gw = dv.gateway_rows(_gateway_log(name)) if win else []
    return {
        "state": rows,
        "state_known": view is not None,
        "state_written": written[:19].replace("T", " "),
        "warning": dv.state_warning(rows),
        "window": win,
        "durations": dv.DURATIONS,
        "default_minutes": dv.DEFAULT_MINUTES,
        "log_warning": dv.LOG_WARNING,
        "collect_note": dv.COLLECT_NOTE,
        "log": dv.log_sections(_diagnose_snapshot(name)) if win else None,
        "gateway": gw,
        "cors_note": dv.cors_note(gw) if gw else "",
        # Ein Neustart, der hinter einem Deployment in der Schlange
        # steht, würde Container neu erzeugen, die das Deployment gerade
        # ersetzt. Die Seite sagt das, statt ihn einzureihen (D4).
        "deploy_running": bool(_deploy_now(name)),
    }


@app.post("/instances/<name>/diagnose")
def instance_diagnose(name):
    """Ein Diagnose-Fenster öffnen oder schließen (RFC-0038 D2).

    `require_instance_admin` ist genau D2: der `server_admin` des
    Knotens oder der `tenant_admin` DIESER Instanz — es ist seine App
    und sein Log. Der Host prüft beides erneut und dazu die Dauer: Der
    Spool ist Daten, kein Vertrauen.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    op = (request.form.get("op") or "").strip()
    if op == "close":
        res = _queue_and_wait(name, {"action": "diagnose-close"},
                              DIAGNOSE_WAIT_SECONDS)
        if res is None:
            return _inst_back(name, err="Das Schließen läuft noch — bitte "
                                        "gleich erneut prüfen.")
        if not res.get("ok"):
            return _inst_back(name, err=res.get("message",
                                                "Schließen fehlgeschlagen."))
        return _inst_back(name, msg="Diagnose-Fenster geschlossen — das "
                                    "Aufgezeichnete ist gelöscht.")
    if op == "refresh":
        # Nur eine neue Aufnahme des App-Logs. Die Gateway-Sicht liest
        # die Seite bei jedem Aufruf frisch aus der Datei, die braucht
        # dafür nichts.
        res = _queue_and_wait(name, {"action": "diagnose-logs"},
                              DIAGNOSE_WAIT_SECONDS)
        if res is None or not res.get("ok"):
            return _inst_back(name, err=(res or {}).get(
                "message", "Das Log konnte nicht gelesen werden."))
        return _inst_back(name, msg="Log neu aufgenommen.")
    try:
        minutes = int(request.form.get("minutes") or dv.DEFAULT_MINUTES)
    except ValueError:
        minutes = dv.DEFAULT_MINUTES
    if minutes not in dv.DURATIONS:
        return _inst_back(name, err="Diese Dauer gibt es nicht — 15, 30 oder "
                                    "60 Minuten.")
    res = _queue_and_wait(name, {"action": "diagnose-open",
                                 "minutes": minutes}, DIAGNOSE_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Das Öffnen läuft noch — bitte gleich "
                                    "erneut prüfen.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Öffnen "
                                            "fehlgeschlagen."))
    return _inst_back(name, msg=f"Diagnose-Fenster für {minutes} Minuten "
                                f"geöffnet. {dv.COLLECT_NOTE}")


# RFC-0044 stage 1 (oaap.net.remote-access 0.1): the object from the
# registry mount, same shape as _connect_data()/_load_destinations_all()
# above -- no secret ever lives in this file (a WireGuard private key,
# once stage 2 builds it, is shown once and never written to disk).
ACCESS_FILE = "/apps-registry/remote-access.json"
ACCESS_HOURS = (1, 8, 24)
ACCESS_DEFAULT_HOURS = 8
ACCESS_WAIT_SECONDS = 20  # a registry file only, no container and no gateway work


def _access_alive(rec):
    exp = str((rec or {}).get("expires") or "")
    try:
        when = datetime.fromisoformat(exp)
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when > datetime.now(timezone.utc)


def instance_services(inst):
    """Normalised list of an instance's services, newest-shape first.

    Mirrors appctl.py's helper of the same name (RFC-0016): each
    service is {service, container, image, build, port}, primary
    first. Instances installed before 0.1.31 have no `services` list --
    synthesise a single one from the flat container/image/svc_port
    fields so every caller treats old and new the same."""
    if inst.get("services"):
        return inst["services"]
    return [{"service": "", "container": inst.get("container"),
             "image": inst.get("image"), "build": inst.get("build", ""),
             "port": inst.get("svc_port")}]


def _access_page(name, inst):
    """Fernzugang-Reiter (RFC-0044): offene Zugänge dieser Instanz,
    neueste zuerst. 'forward' trägt Verkehr, 'wireguard' noch nicht --
    siehe die Spec, oaap.net.remote-access 0.2."""
    accesses = (_read_json(ACCESS_FILE) or {}).get("accesses") or {}
    rows = sorted(
        (r for r in accesses.values()
         if r.get("instance") == name and _access_alive(r)),
        key=lambda r: r.get("opened", ""), reverse=True)
    return {"rows": rows, "hours": ACCESS_HOURS,
            "default_hours": ACCESS_DEFAULT_HOURS,
            "services": [s.get("service") or "" for s in instance_services(inst)
                         if s.get("service")]}


@app.post("/instances/<name>/access")
def instance_access(name):
    """Einen Zugang öffnen oder schließen (RFC-0044).

    `require_instance_admin` ist D1: der `server_admin` des Knotens
    oder der `tenant_admin` DIESER Instanz. Der Host prüft alles erneut
    (Rolle, Dauer, Form, Dienst) -- der Spool ist Daten, kein Vertrauen.
    Eine Portweiterleitung trägt ab dem Öffnen Verkehr (§4); WireGuard
    legt weiterhin nur den Datensatz an.
    """
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    op = (request.form.get("op") or "").strip()
    if op == "close":
        ref = (request.form.get("ref") or "").strip()
        if not ref:
            return _inst_back(name, err="Kein Zugang angegeben.")
        res = _queue_and_wait(name, {"action": "access", "op": "close",
                                     "ref": ref}, ACCESS_WAIT_SECONDS)
        if res is None:
            return _inst_back(name, err="Das Schließen läuft noch — bitte "
                                        "gleich erneut prüfen.")
        if not res.get("ok"):
            return _inst_back(name, err=res.get("message",
                                                "Schließen fehlgeschlagen."))
        return _inst_back(name, msg="Zugang geschlossen.")
    if op != "open":
        return _inst_back(name, err="Unbekannte Aktion.")
    shape = (request.form.get("shape") or "forward").strip()
    holder = (request.form.get("holder") or "").strip()
    try:
        hours = int(request.form.get("hours") or ACCESS_DEFAULT_HOURS)
    except ValueError:
        hours = ACCESS_DEFAULT_HOURS
    if hours not in ACCESS_HOURS:
        return _inst_back(name, err="Diese Dauer gibt es nicht — 1, 8 oder "
                                    "24 Stunden.")
    service = (request.form.get("service") or "").strip()
    try:
        port = int(request.form.get("port") or 0)
    except ValueError:
        port = 0
    if shape == "forward" and not (service and port):
        return _inst_back(name, err="Eine Portweiterleitung braucht einen "
                                    "Dienst und einen Port.")
    res = _queue_and_wait(
        name, {"action": "access", "op": "open", "shape": shape,
               "holder": holder, "hours": hours, "service": service,
               "port": port}, ACCESS_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Das Öffnen läuft noch — bitte gleich "
                                    "erneut prüfen.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", "Öffnen "
                                            "fehlgeschlagen."))
    hint = (" Der/die Inhaber:in erreicht ihn mit oaap-expose.py forward "
            "--access <Id> --server <dieser Knoten> --local-port <frei "
            "wählbar>, mit dem eigenen API-Schlüssel." if shape == "forward"
            else " Noch ohne Verkehr — WireGuard ist noch nicht gebaut "
                 "(RFC-0044 §5).")
    return _inst_back(name, msg=res.get("message", "Zugang geöffnet.") + hint)


WAKE_KEY_FILE = "/apps-registry/wake-key"

WAKE_PAGE = """<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wird gestartet</title><style>
body{font-family:system-ui,sans-serif;display:grid;place-items:center;
min-height:100vh;margin:0;background:#f4f5f7;color:#1c2330}
main{max-width:32rem;padding:2rem;text-align:center}h1{font-size:1.4rem}
.bar{height:4px;background:#d8dce3;border-radius:2px;overflow:hidden;margin:1.5rem 0}
.bar i{display:block;height:100%;width:30%;background:#3b6fd4;
animation:m 1.4s ease-in-out infinite}
@keyframes m{0%{margin-left:-30%}100%{margin-left:100%}}
</style></head><body><main><h1>{{ headline }}</h1><p>{{ text }}</p>
<div class="bar"><i></i></div><p id="s"></p></main>
<script>
var auto = {{ 'true' if auto else 'false' }};
function poll(){fetch(location.href,{headers:{Accept:"application/json"},
 credentials:"same-origin",cache:"no-store"}).then(function(r){
 var t=r.headers.get("content-type")||"";
 /* once the instance is up this address is ITS page, not this one: anything
    that is not our JSON answer means the way is open */
 if(t.indexOf("json")<0){setTimeout(function(){location.reload();},500);return null;}
 return r.json();})
 .then(function(j){ if(!j)return; if(!j.asleep){location.reload();} else {setTimeout(poll,2000);} })
 .catch(function(){setTimeout(poll,3000);});}
if(auto){fetch(location.href,{method:"POST",credentials:"same-origin"})
 .then(function(){poll();}).catch(function(){poll();});}
else{setTimeout(poll,5000);}
</script></body></html>"""


@app.route("/wake/<name>", methods=["GET", "POST"])
def instance_wake(name):
    """The page a sleeping instance's address shows (RFC-0059 §2.3).

    The gateway rewrites EVERY path of a sleeping instance to this one, after
    the instance's own forward_auth -- so a request that arrives here with
    X-OAAP-Wake: auto has already been judged "may open this instance". The
    key proves it came from the gateway; the portal's own host, reached
    without it, is refused. A public route shows the page and never wakes.
    """
    try:
        with open(WAKE_KEY_FILE, encoding="utf-8") as f:
            key = f.read().strip()
    except OSError:
        key = ""
    given = request.headers.get("X-OAAP-Gateway-Key", "")
    if not key or not hmac.compare_digest(key, given):
        return "Forbidden", 403
    inst = load_instances().get(name)
    if not inst:
        return "Not found", 404
    state = inst.get("state") or ""
    asleep = state in ("standby", "waking")
    auto = request.headers.get("X-OAAP-Wake", "") == "auto"
    if request.method == "POST":
        if asleep and auto and state == "standby":
            _queue_with_id(_uuid.uuid4().hex, name, {"action": "wake"}, 0)
        return app.response_class(
            json.dumps({"asleep": asleep}), mimetype="application/json",
            headers={"Cache-Control": "no-store"})
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return app.response_class(
            json.dumps({"asleep": asleep}), mimetype="application/json",
            headers={"Cache-Control": "no-store"})
    if not asleep:
        return ("<!doctype html><meta charset=utf-8><script>location.reload()"
                "</script>", 200, {"Cache-Control": "no-store"})
    if auto:
        headline, text = ("Dein Arbeitsplatz wird gestartet",
                          "Er war im Standby. Das dauert einen Moment — "
                          "deine Dateien sind alle da.")
    else:
        headline, text = ("Diese Anwendung ruht",
                          "Sie ist im Standby. Wer sie öffnen darf, kann sie "
                          "nach der Anmeldung aufwecken.")
    return (render_template_string(WAKE_PAGE, headline=headline, text=text,
                                   auto=auto), 503,
            {"Retry-After": "5", "Cache-Control": "no-store"})


STANDBY_WAIT_SECONDS = 90       # Gateway umschreiben, Container anhalten
WAKE_WAIT_SECONDS = 200         # Container starten, auf die erste Antwort warten
MAINTENANCE_WAIT_SECONDS = 60   # Gateway-Site und Modus-Datei schreiben


CARE_WAIT_SECONDS = 20          # Schutz eintragen, Plan neu rechnen, Pflegedatei schreiben
_CARE_DAY = _re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _care_view(name):
    """Der Neustart-Plan des Knotens und der Schutz DIESER Instanz, aus der
    Pflegedatei (oaap.core.updates 2.7.2, 2.7.5) -- für die Karte."""
    facts = care_facts() or {}
    plan = facts.get("plan") or {}
    held = next((r for r in facts.get("protections") or []
                 if r.get("instance") == name), None)
    today = date.today()
    return {
        "known": bool(facts),
        "held": held,
        "plan_text": host_care.plan_text(plan, de=True) if plan else "",
        "overridden": any(r.get("instance") == name for r in plan.get("overridden") or []),
        "default_days": host_care.PROTECT_DEFAULT_DAYS,
        "max_days": host_care.PROTECT_MAX_DAYS,
        "today": today.isoformat(),
        "max_day": (today + timedelta(days=host_care.PROTECT_MAX_DAYS)).isoformat(),
    }


def _image_view(name):
    """Die Abbild-Lesung DIESER Instanz aus der Pflegedatei (RFC-0071 §3)."""
    facts = care_facts() or {}
    img = facts.get("images") or {}
    e = (img.get("instances") or {}).get(name)
    if not e:
        return {"known": bool(img), "services": [], "state": ""}
    rows = []
    # RFC-0071 §3: package names are the server_admin's view only (the CLI's
    # `oaap node care images`); a tenant admin sees the count and the date.
    names = _image_names(name) if is_server_admin() else {}
    for s in e["services"]:
        rows.append({
            "pkgs": names.get(s.get("service") or "", []),
            "service": s.get("service") or "",
            "image": s.get("image", ""),
            "word": host_care.IMAGE_WORDS_DE.get(s["state"], s["state"]),
            "state": s["state"],
            "open": s["open"],
            "oldest": s.get("oldest", ""),
            "base": s.get("base") or "",
            "built": (s.get("built") or "")[:10],
            "behind": s.get("behind"),
            "why": s.get("why", ""),
            # RFC-0130 §2.3: why "unknown", in one sentence
            "unknown_de": s.get("unknown_de", ""),
        })
    rb = (load_instances().get(name) or {}).get("rebuild") or {}
    helps = host_care.rebuild_helps(e["services"], de=True)
    return {"known": True, "services": rows, "state": e["state"],
            # Darf der Knoten neu bauen ist nicht: hilft es. Eine festgenagelte
            # Basis kommt mit denselben Paketen zurück (code-server, 06.11.).
            "helps": helps[0], "helps_text": helps[1],
            "word": host_care.IMAGE_WORDS_DE.get(e["state"], e["state"]),
            "computed": (img.get("computed") or "")[:16].replace("T", " "),
            # RFC-0071 Stufe 2: der letzte Neubau, in Worten.
            "rebuild": {"state": rb.get("state", ""), "at": str(rb.get("at", ""))[:16].replace("T", " "),
                        "by": rb.get("by", ""), "why": rb.get("why", ""),
                        "text": REBUILD_WORDS.get(rb.get("state", ""), "")},
            # RFC-0071 §15: woraus ein Neubau baut, und ob der Knoten selbst darf.
            **_rebuild_view(load_instances().get(name) or {})}


IMAGES_STATE_FILE = "/apps-registry/images-state.json"


def _image_names(name):
    """{service: [{package, dsa, published, fixed, installed}]} of one
    instance, from the node's image reading (images-state.json)."""
    st = _read_json(IMAGES_STATE_FILE) or {}
    imgs = st.get("images") or {}
    out = {}
    for r in st.get("rows") or []:
        if r.get("instance") != name:
            continue
        items = (imgs.get(r.get("image_id")) or {}).get("items") or []
        out[r.get("service") or ""] = [
            {k: str(i.get(k, "")) for k in ("package", "dsa", "published", "fixed",
                                             "installed")} for i in items]
    return out


SOURCE_WORDS = {"artifact": "aus dem zurückbehaltenen Paket",
                "git": "aus dem festgehaltenen Git-Commit",
                "pull": "durch neues Holen des fremden Abbilds"}


def _rebuild_view(inst):
    kind, why = host_care.rebuild_source(inst)
    heal, heal_why = host_care.self_heal(inst)
    commit = ((inst.get("source") or {}).get("commit") or "")[:12]
    if kind:
        why_de = ""
    elif "before the commit was recorded" in why:
        why_de = ("Diese Instanz kam aus Git, bevor der Commit festgehalten wurde. "
                  "Ein Store-Update hält ihn fest; danach geht der Neubau.")
    elif "package is missing" in why:
        why_de = "Das zurückbehaltene Paket fehlt."
    else:
        why_de = ("Neu bauen geht nur aus dem zurückbehaltenen Paket oder dem "
                  "festgehaltenen Git-Commit (RFC-0071 §8.1); diese Instanz kam aus "
                  "einer Quelle, die sich seither geändert haben kann.")
    if heal:
        heal_de = "möglich — die App sagt zu, dass ein Neubau nur die Basis ändert."
    elif not kind:
        heal_de = "nicht möglich — " + why_de[0].lower() + why_de[1:]
    else:
        heal_de = ("nicht möglich — die App sagt nicht zu, dass ein Neubau nur die "
                   "Basis ändert (Manifest care.rebuild: self). Von Hand neu bauen geht.")
    return {"artifact": bool(kind), "rebuildable": bool(kind), "source": kind,
            "source_text": SOURCE_WORDS.get(kind, ""), "commit": commit,
            "why_not": why_de, "self_heal": heal, "self_heal_text": heal_de}


REBUILD_WORDS = {
    "running": "Der Neubau läuft gerade.",
    "done": "Auf frischer Basis neu gebaut; die Instanz antwortet.",
    "unchanged": "Nichts neu zu bauen: die Basis ist upstream nicht weitergezogen.",
    "build-failed": "Der Bau auf der neuen Basis ist gescheitert — die Instanz lief unverändert weiter.",
    "fallback": "Neu gebaut, aber der neue Container antwortete nicht — die Instanz läuft wieder auf dem vorigen Abbild.",
    "back": "Von Hand zurück auf das vorige Abbild.",
    "error": "Der Neubau brach mit einem Fehler ab.",
}
REBUILD_WAIT_SECONDS = 8


@app.post("/instances/<name>/rebuild/<op>")
def instance_rebuild_act(name, op):
    """Neu bauen / zurück (RFC-0071 Stufe 2): ein Auftrag durch den Spool; der
    Knoten urteilt über Rolle, Mandant, Schutz und Testinstanz noch einmal."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    if op not in ("start", "back"):
        return _inst_back(name)
    res = _queue_and_wait(name, {"action": "rebuild", "op": op}, REBUILD_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, msg="Der Neubau läuft — das Ergebnis steht in ein bis zwei "
                                    "Minuten auf der Karte „Abbild“.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message") or "Abgewiesen.")
    return _inst_back(name, msg=res.get("message") or "Erledigt.")


@app.post("/instances/<name>/care/<op>")
def instance_care_act(name, op):
    """Schützen, verlängern, aufheben (RFC-0069 Stufe 5): ein Auftrag durch den
    Spool, der Knoten urteilt noch einmal -- Rolle und Mandant aus dem Datensatz
    des Handelnden, nicht aus dieser Anfrage."""
    denied = require_instance_admin(name)
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}", code=303)
    if op not in ("protect", "release"):
        return _inst_back(name)
    args = {}
    if op == "protect":
        reason = (request.form.get("reason") or "").strip()[:300]
        if not reason:
            return _inst_back(name, err="Bitte eine Begründung angeben — sie steht im "
                                        "Protokoll des Mandanten.", keep=("until",))
        until = (request.form.get("until") or "").strip()
        if until and not _CARE_DAY.match(until):
            return _inst_back(name, err="Das Ende ist ein Tag als JJJJ-MM-TT.",
                              keep=("reason",))
        args = {"reason": reason, "until": until}
    res = _queue_and_wait(name, {"action": "care", "op": op, "args": args},
                          CARE_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Der Knoten hat noch nicht geantwortet — was er "
                                    "entschieden hat, zeigt diese Karte nach dem "
                                    "nächsten Minutenlauf.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message") or "Abgewiesen.")
    return _inst_back(name, msg=res.get("message") or "Erledigt.")


def _mode_view(inst):
    """Standby und Wartung einer Instanz für die Karte (RFC-0059)."""
    state = inst.get("state") or ""
    m = inst.get("maintenance") or None
    lr = inst.get("login_required") or None
    sb = inst.get("standby") or {}
    ai = inst.get("ai_fetchers") if isinstance(inst.get("ai_fetchers"), dict) else {}
    ai_lv = site_stats.ai_level(ai.get("block"))
    sw = inst.get("site_watch") if isinstance(inst.get("site_watch"), dict) else {}
    sw = sw if sw.get("on") is True else {}
    sc = inst.get("site_check") if isinstance(inst.get("site_check"), dict) else {}
    sc = sc if sc.get("on") is True else {}
    return {
        "state": state if state in ("standby", "waking") else "",
        "since": str(sb.get("since", ""))[:19].replace("T", " "),
        "by": sb.get("by", ""),
        "maintenance": bool(m),
        "m_since": str((m or {}).get("since", ""))[:19].replace("T", " "),
        "m_by": (m or {}).get("by", ""),
        "m_message": (m or {}).get("message", ""),
        # gateway 0.2.27: the switch "KI-Abrufer"
        "ai": {"level": ai_lv, "title": site_stats.AI_LEVEL_TITLES[ai_lv],
               "since": str(ai.get("since", ""))[:19].replace("T", " ") if ai_lv else "",
               "by": ai.get("by", "") if ai_lv else "",
               "reason": ai.get("reason", "") if ai_lv else "",
               "names": site_stats.ai_blocked(ai_lv)[2],
               "choices": AI_CHOICES},
        # I-81 idea 5: "Hinweise zur Webseite"
        "watch": {"on": bool(sw), "since": str(sw.get("since", ""))[:19].replace("T", " "),
                  "by": sw.get("by", ""),
                  "production": (inst.get("channel") or "production") != "test"
                  and not inst.get("rehearsal"),
                  "google_days": site_stats.GOOGLE_DAYS},
        # RFC-0141: "Seiten-Check"
        "check": {"on": bool(sc), "since": str(sc.get("since", ""))[:19].replace("T", " "),
                  "by": sc.get("by", "")},
        # RFC-0092: login on every route
        "strict": bool(lr),
        "s_since": str((lr or {}).get("since", ""))[:19].replace("T", " "),
        "s_by": (lr or {}).get("by", ""),
        "s_reason": (lr or {}).get("reason", ""),
        "public_routes": sorted(r.get("path", "") for r in
                                (inst.get("routes") or [])
                                if "public" in (r.get("roles") or [])),
        "rehearsal": bool(inst.get("rehearsal")),
    }


def _mode_action(name, payload, wait, ok_text, fail_text, pending_text):
    denied = require_instance_may(
        name, bindings.action(payload.get("action", ""), payload, caller_name()))
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    if _deploy_now(name):
        return _inst_back(name, err="Für diese Instanz läuft gerade ein "
                                    "Deployment — warte, bis es fertig ist.")
    res = _queue_and_wait(name, payload, wait)
    if res is None:
        return _inst_back(name, err=pending_text)
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message", fail_text))
    return _inst_back(name, msg=ok_text)


@app.post("/instances/<name>/standby")
def instance_standby_button(name):
    """Die Instanz schlafen legen (RFC-0059): Daten bleiben, Container ruhen."""
    return _mode_action(
        name, {"action": "standby"}, STANDBY_WAIT_SECONDS,
        "Die Instanz schläft jetzt. Wer sie öffnen darf, kann sie über die "
        "Weckseite aufwecken — oder du hier.",
        "Standby fehlgeschlagen.",
        "Der Standby läuft noch — der Zustand ist gleich in der Instanzliste "
        "zu sehen.")


@app.post("/instances/<name>/wake")
def instance_wake_button(name):
    return _mode_action(
        name, {"action": "wake"}, WAKE_WAIT_SECONDS,
        "Die Instanz ist wieder da.", "Aufwecken fehlgeschlagen.",
        "Das Aufwecken läuft noch — die App braucht etwas länger zum Starten.")


@app.post("/instances/<name>/maintenance")
def instance_maintenance_button(name):
    """Wartungsmodus ein/aus; nur Verwalter kommen währenddessen hinein."""
    on = request.form.get("op") == "on"
    message = (request.form.get("message") or "").strip()[:500] if on else ""
    return _mode_action(
        name, {"action": "maintenance", "on": on, "message": message},
        MAINTENANCE_WAIT_SECONDS,
        "Wartungsmodus ist an — nur Verwalter kommen noch hinein." if on
        else "Wartungsmodus ist aus.",
        "Wartungsmodus konnte nicht umgeschaltet werden.",
        "Die Umschaltung läuft noch — bitte gleich erneut prüfen.")


AI_CHOICES = (
    ("", site_stats.AI_LEVEL_TITLES[""],
     "keine Vorgabe der Plattform (Standard)"),
    ("training", site_stats.AI_LEVEL_TITLES["training"],
     "Crawler, die für das Training von Modellen sammeln: "
     + ", ".join(site_stats.ai_blocked("training")[0]) + ". KI-Suchen und Fragen "
     "aus einem Chat dürfen weiter abrufen."),
    ("all", site_stats.AI_LEVEL_TITLES["all"],
     "zusätzlich KI-Suchen und Abrufe für eine Frage im Chat (ChatGPT, Claude, "
     "Perplexity, Mistral) — die Seite taucht dann in KI-Antworten nicht mehr auf."),
)


@app.post("/instances/<name>/ai-fetchers")
def instance_ai_fetchers_button(name):
    """gateway 0.2.27: KI-Abrufer zulassen, Training sperren oder alle sperren."""
    level = request.form.get("level") or ""
    if level and not site_stats.ai_level(level):
        return _inst_back(name, err="Unbekannte Stufe.")
    reason = (request.form.get("reason") or "").strip()[:300] if level else ""
    return _mode_action(
        name, {"action": "ai-fetchers", "level": level, "reason": reason},
        MAINTENANCE_WAIT_SECONDS,
        "KI-Abrufer: " + site_stats.AI_LEVEL_TITLES[site_stats.ai_level(level)] + ".",
        "Der Schalter konnte nicht umgeschaltet werden.",
        "Die Umschaltung läuft noch — bitte gleich erneut prüfen.")


# --- RFC-0143: Zuständige einer Instanz ------------------------------------

PEOPLE_ROLES = tuple((r, bindings.TITLES[r]) for r in bindings.ROLES)
_PEOPLE_TITLE = dict(PEOPLE_ROLES)


def _people_of(inst):
    return bindings.people_of(inst)


def _people_view(name, inst):
    """Die Karte „Zuständige“: Bindungen der Instanz, die der
    Produktivinstanz, zu der sie gehört (D2), und wen der Mandant noch
    binden könnte. Nur Anzeige -- urteilen tut der Knoten (`may()`)."""
    tid = resolve_tenant(inst.get("tenant")) or ""
    users = [u for u in identity_users()
             if (resolve_tenant(u.get("tenant")) or "") == tid]
    alive = {u.get("username") for u in users if u.get("active", True)}
    rows = [{"person": p["person"], "role": p["role"],
             "title": _PEOPLE_TITLE[p["role"]],
             "since": str(p.get("since", ""))[:10], "by": p.get("by", ""),
             "dead": p["person"] not in alive}
            for p in _people_of(inst)]
    through = []
    insts = load_instances()
    reh = inst.get("rehearsal") if isinstance(inst.get("rehearsal"), dict) else {}
    pkey = reh.get("of") or ""
    if not pkey and (inst.get("channel") or "production") == "test":
        pkey = next((k for k, i in sorted(insts.items())
                     if k != name and (i.get("source") or {}).get("promoted_from") == name
                     and (resolve_tenant(i.get("tenant")) or "") == tid), "")
    pinst = insts.get(pkey) if pkey else None
    if pinst is not None and (resolve_tenant(pinst.get("tenant")) or "") == tid:
        through = [{"person": p["person"], "title": _PEOPLE_TITLE[p["role"]], "via": pkey,
                    "via_name": pinst.get("name") or pkey} for p in _people_of(pinst)]
    bound = {r["person"] for r in rows}
    candidates = sorted(u.get("username") for u in users
                        if u.get("active", True) and u.get("username")
                        and u.get("username") not in bound
                        and not str(u.get("username")).startswith("instance:")
                        and "server_admin" not in (u.get("roles") or []))
    return {"rows": rows, "through": through, "candidates": candidates,
            "roles": PEOPLE_ROLES}


@app.post("/instances/<name>/people")
def instance_people_button(name):
    """RFC-0143 §3: eine Person binden, die Rolle ändern, die Bindung
    beenden. Nur Mandanten- und Server-Admin (D3); der Knoten prüft Person,
    Mandant und Rolle noch einmal."""
    op = request.form.get("op") or ""
    person = (request.form.get("person") or "").strip()
    role = request.form.get("role") or ""
    if op not in ("add", "set", "remove") or not person:
        denied = require_instance_admin(name)
        return denied or _inst_back(name, err="Unvollständige Angabe.")
    title = _PEOPLE_TITLE.get(role, "")
    ok_text = {"add": f"{person} ist jetzt {title}.",
               "set": f"{person} ist jetzt {title}.",
               "remove": f"Die Bindung von {person} ist beendet."}[op]
    return _mode_action(
        name, {"action": "instance-people", "op": op, "person": person, "role": role},
        MAINTENANCE_WAIT_SECONDS, ok_text,
        "Die Zuständigen konnten nicht geändert werden.",
        "Die Änderung läuft noch — bitte gleich erneut prüfen.")


MINE_BODY = """
<h1>Meine Instanzen</h1>
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<p class="muted">Die Instanzen, für die du zuständig bist. Was du hier tun darfst, hängt von
   deiner Rolle ab: <strong>Beobachter</strong> sehen, <strong>Betreuer</strong> schalten die
   Wartung, starten neu und lösen „Jetzt prüfen“ aus, <strong>Verantwortliche</strong>
   schalten außerdem den Seiten-Check ein und aus. Gebunden hat dich die
   Mandantenverwaltung; sie ändert auch deine Rolle.</p>
{% if not rows %}
<div class="card"><p><strong>Du bist an keine Instanz gebunden.</strong></p></div>
{% endif %}
{% for r in rows %}
<div class="card" id="i-{{ r.key }}">
  <h2><a href="/instances/{{ r.key }}">{{ r.name }}</a> <span class="badge">{{ r.title }}</span>
      {% if r.channel_label %}<span class="muted" style="font-size:.8em">{{ r.channel_label }}</span>{% endif %}</h2>
  {% if r.via %}<p class="muted" style="margin-top:0">Zuständig über die Produktivinstanz
     <strong>{{ r.via_name }}</strong>.</p>{% endif %}
  {% if not r.works %}<p class="err">Dein Konto gehört nicht (mehr) zum Mandanten dieser
     Instanz — die Bindung wirkt nicht.</p>{% endif %}
  <table class="mini">
    <tr><th>Zustand</th><td title="{{ r.status.detail }}"><span class="dot {{ r.status.state }}"></span>{{ r.status.label }}
        {% if r.maintenance %} <span class="badge todo">Wartung an</span>{% endif %}
        {% if r.url %} · <a href="{{ r.url }}" target="_blank" rel="noopener">öffnen</a>{% endif %}</td></tr>
    <tr><th>Heute</th><td>{% if r.views is none %}<span class="muted">keine Seitenstatistik</span>
        {% else %}{{ r.views }} Seitenaufrufe, {{ r.visits }} Besuche{% endif %}</td></tr>
    <tr><th>Seiten-Check</th><td>{% if not r.check %}<span class="muted">noch nicht gelaufen</span>
        {% elif r.check.grey %}{{ r.check.at }} UTC — nicht erreichbar
        {% else %}{{ r.check.at }} UTC — {{ r.check.red }} rot, {{ r.check.yellow }} gelb{% endif %}</td></tr>
  </table>
  {% if r.can['maintenance'] or r.can['restart'] or r.can['site-check:run'] or r.can['site-check'] %}
  <div style="display:flex;flex-wrap:wrap;gap:.4rem;margin-top:.6rem">
    {% if r.can['maintenance'] %}
    <form method="post" action="/instances/{{ r.key }}/maintenance" style="margin:0">
      <input type="hidden" name="back" value="mine">
      <input type="hidden" name="op" value="{{ 'off' if r.maintenance else 'on' }}">
      <button class="secondary">{{ 'Wartung aus' if r.maintenance else 'Wartung an' }}</button>
    </form>
    {% endif %}
    {% if r.can['restart'] %}
    <form method="post" action="/instances/{{ r.key }}/restart" style="margin:0">
      <input type="hidden" name="back" value="mine">
      <button class="secondary">Neu starten</button>
    </form>
    {% endif %}
    {% if r.can['site-check:run'] %}
    <form method="post" action="/instances/{{ r.key }}/site-check" style="margin:0">
      <input type="hidden" name="back" value="mine">
      <input type="hidden" name="op" value="run">
      <button class="secondary">Jetzt prüfen</button>
    </form>
    {% endif %}
    {% if r.can['site-check'] %}
    <form method="post" action="/instances/{{ r.key }}/site-check" style="margin:0">
      <input type="hidden" name="back" value="mine">
      <input type="hidden" name="op" value="{{ 'off' if r.check_on else 'on' }}">
      <button class="secondary">{{ 'Seiten-Check aus' if r.check_on else 'Seiten-Check an' }}</button>
    </form>
    {% endif %}
  </div>
  {% endif %}
  <h3 style="margin:.9rem 0 .3rem;font-size:1rem">Per E-Mail an mich</h3>
  {% if not has_mail %}<p class="muted">Dein Konto hat keine E-Mail-Adresse — die
     Mandantenverwaltung kann sie unter Benutzer eintragen.</p>{% endif %}
  <table class="mini">
    {% for h in r.hears %}
    <tr><td>{{ h.title }}</td>
        <td>{{ 'an' if h.on else 'aus' }}</td>
        <td>{% if r.works %}
          <form method="post" action="/meine-instanzen/{{ r.key }}/notify" style="margin:0">
            <input type="hidden" name="back" value="mine">
            <input type="hidden" name="type" value="{{ h.type }}">
            <input type="hidden" name="op" value="{{ 'off' if h.on else 'on' }}">
            <button class="secondary">{{ 'Abschalten' if h.on else 'Einschalten' }}</button>
          </form>{% endif %}</td></tr>
    {% endfor %}
  </table>
</div>
{% endfor %}
"""


# --- RFC-0143 Stufe 2: Meine Instanzen ---------------------------------------

def _has_bindings():
    """Ist der Aufrufer an mindestens eine Instanz gebunden? (Menüeintrag)"""
    me = caller_name()
    if not me:
        return False
    try:
        return bool(bindings.mine(load_instances(), me, resolve_tenant))
    except Exception:                               # noqa: BLE001
        return False


# Die Knöpfe einer Bindung: (Aktion, die bindings.ACTIONS prüft, Beschriftung)
MINE_BUTTONS = (("maintenance", "Wartung"), ("restart", "Neu starten"),
                ("site-check:run", "Jetzt prüfen"), ("site-check", "Seiten-Check schalten"))


def _mine_rows(me):
    insts = load_instances()
    users = identity_users()
    acct = next((u for u in users if u.get("username") == me), None) or {}
    alive = bool(acct) and acct.get("active", True)
    my_tid = resolve_tenant(acct.get("tenant")) if acct else None
    chosen = [(k, b, via) for k, b, via in bindings.mine(insts, me, resolve_tenant)]
    asleep = {k: _sleep_status(insts[k]) for k, _b, _v in chosen}
    probed = fleet_view.probe_all([(k, insts[k]) for k, _b, _v in chosen if not asleep[k]],
                                  _instance_probe)
    rows = []
    for k, b, via in chosen:
        inst = insts[k]
        tid = resolve_tenant(inst.get("tenant"))
        st = asleep[k] or probed.get(k) or ("unknown", "Unbekannt", "")
        works = alive and tid == my_tid
        idir = instance_metrics.instance_dir(METRICS_DIR, tid, k) if tid else ""
        today = site_stats.read(idir, 1) if idir else None
        chk = site_check.view(idir, k) if idir else {}
        last = chk.get("last") or {}
        acts = bindings.ACTIONS[b["role"]] if works else frozenset()
        rows.append({
            "key": k, "name": local_name(k, inst), "url": _site_url(k, inst),
            "role": b["role"], "title": bindings.TITLES[b["role"]],
            "via": via if via != k else "",
            "via_name": local_name(via, insts.get(via) or {}) if via and via != k else "",
            "channel_label": CHANNEL_LABELS.get(inst.get("channel", "production"),
                                                inst.get("channel", "")),
            "status": {"state": st[0], "label": st[1], "detail": st[2]},
            "maintenance": bool(inst.get("maintenance")),
            "check_on": bool((inst.get("site_check") or {}).get("on")),
            "views": (today or {}).get("views", 0) if today else None,
            "visits": ((today or {}).get("visits") or {}).get("n", 0) if today else None,
            "check": ({"at": str(last.get("at", ""))[:16].replace("T", " "),
                       "red": chk.get("red", 0), "yellow": chk.get("yellow", 0),
                       "grey": bool(last.get("grey"))} if last else None),
            "can": {a: a in acts for a, _t in MINE_BUTTONS},
            "works": works,
            "hears": [{"type": t, "title": bindings.NOTIFY_TITLES[t],
                       "on": bindings.hears(b, t)} for t in bindings.NOTIFY_TYPES],
        })
    return rows, bool(acct.get("email"))


@app.get("/meine-instanzen")
def my_instances():
    """RFC-0143 §5: die Instanzen, an die der Aufrufer gebunden ist -- mit
    Zustand, Tageszahlen, letztem Seiten-Check, den Knöpfen seiner Rolle und
    seinen eigenen Benachrichtigungen. Nur Anzeige: jeder Knopf geht durch
    den Spool, der Knoten urteilt (`may()`)."""
    me = caller_name()
    if not me:
        return "Nicht angemeldet.", 401
    rows, has_mail = _mine_rows(me)
    return page(MINE_BODY, "Meine Instanzen", "mine", rows=rows, has_mail=has_mail,
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.post("/meine-instanzen/<name>/notify")
def my_instance_notify(name):
    """D4: eine Meldungsart für sich selbst an- oder abschalten. Der Knoten
    lässt das jede gebundene Person nur für sich selbst zu (`people:self`)."""
    ntype = request.form.get("type") or ""
    on = request.form.get("op") == "on"
    if ntype not in bindings.NOTIFY_TYPES:
        return _inst_back(name, err="Unbekannte Meldungsart.")
    title = bindings.NOTIFY_TITLES[ntype]
    return _mode_action(
        name, {"action": "instance-people", "op": "notify", "person": caller_name(),
               "type": ntype, "on": on}, MAINTENANCE_WAIT_SECONDS,
        f"„{title}“ kommt jetzt per E-Mail." if on else f"„{title}“ kommt nicht mehr per E-Mail.",
        "Die Einstellung konnte nicht geändert werden.",
        "Die Änderung läuft noch — bitte gleich erneut prüfen.")


@app.post("/instances/<name>/site-watch")
def instance_site_watch_button(name):
    """I-81 Idee 5: Hinweise zur Webseite per Verteiler ein/aus."""
    on = request.form.get("op") == "on"
    return _mode_action(
        name, {"action": "site-watch", "on": on}, MAINTENANCE_WAIT_SECONDS,
        "Hinweise zur Webseite sind an — die Verteiler des Mandanten hören davon."
        if on else "Hinweise zur Webseite sind aus.",
        "Die Hinweise konnten nicht umgeschaltet werden.",
        "Die Umschaltung läuft noch — bitte gleich erneut prüfen.")


@app.post("/instances/<name>/site-check")
def instance_site_check_button(name):
    """RFC-0141 §4: Seiten-Check ein/aus, oder „Jetzt prüfen“ (höchstens einmal
    pro Stunde -- der Knoten urteilt, nicht diese Anfrage)."""
    op = request.form.get("op")
    if op == "run":
        return _mode_action(
            name, {"action": "site-check", "op": "run"}, MAINTENANCE_WAIT_SECONDS,
            "Die Prüfung läuft — das Ergebnis steht nach etwa einer Minute hier "
            "(Seite neu laden).",
            "Die Prüfung konnte nicht gestartet werden.",
            "Der Auftrag liegt beim Knoten — das Ergebnis steht nach dem nächsten "
            "Minutenlauf hier.")
    on = op == "on"
    return _mode_action(
        name, {"action": "site-check", "on": on}, MAINTENANCE_WAIT_SECONDS,
        "Der Seiten-Check ist an — der erste Lauf hat begonnen, das Ergebnis steht "
        "nach etwa einer Minute hier." if on else "Der Seiten-Check ist aus; die "
        "letzten Ergebnisse bleiben sichtbar.",
        "Der Seiten-Check konnte nicht umgeschaltet werden.",
        "Die Umschaltung läuft noch — bitte gleich erneut prüfen.")


@app.post("/instances/<name>/login-required")
def instance_login_required_button(name):
    """RFC-0092: jede Route fragt nach der Anmeldung, auch die öffentlichen."""
    on = request.form.get("op") == "on"
    reason = (request.form.get("reason") or "").strip()[:300] if on else ""
    return _mode_action(
        name, {"action": "login-required", "on": on, "reason": reason},
        MAINTENANCE_WAIT_SECONDS,
        "Jede Route verlangt jetzt eine Anmeldung." if on
        else "Die Instanz folgt wieder den Routen ihres Pakets.",
        "Der Schalter konnte nicht umgeschaltet werden.",
        "Die Umschaltung läuft noch — bitte gleich erneut prüfen.")


@app.post("/instances/<name>/restart")
def instance_restart(name):
    """Die Container dieser Instanz neu erzeugen (RFC-0038 D4).

    Technisch genau, was das Speichern der Konfiguration schon tut —
    ein einziger Weg für Installation, Wiederherstellung, Konfiguration
    und Neustart. Ein zweiter, leichterer wäre der, der auseinanderläuft.
    """
    denied = require_instance_may(name, "restart")
    if denied:
        return denied
    if not load_instances().get(name):
        return redirect(f"/instances?back=1&err={quote('Instanz nicht gefunden.')}",
                        code=303)
    if _deploy_now(name):
        return _inst_back(name, err="Für diese Instanz läuft gerade ein "
                                    "Deployment. Ein Neustart würde damit "
                                    "kollidieren — warte, bis es fertig ist.")
    res = _queue_and_wait(name, {"action": "restart"}, RESTART_WAIT_SECONDS)
    if res is None:
        return _inst_back(name, err="Der Neustart läuft noch — der Zustand "
                                    "im Reiter Diagnose sagt, ob er "
                                    "durchgekommen ist.")
    if not res.get("ok"):
        return _inst_back(name, err=res.get("message",
                                            "Neustart fehlgeschlagen."))
    return _inst_back(name, msg="Die App wurde neu gestartet — "
                                + (res.get("message") or ""))


def _queue_and_redirect(name, payload, wait_seconds):
    """Queue a change and turn the worker's verdict into a redirect."""
    res = _queue_and_wait(name, payload, wait_seconds)
    if res is None:
        return _inst_back(
            name, err="Die Änderung läuft noch — bitte gleich erneut prüfen.")
    if res.get("ok"):
        return _inst_back(name, msg="Gespeichert.")
    return _inst_back(name, err=res.get("message", "Speichern fehlgeschlagen."))


def _queue_and_wait(name, payload, wait_seconds):
    """Hand a change to the host-side worker and wait for its verdict.

    Returns the worker's result dict, or None if it did not answer in
    time. The request file may carry configuration values, so it is
    written 0600 -- it lives in the spool only until the worker
    consumes it.
    """
    return _queue_with_id(_uuid.uuid4().hex, name, payload, wait_seconds)


def _queue_with_id(rid, name, payload, wait_seconds):
    """Same, with the request id decided by the caller.

    An artifact upload has to write its package next to the request
    under that id (RFC-0019), so it cannot let the queue invent one.
    """
    os.makedirs(SPOOL_QUEUE, exist_ok=True)
    tmp = os.path.join(SPOOL_DIR, f".req-{rid}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"id": rid, "instance": name,
                   "by": request.headers.get("X-OAAP-User", "?"),
                   "requested": datetime.now(timezone.utc).isoformat(),
                   **payload}, f)
    os.replace(tmp, os.path.join(SPOOL_QUEUE, f"{rid}.json"))
    res_path = os.path.join(SPOOL_RESULTS, f"{rid}.json")
    deadline = _time.time() + wait_seconds
    while _time.time() < deadline:
        if os.path.exists(res_path):
            try:
                with open(res_path, encoding="utf-8") as f:
                    return json.load(f)
            finally:
                os.remove(res_path)
        _time.sleep(1)
    return None


# ---------------------------------------------------------------------------
# The management API (oaap.core.management 0.1): the cohort commands for a
# tenant's own trainer. The module does the doors and the hand-over; the
# host-side worker (appctl.cohort_job) does the work and re-checks it.
import management_api  # noqa: E402

management_api.init(
    app, caller_name, caller_roles, caller_scope,
    lambda host: host_tenant_scope(host)[0], _queue_with_id)


# ---------------------------------------------------------------------------
# First-run wizard

@app.get("/setup")
def setup_form():
    return render_template_string(SETUP_PAGE, done=setup_done(), error=None)


SETUP_PROFILE_WAIT_SECONDS = 15  # writes one small file, no docker work


@app.post("/setup")
def setup_submit():
    if setup_done():
        return render_template_string(SETUP_PAGE, done=True, error=None)
    token = request.form.get("token", "").strip()
    # The node profile is written BEFORE the admin is created, because
    # the host worker accepts it only while setup is still open (and
    # only against the real setup token, which it checks itself). Doing
    # it afterwards would race with the very flag that guards it.
    if request.form.get("profile_dev"):
        res = _queue_and_wait("", {"action": "node", "profiles": ["dev"],
                                   "setup_token": token},
                              SETUP_PROFILE_WAIT_SECONDS)
        if res is None or not res.get("ok"):
            # Stop before creating the admin: a half-applied first run is
            # worse than a repeated one, and the form can simply be sent
            # again (the setup token is still valid).
            why = res.get("message", "") if res else \
                "der Dienst auf dem Server hat nicht rechtzeitig geantwortet"
            return render_template_string(
                SETUP_PAGE, done=False,
                error=f"Das Knoten-Profil konnte nicht gesetzt werden ({why}). "
                      "Bitte erneut absenden — oder ohne Haken fortfahren und "
                      "das Profil später mit 'sudo oaap node add-profile dev' "
                      "setzen."), 503
    resp = INTERNAL.post(f"{IDENTITY}/internal/setup", json={
        "token": token,
        "username": request.form.get("username", ""),
        "password": request.form.get("password", ""),
    }, timeout=5)
    if resp.status_code == 201:
        return redirect("/auth/login", code=303)
    error = resp.json().get("error", f"Einrichtung fehlgeschlagen (HTTP {resp.status_code}).")
    return render_template_string(SETUP_PAGE, done=False, error=error), resp.status_code


# ---------------------------------------------------------------------------
# Digitaler Zwilling (RFC-0031 Bauplan Schritt 5) -- the twin browser.
# 'twin_view.py' holds the pure rules (what to show); every route here
# does the I/O: calling twin's own '/internal/*' API via _twin_call()
# (defined next to TWIN_INTERNAL near the top of this file) and
# rendering the result. Role gates below are a fast, plain-German
# refusal before the round trip -- the twin service re-checks the same
# role itself and is the real authority (its own require_person, and
# each route's own check), exactly the split identity's '/internal/*'
# comment already describes for that service.

def require_twin():
    if not (caller_roles() & {"user", "keyuser", "admin", "tenant_admin"}):
        return ("Zugriff verweigert: der Zwilling erfordert eine "
                "Mandantenrolle (user, keyuser, admin oder tenant_admin)."), 403
    return None


def require_twin_write():
    if not (caller_roles() & {"admin", "keyuser", "tenant_admin"}):
        return ("Zugriff verweigert: erfordert die Rolle admin, keyuser "
                "oder tenant_admin."), 403
    return None


def require_twin_admin():
    if "tenant_admin" not in caller_roles():
        return "Zugriff verweigert: erfordert die Rolle tenant_admin.", 403
    return None


def _bare(urn):
    """The plain uuid out of 'urn:oaap:obj:<uuid>' -- portal URLs use
    this form; twin's own API accepts either (OBJ_ID_RE)."""
    return (urn or "").rsplit(":", 1)[-1]


def _twin_flags():
    """can_twin_write/can_twin_admin, for the BODY templates that use
    them -- page() computes the same two flags too, but only for its
    OWN wrapping LAYOUT render; render_template_string(body_template,
    **ctx) never sees them unless a route passes them itself (the same
    thing store_page already does explicitly with 'can_sources'). Their
    absence here is not an error Jinja raises -- an undefined variable
    in an '{% if %}' is simply falsy -- so every button gated by either
    flag was invisible to EVERY role, tenant_admin included, until this
    was added. Found live on oaap-test, 2026-09-10, testing tenant type
    creation: the type registered correctly (confirmed via the API
    directly) and never appeared as an offer on the object page."""
    caller = caller_roles()
    return {"can_twin_write": bool(caller & {"admin", "keyuser", "tenant_admin"}),
           "can_twin_admin": "tenant_admin" in caller}


TWIN_VALUE_TYPES = ("text", "int", "decimal", "bool", "date", "datetime", "enum", "ref")


def _twin_types_or_error():
    try:
        r = _twin_call("GET", "/internal/twin/types")
    except requests.RequestException as e:
        return [], f"Der Zwilling antwortet nicht ({type(e).__name__})."
    if r.status_code != 200:
        return [], r.text or f"Zwilling: HTTP {r.status_code}"
    return r.json().get("types", []), None


TWIN_HOME_BODY = """
<h1>Digitaler Zwilling</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if types %}
<div class="tiles">
{% for t in types %}
<a class="tile" href="/zwilling/{{ t.key }}">
  <div class="top"><h3>{{ t.title }}</h3></div>
  <span class="meta">{{ t.key }}</span>
</a>
{% endfor %}
</div>
{% else %}
<div class="card"><p class="muted">Noch keine Typen für diesen Mandanten
aktiv — sie entstehen, sobald eine App installiert wird, die Daten
liefert oder liest, oder über "Typ anlegen" unten.</p></div>
{% endif %}
{% if can_twin_admin %}
<p><a class="btn" href="/zwilling/types/new">+ Typ anlegen</a>
   <a class="btn" href="/zwilling/duplicates">Dubletten</a></p>
{% endif %}
"""

TWIN_TYPE_LIST_BODY = """
<a class="back" href="/zwilling">← Zurück</a>
<div class="pagehead"><h1>{{ type_title }}</h1></div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
<tr><th>Titel</th><th>Herkunft</th><th></th></tr>
{% for o in objects %}
<tr class="rowlink">
  <td><a class="rowaction" href="/zwilling/object/{{ o.bare_id }}">{{ o.title }}</a></td>
  <td class="muted">{{ o.owner_label }}</td>
  <td><a class="rowaction" href="/zwilling/object/{{ o.bare_id }}">Ansehen</a></td>
</tr>
{% endfor %}
</table>
</div>
{% if not objects and not error %}<p class="muted">Noch keine Objekte dieses Typs.</p>{% endif %}
"""

TWIN_OBJECT_BODY = """
<a class="back" href="/zwilling/{{ obj.type }}">← Zurück zur Liste</a>
<div class="pagehead">
  <h1>{{ obj.title }}</h1>
  <span class="badge">{{ type_title }}</span>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% if obj %}
{% if obj.merged_aliases %}
<p class="muted">Dieses Objekt hat {{ obj.merged_aliases|length }}
   zusammengeführte(s) Objekt(e) — Gruppen aus beiden werden hier
   gemeinsam gezeigt. <a href="/zwilling/duplicates">Zusammenführungen verwalten</a></p>
{% endif %}
<div class="card">
  <form method="get">
    <label>Stichtag (Gültigkeit, §3.4)
      <input type="date" name="at" value="{{ at or '' }}"></label>
    <button>Anzeigen</button>
    {% if at %}<a class="btn" href="/zwilling/object/{{ bare_id }}">Heute</a>{% endif %}
  </form>
  <a class="btn" href="/zwilling/object/{{ bare_id }}/tree{{ '?at=' + at if at else '' }}">Baum ansehen</a>
</div>
{% if obj.status %}
<div class="card" id="status">
  <h2>Status: {{ obj.status.value }}</h2>
  <p class="muted">{% if obj.status.since %}seit {{ obj.status.since[:16]|replace('T', ' ') }},
    {{ origin_label(obj.status.by) }}{% else %}Anfangsstatus, noch nie gewechselt{% endif %}
    {% if at %} (Stand {{ at }}){% endif %}</p>
  {% if obj.status.allowed and can_twin_write %}
  <form method="post" action="/zwilling/object/{{ bare_id }}/status">
    <label>Wechseln nach
      <select name="to">{% for v in obj.status.allowed %}<option>{{ v }}</option>{% endfor %}</select></label>
    <label>Grund <input type="text" name="reason" maxlength="500" style="min-width:18rem"></label>
    <button>Status wechseln</button>
  </form>
  {% elif not at %}<p class="muted">Von hier aus gibt es keinen Übergang, den du machen darfst.</p>{% endif %}
  {% if obj.status.history %}
  <table><tr><th>Wann</th><th>von</th><th>nach</th><th>wer</th><th>Grund</th></tr>
  {% for h in obj.status.history %}<tr><td class="muted">{{ h.at[:16]|replace('T', ' ') }}</td>
    <td>{{ h.from }}</td><td>{{ h.to }}</td><td class="muted">{{ h.recorded_by if h.by.startswith('tenant:') else origin_label(h.by) }}</td>
    <td>{{ h.reason or '–' }}</td></tr>{% endfor %}
  </table>
  {% endif %}
</div>
{% endif %}
{% for gk, g in obj.groups.items() %}
<div class="card">
  <h2>{{ gk }} <span class="badge">{{ origin_label(g.origin) }}</span></h2>
  {% if g.attributes %}
  <table>
  {% for ak, av in g.attributes.items() %}
    <tr><td class="muted">{{ attr_titles.get(ak, ak) }}</td><td>{{ av.value }}
      {%- if av.periodic %} {{ av.unit or '' }}
        <span class="muted">({{ plabel(av.valid_from, av.valid_to) }})</span>{% endif %}</td></tr>
  {% endfor %}
  </table>
  {% endif %}
  {% if g.relations %}
  <p class="muted">Beziehungen:</p>
  <ul>{% for r in g.relations %}
    <li>{{ r.key }} → <a href="/zwilling/object/{{ bare(r.target) }}">{{ r.target }}</a></li>
  {% endfor %}</ul>
  {% endif %}
  {% if not g.attributes and not g.relations and not g.activities %}
  <p class="muted">Keine Inhalte.</p>
  {% endif %}
  {% if can_twin_write and g.origin == 'tenant' %}
  {% set plain = g.attributes.items()|rejectattr('1.periodic')|list %}
  {% if plain %}
  <form method="post" action="/zwilling/object/{{ bare_id }}/save/{{ base_group_key(gk) }}">
    {% for ak, av in plain %}
    <label>{{ attr_titles.get(ak, ak) }}
      <input type="text" name="attr_{{ ak }}" value="{{ av.value }}"></label>
    {% endfor %}
    <button>Speichern</button>
  </form>
  {% endif %}
  {% endif %}
</div>
{% endfor %}
{% if slots %}
<style>
  .tchart{width:100%;max-width:560px;height:auto;display:block;margin:.4rem 0}
  .tchart .bar{fill:var(--oaap-blue-600)}
  .tchart .line{stroke:var(--oaap-blue-700);stroke-width:2}
  .tchart .band{fill:var(--oaap-blue-100)}
  .tchart .axis{font-size:10px;fill:var(--oaap-muted)}
  .pform{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.5rem;
         align-items:end}
</style>
{% for sl in slots %}
<div class="card" id="periods-{{ sl.key }}">
  <h2>Werte mit Zeitraum: {{ sl.title }} <span class="badge">Mandant</span></h2>
  {% for a in sl.attributes %}
  <h3>{{ a.title }}{% if a.unit %} <span class="muted">({{ a.unit }})</span>{% endif %}</h3>
  {% set ps = periods.get((sl.key, a.key), []) %}
  {% if ps %}
  {{ bars(ps)|safe }}
  <table>
  <tr><th>Zeitraum</th><th>Wert</th><th>Quelle</th><th>Güte</th><th>Erfasst</th><th></th></tr>
  {% for pr in ps %}
  <tr><td>{{ pr.label }}</td><td>{{ pr.value }} {{ pr.unit or '' }}</td>
      <td class="muted">{{ pr.source or '–' }}</td><td class="muted">{{ pr.quality_label or '–' }}</td>
      <td class="muted">{{ pr.recorded_by }}, {{ (pr.recorded_at or '')[:10] }}</td>
      <td>{% if can_twin_write %}
        <form method="post" action="/zwilling/object/{{ bare_id }}/period/{{ sl.key }}" style="display:inline">
          <input type="hidden" name="attribute" value="{{ a.key }}">
          <input type="hidden" name="from" value="{{ pr.first_day }}">
          <input type="hidden" name="to" value="{{ pr.last_day }}">
          <input type="hidden" name="withdraw" value="1">
          <button class="btn-secondary">Zurückziehen</button></form>{% endif %}</td></tr>
  {% endfor %}
  </table>
  {% else %}
  <p class="muted">Noch kein Wert eingetragen.</p>
  {% endif %}
  {% endfor %}
  {% if can_twin_write %}
  <h3>Wert eintragen</h3>
  <form method="post" action="/zwilling/object/{{ bare_id }}/period/{{ sl.key }}" class="pform">
    <label>Attribut
      <select name="attribute">{% for a in sl.attributes %}<option value="{{ a.key }}">{{ a.title }}</option>{% endfor %}</select></label>
    <label>Jahr <input type="number" name="year" min="1900" max="2999" value="{{ this_year }}"></label>
    <label>Teil
      <select name="part">{% for v, l in parts %}<option value="{{ v }}">{{ l }}</option>{% endfor %}</select></label>
    <label>oder Von <input type="date" name="from"></label>
    <label>Bis (einschließlich) <input type="date" name="to"></label>
    <label>Wert <input type="text" name="value" required></label>
    <label>Einheit <input type="text" name="unit" placeholder="{{ sl.attributes[0].unit }}"></label>
    <label>Quelle <input type="text" name="source" placeholder="z. B. Energieabrechnung 2025"></label>
    <label>Güte
      <select name="quality">{% for v, l in qualities %}<option value="{{ v }}">{{ l }}</option>{% endfor %}</select></label>
    <button>Eintragen</button>
  </form>
  <p class="muted">Ein Zeitraum desselben Attributs darf sich mit keinem anderen überschneiden;
     dieselben Grenzen noch einmal korrigieren den Wert. Ohne Einheit gilt die des Attributs.</p>
  {% endif %}
</div>
{% endfor %}
{% endif %}
{% if series %}
<div class="card" id="series">
  <h2>Messreihen</h2>
  <p>{% for k, l, _sec in ranges %}<a class="btn{{ '' if k == range_key else ' btn-secondary' }}"
       href="/zwilling/object/{{ bare_id }}?range={{ k }}#series">{{ l }}</a> {% endfor %}</p>
  {% for sr in series %}
  <h3>{{ sr.measure }}{% if sr.unit %} <span class="muted">({{ sr.unit }})</span>{% endif %}
      {% if sr.labels %}<span class="muted">{{ sr.labels }}</span>{% endif %}</h3>
  {% if sr.chart %}{{ sr.chart|safe }}{% elif sr.kind == 'text' %}<p class="muted">Textreihe — Verlauf als Zustände, hier nicht gezeichnet.</p>{% else %}<p class="muted">Keine Punkte in diesem Zeitraum.</p>{% endif %}
  {% endfor %}
  {% if series_more %}<p class="muted">{{ series_more }} weitere Reihen nicht gezeichnet.</p>{% endif %}
</div>
{% endif %}
{% if series_error %}<p class="muted">Messreihen: {{ series_error }}</p>{% endif %}
{% if activities %}
<div class="card">
  <h2>Zeitleiste der Aktivitäten</h2>
  <table>
  <tr><th>Wann</th><th>Aktivität</th><th>Status</th></tr>
  {% for a in activities %}
  <tr><td>{{ a.when or '–' }}</td><td>{{ a.key }} ({{ a.group_key }})</td><td>{{ a.status }}</td></tr>
  {% endfor %}
  </table>
</div>
{% endif %}
{% if can_twin_write and addable %}
<div class="card">
  <h2>Gruppe hinzufügen</h2>
  {% for gt in addable %}
  <h3>{{ gt.title }}</h3>
  {% set plain = gt.definition.attributes|reject('in', periodic_keys)|list %}
  {% if plain %}
  <form method="post" action="/zwilling/object/{{ bare_id }}/save/{{ gt.key }}">
    {% for ak in plain %}
    <label>{{ attr_titles.get(ak, ak) }}
      <input type="text" name="attr_{{ ak }}"></label>
    {% endfor %}
    <button>Anlegen</button>
  </form>
  {% else %}
  <p class="muted">Nur Werte mit Zeitraum — unten unter „Werte mit Zeitraum“ eintragen.</p>
  {% endif %}
  {% endfor %}
</div>
{% endif %}
{% endif %}
"""

TWIN_DUPLICATES_BODY = """
<a class="back" href="/zwilling">← Zurück</a>
<h1>Dubletten</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
<p class="muted">Kandidaten: gleicher Typ, gleicher (normalisierter) Titel,
verschiedene Herkunft (RFC-0031 §3.6) — ein Hinweis, keine Entscheidung.
Zusammenführen ist ein menschlicher Schritt und lässt sich auflösen.</p>
{% if candidates %}
{% for c in candidates %}
<div class="card">
  <h2>{{ c.title }}</h2>
  <table>
  <tr><th>Titel</th><th>Typ</th><th>Herkunft</th><th></th></tr>
  {% for o in c.objects %}
  <tr><td>{{ o.title }}</td><td class="muted">{{ o.type }}</td><td class="muted">{{ o.owner_label }}</td>
      <td><a class="rowaction" href="/zwilling/object/{{ o.bare_id }}">Ansehen</a></td></tr>
  {% endfor %}
  </table>
  <p class="muted">Verschiedene Typen sind kein Hindernis (§3.6) — genau
     der Fall, für den diese Seite gebaut wurde: derselbe Mensch als
     zwei verschiedene Objekttypen, je eine App, die vom anderen nichts
     weiß.</p>
  <form method="post" action="/zwilling/duplicates/merge">
    <label>Behalten
      <select name="keep">
      {% for o in c.objects %}<option value="{{ o.bare_id }}">{{ o.title }} ({{ o.type }}, {{ o.owner_label }})</option>{% endfor %}
      </select></label>
    <label>Verschwindet als eigenes Objekt
      <select name="drop">
      {% for o in c.objects %}<option value="{{ o.bare_id }}">{{ o.title }} ({{ o.type }}, {{ o.owner_label }})</option>{% endfor %}
      </select></label>
    <button>Zusammenführen</button>
  </form>
</div>
{% endfor %}
{% else %}
<div class="card"><p class="muted">Keine Dubletten-Kandidaten gefunden.</p></div>
{% endif %}
{% if merged %}
<h2>Bereits zusammengeführt</h2>
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
<tr><th>Aufgegangen in</th><th>Verschwunden als</th><th>Wann</th><th></th></tr>
{% for m in merged %}
<tr><td><a href="/zwilling/object/{{ m.canonical_id }}">{{ m.canonical_title }}</a></td>
    <td class="muted">{{ m.alias_title }}</td><td class="muted">{{ m.merged_at }}</td>
    <td><form method="post" action="/zwilling/duplicates/unmerge" style="display:inline">
      <input type="hidden" name="drop" value="{{ m.alias_id }}">
      <button>Auflösen</button></form></td></tr>
{% endfor %}
</table>
</div>
{% endif %}
"""

TWIN_TYPE_NEW_BODY = """
<a class="back" href="/zwilling">← Zurück</a>
<h1>Typ anlegen</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<p class="muted">Bewusst schmal (RFC-0031 §9 Schritt 5): eine neue Gruppe
mit ihren Attributen an einem schon vorhandenen, aktiven Objekttyp —
genau das Beispiel aus dem Zielbild ("Kundenzufriedenheit auf Firma").
Ein ganz neuer Objekttyp entsteht weiterhin nur über eine App oder ein
Datenmodell-Paket.</p>
<form method="post" action="/zwilling/types/new">
  <div class="card">
    <h2>Woran hängt die Gruppe?</h2>
    <label>Objekttyp
      <select name="on">
        {% for t in object_types %}<option value="{{ t.key }}">{{ t.title }}</option>{% endfor %}
      </select></label>
    <label>Gruppen-Schlüssel (namespace.name, klein)
      <input type="text" name="group_key" placeholder="z. B. crm.notiz" required></label>
    <label>Titel der Gruppe
      <input type="text" name="group_title" placeholder="z. B. Notizen"></label>
  </div>
  <div class="card">
    <h2>Attribute</h2>
    {% for i in range(3) %}
    <p>
      <input type="text" name="attr_key" placeholder="Schlüssel, z. B. Kommentar">
      <input type="text" name="attr_title" placeholder="Titel, z. B. Kommentar">
      <select name="attr_value_type">
        {% for v in value_types %}<option value="{{ v }}">{{ v }}</option>{% endfor %}
      </select>
      <select name="attr_periodic" title="Werte mit Zeitraum (z. B. eine Kennzahl je Jahr)">
        <option value="nein">ein Wert</option>
        <option value="ja">Werte mit Zeitraum</option>
      </select>
      <input type="text" name="attr_unit" placeholder="Einheit, z. B. t CO2e" maxlength="40">
    </p>
    {% endfor %}
    <p class="muted">Leere Zeilen werden übersprungen. „Werte mit Zeitraum“: das
    Attribut hält mehrere Werte nebeneinander, jeden für einen Zeitraum (eine
    Kennzahl 2024, 2025, ein Quartal) mit Einheit, Quelle und Güte — eingetragen
    auf der Seite des Objekts. Gemessene Werte (jede Minute) gehören in eine
    Messreihe, nicht hierher.</p>
    <button>Anlegen</button>
  </div>
</form>
"""

# RFC-0031 §6's own '/twin/objects/{id}/tree?at=&depth=' -- the
# navigation tree, not the type-list page above (Bauplan Schritt 5
# names both: "Baum je Objekttyp" is the type -> object list; this is
# the RELATION tree from one object outward). A Jinja macro renders it
# recursively -- no JavaScript, the same posture every other page here
# already takes.
TWIN_TREE_BODY = """
<a class="back" href="/zwilling/object/{{ bare(tree.id) if tree else '' }}">← Zurück zum Objekt</a>
<h1>Baum{% if tree %}: {{ tree.title }}{% endif %}</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if tree %}
<div class="card">
  <form method="get">
    <label>Stichtag (Gültigkeit, §3.4)
      <input type="date" name="at" value="{{ at or '' }}"></label>
    <label>Tiefe
      <input type="number" name="depth" min="0" max="5" value="{{ depth or 2 }}"></label>
    <button>Anzeigen</button>
  </form>
</div>
<div class="card">
{% macro render_node(node) %}
<li><a href="/zwilling/object/{{ bare(node.id) }}">{{ node.title }}</a>
  <span class="muted">({{ node.type }}{% if node.via %}, via {{ node.via }}{% endif %})</span>
  {% if node.children %}<ul>{% for c in node.children %}{{ render_node(c) }}{% endfor %}</ul>{% endif %}
</li>
{% endmacro %}
<ul>{{ render_node(tree) }}</ul>
</div>
{% endif %}
"""


EVENTS_BODY = """
<h1>Ereignisse</h1>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="{{ 'ok' if msg_ok else 'err' }}">{{ msg }}</p>{% endif %}
<p class="muted">Was die Apps dieses Mandanten veröffentlichen und abonnieren
(oaap.events.bus, RFC-0127). Ein Abonnement liefert erst, wenn Sie es hier
freigeben; adressierte Ereignisse gehen nur an die genannte App und brauchen
keine Freigabe. Jede Freigabe, jeder Widerruf steht im Protokoll.</p>
<p><a class="rowaction" href="/ereignisse/asyncapi.json">AsyncAPI des Mandanten herunterladen</a>
<span class="muted">(AsyncAPI 3.1.0, für Werkzeuge und Partner)</span></p>
{% if not store %}<div class="card warn"><p>Dieser Mandant hat noch keinen
Ereignisspeicher. Er entsteht mit der ersten App, die Ereignisse erklärt.</p></div>{% endif %}
{% for i in instances %}
<div class="card">
  <h2>{{ i.instance }} <span class="muted">({{ i.app_id }} {{ i.version }})</span></h2>
  <p><a class="rowaction" href="/ereignisse/{{ i.instance }}/asyncapi.json">AsyncAPI dieser App</a></p>
  {% if i.push %}
  <p>Zustellung an <code>{{ i.push.endpoint }}</code>:
  {% if not i.push.started %}<span class="badge todo">noch nicht gestartet</span>
  {% elif i.push.stopped_at %}<span class="badge off">angehalten</span>
    <span class="muted">{{ i.push.last_error }}</span>
    <form method="post" action="/ereignisse/resume" style="display:inline">
      <input type="hidden" name="instance" value="{{ i.instance }}">
      <button>Fortsetzen</button></form>
  {% else %}<span class="badge">{{ i.push.delivered }} zugestellt</span>
    {% if i.push.failures %}<span class="badge todo">{{ i.push.failures }} Fehlversuch(e)</span>
    <span class="muted">{{ i.push.last_error }}</span>{% endif %}
  {% endif %}</p>
  {% else %}<p class="muted">Keine Zustellung erklärt — die App holt selbst ab (Feed).</p>{% endif %}
  {% if i.subscribes %}
  <table>
  <tr><th>Möchte empfangen</th><th>Wozu</th><th>Stand</th><th></th></tr>
  {% for sb in i.subscribes %}
  <tr><td><code>{{ sb.type }}</code></td><td class="muted">{{ sb.why }}</td>
    <td>{% if sb.state == 'granted' %}<span class="badge">freigegeben</span>
        <span class="muted">von {{ sb.granted_by }}{% if sb.subject_prefix %}, nur Betreff {{ sb.subject_prefix }}…{% endif %}</span>
      {% elif sb.state == 'addressed' %}<span class="muted">nur an sie adressiert, keine Freigabe nötig</span>
      {% elif sb.state == 'addressed_platform' %}<span class="muted">von {{ sb.publisher }} an sie adressiert, keine Freigabe nötig</span>
      {% else %}<span class="badge todo">wartet auf Freigabe</span>{% endif %}</td>
    <td>{% if sb.state == 'granted' %}
      <form method="post" action="/ereignisse/revoke" style="display:inline">
        <input type="hidden" name="instance" value="{{ i.instance }}">
        <input type="hidden" name="type" value="{{ sb.type }}">
        <button>Widerrufen</button></form>
      {% elif sb.grantable %}
      <form method="post" action="/ereignisse/grant" style="display:inline">
        <input type="hidden" name="instance" value="{{ i.instance }}">
        <input type="hidden" name="type" value="{{ sb.type }}">
        <input name="subject_prefix" placeholder="nur Betreff beginnend mit … (leer = alle)" size="22">
        <button>Freigeben</button></form>
      {% elif sb.refusal %}<span class="muted">{{ sb.refusal }}</span>{% endif %}</td></tr>
  {% endfor %}
  </table>
  {% endif %}
  {% if i.publishes %}
  <table>
  <tr><th>Veröffentlicht</th><th>Bedeutung</th><th>An wen</th></tr>
  {% for p in i.publishes %}
  <tr><td><code>{{ p.type }}</code></td><td>{{ p.title }}</td>
    <td class="muted">{{ {'addressed': 'nur an die genannte App', 'tenant': 'jede freigegebene App', 'listed': 'nur genannte Apps'}[p.audience] }}{% if p.personal %} · personenbezogen{% endif %}</td></tr>
  {% endfor %}
  </table>
  {% endif %}
</div>
{% else %}
<div class="card"><p class="muted">Keine App dieses Mandanten erklärt Ereignisse.</p></div>
{% endfor %}
{% if clients %}
<h2>Integrations-Clients — was den Mandanten verlässt</h2>
<p class="muted">Ein Client bekommt freigegebene Ereignisse in seinem Webhook im
CloudEvents-Format, neben seinen Zwilling-Änderungen. Die Freigabe ist Ihre
Erlaubnis für genau dieses Ziel, auch für personenbezogene Typen.</p>
{% for c in clients %}
<div class="card">
  <h2>{{ c.client }}</h2>
  <table>
  <tr><th>Typ</th><th>Stand</th><th></th></tr>
  {% for g in c.grants %}
  <tr><td><code>{{ g.type }}</code>{% if g.personal %} <span class="badge off">personenbezogen</span>{% endif %}</td>
    <td><span class="badge">freigegeben</span> <span class="muted">von {{ g.granted_by }}{% if g.subject_prefix %}, nur Betreff {{ g.subject_prefix }}…{% endif %}</span></td>
    <td><form method="post" action="/ereignisse/revoke" style="display:inline">
      <input type="hidden" name="instance" value="{{ c.client }}"><input type="hidden" name="type" value="{{ g.type }}">
      <button>Widerrufen</button></form></td></tr>
  {% endfor %}
  {% for g in c.grantable %}
  <tr><td><code>{{ g.type }}</code>{% if g.personal %} <span class="badge off">personenbezogen</span>{% endif %}</td>
    <td class="muted">nicht freigegeben</td>
    <td><form method="post" action="/ereignisse/grant" style="display:inline">
      <input type="hidden" name="instance" value="{{ c.client }}"><input type="hidden" name="type" value="{{ g.type }}">
      <input name="subject_prefix" placeholder="nur Betreff beginnend mit … (leer = alle)" size="22">
      <button>{{ 'Freigeben — verlässt den Mandanten' if g.personal else 'Freigeben' }}</button></form></td></tr>
  {% endfor %}
  {% if not c.grants and not c.grantable %}<tr><td colspan="3" class="muted">Keine App dieses Mandanten veröffentlicht einen Typ für alle.</td></tr>{% endif %}
  </table>
</div>
{% endfor %}
{% endif %}
{% if receiver_types %}
<div class="card">
  <h2>Von außen (Empfänger)</h2>
  <p class="muted">Ereignisse fremder Systeme, die ein Integrations-Client über
  einen Empfänger einliefert, im eigenen Typ des Mandanten; Apps erhalten sie
  nach Ihrer Freigabe.</p>
  <table>
  <tr><th>Typ</th><th>Bedeutung</th><th>Empfänger</th><th>Typ beim Absender</th></tr>
  {% for r in receiver_types %}
  <tr><td><code>{{ r.type }}</code>{% if r.personal %} <span class="badge off">personenbezogen</span>{% endif %}</td>
    <td>{{ r.title }}</td><td class="muted">{{ r.receiver }}</td><td class="muted"><code>{{ r.from }}</code></td></tr>
  {% endfor %}
  </table>
</div>
{% endif %}
<div class="card">
  <h2>Ereignisse der Plattform</h2>
  <table>
  <tr><th>Typ</th><th>Bedeutung</th><th>Von</th><th>An wen</th></tr>
  {% for p in platform_types %}
  <tr><td><code>{{ p.type }}</code></td><td>{{ p.title }}</td><td class="muted">{{ p.publisher }}</td>
    <td class="muted">{{ 'nur an die einladende App' if p.audience == 'addressed' else 'jede freigegebene App' }}</td></tr>
  {% endfor %}
  </table>
</div>
"""


def require_events_admin():
    if not caller_roles() & {"tenant_admin", "server_admin"}:
        return "Zugriff verweigert: erfordert die Rolle tenant_admin.", 403
    return None


@app.get("/ereignisse")
def events_page():
    denied = require_events_admin()
    if denied:
        return denied
    ctx = {"instances": [], "platform_types": [], "clients": [], "store": True, "error": None,
           "msg": request.args.get("msg"), "msg_ok": request.args.get("err") is None}
    try:
        r = _twin_call("GET", "/internal/bus/overview")
        if r.status_code == 200:
            ctx.update(r.json())
        else:
            ctx["error"] = (r.json() if r.headers.get("Content-Type", "").startswith(
                "application/json") else {}).get("error") or f"HTTP {r.status_code}"
    except requests.RequestException as e:
        ctx["error"] = f"Der Zwilling antwortet nicht ({type(e).__name__})."
    return page(EVENTS_BODY, "Ereignisse", "events", **ctx)


@app.get("/ereignisse/asyncapi.json")
@app.get("/ereignisse/<instance>/asyncapi.json")
def events_asyncapi(instance=None):
    """AsyncAPI 3.1.0 of the tenant or of one instance (oaap.events.bus 0.7),
    as a download."""
    denied = require_events_admin()
    if denied:
        return denied
    params = {"label": tenant_label(caller_scope()[1])}
    if instance:
        params["instance"] = instance
    try:
        r = _twin_call("GET", "/internal/bus/asyncapi", params=params)
    except requests.RequestException as e:
        return f"Der Zwilling antwortet nicht ({type(e).__name__}).", 502
    if r.status_code != 200:
        return r.text, r.status_code
    name = f"asyncapi-{instance or params['label'] or 'mandant'}.json"
    return app.response_class(json.dumps(r.json(), ensure_ascii=False, indent=2),
                              mimetype="application/json",
                              headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/ereignisse/<action>")
def events_action(action):
    denied = require_events_admin()
    if denied:
        return denied
    if action not in ("grant", "revoke", "resume"):
        return "unbekannt", 404
    body = {"instance": request.form.get("instance", ""), "type": request.form.get("type", ""),
            "subject_prefix": request.form.get("subject_prefix", "")}
    done = {"grant": "Freigegeben.", "revoke": "Widerrufen.", "resume": "Zustellung fortgesetzt."}
    try:
        r = _twin_call("POST", f"/internal/bus/{action}", json=body)
    except requests.RequestException as e:
        return redirect("/ereignisse?err=1&msg=" + quote(
            f"Der Zwilling antwortet nicht ({type(e).__name__})."), code=303)
    if r.status_code != 200:
        try:
            why = r.json().get("error") or f"HTTP {r.status_code}"
        except ValueError:
            why = f"HTTP {r.status_code}"
        return redirect("/ereignisse?err=1&msg=" + quote(why), code=303)
    return redirect("/ereignisse?msg=" + quote(done[action]), code=303)


@app.get("/zwilling")
def twin_home():
    denied = require_twin()
    if denied:
        return denied
    types, error = _twin_types_or_error()
    return page(TWIN_HOME_BODY, "Zwilling", "twin", **_twin_flags(),
               types=twin_view.object_types(types), error=error)


@app.get("/zwilling/<type_key>")
def twin_type_list(type_key):
    denied = require_twin()
    if denied:
        return denied
    types, terr = _twin_types_or_error()
    type_row = next((t for t in types if t["key"] == type_key
                     and t["kind"] == "object_types"), None)
    type_title = (type_row or {}).get("title", type_key)
    if terr:
        return page(TWIN_TYPE_LIST_BODY, type_title, "twin",
                   objects=[], type_title=type_title, error=terr)
    try:
        r = _twin_call("GET", "/internal/twin/objects", params={"type": type_key})
    except requests.RequestException as e:
        return page(TWIN_TYPE_LIST_BODY, type_title, "twin", objects=[],
                   type_title=type_title,
                   error=f"Der Zwilling antwortet nicht ({type(e).__name__}).")
    objects = r.json().get("objects", []) if r.status_code == 200 else []
    for o in objects:
        o["owner_label"] = twin_view.origin_label(o["owner"])
        o["bare_id"] = _bare(o["id"])
    return page(TWIN_TYPE_LIST_BODY, type_title, "twin", objects=objects,
               type_title=type_title,
               error=None if r.status_code == 200 else (r.text or f"HTTP {r.status_code}"))


@app.get("/zwilling/object/<obj_id>")
def twin_object_page(obj_id):
    denied = require_twin()
    if denied:
        return denied
    at = request.args.get("at", "").strip()
    types, _terr = _twin_types_or_error()
    try:
        r = _twin_call("GET", f"/internal/twin/objects/{obj_id}",
                       params={"at": at} if at else {})
    except requests.RequestException as e:
        return page(TWIN_OBJECT_BODY, "Zwilling", "twin", obj=None,
                   error=f"Der Zwilling antwortet nicht ({type(e).__name__}).")
    if r.status_code != 200:
        return page(TWIN_OBJECT_BODY, "Zwilling", "twin", status=r.status_code,
                   obj=None, error=r.text or f"HTTP {r.status_code}")
    obj = r.json()
    type_row = next((t for t in types if t["key"] == obj["type"]), None)
    attr_titles = {k: (v.get("title") or k) for k, v in
                   twin_view.attribute_defs(types).items()}
    addable = twin_view.addable_group_types(types, obj["type"], obj["groups"].keys())
    activities = twin_view.timeline(obj["groups"])
    adefs = twin_view.attribute_defs(types)
    slots = twin_view.period_slots(types, obj["type"], obj["groups"])
    periods = {}
    if slots:
        try:
            rp = _twin_call("GET", f"/internal/twin/objects/{obj_id}/periods")
            periods = twin_view.periods_by_attribute(
                rp.json().get("periods", []) if rp.status_code == 200 else [], slots)
        except (requests.RequestException, ValueError):
            periods = {}
    range_key = request.args.get("range", "24h")
    series, series_more, series_error = _twin_series(obj_id, range_key)
    return page(TWIN_OBJECT_BODY, obj["title"], "twin", **_twin_flags(),
               obj=obj, type_title=(type_row or {}).get("title", obj["type"]),
               bare_id=_bare(obj["id"]), at=at, attr_titles=attr_titles,
               addable=addable, activities=activities,
               periodic_keys=[k for k in adefs if twin_view.is_periodic(adefs, k)],
               slots=slots, periods=periods, bars=twin_view.svg_bars,
               plabel=twin_view.period_label, parts=twin_view.PARTS,
               qualities=twin_view.QUALITIES, this_year=datetime.now(timezone.utc).year - 1,
               series=series, series_more=series_more, series_error=series_error,
               ranges=twin_view.RANGES, range_key=range_key,
               origin_label=twin_view.origin_label, bare=_bare,
               base_group_key=twin_view.base_group_key,
               msg=request.args.get("msg"), msg_ok=request.args.get("err") is None,
               error=None)


SERIES_DRAWN = 8


def _twin_series(obj_id, range_key):
    """(series with an inline chart each, how many more, error) for the
    object page -- RFC-0120 stage 2: series for persons. At most
    SERIES_DRAWN charts; a tenant without time series shows none, quietly."""
    try:
        r = _twin_call("GET", "/internal/twin/series", params={"object": obj_id})
    except requests.RequestException as e:
        return [], 0, f"Der Zwilling antwortet nicht ({type(e).__name__})."
    if r.status_code == 409:
        return [], 0, None
    if r.status_code != 200:
        return [], 0, None if r.status_code == 404 else (r.text or f"HTTP {r.status_code}")
    try:
        rows = r.json().get("series", [])
    except ValueError:
        return [], 0, "Antwort des Zwillings unlesbar."
    to = datetime.now(timezone.utc).timestamp()
    frm = to - twin_view.range_seconds(range_key)
    out = []
    for sr in rows[:SERIES_DRAWN]:
        sr = dict(sr, chart="")
        if sr.get("kind") != "text":
            try:
                rr = _twin_call("GET", f"/internal/twin/series/{sr['id']}/range",
                                params={"from": int(frm), "to": int(to)})
                if rr.status_code == 200:
                    sr["chart"] = twin_view.svg_line(rr.json().get("buckets"), frm, to)
            except (requests.RequestException, ValueError):
                pass
        out.append(sr)
    return out, max(0, len(rows) - SERIES_DRAWN), None


@app.post("/zwilling/object/<obj_id>/period/<group_key>")
def twin_object_period(obj_id, group_key):
    """The form "Werte mit Zeitraum" (RFC-0120 stage 2): one period entered,
    corrected or withdrawn."""
    denied = require_twin_write()
    if denied:
        return denied
    back = f"/zwilling/object/{obj_id}"
    if request.form.get("withdraw"):
        body, error = twin_view.parse_period_form(dict(request.form.to_dict(), value="-"))
        if body:
            body["value"] = None
    else:
        body, error = twin_view.parse_period_form(request.form)
    if error:
        return redirect(f"{back}?err=1&msg=" + quote(error) + f"#periods-{group_key}", code=303)
    try:
        r = _twin_call("POST", f"/internal/twin/objects/{obj_id}/groups/{group_key}/periods",
                       json=body)
    except requests.RequestException as e:
        return redirect(f"{back}?err=1&msg="
                        + quote(f"Der Zwilling antwortet nicht ({type(e).__name__})."),
                        code=303)
    if r.status_code not in (200, 201):
        return redirect(f"{back}?err=1&msg=" + quote(r.text or f"HTTP {r.status_code}")
                        + f"#periods-{group_key}", code=303)
    label = twin_view.period_label(body["valid_from"] + "T00:00:00Z",
                                   _next_day(body["valid_to"]) + "T00:00:00Z")
    msg = ("Zurückgezogen" if body["value"] is None else
           "Unverändert" if r.status_code == 200 else "Eingetragen") + f": {label}."
    return redirect(f"{back}?msg=" + quote(msg) + f"#periods-{group_key}", code=303)


def _next_day(iso_day):
    return (date.fromisoformat(iso_day) + timedelta(days=1)).isoformat()


@app.get("/zwilling/object/<obj_id>/tree")
def twin_object_tree(obj_id):
    """RFC-0031 §6's own '/twin/objects/{id}/tree?at=&depth=' -- the
    relation tree from one object outward, distinct from the type-list
    page (which is the OTHER "Baum je Objekttyp" the Bauplan names)."""
    denied = require_twin()
    if denied:
        return denied
    at = request.args.get("at", "").strip()
    depth = request.args.get("depth", "").strip()
    params = {k: v for k, v in (("at", at), ("depth", depth)) if v}
    try:
        r = _twin_call("GET", f"/internal/twin/objects/{obj_id}/tree", params=params)
    except requests.RequestException as e:
        return page(TWIN_TREE_BODY, "Baum", "twin", tree=None, bare=_bare,
                   error=f"Der Zwilling antwortet nicht ({type(e).__name__}).")
    if r.status_code != 200:
        return page(TWIN_TREE_BODY, "Baum", "twin", status=r.status_code,
                   tree=None, bare=_bare, error=r.text or f"HTTP {r.status_code}")
    return page(TWIN_TREE_BODY, "Baum", "twin", tree=r.json(), bare=_bare,
               at=at, depth=depth, error=None)


@app.post("/zwilling/object/<obj_id>/status")
def twin_object_status(obj_id):
    """A person changes the object's status along a declared transition
    (oaap.data.twin 0.15 §2.27); the twin checks the declaration."""
    denied = require_twin_write()
    if denied:
        return denied
    to = (request.form.get("to") or "").strip()
    reason = (request.form.get("reason") or "").strip()[:500]
    try:
        r = _twin_call("POST", f"/internal/twin/objects/{obj_id}/status",
                       json={"to": to, "reason": reason or None})
    except requests.RequestException as e:
        return redirect(f"/zwilling/object/{obj_id}?err=1&msg="
                        + quote(f"Der Zwilling antwortet nicht ({type(e).__name__})."),
                        code=303)
    if r.status_code != 200:
        return redirect(f"/zwilling/object/{obj_id}?err=1&msg="
                        + quote(r.text or f"HTTP {r.status_code}"), code=303)
    return redirect(f"/zwilling/object/{obj_id}?msg=" + quote(f"Status: {to}.") + "#status",
                    code=303)


@app.post("/zwilling/object/<obj_id>/save/<group_key>")
def twin_object_save(obj_id, group_key):
    denied = require_twin_write()
    if denied:
        return denied
    attrs = {}
    for name, value in request.form.items():
        if name.startswith("attr_") and value.strip():
            attrs[name[len("attr_"):]] = value.strip()
    try:
        r = _twin_call("PUT", f"/internal/twin/objects/{obj_id}/groups/{group_key}",
                       json={"attributes": attrs})
    except requests.RequestException as e:
        return redirect(f"/zwilling/object/{obj_id}?err=1&msg="
                        + quote(f"Der Zwilling antwortet nicht ({type(e).__name__})."),
                        code=303)
    if r.status_code != 204:
        return redirect(f"/zwilling/object/{obj_id}?err=1&msg="
                        + quote(r.text or f"HTTP {r.status_code}"), code=303)
    return redirect(f"/zwilling/object/{obj_id}?msg=" + quote("Gespeichert."), code=303)


@app.get("/zwilling/duplicates")
def twin_duplicates():
    denied = require_twin_admin()
    if denied:
        return denied
    try:
        rc = _twin_call("GET", "/internal/twin/candidates")
        rm = _twin_call("GET", "/internal/twin/merges")
    except requests.RequestException as e:
        return page(TWIN_DUPLICATES_BODY, "Dubletten", "twin",
                   candidates=[], merged=[],
                   error=f"Der Zwilling antwortet nicht ({type(e).__name__}).")
    candidates = rc.json().get("candidates", []) if rc.status_code == 200 else []
    merged = rm.json().get("merges", []) if rm.status_code == 200 else []
    for c in candidates:
        for o in c["objects"]:
            o["bare_id"] = _bare(o["id"])
            o["owner_label"] = twin_view.origin_label(o["owner"])
    for m in merged:
        m["alias_id"] = _bare(m["alias"])
        m["canonical_id"] = _bare(m["canonical"])
    return page(TWIN_DUPLICATES_BODY, "Dubletten", "twin",
               candidates=candidates, merged=merged,
               error=None if rc.status_code == 200 else rc.text,
               msg=request.args.get("msg"), msg_ok=request.args.get("err") is None)


@app.post("/zwilling/duplicates/merge")
def twin_duplicates_merge():
    denied = require_twin_admin()
    if denied:
        return denied
    keep = request.form.get("keep", "").strip()
    drop = request.form.get("drop", "").strip()
    if not keep or not drop or keep == drop:
        return redirect("/zwilling/duplicates?err=1&msg="
                        + quote("Bitte zwei unterschiedliche Objekte wählen."), code=303)
    try:
        r = _twin_call("POST", "/internal/twin/merge", json={"keep": keep, "drop": drop})
    except requests.RequestException as e:
        return redirect("/zwilling/duplicates?err=1&msg="
                        + quote(f"Der Zwilling antwortet nicht ({type(e).__name__})."),
                        code=303)
    if r.status_code != 204:
        return redirect("/zwilling/duplicates?err=1&msg="
                        + quote(r.text or f"HTTP {r.status_code}"), code=303)
    return redirect("/zwilling/duplicates?msg=" + quote("Zusammengeführt."), code=303)


@app.post("/zwilling/duplicates/unmerge")
def twin_duplicates_unmerge():
    denied = require_twin_admin()
    if denied:
        return denied
    drop = request.form.get("drop", "").strip()
    try:
        r = _twin_call("POST", "/internal/twin/unmerge", json={"drop": drop})
    except requests.RequestException as e:
        return redirect("/zwilling/duplicates?err=1&msg="
                        + quote(f"Der Zwilling antwortet nicht ({type(e).__name__})."),
                        code=303)
    if r.status_code != 204:
        return redirect("/zwilling/duplicates?err=1&msg="
                        + quote(r.text or f"HTTP {r.status_code}"), code=303)
    return redirect("/zwilling/duplicates?msg=" + quote("Zusammenführung aufgelöst."), code=303)


@app.get("/zwilling/types/new")
def twin_type_new_form():
    denied = require_twin_admin()
    if denied:
        return denied
    types, error = _twin_types_or_error()
    return page(TWIN_TYPE_NEW_BODY, "Typ anlegen", "twin",
               object_types=twin_view.object_types(types),
               value_types=TWIN_VALUE_TYPES, error=error)


@app.post("/zwilling/types/new")
def twin_type_new_create():
    denied = require_twin_admin()
    if denied:
        return denied
    body, error = twin_view.parse_new_type_form(request.form)
    if error:
        types, _terr = _twin_types_or_error()
        return page(TWIN_TYPE_NEW_BODY, "Typ anlegen", "twin", status=400,
                   object_types=twin_view.object_types(types),
                   value_types=TWIN_VALUE_TYPES, error=error)
    try:
        r = _twin_call("POST", "/internal/twin/types", json=body)
    except requests.RequestException as e:
        types, _terr = _twin_types_or_error()
        return page(TWIN_TYPE_NEW_BODY, "Typ anlegen", "twin", status=502,
                   object_types=twin_view.object_types(types),
                   value_types=TWIN_VALUE_TYPES,
                   error=f"Der Zwilling antwortet nicht ({type(e).__name__}).")
    if r.status_code != 201:
        types, _terr = _twin_types_or_error()
        return page(TWIN_TYPE_NEW_BODY, "Typ anlegen", "twin", status=r.status_code,
                   object_types=twin_view.object_types(types),
                   value_types=TWIN_VALUE_TYPES, error=r.text or f"HTTP {r.status_code}")
    return redirect("/zwilling?msg=" + quote(f"Typ '{body['group_key']}' angelegt."), code=303)


# ---------------------------------------------------------------------------
# Cohorts (RFC-0046 stage 3, first form): a read-only view on the file the
# management API reads, cohort-view.json. Same doors as the API's GET calls:
# the tenant comes from the caller's own record, a host narrows it, only a
# server_admin may be tenant-less. Changing anything stays with the API and
# `oaap cohort`; the page says so.
COHORT_VIEW_FILE = "/apps-registry/cohort-view.json"


def _cohort_scope():
    """(tenant_id, role) this caller looks at, or (None, "") for no right."""
    role, mine = caller_scope()
    if role not in ("server_admin", "tenant_admin"):
        return None, ""
    host_tid = host_tenant_scope(request.host)[0]
    if role == "tenant_admin":
        if not mine or (host_tid and host_tid != mine):
            return None, role
        return mine, role
    return (host_tid or mine), role


def _cohort_view(tid):
    try:
        with open(COHORT_VIEW_FILE, encoding="utf-8") as f:
            data = json.load(f) or {}
    except (OSError, ValueError):
        return {}
    return (data.get("cohorts") or {}).get(tid) or {}


COHORT_LIST_BODY = """
<div class="pagehead"><h1>Kohorten</h1>
  <span><a class="btn" href="/kohorten-anlegen">Kohorte anlegen</a></span></div>
{{ BANNER }}
{% if rows %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Name</th><th>Zustand</th><th>Plätze</th><th>Endet</th><th></th></tr>
  {% for r in rows %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/kohorten/{{ r.name }}">{{ r.name }}</a></td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' }}">{{ r.label }}</span></td>
    <td>{{ r.seats }}{% if r.problem_seats %} <span class="muted">({{ r.problem_seats }} mit Problem)</span>{% endif %}</td>
    <td>{{ r.ends }}</td>
    <td><a class="rowaction" href="/kohorten/{{ r.name }}">Ansehen</a></td>
  </tr>
  {% endfor %}
</table>
</div>
{% else %}
<div class="card"><p class="muted">Noch keine Kohorte in diesem Mandanten.</p></div>
{% endif %}
<p class="muted">Anlegen geht hier; Anhalten, Starten, Verlängern und das
Zurücksetzen und Entfernen (der Kohorte oder eines Platzes) auf der Seite der Kohorte. Neue Kohorten legst Du hier an, Plätze fügst Du auf der Seite der Kohorte hinzu. Weiteres geht über die Verwaltungs-API
(<code>/api/v1/tenant/cohorts</code>, mit einem Schlüssel aus
<a href="/keys">Zugänge</a>) oder auf dem Knoten mit
<code>oaap cohort</code>.</p>
"""

COHORT_BANNER = """
{% if job %}
<div class="card"><p class="{{ 'err' if job.failed else 'ok' if job.done else 'muted' }}" style="white-space:pre-wrap">{{ job.text }}</p>
{% if job.link and job.cohort and job.done and not job.failed %}<p><a class="btn" href="/kohorten/{{ job.cohort }}">Zur Kohorte</a></p>{% endif %}
{% if job.handout %}
<form method="post" action="/kohorten-handout/{{ job.id }}">
  <h3>Zugangsdaten (Handout)</h3>
  <p class="muted">Die Zugangsdaten gibt es <strong>genau einmal</strong>. Mit einem
  Passwort (mindestens 8 Zeichen) wird das ZIP verschlüsselt; gib es dem
  Empfänger auf einem anderen Weg. Ohne Passwort ist die Datei offen.</p>
  <label>Passwort für das ZIP (optional) <input type="password" name="password" autocomplete="new-password"></label>
  <button class="btn">Handout herunterladen</button>
</form>
{% endif %}
</div>
{% if not job.done %}<script>setTimeout(function(){location.reload();}, 3000);</script>{% endif %}
{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
"""

COHORT_DETAIL_BODY = """
<a class="back" href="/kohorten">← Zurück zur Liste</a>
<div class="pagehead">
  <h1>{{ c.name }}</h1>
  <span class="badge {{ '' if c.tone == 'ok' else 'off' }}">{{ c.label }}</span>
</div>
{{ BANNER }}
<div class="card">
  <p>Angelegt: {{ c.created }}<br>
     Endet: {{ c.ends }}<br>
     Benutzer deaktiviert: {{ c.deactivate }}<br>
     Benutzer gelöscht: {{ c.delete }}</p>
</div>
<style>
  .seatrow td{vertical-align:top;padding:.8rem .5rem}
  .seatform{display:flex;flex-direction:column;align-items:flex-start;gap:.45rem;min-width:13rem}
  .seatopt{display:flex;align-items:center;gap:.5rem;white-space:nowrap;cursor:pointer}
  .seatopt input{width:auto;margin:0;flex:none}
  .seatconfirm{display:block}
  .seatconfirm input{margin:.25rem 0 0;box-sizing:border-box}
  .seatrow summary{cursor:pointer;color:var(--oaap-blue-600)}
  .seatrow details[open] summary{margin-bottom:.6rem}
</style>
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<table>
  <tr><th>Platz</th><th>Benutzer</th><th>Instanzen</th><th>Zurücksetzen</th><th>Entfernen</th></tr>
  {% for s in c.seat_list %}
  <tr class="seatrow">
    <td>{{ s.id }}{% if s.label %} <span class="muted">{{ s.label }}</span>{% endif %}</td>
    <td>{{ s.user }}</td>
    <td>{% for i in s.instances %}
      {% if i.address %}<a href="{{ i.address }}" target="_blank" rel="noopener">{{ i.app }}</a>{% else %}{{ i.app }}{% endif %}
      <span class="badge {{ '' if i.tone == 'ok' else 'off' }}">{{ i.label }}</span>{% if not loop.last %}<br>{% endif %}
      {% endfor %}
      {% if s.note %}<br><span class="muted">{{ s.note }}</span>{% endif %}</td>
    <td><form class="seatform" method="post" action="/kohorten/{{ c.name }}/seats/{{ s.id }}/reset">
      <label class="seatopt"><input type="checkbox" name="keep_home" value="1" checked> Dateien behalten</label>
      <label class="seatopt"><input type="checkbox" name="sure" value="1" required> Zurücksetzen bestätigen</label>
      <button class="btn">Zurücksetzen</button></form></td>
    <td><details><summary>Platz entfernen …</summary>
      <form class="seatform" method="post" action="/kohorten-entfernen/{{ c.name }}/{{ s.id }}">
        <label class="seatopt"><input type="checkbox" name="purge" value="1"> Speicher mit löschen</label>
        <label class="seatopt"><input type="checkbox" name="users" value="1"> Benutzer {{ s.user }} mit löschen</label>
        <label class="seatconfirm">Zur Bestätigung eingeben: <code>{{ c.name }}-{{ s.id }}</code>
        <input type="text" name="confirm" autocomplete="off" required></label>
        <button class="btn">Platz entfernen</button>
      </form></details></td>
  </tr>
  {% endfor %}
</table>
</div>
<div class="card">
  <h2>Steuern</h2>
  <form method="post" action="/kohorten/{{ c.name }}/{{ 'start' if c.stopped else 'stop' }}" style="display:inline">
    <button class="btn">{{ 'Starten' if c.stopped else 'Anhalten' }}</button>
  </form>
  <form method="post" action="/kohorten/{{ c.name }}/extend" style="display:inline;margin-left:1rem">
    <label>Verlängern bis <input type="date" name="ends" required></label>
    <button class="btn">Verlängern</button>
  </form>
  <p class="muted">Anhalten stoppt die Instanzen; Daten und Benutzer bleiben.
  Verlängern verschiebt nur nach hinten; Termine, die aus dem Ende berechnet
  sind, ziehen mit, von Hand gesetzte bleiben. Es startet nichts und
  aktiviert niemanden. Der Auftrag läuft auf dem Knoten und kann etwas
  dauern.</p>
</div>
<div class="card">
  <h2>Platz hinzufügen</h2>
  <form method="post" action="/kohorten/{{ c.name }}/seats">
    <p>Legt einen weiteren Platz an: einen Benutzer und die Instanzen der Vorlage.
    Die Zugangsdaten gibt es danach einmalig, wie beim Anlegen.</p>
    <label>Name des Teilnehmers (optional; ohne Namen wird die nächste Nummer genommen)
    <input type="text" name="name" maxlength="80" autocomplete="off"></label>
    <button class="btn">Platz hinzufügen</button>
  </form>
</div>
<div class="card">
  <h2>Kohorte entfernen</h2>
  <form method="post" action="/kohorten-entfernen/{{ c.name }}">
    <p>Entfernt <strong>alle Instanzen</strong> der Kohorte. Das lässt sich nicht
    rückgängig machen.</p>
    <p><label><input type="checkbox" name="purge" value="1"> Den Speicher der Instanzen
    mit löschen (alles, was die Teilnehmer abgelegt haben). Ohne Haken bleibt er
    liegen; ihn später zu löschen kann nur der Betreiber des Knotens.</label></p>
    <p><label><input type="checkbox" name="users" value="1"> Die Benutzer der Plätze mit
    löschen. Ohne Haken bleiben sie bestehen; ihre Termine gelten weiter.</label></p>
    <p><label>Zur Bestätigung den Namen der Kohorte eingeben
    <input type="text" name="confirm" autocomplete="off" required placeholder="{{ c.name }}"></label>
    <button class="btn">Kohorte entfernen</button></p>
  </form>
</div>
<p class="muted">Zurücksetzen baut die Instanzen eines Platzes aus der Vorlage
neu auf; Benutzer und Passwort bleiben. Ohne „Dateien behalten“ wird
<strong>alles gelöscht, was der Teilnehmer in den Instanzen abgelegt hat</strong>.
Einen Platz entfernst Du in seiner Zeile, mit denselben zwei Haken wie die ganze Kohorte (beide aus). Die Zugangsdaten (Handout)
gibt es einmalig beim Anlegen und nicht hier.</p>
"""


@app.get("/kohorten")
def cohorts_page():
    tid, _role = _cohort_scope()
    if tid is None:
        return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
                "tenant_admin."), 403
    return page(COHORT_LIST_BODY, "Kohorten", "cohorts",
                rows=cohort_view.rows(_cohort_view(tid)),
                job=_cohort_job_note(tid, _role, request.args.get("job", "")),
                error=request.args.get("err"))


def _same_origin():
    """A form post from this portal's own pages only. A browser sends Origin
    (and Sec-Fetch-Site) on a cross-site post; a call that carries neither
    is not a page of another site."""
    origin = request.headers.get("Origin", "")
    if origin and origin.split("://", 1)[-1] != request.host:
        return False
    return request.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")


def _cohort_job_note(tid, role, rid):
    """The banner for ?job=<id>: what became of the request this page sent."""
    if not management_api.JOB_RE.match(rid or ""):
        return None
    meta = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "meta.json"))
    if not management_api._may_see(meta, tid, role):
        return None
    st = management_api.job_status(management_api.SPOOL_DIR, rid)
    if st is None:
        return None
    if st != "done":
        return {"done": False, "failed": False,
                "text": "Der Auftrag " + ("läuft" if st == "running" else "wartet")
                        + " auf dem Knoten — diese Seite lädt sich neu."}
    res = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "result.json")) or {}
    good = bool(res.get("ok"))
    mine = role == "server_admin" or meta.get("by") == caller_name()
    hand = os.path.join(management_api.SPOOL_DIR, "jobs", rid, "handout.csv")
    return {"done": True, "failed": not good, "id": rid,
            "link": meta.get("op") != "remove",
            "cohort": (res.get("cohort") or meta.get("cohort") or "") if good else "",
            "handout": bool(good and mine and meta.get("op") in ("create", "add")
                            and os.path.isfile(hand)),
            "text": (res.get("message") or ("Erledigt." if good else "Fehlgeschlagen."))}


@app.get("/kohorten/<name>")
def cohorts_detail(name):
    tid, role = _cohort_scope()
    if tid is None:
        return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
                "tenant_admin."), 403
    c = _cohort_view(tid).get(name)
    if not c:
        return page(COHORT_LIST_BODY, "Kohorten", "cohorts", status=404,
                    rows=cohort_view.rows(_cohort_view(tid)))
    d = cohort_view.detail(c)
    d["stopped"] = c.get("state") == "stopped"
    return page(COHORT_DETAIL_BODY, c["name"], "cohorts", c=d, BANNER=COHORT_BANNER,
                job=_cohort_job_note(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/kohorten/<name>/<verb>")
def cohorts_act(name, verb):
    """Stop, start or extend from the page -- the same hand-over as the API.
    The host re-checks everything; this only decides who may ask."""
    tid, role = _cohort_scope()
    if tid is None:
        return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
                "tenant_admin."), 403
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if verb not in ("stop", "start", "extend") or name not in _cohort_view(tid):
        return redirect("/kohorten")
    args = {"cohort": name}
    if verb == "extend":
        ends = request.form.get("ends", "")
        if not management_api.DATE_RE.match(ends):
            return redirect(f"/kohorten/{name}?err=" + quote("Bitte ein Datum wählen."))
        args.update(ends=ends, dry_run=False)
    rid = management_api.enqueue(tid, role, verb, args)
    return redirect(f"/kohorten/{name}?job={rid}")


COHORT_NEW_BODY = """
<a class="back" href="/kohorten">← Zurück zur Liste</a>
<div class="pagehead"><h1>Kohorte anlegen</h1></div>
{{ BANNER }}
<div class="card">
  <h2>So legst Du eine Kohorte an</h2>
  <ol>
    <li><strong>Beispiel laden:</strong> <a class="btn" href="/kohorten-beispiel.zip">beispiel-kohorte.zip herunterladen</a>
      — eine fertige, lauffähige Vorlage (drei Plätze, eine Code-Server-Instanz je Platz, Kursunterlagen, eine Willkommensdatei).</li>
    <li><strong>Entpacken</strong> und die Datei <code>cohort.yaml</code> in einem Texteditor öffnen. Jede Zeile ist erklärt.</li>
    <li><strong>Anpassen:</strong> mindestens <code>name</code>, <code>seats</code> (oder eine Liste <code>participants</code>) und
      <code>lifetime.ends</code> (letzter Kurstag). Dateien unter <code>seeds/</code> landen im Home jedes Platzes,
      der Ordner <code>material/</code> bekommt jeder Platz als Kursunterlagen. Beide kannst Du ändern, ergänzen oder weglassen
      (dann die Zeilen <code>seed</code> / <code>material</code> entfernen).</li>
    <li><strong>Wieder zippen:</strong> alle Dateien markieren und als ZIP packen — oder den ganzen Ordner; wichtig ist nur,
      dass <code>cohort.yaml</code> direkt oben liegt, nicht in einem zweiten Unterordner.</li>
    <li><strong>Hochladen</strong> (unten). Das Anlegen läuft auf dem Knoten und dauert je nach Plätzen Sekunden bis Minuten;
      die Seite zeigt, wie weit es ist.</li>
    <li><strong>Zugangsdaten holen:</strong> sobald es fertig ist, erscheint ein Feld „Handout“. Das Handout gibt es
      <strong>genau einmal</strong>; wähle ein Passwort (mindestens 8 Zeichen) und gib es dem Empfänger auf einem anderen Weg.
      Die Teilnehmer müssen bei der ersten Anmeldung ein neues Passwort setzen.</li>
  </ol>
  <details><summary>Was darf in der Vorlage stehen?</summary>
  <table>
    <tr><th>Schlüssel</th><th>Bedeutung</th></tr>
    <tr><td><code>name</code></td><td>Kleinbuchstaben, Ziffern, „-“, höchstens 24 Zeichen. Steht vor allen Benutzern und Instanzen
      (<code>beispiel-kurs-tn-01</code>, <code>beispiel-kurs-ide-01</code>).</td></tr>
    <tr><td><code>seats</code> / <code>participants</code></td><td>Anzahl der Plätze (1–99) oder eine Liste von Namen.</td></tr>
    <tr><td><code>lifetime</code></td><td><code>ends</code>: letzter Kurstag, am Tag danach werden die Instanzen angehalten.
      <code>deactivate_users_after</code> / <code>delete_users_after</code> (z. B. <code>30d</code>, <code>12w</code>): wann die Benutzer
      gesperrt und gelöscht werden, gerechnet ab <code>ends</code>.</td></tr>
    <tr><td><code>resources</code></td><td><code>memory</code>, <code>cpus</code>, <code>pids</code> je Instanz. Der Knoten hat nur so viel; viele Plätze brauchen Platz.</td></tr>
    <tr><td><code>apps</code></td><td>Mindestens eine. <code>id</code>: eine App aus dem Store des Knotens; <code>name</code>: Teil des Instanznamens;
      <code>config</code>: Einstellungen der App (keine Zugangsdaten — Felder wie <code>…KEY</code>, <code>…TOKEN</code> werden abgelehnt);
      <code>seed</code>: Datei im Home ← Datei im ZIP (darin werden <code>{name}</code> = Kohorte, <code>{nn}</code> = Platz und <code>{user}</code> = Benutzername ersetzt);
      <code>material</code>: Ordner im ZIP; <code>start</code>: Anhang der Adresse.</td></tr>
    <tr><td><code>users</code></td><td><code>prefix</code> (Standard <code>tn</code>), <code>display_name</code> (<code>{nn}</code> = Platznummer).</td></tr>
  </table>
  <p class="muted">Als Verwalter eines Mandanten nimmst Du Apps aus den Quellen des Knotens, die nicht „ungeprüft“ sind;
  eine eigene Git-Adresse und benannte Geheimnisse (<code>{secret: …}</code>) gibt es hier nicht — die legt der Betreiber an.
  Alle Fehler einer Vorlage auf einmal meldet der Knoten nach dem Hochladen.</p>
  </details>
</div>
<div class="card">
  <h2>Vorlage hochladen</h2>
  <form method="post" action="/kohorten-anlegen" enctype="multipart/form-data">
    <label>Vorlage (ZIP, bis 256 MiB) <input type="file" name="archive" accept=".zip,application/zip" required></label>
    <button class="btn">Kohorte anlegen</button>
  </form>
</div>
"""


def _cohort_denied():
    return ("Zugriff verweigert: erfordert die Rolle server_admin oder "
            "tenant_admin."), 403


@app.get("/kohorten-beispiel.zip")
def cohorts_example():
    """The example template, built here so that it is never out of step
    with what the portal accepts (its `ends` is four weeks from today)."""
    tid, _role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    return app.response_class(
        cohort_view.example_zip(), mimetype="application/zip",
        headers={"Content-Disposition": 'attachment; filename="beispiel-kohorte.zip"',
                 "Cache-Control": "no-store"})


@app.get("/kohorten-anlegen")
def cohorts_new():
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    return page(COHORT_NEW_BODY, "Kohorte anlegen", "cohorts", BANNER=COHORT_BANNER,
                job=_cohort_job_note(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/kohorten-anlegen")
def cohorts_create_page():
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if request.content_length and request.content_length > management_api.MAX_UPLOAD + 65536:
        return redirect("/kohorten-anlegen?err=" + quote("Die Datei ist größer als 256 MiB."))
    f = request.files.get("archive")
    if f is None:
        return redirect("/kohorten-anlegen?err=" + quote("Bitte eine ZIP-Datei wählen."))
    rid, bad = management_api.start_create(f.read(), tid, role)
    if bad:
        return redirect("/kohorten-anlegen?err=" + quote(bad[1]))
    return redirect(f"/kohorten-anlegen?job={rid}")


@app.post("/kohorten-handout/<rid>")
def cohorts_handout(rid):
    """The one-time handout as a ZIP, for the person who started the job."""
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if not management_api.JOB_RE.match(rid):
        return redirect("/kohorten")
    meta = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "meta.json"))
    if not management_api._may_see(meta, tid, role):
        return redirect("/kohorten")
    if role != "server_admin" and meta.get("by") != caller_name():
        return ("Zugriff verweigert: nur wer den Auftrag gestartet hat, holt das "
                "Handout."), 403
    back = (f"/kohorten/{meta.get('cohort', '')}?job={rid}" if meta.get("op") == "add"
            else f"/kohorten-anlegen?job={rid}")
    password = request.form.get("password", "")
    if password and len(password) < management_api.MIN_PASSWORD:
        return redirect(back + "&err=" + quote(
            f"Das Passwort braucht mindestens {management_api.MIN_PASSWORD} Zeichen."))
    if management_api.job_status(management_api.SPOOL_DIR, rid) != "done":
        return redirect(back)
    got = management_api.claim_handout(rid, meta.get("cohort", ""), password)
    if got is None:
        return redirect(back + "&err=" + quote(
            "Das Handout wurde schon geholt oder es gab keins."))
    blob, encrypted = got
    headers = {"Content-Disposition": f'attachment; filename="handout-{rid[:8]}.zip"',
               "Cache-Control": "no-store"}
    if not encrypted:
        headers["X-OAAP-Handout"] = "unencrypted"
    return app.response_class(blob, mimetype="application/zip", headers=headers)


@app.post("/kohorten/<name>/seats/<sid>/reset")
def cohorts_seat_reset(name, sid):
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    c = _cohort_view(tid).get(name)
    if not c or sid not in [x.get("id") for x in c.get("seats") or []]:
        return redirect("/kohorten")
    if request.form.get("sure") != "1":
        return redirect(f"/kohorten/{name}?err=" + quote("Bitte das Zurücksetzen bestätigen."))
    rid = management_api.enqueue(tid, role, "reset", {
        "cohort": name, "seat": sid, "keep_home": request.form.get("keep_home") == "1"})
    return redirect(f"/kohorten/{name}?job={rid}")

COHORT_DETAIL_BODY = COHORT_DETAIL_BODY.replace("{{ BANNER }}", COHORT_BANNER)
COHORT_NEW_BODY = COHORT_NEW_BODY.replace("{{ BANNER }}", COHORT_BANNER)


@app.post("/kohorten-entfernen/<name>")
def cohorts_remove_page(name):
    """Remove a whole cohort: the API's removal, with the API's own check --
    the cohort's name typed out. The host asks again and does the work."""
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if name not in _cohort_view(tid):
        return redirect("/kohorten")
    if request.form.get("confirm", "").strip() != name:
        return redirect(f"/kohorten/{name}?err=" + quote(
            "Der eingegebene Name passt nicht zur Kohorte; nichts wurde entfernt."))
    rid = management_api.enqueue(tid, role, "remove", {
        "cohort": name, "confirm": name, "seat": "",
        "purge": request.form.get("purge") == "1",
        "users": request.form.get("users") == "1"})
    return redirect(f"/kohorten?job={rid}")


@app.post("/kohorten/<name>/seats")
def cohorts_seat_add(name):
    """Add one seat -- the API's call, through the same spool."""
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if name not in _cohort_view(tid):
        return redirect("/kohorten")
    who = request.form.get("name", "").strip()
    if len(who) > 80:
        return redirect(f"/kohorten/{name}?err=" + quote("Der Name ist zu lang (höchstens 80 Zeichen)."))
    rid = management_api.enqueue(tid, role, "add", {"cohort": name, "name": who})
    return redirect(f"/kohorten/{name}?job={rid}")


@app.post("/kohorten-entfernen/<name>/<sid>")
def cohorts_remove_seat_page(name, sid):
    """Remove one seat. The word to type is '<cohort>-<seat>' (the CLI's own);
    the host is given the cohort's name as the API's check wants it."""
    tid, role = _cohort_scope()
    if tid is None:
        return _cohort_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    c = _cohort_view(tid).get(name)
    if not c or sid not in [x.get("id") for x in c.get("seats") or []]:
        return redirect("/kohorten")
    if request.form.get("confirm", "").strip() != f"{name}-{sid}":
        return redirect(f"/kohorten/{name}?err=" + quote(
            f"Der eingegebene Text passt nicht zu '{name}-{sid}'; nichts wurde entfernt."))
    rid = management_api.enqueue(tid, role, "remove-seat", {
        "cohort": name, "confirm": name, "seat": sid,
        "purge": request.form.get("purge") == "1",
        "users": request.form.get("users") == "1"})
    return redirect(f"/kohorten/{name}?job={rid}")


COHORT_LIST_BODY = COHORT_LIST_BODY.replace("{{ BANNER }}", COHORT_BANNER)


# ---------------------------------------------------------------------------
# Tenant builds -- the wizard (RFC-0055 stage 3, oaap.core.portal 2.9)
#
# The pages read the view the host writes (build-view.json) and write
# nothing themselves: every button queues the request the operator API
# queues (`management_api.enqueue`, action `tenant-build`), and the host
# re-checks it from the actor's own record. So a page can never be a second,
# weaker door than the API -- it is the same door with a form in front.
# Operator only, and only at the node's own address.
BUILD_VIEW_FILE = "/apps-registry/build-view.json"


def _build_scope():
    """(tenant_id, role) of an operator at the node's own address, else None."""
    role, mine = caller_scope()
    if role != "server_admin" or host_tenant_scope(request.host)[0]:
        return None
    return mine, role


def _can_build():
    return _build_scope() is not None


def _build_view():
    try:
        with open(BUILD_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _build_denied():
    """403 for anyone who is not an operator; 404 at a tenant's place, where
    the pages do not exist (a node is not administered from a customer's)."""
    if caller_scope()[0] == "server_admin":
        return "Hier gibt es diese Seite nicht.", 404
    return "Zugriff verweigert: erfordert die Rolle server_admin.", 403


def _build_job_note(tid, role, rid):
    """The banner for ?job=<id>: what became of the request a page sent."""
    if not management_api.JOB_RE.match(rid or ""):
        return None
    meta = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "meta.json"))
    if not management_api._may_see(meta, tid, role):
        return None
    st = management_api.job_status(management_api.SPOOL_DIR, rid)
    if st is None:
        return None
    if st != "done":
        return {"done": False, "failed": False,
                "text": "Der Auftrag " + ("läuft" if st == "running" else "wartet")
                        + " auf dem Knoten — diese Seite lädt sich neu."}
    res = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "result.json")) or {}
    good = bool(res.get("ok"))
    return {"done": True, "failed": not good, "build": res.get("build", ""),
            "text": res.get("message") or ("Erledigt." if good else "Fehlgeschlagen.")}


BUILD_BANNER = """
{% if job %}
<div class="card"><p class="{{ 'err' if job.failed else 'ok' if job.done else 'muted' }}" style="white-space:pre-wrap">{{ job.text }}</p>
{% if job.build and job.done %}<p><a class="btn" href="/aufbau/{{ job.build }}">Zum Aufbau</a></p>{% endif %}
</div>
{% if not job.done %}<script>setTimeout(function(){location.reload();}, 3000);</script>{% endif %}
{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
"""

BUILD_LIST_BODY = """
<div class="pagehead"><h1>Aufbau</h1></div>
""" + BUILD_BANNER + """
<p><a class="btn" href="/aufbau/anfragen">Einladungen und Anträge{% if pending %} ({{ pending }} offen){% endif %}</a></p>
<div class="card">
<h2>Profile</h2>
{% if profiles %}
<table>
  <tr><th>Profil</th><th>Version</th><th>Schritte</th><th></th></tr>
  {% for p in profiles %}
  <tr>
    <td><strong>{{ p.id }}</strong>{% if p.title %}<br><span class="muted">{{ p.title }}</span>{% endif %}</td>
    <td>{{ p.version }}{% if p.versions > 1 %}<br><a class="rowaction" href="/aufbau/profile/{{ p.id }}/verlauf">Verlauf ({{ p.versions }})</a>{% endif %}</td>
    <td>{{ p.steps }}</td>
    <td>{% if p.problem %}<span class="err">abgelehnt: {{ p.problem }}</span>
        {% else %}<a class="btn" href="/aufbau/neu?profil={{ p.id }}">Aufbau starten</a>
        <a class="rowaction" href="/aufbau/profile/{{ p.id }}.json">Herunterladen</a>{% endif %}
        <form method="post" action="/aufbau/profile/{{ p.id }}/loeschen" style="display:inline">
          <button class="rowaction" style="background:none;border:0;cursor:pointer;color:#b91c1c">Löschen</button></form></td>
  </tr>
  {% endfor %}
</table>
{% else %}
<p class="muted">Auf diesem Knoten liegt noch kein Profil. Ein Profil ist eine
Datei in <code>/var/lib/oaap/profiles/</code>; wie sie aussieht, steht in der
Anleitung „Einen Mandanten aus einem Profil aufbauen“.</p>
{% endif %}
</div>
<div class="card">
<h2>Profil hochladen</h2>
<form method="post" action="/aufbau/profile/hochladen" enctype="multipart/form-data">
  <label>Profildatei (JSON, höchstens 64 KB)
    <input type="file" name="datei" accept=".json,application/json" required></label>
  <button class="btn">Hochladen</button>
  <a class="rowaction" href="/aufbau/vorlage.json">Vorlage herunterladen</a>
</form>
<p class="muted">Der Knoten prüft die Datei vollständig, bevor er sie ablegt. Eine App darf darin nur
mit ihrer ID aus einer eingerichteten Katalogquelle stehen, nie mit einem Pfad. Eine Datei mit gleicher
<code>id</code> und <strong>höherer <code>version</code></strong> ersetzt das vorhandene Profil; die
bisherige Fassung bleibt im Verlauf. Dieselbe Version mit anderem Inhalt und eine ältere Version nimmt
der Knoten nicht an. Aufbauten, die schon laufen, arbeiten mit der Fassung weiter, mit der sie begonnen
haben.</p>
</div>
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Aufbauten</h2>
{% if rows %}
<table>
  <tr><th>Mandant</th><th>Profil</th><th>Zustand</th><th>Gestartet</th><th></th></tr>
  {% for r in rows %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/aufbau/{{ r.id }}">{{ r.label }}</a></td>
    <td>{{ r.profile }}{% if r.version %} <span class="muted">{{ r.version }}</span>{% endif %}</td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.state }}</span></td>
    <td>{{ r.created }}<br><span class="muted">{{ r.by }}</span></td>
    <td><a class="rowaction" href="/aufbau/{{ r.id }}">Ansehen</a></td>
  </tr>
  {% endfor %}
</table>
{% else %}<p class="muted">Noch kein Aufbau.</p>{% endif %}
</div>
{% if recipes %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Rezepte</h2>
<p class="muted">Kleine Einrichtungen für einen Mandanten, den es schon gibt (RFC-0109). Ein
Rezept, das niemandem freigegeben ist, führt nur der Betreiber aus; nach der Freigabe der
<code>tenant_admin</code> des Mandanten selbst, unter „Einrichten“. Eine neue Hauptversion
braucht eine neue Freigabe.</p>
<table>
  <tr><th>Rezept</th><th>Version</th><th>Freigegeben für</th><th></th></tr>
  {% for r in recipes %}
  <tr>
    <td><strong>{{ r.title or r.id }}</strong><br><span class="muted">{{ r.id }}</span>
      {% if r.problem %}<br><span class="err">abgelehnt: {{ r.problem }}</span>{% endif %}</td>
    <td>{{ r.version }}</td>
    <td>{{ r.released_text }}</td>
    <td>{% if not r.problem and recipe_tenants %}
      <form method="post" action="/aufbau/rezepte/freigabe" style="display:inline">
        <input type="hidden" name="recipe" value="{{ r.id }}">
        <select name="tenant" aria-label="Mandant">{% for t in recipe_tenants %}
          <option value="{{ t.label }}">{{ t.label }}{% if t.name %} – {{ t.name }}{% endif %}</option>{% endfor %}
        </select>
        <button class="btn" name="op" value="release">Freigeben</button>
        <button class="rowaction" name="op" value="unrelease">Zurücknehmen</button>
      </form>{% endif %}</td>
  </tr>
  {% endfor %}
</table>
</div>
{% endif %}
<div class="card" id="anfragen" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Anfragen der Mandanten</h2>
<p class="muted">Ein <code>tenant_admin</code> fragt unter „Einrichten“ beim Betreiber an. Die
Plattform schreibt die Anfrage als Vorgang in den Posteingang unten (eine Instanz der App
Vorgänge im eigenen Mandanten des Knotens); ohne Posteingang geht sie als Nachricht an die
Verteiler des Knotens. Antworten im Vorgang sieht der Mandant auf seiner Seite.</p>
<form method="post" action="/aufbau/rezepte/posteingang">
  <label for="q-inbox"><strong>Posteingang</strong></label>
  <select id="q-inbox" name="inbox"><option value="off" {% if not recipe_inbox %}selected{% endif %}>– keiner (Nachricht) –</option>
    {% for k in recipe_inbox_choices %}<option value="{{ k }}" {% if k == recipe_inbox %}selected{% endif %}>{{ k }}</option>{% endfor %}
  </select>
  <button class="btn">Speichern</button>
  {% if not recipe_inbox_choices %}<span class="muted">Im eigenen Mandanten des Knotens läuft keine Vorgänge-Instanz.</span>{% endif %}
</form>
{% if recipe_requests %}
<table>
  <tr><th>Mandant</th><th>Anfrage</th><th>Stand</th><th>Gestellt</th><th>Antwort</th></tr>
  {% for q in recipe_requests %}
  <tr><td>{{ q.label }}</td><td><strong>{{ q.what }}</strong>{% if q.text and q.text != q.what %}<br><span class="muted">{{ q.text[:200] }}</span>{% endif %}</td>
    <td><span class="badge {{ '' if q.tone == 'ok' else 'off' if q.tone == 'off' else 'todo' }}">{{ q.state }}</span>{% if q.case %}<br><span class="muted">{{ q.case }}</span>{% endif %}</td>
    <td>{{ q.created }}<br><span class="muted">{{ q.by }}</span></td>
    <td><form method="post" action="/aufbau/rezepte/anfrage">
      <input type="hidden" name="request" value="{{ q.id }}">
      <input name="text" maxlength="1000" placeholder="Antwort an den Mandanten" aria-label="Antwort">
      <button class="btn" name="verdict" value="done">Erledigt</button>
      <button class="rowaction" name="verdict" value="rejected">Ablehnen</button>
    </form></td></tr>
  {% endfor %}
</table>
{% else %}<p class="muted">Keine offene Anfrage.</p>{% endif %}
</div>
<p class="muted">Anhalten gibt es nicht: ein Aufbau läuft bis zu einem Wartepunkt oder
bis zu einem Fehler. Dieselbe Mechanik steht in der Verwaltungs-API
(<code>/api/v1/operator/tenant-builds</code>, nur mit einer Anmeldung als
Mensch) und auf dem Knoten als <code>oaap tenant build</code> bereit.</p>
"""

BUILD_NEW_BODY = """
<a class="back" href="/aufbau">← Zurück zur Liste</a>
<div class="pagehead"><h1>Aufbau starten</h1>
  <span class="badge off">{{ profile.id }}</span></div>
""" + BUILD_BANNER + """
{% if profile.title %}<p class="muted">{{ profile.title }}</p>{% endif %}
<div class="card">
  <h2>Angaben</h2>
  <form method="post" action="/aufbau/neu">
    <input type="hidden" name="profil" value="{{ profile.id }}">
    {% for f in fields %}
    <p>
    {% if f.kind == 'color' %}
      <label>{{ f.label }}
        <input type="color" name="{{ f.name }}" value="{{ values.get(f.name) or f.default or '#2563eb' }}"></label>
      <label class="seatopt"><input type="checkbox" name="{{ f.name }}__none" value="1"
        {% if values.get(f.name ~ '__none') or (not values.get(f.name) and not f.default and not f.required) %}checked{% endif %}>
        keine Farbe (es gilt die der Plattform)</label>
    {% elif f.kind == 'bool' %}
      {% set gone = (grey or {}).get(f.name) %}
      <label class="seatopt"><input type="checkbox" name="{{ f.name }}" value="1"
        {% if gone %}disabled aria-describedby="grey-{{ f.name }}"{% elif (values and values.get(f.name)) or (not values and f.default) %}checked{% endif %}>
        {{ f.label }}</label>
      {% if gone %}<span class="muted grey-note" id="grey-{{ f.name }}">
        {{ gone|join(", ") }} steht in keiner Paketquelle dieses Knotens -- dieser Haken
        lässt sich hier nicht aufbauen (RFC-0133).</span>{% endif %}
      {% if f.administer %}<span class="muted administer-note" id="administer-{{ f.name }}">
        <strong>Dieser Haken ist deine Zusage als Server-Admin</strong>: „{{ f.administer }}“
        verwaltet die fachlichen Berechtigungen des neuen Mandanten
        (<code>authorization.administer: true</code>). Ihr Schlüssel kann für diesen einen
        Mandanten, im Namen des Mandanten-Admins, der sie benutzt, Rollen und
        Berechtigungspakete anlegen, Zuordnungen geben und beenden und Gruppen zuordnen.
        Er kann nie eine Plattform-Rolle vergeben oder lesen, Benutzer anlegen, ändern oder
        löschen, eine Deklaration registrieren oder einen anderen Mandanten erreichen.
        Ohne Haken wird die App nicht installiert. Im Antragsformular für Interessenten
        erscheint dieser Haken nie.</span>{% endif %}
    {% elif f.kind == 'apps' %}
      <fieldset class="appchoice"><legend>{{ f.label }}{% if f.required %} <span class="muted">(Pflicht)</span>{% endif %}</legend>
      {% for a in offers.get(f.name, []) %}
        <label class="seatopt"><input type="checkbox" name="{{ f.name }}" value="{{ a.id }}" {% if a.checked %}checked{% endif %}>
          <strong>{{ a.name }}</strong> <code>{{ a.id }}</code>{% if not a.known %} <span class="badge todo">nicht im Katalog</span>{% endif %}
          {% if a.summary %}<span class="muted">— {{ a.summary }}</span>{% endif %}</label>
      {% else %}
        <span class="muted">Der Katalog ist leer oder nicht lesbar — unter „Store“ die Quellen prüfen.</span>
      {% endfor %}
      <span class="muted">Jede gewählte App bekommt die Instanzen, die das Profil für sie vorsieht
        (zum Beispiel Test und Produktiv){% if f.max %}; höchstens {{ f.max }} Apps{% endif %}.
        {% if f.choices is none %}Angeboten wird der ganze Katalog dieses Knotens.{% endif %}</span>
      </fieldset>
    {% else %}
      <label>{{ f.label }}{% if f.required %} <span class="muted">(Pflicht)</span>{% endif %}
        <input type="text" name="{{ f.name }}" value="{{ values.get(f.name, '') }}"
          {% if f.required %}required{% endif %}
          {% if f.kind == 'label' %}maxlength="31" pattern="[a-z0-9][a-z0-9-]*" autocomplete="off"{% endif %}
          {% if f.max %}maxlength="{{ f.max }}"{% endif %}></label>
      {% if f.kind == 'label' %}<span class="muted">Kleinbuchstaben, Ziffern und „-“. Das Kürzel ist
        <strong>öffentlich</strong>: es wird Teil der Adressen des Mandanten und steht damit in den
        öffentlichen Zertifikatsprotokollen. Bei einem vertraulichen Kunden ein Kürzel wählen, das nichts über ihn sagt.</span>{% endif %}
      {% if f.kind == 'text' and f.default %}<span class="muted">Voreinstellung: {{ f.default }}</span>{% endif %}
    {% endif %}
    </p>
    {% endfor %}
    <button class="btn">Aufbau starten</button>
  </form>
</div>
<div class="card">
  <h2>Was geschieht</h2>
  <ol>
    {% for s in plan %}<li>{{ s.text }}{% if s.human %} <span class="badge todo">ein Mensch</span>{% endif %}{% if s.when %} <span class="badge off">nur mit „{{ s.when }}“</span>{% endif %}{% if s.administer %} <span class="badge todo">verwaltet Rechte</span>{% endif %}
      <span class="muted">({{ s.id }})</span></li>{% endfor %}
  </ol>
  <p class="muted">Der Aufbau hält an, wo ein Mensch etwas tun muss (zum Beispiel den ersten Verwalter im
  Anmeldedienst des Kunden anlegen — das tut OAAP nie selbst), und geht danach weiter. Scheitert ein Schritt, wird
  er fortgesetzt, nicht wiederholt.</p>
</div>
"""

BUILD_DETAIL_BODY = """
<a class="back" href="/aufbau">← Zurück zur Liste</a>
""" + BUILD_BANNER + """
{% if b.raw_state == 'done' and setup_url %}
<div class="card"><p>Fertig. Was später dazukommt, richtet der Mandant unter
<a href="{{ setup_url }}">Einrichten</a> ein (Rezepte, RFC-0109) -- auch sein
<code>tenant_admin</code>, sobald Du ihm ein Rezept freigibst.</p></div>
{% endif %}
{% if b.waiting %}
<div class="card warn">
  <h2>Hier ist ein Mensch gefragt</h2>
  <p>{{ b.waiting.text }}</p>
  <form method="post" action="/aufbau/{{ b.id }}/continue" style="display:inline">
    <button class="btn">Weiter prüfen</button></form>
  {% if b.waiting.confirmable and b.waiting.compare %}
  <form method="post" action="/aufbau/{{ b.id }}/confirm">
    <input type="hidden" name="step" value="{{ b.waiting.id }}">
    <p>Fingerabdruck (SHA-256), den das Ziel jetzt zeigt:<br><code style="word-break:break-all">{{ b.waiting.shown }}</code></p>
    <label><input type="checkbox" name="compared" value="1"> Mit dem Zertifikat in STRUST verglichen; er stimmt überein</label>
    <button class="btn">Stimmt überein – pinnen</button></form>
  {% elif b.waiting.confirmable %}
  <form method="post" action="/aufbau/{{ b.id }}/confirm" style="display:inline">
    <input type="hidden" name="step" value="{{ b.waiting.id }}">
    <button class="btn">Bestätigt</button></form>
  {% endif %}
  <p class="muted">„Weiter prüfen“ liest den Knoten neu und geht weiter, wenn es erledigt ist.</p>
</div>
{% elif b.rolling_back and b.failed %}
<div class="card warn">
  <h2>Der Rückbau ist stehengeblieben</h2>
  <p><strong>{{ b.failed.type }}</strong> ({{ b.failed.id }}): {{ b.failed.note }}</p>
  <p>Meist heißt das: der Mandant <strong>enthält noch etwas</strong> (Benutzerkonten,
  Daten einer entfernten Instanz). OAAP entfernt einen Mandanten mit Inhalt nie von selbst.
  Alles andere ist schon zurückgebaut.</p>
  <ol class="muted">
    <li>Konten des Mandanten unter <a href="/users">Benutzer</a> entfernen. Das <strong>letzte
      <code>tenant_admin</code></strong>-Konto eines Mandanten lässt sich nicht löschen (die Plattform
      lässt nie einen Mandanten ohne Verwalter zurück): dem Konto <strong>zuerst die Rolle
      <code>tenant_admin</code> nehmen</strong>, dann löschen. Geht es um die Daten einer Instanz,
      unten „Zurückbauen“ mit dem Haken für die Daten.</li>
    <li>Dann hier <strong>Rückbau fortsetzen</strong>.</li>
  </ol>
  <form method="post" action="/aufbau/{{ b.id }}/continue">
    <button class="btn">Rückbau fortsetzen</button></form>
</div>
{% elif b.failed %}
<div class="card warn">
  <h2>Ein Schritt ist fehlgeschlagen</h2>
  <p><strong>{{ b.failed.type }}</strong> ({{ b.failed.id }}): {{ b.failed.note }}</p>
  <form method="post" action="/aufbau/{{ b.id }}/continue">
    <button class="btn">Fortsetzen</button></form>
  <p class="muted">Erst die Ursache beheben. Fertige Schritte werden nur neu gelesen, nicht wiederholt.</p>
</div>
{% endif %}
<div class="objhead">
  <div class="titleline">
    <h1>{{ b.label }}</h1>
    <span class="badge {{ '' if b.tone == 'ok' else 'off' if b.tone == 'off' else 'todo' }}">{{ b.state }}</span>
  </div>
  <p class="sub">Profil <code>{{ b.profile }}</code> {{ b.version }}{% if b.digest %} <span class="muted" title="Prüfsumme der Profildatei (SHA-256)">({{ b.digest }})</span>{% endif %} · gestartet {{ b.created }} von {{ b.by }}</p>
  <div class="facts">
    <div><span class="k">Fortschritt</span><span class="v">{{ b.progress }} Schritten erledigt</span></div>
    <div><span class="k">Kennung</span><span class="v"><code>{{ b.id }}</code></span></div>
  </div>
</div>
<div class="card" style="overflow-x:auto">
  <h2>Schritte</h2>
  <table>
    <tr><th>#</th><th>Schritt</th><th>Zustand</th><th>Hinweis</th></tr>
    {% for s in b.steps %}
    <tr>
      <td class="muted">{{ loop.index }}</td>
      <td>{{ s.type }}{% if s.human %} <span class="badge todo">ein Mensch</span>{% endif %}<br><span class="muted">{{ s.id }}</span></td>
      <td><span class="badge {{ '' if s.raw == 'done' else 'todo' if s.raw in ('failed','waiting','running') else 'off' }}">{{ s.state }}</span></td>
      <td>{{ s.note }}</td>
    </tr>
    {% endfor %}
  </table>
</div>
{% if b.rollbackable %}
<div class="card" style="border-color:#fca5a5">
  <h2>Zurückbauen</h2>
  <p>Baut nur zurück, <strong>was dieser Aufbau selbst angelegt hat</strong>, in umgekehrter Reihenfolge.
  Der Anmeldedienst des Kunden (Realm) und jede Person darin bleiben. Ein Mandant mit Inhalt wird nicht entfernt.</p>
  <form method="post" action="/aufbau/{{ b.id }}/rollback">
    {% if b.made_instances %}
    <label class="seatopt"><input type="checkbox" name="purge_instances" value="1">
      Auch die <strong>Daten der Instanzen</strong> löschen, die dieser Aufbau angelegt hat (nicht umkehrbar).
      Ohne Haken lehnt der Rückbau ab: erhaltene Daten würden den Mandanten festhalten.</label>
    {% endif %}
    {% if b.made_tenant %}
    <label class="seatopt"><input type="checkbox" name="purge_accounts" value="1">
      Auch die <strong>Konten im Mandanten</strong> löschen, etwa die erste Verwaltung (nicht umkehrbar).
      Nie ein server_admin, nie ein Konto mit gültigem API-Schlüssel; Personen im Realm bleiben.
      Ohne Haken lehnt der Rückbau ab, wenn der Mandant Konten hat: sie würden ihn festhalten.</label>
    {% endif %}
    <label>Zur Bestätigung das Kürzel eintippen: <code>{{ b.label }}</code>
      <input type="text" name="confirm" autocomplete="off" required></label>
    <button class="btn" style="background:#b91c1c">Zurückbauen</button>
  </form>
</div>
{% endif %}
{% if b.running %}<script>setTimeout(function(){location.reload();}, 3000);</script>{% endif %}
"""


@app.get("/aufbau")
def build_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    view = _build_view()
    rv = _recipe_view()
    return page(BUILD_LIST_BODY, "Aufbau", "build",
                rows=build_view.rows(view), profiles=build_view.profiles(view),
                pending=build_view.pending_count(_request_view()),
                recipes=[dict(r, released_text=recipe_view.released_text(r))
                         for r in rv.get("recipes") or []],
                recipe_tenants=rv.get("tenants") or [],
                recipe_requests=recipe_view.open_requests(rv),
                recipe_inbox=rv.get("inbox") or "",
                recipe_inbox_choices=rv.get("inbox_choices") or [],
                job=_build_job_note(sc[0], sc[1], request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/aufbau/rezepte/freigabe")
def recipe_release_page():
    """Release a recipe for one tenant, or take it back (RFC-0109 section 5)
    -- a request the host judges again (only the server_admin)."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    op = request.form.get("op", "")
    rid = request.form.get("recipe", "")
    label = request.form.get("tenant", "")
    known = {t.get("label") for t in _recipe_view().get("tenants") or []}
    if (op not in ("release", "unrelease") or not recipe_view.RECIPE_RE.match(rid)
            or label not in known):
        return redirect("/aufbau?err=" + quote("Rezept oder Mandant unbekannt; nichts geändert."))
    jid = management_api.enqueue(sc[0], sc[1], op, {"recipe": rid, "tenant": label},
                                 action="tenant-recipe")
    return redirect(f"/aufbau?job={jid}")


@app.post("/aufbau/rezepte/anfrage")
def recipe_request_close_page():
    """The operator answers a request: done or rejected, with a sentence
    the tenant reads on Einrichten -- a request the host judges again."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    rid = request.form.get("request", "")
    verdict = request.form.get("verdict", "")
    text = str(request.form.get("text") or "").strip()[:1000]
    if recipe_view.find_open_request(_recipe_view(), rid) is None or \
            verdict not in ("done", "rejected"):
        return redirect("/aufbau?err=" + quote("Diese Anfrage ist nicht (mehr) offen; "
                                               "nichts geändert.") + "#anfragen")
    if verdict == "rejected" and not text:
        return redirect("/aufbau?err=" + quote("Eine Ablehnung braucht einen Satz, warum; "
                                               "nichts geändert.") + "#anfragen")
    jid = management_api.enqueue(sc[0], sc[1], "close",
                                 {"request": rid, "verdict": verdict, "text": text},
                                 action="tenant-recipe")
    return redirect(f"/aufbau?job={jid}#anfragen")


@app.post("/aufbau/rezepte/posteingang")
def recipe_inbox_page():
    """Name the node's request inbox (RFC-0109 section 13) -- the host
    judges it again (a production `vorgaenge` of the node's own tenant)."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    inbox = request.form.get("inbox", "")
    if inbox != "off" and inbox not in (_recipe_view().get("inbox_choices") or []):
        return redirect("/aufbau?err=" + quote("Diesen Posteingang gibt es nicht; nichts geändert."))
    jid = management_api.enqueue(sc[0], sc[1], "inbox", {"inbox": inbox},
                                 action="tenant-recipe")
    return redirect(f"/aufbau?job={jid}#anfragen")


def _build_new(pid, values=None, error=None, status=200):
    view = _build_view()
    prof = build_view.find_profile(view, pid)
    if prof is None:
        return page(BUILD_LIST_BODY, "Aufbau", "build", status=404,
                    rows=build_view.rows(view), profiles=build_view.profiles(view),
                    job=None, error="Dieses Profil gibt es nicht (oder der Knoten hat es abgelehnt).")
    fields = build_view.fields(prof)
    grey = {}
    if any(f.get("needs_apps") for f in fields):
        # RFC-0133 §4: ein Haken, dessen App kein Katalog des Knotens kennt
        try:
            grey = build_view.unavailable_ticks(fields, store_catalogue()[0])
        except Exception:  # noqa: BLE001 -- ohne Katalog urteilt der Host beim Start
            grey = {}
    return page(BUILD_NEW_BODY, "Aufbau starten", "build", status=status,
                profile=prof, fields=fields, offers=_app_offers(fields),
                plan=build_view.plan(prof), values=values or {}, job=None,
                error=error, grey=grey)


def _app_offers(fields, catalogue=True):
    """The boxes of every choice of apps (RFC-0055 section 15). The
    operator's form shows the store's catalogue (names and short texts);
    the prospect's form only the ids the profile offers, without a fetch.
    After a refused POST the boxes keep what was ticked."""
    picks = [f for f in fields if f["kind"] == "apps"]
    if not picks:
        return {}
    entries = []
    if catalogue:
        try:
            entries = store_catalogue()[0]
        except Exception:  # noqa: BLE001 -- an empty list says "check the store"
            entries = []
    posted = request.method == "POST"
    return {f["name"]: build_view.app_offer(
        f, entries, request.form.getlist(f["name"]) if posted else None)
        for f in picks}


@app.get("/aufbau/neu")
def build_new_page():
    if _build_scope() is None:
        return _build_denied()
    return _build_new(request.args.get("profil", ""))


@app.post("/aufbau/neu")
def build_start_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    pid = request.form.get("profil", "")
    prof = build_view.find_profile(_build_view(), pid)
    if prof is None:
        return _build_new(pid)
    params, missing = build_view.start_params(prof, request.form)
    if missing:
        return _build_new(pid, dict(request.form),
                          "Bitte ausfüllen: " + ", ".join(missing), status=400)
    rid = management_api.enqueue(sc[0], sc[1], "start",
                                 {"profile": pid, "params": params},
                                 action="tenant-build")
    return redirect(f"/aufbau?job={rid}")


@app.get("/aufbau/<bid>")
def build_detail_page(bid):
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    view = _build_view()
    b = build_view.find_build(view, bid)
    if b is None:
        return page(BUILD_LIST_BODY, "Aufbau", "build", status=404,
                    rows=build_view.rows(view), profiles=build_view.profiles(view),
                    job=None, error="Diesen Aufbau gibt es nicht.")
    ext = external_host()
    return page(BUILD_DETAIL_BODY, b.get("label", "Aufbau"), "build",
                setup_url=_place_url(b.get("label"), "/einrichten"),
                b=build_view.detail(b), job=_build_job_note(
                    sc[0], sc[1], request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/aufbau/<bid>/<verb>")
def build_act_page(bid, verb):
    """Continue, confirm or roll back from the page: the API's hand-over."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    b = build_view.find_build(_build_view(), bid)
    if b is None or verb not in ("continue", "confirm", "rollback"):
        return redirect("/aufbau")
    args = {"build": bid}
    if verb == "confirm":
        step = request.form.get("step", "")
        waiting = build_view.detail(b)["waiting"]
        if not waiting or waiting["id"] != step or not waiting["confirmable"]:
            return redirect(f"/aufbau/{bid}?err=" + quote(
                "Dieser Schritt wartet nicht auf eine Bestätigung."))
        args["step"] = step
        if waiting.get("compare"):
            if request.form.get("compared") != "1":
                return redirect(f"/aufbau/{bid}?err=" + quote(
                    "Bitte erst vergleichen und den Haken setzen; nichts wurde gepinnt."))
            args["value"] = waiting["fingerprint"]
    if verb == "rollback":
        if request.form.get("confirm", "").strip() != b.get("label"):
            return redirect(f"/aufbau/{bid}?err=" + quote(
                f"Der eingegebene Text passt nicht zu '{b.get('label')}'; "
                "nichts wurde zurückgebaut."))
        args["purge_instances"] = request.form.get("purge_instances") == "1"
        args["purge_accounts"] = request.form.get("purge_accounts") == "1"
    if verb == "continue":
        args["purge_instances"] = False
        args["purge_accounts"] = False
    rid = management_api.enqueue(sc[0], sc[1], verb, args, action="tenant-build")
    return redirect(f"/aufbau/{bid}?job={rid}")


# ---------------------------------------------------------------------------
# Einrichten (RFC-0109 stage 2, oaap.core.portal): recipes in a tenant that
# exists. The page reads `recipe-view.json` (written by the host) and writes
# only into the spool (action `tenant-recipe`); the host judges every request
# again, with the role and tenant of the ACTOR's record. A tenant_admin sees
# only the recipes released for their tenant and only their tenant's runs.

RECIPE_VIEW_FILE = "/apps-registry/recipe-view.json"


def _recipe_view():
    try:
        with open(RECIPE_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _recipe_scope():
    """(tenant_id, label, role) of whoever may use Einrichten here, else None.

    A tenant_admin: their own tenant (from their record), at their place or
    the node's address -- never at another tenant's place. A server_admin:
    at a tenant's place, that tenant; at the node's address there is no
    tenant to set up (the header's tenant menu leads there)."""
    role, mine = caller_scope()
    at = host_tenant_scope(request.host)[0]
    if role == "tenant_admin":
        if not mine or (at and at != mine):
            return None
        tid = mine
    elif role == "server_admin":
        if not at:
            return None
        tid = at
    else:
        return None
    label = (load_tenants().get(tid) or {}).get("label") or ""
    return (tid, label, role) if label else None


def _recipe_denied():
    role, _mine = caller_scope()
    if role == "server_admin":
        return ("Einrichten gibt es am Ort eines Mandanten -- oben im Menü den "
                "Mandanten wählen."), 404
    return "Zugriff verweigert: erfordert die Rolle tenant_admin oder server_admin.", 403


def _recipe_job(tid, role, rid):
    """What became of a request this page sent: banner, and the preview or
    the run it produced."""
    if not management_api.JOB_RE.match(rid or ""):
        return None
    meta = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "meta.json"))
    if not management_api._may_see(meta, tid, role):
        return None
    st = management_api.job_status(management_api.SPOOL_DIR, rid)
    if st is None:
        return None
    if st != "done":
        return {"done": False, "failed": False, "preview": None, "run": "",
                "text": "Der Auftrag " + ("läuft" if st == "running" else "wartet")
                        + " auf dem Knoten — diese Seite lädt sich neu."}
    res = management_api.read_json(
        os.path.join(management_api.SPOOL_DIR, "jobs", rid, "result.json")) or {}
    good = bool(res.get("ok"))
    return {"done": True, "failed": not good, "run": str(res.get("run") or ""),
            "preview": res.get("preview") if isinstance(res.get("preview"), dict) else None,
            "text": res.get("message") or ("Erledigt." if good else "Fehlgeschlagen.")}


RECIPE_BANNER = """
{% if job %}
<div class="card"><p class="{{ 'err' if job.failed else 'ok' if job.done else 'muted' }}" style="white-space:pre-wrap">{{ job.text }}</p>
{% if job.run and job.done %}<p><a class="btn" href="/einrichten/lauf/{{ job.run }}">Zum Lauf</a></p>{% endif %}
</div>
{% if not job.done %}<script>setTimeout(function(){location.reload();}, 3000);</script>{% endif %}
{% endif %}
{% if error %}<p class="err">{{ error }}</p>{% endif %}
"""

RECIPE_LIST_BODY = """
<div class="pagehead"><h1>Einrichten</h1></div>
<p class="muted">Kleine Einrichtungen für <strong>{{ label }}</strong>, auch im Nachgang:
erst „Was fehlt noch?“ (die Vorschau, sie ändert nichts), dann „Einrichten“. Nichts, was ein
Mensch angelegt hat, wird überschrieben.</p>
""" + RECIPE_BANNER + """
<div class="card">
<h2>Rezepte</h2>
{% if recipes %}
<table>
  <tr><th>Rezept</th><th>Braucht</th><th></th></tr>
  {% for r in recipes %}
  <tr>
    <td><strong>{{ r.title or r.id }}</strong> <span class="muted">{{ r.version }}</span>
      {% if r.problem %}<br><span class="err">abgelehnt: {{ r.problem }}</span>{% endif %}
      {% if r.description %}<br><span class="muted">{{ r.description[:240] }}{% if r.description|length > 240 %} …{% endif %}</span>{% endif %}
      {% if role == 'server_admin' and r.runnable and not r.released_here %}<br><span class="muted">Für diesen Mandanten nicht freigegeben – nur der Betreiber führt es aus.</span>{% endif %}</td>
    <td>{% for n, nd in (r.needs or {}).items() %}{{ nd.label }}{% if not loop.last %}, {% endif %}{% endfor %}</td>
    <td>{% if r.runnable %}<a class="btn" href="/einrichten/rezept/{{ r.id }}">Was fehlt noch?</a>{% endif %}</td>
  </tr>
  {% endfor %}
</table>
{% else %}<p class="muted">Für diesen Mandanten ist noch kein Rezept freigegeben. Der Betreiber
gibt Rezepte frei; brauchst Du eines, frag ihn.</p>{% endif %}
</div>
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Läufe</h2>
{% if runs %}
<table>
  <tr><th>Rezept</th><th>Zustand</th><th>Gestartet</th><th></th></tr>
  {% for r in runs %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/einrichten/lauf/{{ r.id }}">{{ r.title or r.recipe }}</a>{% if r.version %} <span class="muted">{{ r.version }}</span>{% endif %}</td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.state }}</span></td>
    <td>{{ r.created }}<br><span class="muted">{{ r.by }}</span></td>
    <td><a class="rowaction" href="/einrichten/lauf/{{ r.id }}">Ansehen</a></td>
  </tr>
  {% endfor %}
</table>
{% else %}<p class="muted">Noch kein Lauf in diesem Mandanten.</p>{% endif %}
</div>
<div class="card" id="anfragen" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Anfragen an den Betreiber</h2>
<p class="muted">Ein Rezept, das hier nicht freigegeben ist, ein Schritt, den Du nicht allein
ausführen darfst, oder etwas ganz anderes: frag den Betreiber. Die Plattform schreibt die
Anfrage für Dich {% if inbox %}als Vorgang in seinen Posteingang{% else %}als Nachricht an ihn{% endif %};
seine Antworten stehen hier.</p>
{% if requests %}
<table>
  <tr><th>Anfrage</th><th>Stand</th><th>Gestellt</th></tr>
  {% for q in requests %}
  <tr><td><strong>{{ q.what }}</strong>{% if q.recipe %} <span class="muted">Rezept {{ q.recipe }}</span>{% endif %}
      {% if q.text and q.text != q.what %}<br><span class="muted" style="white-space:pre-wrap">{{ q.text[:400] }}</span>{% endif %}
      {% for x in q.replies %}<br><span class="muted">{{ x.by }}{% if x.status_label %} ({{ x.status_label }}){% endif %}:</span> <span style="white-space:pre-wrap">{{ x.text }}</span>{% endfor %}
      {% if q.note and q.tone == 'err' %}<br><span class="err">{{ q.note }}</span>{% endif %}</td>
    <td><span class="badge {{ '' if q.tone == 'ok' else 'off' if q.tone == 'off' else 'todo' }}">{{ q.state }}</span>{% if q.case %}<br><span class="muted">{{ q.case }}</span>{% endif %}</td>
    <td>{{ q.created }}<br><span class="muted">{{ q.by }}</span></td></tr>
  {% endfor %}
</table>
<form method="post" action="/einrichten/anfragen/stand"><button class="rowaction">Stand holen</button></form>
{% else %}<p class="muted">Noch keine Anfrage.</p>{% endif %}
<h3>Beim Betreiber anfragen</h3>
<form method="post" action="/einrichten/anfrage">
  <p><label for="q-recipe"><strong>Rezept</strong> (wenn es um eines geht)</label><br>
  <select id="q-recipe" name="recipe"><option value="">– keines, nur Text –</option>
    {% for r in requestable %}<option value="{{ r.id }}">{{ r.title }} ({{ r.id }})</option>{% endfor %}
  </select></p>
  <p><label for="q-text"><strong>Was wird gebraucht?</strong></label><br>
  <textarea id="q-text" name="text" rows="4" maxlength="2000" style="width:100%" placeholder="z. B. Wir brauchen SAP SSO für unser System A4H."></textarea></p>
  <button class="btn">Beim Betreiber anfragen</button>
  <span class="muted">Kein Passwort und kein Schlüssel hier hinein – der Betreiber fragt nach, wenn er etwas braucht.</span>
</form>
</div>
"""

RECIPE_FORM_BODY = """
<a class="back" href="/einrichten">← Zurück zu Einrichten</a>
<div class="pagehead"><h1>{{ recipe.title or recipe.id }}</h1></div>
<p class="muted">Rezept <code>{{ recipe.id }}</code> {{ recipe.version }} im Mandanten
<strong>{{ label }}</strong>.{% if recipe.description %} {{ recipe.description }}{% endif %}</p>
""" + RECIPE_BANNER + """
<div class="card">
<h2>Werte</h2>
<form method="post" action="/einrichten/rezept/{{ recipe.id }}/vorschau">
{% for f in fields %}
  <p><label for="f-{{ f.name }}"><strong>{{ f.label }}</strong></label><br>
  {% if f.kind == 'need' %}
    <input id="f-{{ f.name }}" name="{{ f.name }}" value="{{ f.value }}" placeholder="leer = die einzige Instanz der App {{ f.app }}">
    <span class="muted">App {{ f.app }}{% if f.install %}; fehlt sie, wird sie installiert{% endif %}</span>
  {% elif f.kind == 'setup_item' and f.entries %}
    <select id="f-{{ f.name }}" name="{{ f.name }}">
      {% if not f.value %}<option value="">– bitte wählen –</option>{% endif %}
      {% for i in f.entries %}<option value="{{ i.id }}" {% if i.id == f.value %}selected{% endif %}>{{ i.id }}{% if i.title and i.title != i.id %} – {{ i.title }}{% endif %}{% if i.light %} ({{ i.light }}){% endif %}</option>{% endfor %}
    </select> <span class="muted">aus {{ f.source }}</span>
  {% elif f.kind == 'light' %}
    <select id="f-{{ f.name }}" name="{{ f.name }}">
      <option value="" {% if not f.value %}selected{% endif %}>– wie das Modell –</option>
      {% for o in f.options %}<option value="{{ o.value }}" {% if o.selected %}selected{% endif %}>{{ o.text }}</option>{% endfor %}
    </select>
  {% elif f.kind == 'bool' %}
    <input type="checkbox" id="f-{{ f.name }}" name="{{ f.name }}" value="1" {% if f.checked %}checked{% endif %}>
  {% elif f.kind == 'prose' %}
    <textarea id="f-{{ f.name }}" name="{{ f.name }}" rows="6" maxlength="{{ f.max }}" style="width:100%">{{ f.value }}</textarea>
  {% else %}
    <input id="f-{{ f.name }}" name="{{ f.name }}" value="{{ f.value }}">
    {% if f.kind == 'setup_item' %}<span class="muted">{{ f.note or 'Die Liste kommt mit der Vorschau.' }}</span>{% endif %}
  {% endif %}</p>
{% endfor %}
<button class="btn">Was fehlt noch?</button>
<span class="muted">Die Vorschau fragt die Apps und ändert nichts.</span>
</form>
</div>
{% if preview %}
<div class="card {{ 'warn' if state in ('choose', 'blocked') else '' }}">
<h2>Vorschau</h2>
{% if preview.problems %}<ul>{% for p in preview.problems %}<li class="err">{{ p }}</li>{% endfor %}</ul>{% endif %}
{% if rows %}
<table>
  <tr><th>Schritt</th><th>Was</th><th>Ergebnis</th><th>Hinweis</th></tr>
  {% for r in rows %}
  <tr><td>{{ r.id }}</td><td>{{ r.type }}</td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.verdict }}</span></td>
    <td>{{ r.note }}</td></tr>
  {% endfor %}
</table>
{% endif %}
{% if state == 'complete' %}<p class="ok">Alles ist vorhanden; ein Lauf hätte nichts zu tun.</p>
{% elif state == 'blocked' %}<p class="err">Ein Lauf hielte hier an, bevor er etwas tut. Den Konflikt in der App klären oder den Betreiber fragen.</p>
<form method="post" action="/einrichten/anfrage">
  <input type="hidden" name="recipe" value="{{ recipe.id }}">
  {% for k, v in (preview.params or {}).items() %}<input type="hidden" name="v_{{ k }}" value="{{ v }}">{% endfor %}
  <p><label for="q-text">Was soll der Betreiber wissen?</label><br>
  <textarea id="q-text" name="text" rows="3" maxlength="2000" style="width:100%"></textarea></p>
  <button class="btn">Beim Betreiber anfragen</button>
  <span class="muted">Die Anfrage nimmt diese Vorschau mit, nichts sonst.</span>
</form>
{% elif state == 'ready' %}
<form method="post" action="/einrichten/rezept/{{ recipe.id }}/lauf">
  {% for k, v in run_values.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
  <button class="btn">Einrichten</button>
  <span class="muted">Mit genau diesen Werten; der Knoten prüft vorher noch einmal.</span>
</form>{% endif %}
</div>
{% endif %}
"""

RECIPE_RUN_BODY = """
<a class="back" href="/einrichten">← Zurück zu Einrichten</a>
<div class="pagehead"><h1>{{ b.title or b.recipe }}</h1></div>
<p class="muted">Lauf <code>{{ b.id }}</code> · {{ b.version }} · gestartet {{ b.created }} von {{ b.by }} ·
<span class="badge {{ '' if b.tone == 'ok' else 'off' if b.tone == 'off' else 'todo' }}">{{ b.state }}</span> · {{ b.progress }}</p>
""" + RECIPE_BANNER + """
{% if b.waiting %}
<div class="card warn">
  <h2>Hier ist ein Mensch gefragt</h2>
  <p style="white-space:pre-line">{{ b.waiting.text }}</p>
  {% if b.waiting.offer %}<p>
  {% if 'ca' in b.waiting.offer %}<form method="post" action="/destinationen/ca" style="display:inline">
    <button class="btn secondary">Zertifizierungsstelle des Mandanten herunterladen (.crt)</button></form>{% endif %}
  {% if 'sample' in b.waiting.offer %}<form method="post" action="/destinationen/sample" style="display:inline;margin-left:.6rem">
    <input type="hidden" name="sample" value="MUSTER">
    <button class="btn secondary">Musterzertifikat für CERTRULE herunterladen (.crt)</button></form>{% endif %}
  </p>{% endif %}
  <form method="post" action="/einrichten/lauf/{{ b.id }}/continue" style="display:inline">
    <button class="btn">Weiter prüfen</button></form>
  {% if b.waiting.confirmable and b.waiting.compare %}
  <form method="post" action="/einrichten/lauf/{{ b.id }}/confirm">
    <input type="hidden" name="step" value="{{ b.waiting.id }}">
    <p>Fingerabdruck (SHA-256), den das Ziel jetzt zeigt:<br><code style="word-break:break-all">{{ b.waiting.shown }}</code></p>
    <p class="muted">Wo steht der Fingerabdruck des SAP-Systems? In STRUST links „SSL Server Standard“
    öffnen, oben unter „Eigenes Zertifikat“ doppelklicken; zeigt STRUST kein SHA-256, die Adresse im
    Browser öffnen, aufs Schloss und „Zertifikat“ klicken. Er muss Zeichen für Zeichen gleich sein.
    Gepinnt heißt: die Plattform spricht danach nur mit genau diesem Server.</p>
    <label><input type="checkbox" name="compared" value="1"> Ich habe ihn verglichen; er stimmt überein</label>
    <button class="btn">Stimmt überein – pinnen</button></form>
  {% elif b.waiting.confirmable %}
  <form method="post" action="/einrichten/lauf/{{ b.id }}/confirm" style="display:inline">
    <input type="hidden" name="step" value="{{ b.waiting.id }}">
    <button class="btn">Bestätigt</button></form>
  {% endif %}
</div>
{% elif b.failed %}
<div class="card warn"><h2>Stehengeblieben</h2>
  <p><strong>{{ b.failed.type }}</strong> ({{ b.failed.id }}): {{ b.failed.note }}</p>
  <form method="post" action="/einrichten/lauf/{{ b.id }}/continue"><button class="btn">Erneut versuchen</button></form>
</div>
{% endif %}
<div class="card">
<h2>Schritte</h2>
<table>
  <tr><th>Schritt</th><th>Was</th><th>Zustand</th><th>Hinweis</th></tr>
  {% for s in b.steps %}
  <tr><td>{{ s.id }}</td><td>{{ s.type }}</td><td>{{ s.state }}</td><td style="white-space:pre-line">{{ s.note }}</td></tr>
  {% endfor %}
</table>
</div>
{% if b.rollbackable %}
<div class="card">
<h2>Rückgängig</h2>
<p class="muted">Nimmt zurück, was <strong>dieser</strong> Lauf angelegt hat, in umgekehrter
Reihenfolge. Was ein Mensch seitdem geändert hat, bleibt; Instanzen werden nie gelöscht.</p>
<form method="post" action="/einrichten/lauf/{{ b.id }}/rollback">
  <label><input type="checkbox" name="confirm" value="1"> Ja, diesen Lauf zurücknehmen</label>
  <button class="btn">Rückgängig</button>
</form>
</div>
{% endif %}
"""


@app.get("/einrichten")
def recipe_page():
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    tid, label, role = sc
    rv = _recipe_view()
    return page(RECIPE_LIST_BODY, "Einrichten", "setup", label=label, role=role,
                recipes=recipe_view.recipes_for(rv, label, role),
                runs=recipe_view.runs_for(rv, label),
                requests=recipe_view.requests_for(rv, label),
                requestable=recipe_view.requestable(rv), inbox=rv.get("inbox") or "",
                job=_recipe_job(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


def _recipe_form(sc, rid, status=200, error=None):
    tid, label, role = sc
    recipe = recipe_view.find_recipe(_recipe_view(), rid, label, role)
    if recipe is None:
        return redirect("/einrichten?err=" + quote(
            "Dieses Rezept gibt es hier nicht (oder es ist nicht freigegeben)."))
    job = _recipe_job(tid, role, request.args.get("job", ""))
    preview = (job or {}).get("preview")
    if preview and (preview.get("recipe") != rid or preview.get("tenant") != label):
        preview = None
    run_values = {}
    if preview and recipe_view.preview_state(preview) == "ready":
        run_values = dict(preview.get("params") or {})
        run_values.update({n: c.get("name", "") for n, c in (preview.get("needs") or {}).items()
                           if not c.get("install")})
    return page(RECIPE_FORM_BODY, recipe.get("title") or rid, "setup", status=status,
                recipe=recipe, label=label,
                fields=recipe_view.fields(recipe, preview, prefill=request.args),
                job=job if not preview else dict(job, text=job["text"]), preview=preview,
                rows=recipe_view.preview_rows(preview),
                state=recipe_view.preview_state(preview), run_values=run_values,
                error=error or request.args.get("err"))


@app.get("/einrichten/rezept/<rid>")
def recipe_form_page(rid):
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    return _recipe_form(sc, rid)


@app.post("/einrichten/rezept/<rid>/<verb>")
def recipe_start_page(rid, verb):
    """The preview ("Was fehlt noch?") and the run ("Einrichten") -- both a
    request to the host, which takes the preview again before a run."""
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    recipe = recipe_view.find_recipe(_recipe_view(), rid, label, role)
    if recipe is None or verb not in ("vorschau", "lauf"):
        return redirect("/einrichten?err=" + quote(
            "Dieses Rezept gibt es hier nicht (oder es ist nicht freigegeben)."))
    params = recipe_view.start_params(recipe, request.form)
    op = "preview" if verb == "vorschau" else "run"
    jid = management_api.enqueue(tid, role, op, {"recipe": rid, "tenant": label,
                                                 "params": params},
                                 action="tenant-recipe")
    if op == "preview":
        return redirect(f"/einrichten/rezept/{rid}?job={jid}")
    return redirect(f"/einrichten?job={jid}")


@app.post("/einrichten/anfrage")
def recipe_request_page():
    """"Beim Betreiber anfragen" (RFC-0109 section 13) -- a request the host
    writes as a case (or a message); the tenant is the actor's own."""
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    got, why = recipe_view.request_form(request.form, _recipe_view())
    if got is None:
        return redirect("/einrichten?err=" + quote(why + " Nichts wurde gesendet.") + "#anfragen")
    rid, values, text = got
    jid = management_api.enqueue(tid, role, "request",
                                 {"recipe": rid, "tenant": label, "params": values,
                                  "text": text}, action="tenant-recipe")
    return redirect(f"/einrichten?job={jid}#anfragen")


@app.post("/einrichten/anfragen/stand")
def recipe_requests_read_page():
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    jid = management_api.enqueue(tid, role, "requests", {"tenant": label},
                                 action="tenant-recipe")
    return redirect(f"/einrichten?job={jid}#anfragen")


@app.get("/einrichten/lauf/<run_id>")
def recipe_run_page(run_id):
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    tid, label, role = sc
    st = recipe_view.find_run(_recipe_view(), run_id, label)
    if st is None:
        return redirect("/einrichten?err=" + quote("Diesen Lauf gibt es in diesem Mandanten nicht."))
    return page(RECIPE_RUN_BODY, st.get("title") or "Lauf", "setup",
                b=recipe_view.run_detail(st),
                job=_recipe_job(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/einrichten/lauf/<run_id>/<verb>")
def recipe_run_act_page(run_id, verb):
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    st = recipe_view.find_run(_recipe_view(), run_id, label)
    if st is None or verb not in ("continue", "confirm", "rollback"):
        return redirect("/einrichten")
    args = {"run": run_id, "tenant": label}
    if verb == "confirm":
        waiting = recipe_view.run_detail(st)["waiting"]
        step = request.form.get("step", "")
        if not waiting or waiting["id"] != step or not waiting["confirmable"]:
            return redirect(f"/einrichten/lauf/{run_id}?err=" + quote(
                "Dieser Schritt wartet nicht auf eine Bestätigung."))
        args["step"] = step
        if waiting.get("compare"):
            # the fingerprint the node offered, never one typed here; the
            # host checks it again against what the target shows NOW
            if request.form.get("compared") != "1":
                return redirect(f"/einrichten/lauf/{run_id}?err=" + quote(
                    "Bitte erst vergleichen und den Haken setzen; nichts wurde gepinnt."))
            args["value"] = waiting["fingerprint"]
    if verb == "rollback" and request.form.get("confirm") != "1":
        return redirect(f"/einrichten/lauf/{run_id}?err=" + quote(
            "Bitte bestätigen; nichts wurde zurückgenommen."))
    jid = management_api.enqueue(tid, role, verb, args, action="tenant-recipe")
    return redirect(f"/einrichten/lauf/{run_id}?job={jid}")


# ---------------------------------------------------------------------------
# RFC-0117 stage 1: the page "Assistenten" -- a wizard over recipes that
# offer an assistant (templates). Same scope, same jobs (`tenant-recipe`),
# same preview and run as Einrichten; the host judges everything again.

ASSISTANT_FIELD = """
{% macro widget(f) %}
  <p><label for="f-{{ f.name }}"><strong>{{ f.label }}</strong></label><br>
  {% if f.kind == 'setup_item' and f.entries %}
    <select id="f-{{ f.name }}" name="{{ f.name }}">
      {% if not f.value %}<option value="">– bitte wählen –</option>{% endif %}
      {% for i in f.entries %}<option value="{{ i.id }}" {% if i.id == f.value %}selected{% endif %}>{{ i.id }}{% if i.title and i.title != i.id %} – {{ i.title }}{% endif %}{% if i.light %} ({{ i.light }}){% endif %}</option>{% endfor %}
    </select> <span class="muted">aus {{ f.source }}</span>
  {% elif f.kind == 'light' and f.options %}
    <select id="f-{{ f.name }}" name="{{ f.name }}">
      {% if not f.value %}<option value="">– bitte wählen –</option>{% endif %}
      {% for o in f.options %}<option value="{{ o.value }}" {% if o.selected %}selected{% endif %}>{{ o.text }}</option>{% endfor %}
    </select>
    {% if f.proposal == 'app' %}<br><span class="muted">{% if f.current and f.current != 'red' %}Steht im MCP-Gateway schon auf {{ f.current_text }} – das gilt.{% else %}Die Quelle steht im MCP-Gateway auf Rot. Welche Ampel sie bekommt, entscheidest Du{% if f.suggested_text %}; die App schlägt {{ f.suggested_text }} vor{% endif %}.{% endif %}</span>{% endif %}
  {% elif f.kind == 'prose' %}
    <textarea id="f-{{ f.name }}" name="{{ f.name }}" rows="{{ 10 if f.max > 1000 else 3 }}" maxlength="{{ f.max }}" style="width:100%">{{ f.value }}</textarea>
    {% if f.default and f.value != f.default %}<button type="button" class="rowaction" onclick="document.getElementById('f-{{ f.name }}').value=this.dataset.text" data-text="{{ f.default }}">Zurück zur Vorlage</button>{% endif %}
  {% elif f.kind == 'bool' %}
    <input type="checkbox" id="f-{{ f.name }}" name="{{ f.name }}" value="1" {% if f.checked %}checked{% endif %}>
  {% else %}
    <input id="f-{{ f.name }}" name="{{ f.name }}" value="{{ f.value }}" style="min-width:18rem">
    {% if f.kind == 'setup_item' %}<span class="muted">{{ f.note or 'Die Liste kommt mit der Vorschau.' }}</span>{% endif %}
  {% endif %}</p>
{% endmacro %}
"""

ASSISTANT_LIST_BODY = """
<div class="pagehead"><h1>Assistenten</h1></div>
<p class="muted">Neue Assistenten für alle in <strong>{{ label }}</strong>, aus einer Vorlage:
Vorlage wählen → sehen, was fehlt → Name, Begrüßung, Anweisungen und Modell anpassen →
Vorschau → anlegen. Die Vorlage bringt mit, was der Assistent braucht (Sicht, Zugang des Chats,
Freigabe des Modells); nichts, was ein Mensch angelegt hat, wird überschrieben. Bestehende
Assistenten pflegst Du im Chat oder im MCP-Gateway.</p>
""" + RECIPE_BANNER + """
<div class="card">
<h2>Vorlage wählen</h2>
{% if cards %}
<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(16rem,1fr));gap:1rem">
{% for c in cards %}
  <div class="card" style="margin:0">
    <h3 style="margin-top:0">{{ c.title }}</h3>
    {% if c.app %}<p class="muted" style="margin-top:-.5rem">von der App {{ c.app }}{% if c.app_instance %} ({{ c.app_instance }}){% endif %}</p>{% endif %}
    <p>{{ c.summary }}</p>
    <p class="muted">Ampel der Werkzeuge: <span class="badge {{ '' if c.light == 'green' else 'todo' if c.light == 'yellow' else 'off' }}">{{ c.light_text or '–' }}</span>
      {% if c.installs %}· installiert: {{ c.installs|join(', ') }}{% endif %}
      · Vorlage <code>{{ c.id }}</code> {{ c.version }}</p>
    {% if c.usable %}<a class="btn" href="/assistenten/neu/{{ c.id }}">Weiter</a>
    {% elif c.blocked %}<p class="muted"><span class="badge off">vom Betreiber gesperrt</span></p>
    {% else %}
    <p class="muted">Braucht die Freigabe des Betreibers{% if c.light == 'red' %} (Suchwörter oder Inhalte verlassen den Mandanten){% endif %}.</p>
    <form method="post" action="/einrichten/anfrage">
      <input type="hidden" name="recipe" value="{{ c.id }}">
      <input type="hidden" name="text" value="Bitte die Vorlage „{{ c.title }}“ für unseren Mandanten freigeben.">
      <button class="btn">Freigabe anfragen</button>
    </form>{% endif %}
  </div>
{% endfor %}
</div>
{% else %}<p class="muted">Auf diesem Knoten gibt es keine Vorlage für Assistenten.</p>{% endif %}
</div>
<div class="card">
<h2>Aus Datei</h2>
<p class="muted">Eine exportierte Datei (aus dem Chat oder dem MCP-Gateway): Nennt sie ihre Vorlage, öffnet
sich diese Vorlage mit Name, Kennung, Begrüßung, Anweisungen und Modell aus der Datei – Sicht, Zugang des
Chats und Freigabe des Modells kommen dann mit. Hier wird nichts gespeichert, bevor Du anlegst.</p>
<form method="post" action="/assistenten/aus-datei" enctype="multipart/form-data">
  <input type="file" name="datei" accept="application/json,.json">
  <button class="btn">Datei lesen</button>
</form>
<p class="muted">Assistenten, die noch in einem Chat liegen (aus der Zeit vor dem MCP-Gateway), übernimmst Du
im Chat unter „Assistenten“ mit „Ins MCP-Gateway übernehmen“.</p>
</div>
{% if runs %}
<div class="card" style="overflow-x:auto;padding:.4rem 1.4rem">
<h2>Angelegt aus Vorlagen</h2>
<table>
  <tr><th>Vorlage</th><th>Zustand</th><th>Gestartet</th><th></th></tr>
  {% for r in runs %}
  <tr class="rowlink">
    <td><a class="rowaction" href="/einrichten/lauf/{{ r.id }}">{{ r.title or r.recipe }}</a>{% if r.version %} <span class="muted">{{ r.version }}</span>{% endif %}
      {% if r.app %}<br><span class="muted">von der App {{ r.app }}</span>{% endif %}</td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.state }}</span>
      {% if r.mark %}<br><span class="badge {{ 'todo' if r.mark_tone == 'err' else 'off' }}">{{ r.mark }}</span>{% endif %}</td>
    <td>{{ r.created }}<br><span class="muted">{{ r.by }}</span></td>
    <td><a class="rowaction" href="/einrichten/lauf/{{ r.id }}">Ansehen</a></td>
  </tr>
  {% endfor %}
</table>
</div>
{% endif %}
"""

ASSISTANT_WIZARD_BODY = ASSISTANT_FIELD + """
<a class="back" href="/assistenten">← Andere Vorlage</a>
<div class="pagehead"><h1>Neuer Assistent: {{ card.title }}</h1></div>
<p class="muted">{{ card.summary }} Vorlage <code>{{ recipe.id }}</code> {{ recipe.version }} im
Mandanten <strong>{{ label }}</strong>.</p>
""" + RECIPE_BANNER + """
<form method="post" action="/assistenten/neu/{{ recipe.id }}/vorschau">
<div class="card">
<h2>Was gebraucht wird</h2>
{% if recipe.description %}<p class="muted">{{ recipe.description }}</p>{% endif %}
<table>
  <tr><th>App</th><th>Instanz</th><th></th></tr>
  {% for f in needs %}
  <tr><td>{{ f.label }}</td>
    <td><input name="{{ f.name }}" value="{{ f.value }}" placeholder="leer = die einzige im Mandanten"></td>
    <td class="muted">{% if f.install %}fehlt sie, wird sie installiert{% else %}muss es im Mandanten geben{% endif %}</td></tr>
  {% endfor %}
</table>
{% for f in asked if not f.write_tool %}{{ widget(f) }}{% endfor %}
{% set wtools = asked|selectattr('write_tool')|list %}
{% if wtools %}
<div class="card warn">
<h3>Darf schreiben</h3>
<p class="muted">Diese Werkzeuge ändern Daten in der App. Hake nur an, was der Assistent
können soll – jedes einzeln, vorab ist keines gesetzt. Im Chat bestätigt die Person jeden
schreibenden Aufruf, bevor er ausgeführt wird.</p>
{% for f in wtools %}<p><label><input type="checkbox" id="f-{{ f.name }}" name="{{ f.name }}" value="1" {% if f.checked %}checked{% endif %}>
<strong>{{ f.label }}</strong> <code>{{ f.write_tool }}</code></label></p>{% endfor %}
</div>
{% endif %}
</div>
<div class="card">
<h2>Anpassen</h2>
{% for f in shaped %}{{ widget(f) }}{% endfor %}
<p class="muted">Sicht, Werkzeuge und Ampel bringt die Vorlage mit; Rechte hat ein Assistent nie.</p>
</div>
<p><button class="btn">Vorschau</button> <span class="muted">Fragt die Apps und ändert nichts.</span></p>
</form>
{% if preview %}
<div class="card {{ 'warn' if state in ('choose', 'blocked') else '' }}">
<h2>Vorschau</h2>
{% if preview.problems %}<ul>{% for p in preview.problems %}<li class="err">{{ p }}</li>{% endfor %}</ul>{% endif %}
{% if rows %}
<table>
  <tr><th>Schritt</th><th>Was</th><th>Ergebnis</th><th>Hinweis</th></tr>
  {% for r in rows %}
  <tr><td>{{ r.id }}</td><td>{{ r.type }}</td>
    <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.verdict }}</span></td>
    <td>{{ r.note }}</td></tr>
  {% endfor %}
</table>
{% endif %}
{% if state == 'complete' %}<p class="ok">Diesen Assistenten gibt es schon genau so; anlegen hätte nichts zu tun.</p>
{% elif state == 'blocked' %}<p class="err">So ginge es nicht. Steht beim Assistenten ein Konflikt, gibt es die
Kennung schon anders – eine andere Kennung wählen. Sonst den Konflikt in der App klären oder den Betreiber fragen.</p>
{% elif state == 'ready' %}
<form method="post" action="/assistenten/neu/{{ recipe.id }}/anlegen">
  {% for k, v in run_values.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
  <button class="btn">Anlegen</button>
  <span class="muted">Mit genau diesen Werten; der Knoten prüft vorher noch einmal. Rückgängig geht auf der Seite des Laufs.</span>
</form>{% endif %}
</div>
{% endif %}
"""


@app.get("/assistenten")
def assistant_templates_page():
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    tid, label, role = sc
    rv = _recipe_view()
    return page(ASSISTANT_LIST_BODY, "Assistenten", "assistants", label=label, role=role,
                cards=recipe_view.templates_for(rv, label, role),
                runs=recipe_view.template_runs(rv, label),
                job=_recipe_job(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


ASSISTANT_IMPORT_BODY = """
<a class="back" href="/assistenten">← Assistenten</a>
<div class="pagehead"><h1>Aus Datei</h1></div>
""" + RECIPE_BANNER + """
<div class="card">
<h2>Was aus der Datei wird</h2>
{% if problem %}<p class="err">{{ problem }}</p>{% endif %}
{% if rows %}
<table>
  <tr><th>Assistent</th><th>Weg</th><th></th></tr>
  {% for r in rows %}
  <tr><td><strong>{{ r.title }}</strong><br><span class="muted">{{ r.id }}{% if r.view %} · Sicht {{ r.view }}{% endif %}</span></td>
    {% if r.rid %}
    <td>Vorlage <strong>{{ r.template }}</strong>, vorausgefüllt</td>
    <td><form method="post" action="/assistenten/neu/{{ r.rid }}">
      {% for k, v in r.prefill.items() %}<textarea name="{{ k }}" hidden>{{ v }}</textarea>{% endfor %}
      <button class="btn">Vorlage öffnen</button></form></td>
    {% else %}
    <td colspan="2" class="muted">{{ r.sentence }}</td>
    {% endif %}
  </tr>
  {% endfor %}
</table>
{% endif %}
</div>
"""

IMPORT_FILE_MAX = 512 * 1024


@app.post("/assistenten/aus-datei")
def assistant_import_page():
    """RFC-0117 §4 (Stufe 2): eine Austauschdatei lesen und je Assistent zeigen, was
    daraus wird -- mit `from` die Vorlage vorausgefüllt. Gespeichert wird nichts."""
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    up = request.files.get("datei")
    raw = up.read(IMPORT_FILE_MAX + 1) if up else b""
    rows, problem = [], ""
    if not raw:
        problem = "Keine Datei gewählt."
    elif len(raw) > IMPORT_FILE_MAX:
        problem = "Die Datei ist größer als 512 KB."
    else:
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            doc, problem = None, "Die Datei ist kein JSON in UTF-8."
        if not problem:
            rows, problem = recipe_view.import_plan(_recipe_view(), doc, label, role)
    return page(ASSISTANT_IMPORT_BODY, "Aus Datei", "assistants", label=label, role=role,
                rows=rows, problem=problem, job=None, error=None)


@app.route("/assistenten/neu/<rid>", methods=["GET", "POST"])
def assistant_wizard_page(rid):
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if request.method == "POST" and not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    recipe = recipe_view.find_template(_recipe_view(), rid, label, role)
    if recipe is None:
        return redirect("/assistenten?err=" + quote(
            "Diese Vorlage gibt es hier nicht (oder sie ist nicht freigegeben)."))
    job = _recipe_job(tid, role, request.args.get("job", ""))
    preview = (job or {}).get("preview")
    if preview and (preview.get("recipe") != rid or preview.get("tenant") != label):
        preview = None
    run_values = {}
    if preview and recipe_view.preview_state(preview) == "ready":
        run_values = dict(preview.get("params") or {})
        run_values.update({n: c.get("name", "") for n, c in (preview.get("needs") or {}).items()
                           if not c.get("install")})
    # RFC-0117 Stufe 2: aus „Aus Datei“ kommen die Werte als Formular (lange Anweisungen
    # gehören in keine Adresse), sonst wie bisher die Instanz von ihrer Seite (?<bedarf>=)
    prefill = request.form if request.method == "POST" else request.args
    needs, asked, shaped = recipe_view.wizard_parts(recipe, preview, prefill=prefill)
    return page(ASSISTANT_WIZARD_BODY, "Neuer Assistent", "assistants", recipe=recipe,
                card=recipe.get("card") or {"title": recipe.get("title") or rid, "summary": ""},
                label=label, needs=needs, asked=asked, shaped=shaped, job=job, preview=preview,
                rows=recipe_view.preview_rows(preview),
                state=recipe_view.preview_state(preview), run_values=run_values,
                error=request.args.get("err"))


@app.post("/assistenten/neu/<rid>/<verb>")
def assistant_wizard_act(rid, verb):
    sc = _recipe_scope()
    if sc is None:
        return _recipe_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = sc
    recipe = recipe_view.find_template(_recipe_view(), rid, label, role)
    if recipe is None or verb not in ("vorschau", "anlegen"):
        return redirect("/assistenten?err=" + quote(
            "Diese Vorlage gibt es hier nicht (oder sie ist nicht freigegeben)."))
    params = recipe_view.start_params(recipe, request.form)
    op = "preview" if verb == "vorschau" else "run"
    jid = management_api.enqueue(tid, role, op, {"recipe": rid, "tenant": label,
                                                 "params": params},
                                 action="tenant-recipe")
    if op == "preview":
        return redirect(f"/assistenten/neu/{rid}?job={jid}")
    return redirect(f"/assistenten?job={jid}")


# ---------------------------------------------------------------------------
# Invitations and requests (RFC-0055 stage 4, oaap.core.portal 2.10).
#
# Two sides. The operator creates an INVITATION (a link, once usable, with an
# expiry, tied to one profile) and later decides on REQUESTS; both are
# buttons that queue what the host judges again (`tenant-request`). The
# prospect has ONE public page, `/anfrage?t=<link>`: the link is the only
# proof, nothing is built from it, and what it produces is a request that a
# signed-in server_admin approves. The portal writes only into the spool.

REQUEST_VIEW_FILE = "/apps-registry/request-view.json"
PUBLIC_SUBMIT_BODY_MAX = 8192
PUBLIC_SUBMIT_WINDOW = 60.0      # seconds
PUBLIC_SUBMIT_MAX = 10           # accepted submissions per window, per worker process
# The link is a QUERY value on purpose: the gateway's access log strips the
# query of every request (see `_log_filter`) and would keep a path. The
# portal runs several worker processes, so the brake and the "already sent"
# memory are per process; the host spends a link with its first request, so
# neither is what keeps a link single-use.
PUBLIC_LINK_MEMORY = 900.0       # a link that was just sent is not sent twice
_public_sent = {}                # sha256(link) -> time of the last queueing
_public_log = []                 # times of the last queued submissions


def _request_view():
    try:
        with open(REQUEST_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _link_base():
    """Scheme and host of the page the operator is on -- the link is for
    the same address."""
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    return f"{'https' if scheme == 'https' else 'http'}://{request.host}"


PUBLIC_REQUEST_PAGE = STYLE + """
<!doctype html><html lang="de"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow">
<link rel="icon" href=\"""" + FAVICON + """\">
<title>Mandant beantragen | OAAP</title>
<body style="display:grid;place-items:center;min-height:100vh">
<main style="width:min(30rem,94vw);margin:0">
  <div class="card">
  <h1>Mandant beantragen</h1>
  {% if state == 'dead' %}
    <p class="err">Dieser Link gilt nicht (mehr).</p>
    <p class="muted">Bitte wenden Sie sich an die Person, die Ihnen den Link gegeben hat.</p>
  {% elif state == 'sent' %}
    <p class="ok">Ihre Angaben sind abgeschickt.</p>
    <p>Ein Mensch prüft sie und meldet sich unter der angegebenen Adresse. Der Link ist damit
    verbraucht. Eine automatische Bestätigung per E-Mail gibt es nicht.</p>
  {% else %}
    <p class="muted">Sie wurden eingeladen, einen eigenen Bereich (Mandanten) auf dieser Plattform
    zu beantragen. Nichts wird sofort eingerichtet: ein Mensch prüft Ihren Antrag zuerst.</p>
    {% if error %}<p class="err">{{ error }}</p>{% endif %}
    <form method="post" action="/anfrage?t={{ token }}" autocomplete="off">
      {% for f in fields %}
      <p>
      {% if f.kind == 'color' %}
        <label>{{ f.label }}
          <input type="color" name="{{ f.name }}" value="{{ values.get(f.name) or f.default or '#2563eb' }}"></label>
        <label class="seatopt"><input type="checkbox" name="{{ f.name }}__none" value="1"
          {% if values.get(f.name ~ '__none') or (not values.get(f.name) and not f.default and not f.required) %}checked{% endif %}>
          keine Farbe</label>
      {% elif f.kind == 'bool' %}
        <label class="seatopt"><input type="checkbox" name="{{ f.name }}" value="1"
          {% if (values and values.get(f.name)) or (not values and f.default) %}checked{% endif %}>
          {{ f.label }}</label>
      {% elif f.kind == 'apps' %}
        <fieldset class="appchoice"><legend>{{ f.label }}</legend>
        {% for a in offers.get(f.name, []) %}
          <label class="seatopt"><input type="checkbox" name="{{ f.name }}" value="{{ a.id }}" {% if a.checked %}checked{% endif %}>
            {{ a.id }}</label>
        {% endfor %}
        </fieldset>
      {% else %}
        <label>{{ f.label }}{% if f.required %} <span class="muted">(Pflicht)</span>{% endif %}
          <input type="text" name="{{ f.name }}" value="{{ values.get(f.name, '') }}"
            {% if f.required %}required{% endif %}
            {% if f.kind == 'label' %}maxlength="31" pattern="[a-z0-9][a-z0-9-]*"{% else %}maxlength="{{ f.max or 120 }}"{% endif %}></label>
        {% if f.kind == 'label' %}<span class="muted">Kleinbuchstaben, Ziffern und „-“. Das Kürzel wird Teil der
          Internetadressen Ihres Bereichs und ist damit <strong>öffentlich</strong>; wählen Sie eines,
          das nichts Vertrauliches verrät.</span>{% endif %}
      {% endif %}
      </p>
      {% endfor %}
      <p><label>E-Mail-Adresse, unter der wir Sie erreichen <span class="muted">(Pflicht)</span>
        <input type="email" name="contact" value="{{ values.get('contact', '') }}" required maxlength="160"></label>
      <span class="muted">Nur dafür gespeichert, Ihnen zu antworten; sie wird {{ keep }} Tage nach der
      Entscheidung gelöscht.</span></p>
      <button class="btn">Antrag abschicken</button>
    </form>
  {% endif %}
  </div>
</main></body></html>
"""


def _public_gone():
    """The one answer for a link that does not apply: dead, unknown, used,
    revoked and expired are not told apart to a stranger."""
    resp = make_response(render_template_string(
        PUBLIC_REQUEST_PAGE, state="dead", token="", fields=[], values={},
        keep=30, offers={}, error=None), 404)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _public_form(token, prof, values=None, error=None, status=200):
    resp = make_response(render_template_string(
        PUBLIC_REQUEST_PAGE, state="form", token=token,
        fields=build_view.public_fields(prof), values=values or {}, keep=30,
        offers=_app_offers(build_view.public_fields(prof), catalogue=False),
        error=error), status)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _public_ready(token):
    """(profile, None) when this link is live at this address, else (None,
    the answer)."""
    if host_tenant_scope(request.host)[0]:
        return None, _public_gone()          # not at a tenant's place
    pid = build_view.token_profile(_request_view(), token)
    prof = build_view.find_profile(_build_view(), pid) if pid else None
    if prof is None:
        return None, _public_gone()
    return prof, None


@app.get("/anfrage")
def public_request_page():
    token = request.args.get("t", "")
    prof, gone = _public_ready(token)
    return gone if gone else _public_form(token, prof)


@app.post("/anfrage")
def public_request_submit():
    token = request.args.get("t", "")
    prof, gone = _public_ready(token)
    if gone:
        return gone
    if (request.content_length or 0) > PUBLIC_SUBMIT_BODY_MAX:
        return "Anfrage zu groß.", 413
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    params, contact, errors = build_view.public_params(prof, request.form)
    if errors:
        return _public_form(token, prof, dict(request.form), " ".join(errors), 400)
    now = _time.monotonic()
    _public_log[:] = [t for t in _public_log if now - t < PUBLIC_SUBMIT_WINDOW]
    h = hashlib.sha256(token.encode("utf-8")).hexdigest()
    for k in [k for k, t in _public_sent.items() if now - t > PUBLIC_LINK_MEMORY]:
        del _public_sent[k]
    if len(_public_log) >= PUBLIC_SUBMIT_MAX:
        return _public_form(token, prof, dict(request.form),
                            "Gerade sind zu viele Anträge unterwegs. Bitte in einer "
                            "Minute noch einmal versuchen.", 429)
    if h not in _public_sent:
        # once per link and quarter hour: a second press changes nothing on
        # the host either (the link is spent by the first request)
        _public_sent[h] = now
        _public_log.append(now)
        management_api.enqueue("", "", "submit",
                               {"token": token, "params": params,
                                "contact": contact},
                               action="tenant-request-submit")
    resp = make_response(render_template_string(
        PUBLIC_REQUEST_PAGE, state="sent", token="", fields=[], values={},
        keep=30, error=None), 200)
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---- the operator's side

REQUEST_LIST_BODY = """
<a class="back" href="/aufbau">← Zurück zu Aufbau</a>
<div class="pagehead"><h1>Einladungen und Anträge</h1></div>
""" + BUILD_BANNER + """
{% if new_link %}
<div class="card warn">
  <h2>Der Einladungslink</h2>
  <p><strong>Er wird nur dieses eine Mal angezeigt.</strong> Der Knoten speichert davon nur eine
  Prüfsumme; später kann man ihn nicht wieder ansehen, nur eine neue Einladung ausstellen.</p>
  <p><code style="display:block;padding:.7rem;word-break:break-all">{{ new_link }}</code></p>
  <p class="muted">Gültig bis {{ new_until }}, einmal benutzbar. Weitergabe nur an die eine Person, in einem
  Kanal, den nur ihr beide lest. Ein Antrag daraus legt nichts an: er wartet hier auf deine Freigabe.</p>
</div>
{% endif %}
<div class="card" style="overflow-x:auto">
  <h2>Anträge {% if pending %}<span class="badge todo">{{ pending }} offen</span>{% endif %}</h2>
  {% if requests %}
  <table>
    <tr><th>Mandant</th><th>Angaben</th><th>Kontakt</th><th>Zustand</th><th></th></tr>
    {% for r in requests %}
    <tr>
      <td><strong>{{ r.label }}</strong><br><span class="muted">{{ r.profile }} · {{ r.created }}</span>
        {% if r.note %}<br><span class="muted">Einladung: {{ r.note }}</span>{% endif %}</td>
      <td>{% for k, v in r.params %}<span class="muted">{{ k }}:</span> {{ v }}<br>{% endfor %}</td>
      <td>{{ r.contact or '—' }}</td>
      <td><span class="badge {{ '' if r.tone == 'ok' else 'off' if r.tone == 'off' else 'todo' }}">{{ r.state }}</span>
        {% if r.decided %}<br><span class="muted">{{ r.decided }} · {{ r.by }}</span>{% endif %}
        {% if r.reason %}<br><span class="muted">{{ r.reason }}</span>{% endif %}
        {% if r.build %}<br><a href="/aufbau/{{ r.build }}">zum Aufbau</a>{% endif %}</td>
      <td>{% if r.raw == 'pending' %}
        <form method="post" action="/aufbau/anfragen/{{ r.id }}/freigeben" style="display:inline">
          <button class="btn">Freigeben und aufbauen</button></form>
        <form method="post" action="/aufbau/anfragen/{{ r.id }}/ablehnen" style="margin-top:.4rem">
          <input type="text" name="reason" placeholder="Grund (optional)" maxlength="200">
          <button class="btn" style="background:#b91c1c">Ablehnen</button></form>
        {% endif %}</td>
    </tr>
    {% endfor %}
  </table>
  <p class="muted">Freigeben startet den Aufbau mit <strong>deiner</strong> Anmeldung, wie unter
  „Aufbau starten“. Beim Ablehnen wird die E-Mail-Adresse sofort gelöscht.</p>
  {% else %}<p class="muted">Noch kein Antrag.</p>{% endif %}
</div>
<div class="card">
  <h2>Neue Einladung</h2>
  {% if profiles %}
  <form method="post" action="/aufbau/anfragen/einladen">
    <label>Profil
      <select name="profil">{% for p in profiles %}{% if not p.problem %}
        <option value="{{ p.id }}">{{ p.id }}{% if p.title %} — {{ p.title }}{% endif %}</option>{% endif %}{% endfor %}
      </select></label>
    <label>Für wen (nur zu deiner Erinnerung)
      <input type="text" name="note" maxlength="80" autocomplete="off"></label>
    <label>Gültig (Tage) <input type="number" name="days" value="14" min="1" max="60"></label>
    <p class="muted">Der Interessent füllt <strong>alle Parameter des Profils</strong> aus, dazu seine
    E-Mail-Adresse. Wer nur einen Teil fragen soll, braucht ein eigenes, schmaleres Profil.</p>
    <button class="btn">Einladung erzeugen</button>
  </form>
  {% else %}<p class="muted">Es gibt kein gültiges Profil, für das man einladen könnte.</p>{% endif %}
</div>
<div class="card" style="overflow-x:auto">
  <h2>Einladungen</h2>
  {% if invites %}
  <table>
    <tr><th>Einladung</th><th>Profil</th><th>Zustand</th><th>Gültig bis</th><th></th></tr>
    {% for i in invites %}
    <tr>
      <td>{% if i.note %}{{ i.note }}{% else %}<span class="muted">ohne Notiz</span>{% endif %}<br>
        <span class="muted">{{ i.created }} · {{ i.by }}</span></td>
      <td>{{ i.profile }}</td>
      <td><span class="badge {{ '' if i.tone == 'ok' else 'off' if i.tone == 'off' else 'todo' }}">{{ i.state }}</span></td>
      <td>{{ i.expires }}</td>
      <td>{% if i.raw == 'open' %}
        <form method="post" action="/aufbau/anfragen/{{ i.id }}/widerrufen" style="display:inline">
          <button class="btn" style="background:#b91c1c">Widerrufen</button></form>{% endif %}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Noch keine Einladung.</p>{% endif %}
</div>
"""


def _request_page(sc, status=200, **extra):
    view, rv = _build_view(), _request_view()
    ctx = dict(requests=build_view.request_rows(rv), invites=build_view.invite_rows(rv),
               pending=build_view.pending_count(rv),
               profiles=build_view.profiles(view),
               job=_build_job_note(sc[0], sc[1], request.args.get("job", "")),
               error=request.args.get("err"), new_link=None, new_until="")
    ctx.update(extra)
    return page(REQUEST_LIST_BODY, "Einladungen und Anträge", "build", status=status, **ctx)


@app.get("/aufbau/anfragen")
def request_list_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    return _request_page(sc)


@app.post("/aufbau/anfragen/einladen")
def invite_create_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    pid = request.form.get("profil", "")
    if build_view.find_profile(_build_view(), pid) is None:
        return _request_page(sc, 404, error="Dieses Profil gibt es nicht.")
    try:
        days = int(request.form.get("days") or 14)
    except ValueError:
        return _request_page(sc, 400, error="Die Gültigkeit muss eine Zahl in Tagen sein.")
    if not 1 <= days <= 60:
        return _request_page(sc, 400, error="Eine Einladung gilt 1 bis 60 Tage.")
    token = secrets.token_urlsafe(32)
    note = " ".join(request.form.get("note", "").split())[:80]
    management_api.enqueue(sc[0], sc[1], "invite",
                           {"profile": pid, "token": token, "note": note, "days": days},
                           action="tenant-request")
    until = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")
    resp = make_response(_request_page(sc, new_link=f"{_link_base()}/anfrage?t={token}",
                                       new_until=until))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/aufbau/anfragen/<rid>/<verb>")
def request_act_page(rid, verb):
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    item = build_view.find_item(_request_view(), rid)
    kind = {"widerrufen": "inv", "freigeben": "req", "ablehnen": "req"}.get(verb)
    if item is None or kind is None or not rid.startswith(kind + "-"):
        return redirect("/aufbau/anfragen")
    if item.get("state") != ("open" if verb == "widerrufen" else "pending"):
        return redirect("/aufbau/anfragen?err=" + quote(
            "Das ist schon entschieden oder nicht mehr offen."))
    op = {"widerrufen": "revoke", "freigeben": "approve", "ablehnen": "reject"}[verb]
    args = {"id": rid}
    if verb == "ablehnen":
        args["reason"] = " ".join(request.form.get("reason", "").split())[:200]
    job = management_api.enqueue(sc[0], sc[1], op, args, action="tenant-request")
    return redirect(f"/aufbau/anfragen?job={job}")


# ---- profiles in and out (RFC-0055 §14, oaap.core.portal 2.11)
#
# Download is a read of the view the host wrote. Upload and delete write
# nothing here: the file's text travels in a request (action `tenant-profile`)
# and the host judges it whole before one byte is stored.

@app.get("/aufbau/vorlage.json")
def build_template_download():
    if _build_scope() is None:
        return _build_denied()
    return _json_download(build_view.template_text(), "profil-vorlage.json")


def _json_download(text, filename):
    resp = make_response(text)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


BUILD_HISTORY_BODY = """
<div class="pagehead"><h1>Verlauf: {{ pid }}</h1></div>
<p><a class="rowaction" href="/aufbau">&larr; Aufbau</a></p>
<div class="card">
<p class="muted">Jede Fassung, die der Knoten von diesem Profil angenommen hat oder mit der ein
Aufbau lief, neueste zuerst. Ein Aufbau zeigt auf seiner Seite, mit welcher Fassung er lief.</p>
<table>
  <tr><th>Version</th><th>Prüfsumme</th><th>Aufbewahrt</th><th></th></tr>
  {% for h in hist %}
  <tr>
    <td><strong>{{ h.version }}</strong>{% if h.current %} <span class="badge">aktuell</span>{% endif %}</td>
    <td><code>{{ h.short }}</code></td>
    <td>{{ h.kept }}{% if h.by %}<br><span class="muted">{{ h.by }}</span>{% endif %}</td>
    <td><a class="rowaction" href="/aufbau/profile/{{ pid }}/{{ h.digest }}.json">Herunterladen</a></td>
  </tr>
  {% endfor %}
</table>
</div>
"""


@app.get("/aufbau/profile/<pid>/verlauf")
def build_profile_history(pid):
    if _build_scope() is None:
        return _build_denied()
    view = _build_view()
    if not build_view.PROFILE_RE.match(pid) or build_view.find_profile(view, pid) is None:
        return "Dieses Profil gibt es nicht.", 404
    return page(BUILD_HISTORY_BODY, "Verlauf " + pid, "build", pid=pid,
                hist=build_view.history(view, pid))


@app.get("/aufbau/profile/<pid>/<digest>.json")
def build_profile_history_download(pid, digest):
    if _build_scope() is None:
        return _build_denied()
    text = (build_view.history_text(_build_view(), pid, digest)
            if build_view.PROFILE_RE.match(pid)
            and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
            else None)
    if text is None:
        return "Diese Fassung gibt es nicht.", 404
    return _json_download(text, f"{pid}-{digest[:12]}.json")


@app.get("/aufbau/profile/<name>.json")
def build_profile_download(name):
    if _build_scope() is None:
        return _build_denied()
    text = build_view.profile_text(_build_view(), name) \
        if build_view.PROFILE_RE.match(name) else None
    if text is None:
        return "Dieses Profil gibt es nicht (oder der Knoten hat es abgelehnt).", 404
    return _json_download(text, name + ".json")


@app.post("/aufbau/profile/hochladen")
def build_profile_upload():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if (request.content_length or 0) > build_view.PROFILE_FILE_MAX + 4096:
        return redirect("/aufbau?err=" + quote(
            f"Die Datei ist größer als {build_view.PROFILE_FILE_MAX // 1024} KB."))
    f = request.files.get("datei")
    raw = f.read(build_view.PROFILE_FILE_MAX + 1) if f else None
    text, problem = build_view.upload_text(raw)
    if problem:
        return redirect("/aufbau?err=" + quote(problem))
    rid = management_api.enqueue(sc[0], sc[1], "put", {"content": text},
                                 action="tenant-profile")
    return redirect(f"/aufbau?job={rid}")


@app.post("/aufbau/profile/<pid>/loeschen")
def build_profile_delete(pid):
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    known = any(p.get("id") == pid for p in (_build_view().get("profiles") or []))
    if not build_view.PROFILE_RE.match(pid) or not known:
        return redirect("/aufbau?err=" + quote("Dieses Profil gibt es nicht."))
    rid = management_api.enqueue(sc[0], sc[1], "delete", {"id": pid},
                                 action="tenant-profile")
    return redirect(f"/aufbau?job={rid}")


# ---------------------------------------------------------------------------
# Datenträger -- disks and archives as node resources (RFC-0063 stage 2,
# oaap.data.disks 0.2)
#
# The page reads the view the host writes (disk-view.json): names the
# operator chose, numbers, sizes, states -- never a path, a file name or a
# key (D7); disks.json is root only and never read here. Every button
# queues one `oaap disk` command (management_api.enqueue, action `disk`),
# and the host re-checks the role from the actor's own record. Operator
# only, and only at the node's own address -- the same door as Aufbau.
DISK_VIEW_FILE = "/apps-registry/disk-view.json"


def _disk_view():
    try:
        with open(DISK_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


DISK_BODY = """
<div class="pagehead"><h1>Datenträger</h1></div>
""" + BUILD_BANNER + """
<p class="muted">Platten an diesem Knoten, die Quellen darauf (Archive und Ordner) und
welche Instanz was sieht. Eine Instanz sieht eine Freigabe unter
<code>/oaap/disks/&lt;Name&gt;</code>. Dateinamen zeigt diese Seite nie, nur Nummern,
Größen und Formate (RFC-0063 D7); die Namen zeigt
<code>sudo oaap disk scan &lt;platte&gt; --names</code> am Knoten.
{% if written %}Stand: {{ written }}.{% endif %}</p>
{% if not written %}
<div class="card"><p>Auf diesem Knoten ist die Verwaltung der Datenträger noch nicht
eingerichtet. Am Knoten einmal: <code>sudo bash ops/install-disk-tools.sh</code>. Das
installiert die Werkzeuge und liest die Platten zum ersten Mal ein; danach hält der
Knoten diese Seite jede Minute aktuell.</p></div>
{% elif not tools.ratarmount or not tools.cryptsetup %}
<div class="card"><p class="err">Auf diesem Knoten fehlen Werkzeuge
({% if not tools.ratarmount %}ratarmount{% endif %}{% if not tools.ratarmount and not tools.cryptsetup %}, {% endif %}{% if not tools.cryptsetup %}cryptsetup{% endif %}).
Am Knoten einmal: <code>sudo bash ops/install-disk-tools.sh</code></p></div>
{% endif %}

<div class="card" style="overflow-x:auto">
<h2>Platten</h2>
{% if disks %}
<table>
  <tr><th>Name</th><th>Rolle</th><th>Zustand</th><th>Größe</th><th>Frei</th><th>Anschluss</th><th></th></tr>
  {% for d in disks %}
  <tr>
    <td><strong>{{ d.name }}</strong><br><small class="muted">{{ d.encryption }} · {{ d.label }} {{ d.model }}<br>UUID {{ d.uuid }}</small></td>
    <td>{{ d.role_label }}</td>
    <td><span class="badge {{ '' if d.tone == 'ok' else 'off' }}">{{ d.state_label }}</span>
      {% if d.stale %}<br><span class="err">Das Gerät ist weg, die Einhängung hängt noch.
      Auswerfen, wieder anstecken, öffnen.</span>{% endif %}</td>
    <td>{{ d.size }}</td><td>{{ d.free }}</td>
    <td>{{ d.usb }}{% if d.slow %}<br><span class="err">langsamer Anschluss (USB 2)</span>{% endif %}</td>
    <td>
      {% if d.can_open %}<form method="post" action="/datentraeger/open"><input type="hidden" name="disk" value="{{ d.name }}"><button>Öffnen</button></form>{% endif %}
      {% if d.can_scan %}<form method="post" action="/datentraeger/scan"><input type="hidden" name="disk" value="{{ d.name }}"><button>Durchsuchen</button></form>{% endif %}
      {% if d.can_eject %}<form method="post" action="/datentraeger/eject"><input type="hidden" name="disk" value="{{ d.name }}"><button>Auswerfen</button></form>{% endif %}
    </td>
  </tr>
  {% endfor %}
</table>
<p class="muted">Auswerfen nimmt erst die Freigaben aus den Containern (die laufen weiter),
hält die Archive an und schließt die Platte. Danach steht hier „Angesteckt, zu“: dann
darf das Kabel raus. Hält ein Programm die Platte fest, sagt die Antwort, welches.</p>
{% else %}
<p>Noch keine Platte übernommen.</p>
{% endif %}
</div>

{% if devices %}
<div class="card" style="overflow-x:auto">
<h2>Angesteckt, nicht übernommen</h2>
<table>
  <tr><th>Gerät</th><th>Größe</th><th>Übernehmen als</th></tr>
  {% for v in devices %}
  <tr>
    <td>{{ v.label or "ohne Bezeichnung" }} <small class="muted">{{ v.fstype }} · {{ v.model }} · {{ v.usb }}<br>UUID {{ v.uuid }}</small></td>
    <td>{{ v.size }}</td>
    <td><form method="post" action="/datentraeger/adopt">
      <input type="hidden" name="uuid" value="{{ v.uuid }}">
      <label>Name <input type="text" name="name" required pattern="[a-z][a-z0-9-]{0,39}" placeholder="z. B. bak03"></label>
      <label>Rolle <select name="role" required>
        <option value="">bitte wählen</option>
        <option value="raw">Rohdaten – wird nie beschrieben</option>
        <option value="work">Arbeitsplatte – darf formatiert werden</option></select></label>
      {% if v.luks %}<p class="muted">Verschlüsselt (LUKS): Der Schlüssel muss vorher am Knoten unter
      <code>/etc/oaap/disks/&lt;Name&gt;.key</code> liegen, oder Du übernimmst sie dort mit
      <code>oaap disk adopt … --luks-key</code>. Eine Passphrase nimmt diese Seite nie an.</p>{% endif %}
      <button>Übernehmen</button></form></td>
  </tr>
  {% endfor %}
</table>
<p class="muted">Die Systemplatte steht hier nie. Eine Platte wird an ihrer UUID erkannt, nicht am Steckplatz.</p>
</div>
{% endif %}

<div class="card" style="overflow-x:auto">
<h2>Quellen und Freigaben</h2>
{% if sources %}
<table>
  <tr><th>Quelle</th><th>Art</th><th>Da?</th><th>Index</th><th>Prüfsummen</th><th>Freigaben</th></tr>
  {% for s in sources %}
  <tr>
    <td><strong>{{ s.name }}</strong><br><small class="muted">auf {{ s.disk }}</small></td>
    <td>{{ s.kind }}{% if s.format %} ({{ s.format }}){% endif %}</td>
    <td><span class="badge {{ '' if s.available else 'off' }}">{{ "ja" if s.available else "nein" }}</span></td>
    <td>{{ s.index_size }}{% if s.index_on %}<br><small class="muted">auf {{ s.index_on }}</small>{% endif %}</td>
    <td><span class="{{ 'err' if s.verify_alarm }}">{{ s.verify }}</span>
      {% if s.available %}<form method="post" action="/datentraeger/verify"><input type="hidden" name="source" value="{{ s.name }}"><button>Prüfen</button></form>{% endif %}</td>
    <td>{% for g in s.grants %}
      <div><a href="/instances/{{ g.instance }}?tab=verwaltung">{{ g.instance }}</a>:
        <code>{{ g.grant }}</code> ({{ g.mode }}{{ ', optional' if g.optional }})
        <span class="badge {{ '' if g.arrived_tone == 'ok' else 'off' }}">{{ g.arrived_label }}</span>
        <form method="post" action="/datentraeger/revoke" style="display:inline">
          <input type="hidden" name="instance" value="{{ g.instance }}"><input type="hidden" name="grant" value="{{ g.grant }}">
          <button>Entziehen</button></form></div>
      {% else %}<span class="muted">keine</span>{% endfor %}</td>
  </tr>
  {% endfor %}
</table>
<p class="muted">„Angekommen“ heißt: der Container sieht die Freigabe, im richtigen Modus
(nachgesehen in seiner Einhängetabelle). Entziehen geht ohne Neustart.</p>
{% else %}
<p>Noch keine Quelle.</p>
{% endif %}
</div>

{% if sources and instances %}
<div class="card">
<h2>Freigeben</h2>
<form method="post" action="/datentraeger/grant">
  <label>Quelle <select name="source" required>{% for s in sources %}<option value="{{ s.name }}">{{ s.name }}</option>{% endfor %}</select></label>
  <label>Instanz <select name="instance" required>{% for i in instances %}<option value="{{ i }}">{{ i }}</option>{% endfor %}</select></label>
  <label>Name im Container <input type="text" name="as" required pattern="[a-z][a-z0-9-]{0,39}" placeholder="z. B. roh"></label>
  <label class="checkline"><input type="checkbox" name="rw" value="1">Schreibbar (nur ein Ordner auf einer Arbeitsplatte)</label>
  <label>Eigentümer bei „schreibbar“ (uid, optional) <input type="text" name="owner" inputmode="numeric" placeholder="z. B. 1000 für einen Webtop"></label>
  <label class="checkline"><input type="checkbox" name="optional" value="1">Optional: die Instanz startet auch ohne</label>
  <p class="muted">Die erste Freigabe einer Instanz startet ihren Container einmal neu; jede weitere kommt ohne Neustart an.</p>
  <button>Freigeben</button>
</form>
</div>
{% endif %}

{% for name, sc in scans.items() %}
<div class="card" style="overflow-x:auto">
<h2>Archiv als Quelle anlegen: {{ name }}</h2>
<p class="muted">Durchsucht {{ sc.written }}: {{ sc.count }} Dateien{% if sc.count > sc.files|length %}, die ersten {{ sc.files|length }} gezeigt{% endif %}.
Nummer, Größe und Format; den Namen der Datei zeigt diese Seite nicht.</p>
<form method="post" action="/datentraeger/archive-add">
  <input type="hidden" name="disk" value="{{ name }}">
  <table>
    <tr><th></th><th>Nr.</th><th>Größe</th><th>Format</th><th>Quelle</th></tr>
    {% for f in sc.files %}
    <tr><td>{% if f.addable %}<input type="radio" name="nr" value="{{ f.nr }}" required>{% endif %}</td>
      <td>#{{ '%03d' % f.nr }}</td><td>{{ f.size }}</td><td>{{ f.format }}</td><td>{{ f.source }}</td></tr>
    {% endfor %}
  </table>
  <label>Name der Quelle <input type="text" name="name" required pattern="[a-z][a-z0-9-]{0,39}" placeholder="z. B. {{ name }}-09"></label>
  <label>Index auf <select name="index_on"><option value="">der einzigen geöffneten Arbeitsplatte</option>
    {% for d in disks if d.role == 'work' and d.state == 'open' %}<option value="{{ d.name }}">{{ d.name }}</option>{% endfor %}</select></label>
  <label class="checkline"><input type="checkbox" name="recursive" value="1">Archive im Archiv als Ordner zeigen</label>
  <p class="muted">Beim ersten Mal baut der Knoten einen Index; bei einem großen Archiv dauert das Minuten.</p>
  <button>Quelle anlegen</button>
</form>
</div>
{% endfor %}

{% if formattable %}
<div class="card">
<h2>Arbeitsplatte formatieren</h2>
<p class="err">Formatieren löscht <strong>alles</strong> auf der Platte. Nur eine Arbeitsplatte,
nur wenn sie zu ist und keine Quelle trägt. Eine Rohdaten-Platte wird nie formatiert.</p>
<form method="post" action="/datentraeger/format">
  <label>Platte <select name="disk" required>{% for d in formattable %}<option value="{{ d.name }}">{{ d.name }} (UUID {{ d.uuid }})</option>{% endfor %}</select></label>
  <label>Art <select name="mode" required><option value="luks">verschlüsselt (LUKS2 + ext4, empfohlen)</option><option value="plain">ohne Verschlüsselung (ext4)</option></select></label>
  <label>Zur Bestätigung die UUID der Platte eingeben <input type="text" name="confirm_uuid" required autocomplete="off"></label>
  <p class="muted">Verschlüsselt erzeugt der Knoten einen Schlüssel und eine Sicherung des Kopfes.
  Danach am Knoten eine eigene Passphrase dazulegen; die Antwort sagt, wie.</p>
  <button class="btn">Formatieren</button>
</form>
</div>
{% endif %}
"""


@app.get("/datentraeger")
def disks_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    view = _disk_view()
    dk = disk_view.disks(view)
    return page(DISK_BODY, "Datenträger", "disks",
                written=build_view._when(view.get("written")),
                tools=view.get("tools") or {"ratarmount": True, "cryptsetup": True},
                disks=dk, devices=disk_view.devices(view),
                sources=disk_view.sources(view),
                scans={k: v for k, v in disk_view.scans(view).items()
                       if any(d["name"] == k and d["can_scan"] for d in dk)},
                instances=disk_view.instances(view),
                formattable=[d for d in dk if d["formattable"]],
                job=_build_job_note(sc[0], sc[1], request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/datentraeger/<verb>")
def disks_act(verb):
    """One button, one `oaap disk` command through the spool."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if verb not in disk_view.VERBS:
        return redirect("/datentraeger")
    try:
        args = disk_view.request_args(verb, request.form, _disk_view())
    except ValueError as e:
        return redirect("/datentraeger?err=" + quote(str(e)))
    rid = management_api.enqueue(sc[0], sc[1], verb, args, action="disk")
    return redirect(f"/datentraeger?job={rid}")


# ---------------------------------------------------------------------------
# Platz -- freeing disk space (RFC-0128 stage 2, oaap.core.updates host care)
#
# The page reads the view the host writes (space.json) -- never Docker. A run
# (A, B, C) and one foreign image (D) are one request each (action `space`);
# the host re-checks the role from the actor's record and decides class D from
# its plan of NOW, not from this page. Operator only, at the node's address.
SPACE_VIEW_FILE = "/apps-registry/space.json"
SPACE_OPS = ("measure", "run", "rmi")


def _space_view():
    try:
        with open(SPACE_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _fmt_gb(n):
    n = float(n or 0)
    if n >= 1e9:
        return f"{n / 1e9:.1f} GB".replace(".", ",")
    if n >= 1e6:
        return f"{n / 1e6:.0f} MB"
    return f"{n / 1e3:.0f} KB"


SPACE_BODY = """
<div class="pagehead"><h1>Platz</h1></div>
""" + BUILD_BANNER + """
<p class="muted">Was dieser Knoten an Images angesammelt hat und wieder freigeben darf
(RFC-0128). Nachts nach der Sicherung gibt er die Klassen A–C von selbst frei; hier
geht es sofort. Daten (Volumes, Speicher der Instanzen, Sicherungen, Pakete) fasst
diese Seite nie an.{% if measured %} Stand: {{ measured }}.{% endif %}</p>
{% if not measured %}
<div class="card"><p>Noch nicht gemessen.</p>
<form method="post" action="/platz/measure"><button>Jetzt messen</button></form></div>
{% else %}
<div class="card">
<h2>Platte</h2>
{% if disk %}<p><b>{{ disk.percent }} %</b> belegt, {{ disk.free }} frei von {{ disk.total }}.</p>{% endif %}
{% if last %}<p class="muted">Letzter Lauf {{ last.when }} ({{ last.cause }}): {{ last.text }}</p>{% endif %}
</div>
<div class="card" style="overflow-x:auto">
<h2>Was frei werden kann</h2>
<table><tr><th>Klasse</th><th>Anzahl</th><th>Größe</th></tr>
{% for c in classes %}<tr><td>{{ c.key }} — {{ c.title }}</td><td>{{ c.count }}</td><td>{{ c.size }}</td></tr>{% endfor %}
</table>
<p class="muted">Die Größen von B–D zählen gemeinsame Schichten mehrfach: Sie sind
eine Obergrenze. Was wirklich frei wurde, sagt die Platte vorher und nachher.
Es bleiben je Instanz das laufende Image, der Vorgänger eines Neubaus und die vorige
Version; ein Image ohne Instanz geht erst nach 7 Tagen.</p>
{% if waiting and waiting.count %}<p><b>{{ waiting.count }} Image(s) ohne Instanz</b> (bis {{ waiting.size }})
warten noch auf diese Frist — in Klasse C frühestens ab {{ waiting.from }}.</p>{% endif %}
{% if candidates %}<details><summary>{{ candidates|length }} Image(s) der Klassen B und C</summary>
<table><tr><th>Klasse</th><th>Image</th><th>Größe</th><th>Warum</th></tr>
{% for r in candidates %}<tr><td>{{ r.cls }}</td><td><code>{{ r.ref }}</code></td><td>{{ r.size }}</td><td>{{ r.why }}</td></tr>{% endfor %}
</table></details>{% endif %}
<form method="post" action="/platz/run" style="display:inline"><button>Jetzt freigeben (A–C)</button></form>
<form method="post" action="/platz/measure" style="display:inline"><button class="secondary">Neu messen</button></form>
</div>
<div class="card" style="overflow-x:auto">
<h2>Fremde Images</h2>
<p class="muted">Images, die nicht die Plattform gebaut hat — ein Download, den nur ein
Mensch beurteilen kann. Sie gehen nie von selbst, nur einzeln hier oder mit
<code>sudo oaap node care space rmi &lt;image&gt;</code>. Was ein Container benutzt,
steht hier nicht.</p>
{% if foreign %}<table><tr><th>Image</th><th>Größe</th><th>Gebaut</th><th>Hinweis</th><th></th></tr>
{% for r in foreign %}<tr><td><code>{{ r.ref }}</code></td><td>{{ r.size }}</td><td>{{ r.created }}</td><td class="muted">{{ r.why if r.why and r.why.startswith("Grundlage") else "" }}</td>
<td><form method="post" action="/platz/rmi" onsubmit="return confirm('{{ r.ref }} ({{ r.size }}) wirklich entfernen? Ein neuer Download kann lange dauern.')">
<input type="hidden" name="ref" value="{{ r.ref }}"><button class="danger">Entfernen</button></form></td></tr>{% endfor %}
</table>{% else %}<p>Keine.</p>{% endif %}
</div>
{% endif %}
"""


@app.get("/platz")
def space_page():
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    v = _space_view()
    dk = v.get("disk") or {}
    last = v.get("last") or {}
    cls = v.get("classes") or {}
    return page(SPACE_BODY, "Platz", "space",
                measured=build_view._when(v.get("measured")),
                disk={"percent": f"{dk.get('percent', 0):.0f}", "free": _fmt_gb(dk.get("free")),
                      "total": _fmt_gb(dk.get("total"))} if dk else None,
                last={"when": build_view._when(last.get("when")),
                      "cause": {"nightly": "nachts", "portal": "Portal", "hand": "Kommandozeile",
                                "pressure": "bei Druck"}.get(last.get("cause"), last.get("cause", "")),
                      "text": last.get("text", "")} if last else None,
                classes=[{"key": k, "title": (cls.get(k) or {}).get("title", ""),
                          "count": (cls.get(k) or {}).get("count", 0),
                          "size": ("bis " if k != "A" and (cls.get(k) or {}).get("count") else "")
                          + _fmt_gb((cls.get(k) or {}).get("bytes"))} for k in "ABCD"],
                candidates=[dict(r, size=_fmt_gb(r.get("size"))) for r in v.get("candidates") or []],
                waiting=dict(v["waiting"], size=_fmt_gb(v["waiting"].get("bytes")))
                if isinstance(v.get("waiting"), dict) else None,
                foreign=[dict(r, size=_fmt_gb(r.get("size"))) for r in v.get("foreign") or []],
                job=_build_job_note(sc[0], sc[1], request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/platz/<op>")
def space_act(op):
    """One button, one request through the spool."""
    sc = _build_scope()
    if sc is None:
        return _build_denied()
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    if op not in SPACE_OPS:
        return redirect("/platz")
    args = {}
    if op == "rmi":
        ref = (request.form.get("ref") or "").strip()
        if not ref or ref not in {r.get("ref") for r in _space_view().get("foreign") or []}:
            return redirect("/platz?err=" + quote("Dieses Image steht nicht in der Liste."))
        args = {"ref": ref}
    rid = management_api.enqueue(sc[0], sc[1], op, args, action="space")
    return redirect(f"/platz?job={rid}")


# --- Nachrichten (RFC-0072 stage 2, oaap.core.portal 2.15) --------------------
#
# Today one section, "Postausgang": which mailbox a tenant's realm sends with,
# and the tenant's own mailbox (tenant_admin) or the node's (server_admin at
# the node). The page reads the destinations file (objects, never a secret);
# every button is one request (action `mail`) the host judges again from the
# actor's own record. Incoming mail and messengers come as further sections,
# each specified first (D16) -- nothing is shown for them before.
MAIL_WAIT_SECONDS = 45
MAIL_DEST_NAME = "mail"
MAIL_OPS = ("set", "remove", "test")


def _messages_target():
    """(tenant_id, label, role) or (None, None, refusal) -- as the page
    "Abfluss": a tenant_admin reads their own tenant, a label naming another
    one is answered as a tenant that does not exist; a server_admin without
    a label is at the PLACE the request came in on -- the node's own tenant
    at the node's address, `ais` at `ais.<node>` (0.1.277: a destination
    added on ais.oaap-demo... landed in the node's tenant)."""
    role, mine = caller_scope()
    want = (request.values.get("tenant") or "").strip().lower()
    if role == "server_admin" and not want:
        tid = request_place()[0] or default_tenant_id()
    else:
        tid = tenant_id_by_label(want) if want else mine
    tenants = load_tenants()
    if not tid or tid not in tenants or (role != "server_admin" and tid != mine):
        return None, None, ("Diesen Mandanten gibt es auf diesem Knoten nicht.", 404)
    return tid, tenants[tid].get("label", ""), role


def _mailbox_view(dests, tid):
    """The mailbox record of one tenant for the page, or None."""
    rec = ((dests or {}).get(tid) or {}).get(MAIL_DEST_NAME) or {}
    if rec.get("kind") != "smtp":
        return None
    m = rec.get("mail") or {}
    return {"target": (rec.get("target") or {}).get("direct", ""),
            "from": m.get("from", ""), "from_name": m.get("from_name", ""),
            "reply_to": m.get("reply_to", ""),
            "user": (rec.get("auth") or {}).get("user", ""),
            "secret": bool(rec.get("secret")),
            "since": rec.get("changed") or rec.get("created") or ""}


def _messages_facts(tid):
    try:
        with open(DESTINATIONS_FILE, encoding="utf-8") as f:
            dests = (json.load(f) or {}).get("destinations") or {}
    except (OSError, ValueError):
        dests = {}
    dflt = default_tenant_id()
    tenants = load_tenants()
    node = _mailbox_view(dests, dflt)
    own = _mailbox_view(dests, tid) if tid != dflt else None
    t = tenants.get(tid) or {}
    realm = bool((t.get("idp") or {}).get("connector"))
    rows = []
    if tid == dflt:
        for xid, x in sorted(tenants.items(), key=lambda kv: kv[1].get("label", "")):
            if xid == dflt:
                continue
            mine = _mailbox_view(dests, xid)
            xs = notify.scope_of(_notify_stored().get(xid), False)
            rows.append({"label": x.get("label", ""),
                         "lists": ", ".join(f"{nm} ({len(l.get('entries') or [])})"
                                            for nm, l in sorted(xs["lists"].items())),
                         "realm": bool((x.get("idp") or {}).get("connector")),
                         "uses": ("eigenes Postfach (" + mine["from"] + ")" if mine
                                  else "Postfach des Knotens" if node else "keines")})
    return {"node": node, "own": own, "realm": realm, "rows": rows,
            "is_node": tid == dflt, "n": _notify_facts(tid, tid == dflt, tenants),
            "reports": _reports_facts(tid, tid == dflt)}


NOTIFY_FILE = "/apps-registry/notifications.json"
NOTIFY_LOG_FILE = "/apps-registry/notify-log.jsonl"
NOTIFY_VIEW_FILE = "/apps-registry/notify-view.json"
NOTIFY_RESULT_WORDS = {"sent": "verschickt", "retry": "erneuter Versuch", "failed": "gescheitert",
                       "limited": "Grenze erreicht", "nobody": "niemand erreichbar"}
NOTIFY_OP_WORDS = {"event": "", "open": "beginnt", "remind": "Erinnerung", "close": "behoben",
                   "test": "Probe"}


def _notify_stored():
    try:
        with open(NOTIFY_FILE, encoding="utf-8") as f:
            return (json.load(f) or {}).get("scopes") or {}
    except (OSError, ValueError):
        return {}


def _notify_entry_word(e):
    return (notify.FIELD_WORDS.get(e.get("to"), "?") + " "
            + (e.get("address") or notify.ROLES.get(e.get("role"), e.get("role", "?"))))


def _notify_facts(tid, is_node, tenants):
    """Lists, routing and the log of one scope for the page. At the node,
    the tenants' lists appear as names and counts only (RFC-0080 D8)."""
    stored = _notify_stored()
    scope = notify.scope_of(stored.get(tid), is_node)
    try:
        with open(NOTIFY_VIEW_FILE, encoding="utf-8") as f:
            reach = ((json.load(f) or {}).get("reach") or {}).get(tid)
    except (OSError, ValueError):
        reach = None
    lists = []
    for name, l in sorted(scope["lists"].items(), key=lambda kv: (not kv[1].get("mandatory"), kv[0])):
        ent = l.get("entries") or []

        def field(f):
            return ", ".join(e.get("address") or ("Mandanten-Admins" if e.get("role") == "tenant_admin"
                                                  else "Server-Admins")
                             for e in ent if e.get("to") == f)
        lists.append({"name": name, "mandatory": bool(l.get("mandatory")),
                      "words": "; ".join(_notify_entry_word(e) for e in ent),
                      "to": field("to"), "cc": field("cc"), "bcc": field("bcc"),
                      "prefix": l.get("subject_prefix", ""),
                      "reach": None if reach is None else int(reach.get(name) or 0)})
    rows = []
    for key in notify.CATEGORIES:
        r = scope["routes"].get(key) or {}
        rows.append({"key": key, "word": notify.CATEGORY_WORDS[key], "is_cat": True,
                     "lists": r.get("lists") or [], "subject": r.get("subject", ""),
                     "default": "", "from_tenant": False,
                     "report": r.get("delivery") == "report",
                     "can_report": key != "critical"})
    for key in notify.types_for(is_node):
        d = notify.CATALOGUE[key]
        r = scope["routes"].get(key) or {}
        rows.append({"key": key, "word": d["title"], "is_cat": False,
                     "cat": notify.CATEGORY_WORDS[d["category"]],
                     "lists": r.get("lists") or [], "subject": r.get("subject", ""),
                     "default": d["subject"],
                     "from_tenant": is_node and d["scope"] == "tenant",
                     "report": r.get("delivery") == "report",
                     "can_report": key not in notify.NEVER_REPORT_ONLY})
    log = []
    try:
        with open(NOTIFY_LOG_FILE, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("tenant") == tid:
                    log.append(e)
    except OSError:
        pass
    log = [{"when": e.get("when", "")[:16].replace("T", " "),
            "what": (notify.CATALOGUE.get(e.get("type"), {}).get("title", e.get("type", ""))
                     if e.get("op") != "test" else "Probe"),
            "op": NOTIFY_OP_WORDS.get(e.get("op"), e.get("op", "")) if e.get("op") != "test" else "",
            "lists": ", ".join(e.get("lists") or []),
            "about": (tenants.get(e.get("about")) or {}).get("label", "") if e.get("about") else "",
            "n": f"{e.get('to', 0)} / {e.get('cc', 0)} / {e.get('bcc', 0)}",
            "result": NOTIFY_RESULT_WORDS.get(e.get("result"), e.get("result", "")),
            "bad": e.get("result") in ("failed", "limited", "nobody", "retry"),
            "said": e.get("said", "")} for e in reversed(log[-30:])]
    return {"lists": lists, "names": [l["name"] for l in lists], "rows": rows, "log": log,
            "later": notify.LATER, "max": notify.MAX_RECIPIENTS,
            "per_hour": notify.NODE_PER_HOUR if is_node else notify.TENANT_PER_HOUR,
            "placeholders": " ".join("{" + p + "}" for p in notify.PLACEHOLDERS),
            "role_word": "Server-Admins" if is_node else "Mandanten-Admins",
            "silent": bool(reach is not None and lists and not reach.get(lists[0]["name"]))}


MESSAGES_TABS_NODE = (("ausgang", "Postausgang"), ("verteiler", "Verteiler"),
                      ("meldungen", "Benachrichtigungen"), ("protokoll", "Protokoll"),
                      ("berichte", "Berichte"), ("mandanten", "Mandanten"))
MESSAGES_TABS = MESSAGES_TABS_NODE[:5]
REPORTS_DIR = "/apps-registry/reports"
REPORT_SETTINGS_FILE = "/apps-registry/report.json"
REPORT_DAY_WORDS = (("mon", "Montag"), ("tue", "Dienstag"), ("wed", "Mittwoch"),
                    ("thu", "Donnerstag"), ("fri", "Freitag"), ("sat", "Samstag"),
                    ("sun", "Sonntag"))


def _reports_facts(tid, is_node):
    """The scope's reports, the chosen one rendered (report.to_html escapes
    every text first), and for the node the day and hour."""
    weeks = report.list_reports(REPORTS_DIR, tid)
    want = (request.args.get("woche") or "").strip()
    week = want if want in weeks else (weeks[0] if weeks else "")
    shown = ""
    if week:
        try:
            with open(report.report_path(REPORTS_DIR, tid, week), encoding="utf-8") as f:
                shown = Markup(report.to_html(f.read()))
        except OSError:
            shown = ""
    st = _read_json(REPORT_SETTINGS_FILE) or {}
    routed = is_node or bool(((_notify_stored().get(tid) or {}).get("routes") or {})
                             .get("report.weekly", {}).get("lists"))
    return {"weeks": weeks, "week": week, "html": shown, "routed": routed,
            "day": st.get("day") if st.get("day") in dict(REPORT_DAY_WORDS) else "mon",
            "at": st.get("at") or "07:00", "enabled": st.get("enabled", True) is not False,
            "days": REPORT_DAY_WORDS}


def _messages_tab(is_node):
    """Which tab the page shows -- from the link (?tab=). Unknown words fall
    back to the first tab rather than to an empty page."""
    want = (request.values.get("tab") or "").strip()
    keys = [k for k, _w in (MESSAGES_TABS_NODE if is_node else MESSAGES_TABS)]
    return want if want in keys else keys[0]


def _messages_back(tid, label, role, tab):
    """The page URL a form returns to: same tenant, same tab."""
    named = role == "server_admin" and tid != default_tenant_id()
    return ("/nachrichten?" + (f"tenant={quote(label)}&" if named else "") + "tab=" + tab)


MESSAGES_BODY = """
<div class="pagehead"><h1>Nachrichten{% if not f.is_node %}: {{ label }}{% endif %}</h1></div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
{% set n = f.n %}
{# Über den Reitern, nicht in einem: dass Meldungen ins Leere gehen, darf
   kein Reiter verstecken (design guidelines 6.2.2). #}
{% if n.silent %}<div class="card warn">
  <p>Der Verteiler „{{ n.lists[0].name }}“ erreicht im Moment <strong>niemanden</strong>: Keiner der
  {{ n.role_word }} hat eine E-Mail-Adresse{% if f.is_node %}, also gehen Meldungen des Servers ins
  Leere{% else %}; Meldungen gehen ersatzweise an die Serverbesitzer{% endif %}.
  <a href="{{ tq }}tab=verteiler">Adresse eintragen</a></p>
</div>{% endif %}
<nav class="tabs">
  {% for key, word in tabs %}<a href="{{ tq }}tab={{ key }}" class="{{ 'active' if key == tab }}">{{ word }}</a>{% endfor %}
</nav>

{% if tab == "ausgang" %}
<div class="card">
  <h2>Postausgang</h2>
  {% if f.is_node %}
  <p>Das <strong>Postfach des Knotens</strong> verschickt die Benachrichtigungen dieser Seite und die
  Mails jedes Realms, dessen Mandant kein eigenes hat („Passwort vergessen“, Bestätigungen,
  Einladungen). Apps bekommen es nie.</p>
  {% set box = f.node %}
  {% else %}
  <p>{{ "Euer Realm verschickt" if f.realm else "Ein Realm dieses Mandanten verschickte" }} Mails
  („Passwort vergessen“, Bestätigungen, Einladungen) mit:
  <strong>{% if f.own %}eurem eigenen Postfach ({{ f.own.from }}){% elif f.node %}dem Postfach
  des Knotens (Absender {{ f.node.from }}){% else %}keinem Postfach — {{ "er verschickt" if f.realm else "er verschickte" }} keine Mail{% endif %}</strong>.
  {% if not f.realm %}<span class="muted">Dieser Mandant meldet sich noch nicht über einen
  eigenen Realm an; das Postfach wird wirksam, sobald es einen gibt.</span>{% endif %}</p>
  {% set box = f.own %}
  {% endif %}
  {% if box %}<p class="muted">Eingetragen: {{ box.target }}, Absender {{ box.from }}{% if box.user %},
    Login {{ box.user }}, Passwort {{ "gesetzt" if box.secret else "FEHLT" }}{% endif %}
    <small>(seit {{ box.since[:16] }})</small></p>
  <form method="post" action="/nachrichten/postausgang/test{{ q }}">
    <label>Testmail an <input name="to" type="email" required></label>
    <button class="btn">Testmail senden</button>
  </form>{% endif %}
</div>
<div class="card">
  <h2>{% if box %}Postfach ändern{% elif f.is_node %}Postfach des Knotens eintragen{% else %}Eigenes Postfach eintragen{% endif %}</h2>
  <form method="post" action="/nachrichten/postausgang/set{{ q }}">
    <p><label>Adresse des Mailservers
      <input name="target" required value="{{ box.target if box else '' }}"
        placeholder="smtps://mail.verein.de:465" pattern="smtps?://[^/@?#]+"></label>
      <span class="muted"><code>smtps://…:465</code> heißt TLS von Anfang an,
      <code>smtp://…:587</code> STARTTLS. Unverschlüsselt gibt es nicht.{% if not f.is_node %}
      Der Server muss im Internet stehen.{% endif %}</span></p>
    <p><label>Absender <input name="sender" type="email" required value="{{ box.from if box else '' }}"
        placeholder="info@verein.de"></label>
      <label>Absendername <input name="from_name" maxlength="80" value="{{ box.from_name if box else '' }}"
        placeholder="{{ 'wird je Mandant gesetzt' if f.is_node else label }}"></label></p>
    <p><label>Antwort an (optional) <input name="reply_to" type="email" value="{{ box.reply_to if box else '' }}"></label></p>
    <p><label>Login <input name="user" value="{{ box.user if box else '' }}" autocomplete="off"></label>
      <label>Passwort <input name="password" type="password" autocomplete="new-password"
        placeholder="{{ 'gesetzt — leer lassen = unverändert' if box and box.secret else '' }}"></label></p>
    <p class="muted">Speichern meldet sich zuerst probeweise am Server an. Nur was dort
      funktioniert, wird gespeichert und {% if f.is_node %}in die Realms eingetragen, die das
      Postfach des Knotens benutzen{% else %}in euren Realm eingetragen{% endif %}. Das Passwort
      wird danach nie wieder angezeigt.</p>
    <button class="btn">Speichern</button>
  </form>
  {% if box %}
  <form method="post" action="/nachrichten/postausgang/remove{{ q }}" style="margin-top:1rem">
    <label class="seatopt"><input type="checkbox" name="confirm" value="1" required>
      {% if f.is_node %}Postfach des Knotens entfernen (die Realms behalten, was eingetragen ist){% else %}Eigenes
      Postfach entfernen — der Realm verschickt dann {% if f.node %}mit dem Postfach des Knotens{% else %}keine Mail mehr{% endif %}{% endif %}</label>
    <button class="btn secondary">Entfernen</button>
  </form>
  {% endif %}
</div>
{% endif %}

{% if tab == "verteiler" %}
<div class="card">
  <h2>Verteiler</h2>
  <p class="muted">Wer eine Benachrichtigung bekommt: E-Mail-Adressen oder die Rolle
  {{ n.role_word }}, jeweils unter An, Cc oder Bcc. <strong>{{ n.lists[0].name }}</strong> ist
  Pflicht — was nirgends zugeordnet ist, kommt dort an.</p>
  <table class="list"><tr><th>Name</th><th>Empfänger</th><th>erreicht</th><th>Präfix</th><th></th></tr>
  {% for l in n.lists %}<tr><td><strong>{{ l.name }}</strong>{% if l.mandatory %} <small class="muted">(Pflicht)</small>{% endif %}</td>
    <td>{{ l.words }}</td><td>{% if l.reach is none %}—{% elif l.reach %}{{ l.reach }}{% else %}<span class="err">niemanden</span>{% endif %}</td><td>{{ l.prefix or "—" }}</td>
    <td><form method="post" action="/nachrichten/verteiler/test{{ q }}" style="display:inline">
      <input type="hidden" name="name" value="{{ l.name }}"><button class="btn secondary">Probe senden</button></form>
    {% if not l.mandatory %}<form method="post" action="/nachrichten/verteiler/remove{{ q }}" style="display:inline">
      <input type="hidden" name="name" value="{{ l.name }}">
      <label class="seatopt"><input type="checkbox" name="confirm" value="1" required>entfernen</label>
      <button class="btn secondary">Entfernen</button></form>{% endif %}</td></tr>{% endfor %}
  </table>
</div>
<div class="card">
  <h2>Verteiler anlegen oder ändern</h2>
  <form method="post" action="/nachrichten/verteiler/set{{ q }}">
    <p><label>Name <input name="name" required maxlength="40" list="vt-names"
      placeholder="z. B. Servicepartner"></label>
      <datalist id="vt-names">{% for l in n.lists %}<option value="{{ l.name }}">{% endfor %}</datalist>
      <span class="muted">Ein vorhandener Name ersetzt diesen Verteiler.</span></p>
    <p><label>An <textarea name="to" rows="2" required placeholder="vorstand@verein.de, {{ n.role_word }}"></textarea></label></p>
    <p><label>Cc <textarea name="cc" rows="1"></textarea></label>
      <label>Bcc <textarea name="bcc" rows="1"></textarea></label></p>
    <p><label>Betreff-Präfix (optional) <input name="prefix" maxlength="40" placeholder="[Backup]"></label></p>
    <p class="muted">Adressen getrennt durch Komma oder Zeilenumbruch; das Wort
      <code>{{ n.role_word }}</code> steht für die Rolle. Höchstens {{ n.max }} Adressen.</p>
    <button class="btn">Speichern</button>
  </form>
</div>
{% endif %}

{% if tab == "meldungen" %}
<div class="card">
  <h2>Benachrichtigungen</h2>
  <p class="muted">Welcher Verteiler welche Meldung bekommt. Ohne Haken geht sie an den
  Pflicht-Verteiler. Eine Lage wird gemeldet, wenn sie beginnt und wenn sie behoben ist,
  Kritisches und Lagen der Flotte zusätzlich einmal täglich. Höchstens {{ n.per_hour }} Mails je Stunde.</p>
  <form method="post" action="/nachrichten/benachrichtigungen{{ q }}">
  <table class="list"><tr><th>Kategorie</th>{% for nm in n.names %}<th>{{ nm }}</th>{% endfor %}<th>Betreff</th><th>nur im Bericht</th></tr>
  {% for r in n.rows if r.is_cat %}<tr><td><strong>{{ r.word }}</strong></td>
    {% for nm in n.names %}<td><input type="checkbox" name="r__{{ r.key }}" value="{{ nm }}"{% if nm in r.lists %} checked{% endif %}></td>{% endfor %}
    <td><input name="s__{{ r.key }}" value="{{ r.subject }}" maxlength="160" placeholder="je Art"></td>
    <td>{% if r.can_report %}<input type="checkbox" name="d__{{ r.key }}" value="report"{% if r.report %} checked{% endif %}>{% else %}<span class="muted">immer sofort</span>{% endif %}</td></tr>{% endfor %}
  </table>
  <details{% if n.rows|selectattr("lists")|rejectattr("is_cat")|list %} open{% endif %}><summary>Einzelne Arten abweichend zuordnen</summary>
  <table class="list"><tr><th>Art</th><th>Kategorie</th>{% for nm in n.names %}<th>{{ nm }}</th>{% endfor %}<th>Betreff</th><th>nur im Bericht</th></tr>
  {% for r in n.rows if not r.is_cat %}<tr><td>{{ r.word }}{% if r.from_tenant %}<br><small class="muted">von den Mandanten — nur mit eigenem Haken</small>{% endif %}</td>
    <td>{{ r.cat }}</td>
    {% for nm in n.names %}<td><input type="checkbox" name="r__{{ r.key }}" value="{{ nm }}"{% if nm in r.lists %} checked{% endif %}></td>{% endfor %}
    <td><input name="s__{{ r.key }}" value="{{ r.subject }}" maxlength="160" placeholder="{{ r.default }}"></td>
    <td>{% if r.can_report %}<input type="checkbox" name="d__{{ r.key }}" value="report"{% if r.report %} checked{% endif %}>{% else %}<span class="muted">immer sofort</span>{% endif %}</td></tr>{% endfor %}
  </table>
  {% if n.later %}<p class="muted">Noch nicht gebaut: {% for k, w in n.later.items() %}{{ w }}{{ "; " if not loop.last }}{% endfor %}.</p>{% endif %}
  </details>
  <p class="muted">Platzhalter im Betreff: <code>{{ n.placeholders }}</code>.
     „Nur im Bericht“: keine Mail, die Meldung steht im Wochenbericht (Reiter Berichte).
     Jede verschickte Mail steht dort ohnehin. Kritisches, eine volle Platte und eine
     ausgefallene Instanz gehen immer sofort raus.</p>
  <button class="btn">Zuordnung speichern</button>
  </form>
</div>
{% endif %}

{% if tab == "berichte" %}
{% set r = f.reports %}
<div class="card">
  <h2>Wochenberichte</h2>
  {% if not r.routed %}
  <p class="muted">Dieser Mandant bekommt noch keinen Wochenbericht. Unter
     <a href="/nachrichten{{ tq }}tab=meldungen">Benachrichtigungen</a> der Art
     „Wochenbericht“ einen Verteiler zuordnen — dann kommt er jede Woche.</p>
  {% endif %}
  {% if r.weeks %}
  <p>{% for w in r.weeks[:12] %}<a class="rowaction{% if w == r.week %} active{% endif %}"
     href="/nachrichten{{ tq }}tab=berichte&woche={{ w }}">{{ w.replace('-W', ' · KW ') }}</a> {% endfor %}</p>
  {% else %}
  <p class="muted">Noch kein Bericht. Der erste kommt {% for k, w in r.days if k == r.day %}am {{ w }}{% endfor %}
     um {{ r.at }} Uhr über die Vorwoche.</p>
  {% endif %}
</div>
{% if r.html %}<div class="card report">{{ r.html }}</div>{% endif %}
{% if f.is_node %}
<div class="card">
  <h2>Wann</h2>
  <form method="post" action="/nachrichten/berichte{{ q }}">
    <p><label>Tag <select name="day">{% for k, w in r.days %}<option value="{{ k }}"{% if k == r.day %} selected{% endif %}>{{ w }}</option>{% endfor %}</select></label>
       <label>Uhrzeit <input name="at" value="{{ r.at }}" pattern="[0-2][0-9]:[0-5][0-9]" style="max-width:7rem"></label>
       <label><input type="checkbox" name="enabled" value="on"{% if r.enabled %} checked{% endif %}> Wochenbericht verschicken</label></p>
    <p class="muted">Der Bericht fasst die Vorwoche zusammen: Ereignisse, alle verschickten Meldungen,
       Backups, gebremste Anfragen, Messwerte und Wachstum. Er geht an die Verteiler der Art
       „Wochenbericht“ (ohne Zuordnung an die Serverbesitzer).</p>
    <button class="btn">Speichern</button>
  </form>
</div>
{% endif %}
{% endif %}

{% if tab == "protokoll" %}
<div class="card">
  <h2>Zuletzt verschickt</h2>
  {% if n.log %}
  <table class="list"><tr><th>Zeit (UTC)</th><th>Meldung</th><th>Verteiler</th><th>An / Cc / Bcc</th><th>Ergebnis</th></tr>
  {% for e in n.log %}<tr><td>{{ e.when }}</td><td>{{ e.what }}{% if e.op %} <small>({{ e.op }})</small>{% endif %}{% if e.about %} <small class="muted">— {{ e.about }}</small>{% endif %}</td>
    <td>{{ e.lists }}</td><td>{{ e.n }}</td>
    <td>{% if e.bad %}<span class="err">{{ e.result }}</span>{% else %}{{ e.result }}{% endif %}<br><small class="muted">{{ e.said }}</small></td></tr>{% endfor %}
  </table>
  {% else %}<p class="muted">Noch nichts verschickt.</p>{% endif %}
</div>
{% endif %}

{% if tab == "mandanten" %}
<div class="card">
  <h2>Mandanten</h2>
  {% if f.rows %}
  <p class="muted">Womit jeder Mandant verschickt und welche Verteiler er hat — hier nur Namen und
  Anzahl der Einträge; die Adressen pflegt der Mandant.</p>
  <table class="list"><tr><th>Mandant</th><th>Realm</th><th>Postfach</th><th>Verteiler (Einträge)</th><th></th></tr>
  {% for r in f.rows %}<tr><td>{{ r.label }}</td><td>{{ "ja" if r.realm else "—" }}</td>
    <td>{{ r.uses }}</td><td>{{ r.lists }}</td>
    <td><a class="rowaction" href="/nachrichten?tenant={{ r.label }}">Ansehen</a></td></tr>{% endfor %}
  </table>
  {% else %}<p class="muted">Auf diesem Knoten gibt es außer dem Knoten selbst keinen Mandanten.</p>{% endif %}
</div>
{% endif %}
"""


@app.get("/nachrichten")
def messages_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, label, role = _messages_target()
    if tid is None:
        return role
    is_node = tid == default_tenant_id()
    named = role == "server_admin" and not is_node
    q = f"?tenant={quote(label)}" if named else ""
    return page(MESSAGES_BODY, "Nachrichten", "messages", label=label,
                f=_messages_facts(tid), q=q, tq=(q + "&" if q else "?"),
                tabs=MESSAGES_TABS_NODE if is_node else MESSAGES_TABS,
                tab=_messages_tab(is_node),
                msg=request.args.get("msg"), error=request.args.get("err"))


@app.post("/nachrichten/postausgang/<op>")
def messages_outgoing(op):
    """One button, one request through the spool; the host judges it again
    (RFC-0072 stage 2). The password goes into the request file (0600) and
    from there into the secret store -- the portal keeps nothing."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _messages_target()
    if tid is None:
        return role
    back = _messages_back(tid, label, role, "ausgang")
    joiner = "&"
    if op not in MAIL_OPS:
        return redirect(back, code=303)
    args = {}
    if role == "server_admin":
        args["tenant"] = tid          # only a server_admin names a tenant
    if op == "set":
        for k, mx in (("target", 300), ("sender", 254), ("from_name", 80),
                      ("reply_to", 254), ("user", 254), ("password", 512)):
            args[k] = (request.form.get(k) or "")[:mx]
            if k != "password":
                args[k] = args[k].strip()
    elif op == "test":
        args["to"] = (request.form.get("to") or "").strip()[:254]
    elif op == "remove" and not request.form.get("confirm"):
        return redirect(f"{back}{joiner}err=" + quote("Bitte bestätigen."), code=303)
    res = _queue_with_id(_uuid.uuid4().hex, "",
                         {"action": "mail", "op": op, "args": args},
                         MAIL_WAIT_SECONDS)
    if res is None:
        return redirect(f"{back}{joiner}err=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    key = "msg" if res.get("ok") else "err"
    return redirect(f"{back}{joiner}{key}=" + quote(str(res.get("message") or "")[:600]),
                    code=303)


NOTIFY_WAIT_SECONDS = 45
NOTIFY_LIST_OPS = ("set", "remove", "test")


def _notify_queue(tid, label, role, op, args, tab):
    back = _messages_back(tid, label, role, tab) + "&"
    if role == "server_admin":
        args["tenant"] = tid          # only a server_admin names a tenant
    res = _queue_with_id(_uuid.uuid4().hex, "", {"action": "notify", "op": op, "args": args},
                         NOTIFY_WAIT_SECONDS)
    if res is None:
        return redirect(f"{back}err=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    key = "msg" if res.get("ok") else "err"
    return redirect(f"{back}{key}=" + quote(str(res.get("message") or "")[:600]), code=303)


@app.post("/nachrichten/berichte")
def messages_reports():
    """The weekly report's day and hour (RFC-0083) -- the node's, so the
    server_admin's; the host checks it again."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _messages_target()
    if tid is None:
        return role
    return _notify_queue(tid, label, role, "report-settings",
                         {"day": (request.form.get("day") or "")[:3],
                          "at": (request.form.get("at") or "").strip()[:5],
                          "enabled": "on" if request.form.get("enabled") == "on" else "off"},
                         "berichte")


@app.post("/nachrichten/verteiler/<op>")
def messages_lists(op):
    """RFC-0080: a recipient list -- save, remove, test. One request each;
    the host judges it again from the actor's own record."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _messages_target()
    if tid is None:
        return role
    if op not in NOTIFY_LIST_OPS:
        return redirect(_messages_back(tid, label, role, "verteiler"), code=303)
    args = {"name": (request.form.get("name") or "").strip()[:40]}
    if op == "set":
        for k, mx in (("to", 4000), ("cc", 4000), ("bcc", 4000), ("prefix", 40)):
            args[k] = (request.form.get(k) or "")[:mx]
        word = "Server-Admins" if tid == default_tenant_id() else "Mandanten-Admins"
        for k in ("to", "cc", "bcc"):
            # the page's role word, written as the host reads it
            args[k] = args[k].replace(word, word.lower())
        op = "list-set"
    elif op == "remove":
        if not request.form.get("confirm"):
            return redirect(_messages_back(tid, label, role, "verteiler") + "&err="
                            + quote("Bitte bestätigen."), code=303)
        op = "list-remove"
    return _notify_queue(tid, label, role, op, args, "verteiler")


@app.post("/nachrichten/benachrichtigungen")
def messages_routes():
    """RFC-0080: the routing table. Only the lines that changed travel; the
    host checks every one of them again."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _messages_target()
    if tid is None:
        return role
    is_node = tid == default_tenant_id()
    scope = notify.scope_of(_notify_stored().get(tid), is_node)
    routes = {}
    for key in list(notify.CATEGORIES) + notify.types_for(is_node):
        lists = [x for x in request.form.getlist("r__" + key) if x in scope["lists"]]
        subject = (request.form.get("s__" + key) or "").strip()[:160]
        delivery = "report" if request.form.get("d__" + key) == "report" else "now"
        old = scope["routes"].get(key) or {}
        if (lists != (old.get("lists") or []) or subject != (old.get("subject") or "")
                or delivery != (old.get("delivery") or "now")):
            routes[key] = {"lists": lists, "subject": subject, "delivery": delivery}
    if not routes:
        return redirect(_messages_back(tid, label, role, "meldungen") + "&msg="
                        + quote("Nichts geändert."), code=303)
    return _notify_queue(tid, label, role, "route-set", {"routes": routes}, "meldungen")


# --- Destinationen (oaap.net.destinations 0.10 §2.7, oaap.core.portal 2.17) ----------
#
# The objects a tenant's apps may be bound to. A tenant_admin READS their own
# tenant's list (what exists, what it is bound to); a server_admin also adds,
# sets the secret and removes -- the same functions as `oaap destination`,
# queued through the spool and judged again by the host from the actor's own
# record. The secret travels in the request file (0600) into the secret store;
# this page never shows one and the portal keeps none. Writing a target stays
# the operator's (spec 2.7) -- unless the server_admin switched it on for this
# one tenant (2.7.1, oaap.core.tenant 1.7): then its tenant_admin adds https
# targets on public addresses and changes only what they added. The switch
# sits on this page, for the server_admin; the host judges both again.

DEST_WAIT_SECONDS = 90
DEST_OPS = ("add", "secret", "remove", "allow", "fingerprint", "ca", "sample", "check")
# RFC-0096 §3.3: what the host takes when a destination stores no check path
CHECK_SAP_PATH = "/sap/bc/ui2/start_up"
DEST_AUTH_WORDS = {"none": "keine", "basic": "Benutzer + Passwort", "bearer": "Bearer-Token",
                   "header": "eigene Kopfzeile", "principal_propagation": "Person durchreichen (Zertifikat)"}


def _destinations_facts(tid):
    try:
        with open(DESTINATIONS_FILE, encoding="utf-8") as f:
            dests = (json.load(f) or {}).get("destinations") or {}
    except (OSError, ValueError):
        dests = {}
    bound = {}
    for key, inst in sorted(load_instances().items()):
        if (inst.get("tenant") or default_tenant_id()) not in (tid,) and \
                tenant_id_by_label(inst.get("tenant") or "") != tid:
            continue
        for need, name in sorted((inst.get("destinations") or {}).items()):
            bound.setdefault(name, []).append(f"{key} (als {need})")
    rows = []
    for name, d in sorted((dests.get(tid) or {}).items()):
        t = d.get("target") or {}
        target = (t.get("direct") or (("über Tunnel " + t["via"]) if t.get("via") else "")
                  or (("über Tunnel-App " + t["through"]) if t.get("through") else ""))
        auth = (d.get("auth") or {})
        rows.append({"name": name, "kind": d.get("kind", ""), "target": target,
                     "auth": DEST_AUTH_WORDS.get(auth.get("type", "none"), auth.get("type", "")),
                     "has_secret": auth.get("type", "none") not in ("none", "principal_propagation"),
                     # 0.13 (L22): the pin and the claim rules, never the certificate
                     "pin": (auth.get("server_sha256") or "")[:16].upper(),
                     "claims": ", ".join(r_.get("name", "") for r_ in auth.get("user") or []),
                     # RFC-0096: the chain test's GET path as the host takes it
                     "check_path": (auth.get("check_path") or "" if "check_path" in auth else
                                    CHECK_SAP_PATH if auth.get("name_check") == "sap" else ""),
                     "mail": d.get("kind") == "smtp",
                     "bound": bound.get(name, []),
                     "allowed": bool(d.get("closed_allow")) if "closed_allow" in d else None,
                     "created": (d.get("created") or "")[:16], "by": d.get("created_by", ""),
                     "own": d.get("author") == "tenant_admin"})
    may = "destinations" in ((load_tenants().get(tid) or {}).get("tenant_admin_may") or [])
    return {"rows": rows, "may": may}


DESTINATIONS_BODY = """
<div class="pagehead"><h1>Destinationen{% if label %}: {{ label }}{% endif %}</h1></div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
<div class="card">
  <h2>Ziele dieses Mandanten</h2>
  <p class="muted">Eine Destination ist ein Ziel außerhalb der Apps — ein KI-Gateway, ein ERP, ein
  Mailserver. Eine App erreicht es nur, wenn es ihr zugeordnet ist: auf der Seite der Instanz,
  Reiter <strong>Netz &amp; Adressen</strong>, Abschnitt Destinationen, Knopf <strong>Zuordnen</strong>
  (auf der Kommandozeile heißt dasselbe <code>oaap destination bind</code>). Die Zugangsdaten
  bleiben bei der Plattform; diese Seite zeigt sie nie.</p>
  {% if f.rows %}
  <table class="list"><tr><th>Name</th><th>Ziel</th><th>Anmeldung</th><th>Zugeordnet</th>{% if admin or self_admin %}<th></th>{% endif %}</tr>
  {% for r in f.rows %}<tr>
    <td><code>{{ r.name }}</code><br><span class="muted">{{ r.kind }}{% if r.created %} · {{ r.created }}{% endif %}{% if r.own %} · vom Mandanten{% endif %}</span></td>
    <td>{{ r.target or "—" }}</td>
    <td>{{ r.auth }}{% if r.pin %}<br><span class="muted">gepinnt {{ r.pin }}…{% if r.claims %} · {{ r.claims }}{% endif %}</span>{% endif %}</td>
    <td>{% if r.bound %}{{ r.bound | join(", ") }}{% else %}<span class="muted">nichts</span>{% endif %}</td>
    {% if admin or self_admin %}<td>{% if r.mail %}<a class="rowaction" href="/nachrichten{{ q }}">auf „Nachrichten“</a>{% elif self_admin and not r.own %}<span class="muted">vom Betreiber angelegt</span>{% else %}
      {% if r.has_secret %}<details><summary class="rowaction">Geheimnis setzen</summary>
        <form method="post" action="/destinationen/secret{{ q }}">
          <input type="hidden" name="name" value="{{ r.name }}">
          <p><label>Neuer Wert<input type="password" name="secret" autocomplete="new-password" required></label></p>
          <button class="btn">Setzen</button></form></details>{% endif %}
      {% if not r.bound %}<form method="post" action="/destinationen/remove{{ q }}" style="margin-top:.4rem">
          <input type="hidden" name="name" value="{{ r.name }}">
          <label><input type="checkbox" name="confirm" value="1"> wirklich</label>
          <button class="btn secondary">Entfernen</button></form>{% else %}<span class="muted">erst lösen, dann entfernen</span>{% endif %}
    {% endif %}</td>{% endif %}
  </tr>{% endfor %}
  </table>
  {% else %}<p class="muted">Dieser Mandant hat keine Destination.</p>{% endif %}
  {% if not admin and not self_admin %}<p class="muted">Anlegen kann eine Destination der Betreiber des Knotens
  (Server-Admin) — auf dieser Seite oder mit <code>oaap destination add</code>. Er kann es diesem
  Mandanten auch selbst erlauben.</p>{% endif %}
</div>
{% if switch %}
<div class="card">
  <h2>Einstellung des Mandanten</h2>
  <form method="post" action="/destinationen/allow{{ q }}">
    <input type="hidden" name="on" value="{{ '0' if f.may else '1' }}">
    <p>Der Mandanten-Admin <b>{{ "darf" if f.may else "darf nicht" }}</b> Destinationen selbst anlegen.
    <button class="btn secondary">{{ "Nicht mehr erlauben" if f.may else "Erlauben" }}</button></p>
  </form>
  <p class="muted">Erlaubt legt er nur <code>https</code>-Ziele auf öffentlichen Adressen an und ändert nur,
  was er selbst angelegt hat — kein <code>tcp</code>, kein Tunnel, keine internen Adressen. Was nach dem
  Speichern noch bleibt: ein Name, der später auf eine interne Adresse zeigt. Dann scheitert die
  Verbindung an der Zertifikatsprüfung des Gateways. Wer das nicht will, lässt es aus. Nimmt man die
  Erlaubnis zurück, bleiben seine Destinationen und funktionieren weiter.</p>
</div>
{% endif %}
{% if self_admin %}
<div class="card">
  <h2>Destination anlegen</h2>
  <form method="post" action="/destinationen/add">
    <input type="hidden" name="kind" value="http">
    <p><label>Name (klein, Ziffern, Bindestrich)<input name="name" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]"></label></p>
    <p><label>Ziel<input name="target" required pattern="https://.+" placeholder="https://host[:port][/basis]"></label></p>
    <p><label>Anmeldung<select name="auth">
      <option value="none">keine</option><option value="bearer">Bearer-Token</option>
      <option value="basic">Benutzer + Passwort</option><option value="header">eigene Kopfzeile</option></select></label></p>
    <p><label>Benutzer (bei Benutzer + Passwort)<input name="user"></label></p>
    <p><label>Name der Kopfzeile (bei eigener Kopfzeile)<input name="header" placeholder="X-Api-Key"></label></p>
    <p><label>Geheimnis (Passwort, Token oder Wert der Kopfzeile)<input type="password" name="secret" autocomplete="new-password"></label></p>
    <button class="btn">Anlegen</button>
  </form>
  <p class="muted">Der Betreiber hat diesem Mandanten das Anlegen erlaubt: nur <code>https</code>, und der Name muss
  auf öffentliche Adressen zeigen — der Knoten prüft das beim Speichern. Ändern und entfernen kannst du
  nur, was du selbst angelegt hast. Personen durchreichen (Zertifikat): eigene Karte unten.</p>
</div>
{% endif %}
{% if admin %}
<div class="card">
  <h2>Destination anlegen</h2>
  <form method="post" action="/destinationen/add{{ q }}">
    <p><label>Name (klein, Ziffern, Bindestrich)<input name="name" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]"></label></p>
    <p><label>Art<select name="kind"><option value="http">http (über das Gateway, Proxy)</option>
      <option value="tcp">tcp (Übergabe: Adresse und Zugangsdaten in der App)</option></select></label></p>
    <p><label>Ziel<input name="target" required list="through-list"
       placeholder="https://host[:port][/basis], tcp://host:port, via:&lt;tunnel&gt;/&lt;angebot&gt;, through:&lt;instanz&gt;/&lt;ziel&gt;"></label></p>
    {% if through or via %}<datalist id="through-list">{% for t in through + via %}<option value="{{ t }}">{% endfor %}</datalist>{% endif %}
    {% if through %}<p class="muted" style="margin-top:-.4rem">Tunnel-Ziele dieses Mandanten (RFC-0060):
      {% for t in through %}<code>{{ t }}</code>{% if not loop.last %}, {% endif %}{% endfor %}
      — Art <code>http</code>.</p>{% endif %}
    {% if via %}<p class="muted" style="margin-top:-.4rem">Angebote innerer Knoten über den
      <a href="/connector">Connector</a>:
      {% for t in via %}<code>{{ t }}</code>{% if not loop.last %}, {% endif %}{% endfor %}
      — Art <code>http</code>; die Anmeldung beim Ziel (etwa der API-Schlüssel) trägt die Destination.</p>{% endif %}
    <p><label>Anmeldung<select name="auth">
      <option value="none">keine</option><option value="bearer">Bearer-Token</option>
      <option value="basic">Benutzer + Passwort</option><option value="header">eigene Kopfzeile</option></select></label></p>
    <p><label>Benutzer (bei Benutzer + Passwort)<input name="user"></label></p>
    <p><label>Name der Kopfzeile (bei eigener Kopfzeile)<input name="header" placeholder="X-Api-Key"></label></p>
    <p><label>Geheimnis (Passwort, Token oder Wert der Kopfzeile)<input type="password" name="secret" autocomplete="new-password"></label></p>
    <button class="btn">Anlegen</button>
  </form>
  <p class="muted">Dieselben Prüfungen wie <code>oaap destination add</code>: Ziele in den eigenen Netzen des
  Knotens werden abgewiesen. Personen durchreichen (Zertifikat) hat eine eigene Karte unten.
  Für einen geschlossenen Mandanten liest der Knoten ein KI-Gateway beim Anlegen
  und erlaubt nur Ampel grün.</p>
</div>
{% endif %}
{% if f.rows | selectattr("pin") | list %}
<div class="card">
  <h2>Für das Ziel: Zertifizierungsstelle und Muster</h2>
  <p class="muted">Das Ziel einer Destination „Person durchreichen“ vertraut der Zertifizierungsstelle
  dieses Mandanten (SAP: in STRUST in die Zertifikatsliste des SSL-Servers importieren) und ordnet
  ihre Zertifikate mit einer Regel einem Benutzer zu (SAP: CERTRULE, aus einem Musterzertifikat
  genau dieser Stelle). Beides ist öffentlich, ohne Schlüssel.</p>
  <form method="post" action="/destinationen/ca{{ q }}" style="display:inline">
    <button class="btn secondary">Zertifizierungsstelle laden</button></form>
  <form method="post" action="/destinationen/sample{{ q }}" style="display:inline;margin-left:.6rem">
    <label>Muster für<input name="sample" value="MUSTER" maxlength="12" pattern="[A-Za-z0-9_]{1,12}" style="width:9rem"></label>
    <button class="btn secondary">Musterzertifikat laden</button></form>
  <p class="muted">Das Muster gilt eine Stunde und genügt, um die Regel anzulegen.</p>
</div>
{% endif %}
{% if f.rows | selectattr("pin") | list %}
<div class="card" id="kette">
  <h2>Kette prüfen</h2>
  <p class="muted">Meldet sich am Ziel als Prüfbenutzer <code>OAAP_CHECK</code> an — nie als eine
  Person — mit einem Zertifikat der Zertifizierungsstelle dieses Mandanten, ruft einmal den Prüfpfad
  auf und sagt, welches Glied der Kette hält: erreichbar, Serverzertifikat = Pin, CA vertraut,
  Zuordnung zu einem Benutzer, Benutzer. Die Antwort des Ziels zeigt die Seite nicht. Im Ziel muss
  es den Benutzer <code>OAAP_CHECK</code> geben, <strong>ohne jede Berechtigung</strong>. Nach jeder
  Wartung oder jedem Neustart des Ziels wiederholen.</p>
  {% if chain %}<pre style="white-space:pre-wrap">{{ chain.lines | join("\n") }}</pre>{% endif %}
  {% for r in f.rows if r.pin %}
  <form method="post" action="/destinationen/check{{ q }}#kette" style="margin-top:.5rem">
    <input type="hidden" name="name" value="{{ r.name }}">
    <code>{{ r.name }}</code>
    {% if admin or (self_admin and r.own) %}<label style="display:inline">Prüfpfad
      <input name="check_path" value="{{ r.check_path }}" maxlength="300" placeholder="leer = ohne" style="width:18rem"></label>
    {% else %}<span class="muted">Prüfpfad {{ r.check_path or "—" }}</span>{% endif %}
    <button class="btn secondary">Kette prüfen</button>
  </form>{% endfor %}
</div>
{% endif %}
{% if admin or self_admin %}
<div class="card" id="person">
  <h2>Destination mit Person durchreichen (Zertifikat)</h2>
  <p class="muted">Die App ruft das Ziel als die angemeldete Person auf: Die Plattform stellt bei jedem
  Aufruf ein kurzlebiges Zertifikat für deren Benutzer im Ziel aus (etwa den SAP-Benutzer aus dem
  Anmeldedienst). Das Ziel muss dafür der Zertifizierungsstelle dieses Mandanten vertrauen
  (SAP: STRUST und CERTRULE). Anleitung: „Ein SAP-System für die Anmeldung als Person vorbereiten“
  in der Hilfe.</p>
  {% if not pin %}
  <form method="post" action="/destinationen/fingerprint{{ q }}">
    <p><label>Name (klein, Ziffern, Bindestrich)<input name="name" required pattern="[a-z0-9][a-z0-9-]{0,38}[a-z0-9]"></label></p>
    <p><label>Ziel<input name="target" required pattern="https://.+" placeholder="https://host:port"></label></p>
    <button class="btn">1. Zertifikat des Ziels lesen</button>
  </form>
  <p class="muted">Schritt 1 speichert nichts. Er zeigt den Fingerabdruck des Zertifikats, das das Ziel
  jetzt vorzeigt; Schritt 2 pinnt genau dieses.</p>
  {% else %}
  <table class="mini">
    <tr><th>Ziel</th><td><code>{{ pin.host }}</code></td></tr>
    <tr><th>SHA-256</th><td><code style="word-break:break-all">{{ pin.shown }}</code></td></tr>
    {% if pin.subject %}<tr><th>Inhaber</th><td>{{ pin.subject }}</td></tr>{% endif %}
    {% if pin.issuer %}<tr><th>Aussteller</th><td>{{ pin.issuer }}{% if pin.issuer == pin.subject %} <span class="muted">(selbst signiert)</span>{% endif %}</td></tr>{% endif %}
    {% if pin.not_after %}<tr><th>Gültig bis</th><td>{{ pin.not_after }}</td></tr>{% endif %}
    {% if pin.bits %}<tr><th>Schlüssel</th><td>{{ pin.bits }} Bit{% if pin.bits < 2048 %} — <strong>schwach</strong>, wird nur gepinnt angenommen{% endif %}</td></tr>{% endif %}
  </table>
  <form method="post" action="/destinationen/add{{ q }}">
    <input type="hidden" name="kind" value="http">
    <input type="hidden" name="auth" value="principal_propagation">
    <input type="hidden" name="name" value="{{ pin_name }}">
    <input type="hidden" name="target" value="{{ pin_target }}">
    <input type="hidden" name="accept_sha256" value="{{ pin.fingerprint }}">
    <p>Name <code>{{ pin_name }}</code>, Ziel <code>{{ pin_target }}</code></p>
    <p><label>Benutzer im Ziel aus dem Merkmal (Claim)<input name="claims" value="sap_user"></label></p>
    <p><label><input type="checkbox" name="name_check" value="sap" checked> SAP-Regeln für den Benutzernamen (A–Z, 0–9, _, höchstens 12)</label></p>
    <p><label>Gültigkeit eines Zertifikats in Minuten (1–60)<input name="lifetime" value="10" inputmode="numeric"></label></p>
    <p><label>Prüfpfad für „Kette prüfen“ (leer = ohne)<input name="check_path" value="/sap/bc/ui2/start_up" maxlength="300"></label></p>
    <p><label>Nur falls der Knoten nicht lesen kann, wer das Merkmal ändern darf: wer hat von Hand geprüft, dass nur Administratoren es ändern, und wie?<input name="unchecked_claim" maxlength="200"></label></p>
    <p><label class="checkline"><input type="checkbox" name="compared" value="1" required>
      Ich habe den Fingerabdruck mit dem Administrator des Ziels verglichen (SAP: STRUST, eigenes
      Zertifikat des SSL-Servers), er stimmt.</label></p>
    <button class="btn">2. Anlegen und Zertifikat pinnen</button>
    <a class="btn secondary" href="/destinationen{{ q }}#person">Abbrechen</a>
  </form>
  <p class="muted">Gepinnt heißt: Die Plattform redet für diese Destination nur mit genau diesem
  Zertifikat. Zeigt das Ziel inzwischen ein anderes, wird nichts angelegt. Danach: die Destination
  einer Instanz zuordnen und dort „trägt die angemeldete Person“ ankreuzen.</p>
  {% endif %}
</div>
{% endif %}
"""


def _destinations_target():
    """Like the page Nachrichten: a tenant_admin reads their own tenant, a
    server_admin names one with ?tenant= (without it, the node's)."""
    return _messages_target()


@app.get("/destinationen")
def destinations_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, label, role = _destinations_target()
    if tid is None:
        return role
    return _destinations_render(tid, label, role, request.args.get("msg"),
                                request.args.get("err"))


def _destinations_render(tid, label, role, msg, error, pin=None, pin_name="", pin_target="",
                         chain=None):
    named = role == "server_admin" and tid != default_tenant_id()
    f = _destinations_facts(tid)
    return page(DESTINATIONS_BODY, "Destinationen", "destinations",
                pin=pin, pin_name=pin_name, pin_target=pin_target, chain=chain,
                label=(label if tid != default_tenant_id() else ""),
                f=f, admin=role == "server_admin",
                self_admin=role == "tenant_admin" and f["may"], switch=named,
                through=(_through_suggestions(tid) if role == "server_admin" else []),
                via=(_via_suggestions(tid) if role == "server_admin" else []),
                q=(f"?tenant={quote(label)}" if named else ""),
                msg=msg, error=error)


@app.post("/destinationen/<op>")
def destinations_post(op):
    """One button, one request; the host asks the role again (server_admin)
    and runs the same function as the command line."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _destinations_target()
    if tid is None:
        return role
    named = role == "server_admin" and tid != default_tenant_id()
    back = "/destinationen" + (f"?tenant={quote(label)}" if named else "")
    joiner = "&" if "?" in back else "?"
    # 2.7.1: a tenant_admin whom the server_admin allowed it -- but never the
    # switch itself. The host asks both questions again.
    may = role == "tenant_admin" and _destinations_facts(tid)["may"] and op != "allow"
    # 0.13 (L22): the CA's public half and a sample -- for the tenant's own
    # tenant_admin as well; the host asks again.
    may = may or (role == "tenant_admin" and op in ("ca", "sample", "check"))
    if role != "server_admin" and not may:
        return ("Zugriff verweigert: Destinationen anlegen und ändern ist Sache des "
                "Server-Admins (oaap.net.destinations 2.7).", 403)
    if op not in DEST_OPS:
        return redirect(back, code=303)
    args = {"tenant": tid, "name": (request.form.get("name") or "").strip()[:40]}
    if op == "allow":
        args = {"tenant": tid, "on": request.form.get("on") == "1"}
    if op == "fingerprint":
        args["target"] = (request.form.get("target") or "").strip()[:500]
    if op == "sample":
        args["sample"] = (request.form.get("sample") or "MUSTER").strip()[:12]
    if op in ("check", "add") and "check_path" in request.form:
        args["check_path"] = (request.form.get("check_path") or "").strip()[:300]
    if op == "add":
        for k, mx in (("kind", 8), ("target", 500), ("auth", 24), ("user", 254), ("header", 80),
                      ("accept_sha256", 100), ("claims", 200), ("name_check", 8),
                      ("lifetime", 4), ("unchecked_claim", 200), ("compared", 2)):
            args[k] = (request.form.get(k) or "").strip()[:mx]
        args["secret"] = (request.form.get("secret") or "")[:4096]
    elif op == "secret":
        args["secret"] = (request.form.get("secret") or "")[:4096]
    elif op == "remove" and not request.form.get("confirm"):
        return redirect(f"{back}{joiner}err=" + quote("Bitte „wirklich“ ankreuzen."), code=303)
    res = _queue_with_id(_uuid.uuid4().hex, "",
                         {"action": "destination-admin", "op": op, "args": args},
                         DEST_WAIT_SECONDS)
    if res is None:
        return redirect(f"{back}{joiner}err=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    if op in ("ca", "sample") and res.get("ok") and isinstance(res.get("detail"), dict):
        d_ = res["detail"]
        fname = _re.sub(r"[^A-Za-z0-9._-]", "_", str(d_.get("file") or "oaap.crt"))[:80]
        resp = make_response(str(d_.get("pem") or ""))
        resp.headers["Content-Type"] = "application/x-x509-ca-cert"
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp
    if op == "check" and res.get("ok") and isinstance(res.get("detail"), dict):
        # RFC-0096: the same page with the result, link by link
        d_ = res["detail"]
        lines = [str(x)[:400] for x in (d_.get("lines") or [])][:20]
        return _destinations_render(tid, label, role,
                                    str(res.get("message") or "")[:600] if d_.get("ok") else None,
                                    None if d_.get("ok") else str(res.get("message") or "")[:600],
                                    chain={"lines": lines})
    if op == "fingerprint" and res.get("ok") and isinstance(res.get("detail"), dict):
        # 0.13 (L22) step 1 answered: the same page, with what to compare
        # and the form that pins it. Nothing is stored yet.
        return _destinations_render(tid, label, role, str(res.get("message") or "")[:600], None,
                                    pin=res["detail"], pin_name=args["name"],
                                    pin_target=args["target"])
    key = "msg" if res.get("ok") else "err"
    return redirect(f"{back}{joiner}{key}=" + quote(str(res.get("message") or "")[:600]), code=303)


# --- Abfluss: every way out of a tenant (RFC-0068 §5, §6) -------------------
#
# The page reads the view the host writes (egress-view.json), the same facts
# `oaap tenant egress <label>` prints. A tenant_admin sees their own tenant
# and may close it; opening, exceptions and allowed targets are the server
# admin's, each with a reason. Every button queues one act (action `egress`)
# and the host judges the role again from the actor's own record: the button
# is not the boundary.
EGRESS_VIEW_FILE = "/apps-registry/egress-view.json"
EGRESS_OPS = ("close", "open", "except", "end-exception", "allow", "disallow")
_EGRESS_NAME = _re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")


def _egress_view():
    try:
        with open(EGRESS_VIEW_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _egress_target():
    """(tenant_id, label, role) or (None, None, refusal). A tenant_admin
    reads their own tenant; a label naming another one is answered as a
    tenant that does not exist."""
    role, mine = caller_scope()
    want = (request.values.get("tenant") or "").strip().lower()
    tid = tenant_id_by_label(want) if want else mine
    if not tid or tid not in load_tenants() or (role != "server_admin" and tid != mine):
        return None, None, ("Diesen Mandanten gibt es auf diesem Knoten nicht.", 404)
    return tid, load_tenants()[tid].get("label", ""), role


EGRESS_BODY = """
<div class="pagehead"><h1>Abfluss: {{ label }}</h1></div>
""" + BUILD_BANNER + """
{% if not f %}
<div class="card"><p>Der Knoten hat diese Seite noch nicht geschrieben. Sie kommt mit
dem nächsten Minutenlauf; am Knoten zeigt <code>sudo oaap tenant egress {{ label }}</code>
dasselbe sofort.</p></div>
{% else %}
<div class="card">
  {% if f.closed %}
  <p><span class="badge">GESCHLOSSEN</span> seit {{ f.since }}, von {{ f.by }}.
  Die Instanzen dieses Mandanten erreichen nichts außerhalb des Knotens, nur die
  erlaubten Ziele unten (Abschnitt 2).</p>
  {% else %}
  <p><span class="badge off">offen</span>{% if f.since %} seit {{ f.since }}, von {{ f.by }}{% endif %}.
  {% if f.reason %}Begründung: {{ f.reason }}.{% endif %}
  Die Instanzen dieses Mandanten erreichen alles, was dieser Knoten erreicht.</p>
  {% endif %}
  {% if f.closed and node_rule is sameas false %}
  <p class="err">Die Knotenregel fehlt (RFC-0068 §3.2). Der Knoten setzt sie im
  nächsten Minutenlauf wieder; bis dahin stoppt er jede geschlossene Instanz.</p>
  {% endif %}
  <p class="muted">Stand {{ written }}, jede Minute vom Knoten neu gelesen.
  Am Knoten dasselbe: <code>sudo oaap tenant egress {{ label }}</code>.</p>
</div>

<div class="card">
  <h2>Schalten</h2>
  {% if not f.closed %}
  <p>Schließen heißt: kein Weg mehr hinaus außer über erlaubte Ziele. Das stoppt,
  verschiebt und startet neu: {{ movers|join(", ") or "nichts" }}.</p>
  {% if f.close_blockers %}
  <p class="err">Erst zu klären, sonst wird nichts geschlossen:</p>
  <ul>{% for b in f.close_blockers %}<li>{{ b }}</li>{% endfor %}</ul>
  {% endif %}
  <form method="post" action="/tenant/egress/close">
    <input type="hidden" name="tenant" value="{{ label }}">
    <label class="checkline"><input type="checkbox" name="confirm" value="1" required>
    Ja, die Instanzen werden dafür kurz gestoppt.</label>
    <button {% if f.close_blockers %}disabled{% endif %}>Mandant schließen</button>
  </form>
  {% elif is_server_admin %}
  <form method="post" action="/tenant/egress/open">
    <input type="hidden" name="tenant" value="{{ label }}">
    <label>Begründung, in Worten, die der Mandant lesen kann
      <input type="text" name="reason" required maxlength="300"></label>
    <label class="checkline"><input type="checkbox" name="confirm" value="1" required>
    Ja, das stoppt, verschiebt und startet neu: {{ movers|join(", ") or "nichts" }}.</label>
    <button>Mandant öffnen</button>
  </form>
  {% else %}
  <p class="muted">Öffnen, eine Instanz ausnehmen und ein Ziel erlauben darf nur der
  Betreiber dieses Knotens, jeweils mit Begründung. Das Versprechen soll nicht von
  dem Konto zurückgenommen werden können, das am ehesten darum gebeten wird
  (RFC-0068 §6). Jede dieser Handlungen steht im Protokoll des Mandanten.</p>
  {% endif %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>1. Instanzen mit Ausnahme</h2>
  {% for i in f.instances if i.exception %}
  <p><strong>{{ i.name }}</strong>: {{ i.exception.reason }}
    <small class="muted">(von {{ i.exception.by }}, seit {{ i.exception.since }})</small></p>
    {% if is_server_admin %}
    <form method="post" action="/tenant/egress/end-exception">
      <input type="hidden" name="tenant" value="{{ label }}">
      <input type="hidden" name="instance" value="{{ i.key }}">
      <label class="checkline"><input type="checkbox" name="confirm" value="1" required>
      Ja, {{ "sie wird dafür neu gestartet" if f.closed else "sie wird beim Schließen mit verschoben" }}.</label>
      <button>Ausnahme beenden</button></form>
    {% endif %}
  {% else %}<p class="muted">keine</p>{% endfor %}
  {% if is_server_admin and exceptable %}
  <form method="post" action="/tenant/egress/except">
    <input type="hidden" name="tenant" value="{{ label }}">
    <label>Instanz <select name="instance" required>
      {% for i in exceptable %}<option value="{{ i.key }}">{{ i.name }}</option>{% endfor %}
    </select></label>
    <label>Begründung <input type="text" name="reason" required maxlength="300"></label>
    <label class="checkline"><input type="checkbox" name="confirm" value="1" required>
    Ja, {{ "die Instanz wird dafür neu gestartet" if f.closed else "die Instanz bleibt beim Schließen offen" }}.</label>
    <button>Ausnehmen</button>
  </form>
  <p class="muted">Eine Generalprobe hat nie eine Ausnahme: sie hält eine Kopie der
  Produktivdaten.</p>
  {% endif %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>2. Erlaubte Ziele und wer daran gebunden ist</h2>
  {% if f.allowed %}
  <table>
    <tr><th>Ziel</th><th>Begründung</th><th>Gelesen</th><th>Gebunden</th><th></th></tr>
    {% for d in f.allowed %}
    <tr><td><strong>{{ d.name }}</strong><br><small class="muted">{{ d.target }}</small></td>
      <td>{{ d.reason }}<br><small class="muted">von {{ d.by }}, seit {{ d.since }}</small></td>
      <td><span class="{{ 'err' if d.read_bad }}">{{ d.read }}</span></td>
      <td>{{ d.bound|join(", ") or "nichts" }}</td>
      <td>{% if is_server_admin and not d.bound %}
        <form method="post" action="/tenant/egress/disallow">
          <input type="hidden" name="tenant" value="{{ label }}">
          <input type="hidden" name="destination" value="{{ d.name }}">
          <button>Nicht mehr erlauben</button></form>{% endif %}</td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">keine</p>{% endif %}
  {% if f.other_bindings %}
  <p>Andere Bindungen, von Instanzen, die nicht geschlossen sind:</p>
  <ul>{% for b in f.other_bindings %}<li>{{ b.instance }}: {{ b.need }} → {{ b.destination }}{% if b.target %}, {{ b.target }}{% endif %}</li>{% endfor %}</ul>
  {% endif %}
  {% if is_server_admin and f.allowable %}
  <form method="post" action="/tenant/egress/allow">
    <input type="hidden" name="tenant" value="{{ label }}">
    <label>Destination <select name="destination" required>
      {% for d in f.allowable %}<option value="{{ d.name }}">{{ d.name }} ({{ d.target }})</option>{% endfor %}
    </select></label>
    <label>Begründung <input type="text" name="reason" required maxlength="300"></label>
    <p class="muted">Vor dem Erlauben liest der Knoten das Ziel mit dem Schlüssel der
    Destination. Ein OAAP-KI-Gateway wird nur erlaubt, wenn der Schlüssel höchstens
    „green“ darf. Ein Ziel, das nicht antwortet, wird nicht erlaubt.</p>
    <button>Erlauben</button>
  </form>
  {% endif %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>3. Links zu einem anderen Mandanten oder einer offenen Instanz</h2>
  {% for x in f.links %}<p>{{ x.instance }} ↔ {{ x.partner }}:
    {{ "Instanz eines anderen Mandanten" if x.kind == "tenant" else "eine offene Instanz, sie kann Daten weitergeben" }}</p>
  {% else %}<p class="muted">keine</p>{% endfor %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>4. Öffentliche Pfade: wer fragt, bekommt eine Antwort, ohne Anmeldung</h2>
  {% for x in f.public %}<p>{{ x.instance }}: {% for p in x.paths %}<code>{{ p }}</code> {% endfor %}</p>
  {% else %}<p class="muted">keine</p>{% endfor %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>5. Fernzugänge</h2>
  {% for r in f.access %}<p>{{ r.instance }}: {{ r.shape }} für {{ r.holder }}, bis {{ r.expires }}</p>
  {% else %}<p class="muted">keine</p>{% endfor %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>6. KI: welche Instanz welches Licht nutzt</h2>
  {% for x in f.ai %}<p>{{ x.instance }}: {{ x.need }} → {{ x.destination }}, ein OAAP-KI-Gateway,
    Licht des Schlüssels <strong>{{ x.ceiling }}</strong> <small class="muted">(gelesen {{ x.at }})</small></p>{% endfor %}
  {% for x in f.ai_links %}<p>{{ x.instance }} ↔ {{ x.partner }}: ein KI-Gateway über einen Link,
    mit einem Schlüssel, den die App hält; sein Licht ist hier nicht zu sehen.</p>{% endfor %}
  <p class="muted">Eine KI wird nur als OAAP-KI-Gateway hinter einer Destination erkannt;
  jedes andere Ziel ist das, was seine Erlaubnis sagt.</p>
</div>

<div class="card" style="overflow-x:auto">
  <h2>7. Sicherungen</h2>
  {% for line in f.backups %}<p>{{ line }}</p>{% endfor %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>8. Fehler</h2>
  {% for line in f.faults %}<p class="err">{{ line }}</p>
  {% else %}<p class="muted">keine</p>{% endfor %}
</div>

<div class="card">
  <h2>Was diese Regel nicht tut</h2>
  <p>Eine Person kann hinauskopieren, was sie lesen kann. Ein öffentlicher Pfad liefert,
  was die App liefert. Eine mitarbeitende Instanz, erreicht über einen öffentlichen Pfad
  oder einen Link, kann Daten weitergeben. Eine Sicherung außer Haus verlässt den
  Knoten. Das Gateway kann nicht erkennen, was eine Anfrage trägt.</p>
</div>
{% endif %}
"""


# ---------------------------------------------- Flotte: Preisgabe (RFC-0087 §4)
# How much the status document says about this node's tenants. The page
# reads the settings file (read-only mount) and writes through the spool;
# the host judges role and tenant again from the actor's record.

FLEET_LEVEL_TEXT = {
    "count": ("Nur Anzahl",
              "Der Mandant zählt nur in der Zahl der Mandanten. Seine Instanzen und "
              "Verbindungen tragen keinen Mandanten, eine Destination erscheint als "
              "Pseudonym, gebundene Instanzen nur als Zahl."),
    "pseudonym": ("Pseudonym",
                  "Der Mandant erscheint unter einer festen Kennung (m-…), seine "
                  "Destinationen und externen Ziele ebenso. Die Kennungen entstehen "
                  "mit einem Geheimnis dieses Knotens und lassen sich zwischen "
                  "Knoten nicht verknüpfen."),
    "names": ("Namen",
              "Der Mandant erscheint mit seinem Kurznamen, seine Destinationen und "
              "externen Ziele mit ihren Namen."),
}

FLEET_BODY = """
<div class="pagehead"><h1>Flotte</h1></div>
""" + BUILD_BANNER + """
<div class="card">
  <h2>Was der Knoten über seine Mandanten preisgibt</h2>
  <p>Das gilt für das Statusdokument dieses Knotens: das, was eine Zentrale mit einem
  Flottenschlüssel liest oder was der Knoten selbst an seine Zentrale schickt. Adressen,
  Pfade, Schlüssel und Fehlertexte stehen auf keiner Stufe darin.</p>
  <table class="mini"><tbody>
  {% for lv in levels %}<tr><th>{{ texts[lv][0] }}</th><td>{{ texts[lv][1] }}</td></tr>{% endfor %}
  </tbody></table>
  <p class="muted">Instanznamen verlassen den Knoten auf jeder Stufe, wie bisher, und
  enthalten oft das Mandantenkürzel (zum Beispiel <code>cls-viewer</code>). Diese Seite
  versteckt sie nicht; das wäre eine eigene Entscheidung.</p>
</div>

<div class="card">
  <h2>Obergrenze des Knotens</h2>
  <p>Kein Mandant gibt mehr preis als die Obergrenze:
  <strong>{{ texts[v.ceiling][0] }}</strong>{% if not v.ceiling_set %} (Vorgabe, noch
  nicht festgelegt){% endif %}.</p>
  {% if is_server_admin %}
  <form method="post" action="/flotte">
    <input type="hidden" name="op" value="ceiling">
    <label>Neue Obergrenze
      <select name="level">
      {% for lv in levels %}<option value="{{ lv }}" {% if lv == v.ceiling %}selected{% endif %}>{{ texts[lv][0] }}</option>{% endfor %}
      </select></label>
    <button>Obergrenze setzen</button>
  </form>
  <p class="muted">Senken wirkt sofort für alle Mandanten darüber; ihre eigene Wahl bleibt
  gespeichert und gilt wieder, wenn die Obergrenze steigt. Jede Änderung steht im
  Flottenprotokoll des Knotens.</p>
  {% else %}
  <p class="muted">Die Obergrenze setzt der Server-Admin.</p>
  {% endif %}
</div>

<div class="card" style="overflow-x:auto">
  <h2>{{ "Mandanten" if is_server_admin else "Ihr Mandant" }}</h2>
  {% if not v.rows %}<p class="muted">Keine Mandanten.</p>{% else %}
  <table class="mini">
    <thead><tr><th>Mandant</th><th>Eigene Wahl</th><th>Gilt</th><th>Erscheint draußen als</th><th>Ändern</th></tr></thead>
    <tbody>
    {% for r in v.rows %}
    <tr>
      <td>{{ r.label }}{% if r.title %}<br><span class="muted">{{ r.title }}</span>{% endif %}</td>
      <td>{% if r.own %}{{ texts[r.own][0] }}{% if r.capped %} <span class="muted">(über der Obergrenze, gilt nicht)</span>{% endif %}{% else %}<span class="muted">folgt der Obergrenze</span>{% endif %}</td>
      <td>{{ texts[r.level][0] }}</td>
      <td>{% if r.outward %}<code>{{ r.outward }}</code>{% else %}<span class="muted">nur in der Anzahl</span>{% endif %}</td>
      <td>
        <form method="post" action="/flotte">
          <input type="hidden" name="op" value="tenant">
          {% if is_server_admin %}<input type="hidden" name="tenant" value="{{ r.label }}">{% endif %}
          <select name="level" style="margin:.1rem 0 .4rem" aria-label="Stufe für {{ r.label }}">
            <option value="default" {% if not r.own %}selected{% endif %}>Obergrenze folgen</option>
            {% for lv in v.choosable %}<option value="{{ lv }}" {% if lv == r.own %}selected{% endif %}>{{ texts[lv][0] }}</option>{% endfor %}
          </select>
          <button>Setzen</button>
        </form>
      </td>
    </tr>
    {% endfor %}
    </tbody>
  </table>
  <p class="muted">Jede Änderung steht im Protokoll des Mandanten.</p>
  {% endif %}
</div>
"""


@app.get("/flotte")
def fleet_page():
    denied = require_user_admin()
    if denied:
        return denied
    role, mine = caller_scope()
    tenants = load_tenants()
    if role != "server_admin" and mine not in tenants:
        return "Diesen Mandanten gibt es auf diesem Knoten nicht.", 404
    view = fleet_links.disclosure_view(
        _read_json(FLEET_DISCLOSE_FILE) or {}, tenants,
        only=None if role == "server_admin" else mine)
    return page(FLEET_BODY, "Flotte", "fleet", v=view,
                levels=fleet_links.LEVELS, texts=FLEET_LEVEL_TEXT,
                is_server_admin=role == "server_admin",
                job=_build_job_note(mine, role, request.args.get("job", "")),
                error=request.args.get("err"),
                **_pair_page_ctx(request.args.get("job", "") if role == "server_admin" else ""))


@app.post("/flotte")
def fleet_set():
    """One change through the spool; the host judges it again."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    role, mine = caller_scope()
    op = request.form.get("op", "")
    level = request.form.get("level", "")
    if op not in ("ceiling", "tenant") or level not in fleet_links.LEVELS + ("default",):
        return redirect("/flotte?err=" + quote("Diese Stufe gibt es nicht."), code=303)
    if op == "ceiling" and role != "server_admin":
        return "Zugriff verweigert: die Obergrenze setzt der Server-Admin.", 403
    args = {"level": level}
    if op == "tenant" and role == "server_admin":
        # Only a server_admin names a tenant; for anyone else the host takes
        # the actor's own (as on the page "Abfluss").
        args["tenant"] = (request.form.get("tenant") or "").strip().lower()[:64]
    rid = management_api.enqueue(mine, role, op, args, action="fleet-disclose")
    return redirect(f"/flotte?job={rid}", code=303)


# ------------------------------------------- the tenant's assets (RFC-0088)
# Stage 1: what the tenant's apps name of themselves, as the node wrote it
# into the tenant's own twin (origin platform:assets) -- a list per kind
# with state and what depends on each row. The tenant_admin's page (D3:
# the whole universe is theirs); a server_admin looks at any tenant.

ASSETS_VIEW = "/apps-registry/assets-view.json"
ASSETS_SETTINGS = "/apps-registry/assets-settings.json"
ASSET_KIND_TEXT = {
    "source": ("Bezugsquellen", "Bezugsquelle"), "model": ("Modellnamen", "Modellname"),
    "key": ("Schlüssel", "Schlüssel"), "cohort": ("Kohorten", "Kohorte"),
    "signin": ("Anmeldungen", "Anmeldung"), "tool": ("Werkzeuge", "Werkzeug"),
    "agent": ("Agenten", "Agent"), "gate": ("Tore", "Tor"), "access": ("Zugänge", "Zugang")}
ASSET_STATE_TEXT = {"ok": "erreichbar", "down": "nicht erreichbar", "idle": "ruhig",
                    "unknown": "unbekannt", "present": "vorhanden", "removed": "entfernt",
                    "paused": "angehalten"}
ASSET_REL_TEXT = {"uses": "nutzt", "mayUse": "darf nutzen", "toolOf": "Werkzeug von",
                  "opens": "öffnet", "agentUses": "arbeitet mit"}

ASSETS_BODY = """
<div class="pagehead"><h1>Assets</h1></div>
{% if job %}<div class="card"><p class="{{ 'err' if job.failed else 'ok' if job.done else 'muted' }}">{{ job.text }}</p></div>
{% if not job.done %}<script>setTimeout(function(){location.reload();}, 3000);</script>{% endif %}{% endif %}
{% if error %}<div class="card err"><p>{{ error }}</p></div>{% endif %}

<div class="card">
  <h2>Was Ihre Apps von sich nennen</h2>
  <p>Apps wie das KI-Gateway nennen dem Knoten, was sie verwalten: Bezugsquellen, Modellnamen
  und künftig Schlüssel, Kohorten und Agenten. Der Knoten schreibt das alle fünf Minuten in den
  Zwilling {{ "des Mandanten <strong>" ~ tlabel ~ "</strong>" if is_server_admin else "Ihres Mandanten" }}
  und zeigt hier, was wovon abhängt. Schlüsselwerte, Zugangsdaten und Inhalte gehen nie mit.</p>
  {% if is_server_admin and tenants|length > 1 %}
  <form method="get" action="/assets" style="margin-bottom:.6rem">
    <label>Mandant <select name="tenant">
      {% for t in tenants %}<option value="{{ t.label }}" {% if t.id == tid %}selected{% endif %}>{{ t.label }}</option>{% endfor %}
    </select></label> <button>Anzeigen</button>
  </form>
  {% endif %}
  <p>Zuletzt gelesen: <strong>{{ run.at or "noch nie" }}</strong>{% if run.error %} —
    <span class="err">{{ run.error }}</span>{% endif %}.
  Schreiben ist <strong>{{ "an" if on else "aus" }}</strong>.</p>
  <form method="post" action="/assets">
    <input type="hidden" name="op" value="{{ 'off' if on else 'on' }}">
    {% if is_server_admin %}<input type="hidden" name="tenant" value="{{ tlabel }}">{% endif %}
    <button {% if on %}class="danger"{% endif %}>{{ "Ausschalten" if on else "Einschalten" }}</button>
    <span class="muted">{{ "Aus: Es wird nichts Neues geschrieben; was der Zwilling hält, bleibt als Geschichte." if on else "An: beim nächsten Lauf, höchstens fünf Minuten." }}</span>
  </form>
</div>

{% if apps %}
<div class="card" style="overflow-x:auto">
  <h2>Apps</h2>
  <table class="mini"><thead><tr><th>Instanz</th><th>App</th><th>Antwort</th></tr></thead><tbody>
  {% for a in apps %}<tr><td>{{ a.instance }}</td><td>{{ a.app }}</td>
    <td>{{ app_state.get(a.state, a.state) }}</td></tr>{% endfor %}
  </tbody></table>
</div>
{% endif %}

{% for kind, rows in groups %}
<div class="card" style="overflow-x:auto">
  <h2>{{ kind_text[kind][0] if kind in kind_text else kind }} ({{ rows|length }})</h2>
  <table class="mini"><thead><tr><th>Name</th><th>Instanz</th><th>Zustand</th><th>Angaben</th><th>Hängt davon ab</th></tr></thead><tbody>
  {% for r in rows %}{% set v = r['values'] %}
  <tr>
    <td><a href="/zwilling/object/urn:oaap:obj:{{ r.id }}">{{ r.name }}</a></td>
    <td>{{ r.instance }}</td>
    <td>{{ state_text.get(v.state, v.state) }}{% if v.light %} <span class="muted">({{ v.light }})</span>{% endif %}</td>
    <td>
      {% for rk, k, n in r.rel %}<span class="muted">{{ rel_text.get(rk, rk) }}</span> {{ n }}{% if not loop.last %}, {% endif %}{% endfor %}
      {% if v.destination %}<br><span class="muted">über</span> {{ v.destination }}{% endif %}
      {% if v.upstream %}<br><span class="muted">bei der Quelle:</span> {{ v.upstream }}{% endif %}
      {% if v.expires %}<br><span class="muted">endet</span> {{ v.expires[:16]|replace("T", " ") }}{% endif %}
      {% if v.budget is defined %}<br><span class="muted">Budget</span> {{ v.used if v.used is defined else "?" }} / {{ v.budget }}{% endif %}
      {% if v.seats is defined %}<br><span class="muted">Plätze</span> {{ v.seats }}{% endif %}
      {% if v.checked %}<br><span class="muted">geprüft</span> {{ v.checked[:16]|replace("T", " ") }}{% if v.checkedOk is defined %} — {{ "ok" if v.checkedOk else "fehlgeschlagen" }}{% endif %}{% endif %}
      {% if v.modelCount is defined %}<br><span class="muted">{{ v.modelCount }} Modelle bei der Quelle</span>{% endif %}
    </td>
    <td>{% if r.affected %}{% for x in r.affected[:8] %}{{ kind_text[x.kind][1] if x.kind in kind_text else x.kind }} {{ x.name }}{% if not loop.last %}, {% endif %}{% endfor %}{% if r.affected|length > 8 %} und {{ r.affected|length - 8 }} weitere{% endif %}{% else %}<span class="muted">—</span>{% endif %}</td>
  </tr>
  {% endfor %}
  </tbody></table>
</div>
{% endfor %}

{% if not groups %}
<div class="card"><p class="muted">{% if not twin %}Dieser Mandant hat noch keinen Zwilling. {% endif %}Noch keine Assets.
Sobald eine App mit einer <code>assets</code>-Tür läuft (zum Beispiel das KI-Gateway ab 0.7.0),
erscheinen sie hier nach dem nächsten Lauf.</p></div>
{% endif %}
"""


def _assets_target():
    """(role, tenant id, error) -- whose universe this request looks at. A
    tenant_admin always their own; a server_admin any (?tenant=label)."""
    role, mine = caller_scope()
    tid = mine
    want = (request.values.get("tenant") or "").strip().lower()
    if want and role == "server_admin":
        tid = next((t for t, rec in load_tenants().items() if rec.get("label") == want), "")
        if not tid:
            return role, "", "Diesen Mandanten gibt es auf diesem Knoten nicht."
    if not tid or tid not in load_tenants():
        return role, "", "Kein Mandant."
    return role, tid, ""


@app.get("/assets")
def assets_page():
    if not (caller_roles() & {"server_admin", "tenant_admin"}):
        return "Zugriff verweigert: erfordert die Rolle tenant_admin.", 403
    role, tid, err = _assets_target()
    if err:
        return err, 404
    data, error = {"apps": [], "items": [], "twin": False}, ""
    try:
        r = TWIN_INTERNAL.get(f"{TWIN}/internal/twin/assets", timeout=8, headers={
            "X-OAAP-Person-User": caller_name(), "X-OAAP-Person-Tenant": tid,
            "X-OAAP-Person-Roles": ",".join(caller_roles())})
        if r.status_code == 200:
            data = r.json()
        else:
            error = f"Der Zwilling antwortet nicht wie erwartet (HTTP {r.status_code})."
    except (requests.RequestException, ValueError):
        error = "Der Zwilling antwortet nicht."
    view = _read_json(ASSETS_VIEW) or {}
    settings = _read_json(ASSETS_SETTINGS) or {}
    t = (view.get("tenants") or {}).get(tid) or {}
    groups, by = [], {}
    for row in data.get("items") or []:
        by.setdefault(row.get("kind") or "?", []).append(row)
    for k in list(ASSET_KIND_TEXT) + sorted(set(by) - set(ASSET_KIND_TEXT)):
        if by.get(k):
            groups.append((k, by[k]))
    tenants = sorted(({"id": i, "label": rec.get("label", "")} for i, rec in load_tenants().items()),
                     key=lambda x: x["label"])
    return page(ASSETS_BODY, "Assets", "assets",
                apps=data.get("apps") or [], groups=groups, twin=data.get("twin"),
                run={"at": view.get("at") if tid in (view.get("tenants") or {}) else "",
                     "error": t.get("error") or ""},
                on=((settings.get("tenants") or {}).get(tid) != "off"),
                tid=tid, tlabel=tenant_label(tid), tenants=tenants,
                is_server_admin=role == "server_admin",
                kind_text=ASSET_KIND_TEXT, state_text=ASSET_STATE_TEXT,
                rel_text=ASSET_REL_TEXT, app_state=ASSET_STATE_TEXT,
                job=_build_job_note(caller_scope()[1], role, request.args.get("job", "")),
                error=error or request.args.get("err"))


@app.post("/assets")
def assets_set():
    """D2: on/off through the spool; the host judges it again."""
    if not (caller_roles() & {"server_admin", "tenant_admin"}):
        return "Zugriff verweigert: erfordert die Rolle tenant_admin.", 403
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    role, mine = caller_scope()
    op = request.form.get("op", "")
    if op not in ("on", "off"):
        return redirect("/assets?err=" + quote("Unbekannter Schritt."), code=303)
    args = {}
    back = ""
    if role == "server_admin":
        args["tenant"] = (request.form.get("tenant") or "").strip().lower()[:64]
        back = "&tenant=" + quote(args["tenant"]) if args["tenant"] else ""
    rid = management_api.enqueue(mine, role, op, args, action="assets-set")
    return redirect(f"/assets?job={rid}{back}", code=303)


# ------------------------------------------- pairing (RFC-0085 stage 3, A3)
# The doors a node or a hub calls (/fleet/pair/*, no session: the gateway
# strips identity headers on /fleet/*) and the wizard on /flotte. The portal
# judges nothing that matters: it takes the call, hands it to the host
# through the spool and waits; the host judges (fleet_pair) and answers.

import fleet_pair  # noqa: E402

FLEET_PAIR_VIEW = "/apps-registry/fleet-pair-view.json"
PAIR_DOOR_FIELDS = {"claim": ("code", "node", "classes"),
                    "entry": ("token", "hub"),
                    "revoke": ("hub", "node", "ts", "nonce", "mac"),
                    "unpair": ("node", "key")}
PAIR_WAIT_SECONDS = 25
PAIR_BODY_MAX = 16 * 1024
PAIR_FILE_MAX = fleet_pair.MAX_TEXT


def _pair_clean(op, body):
    out = {}
    for k in PAIR_DOOR_FIELDS[op]:
        v = body.get(k)
        if k == "classes":
            if isinstance(v, list):
                out[k] = [str(c)[:16] for c in v[:8]]
        elif k == "ts":
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                pass
        elif isinstance(v, str):
            out[k] = v[:PAIR_FILE_MAX]
    return out


def _pair_wait(rid, seconds):
    """The job's result once the host wrote it -- and then gone from disk:
    it may hold a key."""
    path = os.path.join(management_api.SPOOL_DIR, "jobs", rid, "result.json")
    deadline = _time.time() + seconds
    while _time.time() < deadline:
        if os.path.exists(path):
            res = management_api.read_json(path) or {}
            management_api.shred(path)
            return res
        _time.sleep(0.5)
    return None


@app.post("/fleet/pair/<op>")
def fleet_pair_door(op):
    if op not in PAIR_DOOR_FIELDS:
        return {"ok": False, "error": "unknown"}, 404
    key = f"pair:{_client_ip()}"
    if _deploy_blocked(key):
        return {"ok": False, "error": "Zu viele Versuche -- eine Minute warten."}, 429
    if (request.content_length or 0) > PAIR_BODY_MAX:
        return {"ok": False, "error": "Anfrage zu groß."}, 413
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return {"ok": False, "error": "Kein JSON."}, 400
    args = _pair_clean(op, body)
    if op == "claim":
        try:
            fleet_pair.decode(args.get("code", ""))
        except fleet_pair.Refusal:
            _deploy_failed(key)
            return {"ok": False, "error": "Der Code ist ungültig."}, 400
    rid = management_api.enqueue("", "", op, args, action="fleet-pair-public")
    res = _pair_wait(rid, PAIR_WAIT_SECONDS)
    if res is None:
        try:
            os.remove(os.path.join(SPOOL_QUEUE, f"{rid}.json"))      # withdrawn: nothing happened
            return {"ok": False, "error": "Der Knoten ist gerade beschäftigt (ein Bau "
                                          "läuft). In ein paar Minuten noch einmal."}, 503
        except OSError:
            res = _pair_wait(rid, 15)                                 # it is running: a little longer
        if res is None:
            return {"ok": False, "error": "Der Knoten hat nicht rechtzeitig geantwortet."}, 504
    if res.get("ok") and isinstance(res.get("answer"), dict):
        _deploy_succeeded(key)
        resp = make_response(json.dumps(res["answer"]), 200)
        resp.headers["Content-Type"] = "application/json"
        resp.headers["Cache-Control"] = "no-store"
        return resp
    _deploy_failed(key)
    return {"ok": False, "error": res.get("message") or "abgelehnt"}, 403


FLEET_PAIR_BODY = """
{% if is_server_admin and pv is not none %}
{% if pair_file %}
<div class="card warn" id="kopplungsdatei">
  <h2>{{ "Kopplungsdatei für den Knoten" if pair_op == "code" else "Angebot für die Zentrale" }}</h2>
  <p><strong>Nur dieses eine Mal hier sichtbar</strong>, 15 Minuten gültig, einmal benutzbar.
  {% if pair_op == "code" %}Auf dem Knoten: <em>Flotte → Kopplungsdatei einspielen</em>
  (oder <code>sudo oaap fleet pair apply &lt;datei&gt;</code>).
  {% else %}An der Zentrale: <em>Flotte → Eingang hinzufügen</em>
  (oder <code>sudo oaap fleet pair entry &lt;datei&gt;</code>).{% endif %}</p>
  <p><a class="btn" href="/flotte/kopplung/datei/{{ job_id }}">Datei herunterladen</a></p>
  <details><summary>Als Text (zum Kopieren)</summary>
  <textarea readonly rows="5" style="width:100%;font-family:monospace">{{ pair_file }}</textarea></details>
  <p class="muted">Weitergabe nur an die Person, die den anderen Knoten verwaltet, in einem Kanal,
  den nur ihr beide lest. Wer die Datei hat, kann in dieser Zeit genau diesen einen Schritt tun.</p>
</div>
{% endif %}

<div class="card" id="kopplung">
  <h2>Kopplung: an wen dieser Knoten sendet</h2>
  {% if pv.node %}
  <p>Gekoppelt mit der Zentrale <strong>{{ pv.node.hub }}</strong>
  {% if pv.node.entry != pv.node.hub %}über den Eingang <strong>{{ pv.node.entry }}</strong>{% else %}direkt{% endif %},
  als <code>{{ pv.node.node }}</code>, seit {{ pv.node.at }}.</p>
  {% elif pv.sender %}
  <p>Sendet an <code>{{ pv.sender.url }}</code> als <code>{{ pv.sender.node }}</code> —
  <strong>von Hand eingerichtet</strong>. Eine Kopplungsdatei ersetzt das.</p>
  {% else %}
  <p class="muted">Dieser Knoten sendet an keine Zentrale.</p>
  {% endif %}

  {% if pv.sender %}
  <form method="post" action="/flotte/kopplung">
    <input type="hidden" name="op" value="classes">
    <p>Was den Knoten verlässt:
    {% for c in pair_classes %}
      <label style="margin-right:1rem"><input type="checkbox" name="classes" value="{{ c }}"
        {% if c in pv.sender.classes %}checked{% endif %} {% if c == "alive" %}disabled{% endif %}>
        {{ pair_class_text[c] }}</label>
    {% endfor %}
    <button>Ändern</button></p>
    <p class="muted">Das Lebenszeichen geht immer: ohne es kann die Zentrale einen ausgefallenen
    Knoten nicht von einem entfernten unterscheiden. Die Zentrale kann keine Klasse verlangen, die
    dieser Knoten nicht anbietet.</p>
  </form>
  <form method="post" action="/flotte/kopplung" onsubmit="return confirm('Kopplung wirklich lösen? Der Knoten sendet danach nichts mehr.');">
    <input type="hidden" name="op" value="unpair">
    <button class="danger">{{ "Kopplung lösen" if pv.node else "Sender entfernen" }}</button>
  </form>
  {% endif %}

  <h3>Kopplungsdatei einspielen</h3>
  <form method="post" action="/flotte/kopplung/pruefen" enctype="multipart/form-data">
    <p><input type="file" name="file" accept=".oaap-pair,.txt"></p>
    <p><textarea name="text" rows="3" style="width:100%;font-family:monospace" placeholder="… oder den Text einfügen (beginnt mit OAAP-PAIR1.)"></textarea></p>
    <button>Prüfen</button>
    <span class="muted">Es passiert noch nichts: zuerst zeigt die Seite, wohin und was gesendet wird.</span>
  </form>
</div>

{% if pv.is_hub %}
<div class="card" id="zentrale" style="overflow-x:auto">
  <h2>Zentrale: Knoten koppeln</h2>
  <form method="post" action="/flotte/kopplung">
    <input type="hidden" name="op" value="code">
    <p><label>Name des Knotens <input name="node" required pattern="[a-z0-9][a-z0-9-]{1,39}" placeholder="z. B. oaapx02"></label></p>
    <p><label>Weg
      <select name="via">
        <option value="">direkt an diese Zentrale ({{ pv.me }})</option>
        {% for e in pv.entries if not e.direct %}<option value="{{ e.name }}">über den Eingang {{ e.name }} ({{ e.https }})</option>{% endfor %}
      </select></label></p>
    <p><label><input type="checkbox" name="lan" value="1"> Der Knoten steht im selben Netz wie diese Zentrale
      (nur „direkt“: er verbindet sich über die LAN-Adresse)</label></p>
    <p><label><input type="checkbox" name="replace" value="1"> Als Ersatz — der Knoten wurde neu installiert;
      sein alter Schlüssel wird widerrufen</label></p>
    <button>Kopplungsdatei erzeugen</button>
  </form>
  {% if pv.codes %}<p class="muted">Offene Codes: {% for c in pv.codes %}{{ c.node }} (über {{ c.entry }}, bis {{ c.expires[11:16] }} UTC){% if not loop.last %}, {% endif %}{% endfor %}</p>{% endif %}

  <h3>Knoten dieser Zentrale</h3>
  {% if pv.nodes %}
  <table class="mini"><thead><tr><th>Knoten</th><th>Weg</th><th>Zustand</th><th></th></tr></thead><tbody>
  {% for n in pv.nodes %}
    <tr><td>{{ n.name }}</td><td>{{ n.via or "direkt" }}</td>
      <td>{{ pair_state_text.get(n.state, n.state) }}{% if n.reason %} <span class="muted">({{ n.reason }})</span>{% endif %}
        {% if n.classes %}<br><span class="muted">bietet: {{ n.classes | join(", ") }}</span>{% endif %}</td>
      <td>{% if n.state != "removed" %}
      <form method="post" action="/flotte/kopplung" style="display:inline" onsubmit="return confirm('Knoten {{ n.name }} entfernen? Sein Schlüssel am Eingang wird widerrufen.');">
        <input type="hidden" name="op" value="remove"><input type="hidden" name="node" value="{{ n.name }}">
        <button class="danger">Entfernen</button></form>{% endif %}</td></tr>
  {% endfor %}
  </tbody></table>
  {% else %}<p class="muted">Noch kein Knoten hat sich gemeldet.</p>{% endif %}

  <h3>Eingänge</h3>
  {% set real = pv.entries | rejectattr("direct") | list %}
  {% if real %}<ul>{% for e in real %}<li>{{ e.name }} — {{ e.https }}, seit {{ e.since }}</li>{% endfor %}</ul>
  {% else %}<p class="muted">Kein Eingang durch Kopplung bekannt.</p>{% endif %}
  <form method="post" action="/flotte/kopplung" enctype="multipart/form-data">
    <input type="hidden" name="op" value="entry">
    <p>Eingang hinzufügen: das Angebot des Eingangs
      <input type="file" name="file" accept=".oaap-pair,.txt"></p>
    <p><textarea name="text" rows="2" style="width:100%;font-family:monospace" placeholder="… oder den Text einfügen"></textarea></p>
    <button>Eingang koppeln</button>
    <span class="muted">Die Zentrale ruft den Eingang an, holt ihren Brückenschlüssel und startet ihren Broker neu.</span>
  </form>
</div>
{% endif %}

{% if pv.is_entry %}
<div class="card">
  <h2>Eingang für eine Zentrale</h2>
  <p>Dieser Knoten hat einen von außen erreichbaren Broker und kann Knoten an eine Zentrale
  weiterreichen, die selbst nicht erreichbar ist (zum Beispiel im Heimnetz).</p>
  {% if pv.hubs %}<p>Zentralen: {% for h in pv.hubs %}<strong>{{ h.name }}</strong>{% if h.direct %} (dieser Knoten selbst){% endif %} seit {{ h.since }}{% if not loop.last %}, {% endif %}{% endfor %}</p>{% endif %}
  {% if pv.paired %}<p>Durch Kopplung angemeldete Knoten: {% for p in pv.paired %}{{ p.node }} → {{ p.hub }}{% if not loop.last %}, {% endif %}{% endfor %}</p>{% endif %}
  <form method="post" action="/flotte/kopplung">
    <input type="hidden" name="op" value="offer">
    <button>Angebot für eine Zentrale erzeugen</button>
  </form>
</div>
{% endif %}
{% endif %}
"""

FLEET_PAIR_CONFIRM = """
<a class="back" href="/flotte#kopplung">← Zurück zu Flotte</a>
<div class="pagehead"><h1>Kopplung prüfen</h1></div>
<div class="card">
  <p>Dieser Knoten sendet nach der Bestätigung als <strong><code>{{ p.node }}</code></strong>
  an die Zentrale <strong>{{ p.hub }}</strong>
  {% if p.entry != p.hub %}über den Eingang <strong>{{ p.entry }}</strong>{% else %}direkt{% endif %}
  (<code>{{ p.broker }}</code>).</p>
  {% if p.replace %}<p class="warn">Der Code ist „als Ersatz“ erzeugt: ein früherer Schlüssel für diesen Namen wird widerrufen.</p>{% endif %}
  {% if current %}<p class="muted">Bisher: {{ current }} — das wird ersetzt.</p>{% endif %}
  <p class="muted">Gültig bis {{ p.expires[11:16] }} UTC. Der Knoten ruft dafür {{ p.https }} an und
  prüft dessen Zertifikat gegen den Fingerabdruck in der Datei.</p>
  <form method="post" action="/flotte/kopplung">
    <input type="hidden" name="op" value="apply">
    <input type="hidden" name="text" value="{{ text }}">
    <p>Was den Knoten verlässt:</p>
    {% for c in pair_classes %}
    <p><label><input type="checkbox" name="classes" value="{{ c }}" checked {% if c == "alive" %}disabled{% endif %}>
      {{ pair_class_text[c] }}</label></p>
    {% endfor %}
    <p class="muted">Ereignisse können Namen von Personen enthalten (zum Beispiel wer eine Instanz
    gestartet hat).</p>
    <button>Koppeln</button>
  </form>
</div>
"""

PAIR_CLASS_TEXT = {"alive": "Lebenszeichen (immer)", "metrics": "Messwerte (CPU, Speicher, Platte)",
                   "status": "Statusdokument (Instanzen, Versionen, Zustand)",
                   "events": "Ereignisse (die Benachrichtigungen des Knotens)"}
PAIR_STATE_TEXT = {"up": "meldet sich", "silent": "verstummt", "unknown": "unbekannt",
                   "removed": "entfernt"}


def _pair_text_from_request():
    f = request.files.get("file")
    if f and f.filename:
        raw = f.read(PAIR_FILE_MAX + 1)
        if len(raw) > PAIR_FILE_MAX:
            return None, "Die Datei ist zu groß für eine Kopplungsdatei."
        return raw.decode("utf-8", "replace"), None
    return (request.form.get("text") or "")[:PAIR_FILE_MAX + 1], None


def _pair_page_ctx(job_id):
    """The view and, for a finished code/offer job, its file (once per page)."""
    pv = _read_json(FLEET_PAIR_VIEW)
    ctx = {"pv": pv if isinstance(pv, dict) else None, "pair_file": "", "pair_op": "",
           "job_id": "", "pair_classes": list(fleet_pair.CLASSES),
           "pair_class_text": PAIR_CLASS_TEXT, "pair_state_text": PAIR_STATE_TEXT}
    if management_api.JOB_RE.match(job_id or ""):
        jd = os.path.join(management_api.SPOOL_DIR, "jobs", job_id)
        res = management_api.read_json(os.path.join(jd, "result.json")) or {}
        if res.get("ok") and res.get("file") and res.get("op") in ("code", "offer"):
            ctx.update(pair_file=res["file"], pair_op=res["op"], job_id=job_id)
    return ctx


@app.post("/flotte/kopplung")
def fleet_pair_act():
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    role, mine = caller_scope()
    if role != "server_admin":
        return "Zugriff verweigert: koppeln darf nur der Server-Admin.", 403
    op = request.form.get("op", "")
    args = {}
    if op == "code":
        args = {"node": (request.form.get("node") or "").strip().lower()[:40],
                "via": (request.form.get("via") or "").strip()[:40],
                "lan": bool(request.form.get("lan")),
                "replace": bool(request.form.get("replace"))}
    elif op in ("entry", "apply"):
        text, err = _pair_text_from_request()
        if err:
            return redirect("/flotte?err=" + quote(err), code=303)
        args = {"text": text}
        if op == "apply":
            args["classes"] = request.form.getlist("classes")
    elif op == "classes":
        args = {"classes": request.form.getlist("classes")}
    elif op == "remove":
        args = {"node": (request.form.get("node") or "").strip().lower()[:40]}
    elif op not in ("offer", "unpair"):
        return redirect("/flotte?err=" + quote("Diesen Schritt gibt es nicht."), code=303)
    rid = management_api.enqueue(mine, role, op, args, action="fleet-pair")
    return redirect(f"/flotte?job={rid}#kopplung", code=303)


@app.post("/flotte/kopplung/pruefen")
def fleet_pair_preview():
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    role, _mine = caller_scope()
    if role != "server_admin":
        return "Zugriff verweigert: koppeln darf nur der Server-Admin.", 403
    text, err = _pair_text_from_request()
    try:
        if err:
            raise fleet_pair.Refusal(err)
        obj = fleet_pair.decode(text)
        if obj.get("type") != "node-code":
            raise fleet_pair.Refusal("Das ist das Angebot eines Eingangs; es gehört an die "
                                     "Zentrale (Flotte → Eingang hinzufügen).")
        if fleet_pair.expired(obj, _time.time()):
            raise fleet_pair.Refusal("Der Code ist abgelaufen. An der Zentrale einen neuen erzeugen.")
    except fleet_pair.Refusal as exc:
        return redirect("/flotte?err=" + quote(str(exc)) + "#kopplung", code=303)
    pv = _read_json(FLEET_PAIR_VIEW) or {}
    s = pv.get("sender") or {}
    current = ""
    if s:
        current = (f"gekoppelt mit {pv['node'].get('hub')}" if pv.get("node")
                   else f"von Hand an {s.get('url')}")
    return page(FLEET_PAIR_CONFIRM, "Kopplung prüfen", "fleet", p=fleet_pair.preview(obj),
                text=fleet_pair.encode(obj), current=current,
                pair_classes=list(fleet_pair.CLASSES), pair_class_text=PAIR_CLASS_TEXT)


@app.get("/flotte/kopplung/datei/<rid>")
def fleet_pair_file(rid):
    denied = require_user_admin()
    if denied:
        return denied
    role, _mine = caller_scope()
    if role != "server_admin" or not management_api.JOB_RE.match(rid or ""):
        return "Zugriff verweigert.", 403
    jd = os.path.join(management_api.SPOOL_DIR, "jobs", rid)
    res = management_api.read_json(os.path.join(jd, "result.json")) or {}
    if not res.get("ok") or not res.get("file") or res.get("op") not in ("code", "offer"):
        return "Diese Datei gibt es nicht (mehr).", 404
    try:
        obj = fleet_pair.decode(res["file"])
        if fleet_pair.expired(obj, _time.time()):
            return "Die Datei ist abgelaufen. Eine neue erzeugen.", 410
        name = (f"oaap-kopplung-{obj.get('node')}" if obj.get("type") == "node-code"
                else f"oaap-eingang-{obj.get('entry')}")
    except fleet_pair.Refusal:
        return "Diese Datei gibt es nicht (mehr).", 404
    resp = make_response(res["file"] + "\n", 200)
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    resp.headers["Content-Disposition"] = f'attachment; filename="{name}.oaap-pair"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


_FLEET_FIRST_CARD = '<div class="card">\n  <h2>Was der Knoten über'
assert FLEET_BODY.count(_FLEET_FIRST_CARD) == 1
FLEET_BODY = FLEET_BODY.replace(_FLEET_FIRST_CARD, FLEET_PAIR_BODY + _FLEET_FIRST_CARD)


@app.get("/tenant/egress")
def tenant_egress_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, label, role = _egress_target()
    if tid is None:
        return role
    view = _egress_view()
    f = (view.get("tenants") or {}).get(tid)
    insts = (f or {}).get("instances", [])
    return page(EGRESS_BODY, "Abfluss", "tenant", label=label, f=f,
                is_server_admin=role == "server_admin",
                node_rule=view.get("node_rule"),
                written=build_view._when(view.get("written")),
                movers=[i["name"] for i in insts if i["rehearsal"] or not i["exception"]],
                exceptable=[i for i in insts if not i["exception"] and not i["rehearsal"]],
                job=_build_job_note(tid, role, request.args.get("job", "")),
                error=request.args.get("err"))


@app.post("/tenant/egress/<op>")
def tenant_egress_act(op):
    """One button, one act through the spool; the host judges it again."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _egress_target()
    if tid is None:
        return role
    named = role == "server_admin"
    back = "/tenant/egress" + (f"?tenant={quote(label)}" if named else "")
    joiner = "&" if "?" in back else "?"
    if op not in EGRESS_OPS:
        return redirect(back, code=303)
    args = {"reason": (request.form.get("reason") or "").strip()[:300]}
    if named:
        # Only a server_admin names a tenant; for anyone else the host takes
        # the actor's own (as tenant-face does, I-32).
        args["tenant"] = label
    for k in ("instance", "destination"):
        v = (request.form.get(k) or "").strip()
        if v:
            if not _EGRESS_NAME.match(v):
                return redirect(f"{back}{joiner}err=" + quote(f"'{k}' ist nicht gültig."),
                                code=303)
            args[k] = v
    if op in ("close", "open", "except", "end-exception") and not request.form.get("confirm"):
        return redirect(f"{back}{joiner}err="
                        + quote("Bitte bestätigen: das startet Instanzen neu."), code=303)
    rid = management_api.enqueue(tid, role, op, args, action="egress")
    return redirect(f"{back}{joiner}job={rid}", code=303)


# --- Tore (RFC-0135 stage 2) ------------------------------------------------
# The page where the tenant's administrator sets up a way in for another
# system -- what Jörg asked for on 2026-11-26: the people who set up an
# interface have no command line. The page reads gates.json, the registry and
# the keys identity lets the caller see; every change is a request the host
# judges again (appctl.gate_job). An access's key is made HERE and shown once;
# the host and identity get only its hash, as with the creation grant.

GATES_FILE = "/apps-registry/gates.json"
GATE_STATS_FILE = "/apps-registry/gate-stats.json"   # stage 2b, the node counts
GATE_WAIT_SECONDS = 60
GATE_OPS = ("process", "add", "fields", "access", "couple", "withdraw", "revoke", "remove")
_GATE_NAME = _re.compile(r"^[a-z][a-z0-9-]{1,39}$")


def _gates_doc():
    try:
        with open(GATES_FILE, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return {"gates": {}, "processes": {}}
    return doc if isinstance(doc, dict) else {"gates": {}, "processes": {}}


def identity_couplings():
    """The coupling tickets this caller may see (RFC-0136 §5) -- identity
    decides, as for the keys."""
    try:
        r = INTERNAL.get(f"{IDENTITY}/internal/couplings",
                         params={"actor": caller_name()}, timeout=5)
        return (r.json() or {}).get("couplings", []) if r.status_code == 200 else []
    except Exception:
        return []


def _gates_view(tid, label):
    try:
        with open(GATE_STATS_FILE, encoding="utf-8") as f:
            stats = json.load(f)
    except (OSError, ValueError):
        stats = None
    return gates_view.tenant_view(
        _gates_doc(), tid, load_instances(), identity_keys(), resolve_tenant,
        lambda n: _place_url(label, f"/gate/{n}") if label else
        (f"https://{external_host()}/gate/{n}" if external_host() else ""), stats=stats,
        couplings=identity_couplings())


GATES_BODY = """
<div class="pagehead">
  <h1>Tore{% if label %} · {{ label }}{% endif %}</h1>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
<p class="muted">Ein <strong>Tor</strong> ist der Weg, auf dem ein anderes System — SAP,
ein Node-RED-Fluss, ein Formular — Arbeit in diesen Mandanten bringt. Es hat eine
Adresse, seine <strong>Zugänge</strong> (je Absender ein Schlüssel) und einen
<strong>Prozess</strong>, den es startet: heute einen Vorgang in einer Warteschlange.
In SAP ist das eine Destination in SM59; der Verbindungstest ist der Ping.</p>

<div class="card">
  <h2>Tore</h2>
  {% if not v.gates %}<p>Noch kein Tor. Lege unten zuerst einen Prozess an, dann das Tor.</p>{% endif %}
  {% for g in v.gates %}
  <div class="card" style="margin:.8rem 0">
    <h3><span class="dot {{ {'green':'ok','yellow':'warn','red':'err'}[g.light] }}"></span>{{ g.name }}
      <span class="muted" style="font-weight:normal">— {{ g.why }}</span></h3>
    <table>
      <tr><th>Adresse</th><td><code>{{ g.url or "/gate/" ~ g.name }}</code></td></tr>
      <tr><th>Benutzer (SM59)</th><td><code>{{ g.user }}</code> · Passwort = der Schlüssel eines Zugangs</td></tr>
      <tr><th>Prozess</th><td>{{ g.process }}{% if g.process_missing %} <span class="badge off">fehlt</span>
        {% elif g.target %} → Vorgänge-Instanz <code>{{ g.target }}</code>
        {% else %} <span class="badge off">keine Vorgänge-Instanz</span>{% endif %}</td></tr>
      <tr><th>Felder</th><td class="muted">{{ g.fields|join(", ") }} (* Pflicht) ·
        Vorlage: <code>{{ (g.url or "/gate/" ~ g.name) }}/template?form=placeholders</code></td></tr>
      <tr><th>Zuletzt benutzt</th><td>{{ g.last_use or "nie" }}</td></tr>
      <tr><th>Heute</th><td>{{ g.counts.today }}</td></tr>
      <tr><th>14 Tage</th><td>{{ g.counts.window }}</td></tr>
      <tr><th>Zuletzt</th><td class="muted">angenommen {{ g.counts.last_delivery or "nie" }} ·
        Ping {{ g.counts.last_ping or "nie" }} · abgelehnt {{ g.counts.last_refusal or "nie" }}</td></tr>
    </table>
    <h4>Zugänge</h4>
    {% if g.accesses %}
    <table>
      <tr><th>Absender</th><th>Prinzipal</th><th>Schlüssel</th><th>Gültig bis</th><th>Zuletzt benutzt</th><th></th></tr>
      {% for a in g.accesses %}
      <tr>
        <td>{{ a.label or "–" }}</td><td><code>{{ a.principal }}</code></td><td><code>{{ a.id }}</code></td>
        <td>{% if a.state == "revoked" %}<span class="badge off">entzogen</span>
            {% elif a.state == "expired" %}<span class="badge off">abgelaufen</span>
            {% elif a.state == "soon" %}<span class="badge todo">{{ a.expires }}</span>
            {% else %}{{ a.expires }}{% endif %}</td>
        <td class="muted">{{ a.last_used or "nie" }}</td>
        <td>{% if a.state in ("valid", "soon") %}
          <form method="post" action="/tore/revoke{{ q }}" style="display:inline">
            <input type="hidden" name="name" value="{{ g.name }}">
            <input type="hidden" name="access" value="{{ a.principal }}">
            <button class="rowaction">Entziehen</button></form>{% endif %}</td>
      </tr>
      {% endfor %}
    </table>
    {% else %}<p class="muted">Noch kein Zugang — ohne Zugang kommt niemand durch.</p>{% endif %}
    {% if g.pending %}
    <table>
      <tr><th>Wartet auf Einlösung</th><th>Kopplung</th><th>Einlösbar bis</th><th>von</th><th></th></tr>
      {% for c in g.pending %}
      <tr><td>{{ c.label }}</td><td><code>{{ c.id }}</code></td><td>{{ c.until }}</td>
        <td class="muted">{{ c.issuer }}</td>
        <td><form method="post" action="/tore/withdraw{{ q }}" style="display:inline">
          <input type="hidden" name="name" value="{{ g.name }}">
          <input type="hidden" name="coupling" value="{{ c.id }}">
          <button class="rowaction">Zurückziehen</button></form></td></tr>
      {% endfor %}
    </table>
    {% endif %}
    <form method="post" action="/tore/couple{{ q }}" class="row">
      <input type="hidden" name="name" value="{{ g.name }}">
      <label>Absender <input name="label" required maxlength="80" placeholder="SAP A4H 001"></label>
      <label>Gültig (Tage) <input name="days" type="number" min="1" max="365" value="90" style="width:6rem"></label>
      <label>Einlösbar <select name="window">{% for k, w in windows %}
        <option value="{{ k }}">{{ w }}</option>{% endfor %}</select></label>
      <button>Kopplung erzeugen</button>
      <button formaction="/tore/access{{ q }}" class="secondary">Schlüssel sofort zeigen</button>
    </form>
    <p class="muted">Eine <strong>Kopplung</strong> trägt keinen Schlüssel, sondern einen Code,
    der einmal und nur im gewählten Fenster eingelöst werden kann — erst dann entsteht der
    Schlüssel (RFC-0136). „Schlüssel sofort zeigen“ ist der alte Weg für den, der selbst an
    SM59 sitzt.</p>
    <details><summary class="muted">Felder bearbeiten</summary>
      <form method="post" action="/tore/fields{{ q }}">
        <input type="hidden" name="name" value="{{ g.name }}">
        <input type="hidden" name="n" value="{{ g.field_rows|length }}">
        <table>
          <tr><th>Name</th><th>Typ</th><th>Länge</th><th>Pflicht</th><th>Geht in</th>
            <th>Auswahlwerte</th><th>Beschreibung</th><th>Beispiel</th><th>entfernen</th></tr>
          {% for f in g.field_rows %}{% set i = loop.index0 %}
          <tr>
            <td><input name="f{{ i }}_name" value="{{ f.name }}" maxlength="40" size="10"
                       pattern="[a-z][a-z0-9_]{0,39}"{% if not f.name %} placeholder="neu"{% endif %}></td>
            <td><select name="f{{ i }}_type">{% for k, w in field_types %}
              <option value="{{ k }}"{% if k == f.type %} selected{% endif %}>{{ w }}</option>{% endfor %}</select></td>
            <td><input name="f{{ i }}_max" value="{{ f.max }}" type="number" min="1" max="10000" style="width:5rem"></td>
            <td><input type="checkbox" name="f{{ i }}_required" value="1"{% if f.required %} checked{% endif %}></td>
            <td><select name="f{{ i }}_to">{% for k, w in field_targets %}
              <option value="{{ k }}"{% if k == f.to %} selected{% endif %}>{{ w }}</option>{% endfor %}</select></td>
            <td><input name="f{{ i }}_choices" value="{{ f.choices }}" size="12" placeholder="a, b, c"></td>
            <td><input name="f{{ i }}_description" value="{{ f.description }}" maxlength="200" size="20"></td>
            <td><input name="f{{ i }}_sample" value="{{ f.sample }}" maxlength="200" size="12"></td>
            <td>{% if f.name %}<input type="checkbox" name="f{{ i }}_drop" value="1">{% endif %}</td>
          </tr>
          {% endfor %}
        </table>
        <p class="muted">Genau ein Feld geht in die <strong>Referenz</strong> und eines in den
        <strong>Titel</strong> (beide Pflicht), höchstens eines in den <strong>Text</strong>;
        alles andere wird ein technisches Feld des Vorgangs. Länge nur bei Text. Die Vorlagen
        entstehen aus dieser Liste — was das Tor beschreibt und was es annimmt, ist dasselbe.
        Unbekannte Felder lehnt das Tor mit ihrem Namen ab.</p>
        <button>Felder speichern</button>
      </form>
    </details>
    <details><summary class="muted">Tor ändern oder entfernen</summary>
      <form method="post" action="/tore/add{{ q }}" class="row">
        <input type="hidden" name="name" value="{{ g.name }}">
        <label>Prozess <select name="process">{% for p in v.processes %}
          <option value="{{ p.name }}"{% if p.name == g.process %} selected{% endif %}>{{ p.name }}</option>{% endfor %}</select></label>
        <label>Benutzer <input name="user" value="{{ g.user }}" maxlength="40"></label>
        <button>Speichern</button>
      </form>
      <form method="post" action="/tore/remove{{ q }}" class="row">
        <input type="hidden" name="name" value="{{ g.name }}">
        <label><input type="checkbox" name="confirm" value="1"> wirklich — alle Zugänge werden entzogen</label>
        <button class="danger">Tor entfernen</button>
      </form>
    </details>
  </div>
  {% endfor %}
  {% if v.processes %}
  <h3>Neues Tor</h3>
  <form method="post" action="/tore/add{{ q }}" class="row">
    <label>Name <input name="name" required pattern="[a-z][a-z0-9-]{1,39}" maxlength="40" placeholder="sap-support"></label>
    <label>Prozess <select name="process">{% for p in v.processes %}<option value="{{ p.name }}">{{ p.name }}</option>{% endfor %}</select></label>
    <label>Benutzer <input name="user" maxlength="40" placeholder="(wie der Name)"></label>
    <button>Tor anlegen</button>
  </form>
  <p class="muted">Ein neues Tor erwartet die Standardfelder <code>ref</code>, <code>title</code>,
  <code>text</code> (Pflicht), <code>system</code> und <code>occurred</code>.</p>
  {% endif %}
</div>

<div class="card">
  <h2>Prozesse</h2>
  <p class="muted">Was ein Tor startet. Ein Prozess kann mehrere Tore haben (SAP, Formular, …).</p>
  {% if v.processes %}
  <table>
    <tr><th>Name</th><th>Warteschlange</th><th>Art</th><th>Ziel</th><th>Tore</th></tr>
    {% for p in v.processes %}
    <tr><td>{{ p.name }}{% if p.label %} <span class="muted">· {{ p.label }}</span>{% endif %}</td>
      <td><code>{{ p.queue }}</code></td><td>{{ kinds.get(p.kind, p.kind) }}</td>
      <td>{% if p.target %}<code>{{ p.target }}</code>{% else %}<span class="badge off">keine Vorgänge-Instanz</span>{% endif %}</td>
      <td>{{ p.gates|join(", ") or "–" }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}
  <h3>Prozess anlegen oder ändern</h3>
  <form method="post" action="/tore/process{{ q }}" class="row">
    <label>Name <input name="name" required pattern="[a-z][a-z0-9-]{1,39}" maxlength="40" placeholder="sap-anfrage"></label>
    <label>Warteschlange <input name="queue" maxlength="40" placeholder="eingang"></label>
    <label>Art <select name="kind">{% for k, w in kinds.items() %}<option value="{{ k }}">{{ w }}</option>{% endfor %}</select></label>
    <label>Instanz <input name="instance" maxlength="80" placeholder="(die Produktions-Instanz)"></label>
    <label>Bezeichnung <input name="label" maxlength="80"></label>
    <button>Speichern</button>
  </form>
  <p class="muted">Die Warteschlange ist eine der Vorgänge-Instanz (z. B. <code>sap-support</code>);
  wer die Arbeit dort aufnimmt, entscheidet ihre Einstellung (Erstbearbeitung, Leitung).</p>
</div>
"""

# Rendered directly, NOT via Post/Redirect/Get -- like TOKEN_SHOW_BODY: a
# reload must not show the key again, and it is in no URL and no log.
GATE_KEY_BODY = """
<a class="back" href="/tore{{ q }}">← Zurück zu den Toren</a>
<h1>Zugang „{{ d.label }}“ zum Tor {{ name }}</h1>
<div class="card">
  <p><strong>Dieser Schlüssel wird nur jetzt angezeigt.</strong> Er ist das Passwort
  des Zugangs; die Plattform hat nur seinen Hash.</p>
  <p><code style="font-size:1.05rem;word-break:break-all">{{ key }}</code></p>
  <p class="muted">Gültig bis {{ d.expires[:10] }} · Prinzipal <code>{{ d.principal }}</code> ·
  Schlüssel <code>{{ d.id }}</code></p>
</div>
<div class="card">
  <h2>In SAP: SM59, Verbindungstyp G</h2>
  <table>
    <tr><th>Zielhost</th><td><code>{{ s.host or "(der Host des Mandanten)" }}</code></td></tr>
    <tr><th>Servicenummer</th><td><code>443</code>, SSL aktiv (Zertifikatskette in STRUST)</td></tr>
    <tr><th>Pfadpräfix</th><td><code>{{ s.path or "/gate/" ~ name }}</code></td></tr>
    <tr><th>Anmeldung</th><td>Basis-Authentifizierung · Benutzer <code>{{ s.user }}</code> ·
      Passwort = der Schlüssel oben</td></tr>
  </table>
  <p class="muted">Der Verbindungstest ist der Ping: Er antwortet mit dem Namen des Tors,
  dem Zugang und seinem Ablauf. Die Vorlage zum Befüllen:
  <code>{{ d.url or "/gate/" ~ name }}/template?form=placeholders</code>.</p>
</div>
<a class="btn" href="/tore{{ q }}">Fertig</a>
"""

# RFC-0136: the ticket, rendered directly like GATE_KEY_BODY -- it carries
# the redemption code, so it is in no URL, no log, and a reload does not
# show it again.
COUPLE_BODY = """
<a class="back" href="/tore{{ q }}">← Zurück zu den Toren</a>
<h1>Kopplung „{{ d.label }}“ zum Tor {{ name }}</h1>
<div class="card">
  <p><strong>Einlösbar bis {{ d.until.replace("T", " ")[:16] }} UTC, genau einmal.</strong>
  Der Schlüssel entsteht erst beim Einlösen und gilt dann {{ d.key_days }} Tage.
  Diese Seite zeigt das Ticket nur jetzt.</p>
  <p>Das Ticket (eine Zeile; ein Zeilenumbruch beim Kopieren schadet nicht):</p>
  <textarea readonly rows="5" style="width:100%;font-family:monospace;font-size:.85rem"
    onfocus="this.select()">{{ line }}</textarea>
  <p><a class="btn" download="kopplung-{{ name }}-{{ d.id }}.json"
        href="data:application/json;charset=utf-8;base64,{{ file }}">Als Datei herunterladen</a></p>
  <p class="muted">Kopplung <code>{{ d.id }}</code> · Prinzipal <code>{{ d.principal }}</code> —
  der Zugang steht als „wartet auf Einlösung“ beim Tor, bis jemand einlöst.</p>
</div>
<div class="card">
  <h2>Für einen Menschen (SAP SM59)</h2>
  <p>Diesen Link schicken; wer ihn öffnet, sieht einen Knopf, und erst der Klick erzeugt den
  Schlüssel — mit den SM59-Angaben. Eine Linkvorschau verbraucht ihn nicht.</p>
  <p><code style="word-break:break-all">{{ t.links.browser }}</code></p>
  {% if qr_svg %}<div style="display:flex;gap:1rem;align-items:center;flex-wrap:wrap">
  <div style="width:180px;max-width:100%" aria-label="QR-Code des Links">{{ qr_svg|safe }}</div>
  <p class="muted" style="flex:1;min-width:12rem">Oder mit dem Telefon scannen: Der QR-Code
  enthält nur diesen Link — er öffnet die Seite mit dem Knopf, nichts wird beim Scannen
  eingelöst.</p></div>{% endif %}
</div>
<div class="card">
  <h2>Für ein Programm (Node-RED, Skript, anderer Knoten)</h2>
  <p>Ein <code>POST</code> mit dem Code löst ein und bekommt den Schlüssel als JSON:</p>
  <pre style="white-space:pre-wrap;word-break:break-all">curl {% if t.pin %}--pinnedpubkey '{{ t.pin }}' -k {% endif %}-H 'Content-Type: application/json' \\
  -d '{"code":"{{ t.code }}"}' {{ t.redeem }}</pre>
  {% if t.pin %}<p class="muted">Diese Adresse hat kein öffentlich vertrautes Zertifikat. Das Ticket
  trägt deshalb den Fingerabdruck (<code>pin</code>, für curl) und das Zertifikat (<code>ca</code>,
  für Node-RED: TLS-Konfiguration „CA-Zertifikat“, für SAP: STRUST).</p>{% endif %}
  <p class="muted">Node-RED kann seine eigenen Zugangsdaten nicht selbst speichern: Der Fluss behält
  den Schlüssel in einem Kontextspeicher — oder ein Mensch löst über den Link ein und trägt ihn im
  Knoten „http request“ ein.</p>
</div>
<a class="btn" href="/tore{{ q }}">Fertig</a> <a href="/kopplungen{{ q }}">Alle Kopplungen</a>
"""

COUPLINGS_BODY = """
<div class="pagehead">
  <h1>Kopplungen{% if label %} · {{ label }}{% endif %}</h1>
</div>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if msg %}<p class="ok">{{ msg }}</p>{% endif %}
<p class="muted">Eine <strong>Kopplung</strong> übergibt einen Schlüssel, ohne ihn zu zeigen: ein
Ticket mit einem Code, der einmal und nur in seinem Fenster eingelöst werden kann. Erst das
Einlösen erzeugt den Schlüssel. Erzeugt werden sie auf der Seite <a href="/tore{{ q }}">Tore</a>.</p>
<div class="card">
  <h2>Offen</h2>
  {% if v.open %}
  <table>
    <tr><th>Art</th><th>Tor</th><th>Absender</th><th>Kopplung</th><th>Einlösbar bis</th><th>von</th><th></th></tr>
    {% for c in v.open %}
    <tr><td>{{ c.kind_title }}</td><td><code>{{ c.gate }}</code></td><td>{{ c.label }}</td>
      <td><code>{{ c.id }}</code></td><td>{{ c.until }}</td><td class="muted">{{ c.issuer }}</td>
      <td><form method="post" action="/tore/withdraw{{ q }}" style="display:inline">
        <input type="hidden" name="name" value="{{ c.gate }}">
        <input type="hidden" name="coupling" value="{{ c.id }}">
        <input type="hidden" name="back" value="kopplungen">
        <button class="rowaction">Zurückziehen</button></form></td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Keine offene Kopplung.</p>{% endif %}
</div>
<div class="card">
  <h2>Eingelöst</h2>
  {% if v.redeemed %}
  <table>
    <tr><th>Tor</th><th>Absender</th><th>Kopplung</th><th>Eingelöst</th><th>von Adresse</th><th>Weg</th><th>Schlüssel</th></tr>
    {% for c in v.redeemed %}
    <tr><td><code>{{ c.gate }}</code></td><td>{{ c.label }}</td><td><code>{{ c.id }}</code></td>
      <td>{{ c.redeemed }}</td><td class="muted">{{ c.redeemed_from }}</td><td>{{ c.via_title }}</td>
      <td><a href="/tore{{ q }}"><code>{{ c.key_id }}</code></a></td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Noch keine.</p>{% endif %}
</div>
<div class="card">
  <h2>Abgelaufen oder zurückgezogen <span class="muted" style="font-weight:normal">(30 Tage)</span></h2>
  {% if v.ended %}
  <table>
    <tr><th>Tor</th><th>Absender</th><th>Kopplung</th><th>Zustand</th><th>seit</th><th>von</th></tr>
    {% for c in v.ended %}
    <tr><td><code>{{ c.gate }}</code></td><td>{{ c.label }}</td><td><code>{{ c.id }}</code></td>
      <td>{{ c.state_title }}</td><td>{{ c.ended }}</td><td class="muted">{{ c.issuer }}</td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Keine.</p>{% endif %}
</div>
"""


@app.get("/kopplungen")
def couplings_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, label, role = _messages_target()
    if tid is None:
        return role
    named = role == "server_admin" and tid != default_tenant_id()
    return page(COUPLINGS_BODY, "Kopplungen", "couplings",
                v=gates_view.coupling_view(identity_couplings(), tid),
                label=(label if tid != default_tenant_id() else ""),
                q=(f"?tenant={quote(label)}" if named else ""),
                msg=request.args.get("msg"), error=request.args.get("err"))


def _gates_render(tid, label, role, msg=None, error=None):
    named = role == "server_admin" and tid != default_tenant_id()
    return page(GATES_BODY, "Tore", "gates", v=_gates_view(tid, label),
                label=(label if tid != default_tenant_id() else ""),
                kinds=dict(gates_view.CASE_KINDS), field_types=gates_view.FIELD_TYPES,
                field_targets=gates_view.FIELD_TARGETS, windows=coupling.WINDOW_CHOICES,
                q=(f"?tenant={quote(label)}" if named else ""), msg=msg, error=error)


@app.get("/tore")
def gates_page():
    denied = require_user_admin()
    if denied:
        return denied
    tid, label, role = _messages_target()
    if tid is None:
        return role
    return _gates_render(tid, label, role, request.args.get("msg"), request.args.get("err"))


@app.post("/tore/<op>")
def gates_post(op):
    """One form, one request; the host asks the role again (tenant_admin of
    this tenant or server_admin) and runs the same function as `oaap gate`."""
    denied = require_user_admin()
    if denied:
        return denied
    if not _same_origin():
        return "Zugriff verweigert: fremde Herkunft.", 403
    tid, label, role = _messages_target()
    if tid is None:
        return role
    named = role == "server_admin" and tid != default_tenant_id()
    back = ("/kopplungen" if request.form.get("back") == "kopplungen" else "/tore") + (
        f"?tenant={quote(label)}" if named else "")
    joiner = "&" if "?" in back else "?"
    if op not in GATE_OPS:
        return redirect(back, code=303)
    name = (request.form.get("name") or "").strip().lower()
    if not _GATE_NAME.match(name):
        return redirect(f"{back}{joiner}err=" + quote(
            "Name: 2–40 Zeichen, a–z, 0–9 und Bindestrich, am Anfang ein Buchstabe."), code=303)
    args = {"tenant": tid, "name": name}
    for k, mx in (("queue", 40), ("kind", 12), ("instance", 80), ("label", 80),
                  ("process", 40), ("user", 40), ("access", 60), ("days", 4),
                  ("window", 6), ("coupling", 8)):
        v = (request.form.get(k) or "").strip()[:mx]
        if v:
            args[k] = v
    if op == "fields":
        try:
            n = int(request.form.get("n") or 0)
        except ValueError:
            n = 0
        args["fields"] = gates_view.fields_from_form(request.form.get, n)
    if op == "remove":
        if not request.form.get("confirm"):
            return redirect(f"{back}{joiner}err=" + quote("Bitte „wirklich“ ankreuzen."), code=303)
        args["yes"] = True
    secret = code = link = None
    if op == "couple":
        if not args.get("label"):
            return redirect(f"{back}{joiner}err=" + quote(
                "Wer sendet durch diesen Zugang? z. B. „SAP A4H 001“."), code=303)
        # RFC-0136: code and link are made here and go into the ticket; the
        # host and identity get only their SHA-256.
        code, link = coupling.new_code(), coupling.new_link()
        args["code_hash"], args["link_hash"] = coupling.digest(code), coupling.digest(link)
    if op == "access":
        if not args.get("label"):
            return redirect(f"{back}{joiner}err=" + quote(
                "Wer sendet durch diesen Zugang? z. B. „SAP A4H 001“."), code=303)
        # Made here, shown once; the host and identity get only the hash.
        secret = secrets.token_urlsafe(32)
        args["hash"] = generate_password_hash(secret)
    res = _queue_and_wait("", {"action": "gate-admin", "op": op, "args": args}, GATE_WAIT_SECONDS)
    if res is None:
        return redirect(f"{back}{joiner}err=" + quote(
            "Der Knoten hat noch nicht geantwortet — bitte gleich neu laden."), code=303)
    if not res.get("ok"):
        return redirect(f"{back}{joiner}err=" + quote(res.get("message") or "abgewiesen"), code=303)
    if op == "couple" and isinstance(res.get("detail"), dict) and res["detail"].get("id"):
        t = coupling.gate_ticket(res["detail"], code, link)
        try:
            # F6: the whole ticket (940 characters, 2 KB with `ca`) makes a QR
            # code too dense to scan; the browser link (~80) does not.
            qr_svg = qr.svg(qr.encode(t["links"]["browser"]), scale=4).replace(
                ' width="', ' style="width:100%;height:auto" data-w="', 1)
        except (ValueError, KeyError):
            qr_svg = ""
        return page(COUPLE_BODY, f"Kopplung {name}", "gates", name=name, t=t, d=res["detail"],
                    qr_svg=qr_svg,
                    line=coupling.encode(t), file=base64.b64encode(json.dumps(
                        t, ensure_ascii=False, indent=2).encode("utf-8")).decode("ascii"),
                    q=(f"?tenant={quote(label)}" if named else ""))
    if op == "access" and isinstance(res.get("detail"), dict) and res["detail"].get("id"):
        d = res["detail"]
        return page(GATE_KEY_BODY, f"Zugang {name}", "gates", name=name, d=d,
                    key=f"oaapk_{d['id']}_{secret}", s=gates_view.sm59(d.get("url") or "",
                                                                     d.get("user") or name),
                    q=(f"?tenant={quote(label)}" if named else ""))
    return redirect(f"{back}{joiner}msg=" + quote(res.get("message") or "gespeichert"), code=303)
