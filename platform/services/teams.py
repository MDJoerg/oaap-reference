"""Unternehmen und Teams eines Mandanten (RFC-0131) -- die reine Hälfte.

Geteilt von appctl (der Knoten handelt) und dem Portal (die Seite
„Organisation“ zeigt). Hier stehen nur Regeln und das Zusammensetzen der
Zeilen; kein Aufruf, keine Datei.

Was der Mandant sich merkt (`tenants.json`, Feld `org`), ist nur, was die
Seite zeigen muss (§4): Titel, Kurzname, erster Owner, wo und wann angelegt.
Mitglieder nie (D1: die Organisation führt sie selbst).

    {"company": {"owner": "anna", "areas": {"<instanz>": {"at": "...", "by": "..."}}},
     "teams": [{"slug": "vertrieb", "title": "Vertrieb", "owner": "bert",
                "created": "...", "by": "...",
                "group": {"path": "/Teams/vertrieb", "state": "made|present|none|failed",
                          "note": "..."},
                "areas": {"<instanz>": {"at": "...", "by": "..."}}}]}
"""
import re

MAX_NAME = 40                       # Name einer Organisation, Mandant und Kurzname zusammen
MAX_TEAMS = 200
GROUP_ROOT = "Teams"                # D8: /Teams/<kurzname> im Realm des Mandanten
SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
LOGIN = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
TITLE_BAD = re.compile(r"[\x00-\x1f\x7f<>]")
UMLAUT = (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss"))


def propose_slug(title, label=""):
    """Ein Kurzname aus dem Titel (die Seite schlägt ihn vor, §3)."""
    s = str(title or "").strip().lower()
    for a, b in UMLAUT:
        s = s.replace(a, b)
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    room = MAX_NAME - len(label) - 1 if label else MAX_NAME
    return s[:max(room, 0)].strip("-")


def slug_error(label, slug):
    """'' oder der Satz, warum `slug` kein Kurzname eines Teams sein kann (D5)."""
    s = str(slug or "")
    if not s:
        return "Ein Team braucht einen Kurznamen."
    if not SLUG.match(s):
        return ("Der Kurzname besteht aus Kleinbuchstaben, Ziffern und Bindestrichen "
                "und beginnt und endet mit einem Buchstaben oder einer Ziffer.")
    if "--" in s:
        return "Der Kurzname hat keine zwei Bindestriche hintereinander."
    if len(label) + 1 + len(s) > MAX_NAME:
        return (f"„{label}-{s}“ ist zu lang: Mandant und Kurzname zusammen höchstens "
                f"{MAX_NAME} Zeichen.")
    return ""


def title_error(title):
    t = str(title or "").strip()
    if not t:
        return "Ein Team braucht einen Titel."
    if len(t) > 80 or TITLE_BAD.search(t):
        return "Der Titel ist ein Text bis 80 Zeichen, ohne < und >."
    return ""


def owner_error(owner):
    if not LOGIN.match(str(owner or "")):
        return "Der Owner ist der Login einer Person des Mandanten (z. B. anna)."
    return ""


def owner_login(label, owner):
    """Der Login im Produkt: Personen aus dem Realm heißen auf der Plattform
    `<mandant>.<name>`, im Produkt (Forgejo: preferred_username) nur `<name>`
    -- gemessen 05.12.2026 an ws375. Beide Schreibweisen führen zur Person."""
    o = str(owner or "").strip()
    return o[len(label) + 1:] if label and o.startswith(label + ".") else o


# RFC-0131 §9 Stufe 3: Felder, die eine Einrichtungstür über einen Bereich
# zusätzlich haben will und in `area_fields` nennt. Nur diese schickt die
# Plattform, und nur an die Tür, die sie nennt (Forgejo kennt keine und
# weist unbekannte Felder ab).
AREA_FIELDS = ("group", "owner_idp")


def owner_record(users, label, owner, in_tenant):
    """Der Datensatz der Person `owner` im Mandanten: `<mandant>.<name>`
    (aus dem Realm) oder der Name selbst. `in_tenant(record)` sagt, ob der
    Datensatz zu DIESEM Mandanten gehört -- ein gleichnamiger in einem
    anderen Mandanten zählt nie."""
    names = [f"{label}.{owner}", owner] if label else [owner]
    for n in names:
        for u in users or []:
            if isinstance(u, dict) and u.get("username") == n and in_tenant(u):
                return u
    return None


def owner_idp(record, provider_key):
    """("<issuer> <sub>", "") der Bindung der Person am Anbieter des Mandanten,
    sonst ("", Satz). Zugeordnet wird nie über Namen (RFC-0041 K4): eine Tür,
    die ihre Personen nur über `sub` kennt, bekommt genau das."""
    if not record:
        return "", "Den Owner gibt es in diesem Mandanten nicht."
    b = record.get("idp") or {}
    provider, subject = str(b.get("provider") or ""), str(b.get("subject") or "")
    if not provider or not subject:
        return "", ("Der Owner hat sich noch nie über den Anmeldedienst des Mandanten "
                    "angemeldet -- ohne diese Anmeldung kennt ihn das Produkt nicht.")
    if provider != provider_key or not provider.startswith("oidc|"):
        return "", "Der Owner ist an einem anderen Anmeldedienst angemeldet als der Mandant."
    issuer = provider[len("oidc|"):]
    if " " in issuer or " " in subject:
        return "", "Die Anmeldung des Owners ist unlesbar."
    return f"{issuer} {subject}", ""


def area_name(label, slug=""):
    """Der Name im Produkt: der Mandant selbst oder `<mandant>-<kurzname>` (D5)."""
    return f"{label}-{slug}" if slug else label


def group_path(slug):
    return f"/{GROUP_ROOT}/{slug}"


def name_error(label, name, slugs):
    """'' wenn `name` ein Bereich DIESES Mandanten sein darf (§7.2: kein fremdes Präfix)."""
    if name == label:
        return ""
    if name.startswith(label + "-") and name[len(label) + 1:] in slugs:
        return ""
    return (f"„{name}“ ist weder der Mandant noch eines seiner Teams -- "
            f"angelegt wird nur „{label}“ oder „{label}-<kurzname>“.")


def org_of(tenant):
    """Das Feld `org` eines Mandanten, immer in voller Form."""
    o = (tenant or {}).get("org") or {}
    company = o.get("company") if isinstance(o.get("company"), dict) else {}
    teams = [t for t in (o.get("teams") or []) if isinstance(t, dict) and t.get("slug")]
    return {"company": {"owner": str(company.get("owner") or ""),
                        "areas": dict(company.get("areas") or {})},
            "teams": teams}


def team_of(org, slug):
    return next((t for t in org["teams"] if t.get("slug") == slug), None)


def own_items(label, items):
    """Aus der Liste eines Produkts nur die Bereiche dieses Mandanten (Name = Mandant
    oder mit seinem Präfix): ein geteiltes Forgejo zeigt nie fremde."""
    return [i for i in items or [] if isinstance(i, dict)
            and (i.get("id") == label or str(i.get("id") or "").startswith(label + "-"))]


def rows(label, org, systems):
    """Die Zeilen der Seite: das Unternehmen, dann die Teams.

    `systems` = [{"key", "name", "read", "error", "items": [{"id", "title",
    "owners", "visibility"}]}] -- je Ablagesystem, das Bereiche anlegt, wie
    der Knoten es zuletzt gelesen hat. Je Zeile und System: `present` (mit
    Owner), `absent` (Knopf „anlegen“) oder `unknown` (nicht lesbar)."""
    def cells(name, areas):
        out = []
        for s in systems:
            have = {i.get("id"): i for i in s.get("items") or []}
            made = (areas or {}).get(s["key"]) or {}
            if s.get("error"):
                state = "unknown"
            elif name in have:
                state = "present"
            else:
                state = "absent"
            item = have.get(name) or {}
            out.append({"key": s["key"], "name": s.get("name") or s["key"], "state": state,
                        "owners": item.get("owners") or [], "visibility": item.get("visibility") or "",
                        "made_at": str(made.get("at") or "")[:10], "made_by": made.get("by") or ""})
        return out

    c = org["company"]
    out = [{"kind": "company", "slug": "", "title": "Unternehmen", "name": area_name(label),
            "owner": c.get("owner") or "", "group": None,
            "cells": cells(area_name(label), c.get("areas"))}]
    for t in sorted(org["teams"], key=lambda x: str(x.get("title") or x.get("slug")).lower()):
        name = area_name(label, t["slug"])
        out.append({"kind": "team", "slug": t["slug"], "title": t.get("title") or t["slug"],
                    "name": name, "owner": t.get("owner") or "",
                    "group": t.get("group") or None,
                    "created": str(t.get("created") or "")[:10], "by": t.get("by") or "",
                    "cells": cells(name, t.get("areas"))})
    return out
