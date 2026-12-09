"""The OpenAPI of a gate, generated from its field list (RFC-0147 §2, the
row "a gate": "OpenAPI from the field list").

Two readers: identity hands it to a caller with a key of the gate
(/gate/<name>/template?form=openapi -- a fourth form beside sample,
placeholders and fields, so no new path hides a `ref`), and the portal
renders it as a page on „Schnittstellen“. Both build it from the same
field list that gates.validate() checks a delivery against, so what the
description says and what the gate accepts cannot drift apart
(RFC-0135 §5).

Pure: no network, no disk. The words are German like the gate's other
answers (ping, templates, refusals): the people who read them set up an
SM59 destination or a flow, not a platform.
"""
import hashlib
import json
import re

import gates

OPENAPI = "3.1.0"


def _pattern(rx):
    return rx.pattern


def sample_of(f):
    """gates' sample of a field -- except where it would fail the gate's own
    check: a `ref` without a sample of its own gets "..." there, which
    REF_RE refuses (found by test D3, 2026-12-09). The description shows an
    example the gate accepts."""
    v = gates._sample(f)
    if f.get("to") == "ref" and not gates.REF_RE.match(v):
        return "REF-0001"
    return v


def field_schema(f):
    """The JSON schema of one field, as gates.validate() checks it."""
    t = f["type"]
    s = {}
    if t == "text":
        s = {"type": "string", "maxLength": int(f.get("max", 200))}
        if f.get("to") == "ref":
            s["pattern"] = _pattern(gates.REF_RE)
    elif t == "number":
        s = {"type": ["number", "string"], "pattern": _pattern(gates.NUMBER_RE)}
    elif t == "timestamp":
        s = {"type": "string", "format": "date-time", "pattern": _pattern(gates.TIMESTAMP_RE)}
    elif t == "date":
        s = {"type": "string", "format": "date", "pattern": _pattern(gates.DATE_RE)}
    elif t == "yesno":
        s = {"type": ["boolean", "string"]}
    elif t == "choice":
        s = {"type": "string", "enum": list(f.get("choices") or [])}
    words = [f.get("description") or ""]
    words.append("Format: " + gates.format_of(f))
    if f.get("to") in ("ref", "title", "text"):
        words.append({"ref": "wird zur Referenz des Vorgangs",
                      "title": "wird zum Titel des Vorgangs",
                      "text": "wird zum Text des Vorgangs"}[f["to"]])
    s["description"] = " -- ".join(w for w in words if w)
    s["examples"] = [sample_of(f)]
    return s


def delivery_schema(fields):
    return {"type": "object", "additionalProperties": False,
            "required": [f["name"] for f in fields if f.get("required")],
            "properties": {f["name"]: field_schema(f) for f in fields}}


def fields_version(fields):
    """Changes whenever the field list changes: a caller can compare."""
    raw = json.dumps(fields, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return "felder-" + hashlib.sha256(raw.encode()).hexdigest()[:10]


def _json(schema, example=None):
    c = {"schema": schema}
    if example is not None:
        c["example"] = example
    return {"application/json": c}


def _err(desc):
    return {"description": desc,
            "content": _json({"type": "object", "properties": {"error": {"type": "string"}}})}


_ANSWER_TEXT = {
    "name": "answer", "in": "query", "required": False,
    "schema": {"type": "string", "enum": ["text"]},
    "description": "answer=text (oder Accept: text/plain): Zeilen name=wert statt JSON, "
                   "die ein ABAP-Programm ohne Parser liest; Zeilenumbrueche im Wert als \\n"}

_CASE = {"type": "object", "properties": {
    "ok": {"type": "boolean"}, "number": {"type": "string", "description": "Nummer des Vorgangs"},
    "ref": {"type": "string"}, "status": {"type": "string"},
    "existing": {"type": "boolean", "description": "true: diese ref war schon geliefert"}}}

_READING = {"type": "object", "properties": {
    "ok": {"type": "boolean"}, "number": {"type": "string"}, "ref": {"type": "string"},
    "status": {"type": "string"}, "status_label": {"type": "string"},
    "updated": {"type": "string"},
    "answer": {"type": "string", "description": "die letzte Antwort der Bearbeitenden, nie Internes"}}}


def openapi(gate, server=""):
    """The OpenAPI 3.1 document of one gate. `gate` is its record from
    gates.json (name, user, fields); `server` the origin of the tenant's
    place (https://host) or '' when the node has no external name."""
    name = gate["name"]
    fields = gate["fields"]
    user = gate.get("user") or name
    base = f"/gate/{name}"
    body = delivery_schema(fields)
    sample = {f["name"]: sample_of(f) for f in fields}
    req = [f["name"] for f in fields if f.get("required")]
    unauth = {"description": "Anmeldung fehlt oder Schluessel ungueltig -- dieselbe Antwort "
                             "fuer jeden Grund, auch fuer ein unbekanntes Tor"}
    doc = {
        "openapi": OPENAPI,
        "info": {
            "title": f"OAAP-Tor {name}",
            "version": fields_version(fields),
            "description": (
                f"Ein Tor nimmt Lieferungen eines anderen Systems an und startet daraus einen "
                f"Vorgang. Anmeldung: Basic mit Benutzer {user} und einem Schluessel dieses Tors "
                f"als Passwort, oder Bearer mit dem Schluessel. Lieferung als JSON oder als "
                f"Formularfelder, UTF-8 (oder charset=iso-8859-1), hoechstens "
                f"{gates.BODY_MAX_KB} KB. Unbekannte Felder werden mit ihrem Namen abgelehnt. "
                f"Dieselbe ref zweimal ist eine Lieferung. Die Beschreibung entsteht aus der "
                f"Feldliste des Tors; aendert sich die Liste, aendert sich info.version."),
        },
        "servers": [{"url": server}] if server else [],
        "security": [{"basic": []}, {"bearer": []}],
        "components": {"securitySchemes": {
            "basic": {"type": "http", "scheme": "basic",
                      "description": f"Benutzer {user}, Passwort = ein Schluessel dieses Tors"},
            "bearer": {"type": "http", "scheme": "bearer",
                       "description": "ein Schluessel dieses Tors"}},
            "schemas": {"Lieferung": body}},
        "paths": {
            base: {
                "get": {
                    "operationId": "ping",
                    "summary": "Verbindungstest (Ping)",
                    "description": "Zeigt Tor, Zugang, Ablauf des Schluessels, Prozess, Zahl der "
                                   "Felder und die letzte angenommene Lieferung. Nichts Geheimes. "
                                   "Mit Accept: application/json als JSON.",
                    "responses": {"200": {"description": "Das Tor ist erreichbar und der "
                                                         "Schluessel gilt."},
                                  "401": unauth}},
                "post": {
                    "operationId": "deliver",
                    "summary": "Liefern: einen Vorgang anlegen",
                    "description": "Pflichtfelder: " + (", ".join(req) or "keine") + ".",
                    "parameters": [_ANSWER_TEXT],
                    "requestBody": {"required": True, "content": {
                        "application/json": {"schema": body, "example": sample},
                        "application/x-www-form-urlencoded": {
                            "schema": {"$ref": "#/components/schemas/Lieferung"}}}},
                    "responses": {
                        "201": {"description": "Vorgang angelegt",
                                "content": _json(_CASE)},
                        "200": {"description": "Diese ref war schon geliefert: der vorhandene "
                                               "Vorgang (existing: true)",
                                "content": _json(_CASE)},
                        "400": _err("Inhalt nicht lesbar"),
                        "401": unauth,
                        "415": _err("weder JSON noch Formularfelder, oder ein anderer "
                                    "Zeichensatz"),
                        "422": {"description": "abgelehnt: die Feldliste passt nicht (errors "
                                               "nennt jedes Feld)",
                                "content": _json({"type": "object", "properties": {
                                    "error": {"type": "string"},
                                    "errors": {"type": "array", "items": {"type": "string"}}}})},
                        "429": _err("zu viele Lieferungen dieses Tors in der letzten Stunde"),
                        "503": _err("kein Ziel erreichbar: dem Tor fehlt ein Prozess oder "
                                    "dessen Instanz")}}},
            base + "/{ref}": {
                "get": {
                    "operationId": "read",
                    "summary": "Stand einer Lieferung lesen",
                    "description": "Was DIESER Zugang unter ref geliefert hat: Nummer, Status "
                                   "und die letzte Antwort. Eine ref eines anderen Zugangs "
                                   "fehlt wie eine unbekannte.",
                    "parameters": [
                        {"name": "ref", "in": "path", "required": True,
                         "schema": {"type": "string", "pattern": _pattern(gates.REF_RE)},
                         "description": "die ref der Lieferung"}, _ANSWER_TEXT],
                    "responses": {"200": {"description": "der Stand",
                                          "content": _json(_READING)},
                                  "401": unauth,
                                  "404": _err("unter dieser ref hat dieser Zugang nichts "
                                              "geliefert")}}},
            base + "/template": {
                "get": {
                    "operationId": "template",
                    "summary": "Vorlage aus der Feldliste",
                    "description": "sample: ein Beispiel als JSON; placeholders: JSON mit "
                                   "{feld} zum Ersetzen; fields: die Feldliste als Tabelle; "
                                   "openapi: diese Beschreibung.",
                    "parameters": [{"name": "form", "in": "query", "required": False,
                                    "schema": {"type": "string", "enum": list(FORMS),
                                               "default": "sample"}}],
                    "responses": {"200": {"description": "die Vorlage"}, "401": unauth}}},
        },
        "x-oaap-gate": {"name": name, "user": user, "fields": len(fields),
                        "required": len(req)},
    }
    return doc


FORMS = ("sample", "placeholders", "fields", "openapi")

# what a place origin may look like before it goes into `servers`
ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$")


def origin_of(url):
    """'https://host' from a gate's address 'https://host/gate/<name>', or ''."""
    head = (url or "").split("/gate/", 1)[0]
    return head if ORIGIN_RE.match(head) else ""
