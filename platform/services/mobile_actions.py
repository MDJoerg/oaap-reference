"""The actions a paired phone may send (RFC-0142 §6, stage 3).

One file for two services: identity asks the passkey for exactly one
action and hashes what it was asked for; the portal hashes what arrives
and sends it only if both hashes agree. Both clean the request with the
same function here, so the two hashes cannot drift (one rule, one place).

Stage 3, first part: the switches that cannot wait and can be undone --
each is a spool action the node already judges (`bindings.ACTIONS`).
Never on the phone (D6): removing an instance or data, users and roles,
tenants, domains, keys and secrets, the server's package updates,
backups and restores. They are not listed here, so they cannot be asked
for, confirmed or sent from a phone.

Pure: no Flask, no files.
"""
import hashlib
import json

# action -> fields. A field is "bool" (required, true/false), a number
# (optional text of at most that many characters), or a tuple of the
# allowed words (required; "" may be one of them).
ACTIONS = {
    "maintenance": {"on": "bool", "message": 500},
    "login-required": {"on": "bool", "reason": 300},
    "restart": {},
    "wake": {},
    "ai-fetchers": {"level": ("", "training", "all"), "reason": 300},
    # "Jetzt prüfen" only -- switching the check is an owner's, at a screen
    "site-check": {"op": ("run",)},
}
NAME_MAX = 120

TITLES = {"maintenance": ("Wartung an", "Wartung aus"),
          "login-required": ("Anmeldung erzwingen", "Anmeldung freigeben"),
          "restart": "Neu starten", "wake": "Aufwecken",
          "ai-fetchers": {"": "KI-Abrufer zulassen", "training": "KI-Training sperren",
                          "all": "Alle KI-Abrufer sperren"},
          "site-check": "Seiten-Check jetzt prüfen"}


def clean(action, params):
    """(payload, '') with exactly the fields of the action, or (None, why).
    A text that belongs to an "on" is dropped with the "off"."""
    fields = ACTIONS.get(str(action or ""))
    if fields is None:
        return None, "Diese Aktion gibt es am Handy nicht."
    params = params if isinstance(params, dict) else {}
    out = {}
    for k, kind in fields.items():
        v = params.get(k)
        if kind == "bool":
            if not isinstance(v, bool):
                return None, f"„{k}“ muss wahr oder falsch sein."
            out[k] = v
        elif isinstance(kind, tuple):
            v = "" if v is None else v
            if not isinstance(v, str) or v not in kind:
                return None, f"„{k}“ hat einen unbekannten Wert."
            out[k] = v
        else:
            out[k] = str(v or "").strip()[:kind] if isinstance(v, (str, type(None))) else ""
    if out.get("on") is False:
        for k, kind in fields.items():
            if isinstance(kind, int):
                out[k] = ""
    if action == "ai-fetchers" and not out["level"]:
        out["reason"] = ""
    return out, ""


def clean_name(name):
    """The instance key as the phone sent it, or '' (the node judges it)."""
    n = str(name or "").strip()
    return n if 0 < len(n) <= NAME_MAX and all(c.isalnum() or c in "-_." for c in n) else ""


def digest(instance, action, payload):
    """What the passkey confirmed: one hash over the instance, the action
    and its cleaned fields."""
    text = json.dumps({"instance": instance, "action": action, "params": payload},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def title(action, payload):
    """The sentence the phone and the audit show, e.g. „Wartung an“."""
    t = TITLES.get(action, action)
    if isinstance(t, tuple):
        return t[0] if (payload or {}).get("on") else t[1]
    if isinstance(t, dict):
        return t.get((payload or {}).get("level", ""), action)
    return t
