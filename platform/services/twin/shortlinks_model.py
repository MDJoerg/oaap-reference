"""A tenant's campaigns and short links in its own twin (RFC-0144 §11) -- pure.

The tenant's short-link service (the Wegweiser) is the master (D12, stage
2); the twin is a mirror, one direction. The node writes what its daily
pull kept (apps/shortlinks/<tenant>.json, counts only, §4) into the
tenant's twin, origin `platform:shortlinks`: an object `Campaign` per
campaign (source key `campaign:<key>` -- the key is fixed after creation,
so a renamed campaign stays the same object), `part_of` its parent; an
object `ShortLink` per link of the platform's area (source key
`link:<provider id>`), `belongs_to` its campaign; the daily counts as
series (`calls` on both, rolled up the tree on a campaign; `arrived` and
`stayed` on a campaign). No address, no target, no client, no person.

One source for both sides, as assets_model: the host registers
data_model() per tenant, shortlinks_run.py (in the twin's container)
writes the groups and series.

Every attribute and relation key carries the prefix `shortlinks` (sk()),
because attribute and relation keys are node-wide.
"""

ORIGIN = "platform:shortlinks"
PACKAGE = "oaap-shortlinks"
VERSION = "0.1.0"

CAMPAIGN, LINK = "Campaign", "ShortLink"
G_CAMPAIGN, G_LINK = "oaap.campaign", "oaap.shortlink"

# a campaign: active | archived | removed; a link: active | paused | removed
REMOVED = "removed"

# the daily series (RFC-0086): one point per UTC day at its 00:00, policy
# `long` -- 31 days raw, then per day for ten years. The first mirror of a
# tenant therefore reaches MIRROR_DAYS back, not the store's 90.
POLICY = "long"
EVERY_S = 86400
MIRROR_DAYS = 30
M_CALLS, M_ARRIVED, M_STAYED = "calls", "arrived", "stayed"


def _own(path):
    return "oaap-aas:Campaigns/0/1/" + path


# (key, value_type, semantic id, title)
_ATTRS = [
    ("key", "text", _own("Key"), "Kurzname"),
    ("state", "text", _own("State"), "Zustand"),
    ("startsOn", "date", _own("Campaign/StartsOn"), "Beginnt"),
    ("endsOn", "date", _own("Campaign/EndsOn"), "Endet"),
    ("depth", "int", _own("Campaign/Depth"), "Ebene"),
    ("owner", "text", _own("Link/Owner"), "Instanz"),
    ("channel", "text", _own("Link/Channel"), "Kanal"),
]

GROUPS = [
    # (key, on, semantic id, attributes, relations, title)
    (G_CAMPAIGN, CAMPAIGN, _own("Campaign"), ["key", "state", "startsOn", "endsOn", "depth"],
     ["partOf"], "Kampagne"),
    (G_LINK, LINK, _own("Link"), ["key", "state", "owner", "channel"], ["belongsTo"],
     "Kurzlink"),
]

RELATIONS = [
    # (key, from, to, semantic id, title, title_inverse)
    ("partOf", CAMPAIGN, CAMPAIGN, _own("Rel/PartOf"), "Teil von", "umfasst"),
    ("belongsTo", LINK, CAMPAIGN, _own("Rel/BelongsTo"), "gehört zu", "hat Kurzlink"),
]

OBJECTS = [
    (CAMPAIGN, "Kampagne", "Kampagnen", _own("Campaign")),
    (LINK, "Kurzlink", "Kurzlinks", _own("Link")),
]


def sk(name):
    """`state` -> `shortlinksState`: node-wide keys carry their origin."""
    return "shortlinks" + name[0].upper() + name[1:]


def attrs(values):
    """{short name: value} -> {registered key: value}, None left out."""
    return {sk(k): v for k, v in values.items() if v is not None}


def campaign_key(key):
    return "campaign:" + key


def link_key(lid):
    return "link:" + lid


def data_model():
    """The `data_model` section (oaap.data.model §2.2) of the mirror."""
    return {
        "object_types": [{"key": k, "title": t, "title_plural": tp, "semantic_id": s}
                         for k, t, tp, s in OBJECTS],
        "attribute_types": [{"key": sk(k), "title": t, "value_type": vt, "semantic_id": s}
                            for k, vt, s, t in _ATTRS],
        "group_types": [{"key": g, "on": on, "title": t, "semantic_id": s,
                         "attributes": [sk(a) for a in at],
                         "relations": [sk(r) for r in rel]}
                        for g, on, s, at, rel, t in GROUPS],
        "relation_types": [{"key": sk(k), "from": f, "to": to, "semantic_id": s,
                            "title": t, "title_inverse": ti}
                           for k, f, to, s, t, ti in RELATIONS],
    }
