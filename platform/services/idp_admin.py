"""Managing a provider from OAAP: the connector contract, and Keycloak
as its first connector.

RFC-0041 K3, decided AGAINST the recommendation: OAAP creates the realm
and the client itself instead of only consuming one somebody made by
hand. The objection that was overruled does not disappear by being
overruled -- it becomes this file's job. An integration ages against
somebody else's product, and that kind of ageing is invisible until it
breaks.

So this is deliberately NOT "the Keycloak integration". It is a
CONTRACT with one implementation, because Joerg named the shape on
2026-09-23: Keycloak is the first connector *with an API*, and when a
second SSO product arrives -- one whose settings we also want to make
and then write into our own configuration -- it should be a file and a
row in a table, not a redesign.

A connector is these verbs and nothing else:

    version   what the product says it is, so the pinned number is
              CHECKED rather than merely written down
    space     the place one tenant's people live in (Keycloak: a realm)
    client    the confidential OIDC client OAAP presents itself as
    issuer    the URL that space writes into its tokens
    settings  the two switches of K7 INSIDE that space -- who may
              register themselves, and whether a second factor is asked
              for (RFC-0041 step 6, built 2026-09-23)
    export    that space and its people in one file, for the move
              (RFC-0041 K6, step 7, built 2026-09-23)
    mcp_clients  the two clients of an MCP gateway in a tenant's space,
              made on request and only ever disabled (RFC-0073 stage 3,
              oaap.core.tenant 2.9.1, built 2026-11-07)
    invited_users  RFC-0126 (D2, D12): the narrow door through `never:
              users`. It makes, in ONE tenant's space, the client
              `oaap-people` whose service account may manage and read that
              space's users and query its groups -- and identity, holding
              only that client's secret, creates people with the marker
              `oaap_invited_by` and touches no other. Made when the
              server_admin turns the tenant's switch on, only ever
              disabled; `users` itself stays in `never`.
    team_owner  RFC-0131 D9 (Jörg, 2026-12-05): the second narrow door.
              When the tenant admin makes a team, the platform puts the
              team's FIRST owner, once, into the team's realm group
              `/Teams/<slug>` -- a person who exists, named by the subject
              of their binding, in the tenant's own space. It adds one
              membership and nothing else: no person is made or changed,
              no other group is touched, nobody is ever taken out. Further
              members are the tenant admin's, in the realm.

The first four are required of any connector; `settings` and `export`
are optional and declared, so a product that cannot do one says so
instead of failing at an operator. `later` is empty now, and `users`
is in `never` rather than in `later`, because OAAP does not create
people in somebody's realm and is not going to start. A verb that is
named and absent is a smaller lie than one that is silently missing.

`export` is the verb that broke the shape of this file in a useful
way, and it is worth saying why. Every other verb is an HTTP call to
the product's admin API. This one is NOT -- not at Keycloak, and the
reason was measured rather than reasoned: the admin API's export
answers 200, carries the clients and the client secret, and contains
**not one person**. So a connector row now says which DOOR a verb
comes through, and `export` at Keycloak comes through the product's
own tool, run in a throwaway container beside the database the
serving one uses. That door is not a detail of Keycloak. It is the
first evidence that "a connector" is not the same thing as "an API
client", and the table had room for the difference.

`settings` carries the rule that this step is about, and it is the
second half of the sentence Joerg wrote the shape with -- *make the
settings that matter to us, and then write them into our own
configuration*. What is written into our configuration is what the
space ANSWERED afterwards, never what OAAP asked for. The same
distinction as `measured` against `asserted` one level up: a record
that says what somebody intended, while the realm says something else,
is worse than no record, because the operator reads it and stops
looking.

Three rules here are not settings and never become settings:

* **Nothing deletes** (`method_refusal`). K3.3: managing is not owning.
  A realm OAAP found stays usable by hand, and a realm OAAP made still
  holds the club's identities -- deleting a tenant must never delete
  the people in it. The rule sits on the path every call takes, not in
  the absence of a line somebody could add later.
* **The version is checked before anything is created**
  (`plan_refusal`). K3.2 says OAAP never half-creates a realm; the
  cheapest way to keep that is to find out first that this is not the
  server we were measured against.
* **The admin address obeys the channel rule** (`idp.channel_refusal`),
  for a stronger reason than an issuer does: a credential that can
  create realms travels it.

Pure functions, plus ONE class at the bottom that speaks HTTP -- and
that class is the only thing in this file that does. Everything worth
judging is above it and needs no server: the plan, its order, the
refusals, and what an answer means.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

import idp

# ---------------------------------------------------------------------------
# The contract
#
# One row per product. Nearly everything the code below needs comes
# out of this table: the addresses, where the version hides in the
# answer, how an issuer is spelled, which credential shapes exist.
#
# What does NOT fit in a table is the shape of the two requests that
# create something -- a realm and a client are Keycloak's own words for
# Keycloak's own fields. Those live in functions registered in `_BODIES`
# below, so a second product is still a file and two rows and never an
# `if` in the middle of the plan.

CONNECTOR_KINDS = {
    "keycloak": {
        "product": "Keycloak",
        "pinned": idp.KEYCLOAK_PINNED,
        "measured": "2026-09-22",
        # What a tenant gets at this product, in this product's word.
        "space_word": "realm",
        "reserved": ("master", "admin", "account"),
        # Where the server states its own version, and where in the
        # answer. This is what makes the pinned number checkable.
        "version_path": "/admin/serverinfo",
        "version_field": ("systemInfo", "version"),
        # How the issuer of a space is spelled.
        "issuer_template": "{base}/realms/{space}",
        # Every address OAAP uses at this product, by the name the code
        # asks for. `provision_plan` and `Admin` both read them here,
        # so what a plan PRINTS and what a run CALLS cannot drift.
        "paths": {
            "spaces": "/admin/realms",
            "space": "/admin/realms/{space}",
            "clients": "/admin/realms/{space}/clients",
            "client": "/admin/realms/{space}/clients/{uuid}",
            "client_secret":
                "/admin/realms/{space}/clients/{uuid}/client-secret",
            "required_action":
                "/admin/realms/{space}/authentication/required-actions/"
                "{alias}",
            # The administrator group (RFC-0056). `{alias}` carries the
            # name of a realm role, `{client}` the uuid of the client
            # whose roles are meant.
            "groups": "/admin/realms/{space}/groups",
            "group_client_roles":
                "/admin/realms/{space}/groups/{uuid}/role-mappings/clients/"
                "{client}",
            # Group paths for `oaap authz setup` (spec 2.11, RFC-0056 §6).
            "group_children": "/admin/realms/{space}/groups/{uuid}/children",
            "client_roles": "/admin/realms/{space}/clients/{client}/roles",
            "client_mappers":
                "/admin/realms/{space}/clients/{uuid}/protocol-mappers/models",
            "realm_roles": "/admin/realms/{space}/roles",
            "realm_role_composites":
                "/admin/realms/{space}/roles/{alias}/composites",
            # RFC-0066 / destinations 2.9.6: who may edit an attribute a
            # destination acts on. Read by the destination check; since
            # RFC-0109 stage 3 (verb `claims`) an attribute OAAP propagates
            # is APPENDED when it is missing -- editable by administrators
            # only. An existing attribute is never changed.
            "user_profile": "/admin/realms/{space}/users/profile",
            # RFC-0109 section 12 (verb `claims`): the client scope that
            # puts the attribute into the token, and the platform client's
            # default scopes. `{alias}` carries the scope's id.
            "client_scopes": "/admin/realms/{space}/client-scopes",
            "client_default_scopes":
                "/admin/realms/{space}/clients/{uuid}/default-client-scopes",
            "client_default_scope":
                "/admin/realms/{space}/clients/{uuid}/default-client-scopes/{alias}",
            # RFC-0091 §3: the brokers in front of the realm -- other
            # doors than the registration page. Read only, never
            # written (D5): adding a door is the operator's act in the
            # product's console.
            "identity_providers":
                "/admin/realms/{space}/identity-provider/instances",
            # RFC-0073 T6: is the person behind a binding's subject in
            # this space? Read only, one record by its id, never a list
            # and never written -- `never` below still holds. A narrow
            # credential gets 403 here, and then nothing is re-pointed.
            "user": "/admin/realms/{space}/users/{uuid}",
            # RFC-0126 (verb `invited_users`): the client's service account
            # and its role mappings at the management client.
            "service_account_user":
                "/admin/realms/{space}/clients/{uuid}/service-account-user",
            "user_client_roles":
                "/admin/realms/{space}/users/{uuid}/role-mappings/clients/{client}",
            # RFC-0131 D9 (verb `team_owner`): the groups of one person,
            # and one membership. `{alias}` carries the group's id.
            "user_groups": "/admin/realms/{space}/users/{uuid}/groups",
            "user_group": "/admin/realms/{space}/users/{uuid}/groups/{alias}",
        },
        # The provider's own id of a space, in the space document. It
        # survives a new address and does NOT survive deleting and making
        # the space again -- which is what makes it the proof of RFC-0073
        # T6 that a space at a new issuer is the same space.
        "space_id_field": "id",
        # RFC-0056: the narrow door for the customer's own
        # administrator. A GROUP that carries these roles of
        # `roles_client` and nothing else -- not a user, because
        # `never` below says OAAP creates no people. Measured on
        # 2026-10-03 against 26.7.4 (program/messungen/
        # keycloak-verwalter-messung.py): enough for people and groups,
        # 403 everywhere else -- except that an EXISTING realm role that
        # is a composite over `realm-admin` can still be assigned, which
        # is why `escalation_roles` refuses before anything is written.
        # RFC-0045 stage 3: the token carries the groups of the person --
        # but ONLY through a mapper on the client, and the client OAAP
        # makes had none (measured 2026-10-03: no `groups` claim reached
        # OAAP at all). The claim holds the group PATH, never an id: the
        # product's own mapper offers nothing else (measured), which is why
        # a mapping is by path and a renamed group stops granting.
        "group_claim": {
            "mapper": "oidc-group-membership-mapper",
            "name": "oaap-groups",
            "claim": "groups",
        },
        "admin_group": {
            "name": "oaap-verwalter",
            "roles_client": "realm-management",
            "roles": ("manage-users", "view-users", "query-users",
                      "query-groups"),
        },
        # K7's two switches in this product's own words. `where` names
        # the document that holds the switch -- at Keycloak they live
        # in two different ones, which is exactly the sort of thing a
        # table is for and an `if` in the middle of a plan is not.
        "switches": {
            "self_registration": {
                "where": "space", "field": "registrationAllowed"},
            "second_factor": {
                "where": "required_action", "alias": "CONFIGURE_TOTP"},
        },
        # Where a credential is redeemed for an admin token. `master`
        # is Keycloak's server realm; see `credential_note`.
        "auth_realm": "master",
        "token_template": "{base}/realms/{realm}/protocol/openid-connect/token",
        "auth_kinds": ("client", "password"),
        # The move's export (K6, step 7), and the one verb here that
        # is not an HTTP call. `door` says so out loud. What the
        # measuring found, on 2026-09-23 against 26.7.4:
        #
        #   * POST /admin/realms/{r}/partial-export answers 200 and
        #     carries clients, roles, groups and the CLIENT SECRET --
        #     and no users at all. A file that looks complete.
        #   * `kc.sh export` run inside the SERVING container finds no
        #     KC_DB_* there (the entrypoint exports them into its own
        #     process, so `docker exec` never sees them), silently
        #     falls back to the built-in empty H2, and writes a
        #     flawless export of a realm nobody has ever used. Exit 0.
        #     It also re-persists that container's configuration, which
        #     is a second reason not to run it there.
        #   * The same tool in a THROWAWAY container, on the same
        #     private network and the serving container's database,
        #     writes the realm with its people and their password
        #     hashes.
        #
        # So: the third door, and `move.export_count_refusal` counts
        # the file afterwards -- because two of those three doors
        # produce a wrong file without failing, and a rule that counts
        # does not care how the next door is built.
        "export": {
            "door": "container",
            # Which OAAP app carries this product, so a connector can
            # be matched to the instance that serves it. Without an
            # instance on THIS node there is no container door, and
            # `oaap idp export` says that instead of guessing.
            "app_id": "keycloak",
            "service": "keycloak",
            "db_service": "db",
            "dir": "/tmp/oaap-export",
            "file": "/tmp/oaap-export/{space}-realm.json",
            # Where the product itself says how many people are in a
            # space. The counting rule needs a second opinion, and it
            # has to come from the provider, not from the file.
            "count_path": "/admin/realms/{space}/users/count",
            "people_key": "users",
        },
        "verbs": ("version", "space", "client", "issuer", "settings",
                  "export", "admin_group", "groups", "mail", "mcp_clients",
                  "app_clients", "claims", "invited_users", "team_owner"),
        # Empty since step 7, and left here on purpose: a connector
        # that grows a verb should have somewhere to name it first.
        "later": (),
        # Named and never to be built: OAAP does not create, change or
        # remove people in somebody's realm -- that is the club's, and
        # K3.3 is the whole reason this file has no DELETE. RFC-0126
        # narrows it for ONE case and one verb (`invited_users`): people
        # an app invited, marked, in a space OAAP made, for a tenant whose
        # server_admin allowed it. Every other person stays untouchable.
        "never": ("users",),
        "provider_kind": "oidc",
    },
}

# What every connector must be able to do to be usable at all.
REQUIRED_VERBS = ("version", "space", "client", "issuer")

# What a connector MAY declare. A verb outside both lists is a typo
# that would otherwise sit in the table looking like a capability.
OPTIONAL_VERBS = ("settings", "export", "admin_group", "groups", "mail",
                  "mcp_clients", "app_clients", "claims", "invited_users",
                  "team_owner")

# RFC-0131 D9: the only groups `team_owner` puts anybody into.
TEAM_GROUP_ROOT = "Teams"


def team_owner_refusal(kind, path, subject):
    """Why `team_owner` may not be asked for this group and person, or ''."""
    bad = verb_refusal(kind, "team_owner")
    if bad:
        return bad
    segs = group_segments(path)
    if not segs or len(segs) != 2 or segs[0] != TEAM_GROUP_ROOT:
        return (f"'{path}' is not a team's group: the platform puts an owner "
                f"only into /{TEAM_GROUP_ROOT}/<slug> (RFC-0131 D9)")
    s = str(subject or "")
    if not s or len(s) > 64 or not re.match(r"^[A-Za-z0-9-]+$", s):
        return "the owner is named by the subject of their binding, and this is none"
    return ""
KNOWN_VERBS = REQUIRED_VERBS + OPTIONAL_VERBS

# The switches of K7, in OAAP's words rather than any product's. The
# values are OAAP's too: a product that spells them differently spells
# them differently in its own row, not here.
SWITCHES = ("self_registration", "second_factor")

# The methods OAAP uses against somebody else's identity server.
# DELETE is absent and stays absent -- see `method_refusal`. PATCH is
# absent for a duller reason: nothing here needs it, and a method
# nobody needs is a method nobody has reviewed.
SAFE_METHODS = ("GET", "POST", "PUT")

SPACE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,35}$")
CONNECTOR_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


def connector_of(kind):
    """The declaration for a connector kind, or {}."""
    return dict(CONNECTOR_KINDS.get((kind or "").strip().lower()) or {})


def connector_kinds():
    """Every kind this build speaks, in a stable order."""
    return tuple(sorted(CONNECTOR_KINDS))


def declares(kind, verb):
    """Whether this connector says it can do this verb at all.

    Asked before every optional verb is used. The four required ones
    are checked once, by `kind_refusal`; the optional ones have to be
    asked about here, because "this build cannot do it at this product"
    is an answer an operator can act on and a traceback is not.
    """
    return (verb or "") in (connector_of(kind).get("verbs") or ())


def verb_refusal(kind, verb):
    """Why this connector cannot be asked for this verb."""
    bad = kind_refusal(kind)
    if bad:
        return bad
    c = connector_of(kind)
    if declares(kind, verb):
        return ""
    if verb in (c.get("never") or ()):
        return (f"OAAP does not do '{verb}' at any provider, and this is "
                "not a gap: the people in a space are the tenant's, not "
                "OAAP's (RFC-0041 K3.3)")
    if verb in (c.get("later") or ()):
        return (f"'{verb}' is named in this connector and not built yet "
                f"-- {c['product']} can do it, OAAP cannot")
    return f"'{verb}' is not something a connector does"


def path_of(kind, name, space="", uuid="", alias="", query=None,
            client=""):
    """One of this connector's addresses, filled in.

    Both the plan and the run come through here. A plan that printed
    one address while the run called another would be a dry run that
    reassures about something else.
    """
    c = connector_of(kind)
    tpl = ((c.get("paths") or {}).get(name) or "")
    if not tpl:
        return ""
    path = tpl.format(space=space, uuid=uuid, alias=alias, client=client)
    if query:
        path += "?" + urllib.parse.urlencode(query)
    return path


def missing_verbs(kind):
    """Which required verbs this connector does not declare.

    Empty for every kind in the table today, and that is the point: a
    connector added later fails this before it fails an operator.
    """
    have = set(connector_of(kind).get("verbs") or ())
    return tuple(v for v in REQUIRED_VERBS if v not in have)


def incoherent_verbs(kind):
    """Verbs this connector says two things about, or no thing at all.

    A row that declares `users` and also lists it under `never` is not
    a small inconsistency -- it is a table saying two things about
    whether OAAP touches somebody's members. Caught here, at the
    contract, rather than at the door.

    `later` is read the same way, and that was a gap until step 7
    emptied it: a typo there named nothing, promised nothing and sat
    in the table looking like a considered position. `later` is a list
    of PROMISES, so every entry has to be a verb that could be kept.

    `never` deliberately is not held to that. What it names is not a
    verb this build has -- `users` is not in KNOWN_VERBS and must not
    be, because the whole point of the entry is that OAAP will not
    grow one. What `never` IS held to is not saying the opposite of
    another list.
    """
    c = connector_of(kind)
    have = set(c.get("verbs") or ())
    later = set(c.get("later") or ())
    never = set(c.get("never") or ())
    unknown = tuple(v for v in sorted(have | later)
                    if v not in KNOWN_VERBS)
    both = tuple(v for v in sorted((have & never) | (have & later)
                                   | (later & never)))
    return unknown + both


def method_refusal(method):
    """Why this HTTP method may not be used against a provider.

    K3.3 as something that RUNS rather than something that is promised
    in a README. The day somebody writes a tidy-up that removes the
    realm of a tenant being deleted, this is the line that stops it --
    and it stops it whether the call was written here or somewhere that
    imported this class.
    """
    m = (method or "").strip().upper()
    if not m:
        return "a call needs a method"
    if m not in SAFE_METHODS:
        return (f"{m} is not a method OAAP uses against an identity "
                "provider: OAAP manages a space, it does not own it, and "
                "the people in it are the tenant's, not ours "
                "(RFC-0041 K3)")
    return ""


def kind_refusal(kind):
    """Why this connector kind cannot be used."""
    kind = (kind or "").strip().lower()
    if kind not in CONNECTOR_KINDS:
        return (f"unknown connector kind '{kind}' -- this build speaks "
                f"{', '.join(connector_kinds())} (RFC-0041 K3)")
    absent = missing_verbs(kind)
    if absent:
        return (f"the connector '{kind}' does not declare "
                f"{', '.join(absent)} and cannot manage anything")
    muddled = incoherent_verbs(kind)
    if muddled:
        return (f"the connector '{kind}' is not coherent about "
                f"{', '.join(muddled)}: a verb is known and claimed, or "
                "it is sworn off, and never both")
    return ""


def connector_refusal(kind, name, base_url, auth, admin_id, admin_secret):
    """The ONE sentence that refuses a connector on this node.

    Same posture as `idp.provider_refusal`: one place, because there is
    already a second door coming (the portal wizard of RFC-0041 6) and
    a refusal that can only be phrased here is a refusal a third door
    cannot soften.
    """
    bad = kind_refusal(kind)
    if bad:
        return bad
    c = connector_of(kind)
    if not CONNECTOR_NAME_RE.match((name or "").strip()):
        return ("a connector needs a short name of its own -- lower case, "
                "digits and hyphens")
    bad = idp.channel_refusal(
        base_url, "the admin address",
        carries="a credential that can create " + c["space_word"] + "s travels")
    if bad:
        return bad
    auth = (auth or "").strip().lower()
    if auth not in c["auth_kinds"]:
        return (f"'{auth}' is not a credential shape {c['product']} takes "
                f"-- one of {', '.join(c['auth_kinds'])}")
    if not (admin_id or "").strip():
        return ("the admin credential needs a name (a client id, or a "
                "user name)")
    if len((admin_secret or "").strip()) < idp.SECRET_MIN:
        return (f"the admin credential is missing or shorter than "
                f"{idp.SECRET_MIN} characters")
    return ""


def credential_note(kind, auth, realm=""):
    """What this credential can do, said out loud rather than assumed.

    K3.4 asked for a credential "scoped to realm administration, never
    to the master realm", and building it found that the two halves of
    that sentence cannot both be true at once: at Keycloak, CREATING a
    realm is a master-realm act. A realm-scoped administrator can
    manage the realm it belongs to and cannot make a new one.

    So the decision's intent is kept where it can be kept -- the
    credential is not a human's console login and not `admin`. It is a
    service account in the server realm holding `create-realm` and
    nothing else, which can make realms and cannot read the people in
    anybody else's. The recipe in the keycloak app's README sets one up.

    And where the intent cannot be kept, it is NAMED. That is what this
    function is for: a password credential says what it costs, every
    time it is printed, instead of being quietly equivalent.
    """
    c = connector_of(kind)
    if not c:
        return ""
    realm = (realm or c.get("auth_realm") or "").strip()
    if (auth or "").lower() == "client":
        return (f"a service account in the '{realm}' realm -- grant it "
                "`create-realm` and nothing else; it can then make "
                f"{c['space_word']}s and administer the ones it made, and "
                "it can read nobody else's people. What it CANNOT do is "
                "read the server's version, so that number is stated "
                "once with --accept-version and printed as stated")
    return (f"a USER's login in the '{realm}' realm. It can do whatever "
            "that user can do -- on a shared node that is usually every "
            "club on this server. It can read the server's version, "
            "which the narrow credential cannot; that is the whole of "
            "what it buys, and a service account with `create-realm` is "
            "the credential this was designed for (RFC-0041 K3.4)")


# ---------------------------------------------------------------------------
# Naming: what a tenant's space and client are called
#
# Both are derived and then CHECKED, never guessed at the far end. The
# space keeps the tenant's label because K6's move exports a realm and
# imports it under its own name -- a derived name that changed with the
# node would break every binding the moment the club moved, which is
# the one thing the move must not do.

def space_for(tenant_label):
    """The space a tenant's people live in: its own label."""
    return (tenant_label or "").strip().lower()


def client_for(node_name):
    """The client OAAP presents itself as at this provider.

    Named after the NODE, not the tenant: one node is one relying
    party, and a realm belongs to one tenant anyway. After a move the
    new node makes its own client in the imported realm and the old
    one is left in place, disabled by the operator -- which is a
    two-line difference an operator can see, rather than a silent
    reuse of somebody else's secret.
    """
    node = re.sub(r"[^A-Za-z0-9._-]", "-", (node_name or "").strip().lower())
    return ("oaap-" + node.strip("-"))[:64] or "oaap"


def redirect_uris_for(tenant_label, host, plain=False, domain=""):
    """Every address at which this node's login may come back.

    The redirect URI must match to the character, and the scheme in it
    is the one the VISITOR'S BROWSER used, not the one inside the
    container -- the finding of 2026-09-23. Until 0.1.125 the answer
    to that was to register BOTH schemes and let whichever one arrives
    match.

    Measured on 2026-09-23 on the internet node, that answer was too
    wide by exactly one address. Both modes a node with an external
    name can be in put TLS in front of the browser: direct means ACME
    on 443 plus an explicit http->https redirect for these very names
    (`http://pxx.oaap.joomp.de/auth/oidc/callback` answered **301**),
    and behind-edge means the edge terminates TLS and redirects there
    (measured in the generated `edge.caddy` on the edge node). So the
    `http` form was not merely unused -- it was unreachable: this
    product's own gateway sends that address away.

    It stays available, because a node whose sites this software does
    not generate can still be reached in plain. But then a human says
    so (`plain=True`, `oaap idp provision --plain-callback`), the way
    a human states the server's version in K3.1, and it is printed as
    the operator's word rather than as something read.
    """
    label = (tenant_label or "").strip().lower()
    host = (host or "").strip().lower()
    if not label or not host:
        return []
    schemes = ("https", "http") if plain else ("https",)
    out = [f"{s}://{label}.{host}/auth/oidc/callback" for s in schemes]
    # RFC-0115: the tenant's own domain is a place too; its login comes back there
    domain = (domain or "").strip().lower()
    if domain:
        out += [f"{s}://{domain}/auth/oidc/callback" for s in schemes]
    return out


def space_refusal(kind, space):
    """Why this name may not be a tenant's space at this provider."""
    bad = kind_refusal(kind)
    if bad:
        return bad
    c = connector_of(kind)
    word = c["space_word"]
    space = (space or "").strip()
    if space in (c.get("reserved") or ()):
        return (f"'{space}' administers the server itself -- a tenant must "
                f"never be given it (RFC-0041 K3)")
    if not SPACE_RE.match(space):
        return (f"'{space}' is not a usable {word} name: lower case, digits "
                "and hyphens, two to thirty-six characters")
    return ""


def issuer_for(kind, base_url, space):
    """The URL this space will write into its tokens.

    Derived here and COMPARED later: `idp.endpoints_refusal` holds the
    discovery document's own `issuer` against this one, character for
    character. Deriving it is a convenience; the comparison is what
    makes it true.
    """
    c = connector_of(kind)
    if not c:
        return ""
    return c["issuer_template"].format(
        base=(base_url or "").rstrip("/"), space=(space or "").strip())


def token_url(kind, base_url, realm=""):
    """Where a credential is redeemed for an admin token."""
    c = connector_of(kind)
    if not c:
        return ""
    return c["token_template"].format(
        base=(base_url or "").rstrip("/"),
        realm=(realm or c["auth_realm"]).strip())


# ---------------------------------------------------------------------------
# The plan
#
# Data, not code, for two reasons. `--dry-run` can print it, so an
# operator sees what is about to happen to their identity server before
# it happens. And a test can assert the ORDER without a server: that
# the version check is first, and that nothing which writes comes
# before it has passed.

def provision_plan(kind, space, client_id):
    """Every call this provisioning may make, in order.

    `when` says whether a step runs always, only if the thing is
    absent, or only if it was found. A plan is therefore longer than
    any single run -- which is right: it is what MAY happen, and that
    is the thing an operator wants to read beforehand.
    """
    if kind_refusal(kind):
        return []
    c = connector_of(kind)
    word = c["space_word"]

    def p(name, **kw):
        return path_of(kind, name, space=space, **kw)

    return [
        {"verb": "version", "method": "GET", "when": "always", "writes": False,
         "path": c["version_path"],
         "why": f"which {c['product']} is this? checked against the pinned "
                f"{c['pinned']} BEFORE anything is created"},
        {"verb": "space", "method": "GET", "when": "always", "writes": False,
         "path": p("space"),
         "why": f"does this {word} already exist? one OAAP finds is used "
                "as it is, never replaced"},
        {"verb": "space", "method": "POST", "when": "absent", "writes": True,
         "path": p("spaces"),
         "why": f"create the {word}, enabled, with nobody in it yet"},
        {"verb": "client", "method": "GET", "when": "always", "writes": False,
         "path": p("clients", query={"clientId": client_id}),
         "why": f"does '{client_id}' already exist in this {word}?"},
        {"verb": "client", "method": "POST", "when": "absent", "writes": True,
         "path": p("clients"),
         "why": "create the confidential client this node signs in with"},
        {"verb": "client", "method": "PUT", "when": "found", "writes": True,
         "path": p("client", uuid="<id>"),
         "why": "add this node's redirect URI to a client that was already "
                "there -- and nothing else about it is touched"},
        {"verb": "client", "method": "POST", "when": "different",
         "writes": True, "path": p("client_mappers", uuid="<id>"),
         "why": "add the group claim to a client that was already there, "
                "if it has none -- the token then carries the person's "
                "groups, which a tenant may map to roles (RFC-0045 5)"},
        {"verb": "client", "method": "GET", "when": "always", "writes": False,
         "path": p("client_secret", uuid="<id>"),
         "why": "fetch the client secret, the one value OAAP keeps"},
    ]


def plan_refusal(plan):
    """Why a plan may not be carried out at all.

    Three things, and each of them is a rule from K3 rather than a
    style check:

    * a method nothing here may use (`method_refusal`),
    * a write before the version has been checked,
    * no version check at all.
    """
    if not plan:
        return "there is no plan for this connector"
    where = next((i for i, st in enumerate(plan)
                  if st.get("verb") == "version"), -1)
    if where != 0:
        return ("a plan must ask the server which version it is before it "
                "does anything else (RFC-0041 K3.2)")
    for i, step in enumerate(plan):
        if step.get("writes") and i <= where:
            return (f"'{step.get('verb')}' would write before the version "
                    "has been checked (RFC-0041 K3.2)")
        if (step.get("door") or "api") == "container":
            # Not an HTTP call: the product's own tool, run beside its
            # database (step 7's export). Judged by the two rules that
            # actually apply -- it comes after the version check, and
            # it changes nothing at the provider -- and not by a method
            # it does not have. A container step that WRITES is refused
            # outright: K3.3 does not get an exception for arriving
            # through a different door.
            if step.get("writes"):
                return (f"'{step.get('verb')}' would change the provider "
                        "through its own tool rather than its API, and "
                        "that is not a door OAAP writes through "
                        "(RFC-0041 K3.3)")
            if not (step.get("run") or ""):
                return (f"'{step.get('verb')}' has no command at this "
                        "connector")
            continue
        bad = method_refusal(step.get("method"))
        if bad:
            return bad
        if not (step.get("path") or ""):
            return f"'{step.get('verb')}' has no address at this connector"
    return ""


def plan_lines(plan):
    """The plan as an operator reads it."""
    out = []
    for step in plan:
        mark = {"absent": "if absent", "found": "if present",
                "different": "if it differs"}.get(step.get("when"), "")
        if (step.get("door") or "api") == "container":
            out.append(f"  {'RUN':<5}{step.get('run', '')}")
            out.append("        in a THROWAWAY container from this "
                       "instance's own image -- the serving one is not "
                       "touched")
        else:
            out.append(f"  {step['method']:<5}{step['path']}")
        out.append(f"        {mark + ': ' if mark else ''}{step['why']}")
    return out


# ---------------------------------------------------------------------------
# The version, and what an answer means

def version_said(kind, doc):
    """What the server says it is, out of its own answer, or ''."""
    c = connector_of(kind)
    cur = doc
    for step in (c.get("version_field") or ()):
        if not isinstance(cur, dict):
            return ""
        cur = cur.get(step)
    return str(cur or "").strip()


MEASURED = "measured"
ASSERTED = "asserted"


def version_check(kind, said, accepted=""):
    """(how, refusal). How the version of this server became known.

    Three ends, not two, and the third one was found on the machine
    rather than in the design (2026-09-23, Keycloak 26.7.4):

    * `measured` -- the server stated it and it is the pinned one, or
      it is one the operator has explicitly accepted.
    * a refusal -- the server stated a version nobody measured against
      and nobody accepted. K3.2.
    * `asserted` -- the server would not state it AT ALL, and the
      operator has typed the number instead.

    The third case is not a loophole, it is the only thing left after a
    measurement that went against the design. K3.1 wants the pinned
    version checkable; K3.4 wants a credential that is not the server's
    administrator. At Keycloak those two cannot both be had: the
    version lives at /admin/serverinfo, and that document comes back
    TRIMMED -- `profileInfo` and nothing else -- for a credential that
    is not a full server administrator. Measured for `create-realm`
    alone and for `create-realm` + `view-realm`; the second one buys no
    version and costs the ability to enumerate every realm on the
    server, which is every club on it.

    So what is kept is the substance of K3.1: nothing is created
    against a version nobody has checked, and where OAAP cannot check
    it, a HUMAN states it and OAAP says everywhere that this number was
    stated and not read. An assertion never overrides a reading -- if
    the server does say a version, that is the one that counts, and a
    contradicting assertion is refused like any other mismatch.
    """
    bad = kind_refusal(kind)
    if bad:
        return "", bad
    c = connector_of(kind)
    said = (said or "").strip()
    accepted = (accepted or "").strip()
    if said:
        if said == c["pinned"] or said == accepted:
            return MEASURED, ""
        return "", (
            f"this build was measured against {c['product']} {c['pinned']} "
            f"(on {c['measured']}), and {c['version_path']} says {said}. "
            f"OAAP creates {c['space_word']}s through this server's admin "
            "API, and that integration ages invisibly -- so it refuses "
            f"instead of guessing. Test {said} on oaap-test, then say "
            f"--accept-version {said}.")
    if accepted:
        return ASSERTED, ""
    return "", (
        f"{c['version_path']} answered, but named no version. At "
        f"{c['product']} that document is trimmed for a credential that "
        "is not a full server administrator -- and the narrow one this "
        "was designed for deliberately is not (measured 2026-09-23). "
        "Read the version yourself and state it: `--accept-version "
        f"{c['pinned']}`. It is then recorded as STATED, not read, "
        "everywhere OAAP prints it (RFC-0041 K3.1/K3.4).")


def version_refusal(kind, said, accepted=""):
    """Why this server may not be managed. '' when it may."""
    return version_check(kind, said, accepted)[1]


def version_words(how, version, kind):
    """How an operator should read this number."""
    c = connector_of(kind)
    if how == MEASURED:
        return (f"{version} -- read from {c.get('version_path', 'the server')}"
                + ("" if version == c.get("pinned")
                   else ", and accepted by hand"))
    if how == ASSERTED:
        return (f"{version} -- STATED by the operator; this credential "
                "cannot read it")
    return "unknown"


def _keycloak_space_body(space, title=""):
    """The realm OAAP asks Keycloak for.

    Born CLOSED: `registrationAllowed` is false, and it stays false
    until somebody decides otherwise in the open. Step 6 is what moves
    it, and it moves the tenant's record in the same act -- because K7
    says a `tenant_admin` must not read one number and live under
    another.

    Creation still sets it explicitly rather than leaving it to the
    product's default. A default is somebody else's decision that
    changes in somebody else's release.
    """
    return {
        "realm": space,
        "enabled": True,
        "displayName": (title or "").strip() or space,
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "sslRequired": "external",
        **KEYCLOAK_LANGUAGE,
    }


# RFC-0072 D5: the login page and the mails a realm sends are German, with
# English offered. A node default, set when OAAP makes a realm and again when
# it writes the mailbox into one -- a club's own later choice in the console
# is overwritten only by an explicit `oaap idp mail`.
KEYCLOAK_LANGUAGE = {"internationalizationEnabled": True,
                     "supportedLocales": ["de", "en"],
                     "defaultLocale": "de"}


def _keycloak_mail_body(space, mail, title=""):
    """The PARTIAL realm update that gives a realm its mailbox (RFC-0072
    stage 1): the realm's name, the `smtpServer` block and the language --
    nothing else, for the reason `_keycloak_settings_write` gives. Keycloak
    keeps every value of the block as a string. `mail` None EMPTIES the
    block (a tenant removed its own mailbox and the node has none)."""
    if not mail:
        return {"realm": space, "smtpServer": {}}
    tls = mail.get("tls")
    smtp = {"host": mail["host"], "port": str(mail["port"]),
            "from": mail["from"],
            "fromDisplayName": (title or mail.get("from_name") or "").strip(),
            "ssl": "true" if tls == "tls" else "false",
            "starttls": "true" if tls == "starttls" else "false",
            "auth": "true" if mail.get("user") else "false"}
    if mail.get("user"):
        smtp["user"] = mail["user"]
        smtp["password"] = mail.get("password") or ""
    if mail.get("reply_to"):
        smtp["replyTo"] = mail["reply_to"]
    return {"realm": space, "smtpServer": smtp, **KEYCLOAK_LANGUAGE}


def _keycloak_mail_read(realm_doc):
    """What a realm says about its mailbox, in OAAP's words, never the
    password itself: {host, port, from, tls, user, password: masked |
    clear | absent} or {} when the realm has none."""
    smtp = (realm_doc or {}).get("smtpServer") or {}
    if not smtp.get("host"):
        return {}
    pw = smtp.get("password")
    return {"host": smtp.get("host"), "port": str(smtp.get("port") or ""),
            "from": smtp.get("from") or "",
            "tls": ("tls" if str(smtp.get("ssl")).lower() == "true" else
                    "starttls" if str(smtp.get("starttls")).lower() == "true"
                    else "none"),
            "user": smtp.get("user") or "",
            "password": ("absent" if not pw else
                         "masked" if set(str(pw)) <= {"*"} else "clear")}


def _keycloak_group_mapper():
    """The mapper that puts the person's groups into the token as full
    paths (`/Verein/Hallenwart`). Read by `idp.realm_groups`, used only
    to look a group up in a tenant's own mapping (RFC-0045 section 5)."""
    g = CONNECTOR_KINDS["keycloak"]["group_claim"]
    return {"name": g["name"], "protocol": "openid-connect",
            "protocolMapper": g["mapper"],
            "config": {"claim.name": g["claim"], "full.path": "true",
                       "id.token.claim": "true", "access.token.claim": "true",
                       "userinfo.token.claim": "true"}}


def has_group_mapper(kind, client_doc):
    """Whether a client already carries a mapper that puts the groups in
    the token under the claim OAAP reads -- by what it DOES, not by its name,
    so a mapper somebody made by hand counts."""
    g = connector_of(kind).get("group_claim") or {}
    for mp in (client_doc or {}).get("protocolMappers") or ():
        cfg = mp.get("config") or {}
        if mp.get("protocolMapper") == g.get("mapper")                 and cfg.get("claim.name") == g.get("claim")                 and str(cfg.get("id.token.claim", "")).lower() == "true":
            return True
    return False


def _keycloak_client_body(client_id, redirect_uris, name=""):
    """The client OAAP presents itself as at Keycloak.

    CONFIDENTIAL -- `publicClient: false`, standard flow and nothing
    else -- because that is the premise the whole login rests on: the
    code is exchanged for the token over a back channel that proves who
    answered, which is why `idp.jwt_claims` does not verify a
    signature. A public client would take that proof away and leave the
    signature check we do not do as the only thing standing.

    The password grant is off as well. OAAP never sees a member's
    password and has no use for one that would let it ask for a token
    with somebody's credentials.
    """
    return {
        "clientId": client_id,
        "name": (name or "").strip() or f"OAAP ({client_id})",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": list(redirect_uris or []),
        "webOrigins": [],
        "protocolMappers": [_keycloak_group_mapper()],
    }


# RFC-0126 (D12): the invitation client of a tenant's space. Its service
# account holds exactly these roles of the management client -- manage and
# read users, find a group -- and nothing that administers the realm.
PEOPLE_CLIENT = "oaap-people"
PEOPLE_ROLES = ("manage-users", "view-users", "query-groups")
PEOPLE_GROUP = "oaap-invited"
PEOPLE_ATTRIBUTE = "oaap_invited_by"


def _keycloak_people_client_body(client_id):
    """A confidential client with a service account and no login flow: it
    signs nobody in, it only lets identity act in this one realm."""
    return {
        "clientId": client_id,
        "name": "OAAP: people invited by apps (RFC-0126)",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True,
        "redirectUris": [],
        "webOrigins": [],
    }


def people_attribute():
    """The marker as Keycloak's declarative user profile takes it: set and
    changed by administrators only (the invitation client is one), shown to
    nobody but them, `instance:<name>` -- not the SAP claim's shape."""
    return {"name": PEOPLE_ATTRIBUTE, "displayName": "Eingeladen von (OAAP)",
            "permissions": {"view": ["admin"], "edit": ["admin"]},
            "multivalued": False,
            "validations": {"length": {"max": 120},
                            "pattern": {"pattern": "^instance:[a-z0-9][a-z0-9-]{0,80}$",
                                        "error-message": "instance:<name>"}}}


def people_attribute_fix(attr):
    """(refusal, replacement or None) for an existing marker attribute."""
    if "user" in ((attr or {}).get("permissions") or {}).get("edit", []):
        return (f"'{PEOPLE_ATTRIBUTE}' exists and the person may edit it -- anybody could "
                "mark themselves as invited; OAAP does not take it over"), None
    want = people_attribute()
    if {k: attr.get(k) for k in ("permissions", "validations", "multivalued")} == \
            {k: want.get(k) for k in ("permissions", "validations", "multivalued")}:
        return "", None
    return "", dict(attr, **{k: want[k] for k in ("permissions", "validations", "multivalued")})


def people_client_fix(doc):
    """(refusal, body or None): what an existing `oaap-people` client needs.
    A client that signs people in under that name is not ours to bend."""
    if doc.get("publicClient") or doc.get("standardFlowEnabled") \
            or doc.get("directAccessGrantsEnabled") or doc.get("implicitFlowEnabled"):
        return (f"a client '{doc.get('clientId')}' exists and signs people in -- "
                "not the invitation client OAAP makes; rename or remove it in the "
                "product first"), None
    if doc.get("enabled") is not False and doc.get("serviceAccountsEnabled") is True:
        return "", None
    return "", dict(doc, enabled=True, serviceAccountsEnabled=True)


def _keycloak_settings_read(docs):
    """Keycloak's two documents, in OAAP's two words.

    `registrationAllowed` is a field of the realm and reads straight
    across. The second factor is not a field at all: it is the required
    action CONFIGURE_TOTP, and "required" means `enabled` AND
    `defaultAction` together. The first half only makes the second
    factor possible; the second is what makes Keycloak ask for it.
    """
    out = {}
    realm = (docs or {}).get("space")
    if isinstance(realm, dict):
        out["self_registration"] = bool(realm.get("registrationAllowed"))
    action = (docs or {}).get("required_action")
    if isinstance(action, dict):
        out["second_factor"] = (
            "required" if (action.get("enabled")
                           and action.get("defaultAction")) else "off")
    brokers = (docs or {}).get("brokers")
    if isinstance(brokers, list):
        # Measured 2026-11-18 at 26.7.4: a broker that follows the
        # realm's default carries NO flow alias of its own; the flow in
        # force is then the realm's `firstBrokerLoginFlow`.
        realm_flow = (realm.get("firstBrokerLoginFlow") or "")             if isinstance(realm, dict) else ""
        out["brokers"] = [_keycloak_broker(b, realm_flow) for b in brokers
                          if isinstance(b, dict) and b.get("alias")]
    return out


# RFC-0091 §3.2, in Keycloak's words. Social providers whose population
# is "anybody with an account there" -- Keycloak offers no switch that
# narrows them. `google` and `microsoft` can be narrowed and are judged
# by their config; everything else is "unknown" until the operator says.
KEYCLOAK_SOCIAL_ANY = ("github", "gitlab", "bitbucket", "facebook",
                       "twitter", "instagram", "linkedin",
                       "linkedin-openid-connect", "stackoverflow", "paypal",
                       "openshift-v3", "openshift-v4", "apple")
KEYCLOAK_DEFAULT_FIRST_BROKER_FLOW = "first broker login"
MICROSOFT_ANY_DIRECTORY = ("common", "organizations", "consumers")
_MS_HOST = "login.microsoftonline.com"


def _microsoft_directory(url):
    """The directory segment of a Microsoft sign-in address, or None
    when the address is not Microsoft's at all."""
    u = str(url or "").strip()
    if _MS_HOST not in u.lower():
        return None
    rest = u.lower().split(_MS_HOST, 1)[1].strip("/")
    return rest.split("/", 1)[0] if rest else ""


def _population(directory, domain=None):
    """'domain:x' / 'directory:x' / 'any' from what the config named."""
    if domain is not None:
        d = str(domain).strip().lower()
        return f"domain:{d}" if d and d != "*" else "any"
    d = str(directory or "").strip().lower()
    return f"directory:{d}" if d and d not in MICROSOFT_ANY_DIRECTORY \
        else "any"


def _keycloak_broker(rep, realm_flow=""):
    """One identity provider of the realm, in OAAP's words.

    `population` is the only judgement made here, and it is a reading of
    the product's config, not a verdict: who may come through this door
    as far as the CONFIG says. Whether that is open enough to matter is
    idp.broker_door's sentence. Field names measured at 26.7.4 on
    2026-11-18 (RFC-0091 stage 0): `hostedDomain`, `tenant`, `issuer`;
    the client secret comes back masked.
    """
    cfg = rep.get("config") if isinstance(rep.get("config"), dict) else {}
    product = str(rep.get("providerId") or "").strip().lower()
    if product == "google":
        population = _population(None, domain=cfg.get("hostedDomain") or "")
    elif product == "microsoft":
        population = _population(cfg.get("tenant") or "")
    elif product in ("oidc", "keycloak-oidc"):
        directory = None
        for key in ("issuer", "authorizationUrl", "tokenUrl"):
            directory = _microsoft_directory(cfg.get(key))
            if directory is not None:
                break
        population = ("unknown" if directory is None
                      else _population(directory))
    elif product in KEYCLOAK_SOCIAL_ANY:
        population = "any"
    else:
        population = "unknown"
    flow = str(rep.get("firstBrokerLoginFlowAlias") or realm_flow
               or "").strip()
    return {
        "alias": str(rep.get("alias") or "").strip(),
        "product": product,
        "enabled": rep.get("enabled") is not False,
        "population": population,
        "trust_email": bool(rep.get("trustEmail")),
        "first_login_flow": flow,
        "flow_default": flow in ("", KEYCLOAK_DEFAULT_FIRST_BROKER_FLOW),
    }


def _keycloak_settings_write(switch, value, doc, space):
    """The ONE call that moves one switch: (where, method, body).

    The realm is written PARTIALLY -- its name and the single field --
    and not as a whole document read back and sent again. K3.3 again: a
    realm OAAP manages may hold settings nobody in this build has heard
    of, and returning a whole representation is how those quietly
    become whatever this build happens to think they are. Keycloak
    applies the fields a request names and leaves the rest alone.

    The required action is written whole, because there the document IS
    the switch: a handful of fields, all of them about this one thing.

    "off" leaves the action ENABLED and only clears `defaultAction`,
    which is Keycloak's own resting state: members who have already set
    up a second factor keep being asked for it. Disabling the action
    outright would take something away from people who chose it, and
    taking things away from a club's members is not what this switch
    is for.
    """
    if switch == "self_registration":
        return "space", "PUT", {"realm": space,
                                "registrationAllowed": bool(value)}
    if switch == "second_factor":
        body = dict(doc or {})
        body["enabled"] = True
        body["defaultAction"] = (value == "required")
        return "required_action", "PUT", body
    return "", "", {}


def _keycloak_export_shell(space, where):
    """Keycloak's own export, as one line for a throwaway container.

    `--users realm_file` puts the people INTO the realm file rather
    than beside it, so there is one file to move and one file to
    count. The log goes to stderr and the file to stdout, and the
    caller catches stdout into a 0600 file on the node: the club's
    credentials never touch a directory two processes can see. The
    same reason step 4 piped a client secret straight into the command
    that needed it.
    """
    entry = "/opt/keycloak/bin/kc.sh"
    return (f"{entry} export --dir {where['dir']} --realm {space} "
            f"--users realm_file >&2 && "
            f"cat {where['file'].format(space=space)}")


def _keycloak_export_env(space, where):
    """What the throwaway container needs to see the REAL database.

    The measured trap, in two lines of configuration. Keycloak's OAAP
    app exports KC_DB_* inside its entrypoint, so they live in the
    serving PROCESS and not in the container's environment -- and a
    tool started next to it therefore sees none of them and quietly
    uses its own empty one instead.

    `from_serving` names what has to be copied across from the serving
    container rather than written here, because it is a secret and
    belongs in exactly one place.
    """
    svc = where.get("db_service", "db")
    return ({"KC_DB": "postgres",
             "KC_DB_URL": f"jdbc:postgresql://{svc}:5432/postgres",
             "KC_DB_USERNAME": "postgres"},
            {"KC_DB_PASSWORD": "POSTGRES_PASSWORD"})


def _keycloak_export_people(doc):
    """The people in an export file, as this product writes them."""
    return list((doc or {}).get("users") or [])


# The one place where a product's own field names live. A second
# connector is a file with these functions and a row in
# CONNECTOR_KINDS.
_BODIES = {
    "keycloak": (_keycloak_space_body, _keycloak_client_body),
}

_SETTINGS = {
    "keycloak": (_keycloak_settings_read, _keycloak_settings_write),
}

_EXPORTS = {
    "keycloak": (_keycloak_export_shell, _keycloak_export_env,
                 _keycloak_export_people),
}


# ---------------------------------------------------------------------------
# The settings verb (RFC-0041 K7, step 6)
#
# Two switches, and the whole difficulty is that each of them exists in
# two places: in the space, where it decides what actually happens, and
# in OAAP's record, where a tenant_admin reads it. This section keeps
# them one thing by never letting OAAP write down what it merely asked
# for.

SWITCH_VALUES = {
    "self_registration": (True, False),
    "second_factor": ("required", "off"),
}


def switch_refusal(kind, switch, value):
    """Why this switch may not be moved to this value."""
    bad = verb_refusal(kind, "settings")
    if bad:
        return bad
    c = connector_of(kind)
    if switch not in SWITCHES:
        return (f"'{switch}' is not a switch OAAP knows -- "
                f"{', '.join(SWITCHES)} (RFC-0041 K7)")
    if switch not in (c.get("switches") or {}):
        return (f"{c['product']} has no {c['space_word']} switch for "
                f"'{switch}' in this build")
    if value not in SWITCH_VALUES[switch]:
        allowed = ", ".join(str(v).lower() for v in SWITCH_VALUES[switch])
        return f"'{value}' is not a value for '{switch}' -- {allowed}"
    return ""


def switch_where(kind, switch):
    """Which of this product's documents holds this switch."""
    c = connector_of(kind)
    return ((c.get("switches") or {}).get(switch) or {}).get("where", "")


def switch_path(kind, space, switch):
    """The address of the document that holds this switch."""
    c = connector_of(kind)
    sw = (c.get("switches") or {}).get(switch) or {}
    if not sw:
        return ""
    return path_of(kind, sw["where"], space=space, alias=sw.get("alias", ""))


def settings_of(kind, docs):
    """What the space's own documents say, in OAAP's words.

    `docs` is {where: document}, and a `where` that is missing simply
    yields no answer for its switch -- a switch OAAP did not read is
    absent from the result rather than defaulting to something
    comfortable.
    """
    reader = _SETTINGS.get((kind or "").strip().lower())
    return reader[0](docs or {}) if reader else {}


def settings_call(kind, switch, value, doc, space):
    """The one call that moves one switch: (where, method, body)."""
    writer = _SETTINGS.get((kind or "").strip().lower())
    if not writer:
        return "", "", {}
    return writer[1](switch, value, doc, space)


def settings_kinds():
    """Which kinds can actually read and write their switches.

    Held against the table by the test, the same way `body_kinds` is: a
    row that declares `settings` with nothing behind it is a connector
    that refuses at the last moment instead of at the first.
    """
    return tuple(sorted(_SETTINGS))


def settings_plan(kind, space, wants):
    """Every call moving these switches may make, in order.

    Judged by the same `plan_refusal` as provisioning, and that is the
    point of it being a plan at all: the version comes first, nothing
    writes before it, nothing deletes.

    The READ-BACK is part of the plan rather than an afterthought. What
    OAAP records is what the space answers once the writing is done --
    so an operator reading `--dry-run` sees that too, and a test can
    assert that the last word belongs to the provider.
    """
    if verb_refusal(kind, "settings"):
        return []
    c = connector_of(kind)
    word = c["space_word"]
    wants = {k: v for k, v in (wants or {}).items() if k in SWITCHES}
    steps = [
        {"verb": "version", "method": "GET", "when": "always", "writes": False,
         "path": c["version_path"],
         "why": f"which {c['product']} is this? a switch read at the wrong "
                "version is read wrongly"},
    ]
    reads = []
    for switch in SWITCHES:
        where = switch_where(kind, switch)
        if where and where not in reads:
            reads.append(where)
            steps.append(
                {"verb": "settings", "method": "GET", "when": "always",
                 "writes": False, "path": switch_path(kind, space, switch),
                 "why": f"what does the {word} say about "
                        f"{switch.replace('_', ' ')} right now?"})
    for switch in SWITCHES:
        if switch not in wants:
            continue
        steps.append(
            {"verb": "settings", "method": "PUT", "when": "different",
             "writes": True, "path": switch_path(kind, space, switch),
             "why": f"set {switch.replace('_', ' ')} to "
                    f"'{switch_word(switch, wants[switch])}' -- and only "
                    "this field of that document"})
    for where in reads:
        switch = next(s for s in SWITCHES if switch_where(kind, s) == where)
        steps.append(
            {"verb": "settings", "method": "GET", "when": "always",
             "writes": False, "path": switch_path(kind, space, switch),
             "why": "read it back: what OAAP writes into its own "
                    f"configuration is what the {word} says afterwards, "
                    "never what OAAP asked for"})
    return steps


def switch_word(switch, value):
    """One switch's value as a person says it."""
    if switch == "self_registration":
        return "on" if value else "off"
    return str(value or "off")


def settings_words(kind, settings):
    """The switches as an operator reads them."""
    c = connector_of(kind)
    word = c.get("space_word", "space")
    out = []
    for switch in SWITCHES:
        if switch not in (settings or {}):
            continue
        said = switch_word(switch, settings[switch])
        if switch == "self_registration":
            out.append(f"self-registration in the {word}: {said}"
                       + ("  (anybody who can reach the page gets an "
                          "identity here)" if said == "on" else ""))
        else:
            out.append(f"second factor in the {word}: {said}"
                       + ("  (asked of everybody who joins from now on)"
                          if said == "required" else ""))
    return out


def settings_reach(kind, switch, value):
    """What a switch does NOT reach, said before anybody assumes it does.

    Measured at Keycloak 26.7.4 and true of the product rather than of
    this build: a required action marked as a default action is handed
    to people who arrive AFTER it was marked. The members already in
    the realm are not asked retroactively -- Keycloak would need the
    action written onto each of them, one person at a time, and OAAP
    does not write onto people (K3.3, and `never: users`).

    A switch whose reach is smaller than its name is the sort of thing
    an operator has to be told once, out loud, rather than discover
    when an audit asks who actually has a second factor.
    """
    c = connector_of(kind)
    if switch == "second_factor" and value == "required":
        return (f"This asks it of everybody who joins the "
                f"{c['space_word']} from now on. The members already in "
                "it are not asked retroactively -- that would mean "
                f"writing onto each person in the {c['space_word']}, and "
                "OAAP does not touch a club's people (RFC-0041 K3.3). "
                f"{c['product']} can do it per person in its own console.")
    if switch == "self_registration" and value:
        return ("Whoever reaches the registration page gets an identity "
                "in this tenant. What that identity MAY do is OAAP's "
                "first-login policy and nothing the provider asserts "
                "(RFC-0041 K4).")
    return ""


def settings_disagreement(kind, wanted, got):
    """Why a read-back may not be recorded as success. '' when it may.

    The sharpest sentence of step 6. OAAP asked the space to be one
    way, the space says it is another -- and the temptation is to
    record the intention, because that is what the operator typed and
    it reads better. Recording it would put a number in front of a
    tenant_admin that nothing in the world backs up.
    """
    c = connector_of(kind)
    for switch, value in (wanted or {}).items():
        if switch not in (got or {}):
            return (f"the {c['space_word']} was asked about "
                    f"'{switch.replace('_', ' ')}' afterwards and did not "
                    "answer -- so nothing is known, and nothing that is "
                    "not known is written down")
        if got[switch] != value:
            return (f"the {c['space_word']} was told to set "
                    f"'{switch.replace('_', ' ')}' to "
                    f"'{switch_word(switch, value)}' and says it is "
                    f"'{switch_word(switch, got[switch])}'. OAAP records "
                    "what the provider says, so the record now holds the "
                    "provider's answer and not the instruction "
                    "(RFC-0041 K7)")
    return ""


# ---------------------------------------------------------------------------
# The export verb (RFC-0041 K6, step 7)
#
# The move needs one file: the club's space, its people, and their
# credentials. Everything here is about WHERE that file may come from
# and how it is judged afterwards -- never about trusting the tool
# that wrote it.

def export_of(kind):
    """This connector's export declaration, or {}."""
    return dict(connector_of(kind).get("export") or {})


def export_refusal(kind):
    """Why this connector cannot be asked for an export. '' when it can."""
    bad = verb_refusal(kind, "export")
    if bad:
        return bad
    if not export_of(kind):
        return (f"'{kind}' declares the verb 'export' and says nothing "
                "about how to reach it -- that is a connector row to fix, "
                "not something an operator can work around")
    return ""


def export_door(kind):
    """'container', 'api', or '' -- how an export is reached here.

    Asked out loud because the answer decides what the operator needs
    on this node. A container door means the product has to BE here;
    an API door would work against somebody else's server.
    """
    return (export_of(kind).get("door") or "")


def export_app_id(kind):
    """Which OAAP app carries this product, for finding the instance."""
    return (export_of(kind).get("app_id") or "")


def export_file(kind, space):
    """Where the product writes the file, inside its own container."""
    tpl = export_of(kind).get("file") or ""
    return tpl.format(space=space) if tpl else ""


def export_count_path(kind, space):
    """Where the product says how many people are in a space.

    The second opinion the counting rule needs. It has to come from
    the provider rather than from the file, or the file would be
    checked against itself.
    """
    tpl = export_of(kind).get("count_path") or ""
    return tpl.format(space=space) if tpl else ""


def export_shell(kind, space):
    """The one command a throwaway container runs, or ''."""
    fn = _EXPORTS.get((kind or "").strip().lower())
    return fn[0](space, export_of(kind)) if fn else ""


def export_env(kind, space):
    """(env, from_serving) for the throwaway container.

    `from_serving` maps a variable the export needs to the variable of
    the SERVING container it must be copied from. Kept as a mapping
    rather than a value because the thing being copied is a secret and
    has exactly one home.
    """
    fn = _EXPORTS.get((kind or "").strip().lower())
    return fn[1](space, export_of(kind)) if fn else ({}, {})


def export_people(kind, doc):
    """The people an export file carries, as this product writes them."""
    fn = _EXPORTS.get((kind or "").strip().lower())
    return fn[2](doc) if fn else []


def export_plan(kind, space):
    """Every step an export takes, in order.

    Judged by the SAME `plan_refusal` as provisioning and settings,
    which is the reason the container step had to be spelled out in
    the plan rather than done quietly beside it: a step that no rule
    reads is a step no rule applies to.

    The counting step is in the plan for the same reason the read-back
    was in step 6's -- it is not an afterthought, it is what makes the
    file mean anything, and an operator reading `--dry-run` should see
    that the file will be judged before they are given it.
    """
    if export_refusal(kind):
        return []
    c = connector_of(kind)
    word = c["space_word"]
    return [
        {"verb": "version", "method": "GET", "when": "always",
         "writes": False, "path": c["version_path"],
         "why": f"which {c['product']} is this? an export read at the "
                "wrong version is read wrongly"},
        {"verb": "space", "method": "GET", "when": "always", "writes": False,
         "path": path_of(kind, "space", space=space),
         "why": f"does this {word} exist? nothing is exported from a "
                "space OAAP cannot see"},
        {"verb": "export", "method": "GET", "when": "always", "writes": False,
         "path": export_count_path(kind, space),
         "why": f"how many people does the {word} say it has? asked "
                "BEFORE the file exists, so the number is not taken from "
                "the thing it is meant to check"},
        {"verb": "export", "door": "container", "when": "always",
         "writes": False, "run": export_shell(kind, space),
         "why": f"the {c['product']} export of this {word}, with its "
                "people and their credentials, straight into a 0600 file "
                "on this node"},
        {"verb": "export", "method": "GET", "when": "always", "writes": False,
         "path": export_count_path(kind, space),
         "why": "count the file against the provider. Two of the three "
                "doors to an export write a file with no people in it "
                "and do not fail (measured) -- so the file is counted, "
                "never trusted"},
    ]


_MAIL = {"keycloak": (_keycloak_mail_body, _keycloak_mail_read)}


def mail_refusal(kind):
    """Why this connector cannot give a space a mailbox."""
    return verb_refusal(kind, "mail")


def mail_body(kind, space, mail, title=""):
    maker = _MAIL.get((kind or "").strip().lower())
    return maker[0](space, mail, title) if maker else {}


def mail_read(kind, space_doc):
    maker = _MAIL.get((kind or "").strip().lower())
    return maker[1](space_doc) if maker else {}


def space_body(kind, space, title=""):
    """The request that creates a tenant's space at this product."""
    maker = _BODIES.get((kind or "").strip().lower())
    return maker[0](space, title) if maker else {}


def client_body(kind, client_id, redirect_uris, name=""):
    """The request that creates OAAP's client at this product."""
    maker = _BODIES.get((kind or "").strip().lower())
    return maker[1](client_id, redirect_uris, name) if maker else {}


def body_kinds():
    """Which kinds can actually build their requests.

    Held against `CONNECTOR_KINDS` by the test: a row in the table with
    no bodies behind it is a connector that refuses at the last moment
    instead of at the first.
    """
    return tuple(sorted(_BODIES))


def client_uuid(doc, client_id):
    """The internal id of a client, out of a search by clientId.

    Exact match only. A provider that answers a search with something
    near enough is answering a different question.
    """
    if not isinstance(doc, list):
        return ""
    for c in doc:
        if isinstance(c, dict) and (c.get("clientId") or "") == client_id:
            return str(c.get("id") or "")
    return ""


def secret_from(doc):
    """The client secret out of the credential answer, or ''."""
    if not isinstance(doc, dict):
        return ""
    if (doc.get("type") or "secret") != "secret":
        return ""
    return str(doc.get("value") or "").strip()


def missing_redirects(client_doc, wanted):
    """Which of our redirect URIs this client does not hold yet."""
    have = set((client_doc or {}).get("redirectUris") or [])
    return [u for u in (wanted or []) if u not in have]


# ---------------------------------------------------------------------------
# The one thing here that speaks to a network

# ---------------------------------------------------------------------------
# The administrator group (RFC-0056)
#
# A group, not a user: `never` says OAAP creates no people. The group
# carries four roles of the product's own management client and the
# customer puts its administrator into it. What OAAP owns here is the
# GROUP and the refusal that keeps it honest.

def admin_group_of(kind):
    """The declaration of the administrator group, or {}."""
    return dict(connector_of(kind).get("admin_group") or {})


def admin_group_refusal(kind):
    """Why this connector has no administrator group."""
    bad = verb_refusal(kind, "admin_group")
    if bad:
        return bad
    g = admin_group_of(kind)
    if not (g.get("name") and g.get("roles_client") and g.get("roles")):
        return (f"the connector '{kind}' declares 'admin_group' and does "
                "not say which group or which roles")
    return ""


def admin_group_plan(kind, space):
    """Every call preparing the administrator group, in order.

    The roles that could make the group a way to a wider door are read
    BEFORE the first write -- the plan says so by its order, and a test
    can hold it to that without a server.
    """
    if kind_refusal(kind) or verb_refusal(kind, "admin_group"):
        return []
    c = connector_of(kind)
    g = admin_group_of(kind)
    word = c["space_word"]

    def p(name, **kw):
        return path_of(kind, name, space=space, **kw)

    return [
        {"verb": "version", "method": "GET", "when": "always",
         "writes": False, "path": c["version_path"],
         "why": f"which {c['product']} is this? checked against the pinned "
                f"{c['pinned']} BEFORE anything is created"},
        {"verb": "space", "method": "GET", "when": "always",
         "writes": False, "path": p("space"),
         "why": f"the {word} must exist -- this step makes none"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False, "path": p("clients",
                                    query={"clientId": g["roles_client"]}),
         "why": f"find the client '{g['roles_client']}' that owns the roles"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False, "path": p("realm_roles"),
         "why": "read every role of the space that is a composite, and "
                "refuse if one of them reaches the management roles"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False,
         "path": p("groups", query={"search": g["name"], "exact": "true"}),
         "why": f"is there already a group '{g['name']}'?"},
        {"verb": "admin_group", "method": "POST", "when": "absent",
         "writes": True, "path": p("groups"),
         "why": f"create the group '{g['name']}' -- a group, never a person"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False, "path": p("client_roles", client="<client>"),
         "why": "read those roles, to name the four"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False,
         "path": p("group_client_roles", uuid="<group>", client="<client>"),
         "why": "what does the group hold already?"},
        {"verb": "admin_group", "method": "POST", "when": "different",
         "writes": True,
         "path": p("group_client_roles", uuid="<group>", client="<client>"),
         "why": "add the roles it lacks -- nothing it holds is taken away"},
        {"verb": "admin_group", "method": "GET", "when": "always",
         "writes": False,
         "path": p("group_client_roles", uuid="<group>", client="<client>"),
         "why": "read it back: what the group holds NOW is what is reported"},
    ]


# ---------------------------------------------------------------------------
# Group paths (RFC-0056 section 6, oaap.core.authorization 0.4 section 2.11)

GROUP_DEPTH_MAX = 3
GROUP_SEGMENT_MAX = 64


def group_segments(path):
    """The segments of a group path, or None when it is not one.

    1 to 3 segments of 1 to 64 characters, no blank at either end of a
    segment, no control character. A leading slash (how the product shows a
    path) is dropped; an empty segment is refused, never skipped.
    """
    p = str(path or "").strip().lstrip("/")
    segs = p.split("/")
    if not 1 <= len(segs) <= GROUP_DEPTH_MAX:
        return None
    for seg in segs:
        if (not seg or seg != seg.strip() or len(seg) > GROUP_SEGMENT_MAX
                or any(ord(c) < 32 for c in seg)):
            return None
    return segs


def groups_refusal(kind, paths):
    """Why group paths cannot be made at this connector, or ''."""
    bad = verb_refusal(kind, "groups")
    if bad:
        return bad
    if not paths:
        return "no group path was given"
    for p in paths:
        if group_segments(p) is None:
            return (f"'{p}' is not a group path: 1 to {GROUP_DEPTH_MAX} "
                    f"segments of 1 to {GROUP_SEGMENT_MAX} characters, e.g. "
                    "'Verein/Trainer'")
    return ""


def groups_plan(kind, space, paths):
    """Every call making group paths, in order (the dry run prints it).

    Reads first, writes only what a read showed to be missing. No call
    touches a member or a role.
    """
    if kind_refusal(kind) or groups_refusal(kind, paths):
        return []
    c = connector_of(kind)
    word = c["space_word"]
    out = [
        {"verb": "version", "method": "GET", "when": "always",
         "writes": False, "path": c["version_path"],
         "why": f"which {c['product']} is this? checked against the pinned "
                f"{c['pinned']} BEFORE anything is created"},
        {"verb": "space", "method": "GET", "when": "always",
         "writes": False, "path": path_of(kind, "space", space=space),
         "why": f"the {word} must exist -- this step makes none"},
    ]
    seen = set()
    for raw in paths:
        segs = group_segments(raw)
        for depth in range(len(segs)):
            full = "/".join(segs[:depth + 1])
            if full in seen:
                continue
            seen.add(full)
            if depth == 0:
                out.append({
                    "verb": "groups", "method": "GET", "when": "always",
                    "writes": False,
                    "path": path_of(kind, "groups", space=space,
                                    query={"search": segs[0],
                                           "exact": "true"}),
                    "why": f"is there a group '{full}'?"})
                out.append({
                    "verb": "groups", "method": "POST", "when": "absent",
                    "writes": True,
                    "path": path_of(kind, "groups", space=space),
                    "why": f"create the group '{full}' -- a group, never a "
                           "person"})
            else:
                out.append({
                    "verb": "groups", "method": "GET", "when": "always",
                    "writes": False,
                    "path": path_of(kind, "group_children", space=space,
                                    uuid="<parent>"),
                    "why": f"is there a group '{full}'?"})
                out.append({
                    "verb": "groups", "method": "POST", "when": "absent",
                    "writes": True,
                    "path": path_of(kind, "group_children", space=space,
                                    uuid="<parent>"),
                    "why": f"create the group '{full}' -- a group, never a "
                           "person"})
    return out


def groups_words(result):
    """What the space looks like after the run."""
    out = []
    if result.get("created"):
        out.append("made: " + ", ".join(result["created"]))
    if result.get("present"):
        out.append("already there: " + ", ".join(result["present"]))
    return out


def role_reaches(name, composites_of, management_id, seen=None):
    """Whether a realm role leads, through composites, to a management role.

    `composites_of(name)` returns the composite documents of a realm
    role. A client role of the management client is a hit; a realm role
    inside is followed. `seen` ends a role that contains itself.
    """
    seen = set() if seen is None else seen
    if name in seen:
        return False
    seen.add(name)
    for item in composites_of(name) or ():
        if not isinstance(item, dict):
            continue
        if item.get("clientRole"):
            if item.get("containerId") == management_id:
                return True
        elif role_reaches(item.get("name", ""), composites_of,
                          management_id, seen):
            return True
    return False


def admin_group_words(kind, result):
    """What the administrator group looks like after the run."""
    g = admin_group_of(kind)
    out = [f"group '{result.get('group', g.get('name', ''))}' holds: "
           + (", ".join(result.get("roles") or []) or "(nothing)")]
    if result.get("extra"):
        out.append("it ALSO holds roles OAAP did not put there: "
                   + ", ".join(result["extra"])
                   + " -- left as found, never removed")
    return out


# ---------------------------------------------------------------------------
# The clients of an MCP gateway (RFC-0073 stage 3, oaap.core.tenant 2.9.1)
#
# Two clients per gateway instance, in the tenant's space. Until stage 3
# they were made by hand for every measurement (the scratch script of
# stage 2), with five settings typed into the gateway after them. The
# shapes below are the ones measured there against 26.7.4:
#
#   oaap-mcp-<instance>        confidential, nothing but the exchange;
#                              its tokens are addressed to the tenant's
#                              own client, which is what identity's act
#                              check wants (`/verify?act=`)
#   oaap-mcp-<instance>-login  public, code + PKCE, back only to a fixed
#                              port on localhost (Claude Code's
#                              --callback-port), its tokens addressed to
#                              the gateway client -- the one condition
#                              under which Keycloak grants that client
#                              the exchange
#
# The space is NOT made here and the tenant's client is NOT made here:
# both are `provision`'s, and a gateway whose tenant has neither has no
# business creating them through a side door.
#
# Disabling is the one write on a client beyond "extend" that the
# contract allows, and only on these two names: removing a gateway must
# leave nothing that still signs anybody in, and K3.3 still forbids the
# DELETE that would have been the obvious tidy-up.

MCP_SIGNIN_PORT = 33418
MCP_SIGNIN_REDIRECTS = (f"http://localhost:{MCP_SIGNIN_PORT}/callback",)


def mcp_clients_for(instance):
    """(gateway client, sign-in client) for a gateway instance, or ('', '').

    Named after the INSTANCE: a node's gateways sit side by side in one
    space, each with its own pair, and the name says whose they are to
    whoever opens the product's console.
    """
    base = re.sub(r"[^a-z0-9._-]", "-",
                  (instance or "").strip().lower()).strip("-")
    if not base:
        return "", ""
    gw = ("oaap-mcp-" + base)[:58]
    return gw, gw + "-login"


def _keycloak_audience_mapper(target):
    """Puts `target` into the ACCESS token's audience, nothing else."""
    return {"name": f"oaap-aud-{target}", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": target,
                       "access.token.claim": "true",
                       "id.token.claim": "false",
                       "introspection.token.claim": "true"}}


def has_audience_mapper(kind, client_doc, target):
    """Whether a client already puts `target` into its access tokens --
    by what the mapper DOES, so one somebody made by hand counts."""
    if (kind or "").strip().lower() != "keycloak":
        return False
    for mp in (client_doc or {}).get("protocolMappers") or ():
        cfg = mp.get("config") or {}
        if mp.get("protocolMapper") == "oidc-audience-mapper" \
                and cfg.get("included.client.audience") == target \
                and str(cfg.get("access.token.claim", "")).lower() == "true":
            return True
    return False


KEYCLOAK_EXCHANGE = "standard.token.exchange.enabled"
KEYCLOAK_PKCE = "pkce.code.challenge.method"


def _keycloak_mcp_gateway_body(client_id, platform_client, name=""):
    """The gateway's own client: it exchanges, and does nothing else.

    No browser flow, no password grant, no service account -- a client
    secret that leaks from a gateway can then do one thing, exchange a
    token somebody else already holds, and only for the tenant's client.
    """
    return {
        "clientId": client_id,
        "name": (name or "").strip() or f"OAAP MCP-Gateway ({client_id})",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": [],
        "webOrigins": [],
        "attributes": {KEYCLOAK_EXCHANGE: "true"},
        "protocolMappers": [_keycloak_audience_mapper(platform_client)],
    }


def _keycloak_mcp_signin_body(client_id, gateway_client, redirect_uris,
                              name=""):
    """The client persons sign in with: public, PKCE, localhost only.

    Public because the program that uses it (Claude Code on somebody's
    laptop) cannot keep a secret. What keeps it narrow instead is where
    it may send a code (one port on localhost) and the PKCE proof that
    the program which asked is the one that redeems.
    """
    return {
        "clientId": client_id,
        "name": (name or "").strip() or f"OAAP MCP-Anmeldung ({client_id})",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": True,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": list(redirect_uris or []),
        "webOrigins": [],
        "attributes": {KEYCLOAK_PKCE: "S256"},
        "protocolMappers": [_keycloak_audience_mapper(gateway_client)],
    }


def _keycloak_mcp_repair(role, doc, target, redirects):
    """What a FOUND client of this name needs. (refusal, put_body, changes).

    The kind is not repaired: a public client under the gateway's name
    (or a confidential one under the sign-in name) is somebody else's
    arrangement and is refused, unchanged. Otherwise only what 2.9.1
    allows: enabled again, the exchange switch, our redirect. The
    audience mapper is a separate call (`has_audience_mapper`).
    """
    doc = dict(doc or {})
    public = bool(doc.get("publicClient"))
    if role == "gateway" and public:
        return (f"a PUBLIC client called '{doc.get('clientId')}' is already "
                "in this space -- the gateway's client must be confidential, "
                "and OAAP does not turn somebody else's client into another "
                "kind (RFC-0041 K3.3)"), None, []
    if role == "signin" and not public:
        return (f"a CONFIDENTIAL client called '{doc.get('clientId')}' is "
                "already in this space -- the sign-in client must be public, "
                "and OAAP does not turn somebody else's client into another "
                "kind (RFC-0041 K3.3)"), None, []
    want, changes = dict(doc), []
    if doc.get("enabled") is False:
        want["enabled"] = True
        changes.append("enabled again")
    if role == "gateway":
        attrs = dict(doc.get("attributes") or {})
        if str(attrs.get(KEYCLOAK_EXCHANGE, "")).lower() != "true":
            attrs[KEYCLOAK_EXCHANGE] = "true"
            want["attributes"] = attrs
            changes.append("token exchange switched on")
    else:
        absent = missing_redirects(doc, redirects)
        if absent:
            want["redirectUris"] = list(doc.get("redirectUris") or []) + absent
            changes.append("redirect " + ", ".join(absent) + " added")
    return "", (want if changes else None), changes


# A second product is a file with these three functions and a row.
_MCP_BODIES = {
    "keycloak": (_keycloak_mcp_gateway_body, _keycloak_mcp_signin_body,
                 _keycloak_mcp_repair, _keycloak_audience_mapper),
}


def mcp_refusal(kind):
    """Why this connector cannot make a gateway's clients."""
    bad = verb_refusal(kind, "mcp_clients")
    if bad:
        return bad
    if (kind or "").strip().lower() not in _MCP_BODIES:
        return (f"the connector '{kind}' declares mcp_clients and has no "
                "requests for it")
    return ""


def mcp_clients_plan(kind, space, gateway, signin, platform):
    """Every call making a gateway's clients may make, in order."""
    if mcp_refusal(kind):
        return []
    c = connector_of(kind)
    word = c["space_word"]

    def p(name, **kw):
        return path_of(kind, name, space=space, **kw)

    plan = [
        {"verb": "version", "method": "GET", "when": "always", "writes": False,
         "path": c["version_path"],
         "why": f"which {c['product']} is this? checked against the pinned "
                f"{c['pinned']} BEFORE anything is created"},
        {"verb": "space", "method": "GET", "when": "always", "writes": False,
         "path": p("space"),
         "why": f"the tenant's {word} must be there -- this makes none"},
        {"verb": "client", "method": "GET", "when": "always", "writes": False,
         "path": p("clients", query={"clientId": platform}),
         "why": f"the tenant's own client '{platform}' must be there: the "
                "exchange is addressed to it"},
    ]
    for cid, role in ((gateway, "gateway"), (signin, "signin")):
        what = ("the gateway's confidential client (exchange only)"
                if role == "gateway" else
                "the public client persons sign in with (PKCE, localhost)")
        plan += [
            {"verb": "mcp_clients", "method": "GET", "when": "always",
             "writes": False, "path": p("clients", query={"clientId": cid}),
             "why": f"is '{cid}' already in this {word}?"},
            {"verb": "mcp_clients", "method": "POST", "when": "absent",
             "writes": True, "path": p("clients"), "why": "create " + what},
            {"verb": "mcp_clients", "method": "PUT", "when": "found",
             "writes": True, "path": p("client", uuid="<id>"),
             "why": ("enable it again and switch the exchange on -- "
                     "whichever is missing, nothing else"
                     if role == "gateway" else
                     "enable it again and add the redirect -- whichever "
                     "is missing, nothing else")},
            {"verb": "mcp_clients", "method": "POST", "when": "different",
             "writes": True, "path": p("client_mappers", uuid="<id>"),
             "why": "add the audience mapper, if it has none"},
        ]
        if role == "gateway":
            plan.append(
                {"verb": "mcp_clients", "method": "GET", "when": "always",
                 "writes": False, "path": p("client_secret", uuid="<id>"),
                 "why": "fetch the gateway client's secret, handed to the "
                        "instance and kept nowhere else"})
    return plan


def mcp_off_plan(kind, space, client_ids):
    """Disabling a gateway's clients: GET each, PUT `enabled: false`."""
    if mcp_refusal(kind):
        return []
    c = connector_of(kind)
    plan = [{"verb": "version", "method": "GET", "when": "always",
             "writes": False, "path": c["version_path"],
             "why": f"which {c['product']} is this? checked before anything "
                    "is changed"}]
    for cid in client_ids:
        plan += [
            {"verb": "mcp_clients", "method": "GET", "when": "always",
             "writes": False,
             "path": path_of(kind, "clients", space=space,
                             query={"clientId": cid}),
             "why": f"is '{cid}' there?"},
            {"verb": "mcp_clients", "method": "PUT", "when": "found",
             "writes": True,
             "path": path_of(kind, "client", space=space, uuid="<id>"),
             "why": "disable it -- never delete (RFC-0041 K3.3)"},
        ]
    return plan


# ---------------------------------------------------------------------------
# The client of an app (oaap.core.tenant 2.9.2, RFC-0091 stage 3)
#
# ONE confidential client per instance, for an app that signs persons in
# itself through its tenant's realm (Forgejo: Git over HTTPS cannot pass
# the portal login). The same posture as the gateway's clients: made on
# an operator's request, extended and never replaced, disabled and never
# deleted. The app gets its id and secret -- never anything that can
# change the realm.

def app_client_for(instance):
    """`oaap-app-<instance>`, or '' -- named after the INSTANCE, so the
    console says whose it is and two apps in one realm never share."""
    base = re.sub(r"[^a-z0-9._-]", "-",
                  (instance or "").strip().lower()).strip("-")
    return ("oaap-app-" + base)[:64] if base else ""


def _keycloak_app_client_body(client_id, redirect_uris, groups_claim=False,
                              name=""):
    """Confidential, authorization code and nothing else.

    No implicit flow, no password grant, no service account: a secret
    that leaks from the app can then redeem a code the realm handed to
    one of the app's own addresses, and nothing more.
    """
    return {
        "clientId": client_id,
        "name": (name or "").strip() or f"OAAP-App ({client_id})",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": list(redirect_uris or []),
        "webOrigins": [],
        "protocolMappers": ([_keycloak_group_mapper()] if groups_claim else []),
    }


def _keycloak_app_repair(doc, redirects):
    """What a FOUND client of this name needs. (refusal, put_body, changes).

    A public client under the name is somebody else's arrangement and is
    refused, unchanged. Otherwise only what 2.9.2 allows: enabled again
    and our missing redirect URIs -- added, never taken away. The group
    mapper is a separate call (`add_group_mapper`)."""
    doc = dict(doc or {})
    if doc.get("publicClient"):
        return (f"a PUBLIC client called '{doc.get('clientId')}' is already "
                "in this space -- an app's client must be confidential, and "
                "OAAP does not turn somebody else's client into another "
                "kind (RFC-0041 K3.3)"), None, []
    want, changes = dict(doc), []
    if doc.get("enabled") is False:
        want["enabled"] = True
        changes.append("enabled again")
    absent = missing_redirects(doc, redirects)
    if absent:
        want["redirectUris"] = list(doc.get("redirectUris") or []) + absent
        changes.append("redirect " + ", ".join(absent) + " added")
    return "", (want if changes else None), changes


# A second product is a file with these two functions and a row.
_APP_BODIES = {
    "keycloak": (_keycloak_app_client_body, _keycloak_app_repair),
}


def app_refusal(kind):
    """Why this connector cannot make an app's client."""
    bad = verb_refusal(kind, "app_clients")
    if bad:
        return bad
    if (kind or "").strip().lower() not in _APP_BODIES:
        return (f"the connector '{kind}' declares app_clients and has no "
                "requests for it")
    return ""


def app_client_plan(kind, space, client_id, groups_claim=False):
    """Every call making an app's client may make, in order."""
    if app_refusal(kind):
        return []
    c = connector_of(kind)
    word = c["space_word"]

    def p(name, **kw):
        return path_of(kind, name, space=space, **kw)

    plan = [
        {"verb": "version", "method": "GET", "when": "always", "writes": False,
         "path": c["version_path"],
         "why": f"which {c['product']} is this? checked against the pinned "
                f"{c['pinned']} BEFORE anything is created"},
        {"verb": "space", "method": "GET", "when": "always", "writes": False,
         "path": p("space"),
         "why": f"the tenant's {word} must be there -- this makes none"},
        {"verb": "app_clients", "method": "GET", "when": "always",
         "writes": False, "path": p("clients", query={"clientId": client_id}),
         "why": f"is '{client_id}' already in this {word}?"},
        {"verb": "app_clients", "method": "POST", "when": "absent",
         "writes": True, "path": p("clients"),
         "why": "create the app's confidential client (code flow only)"},
        {"verb": "app_clients", "method": "PUT", "when": "found",
         "writes": True, "path": p("client", uuid="<id>"),
         "why": "enable it again and add missing redirect URIs -- "
                "whichever is missing, nothing else, nothing taken away"},
    ]
    if groups_claim:
        plan.append(
            {"verb": "app_clients", "method": "POST", "when": "different",
             "writes": True, "path": p("client_mappers", uuid="<id>"),
             "why": "add the group claim, if a found client has none"})
    plan.append(
        {"verb": "app_clients", "method": "GET", "when": "always",
         "writes": False, "path": p("client_secret", uuid="<id>"),
         "why": "fetch the client's secret, handed to the instance and "
                "kept nowhere else"})
    return plan


def app_off_plan(kind, space, client_id):
    """Disabling an app's client: GET it, PUT `enabled: false`."""
    if app_refusal(kind):
        return []
    c = connector_of(kind)
    return [
        {"verb": "version", "method": "GET", "when": "always",
         "writes": False, "path": c["version_path"],
         "why": f"which {c['product']} is this? checked before anything "
                "is changed"},
        {"verb": "app_clients", "method": "GET", "when": "always",
         "writes": False,
         "path": path_of(kind, "clients", space=space,
                         query={"clientId": client_id}),
         "why": f"is '{client_id}' there?"},
        {"verb": "app_clients", "method": "PUT", "when": "found",
         "writes": True,
         "path": path_of(kind, "client", space=space, uuid="<id>"),
         "why": "disable it -- never delete (RFC-0041 K3.3)"},
    ]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """An admin call is never followed anywhere.

    The same handler identity uses for the token exchange, and here for
    a sharper reason: this connection carries a credential that can
    create realms. A redirect is somebody else saying "ask over there",
    and over there is not where we decided to send it.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def attribute_edit_of(kind, doc, name):
    """Who may edit attribute `name`, as the space's own profile says:
    "admin" (administrators only), "self" (the person too), "absent"
    (not declared), or "" when the document cannot be read.

    Only Keycloak's declarative user profile is understood, and that is
    said: a product whose profile this does not read gets "", which the
    caller treats as "not checked" -- never as "admin".
    """
    if (kind or "").strip().lower() != "keycloak" or not isinstance(doc, dict):
        return ""
    for a in doc.get("attributes") or []:
        if not isinstance(a, dict) or a.get("name") != name:
            continue
        edit = ((a.get("permissions") or {}).get("edit")) or []
        if not isinstance(edit, list):
            return ""
        return "self" if "user" in edit else "admin"
    return "absent"


# RFC-0109 section 12 (stage 3): the claim a destination with principal
# propagation acts on, made inside a space the tenant already has. Three
# parts, each judged on its own and each only ADDED: the attribute (edited
# by administrators only -- the property destinations 2.9.6 reads), a
# client scope with a mapper that puts it into the token, and that scope
# among the platform client's default scopes. Nothing that is there is
# changed; something that is there and differs is a conflict, said in a
# sentence, and the person fixes it in the product.
CLAIM_PARTS = ("attribute", "scope", "default")
SAP_USER_MAX = 12


def claim_attribute(claim):
    """The attribute as Keycloak's declarative user profile takes it."""
    return {"name": claim, "displayName": "SAP-Benutzer",
            "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
            "multivalued": False,
            "validations": {"length": {"max": SAP_USER_MAX},
                            "pattern": {"pattern": "^[A-Z0-9_]+$",
                                        "error-message": "Großbuchstaben, Ziffern, _"}}}


def claim_scope_body(scope, claim):
    return {"name": scope, "protocol": "openid-connect",
            "description": f"OAAP: {claim} in the token (RFC-0066, RFC-0109)",
            "attributes": {"include.in.token.scope": "true",
                           "display.on.consent.screen": "false"},
            "protocolMappers": [{
                "name": claim, "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-attribute-mapper",
                "config": {"user.attribute": claim, "claim.name": claim,
                           "jsonType.label": "String", "id.token.claim": "true",
                           "access.token.claim": "true", "userinfo.token.claim": "true",
                           "multivalued": "false"}}]}


def scope_carries(scope_doc, claim):
    """Does this client scope put attribute `claim` into the ID token as
    `claim`? Read from its mappers, never assumed from its name."""
    for m in (scope_doc or {}).get("protocolMappers") or []:
        cfg = m.get("config") or {}
        if (m.get("protocolMapper") == "oidc-usermodel-attribute-mapper"
                and cfg.get("user.attribute") == claim and cfg.get("claim.name") == claim
                and str(cfg.get("id.token.claim", "")).lower() == "true"):
            return True
    return False


class Admin:
    """A provider's admin API, held by this node.

    Speaks only the methods `method_refusal` allows, and asks it on
    every call rather than trusting the call sites. Never raises: every
    method answers with a sentence, because this runs in a CLI an
    operator reads and a traceback is not a sentence.
    """

    def __init__(self, kind, base_url, auth, admin_id, admin_secret,
                 auth_realm="", timeout=15):
        self.kind = (kind or "").strip().lower()
        self.decl = connector_of(self.kind)
        self.base = (base_url or "").rstrip("/")
        self.auth = (auth or "client").strip().lower()
        self.admin_id = (admin_id or "").strip()
        self.admin_secret = (admin_secret or "").strip()
        self.auth_realm = (auth_realm or "").strip() or (
            self.decl.get("auth_realm") or "")
        self.timeout = timeout
        self.token = ""
        self.opener = urllib.request.build_opener(_NoRedirect)
        self.trace = []

    # -- plumbing ---------------------------------------------------
    def _call(self, method, path, body=None, form=None, auth=True):
        """(status, doc, error). `doc` is parsed JSON or None."""
        bad = method_refusal(method)
        if bad:
            return 0, None, bad
        url = path if path.startswith("http") else self.base + path
        data, headers = None, {"Accept": "application/json"}
        if form is not None:
            data = urllib.parse.urlencode(form).encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=method.upper())
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = r.read()
                status = r.getcode()
        except urllib.error.HTTPError as e:
            raw, status = (e.read() or b""), e.code
        except Exception as e:                        # noqa: BLE001
            return 0, None, f"{self.base} could not be reached: {e}"
        doc = None
        if raw:
            try:
                doc = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                doc = None
        return status, doc, ""

    def _note(self, line):
        self.trace.append(line)

    # -- the verbs --------------------------------------------------
    def login(self):
        """(ok, sentence). Obtain an admin token."""
        bad = kind_refusal(self.kind)
        if bad:
            return False, bad
        if self.auth == "client":
            form = {"grant_type": "client_credentials",
                    "client_id": self.admin_id,
                    "client_secret": self.admin_secret}
        else:
            form = {"grant_type": "password", "client_id": "admin-cli",
                    "username": self.admin_id, "password": self.admin_secret}
        url = token_url(self.kind, self.base, self.auth_realm)
        status, doc, err = self._call("POST", url, form=form, auth=False)
        if err:
            return False, err
        if status != 200 or not isinstance(doc, dict):
            return False, (f"the admin credential was refused by "
                           f"{url} ({status}) -- check the name, the secret "
                           f"and the realm '{self.auth_realm}'")
        self.token = str(doc.get("access_token") or "").strip()
        if not self.token:
            return False, "the provider returned no admin token"
        return True, f"the credential was accepted by {self.base}"

    def version(self):
        """(said, error)."""
        status, doc, err = self._call("GET", self.decl["version_path"])
        if err:
            return "", err
        if status != 200:
            return "", (f"{self.decl['version_path']} answered {status} -- "
                        "this credential may not be allowed to ask, or this "
                        f"is not a {self.decl['product']}")
        return version_said(self.kind, doc), ""

    def _path(self, name, space="", uuid="", query=None, client=""):
        return path_of(self.kind, name, space=space, uuid=uuid, query=query,
                       client=client)

    def _not_ours(self, space, doing):
        """The sentence for a 403, wherever it arrives.

        A 403 is NOT "absent". It says this space is there and this
        credential may not have it -- which on a shared server means
        somebody else's club.

        One sentence on every door, because of where the machine said
        it actually arrives (oaap-test, 2026-09-23). The careful wording
        was written for the REALM lookup, and that one answered 200: a
        `create-realm` credential may see that a realm exists. The
        refusal lands one call later, at the CLIENTS lookup -- and that
        one had the bare status and no sentence. A rule worth saying is
        worth saying at every door it can come through.
        """
        return (f"this credential may not {doing} in the "
                f"{self.decl['space_word']} '{space}'. It exists and it is "
                "not ours: on a shared server that is somebody else's club, "
                "and OAAP manages only what it is allowed to manage "
                "(RFC-0041 K3.3)")

    def space_id(self, space):
        """(id, error). The provider's own id of the space (RFC-0073 T6)."""
        status, doc, err = self._call("GET", self._path("space", space=space))
        if err:
            return "", err
        if status != 200 or not isinstance(doc, dict):
            return "", f"the {self.decl['space_word']} '{space}' answered {status}"
        return str(doc.get(self.decl.get("space_id_field", "id")) or ""), ""

    def subject_known(self, space, subject):
        """True / False / None (may not look). One record, by its id."""
        if not subject or "/" in subject or "?" in subject:
            return False
        status, doc, err = self._call("GET", self._path("user", space=space,
                                                          uuid=subject))
        if err or status in (401, 403):
            return None
        return status == 200 and isinstance(doc, dict) and doc.get("id") == subject

    def find_space(self, space):
        """(exists, error). A 403 here is not "absent" -- see _not_ours."""
        word = self.decl["space_word"]
        status, _doc, err = self._call("GET", self._path("space", space=space))
        if err:
            return False, err
        if status == 200:
            return True, ""
        if status == 404:
            return False, ""
        if status == 403:
            return False, self._not_ours(space, "look")
        return False, f"asking for the {word} '{space}' answered {status}"

    def create_space(self, space, title=""):
        """(ok, sentence)."""
        status, doc, err = self._call("POST", self._path("spaces"),
                                      body=space_body(self.kind, space, title))
        if err:
            return False, err
        if status in (201, 204):
            self._note(f"created the {self.decl['space_word']} '{space}'")
            return True, ""
        if status == 409:
            return True, ""
        if status == 403:
            return False, (f"this credential may not create a "
                           f"{self.decl['space_word']} at all -- it needs "
                           "the one grant this was designed around "
                           "(RFC-0041 K3.4)")
        return False, (f"creating the {self.decl['space_word']} '{space}' "
                       f"answered {status}"
                       + (f": {doc.get('errorMessage')}"
                          if isinstance(doc, dict) and doc.get("errorMessage")
                          else ""))

    def find_client(self, space, client_id):
        """(uuid, doc, error)."""
        status, doc, err = self._call(
            "GET", self._path("clients", space=space,
                              query={"clientId": client_id}))
        if err:
            return "", {}, err
        if status == 403:
            return "", {}, self._not_ours(space, "look at the clients")
        if status != 200:
            return "", {}, f"looking for the client answered {status}"
        uuid = client_uuid(doc, client_id)
        found = {}
        if uuid and isinstance(doc, list):
            found = next((c for c in doc if c.get("id") == uuid), {})
        return uuid, found, ""

    def create_client(self, space, client_id, redirect_uris, name=""):
        """(ok, sentence)."""
        body = client_body(self.kind, client_id, redirect_uris, name)
        status, doc, err = self._call(
            "POST", self._path("clients", space=space), body=body)
        if err:
            return False, err
        if status in (201, 204):
            self._note(f"created the client '{client_id}'")
            return True, ""
        if status == 409:
            return True, ""
        if status == 403:
            return False, self._not_ours(space, "create a client")
        return False, (f"creating the client '{client_id}' answered {status}"
                       + (f": {doc.get('errorMessage')}"
                          if isinstance(doc, dict) and doc.get("errorMessage")
                          else ""))

    def add_redirects(self, space, uuid, client_doc, wanted):
        """(ok, sentence). Add ours, keep theirs.

        The list is extended, never replaced. A client OAAP finds may
        belong to somebody else's arrangement, and K3.3 says managing
        is not owning: taking a redirect URI away is the sort of edit
        that breaks a login nobody was thinking about.
        """
        absent = missing_redirects(client_doc, wanted)
        if not absent:
            return True, ""
        body = dict(client_doc or {})
        body["redirectUris"] = list(
            (client_doc or {}).get("redirectUris") or []) + absent
        status, _doc, err = self._call(
            "PUT", self._path("client", space=space, uuid=uuid), body=body)
        if err:
            return False, err
        if status == 403:
            return False, self._not_ours(space, "change a client")
        if status not in (200, 204):
            return False, f"adding the redirect URI answered {status}"
        self._note("added this node's redirect URI to the existing client: "
                   + ", ".join(absent))
        return True, ""

    def add_group_mapper(self, space, uuid, client_doc):
        """(ok, sentence). Add the group claim to a client that was found.

        Only when it is missing, and only this one mapper: the same posture
        as the redirect URI -- extended, never replaced, nothing else about
        the client touched (K3.3).
        """
        if has_group_mapper(self.kind, client_doc):
            return True, ""
        status, _doc, err = self._call(
            "POST", self._path("client_mappers", space=space, uuid=uuid),
            body=_keycloak_group_mapper())
        if err:
            return False, err
        if status == 403:
            return False, self._not_ours(space, "give a client a mapper")
        if status == 409:
            # A mapper of that NAME is there and was judged above not to
            # put the groups in the token under the claim OAAP reads. Saying
            # "fine" here would be a login that never carries a group.
            return False, ("this client already has a mapper named '"
                           + _keycloak_group_mapper()["name"] + "' that does "
                           "not put the groups into the token as 'groups' "
                           "(or not into the ID token) -- OAAP does not "
                           "change somebody else's mapper; fix or remove it "
                           "in the product and run this again")
        if status not in (201, 204):
            return False, f"adding the group claim answered {status}"
        self._note("added the group claim to the existing client")
        return True, ""

    def client_secret(self, space, uuid):
        """(secret, error)."""
        status, doc, err = self._call(
            "GET", self._path("client_secret", space=space, uuid=uuid))
        if err:
            return "", err
        if status == 403:
            return "", self._not_ours(space, "read a client's secret")
        if status != 200:
            return "", f"fetching the client secret answered {status}"
        secret = secret_from(doc)
        if not secret:
            return "", ("the provider returned no client secret -- is this "
                        "client confidential?")
        return secret, ""

    def read_settings(self, space):
        """(settings, error). What the space says about K7's switches.

        Every document the switches live in, asked for by the table and
        not by a name written here. A `where` that answers 403 gets the
        same sentence as every other door -- a space that exists and is
        not ours is not a space whose switches we report on.
        """
        docs, seen = {}, []
        for switch in SWITCHES:
            where = switch_where(self.kind, switch)
            if not where or where in seen:
                continue
            seen.append(where)
            path = switch_path(self.kind, space, switch)
            status, doc, err = self._call("GET", path)
            if err:
                return {}, err
            if status == 403:
                return {}, self._not_ours(space, "read the sign-in rules")
            if status == 404:
                return {}, (f"{path} is not there at this "
                            f"{self.decl['product']} -- this build was "
                            f"measured against {self.decl['pinned']}")
            if status != 200:
                return {}, f"reading the sign-in rules answered {status}"
            docs[where] = doc
        self._read_brokers(space, docs)
        return settings_of(self.kind, docs), ""

    def _read_brokers(self, space, docs):
        """RFC-0091 §3.1: the brokers, into `docs["brokers"]` -- or left
        out, with a line in the trace. Left out, never an empty list: a
        broker list that could not be read is UNKNOWN, and an empty list
        would say "no other door" about a realm nobody looked at. Not an
        error for the switches either: a credential that may read them
        and not the brokers still reports what it can."""
        path = self._path("identity_providers", space=space)
        if not path:
            return
        status, doc, err = self._call("GET", path)
        if err or status != 200 or not isinstance(doc, list):
            self._note("the brokers of this space could not be read ("
                       + (err or f"answered {status}") + ") -- unknown, "
                       "not none")
            return
        docs["brokers"] = doc

    def person_claim(self, space, client_id, claim, scope, dry=True):
        """RFC-0109 section 12: (parts, error). `parts` is a list of
        (part, verdict, sentence), verdict "present", "absent" (dry: would
        be added), "made" or "conflict". With dry=False the absent parts
        are added in order and the list says what was made. Never changes
        what is there; never deletes."""
        parts = []
        # 1. the attribute
        path = self._path("user_profile", space=space)
        status, doc, err = self._call("GET", path)
        if err:
            return [], err
        if status == 403:
            return [], self._not_ours(space, "read the user profile")
        if status != 200 or not isinstance(doc, dict):
            return [], f"reading the user profile of '{space}' answered {status}"
        edit = attribute_edit_of(self.kind, doc, claim)
        if edit == "self":
            parts.append(("attribute", "conflict",
                          f"'{claim}' exists and the person may edit it -- anybody could "
                          "set it to anybody's user name; OAAP does not change it "
                          "(Keycloak: realm settings, user profile, the attribute, who "
                          "can edit: admin only)"))
        elif edit == "admin":
            parts.append(("attribute", "present", f"'{claim}' exists, edited by "
                          "administrators only"))
        elif dry:
            parts.append(("attribute", "absent", f"'{claim}' would be added, edited "
                          "by administrators only"))
        else:
            new = dict(doc)
            new["attributes"] = list(doc.get("attributes") or []) + [claim_attribute(claim)]
            st, _d, err = self._call("PUT", path, body=new)
            if err:
                return parts, err
            if st == 403:
                return parts, self._not_ours(space, "add an attribute")
            if st not in (200, 204):
                return parts, f"adding the attribute '{claim}' answered {st}"
            self._note(f"added the attribute '{claim}' (edit: admin)")
            parts.append(("attribute", "made", f"'{claim}' added, edited by "
                          "administrators only"))
        # 2. the client scope
        spath = self._path("client_scopes", space=space)
        status, scopes, err = self._call("GET", spath)
        if err:
            return parts, err
        if status == 403:
            return parts, self._not_ours(space, "read the client scopes")
        if status != 200 or not isinstance(scopes, list):
            return parts, f"reading the client scopes answered {status}"
        found = next((x for x in scopes if x.get("name") == scope), None)
        if found and not scope_carries(found, claim):
            parts.append(("scope", "conflict",
                          f"a client scope '{scope}' exists and does not put '{claim}' "
                          "into the ID token -- OAAP does not change somebody else's "
                          "scope; fix it in the product or choose another name"))
        elif found:
            parts.append(("scope", "present", f"client scope '{scope}' carries '{claim}'"))
        elif dry:
            parts.append(("scope", "absent", f"client scope '{scope}' would be added "
                          f"with a mapper for '{claim}'"))
        else:
            st, _d, err = self._call("POST", spath, body=claim_scope_body(scope, claim))
            if err:
                return parts, err
            if st == 403:
                return parts, self._not_ours(space, "add a client scope")
            if st not in (201, 204):
                return parts, f"adding the client scope '{scope}' answered {st}"
            st, scopes, err = self._call("GET", spath)
            found = next((x for x in (scopes if isinstance(scopes, list) else [])
                          if x.get("name") == scope), None)
            if err or not found:
                return parts, err or f"the client scope '{scope}' was added and is not listed"
            self._note(f"added the client scope '{scope}'")
            parts.append(("scope", "made", f"client scope '{scope}' added with a mapper "
                          f"for '{claim}'"))
        # 3. the scope on the platform's client, as a default
        uuid, _cdoc, err = self.find_client(space, client_id)
        if err:
            return parts, err
        if not uuid:
            return parts, f"the client '{client_id}' is not in '{space}'"
        dpath = self._path("client_default_scopes", space=space, uuid=uuid)
        status, dflt, err = self._call("GET", dpath)
        if err:
            return parts, err
        if status != 200 or not isinstance(dflt, list):
            return parts, f"reading the default scopes of '{client_id}' answered {status}"
        if any(x.get("name") == scope for x in dflt):
            parts.append(("default", "present", f"'{scope}' is a default scope of "
                          f"'{client_id}'"))
        elif dry or not found:
            parts.append(("default", "absent", f"'{scope}' would become a default scope "
                          f"of '{client_id}'"))
        else:
            st, _d, err = self._call("PUT", path_of(self.kind, "client_default_scope",
                                                    space=space, uuid=uuid,
                                                    alias=found.get("id", "")))
            if err:
                return parts, err
            if st == 403:
                return parts, self._not_ours(space, "give the client a default scope")
            if st not in (200, 204):
                return parts, f"adding '{scope}' to the client's default scopes answered {st}"
            self._note(f"'{scope}' is now a default scope of '{client_id}'")
            parts.append(("default", "made", f"'{scope}' is now a default scope of "
                          f"'{client_id}'"))
        return parts, ""

    def attribute_edits(self, space, names):
        """({name: "admin"|"self"|"absent"|""}, error). A pure read of
        the space's user profile (destinations 2.9.6)."""
        path = self._path("user_profile", space=space)
        if not path:
            return {}, (f"this connector does not say where "
                        f"{self.decl['product']} keeps its user profile")
        status, doc, err = self._call("GET", path)
        if err:
            return {}, err
        if status == 403:
            return {}, self._not_ours(space, "read the user profile")
        if status != 200:
            return {}, f"reading the user profile of '{space}' answered {status}"
        return {n: attribute_edit_of(self.kind, doc, n) for n in names}, ""

    def count_people(self, space):
        """(count, error). How many people the space says are in it.

        The second opinion `move.export_count_refusal` needs. It is a
        pure read and it is the ONLY thing this class does for the
        export verb -- the file itself comes out of a container, and
        this class speaks HTTP and nothing else.

        `None` on any doubt, never 0: an export checked against a
        number nobody answered would pass exactly when it matters.
        """
        path = export_count_path(self.kind, space)
        if not path:
            return None, (f"this connector does not say where "
                          f"{self.decl['product']} counts the people in a "
                          f"{self.decl['space_word']}")
        status, doc, err = self._call("GET", path)
        if err:
            return None, err
        if status == 403:
            return None, self._not_ours(space, "count the people")
        if status != 200:
            return None, (f"counting the people in "
                          f"'{space}' answered {status}")
        try:
            return int(doc), ""
        except (TypeError, ValueError):
            return None, (f"{self.decl['product']} answered something "
                          f"other than a number when asked how many "
                          f"people are in '{space}'")

    def admin_group_state(self, space, accept_version=""):
        """(present, sentence): is the administrator group there with all
        its roles? Reads only -- the check of the build step."""
        self._space_now = space
        bad = admin_group_refusal(self.kind)
        if bad:
            return False, bad
        ok, msg = self.login()
        if not ok:
            return False, msg
        said, err = self.version()
        if err:
            return False, err
        _how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, bad
        g = admin_group_of(self.kind)
        exists, err = self.find_space(space)
        if err or not exists:
            return False, err or f"there is no {self.decl['space_word']} '{space}'"
        mgmt, _doc, err = self.find_client(space, g["roles_client"])
        if err or not mgmt:
            return False, err or f"the client '{g['roles_client']}' is missing"
        gid, err = self._find_group(space, g["name"])
        if err:
            return False, err
        if not gid:
            return False, f"no group '{g['name']}' in the {self.decl['space_word']} yet"
        held, err = self._read_list(
            self._path("group_client_roles", space=space, uuid=gid, client=mgmt),
            "reading the group's roles")
        if err:
            return False, err
        have = {r.get("name") for r in held if isinstance(r, dict)}
        lack = [n for n in g["roles"] if n not in have]
        if lack:
            return False, f"the group '{g['name']}' lacks " + ", ".join(lack)
        return True, f"the group '{g['name']}' is there with its roles"

    def write_mail(self, space, mail, title="", accept_version=""):
        """Give a space its mailbox (RFC-0072 stage 1) -> (ok, read-back,
        sentence). Version, the space, ONE partial write, then the read
        that says what the product now holds -- the password only as
        masked / clear / absent, never its value. The trace names the
        server and the sender, never the password."""
        self._space_now = space
        bad = mail_refusal(self.kind)
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, (f"there is no {self.decl['space_word']} "
                               f"'{space}' at {self.base}")
        path = self._path("space", space=space)
        status, got, err = self._call("PUT", path,
                                      body=mail_body(self.kind, space, mail,
                                                     title))
        if err:
            return False, {}, err
        if status == 403:
            return False, {}, self._not_ours(space, "give it a mailbox")
        if status not in (200, 204):
            return False, {}, (f"writing the mailbox answered {status}"
                               + (f": {got.get('errorMessage')}"
                                  if isinstance(got, dict)
                                  and got.get("errorMessage") else ""))
        status, doc, err = self._call("GET", path)
        if err or status != 200:
            return False, {}, (err or f"reading the {self.decl['space_word']} "
                               f"back answered {status}")
        back = mail_read(self.kind, doc)
        if not mail:
            if back:
                return False, back, ("the provider accepted emptying the "
                                     "mailbox and still shows one")
            self._note(f"emptied the mailbox of the {self.decl['space_word']} "
                       f"'{space}' -- it sends no mail now")
            return True, back, ""
        if back.get("host") != mail["host"] or back.get("from") != mail["from"]:
            return False, back, ("the provider accepted the mailbox and does "
                                 "not show it back -- refusing to call it done")
        self._note(f"wrote the mailbox {mail['host']}:{mail['port']} "
                   f"({mail.get('tls')}), sender {mail['from']}, into the "
                   f"{self.decl['space_word']} '{space}'; the provider shows "
                   f"the password {back.get('password')}")
        return True, back, ""

    def write_switch(self, space, switch, value, doc):
        """(ok, sentence). Move one switch, and touch nothing else."""
        where, method, body = settings_call(self.kind, switch, value, doc,
                                            space)
        if not where:
            return False, f"this connector cannot move '{switch}'"
        path = switch_path(self.kind, space, switch)
        status, got, err = self._call(method, path, body=body)
        if err:
            return False, err
        if status == 403:
            return False, self._not_ours(space, "change the sign-in rules")
        if status not in (200, 204):
            return False, (f"setting '{switch.replace('_', ' ')}' answered "
                           f"{status}"
                           + (f": {got.get('errorMessage')}"
                              if isinstance(got, dict)
                              and got.get("errorMessage") else ""))
        self._note(f"set {switch.replace('_', ' ')} to "
                   f"'{switch_word(switch, value)}' in the "
                   f"{self.decl['space_word']} '{space}'")
        return True, ""

    def settings(self, space, wants=None, accept_version=""):
        """Read, and if asked move, K7's switches. (ok, settings, sentence).

        `settings` is ALWAYS what the space answered at the end, even
        when this returns not-ok. That is the contract the caller needs:
        the record can then be corrected to the truth in the same breath
        as the failure is reported, instead of being left holding an
        instruction that did not take.

        The version is checked even for a pure read. A document read at
        a product two releases along is read WRONGLY rather than not at
        all -- `defaultAction` meaning something else is exactly the
        kind of ageing K3.1 exists for.
        """
        wants = {k: v for k, v in (wants or {}).items() if k in SWITCHES}
        plan = settings_plan(self.kind, space, wants)
        bad = plan_refusal(plan)
        if bad:
            return False, {}, bad
        for switch, value in wants.items():
            bad = switch_refusal(self.kind, switch, value)
            if bad:
                return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, (
                f"there is no {self.decl['space_word']} '{space}' at "
                f"{self.base}. These are switches INSIDE a space, and "
                "this step does not create one -- `oaap idp provision` "
                "does that, deliberately in its own act")
        docs = {}
        for switch in SWITCHES:
            where = switch_where(self.kind, switch)
            if where and where not in docs:
                status, doc, err = self._call(
                    "GET", switch_path(self.kind, space, switch))
                if err:
                    return False, {}, err
                if status == 403:
                    return False, {}, self._not_ours(
                        space, "read the sign-in rules")
                if status != 200:
                    return False, {}, (f"reading the sign-in rules answered "
                                       f"{status}")
                docs[where] = doc
        now = settings_of(self.kind, docs)
        for switch, value in wants.items():
            if now.get(switch) == value:
                self._note(f"{switch.replace('_', ' ')} was already "
                           f"'{switch_word(switch, value)}'")
                continue
            ok, msg = self.write_switch(
                space, switch, value, docs.get(switch_where(self.kind,
                                                            switch)))
            if not ok:
                after, _err = self.read_settings(space)
                return False, (after or now), msg
        after, err = self.read_settings(space)
        if err:
            return False, now, err
        bad = settings_disagreement(self.kind, wants, after)
        if bad:
            return False, after, bad
        seen = said or (accept_version or "").strip()
        self._note(f"{self.decl['product']} "
                   + version_words(how, seen, self.kind))
        return True, after, (f"the {self.decl['space_word']} '{space}' "
                             "answered, and that answer is what OAAP "
                             "writes down")

    # -- the administrator group (RFC-0056) -------------------------
    def _read_list(self, path, doing):
        """(list, error)."""
        status, doc, err = self._call("GET", path)
        if err:
            return [], err
        if status == 403:
            return [], self._not_ours(self._space_now, doing)
        if status != 200 or not isinstance(doc, list):
            return [], f"{doing} answered {status}"
        return doc, ""

    def escalation_roles(self, space, management_id):
        """(names, error). Realm roles that lead to a management role.

        Measured on 2026-10-03: whoever may manage people may ASSIGN a
        realm role that is a composite over `realm-admin` -- he cannot
        create one, so the hole exists only where somebody made it.
        OAAP makes no realm roles; this finds the ones that are there.
        """
        self._space_now = space
        roles, err = self._read_list(self._path("realm_roles", space=space),
                                     "listing the roles")
        if err:
            return [], err
        problem = []

        def composites_of(name):
            path = path_of(self.kind, "realm_role_composites", space=space,
                           alias=urllib.parse.quote(name, safe=""))
            got, e = self._read_list(path, f"reading the composites of "
                                           f"'{name}'")
            if e:
                problem.append(e)
            return got

        names = [r.get("name", "") for r in roles
                 if isinstance(r, dict) and r.get("composite")]
        bad = [n for n in names if role_reaches(n, composites_of,
                                                management_id)]
        if problem:
            return [], problem[0]
        return sorted(bad), ""

    def _find_group(self, space, name):
        """(id, error)."""
        groups, err = self._read_list(
            self._path("groups", space=space,
                       query={"search": name, "exact": "true"}),
            "looking for the group")
        if err:
            return "", err
        return next((x.get("id") for x in groups
                     if isinstance(x, dict) and x.get("name") == name
                     and x.get("path", "/" + name) == "/" + name), ""), ""

    def _group_at(self, space, parent_id, name, full):
        """(id, error) of the group `name` under `parent_id` ('' = top)."""
        if not parent_id:
            groups, err = self._read_list(
                self._path("groups", space=space,
                           query={"search": name, "exact": "true"}),
                "looking for the group")
            if err:
                return "", err
            return next((x.get("id") for x in groups
                         if isinstance(x, dict) and x.get("name") == name
                         and x.get("path", "/" + name) == "/" + full),
                        ""), ""
        kids, err = self._read_list(
            self._path("group_children", space=space, uuid=parent_id,
                       query={"first": "0", "max": "500"}),
            "looking for the group")
        if err:
            return "", err
        return next((x.get("id") for x in kids
                     if isinstance(x, dict) and x.get("name") == name), ""), ""

    def _resolve_group(self, space, segs):
        """(id, error) of the group a full path names, '' when absent."""
        parent = ""
        for depth, name in enumerate(segs):
            parent, err = self._group_at(space, parent, name,
                                         "/".join(segs[:depth + 1]))
            if err or not parent:
                return "", err
        return parent, ""

    def ensure_groups(self, space, paths, accept_version=""):
        """Make sure group paths exist. (ok, result, sentence).

        Order is the rule, as for the administrator group: version, the
        space, then the reads, and a write only for what a read showed to
        be missing. Adds groups, nothing else: an existing group is not
        touched -- not its members, not its roles -- and no person is
        created. The paths are read again at the end and what is reported
        is what the space answered.
        """
        self._space_now = space
        paths = list(dict.fromkeys(paths or ()))
        bad = groups_refusal(self.kind, paths)
        if bad:
            return False, {}, bad
        plan = groups_plan(self.kind, space, paths)
        bad = plan_refusal(plan)
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        seen_version = said or (accept_version or "").strip()
        self._note(f"{self.decl['product']} "
                   + version_words(how, seen_version, self.kind))
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, (
                f"there is no {self.decl['space_word']} '{space}' at "
                f"{self.base}; `oaap idp provision` makes it, and this step "
                "does not")
        created, present = [], []
        done = set()
        for raw in paths:
            segs = group_segments(raw)
            parent = ""
            for depth, name in enumerate(segs):
                full = "/".join(segs[:depth + 1])
                gid, err = self._group_at(space, parent, name, full)
                if err:
                    return False, {"created": created, "present": present}, err
                if gid:
                    if full not in done:
                        present.append(full)
                else:
                    path = (self._path("groups", space=space) if not parent
                            else self._path("group_children", space=space,
                                            uuid=parent))
                    status, _doc, err = self._call("POST", path,
                                                   body={"name": name})
                    if err:
                        return False, {"created": created,
                                       "present": present}, err
                    if status == 403:
                        return False, {"created": created,
                                       "present": present}, self._not_ours(
                            space, "create a group")
                    if status not in (201, 204, 409):
                        return False, {"created": created,
                                       "present": present}, (
                            f"creating the group '{full}' answered {status}")
                    gid, err = self._group_at(space, parent, name, full)
                    if err:
                        return False, {"created": created,
                                       "present": present}, err
                    if not gid:
                        return False, {"created": created,
                                       "present": present}, (
                            f"the group '{full}' was created and cannot be "
                            "found again -- refusing to guess")
                    if full not in done:
                        created.append(full)
                        self._note(f"created the group '{full}'")
                done.add(full)
                parent = gid
        ids = {}
        for raw in paths:
            segs = group_segments(raw)
            gid, err = self._resolve_group(space, segs)
            if err:
                return False, {"created": created, "present": present}, err
            if not gid:
                return False, {"created": created, "present": present}, (
                    f"the group '{'/'.join(segs)}' was asked for and the "
                    f"{self.decl['space_word']} says it is not there")
            ids["/".join(segs)] = gid
        result = {"created": created, "present": present, "ids": ids,
                  "version": seen_version, "version_how": how, "space": space}
        return True, result, (f"{len(ids)} group path(s) exist in '{space}'; "
                              "OAAP created nobody to put in them")

    def add_team_owner(self, space, path, subject, accept_version=""):
        """RFC-0131 D9: put a team's first owner into its group, once.
        (ok, result, sentence); result['state'] is 'made' or 'present'.

        Order is the rule: version, the space, the person (one record by
        its id -- a subject the space does not know is refused, nobody is
        made), the group (it must exist: `ensure_groups` made it), what the
        person is in already, and only then the one write. Read back.
        """
        self._space_now = space
        bad = team_owner_refusal(self.kind, path, subject) or space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, f"there is no {self.decl['space_word']} '{space}' at {self.base}"
        known = self.subject_known(space, subject)
        if known is None:
            return False, {}, self._not_ours(space, "read a person")
        if not known:
            return False, {}, (f"the owner is not a person of the {self.decl['space_word']} "
                               f"'{space}' (no record for their subject); nobody was made")
        segs = group_segments(path)
        gid, err = self._resolve_group(space, segs)
        if err:
            return False, {}, err
        if not gid:
            return False, {}, f"the group '{path}' is not there; it is made with the team"
        have, err = self._read_list(path_of(self.kind, "user_groups", space=space,
                                            uuid=subject), "reading the person's groups")
        if err:
            return False, {}, err
        if any(isinstance(g, dict) and g.get("id") == gid for g in have):
            return True, {"state": "present", "group": path}, (
                f"the owner is already in '{path}'")
        status, _doc, err = self._call("PUT", path_of(self.kind, "user_group", space=space,
                                                      uuid=subject, alias=gid))
        if err:
            return False, {}, err
        if status == 403:
            return False, {}, self._not_ours(space, "add a person to a group")
        if status not in (200, 204):
            return False, {}, f"adding the owner to '{path}' answered {status}"
        have, err = self._read_list(path_of(self.kind, "user_groups", space=space,
                                            uuid=subject), "reading the person's groups")
        if err:
            return False, {}, err
        if not any(isinstance(g, dict) and g.get("id") == gid for g in have):
            return False, {}, (f"the owner was added to '{path}' and the "
                               f"{self.decl['space_word']} does not show it -- refusing to guess")
        self._note(f"put the team's owner into '{path}'")
        return True, {"state": "made", "group": path}, f"the owner is now in '{path}'"

    def admin_group(self, space, accept_version=""):
        """Prepare the administrator group. (ok, result, sentence).

        Order is the rule: version, the space, then the READ that can
        refuse, and only after it the first write. Adds, never removes,
        creates no person.
        """
        self._space_now = space
        bad = admin_group_refusal(self.kind)
        if bad:
            return False, {}, bad
        plan = admin_group_plan(self.kind, space)
        bad = plan_refusal(plan)
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        g = admin_group_of(self.kind)
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        seen = said or (accept_version or "").strip()
        self._note(f"{self.decl['product']} "
                   + version_words(how, seen, self.kind))
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, (
                f"there is no {self.decl['space_word']} '{space}' at "
                f"{self.base}; `oaap idp provision` makes it, and this step "
                "does not")
        # The client that owns the roles comes first: the refusal needs
        # its id.
        mgmt, _doc, err = self.find_client(space, g["roles_client"])
        if err:
            return False, {}, err
        if not mgmt:
            return False, {}, (f"the client '{g['roles_client']}' is not in "
                               f"the {self.decl['space_word']} '{space}' -- "
                               "this is not a space that was made the "
                               "ordinary way")
        risky, err = self.escalation_roles(space, mgmt)
        if err:
            return False, {}, err
        if risky:
            return False, {}, (
                "refused, nothing was written: the role(s) "
                + ", ".join(f"'{n}'" for n in risky)
                + f" in the {self.decl['space_word']} '{space}' lead to the "
                "management roles, and whoever may manage people may hand "
                "such a role to anyone -- including himself. Remove or "
                "empty them in the product first (RFC-0056 section 2.1)")
        gid, err = self._find_group(space, g["name"])
        if err:
            return False, {}, err
        if gid:
            self._note(f"the group '{g['name']}' was already there")
        else:
            status, _doc, err = self._call(
                "POST", self._path("groups", space=space),
                body={"name": g["name"]})
            if err:
                return False, {}, err
            if status == 403:
                return False, {}, self._not_ours(space, "create a group")
            if status not in (201, 204, 409):
                return False, {}, f"creating the group answered {status}"
            gid, err = self._find_group(space, g["name"])
            if err:
                return False, {}, err
            if not gid:
                return False, {}, ("the group was created and cannot be "
                                   "found again -- refusing to guess")
            self._note(f"created the group '{g['name']}'")
        roles, err = self._read_list(
            self._path("client_roles", space=space, client=mgmt),
            "reading the management roles")
        if err:
            return False, {}, err
        by_name = {r.get("name"): r for r in roles if isinstance(r, dict)}
        absent = [n for n in g["roles"] if n not in by_name]
        if absent:
            return False, {}, ("this product has no role "
                               + ", ".join(f"'{n}'" for n in absent)
                               + " -- this build was measured against "
                               + self.decl["pinned"])
        rpath = self._path("group_client_roles", space=space, uuid=gid,
                           client=mgmt)
        held, err = self._read_list(rpath, "reading the group's roles")
        if err:
            return False, {}, err
        have = {r.get("name") for r in held if isinstance(r, dict)}
        lack = [by_name[n] for n in g["roles"] if n not in have]
        if lack:
            status, _doc, err = self._call("POST", rpath, body=[
                {"id": r.get("id"), "name": r.get("name")} for r in lack])
            if err:
                return False, {}, err
            if status == 403:
                return False, {}, self._not_ours(space,
                                                 "give a group its roles")
            if status not in (200, 204):
                return False, {}, (f"giving the group its roles answered "
                                   f"{status}")
            self._note("gave the group: "
                       + ", ".join(r["name"] for r in lack))
        after, err = self._read_list(rpath, "reading the group back")
        if err:
            return False, {}, err
        names = sorted(r.get("name") for r in after if isinstance(r, dict))
        missing = [n for n in g["roles"] if n not in names]
        result = {
            "group": g["name"], "group_id": gid, "roles": names,
            "extra": [n for n in names if n not in g["roles"]],
            "version": seen, "version_how": how, "space": space,
        }
        if missing:
            return False, result, ("the group was asked for "
                                   + ", ".join(missing)
                                   + " and the " + self.decl["space_word"]
                                   + " says it does not hold it")
        return True, result, (f"the group '{g['name']}' in '{space}' holds "
                              "the four roles; OAAP creates nobody to put "
                              "in it")

    # -- the whole of it --------------------------------------------
    def provision(self, space, client_id, redirect_uris, title="",
                  accept_version=""):
        """Make a tenant's space and client. (ok, result, sentence).

        `result` carries what OAAP keeps: issuer, client id, secret and
        the version actually measured. Nothing is created before the
        version has been checked -- `plan_refusal` says that must be
        true of the plan, and this is the plan being followed.
        """
        plan = provision_plan(self.kind, space, client_id)
        bad = plan_refusal(plan)
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        ok, msg = self.login()
        if not ok:
            return False, {}, msg
        said, err = self.version()
        if err:
            return False, {}, err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return False, {}, bad
        seen = said or (accept_version or "").strip()
        self._note(f"{self.decl['product']} "
                   + version_words(how, seen, self.kind))
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if exists:
            self._note(f"the {self.decl['space_word']} '{space}' was already "
                       "there and is used as it is")
        else:
            ok, msg = self.create_space(space, title)
            if not ok:
                return False, {}, msg
        uuid, doc, err = self.find_client(space, client_id)
        if err:
            return False, {}, err
        if not uuid:
            ok, msg = self.create_client(space, client_id, redirect_uris,
                                         name=title)
            if not ok:
                return False, {}, msg
            uuid, doc, err = self.find_client(space, client_id)
            if err:
                return False, {}, err
            if not uuid:
                return False, {}, ("the client was created and cannot be "
                                   "found again -- refusing to guess")
        else:
            ok, msg = self.add_redirects(space, uuid, doc, redirect_uris)
            if not ok:
                return False, {}, msg
            ok, msg = self.add_group_mapper(space, uuid, doc)
            if not ok:
                return False, {}, msg
        secret, err = self.client_secret(space, uuid)
        if err:
            return False, {}, err
        return True, {
            "kind": self.decl["provider_kind"],
            "issuer": issuer_for(self.kind, self.base, space),
            "client_id": client_id,
            "client_secret": secret,
            "version": seen,
            "version_how": how,
            "space": space,
        }, f"'{space}' is ready at {self.base}"

    # -- the clients of an MCP gateway (RFC-0073 stage 3) -----------
    def _ready(self, accept_version=""):
        """(how, seen, error): logged in and the version checked."""
        ok, msg = self.login()
        if not ok:
            return "", "", msg
        said, err = self.version()
        if err:
            return "", "", err
        how, bad = version_check(self.kind, said, accept_version)
        if bad:
            return "", "", bad
        seen = said or (accept_version or "").strip()
        self._note(f"{self.decl['product']} "
                   + version_words(how, seen, self.kind))
        return how, seen, ""

    def _put_client(self, space, uuid, body, doing):
        status, _doc, err = self._call(
            "PUT", self._path("client", space=space, uuid=uuid), body=body)
        if err:
            return err
        if status == 403:
            return self._not_ours(space, doing)
        if status not in (200, 204):
            return f"{doing} answered {status}"
        return ""

    def _add_mapper(self, space, uuid, mapper, client_id):
        status, _doc, err = self._call(
            "POST", self._path("client_mappers", space=space, uuid=uuid),
            body=mapper)
        if err:
            return err
        if status == 403:
            return self._not_ours(space, "give a client a mapper")
        if status == 409:
            return (f"'{client_id}' already has a mapper named "
                    f"'{mapper['name']}' that does not put the audience "
                    "into the access token -- OAAP does not change somebody "
                    "else's mapper; fix or remove it in the product and run "
                    "this again")
        if status not in (201, 204):
            return f"adding the audience mapper to '{client_id}' answered {status}"
        self._note(f"added the audience mapper to '{client_id}'")
        return ""

    def mcp_clients(self, space, gateway, signin, platform,
                    redirect_uris=MCP_SIGNIN_REDIRECTS, title="",
                    accept_version=""):
        """Make (or complete) a gateway's two clients. (ok, result, sentence).

        Both found clients are judged BEFORE anything is written, so a
        wrong kind under the second name does not leave the first one
        made: nothing is half-made (K3.2).
        """
        bad = mcp_refusal(self.kind) or plan_refusal(
            mcp_clients_plan(self.kind, space, gateway, signin, platform))
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        if not (gateway and signin and platform):
            return False, {}, "a gateway, a sign-in client and the tenant's client are needed"
        gw_body, si_body, repair, aud = _MCP_BODIES[self.kind]
        how, seen, err = self._ready(accept_version)
        if err:
            return False, {}, err
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        word = self.decl["space_word"]
        if not exists:
            return False, {}, (f"there is no {word} '{space}' at {self.base} "
                               "-- this makes no space; the tenant's provider "
                               "comes first (`oaap idp provision`)")
        puuid, _pdoc, err = self.find_client(space, platform)
        if err:
            return False, {}, err
        if not puuid:
            return False, {}, (f"the tenant's own client '{platform}' is not in "
                               f"the {word} '{space}' -- every sign-in through "
                               "the tenant's place would fail, and the exchange "
                               "would have no target. `oaap idp provision "
                               "<connector> --tenant <label>` makes it again "
                               "(RFC-0073 §13, finding 1)")
        found = {}
        for cid, role, target in ((gateway, "gateway", platform),
                                  (signin, "signin", gateway)):
            uuid, doc, err = self.find_client(space, cid)
            if err:
                return False, {}, err
            fix = ("", None, [])
            if uuid:
                fix = repair(role, doc, target, list(redirect_uris))
                if fix[0]:
                    return False, {}, fix[0]
            found[role] = (uuid, doc, fix)
        made = {}
        for cid, role, target in ((gateway, "gateway", platform),
                                  (signin, "signin", gateway)):
            uuid, doc, (_bad, put, changes) = found[role]
            if not uuid:
                body = (gw_body(cid, platform, title) if role == "gateway"
                        else si_body(cid, gateway, list(redirect_uris), title))
                status, answer, err = self._call(
                    "POST", self._path("clients", space=space), body=body)
                if err:
                    return False, {}, err
                if status == 403:
                    return False, {}, self._not_ours(space, "create a client")
                if status not in (201, 204):
                    return False, {}, (
                        f"creating the client '{cid}' answered {status}"
                        + (f": {answer.get('errorMessage')}"
                           if isinstance(answer, dict)
                           and answer.get("errorMessage") else ""))
                self._note(f"created the client '{cid}'")
                uuid, doc, err = self.find_client(space, cid)
                if err:
                    return False, {}, err
                if not uuid:
                    return False, {}, (f"the client '{cid}' was created and "
                                       "cannot be found again -- refusing to "
                                       "guess")
            else:
                self._note(f"the client '{cid}' was already there")
                if put is not None:
                    err = self._put_client(space, uuid, put, "change a client")
                    if err:
                        return False, {}, err
                    self._note(f"'{cid}': " + "; ".join(changes))
                    doc = put
                if not has_audience_mapper(self.kind, doc, target):
                    err = self._add_mapper(space, uuid, aud(target), cid)
                    if err:
                        return False, {}, err
            made[role] = uuid
        secret, err = self.client_secret(space, made["gateway"])
        if err:
            return False, {}, err
        return True, {
            "issuer": issuer_for(self.kind, self.base, space),
            "audience": gateway, "signin": signin, "secret": secret,
            "platform_audience": platform, "space": space,
            "redirect_uris": list(redirect_uris),
            "version": seen, "version_how": how,
        }, f"the clients of '{gateway}' are ready in the {word} '{space}'"

    def mcp_clients_off(self, space, client_ids, accept_version=""):
        """Disable these clients, never delete them. (ok, sentence).

        A client that is not there is said and is not an error: the
        purpose -- nothing signs anybody in through it -- holds.
        """
        bad = mcp_refusal(self.kind) or plan_refusal(
            mcp_off_plan(self.kind, space, client_ids))
        if bad:
            return False, bad
        _how, _seen, err = self._ready(accept_version)
        if err:
            return False, err
        for cid in client_ids:
            uuid, doc, err = self.find_client(space, cid)
            if err:
                return False, err
            if not uuid:
                self._note(f"'{cid}' is not in the {self.decl['space_word']} "
                           f"'{space}' -- nothing to disable")
                continue
            if doc.get("enabled") is False:
                self._note(f"'{cid}' was already disabled")
                continue
            err = self._put_client(space, uuid, dict(doc, enabled=False),
                                   "disable a client")
            if err:
                return False, err
            self._note(f"disabled '{cid}' (not deleted)")
        return True, "disabled, none deleted"

    # -- RFC-0126: the invitation client (verb `invited_users`) ------
    def people_on(self, space, accept_version=""):
        """Prepare a tenant's space for invitations. (ok, result, sentence).

        In order, each only after the reads that can refuse: the version;
        the space; the management client and the roles that would let a
        user manager raise himself (refused, nothing written, like the
        administrator group); then the attribute `oaap_invited_by` in the
        user profile (administrators only -- Keycloak 26 drops an
        undeclared attribute, RFC-0126 §1.5 K2), the group `oaap-invited`,
        "forgot password" on (D11), the client and its service account's
        three roles. Adds, never removes, creates no person."""
        bad = verb_refusal(self.kind, "invited_users") or space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        how, seen, err = self._ready(accept_version)
        if err:
            return False, {}, err
        word = self.decl["space_word"]
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        if not exists:
            return False, {}, (f"there is no {word} '{space}' at {self.base} -- "
                               "invitations need the tenant's own space "
                               "(`oaap idp provision`, RFC-0126 D9)")
        g = admin_group_of(self.kind)
        mgmt, _doc, err = self.find_client(space, g["roles_client"])
        if err:
            return False, {}, err
        if not mgmt:
            return False, {}, (f"the client '{g['roles_client']}' is not in the {word} "
                               f"'{space}' -- not a space made the ordinary way")
        risky, err = self.escalation_roles(space, mgmt)
        if err:
            return False, {}, err
        if risky:
            return False, {}, (
                "refused, nothing was written: the role(s) "
                + ", ".join(f"'{n}'" for n in risky)
                + f" in the {word} '{space}' lead to the management roles, and "
                "whoever may manage users may hand such a role on (RFC-0056 §2.1)")
        roles, err = self._read_list(self._path("client_roles", space=space, client=mgmt),
                                     "reading the management roles")
        if err:
            return False, {}, err
        by_name = {r.get("name"): r for r in roles if isinstance(r, dict)}
        absent = [n for n in PEOPLE_ROLES if n not in by_name]
        if absent:
            return False, {}, ("this product has no role " + ", ".join(absent)
                               + " -- measured against " + self.decl["pinned"])
        # 1. the marker attribute, administrators only
        ppath = self._path("user_profile", space=space)
        st, prof, err = self._call("GET", ppath)
        if err:
            return False, {}, err
        if st != 200 or not isinstance(prof, dict):
            return False, {}, f"reading the user profile of '{space}' answered {st}"
        attrs = list(prof.get("attributes") or [])
        found = next((a for a in attrs if isinstance(a, dict)
                      and a.get("name") == PEOPLE_ATTRIBUTE), None)
        put = None
        if found is None:
            put = attrs + [people_attribute()]
            said = f"added the attribute '{PEOPLE_ATTRIBUTE}' (administrators only)"
        else:
            bad, fixed = people_attribute_fix(found)
            if bad:
                return False, {}, bad
            if fixed is not None:
                put = [fixed if a is found else a for a in attrs]
                said = f"corrected the attribute '{PEOPLE_ATTRIBUTE}' (administrators only, instance:<name>)"
        if put is not None:
            st, _d, err = self._call("PUT", ppath, body=dict(prof, attributes=put))
            if err:
                return False, {}, err
            if st not in (200, 204):
                return False, {}, f"writing the attribute '{PEOPLE_ATTRIBUTE}' answered {st}"
            self._note(said)
        # 2. the group
        gid, err = self._find_group(space, PEOPLE_GROUP)
        if err:
            return False, {}, err
        if not gid:
            st, _d, err = self._call("POST", self._path("groups", space=space),
                                     body={"name": PEOPLE_GROUP})
            if err:
                return False, {}, err
            if st not in (201, 204, 409):
                return False, {}, f"creating the group '{PEOPLE_GROUP}' answered {st}"
            self._note(f"created the group '{PEOPLE_GROUP}'")
        # 3. forgot password (D11)
        rpath = self._path("space", space=space)
        st, realm, err = self._call("GET", rpath)
        if err:
            return False, {}, err
        if st == 200 and isinstance(realm, dict) and not realm.get("resetPasswordAllowed"):
            st, _d, err = self._call("PUT", rpath, body={"realm": space,
                                                        "resetPasswordAllowed": True})
            if err:
                return False, {}, err
            if st not in (200, 204):
                return False, {}, f"turning on 'forgot password' answered {st}"
            self._note("turned on 'forgot password' (RFC-0126 D11)")
        # 4. the client
        uuid, doc, err = self.find_client(space, PEOPLE_CLIENT)
        if err:
            return False, {}, err
        if uuid:
            bad, put = people_client_fix(doc)
            if bad:
                return False, {}, bad
            if put is not None:
                err = self._put_client(space, uuid, put, "enable the invitation client")
                if err:
                    return False, {}, err
                self._note(f"enabled '{PEOPLE_CLIENT}' again")
        else:
            st, ans, err = self._call("POST", self._path("clients", space=space),
                                      body=_keycloak_people_client_body(PEOPLE_CLIENT))
            if err:
                return False, {}, err
            if st == 403:
                return False, {}, self._not_ours(space, "create a client")
            if st not in (201, 204):
                return False, {}, f"creating the client '{PEOPLE_CLIENT}' answered {st}"
            self._note(f"created the client '{PEOPLE_CLIENT}'")
            uuid, doc, err = self.find_client(space, PEOPLE_CLIENT)
            if err or not uuid:
                return False, {}, err or "the client was created and cannot be found again"
        # 5. its service account's roles, exactly these
        st, sa, err = self._call("GET", self._path("service_account_user", space=space, uuid=uuid))
        if err:
            return False, {}, err
        if st != 200 or not isinstance(sa, dict) or not sa.get("id"):
            return False, {}, f"reading the client's service account answered {st}"
        mpath = self._path("user_client_roles", space=space, uuid=sa["id"], client=mgmt)
        held, err = self._read_list(mpath, "reading the service account's roles")
        if err:
            return False, {}, err
        have = {r.get("name") for r in held if isinstance(r, dict)}
        lack = [by_name[n] for n in PEOPLE_ROLES if n not in have]
        if lack:
            st, _d, err = self._call("POST", mpath, body=[{"id": r.get("id"), "name": r.get("name")}
                                                          for r in lack])
            if err:
                return False, {}, err
            if st not in (200, 204):
                return False, {}, f"giving the service account its roles answered {st}"
            self._note("gave the service account: " + ", ".join(r["name"] for r in lack))
        after, err = self._read_list(mpath, "reading the roles back")
        if err:
            return False, {}, err
        names = sorted(r.get("name") for r in after if isinstance(r, dict))
        extra = [n for n in names if n not in PEOPLE_ROLES]
        if extra:
            return False, {}, ("the invitation client's service account holds more than "
                               "it should: " + ", ".join(extra) + " -- remove it in the product")
        secret, err = self.client_secret(space, uuid)
        if err:
            return False, {}, err
        return True, {"space": space, "client_id": PEOPLE_CLIENT, "secret": secret,
                      "issuer": issuer_for(self.kind, self.base, space),
                      "roles": names, "version": seen, "version_how": how}, \
            f"invitations are possible in the {word} '{space}'"

    def people_off(self, space, accept_version=""):
        """Disable the invitation client, never delete it. (ok, sentence).
        'Forgot password' stays as it is (D11): others may rely on it."""
        bad = verb_refusal(self.kind, "invited_users") or space_refusal(self.kind, space)
        if bad:
            return False, bad
        _how, _seen, err = self._ready(accept_version)
        if err:
            return False, err
        uuid, doc, err = self.find_client(space, PEOPLE_CLIENT)
        if err:
            return False, err
        if not uuid:
            return True, f"there is no '{PEOPLE_CLIENT}' in '{space}' -- nothing to disable"
        if doc.get("enabled") is False:
            return True, f"'{PEOPLE_CLIENT}' was already disabled"
        err = self._put_client(space, uuid, dict(doc, enabled=False), "disable a client")
        if err:
            return False, err
        self._note(f"disabled '{PEOPLE_CLIENT}' (not deleted)")
        return True, f"'{PEOPLE_CLIENT}' disabled in '{space}', not deleted"

    def app_client(self, space, client_id, redirect_uris, groups_claim=False,
                   title="", accept_version=""):
        """Make (or complete) an app's client. (ok, result, sentence).

        The found client is judged BEFORE anything is written. The
        tenant's own client is not looked at: the app's client does not
        depend on it, and a check that is not needed is a refusal
        nobody can explain."""
        bad = app_refusal(self.kind) or plan_refusal(
            app_client_plan(self.kind, space, client_id, groups_claim))
        if bad:
            return False, {}, bad
        bad = space_refusal(self.kind, space)
        if bad:
            return False, {}, bad
        if not client_id or not redirect_uris:
            return False, {}, "a client id and at least one redirect URI are needed"
        body_of, repair = _APP_BODIES[self.kind]
        how, seen, err = self._ready(accept_version)
        if err:
            return False, {}, err
        exists, err = self.find_space(space)
        if err:
            return False, {}, err
        word = self.decl["space_word"]
        if not exists:
            return False, {}, (f"there is no {word} '{space}' at {self.base} "
                               "-- this makes no space; the tenant's provider "
                               "comes first (`oaap idp provision`)")
        uuid, doc, err = self.find_client(space, client_id)
        if err:
            return False, {}, err
        if uuid:
            bad, put, changes = repair(doc, list(redirect_uris))
            if bad:
                return False, {}, bad
            self._note(f"the client '{client_id}' was already there")
            if put is not None:
                err = self._put_client(space, uuid, put, "change a client")
                if err:
                    return False, {}, err
                self._note(f"'{client_id}': " + "; ".join(changes))
                doc = put
            if groups_claim:
                ok, msg = self.add_group_mapper(space, uuid, doc)
                if not ok:
                    return False, {}, msg
        else:
            status, answer, err = self._call(
                "POST", self._path("clients", space=space),
                body=body_of(client_id, list(redirect_uris), groups_claim,
                             title))
            if err:
                return False, {}, err
            if status == 403:
                return False, {}, self._not_ours(space, "create a client")
            if status not in (201, 204):
                return False, {}, (
                    f"creating the client '{client_id}' answered {status}"
                    + (f": {answer.get('errorMessage')}"
                       if isinstance(answer, dict)
                       and answer.get("errorMessage") else ""))
            self._note(f"created the client '{client_id}'")
            uuid, doc, err = self.find_client(space, client_id)
            if err:
                return False, {}, err
            if not uuid:
                return False, {}, (f"the client '{client_id}' was created and "
                                   "cannot be found again -- refusing to guess")
        secret, err = self.client_secret(space, uuid)
        if err:
            return False, {}, err
        return True, {
            "issuer": issuer_for(self.kind, self.base, space),
            "client_id": client_id, "secret": secret, "space": space,
            "redirect_uris": sorted(set((doc or {}).get("redirectUris") or [])
                                    | set(redirect_uris)),
            "version": seen, "version_how": how,
        }, f"the client '{client_id}' is ready in the {word} '{space}'"

    def app_client_off(self, space, client_id, accept_version=""):
        """Disable an app's client, never delete it. (ok, sentence)."""
        bad = app_refusal(self.kind) or plan_refusal(
            app_off_plan(self.kind, space, client_id))
        if bad:
            return False, bad
        _how, _seen, err = self._ready(accept_version)
        if err:
            return False, err
        uuid, doc, err = self.find_client(space, client_id)
        if err:
            return False, err
        if not uuid:
            self._note(f"'{client_id}' is not in the {self.decl['space_word']} "
                       f"'{space}' -- nothing to disable")
            return True, "not there"
        if doc.get("enabled") is False:
            self._note(f"'{client_id}' was already disabled")
            return True, "already disabled"
        err = self._put_client(space, uuid, dict(doc, enabled=False),
                               "disable a client")
        if err:
            return False, err
        self._note(f"disabled '{client_id}' (not deleted)")
        return True, "disabled, not deleted"

    def client_states(self, space, client_ids):
        """{client id: 'enabled' | 'disabled' | 'absent'}, error.

        Read only, for `oaap tenant check`: no version gate, because
        nothing is written, and a check that refused to look at an
        unpinned server would say nothing where it matters most.
        """
        if not self.token:
            ok, msg = self.login()
            if not ok:
                return {}, msg
        out = {}
        for cid in client_ids:
            uuid, doc, err = self.find_client(space, cid)
            if err:
                return out, err
            out[cid] = ("absent" if not uuid else
                        "disabled" if doc.get("enabled") is False else
                        "enabled")
        return out, ""
