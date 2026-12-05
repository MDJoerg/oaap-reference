#!/usr/bin/env bash
# Bring an installed node in line with the code that is installed on it.
#
# WHY THIS IS A SEPARATE FILE. `oaap update` runs the update.sh that was
# on disk when the operator typed the command — the OLD one. Anything a
# new version adds after the copy step is therefore skipped by exactly
# the update that introduces it, and skipped forever after, because the
# next run exits early as "already up to date".
#
# Found on oaap-demo, 2026-08-09: it jumped 0.1.18 -> 0.1.26 in one go
# and got neither the store-source migration (RFC-0012 §4) nor the
# deploy-worker repair. Both had been written, tested and shipped. The
# node just never ran them, and nothing said so.
#
# So the steps live here and update.sh calls "$APP_DIR/migrate.sh" —
# a path that holds the NEW file by the time it is called. It is also
# called on the "already up to date" path, which is what heals a node
# that missed a step under the old scheme.
#
# EVERY STEP IN HERE MUST BE IDEMPOTENT AND QUIET WHEN THERE IS NOTHING
# TO DO. This runs on every `oaap update`, including the ones that
# change nothing.
set -euo pipefail

OAAP_DATA_DIR="${OAAP_DATA_DIR:-/var/lib/oaap}"
APP_DIR="$OAAP_DATA_DIR/app"

say() { printf '%s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { say "ERROR: migrate.sh requires root." >&2; exit 1; }

# --- the deploy worker's start rate limit (found on oaap-test, 0.1.22) ---
# The unit is written by the installer and was never touched again, so a
# node installed before that version keeps systemd's default limit: five
# starts in ten seconds. That is meant for services that crash-loop.
# This one is a queue drainer — every portal action starts it once, so a
# handful of clicks in a row looks exactly like a crash loop, systemd
# fails the watching path unit, and the node quietly stops processing
# ANY queued request until somebody resets it by hand.
UNIT=/etc/systemd/system/oaap-deployd.service
if [ -f "$UNIT" ] && ! grep -q '^StartLimitIntervalSec=' "$UNIT"; then
  say ""
  say "Repairing the deploy worker's start rate limit ..."
  if sed -i '/^Description=OAAP deploy worker/a StartLimitIntervalSec=0' "$UNIT"; then
    systemctl daemon-reload
    systemctl reset-failed oaap-deployd.service oaap-deployd.path >/dev/null 2>&1 || true
    systemctl start oaap-deployd.path >/dev/null 2>&1 || true
    say "  Done — queued requests are processed again after a burst of clicks."
  else
    say "  WARNING: could not update $UNIT."
  fi
fi

# --- key for identity's internal API (RFC-0015 addendum A4) ---
# Existing installations have no INTERNAL_API_KEY in their .env, and
# identity fails closed without one — so this step must run, and it must
# recreate the two services itself. `oaap update` calls migrate.sh AFTER
# `docker compose up -d`, so by the time we get here identity is already
# running with the new code and an empty key. Writing the value alone
# would change nothing until the next restart.
#
# The window this leaves is a few seconds of a portal that cannot manage
# users, on the node of an operator who is watching an update run. Login
# and app traffic are unaffected — they never touch /internal/*.
ENVF="$APP_DIR/.env"
if [ -f "$ENVF" ] && ! grep -q '^INTERNAL_API_KEY=' "$ENVF"; then
  say ""
  say "Securing identity's internal API (RFC-0015 A4) ..."
  umask 077
  printf 'INTERNAL_API_KEY=%s\n' \
    "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$ENVF"
  if docker compose --project-directory "$APP_DIR" --project-name oaap \
       up -d identity portal >/dev/null 2>&1; then
    say "  Done — /internal/* now requires the platform key."
  else
    say "  WARNING: the key was written but identity/portal could not be"
    say "  recreated. Run: docker compose --project-directory $APP_DIR \\"
    say "    --project-name oaap up -d identity portal"
  fi
fi

# --- superuser secret for the managed Postgres (oaap.data.store 0.1) ---
# install.sh generates STORE_SUPERUSER_PASSWORD on every fresh install,
# whether or not the node carries the 'store' profile -- but a node that
# reaches 0.1.86 by UPDATING, not installing, has no such line in its
# .env at all. Found on oaap-test, 2026-09-09: the very first
# 'add-profile store' recreated the store service with an EMPTY
# password, which the official Postgres image refuses outright
# ("Database is uninitialized and superuser password is not
# specified") -- a clean crash loop, not a silent one, but a crash
# loop all the same, and on the first node that ever tried this step.
# Generated here unconditionally, exactly like install.sh, so the
# secret exists before anyone runs 'add-profile store' for the first
# time on an updated node.
if [ -f "$ENVF" ] && ! grep -q '^STORE_SUPERUSER_PASSWORD=' "$ENVF"; then
  say ""
  say "Adding the managed-Postgres superuser secret (oaap.data.store 0.1) ..."
  umask 077
  printf 'STORE_SUPERUSER_PASSWORD=%s\n' \
    "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$ENVF"
  say "  Done."
fi

# --- the event relay's broker secret (oaap.data.twin 0.3, RFC-0032 step 2) ---
# The outbox relay logs in to the broker as the platform principal
# 'oaap.relay' with this node secret (Jörg, 2026-09-12); identity checks
# it, the relay presents it, both read it from this .env. Generated
# unconditionally, like the store secret above, so it is in place the day
# a node gains 'broker'.
#
# The update's own 'up -d' ran BEFORE this file, with the line still
# missing: identity (and a relay, if running) came up with an EMPTY key
# and refuse the relay -- fail closed, but a relay that never publishes.
# Recreate exactly those two. '--no-deps' is not decoration: without it
# 'up -d relay' would also recreate 'broker' from docker-compose.yml
# alone and drop the raw device port of a node that carries 'exposed'.
if [ -f "$ENVF" ] && ! grep -q '^BROKER_RELAY_KEY=' "$ENVF"; then
  say ""
  say "Adding the event relay's broker secret (oaap.data.twin 0.3) ..."
  umask 077
  printf 'BROKER_RELAY_KEY=%s\n' \
    "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$ENVF"
  docker compose --project-directory "$APP_DIR" --project-name oaap \
    up -d --no-deps identity >/dev/null 2>&1 \
    || say "  WARNING: identity could not be recreated — run 'docker compose --project-directory $APP_DIR --project-name oaap up -d identity'."
  if grep -q '"broker"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
    docker compose --project-directory "$APP_DIR" --project-name oaap \
      --profile broker up -d --no-deps relay >/dev/null 2>&1 \
      || say "  WARNING: the relay could not be recreated — see 'docker compose ps'."
  fi
  say "  Done."
fi

# --- the fleet's watching principal (RFC-0085 stage 2) ---
# 'oaap.watch' reads the broker's own counters ($SYS, which no key may read)
# and, on a hub, every node's branch for the fleet service. It never
# writes. Generated unconditionally like the relay's secret; identity is
# recreated so that it knows the new secret at once (the update's 'up -d'
# ran before this line existed), and 'fleet' where the node is a hub.
if [ -f "$ENVF" ] && ! grep -q '^BROKER_WATCH_KEY=' "$ENVF"; then
  say ""
  say "Adding the fleet watch's broker secret (RFC-0085 stage 2) ..."
  umask 077
  printf 'BROKER_WATCH_KEY=%s\n' \
    "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$ENVF"
  docker compose --project-directory "$APP_DIR" --project-name oaap \
    up -d --no-deps identity >/dev/null 2>&1 \
    || say "  WARNING: identity could not be recreated — run 'docker compose --project-directory $APP_DIR --project-name oaap up -d identity'."
  if grep -q '"fleet-hub"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
    docker compose --project-directory "$APP_DIR" --project-name oaap \
      --profile broker --profile store --profile fleet-hub up -d --no-deps fleet >/dev/null 2>&1 \
      || say "  WARNING: the fleet service could not be recreated — see 'docker compose ps'."
  fi
  say "  Done."
fi

# --- the hub's commanding principal (RFC-0089 stage 1) ---
# 'oaap.command' publishes signed commands into oaap-fleet/control/ and
# does nothing else. Held by identity (to check it) and read by the host
# ('oaap fleet command send'); no container sends with it.
if [ -f "$ENVF" ] && ! grep -q '^BROKER_COMMAND_KEY=' "$ENVF"; then
  say ""
  say "Adding the fleet commands' broker secret (RFC-0089) ..."
  umask 077
  printf 'BROKER_COMMAND_KEY=%s
'     "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' 
')" >> "$ENVF"
  docker compose --project-directory "$APP_DIR" --project-name oaap     up -d --no-deps identity >/dev/null 2>&1     || say "  WARNING: identity could not be recreated — run 'docker compose --project-directory $APP_DIR --project-name oaap up -d identity'."
  say "  Done."
fi

# --- the node rule of closed egress (RFC-0068 §3.2) ---
# Before the networks are looked at, because a closed instance without the
# rule counts as a fault there.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  cat > /etc/systemd/system/oaap-egress.service <<'EOF'
[Unit]
Description=OAAP closed egress: nothing from a closed instance reaches this node (RFC-0068)
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -w -C INPUT -i oaapc+ -j DROP 2>/dev/null || iptables -w -I INPUT 1 -i oaapc+ -j DROP'
ExecStart=/bin/sh -c '[ ! -e /proc/net/if_inet6 ] || ip6tables -w -C INPUT -i oaapc+ -j DROP 2>/dev/null || ip6tables -w -I INPUT 1 -i oaapc+ -j DROP'

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-egress.service >/dev/null 2>&1 \
    || say "  WARNING: the node rule of closed egress could not be set."
fi

# --- per-app networks + gateway links (RFC-0016) ---
# Two jobs, both idempotent: isolate any app still on the flat platform
# network onto its own (one-time for apps installed before 0.1.30), and
# reconnect the gateway to EVERY app network. The second is not a
# one-time migration -- it must run on every update, because the compose
# `up -d` a few steps earlier RECREATED the gateway, which drops its
# manual network links. Without this, all apps would 502 after an update.
say ""
say "Checking app network isolation (RFC-0016) ..."
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-networks \
  2>&1 | sed 's/^/  /' || say "  WARNING: app network migration could not complete — check 'oaap status'."

# --- fleet status route on external sites (RFC-0021) ---
# The external site config is generated at 'oaap external set' time and
# never touched again. A node that registered its name before 0.1.41
# would serve /fleet/status under the external name into the catch-all
# (login redirect) instead of the key-checked route. Regenerate once;
# quiet forever after.
EXTC="$APP_DIR/apps-caddy/external.caddy"
if [ -f "$EXTC" ] && ! grep -q 'handle /fleet/\*' "$EXTC"; then
  say ""
  say "Adding the fleet status route to the external gateway sites (RFC-0021) ..."
  # appctl.reload_gateway() rather than `docker restart` (0.1.109): a
  # restart cuts every open WebSocket/SSE connection on the node, and
  # stream_close_delay only covers a reload. Same fix as in update.sh,
  # and the same reason it was wrong here: this line predates 0.1.102.
  if OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 -c "import sys; sys.path.insert(0, '$APP_DIR'); import appctl; appctl.write_external_caddy(); appctl.reload_gateway()" >/dev/null; then
    say "  Done — /fleet/status answers under the external name too."
  else
    say "  WARNING: could not regenerate the external sites — run 'oaap external set <name>' once by hand."
  fi
fi

# --- shipped store sources (RFC-0012 §4) ---
# Sources used to be written once, at installation, and never touched
# again — so the day one of our lists moves, every node in the field
# strands, visibly only as an empty store. Reconcile carries a moved
# list along where the operator has not edited the URL, leaves it alone
# where they have, and says which. It also writes the id and trust class
# of entries that predate RFC-0012.
say ""
say "Checking store sources ..."
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" store reconcile \
  2>&1 | sed 's/^/  /' || say "  WARNING: store sources could not be checked."

# --- tenants (RFC-0022 stage 2, oaap.core.tenant 1.5) ---
# Give the node its default tenant and assign what already exists to it.
# Silent when there is nothing to do, which is every run after the first.
# It has to run BEFORE identity stamps its own users: identity reads the
# tenant store through a read-only mount and skips its migration while
# the file is not there yet.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-tenants \
  2>&1 | sed 's/^/  /' || say "  WARNING: the tenant migration did not complete."

# The tenant audit log (oaap.core.tenant 1.7) is written by two
# processes -- this host and the identity container -- so the directory
# has to exist before either is asked to append to it. Created here
# rather than in install.sh alone, because every node in the field
# reaches this file by updating, not by installing.
mkdir -p "$OAAP_DATA_DIR/data/audit"

# --- instance data under its tenant (RFC-0026) ---
# The one migration here that moves DATA. Written to be interruptible:
# one instance at a time, moved with a rename (a directory-entry change
# within one filesystem, never a copy), the registry saved after each,
# nothing deleted. Each moved instance is recreated immediately, because
# a bind mount follows the inode until something restarts the container
# and Docker re-resolves the old path into an empty directory.
# Silent after the first run, like every step in here.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-instance-dirs   2>&1 | sed 's/^/  /' || say "  WARNING: instance data could not be moved — check 'oaap app list'."

# --- the portal's view of the retained packages (oaap.apps.runtime 2.14) ---
# The packages moved into the tenant tree with RFC-0026, where the
# portal has no mount and must not get one. Since 0.1.76 the host lists
# them into apps/artifacts.json instead. Written here once, because a
# node that changes nothing after the update would otherwise keep an
# empty card until its next deployment -- which is exactly the state
# this fixes.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" artifact-index   2>&1 | sed 's/^/  /' || say "  WARNING: the package index could not be written."

# --- the portal's view of configuration values (portal 2.4) ---
# Same move, same reason: until 0.1.100 the configuration card read
# instance.env from the old path, showed every non-secret value empty, and
# a save wrote the empty fields back. The view is written here once so a
# node that changes nothing after the update gets a correct card at once
# -- until it exists, the card offers no save at all.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" config-index   2>&1 | sed 's/^/  /' || say "  WARNING: the configuration view could not be written."

# --- the portal's view of container state (RFC-0038 D1) ---
# Written once here for the same reason as the two views above: a node
# that changes nothing after the update would otherwise show "Zustand
# unbekannt" until the watch timer's first run.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" state-index   2>&1 | sed 's/^/  /' || say "  WARNING: the container state view could not be written."

# --- the schedule as systemd actually holds it (RFC-0029 D1) ---
# Since 0.1.78 backup-schedule.json is a VIEW derived from the timer,
# not a note the installer left behind. Written once here so a node that
# changes nothing after the update still shows the truth -- and so a
# schedule someone edited by hand on the machine appears in the portal.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" backup schedule --refresh   2>&1 | sed 's/^/  /' || say "  WARNING: the backup schedule could not be read."

# --- the tenant boundary in the generated gateway sites (0.2, spec 3.1) ---
# The boundary is enforced at the gateway: every authenticated route
# carries its instance's tenant. Sites generated before 0.2 do not, so
# they are rewritten once. Quiet and idempotent afterwards -- and it
# runs before anyone can create a second tenant, which is what keeps
# there from being a window in which the boundary is merely intended.
say ""
say "Checking the tenant boundary in the gateway sites ..."
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-tenant-routes \
  2>&1 | sed 's/^/  /' || say "  WARNING: the gateway sites could not be rewritten — run 'oaap status'."

# --- the tenant as a place (0.1.116, RFC-0042 T1/T2) ---
# `<label>.<node>` was the slot in the naming scheme that was described
# and never filled. The sites are GENERATED, so a node that changes
# nothing after the update would carry the address in its code and
# nowhere on its machine. Written once here; quiet afterwards, and
# silent on a node with no tenants and on one with no external name.
# Reloads the gateway, never restarts it — this cuts nothing.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-tenant-places \
  2>&1 | sed 's/^/  /' || say "  WARNING: the tenant addresses could not be written — run 'oaap status'."

# --- the face of a tenant (0.1.117, RFC-0042 T3) ---
# A tenant logo lives in the byte store (oaap.data.files) and is
# PROJECTED into a directory the gateway serves, so the login page can
# show it without a session. That projection is derived state: no
# archive carries it, so it has to be written after an update and after
# a restore, or a node would hold the bytes and still show a hole.
# Silent when there is nothing to write, which is every node without a
# tenant logo.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-place-assets \
  2>&1 | sed 's/^/  /' || say "  WARNING: the tenant logos could not be written - run 'oaap status'."

# --- a tenant's identity provider (0.1.120, RFC-0041) ---
# The OIDC client secret of a tenant's provider is NOT in tenants.json:
# that file is world-readable and travels in a tenant archive. It lives
# 0600 in a directory only the identity service mounts, and the mount
# needs the directory to exist before the container starts. Made here
# rather than left to Docker, which would create it root:root with the
# daemon's umask -- and 0.1.118 is what a missing mountpoint costs.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-idp-dir   2>&1 | sed 's/^/  /' || say "  WARNING: the provider-secret directory could not be prepared."

# --- the tunnel (oaap.net.connector 0.1, 0.1.129) ---
# The connector service's directories (the key one 0700), and the
# /connect/tunnel route on the external sites -- generated once and
# kept, so a route added to the generator needs this step to arrive.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-connect \
  2>&1 | sed 's/^/  /' || say "  WARNING: the tunnel route could not be prepared — run 'oaap status'."

# --- open streams survive gateway reloads (0.1.102) ---
# Every deployment reloads the gateway, and a reload used to cut every
# open WebSocket/SSE stream of every app on the node. The delay that
# prevents it is generated into the site files, so files written before
# 0.1.102 are rewritten once. Quiet and idempotent afterwards. Since
# 0.1.103 the same step carries the access-log filter (no query strings,
# no credential values) into the sites that write the permanent log.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-stream-close \
  2>&1 | sed 's/^/  /' || say "  WARNING: the gateway sites could not be rewritten — run 'oaap status'."

# --- the identity headers of RFC-0040 (0.1.108) ---
# Same class as the step above, and the reason it exists: 0.1.107 added
# three headers to the site GENERATOR, and the update rewrote the main
# Caddyfile but not the per-app site files — those are written once, at
# deployment. Measured on oaap-test: 13 of 13 app sites still named two
# headers. That is not only a missing feature. The anti-spoofing is
# copy_headers OVERWRITING what the client sent, so a header the site
# neither strips nor copies passes straight through to the app.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-identity-headers \
  2>&1 | sed 's/^/  /' || say "  WARNING: the identity headers could not be carried into the gateway sites — run 'oaap status'."

# --- /platform/* on every instance site (0.1.199, RFC-0061 §3.0) ---
# The third time for the same class: the generator now reserves
# /platform/* (the feedback script, and its attested route to the
# tenant's `vorgaenge` instance) on every instance site; the files on
# disk learn it here, once.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-platform-routes \
  2>&1 | sed 's/^/  /' || say "  WARNING: /platform/* could not be reserved on the gateway sites — run 'oaap status'."

# --- secret files refused at the gateway (0.1.263, RFC-0084) ---
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-guard   2>&1 | sed 's/^/  /' || say "  WARNING: the secret-file guard could not be written into the gateway sites — run 'oaap guard status'."

# --- base hardening at the gateway (0.1.400, RFC-0140 stage 1) ---
# compression and the refused methods; site files are written once, at
# deployment, so the files on disk learn it here.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-hardening 2>&1 | sed 's/^/  /' || say "  WARNING: compression could not be written into the gateway sites -- run 'oaap app hardening <instance>'."

# --- the door an instance reads (0.1.223, RFC-0069 stage 3) ---
# /platform/care.json on a listener that is never published, and the
# address in every instance.env; a running container learns it at its
# next restart.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-care-url \
  2>&1 | sed 's/^/  /' || say "  WARNING: the care door could not be opened — run 'sudo oaap node care'."

# --- notes about data that is in use again (0.1.110) ---
# `oaap app remove` without --purge leaves a note so that reinstalling
# under the same name finds the data again. The reinstall then does
# exactly that -- and the note stayed. `oaap app list` went on offering
# to delete storage that a RUNNING instance holds, and the deletion is
# addressed by the very instance id the reinstall recovered. Closed at
# the source in save_registry(); this carries it into the nodes that
# already hold such a note.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-retained \
  2>&1 | sed 's/^/  /' || say "  WARNING: the retained-data notes could not be checked — run 'oaap app list'."

# --- access-log lines from before the filter (0.1.104) ---
# The filter above covers every line written from now on. The lines
# written before keep full URIs -- query strings with share keys in
# them. Run through the same rules once per node (marker file in the
# log directory); nothing is deleted, time/host/address/status stay.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" scrub-access-log \
  2>&1 | sed 's/^/  /' || say "  WARNING: the old access-log lines could not be filtered."

# --- the rehearsal sweep timer (RFC-0030 D4) ---
# A rehearsal holds a COPY OF LIVE CUSTOMER DATA and disappears on a
# date. On a node updated rather than freshly installed there is no
# timer to make that happen, and an expiry nothing enforces is a
# promise, not a mechanism. Written here so every node in the fleet
# gets it -- idempotent: the units are rewritten from the same text
# and enabling an enabled timer changes nothing.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  if [ ! -f /etc/systemd/system/oaap-rehearsal-sweep.timer ]; then
    say ""
    say "Installing the rehearsal sweep (expired copies of production data) ..."
  fi
  cat > /etc/systemd/system/oaap-rehearsal-sweep.service <<EOF
[Unit]
Description=OAAP rehearsal sweep (removes expired rehearsal instances and their data)

[Service]
Type=oneshot
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py rehearsal sweep
EOF
  cat > /etc/systemd/system/oaap-rehearsal-sweep.timer <<'EOF'
[Unit]
Description=OAAP rehearsal sweep, daily

[Timer]
OnCalendar=*-*-* 04:20:00
# A node that was off at 04:20 still sweeps: an expired copy of
# production data must not survive because the machine slept.
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-rehearsal-sweep.timer >/dev/null 2>&1 \
    || say "  WARNING: the rehearsal sweep timer could not be enabled."
fi

# --- the node's assertion key (0.1.302, L18) ---
# identity signs a person's assertion with it; without it every chat round
# and every MCP call on a person's behalf is refused. Before 0.1.302 it was
# made only for delegation and principal propagation, so oaapx01 never had
# one. Now every node has it. Silent when it is there.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-assertion-key \
  2>&1 | sed 's/^/  /' || say "  WARNING: the assertion key could not be made -- persons cannot act through apps; run 'oaap status'."

# --- keys of instances that no longer exist (0.1.202, RFC-0062 D4) ---
# Before 0.1.202 removing an instance left its platform keys valid, and
# they answered for the next instance of the same name. Cleared once;
# silent when there is nothing.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" migrate-instance-keys \
  2>&1 | sed 's/^/  /' || say "  WARNING: orphaned instance keys could not be checked — run 'oaap app instance-keys orphans'."

# --- the instance key renewal timer (RFC-0062 D3) ---
# An instance key lives 365 days (RFC-0027 D3), and an app whose key
# expires is refused without a word. Renewed 30 days ahead at 04:30 --
# after the backup's stop, before the sweeps -- with one recreate of the
# instance's containers. Idempotent, like the units around it.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  cat > /etc/systemd/system/oaap-instance-keys.service <<EOF
[Unit]
Description=OAAP instance key renewal (RFC-0062: renews what expires within 30 days)

[Service]
Type=oneshot
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py instance-keys renew --quiet
EOF
  cat > /etc/systemd/system/oaap-instance-keys.timer <<'EOF'
[Unit]
Description=OAAP instance key renewal, daily

[Timer]
OnCalendar=*-*-* 04:30:00
# A node that was off at 04:30 still renews: 30 days ahead leaves room,
# but not for a machine that is never on at night.
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-instance-keys.timer >/dev/null 2>&1 \
    || say "  WARNING: the instance key renewal timer could not be enabled."
fi

# --- the cohort sweep timer (RFC-0046 5) ---
# The dates of a course (instances stopped after `ends`, participants
# deactivated and deleted on their dates). Without it a stored date is
# only data. Idempotent, like the units above.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  cat > /etc/systemd/system/oaap-cohort-sweep.service <<EOF
[Unit]
Description=OAAP cohort sweep (ends a course, deactivates and deletes participants on their dates)

[Service]
Type=oneshot
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py cohort sweep
EOF
  cat > /etc/systemd/system/oaap-cohort-sweep.timer <<'EOF'
[Unit]
Description=OAAP cohort sweep, daily

[Timer]
OnCalendar=*-*-* 04:40:00
# A node that was off at 04:40 still sweeps: a date is a promise to the
# participant (RFC-0046 5), not a hint.
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-cohort-sweep.timer >/dev/null 2>&1 \
    || say "  WARNING: the cohort sweep timer could not be enabled."
fi

# --- the tenant domain check (RFC-0115 stage 2) ---
# A domain entered before its DNS points here waits as `pending`; once a day
# it is checked again and served as soon as it fits. Idempotent.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  cat > /etc/systemd/system/oaap-domain-check.service <<EOF
[Unit]
Description=OAAP tenant domains (RFC-0115: activates a pending domain once DNS points here)

[Service]
Type=oneshot
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py tenant domains
EOF
  cat > /etc/systemd/system/oaap-domain-check.timer <<'EOF'
[Unit]
Description=OAAP tenant domains, daily

[Timer]
OnCalendar=*-*-* 04:50:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-domain-check.timer >/dev/null 2>&1 \
    || say "  WARNING: the tenant domain check timer could not be enabled."
fi

# --- disks and archives (RFC-0063) ---
# The boot unit that opens adopted disks, and the template unit an archive
# source runs in. A node that was updated rather than installed has
# neither. Enabled, not started: with nothing adopted it has nothing to do.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  cat > /etc/systemd/system/oaap-disks.service <<EOF
[Unit]
Description=OAAP disks: open adopted disks, start archives, mount grants (RFC-0063)
After=local-fs.target docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py disk open --all

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/oaap-archive@.service <<EOF
[Unit]
Description=OAAP archive %i as a read-only folder (RFC-0063)

[Service]
Type=simple
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py disk archive-run %i
KillMode=mixed
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable oaap-disks.service >/dev/null 2>&1 \
    || say "  WARNING: the disks unit could not be enabled."
fi

# --- the instance watch timer (RFC-0038 D1/D2, RFC-0044 stage 1) ---
# Three one-shot jobs a minute: the container facts the instance page
# shows, the expiry of diagnosis windows, and (since oaap.net.remote-
# access 0.1) the expiry of remote-access records. A node that was
# UPDATED rather than freshly installed may have none of them, and
# without the sweep a window/record would expire on the page while the
# gateway kept collecting (diagnose) or the record kept looking open
# (access) -- the one failure these features must not have, because
# the time limit IS the promise. Idempotent: the units are rewritten
# from the same text, and enabling an enabled timer changes nothing.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  PYTHON3="$(command -v python3 || echo /usr/bin/python3)"
  if [ ! -f /etc/systemd/system/oaap-instance-watch.timer ]; then
    say ""
    say "Installing the instance watch (container state, diagnosis windows) ..."
  fi
  cat > /etc/systemd/system/oaap-instance-watch.service <<EOF
[Unit]
Description=OAAP instance watch (container state for the portal, expiry of diagnosis windows and remote-access records)

[Service]
Type=oneshot
Environment=OAAP_DATA_DIR=$OAAP_DATA_DIR
ExecStart=$PYTHON3 $APP_DIR/appctl.py state-index
ExecStart=$PYTHON3 $APP_DIR/appctl.py diagnose sweep
ExecStart=$PYTHON3 $APP_DIR/appctl.py access sweep
# The leading '-' lets this fail without stopping the jobs above: a chart
# losing a minute must never cost the portal its container-state view.
ExecStart=-$PYTHON3 $APP_DIR/appctl.py metrics sample
# Time series (RFC-0086): partitions ahead, roll-up, expiry -- for every
# tenant with a ts_ schema; nothing at all where none has one.
ExecStart=-$PYTHON3 $APP_DIR/appctl.py data timeseries job
# The broker's certificate and its plain-port address (RFC-0054): a
# comparison and nothing else on a node without the 'broker' profile.
ExecStart=-$PYTHON3 $APP_DIR/appctl.py broker sync
# Closed egress (RFC-0068): a closed instance not closed in fact is stopped.
ExecStart=-$PYTHON3 $APP_DIR/appctl.py egress-sweep
# Host care (oaap.core.updates 2.6): kernel, auto-updates, gateway
# listeners -- re-measured when the last measurement is older than ten
# minutes.
ExecStart=-$PYTHON3 $APP_DIR/appctl.py node care sample
EOF
  cat > /etc/systemd/system/oaap-instance-watch.timer <<'EOF'
[Unit]
Description=OAAP instance watch, every minute

[Timer]
OnCalendar=minutely
AccuracySec=15s
# Nothing to catch up on: both jobs answer "what is true NOW".
Persistent=false

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now oaap-instance-watch.timer >/dev/null 2>&1     || say "  WARNING: the instance watch timer could not be enabled."
fi

# --- managed Postgres for a profiled node (RFC-0031 Schritt 1, oaap.data.store 0.1) ---
# 'oaap node add-profile store' already starts the service immediately
# (appctl.py cmd_node) -- this is the idempotent safety net for what
# that command cannot cover by itself: a node that gained the profile
# while appctl or docker was unavailable, a Compose recreate on update
# that does not pass --profile (services without one are simply left
# alone, per Compose's own semantics, so this step supplies it), or a
# future migration bug. Quiet when the profile is absent or the
# service already answers.
#
# Checked with `pg_isready`, NOT `docker inspect .State.Running` — found
# on oaap-test, 2026-09-09: a container stuck in a restart loop flickers
# between Running=true (the instant the process starts) and
# Running=false (waiting to retry), so a Running-based check can catch
# it in the wrong instant and skip the very repair it exists for.
# `pg_isready` asks the one question that actually matters here.
if [ -f "$OAAP_DATA_DIR/apps/node.json" ] \
   && grep -q '"store"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
  if ! docker exec oaap-store-1 pg_isready -U postgres >/dev/null 2>&1; then
    say ""
    say "Ensuring the managed Postgres (profile 'store') is up ..."
    if docker compose --project-directory "$APP_DIR" --project-name oaap \
         --profile store up -d store >/dev/null 2>&1; then
      say "  Done."
    else
      say "  WARNING: 'store' service could not be started — check 'docker compose ps'."
    fi
  fi
  # oaap.data.store 0.2 (RFC-0057 stage 0): the store is closed for a
  # client it does not trust -- the shared database belongs to the
  # platform's roles, the superuser has no network login. Every node that
  # carried a store before this version has it open, and so has a store
  # that was recreated on an empty data directory; neither can reach
  # `store_close` by itself. Quiet when nothing had to be done; loud when
  # a door is still open afterwards.
  if docker exec oaap-store-1 pg_isready -U postgres >/dev/null 2>&1; then
    OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" \
      data store close --quiet 2>&1 | sed 's/^/  /' \
      || say "  WARNING: the managed Postgres could not be closed — run 'sudo oaap data store close'."
  fi
fi

# --- the digital twin service for a profiled node (RFC-0031 Schritt 3, oaap.data.twin 0.1) ---
# 'twin' is a new service in this version's compose file. A node that
# already carries 'store' AND already has Postgres running skips the
# check above entirely (pg_isready succeeds) -- without a check of its
# own, 'twin' would never be created on such a node's update. Checked
# by container presence, not a health endpoint: unlike Postgres, 'twin'
# has no data of its own to be healthy or not about; it either runs or
# it does not.
if [ -f "$OAAP_DATA_DIR/apps/node.json" ] \
   && grep -q '"store"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
  if [ -z "$(docker ps -q -f name=^oaap-twin-1$ -f status=running)" ]; then
    say ""
    say "Ensuring the digital twin service (oaap.data.twin 0.1) is up ..."
    if docker compose --project-directory "$APP_DIR" --project-name oaap \
         --profile store up -d twin >/dev/null 2>&1; then
      say "  Done."
    else
      say "  WARNING: 'twin' service could not be started — check 'docker compose ps'."
    fi
  fi
  # Every EXISTING tenant's twin_<id> schema gets whatever table or
  # grant this version's _twin_ensure_schema now adds (0.2's 'aliases'
  # table and its GRANT INSERT, Schritt 5) -- an already-provisioned
  # tenant otherwise has no way to reach that function again short of
  # an app redeploy that bumps its version. Found missing on oaap-test
  # while live-verifying Schritt 5, 2026-09-10; harmless to run on a
  # node with no twin schema yet, and silent when every schema already
  # carries this build's revision stamp.
  if docker exec oaap-store-1 pg_isready -U postgres >/dev/null 2>&1; then
    # --quiet (0.1.104): the header and the count only when a schema
    # was actually behind this build -- it used to report "Migrated 1"
    # on every single update.
    OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" \
      data store migrate-twin --quiet 2>&1 | sed 's/^/  /' \
      || say "  WARNING: twin schemas could not be migrated."
  fi
fi

# --- the MQTT broker for a profiled node (RFC-0032 D2, oaap.events.broker 0.1) ---
# Same safety net as 'store'/'twin' above, and for the same reasons:
# 'oaap node add-profile broker' already starts it immediately
# (appctl.py cmd_node) -- this covers a Compose recreate that skips a
# profiled service on update, or a profile gained while docker was
# unavailable. Checked by container presence, like 'twin' -- the broker
# has no data of its own to be healthy or not about.
#
# Must pass the SAME file set as appctl.py's _broker_compose_files(),
# or a node holding both 'broker' and 'exposed' would silently lose the
# raw device port on every update -- Compose recreates the container
# from whatever '-f' files this call names, nothing more.
if [ -f "$OAAP_DATA_DIR/apps/node.json" ] \
   && grep -q '"broker"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
  BROKER_FILES=(-f "$APP_DIR/docker-compose.yml")
  if grep -q '"exposed"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
    BROKER_FILES+=(-f "$APP_DIR/docker-compose.broker-exposed.yml")
  fi
  if grep -q '"broker-plain"' "$OAAP_DATA_DIR/apps/node.json" 2>/dev/null; then
    BROKER_FILES+=(-f "$APP_DIR/docker-compose.broker-plain.yml")
  fi
  if [ -z "$(docker ps -q -f name=^oaap-broker-1$ -f status=running)" ]; then
    say ""
    say "Ensuring the MQTT broker (profile 'broker') is up ..."
    if docker compose --project-directory "$APP_DIR" --project-name oaap \
         "${BROKER_FILES[@]}" --profile broker up -d broker >/dev/null 2>&1; then
      say "  Done."
    else
      say "  WARNING: 'broker' service could not be started — check 'docker compose ps'."
    fi
  elif [ "${#BROKER_FILES[@]}" -gt 2 ]; then
    # Running, but maybe WITHOUT its raw port: an update.sh older than
    # 0.1.98 recreated the broker from docker-compose.yml alone (that
    # update.sh is the one running this very update -- see this file's
    # header). With the same file set this is a no-op when the port is
    # already published, and puts it back when it is not.
    docker compose --project-directory "$APP_DIR" --project-name oaap \
      "${BROKER_FILES[@]}" --profile broker up -d --no-deps broker >/dev/null 2>&1 \
      || say "  WARNING: could not re-apply the broker's raw device port — check 'docker ps'."
  fi
  # The broker writes its configuration from the template at container
  # start; a changed template alone recreates nothing. A running broker
  # whose configuration lacks a line the template now has (0.1.272:
  # persistent_client_expiration) is restarted once -- persistence keeps
  # its sessions and retained values, bridges reconnect by themselves.
  # Only a configuration already written counts: a broker just recreated
  # may still wait for identity and write it from the new template.
  if [ -n "$(docker ps -q -f name=^oaap-broker-1$ -f status=running)" ] \
     && docker exec oaap-broker-1 grep -q '^auth_plugin' /tmp/mosquitto.conf 2>/dev/null \
     && { ! docker exec oaap-broker-1 grep -q '^persistent_client_expiration' /tmp/mosquitto.conf 2>/dev/null \
          || ! docker exec oaap-broker-1 grep -q '^auth_opt_cache true' /tmp/mosquitto.conf 2>/dev/null; }; then
    # 0.1.377 (RFC-0085 A4): auth_opt_cache -- identity's answers kept 60 s
    say ""
    say "Restarting the MQTT broker for its new configuration (sessions expire after 7 days; identity's answers cached 60 s) ..."
    docker restart oaap-broker-1 >/dev/null 2>&1 && say "  Done." \
      || say "  WARNING: could not restart the broker — check 'docker ps'."
  fi
  # The outbox relay rides on the same profile (oaap.data.twin 0.3). Same
  # safety net as the broker's, '--no-deps' so it never touches 'broker'.
  if [ -z "$(docker ps -q -f name=^oaap-relay-1$ -f status=running)" ]; then
    say ""
    say "Ensuring the event relay (profile 'broker') is up ..."
    if docker compose --project-directory "$APP_DIR" --project-name oaap \
         --profile broker up -d --no-deps relay >/dev/null 2>&1; then
      say "  Done."
    else
      say "  WARNING: 'relay' service could not be started — check 'docker compose ps'."
    fi
  fi
fi

# --- what a rehearsal would cost, where the portal can read it (2.15.3) ---
# The portal has no view of the tenant tree, so the sizes and the list of
# archives are written beside the registry. Written once here so a node
# that changes nothing after the update can still draw the form -- same
# reason as apps/artifacts.json above.
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" rehearsal-index   2>&1 | sed 's/^/  /' || say "  WARNING: the rehearsal view could not be written."

# --- the host's care state (oaap.core.updates 2.6) ---
# Measured once here so the file exists the moment a node can show it --
# `oaap status`, the portal band and /fleet/status all read it, none
# measures. The minute job keeps it fresh from here on. Nothing is
# switched on behind the operator's back: a node without automatic
# updates is TOLD so in the status, not changed (2.6.3).
OAAP_DATA_DIR="$OAAP_DATA_DIR" python3 "$APP_DIR/appctl.py" node care measure 2>&1 | sed 's/^/  /' \
  || say "  WARNING: the care state could not be measured — run 'sudo oaap node care'."

# --- journald capped at 2 GB (RFC-0128 D4) ---
# Container logs are capped per container (CONTAINER_LOG_OPTS); the host's
# journal was not: 1.3 GB on oaap-demo (2026-11-24) and growing. 2 GB, not
# the recommended 1 GB -- Jörg's word: more history for finding faults. A
# drop-in of our own, so an operator's journald.conf stays theirs; written
# only when it differs, so an update that changes nothing restarts nothing.
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd ]; then
  JD_FILE=/etc/systemd/journald.conf.d/oaap.conf
  JD_WANT="# Written by OAAP (RFC-0128 D4): the journal keeps at most 2 GB.
[Journal]
SystemMaxUse=2G"
  if [ "$(cat "$JD_FILE" 2>/dev/null)" != "$JD_WANT" ]; then
    mkdir -p /etc/systemd/journald.conf.d
    printf '%s\n' "$JD_WANT" > "$JD_FILE"
    if systemctl restart systemd-journald >/dev/null 2>&1; then
      journalctl --vacuum-size=2G >/dev/null 2>&1 || true
      say ""
      say "The host's journal is capped at 2 GB (RFC-0128)."
    else
      say "  WARNING: journald could not be restarted -- the cap applies after the next reboot."
    fi
  fi
fi
