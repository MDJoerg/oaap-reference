FROM python:3.12-slim
WORKDIR /app
# Build context is services/, not services/portal -- see
# docker-compose.yml. place.py is shared with identity on purpose, and
# every local import of app.py must appear below or the container dies
# in a restart loop with ModuleNotFoundError (CURRENT_STATE 132).
COPY portal/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY place.py .
COPY idp.py .
COPY user_filter.py .
COPY metrics.py .
COPY traffic.py .
COPY gate_stats.py .
# RFC-0147: a gate's OpenAPI from its field list, shared with identity
COPY gates.py .
COPY gate_openapi.py .
COPY app_apis.py .
COPY coupling.py .
COPY qr.py .
COPY instance_metrics.py .
COPY site_stats.py .
# RFC-0141: the site check's store and rows, written by the host
COPY site_check.py .
# RFC-0143: who may do what to an instance -- the rule, shared with the host
COPY bindings.py .
COPY teams.py .
COPY mobile_actions.py .
# oaap.core.updates 2.6: the host's care state, read from the file the
# node writes; the module renders the same facts the CLI renders.
COPY host_care.py .
# RFC-0079: generated values, shared with the host's build step
COPY gen_values.py .
# RFC-0080: the catalogue of message types, shared with the host
COPY notify.py .
COPY connect_fresh.py .
# RFC-0083: the weekly report's renderer (the page Berichte)
COPY report.py .
COPY situation.py .
COPY fleet_pair.py .
# RFC-0122: guest stacks -- the mark and the access rule, shared with the host
COPY stacks.py .
COPY portal/app.py portal/store_view.py portal/instance_view.py portal/fleet_view.py portal/fleet_links.py portal/deploy_state.py portal/twin_view.py portal/relay_view.py portal/diagnose_view.py portal/management_api.py portal/cohort_view.py portal/metrics_view.py portal/build_view.py portal/recipe_view.py portal/disk_view.py portal/nav_view.py portal/tenant_health_view.py portal/restart_view.py portal/config_file.py portal/gates_view.py portal/mobile_view.py portal/lage_door.py portal/interfaces_view.py ./
EXPOSE 8000
# --timeout above the deploy hook's synchronous wait (120s), so a
# worker waiting for a build result is not killed mid-request
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "4", "--timeout", "150", "app:app"]
