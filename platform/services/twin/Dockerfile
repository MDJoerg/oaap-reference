FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Files are listed one by one, not 'COPY . .' -- a new module MUST be added
# here (the portal's own restart loop over a missing twin_view.py, CURRENT_
# STATE 132, is the reason this comment exists). relay.py is the same image
# run with a different command by the 'relay' service (oaap.data.twin 0.3).
# timeseries.py is the time-series driver (RFC-0086), ts_admin.py the
# host's door into it (enable, the minutely job, show). fleet.py is the
# hub's fleet service (RFC-0085 stage 2), run by the 'fleet' service.
# twin_read.py the reads of the door /twin/v1 (RFC-0120 stage 1),
# twin_values.py the value checks and periods (RFC-0120 stage 2),
# twin_tree.py the relation tree read in bulk (RFC-0123 D26),
# twin_share.py a partner's share, a client scoped to a subtree (RFC-0145),
# twin_app_share.py the shares an app lays (RFC-0145 §14.2),
# twin_erase.py erasure, really gone with a trace (RFC-0090 §6, D6),
# twin_share_in.py the partner's side: the incoming share and its replica,
# twin_sync.py the door's writes (types, upsert, batch, retire, webhooks) and
# hooks.py the webhook delivery, run by the 'hooks' service (RFC-0120 stage 3).
# twin_write.py holds the write rules the API and the fleet share,
# semantic.py the one setting for OAAP's own semantic IDs; fleet_model,
# fleet_twin and fleet_sink are the fleet's writer into the twin (RFC-0085
# amendment A2); fleet_affected the backward walk from a broken link
# (RFC-0087 §6), used by the fleet service and by the read in app.py.
# assets_model, assets_twin and assets_run are the tenant reader (RFC-0088):
# the host runs assets_run.py here every five minutes (docker exec), and
# app.py's /internal/twin/assets reads what it wrote.
# shortlinks_model.py and shortlinks_run.py are the campaign mirror (RFC-0144
# §11): the host runs shortlinks_run.py here after its daily pull.
# bus_model.py and bus_door.py are the event bus (oaap.events.bus 0.1,
# RFC-0127): the pure rules, shared with appctl, and the door /bus/v1;
# bus_push.py the push into the app, run by the 'bus' service (0.3).
# gate_events.py hands the gates' events to the bus (RFC-0135 stage 2b):
# the host runs it here when its outbox has something (docker exec).
# v1_mcp.py the MCP face of /twin/v1 and client_usage.py the clients' usage
# (RFC-0147 stage 1).
COPY app.py relay.py timeseries.py ts_admin.py fleet.py \
     twin_write.py twin_read.py twin_values.py twin_sync.py twin_inbound.py twin_status.py twin_tree.py twin_share.py twin_app_share.py twin_share_in.py twin_erase.py hooks.py semantic.py fleet_model.py fleet_twin.py fleet_sink.py \
     fleet_affected.py assets_model.py assets_twin.py assets_run.py mcp_door.py v1_mcp.py client_usage.py \
     shortlinks_model.py shortlinks_run.py \
     bus_model.py bus_door.py bus_push.py gate_events.py ./
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]
