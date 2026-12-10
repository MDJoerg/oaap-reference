FROM python:3.12-slim
WORKDIR /app
# Build context is services/, not services/identity -- see
# docker-compose.yml. place.py is shared with the portal on purpose.
COPY identity/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY place.py .
COPY idp.py .
COPY assertion.py .
COPY act.py .
COPY gates.py .
COPY gate_openapi.py .
COPY app_apis.py .
COPY coupling.py .
# RFC-0142 stage 2: a phone paired to a person
COPY devices.py .
COPY mobile_actions.py .
# ... and its push (§5): the node's VAPID key, the message types of
# oaap.core.notifications (the same catalogue the host and portal read)
COPY webpush.py .
COPY notify.py .
COPY authorization.py .
COPY mqtt_acl.py .
COPY people_kc.py .
COPY identity/app.py .
EXPOSE 8000
# Threads, not only processes (0.1.506): identity reads a realm's
# .well-known through the public address, where the gateway asks identity
# itself (/throttle) before Keycloak answers. With two synchronous workers
# two concurrent login starts waited on a third that did not exist -- 8 s
# of nothing for every app of the node (oaapx01, 2026-12-10). A worker's
# other threads answer the gateway meanwhile. The code is ready for it:
# flock on a fresh descriptor per call, mkstemp, locks on shared caches.
# Threads alone only move the limit (a worker queues what it accepted),
# so the request path no longer waits on the back channel either: each
# worker warms every provider's description on a thread of its own and
# refreshes an expired one behind the request (app.py _discovery).
# test/test_identity_self_call.py runs exactly this line under gunicorn.
ENV OAAP_IDENTITY_WARM_DISCOVERY=1
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--threads", "8", "app:app"]
