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
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]
