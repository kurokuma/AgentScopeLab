FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY backend/requirements.txt infra/constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt
RUN mkdir /var/lib/lab-capture-control && chown 10001:10001 /var/lib/lab-capture-control \
    && touch /var/lib/lab-capture-control/.volume
RUN mkdir /var/lib/lab-defense && chown 10001:10001 /var/lib/lab-defense \
    && chmod 2770 /var/lib/lab-defense && touch /var/lib/lab-defense/.volume
RUN mkdir /var/lib/lab-packet-imports && chown 10001:10001 /var/lib/lab-packet-imports \
    && touch /var/lib/lab-packet-imports/.volume
COPY backend /app/backend
COPY lab_policy.py lab_signals.py /app/
COPY capture /app/capture
COPY schemas /app/schemas
USER 10001:10001
CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--no-access-log", "--ws-max-size", "32768"]
