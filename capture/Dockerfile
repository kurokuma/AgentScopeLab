FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY infra/constraints.txt .
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pydantic -c constraints.txt \
    && mkdir /var/lib/lab-capture /var/lib/lab-packet-index \
    && chown 0:10001 /var/lib/lab-capture && chmod 2750 /var/lib/lab-capture \
    && chown 10001:10001 /var/lib/lab-packet-index \
    && touch /var/lib/lab-capture/.volume /var/lib/lab-packet-index/.volume
COPY capture /app/capture
USER 10001:10001
CMD ["python", "-m", "capture.indexer"]
