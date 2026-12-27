FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY target/requirements.txt infra/constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt && mkdir /data && chown 10002:10002 /data
COPY target /app/target
COPY lab_policy.py lab_signals.py /app/
USER 10002:10002
CMD ["uvicorn", "target.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--no-access-log"]
