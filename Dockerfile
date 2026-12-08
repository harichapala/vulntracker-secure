FROM python:3.11.15-slim-trixie@sha256:90744cff8f32887f075c47d747a173ff333e9e98801667af93c357fa9f5e28ff

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    DATABASE_URL=sqlite:////data/vulntracker.db \
    JWT_SECRET_FILE=/run/secrets/jwt-secret

WORKDIR /app

COPY requirements-prod.txt /tmp/requirements-prod.txt
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements-prod.txt \
    && rm /tmp/requirements-prod.txt \
    && python -m pip uninstall -y pip setuptools wheel \
    && mkdir -p /data \
    && groupadd --system --gid 10001 vulntracker \
    && useradd --system --uid 10001 --gid vulntracker --home-dir /app vulntracker

COPY --chown=10001:10001 app/ /app/
RUN chown 10001:10001 /data

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
