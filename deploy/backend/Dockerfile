# PhishGuard backend: FastAPI API, CLI and migrations. CPU only.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

# The backend runs as uid 10001. It shares gid 999 with the postgres and redis
# images so it can read the generated database and cache passwords (mode 0440).
RUN groupadd --gid 999 pgsecrets \
 && useradd --uid 10001 --gid 999 --no-create-home --home-dir /app --shell /usr/sbin/nologin phishguard

WORKDIR /app
COPY detection /app/detection
COPY threat_intelligence /app/threat_intelligence
COPY backend /app/backend
# scikit-learn and skops are installed so a trained model can be activated later
# without rebuilding; nothing is trained in this image.
# cryptography is used only by the first-start step that creates a self-signed
# TLS certificate when none is supplied.
RUN pip install "/app/detection[ml]" /app/threat_intelligence /app/backend "cryptography>=43" \
 && rm -rf /root/.cache

COPY deploy/backend/entrypoint.sh /usr/local/bin/phishguard-entrypoint
COPY deploy/backend/init-secrets.py /usr/local/bin/phishguard-init-secrets
COPY deploy/backend/env.sh /usr/local/lib/phishguard/env.sh
# `phishguard` (the operator CLI) is wrapped so `docker compose exec backend phishguard ...`
# picks up the generated secrets.
RUN mv /usr/local/bin/phishguard /usr/local/bin/phishguard-cli \
 && printf '#!/bin/sh\nset -eu\n. /usr/local/lib/phishguard/env.sh\nexec phishguard-cli "$@"\n' > /usr/local/bin/phishguard \
 && chmod 0755 /usr/local/bin/phishguard /usr/local/bin/phishguard-entrypoint /usr/local/bin/phishguard-init-secrets \
 && mkdir -p /data && chown 10001:999 /data

WORKDIR /app/backend
USER 10001:999
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/ready', timeout=4).status == 200 else 1)"
ENTRYPOINT ["phishguard-entrypoint"]
CMD ["serve"]
