#!/bin/sh
# Loads generated secrets, applies migrations, then starts the API.
set -eu
. /usr/local/lib/phishguard/env.sh

mkdir -p "${PHISHGUARD_DATA_DIR:-/data}/models" "${PHISHGUARD_DATA_DIR:-/data}/exports"

case "${1:-serve}" in
  serve)
    echo "Applying database migrations"
    alembic upgrade head
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-server-header \
      --proxy-headers --forwarded-allow-ips '*' --workers 1
    ;;
  *)
    # Operator commands, e.g. `docker compose run --rm backend phishguard sync-feeds`
    exec "$@"
    ;;
esac
