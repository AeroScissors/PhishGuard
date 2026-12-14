#!/usr/bin/env bash
# Starts a throwaway PhishGuard API for the extension end-to-end tests.
# Needs a local PostgreSQL and Redis. Uses its own database (phishguard_e2e) and
# Redis db 14, which it wipes first. Never point this at real data.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
PY="${PYTHON:-python3}"
DB_URL="${E2E_DATABASE_URL:-postgresql+psycopg://phishguard:pgdev@localhost/phishguard_e2e}"
DATA_DIR="$(mktemp -d)"
export PHISHGUARD_ENV=development
export PHISHGUARD_DATABASE_URL="$DB_URL"
export PHISHGUARD_REDIS_URL="${E2E_REDIS_URL:-redis://localhost:6379/14}"
export PHISHGUARD_DATA_DIR="$DATA_DIR"
export PHISHGUARD_COOKIE_SECURE=false
export PHISHGUARD_FEED_SCHEDULER_ENABLED=false
# The shipped models are installed and registered at start-up but not turned on,
# so every test starts from the heuristic rules.
export PHISHGUARD_BUNDLED_MODELS_DIR="$repo/models"
export PHISHGUARD_ACTIVATE_BUNDLED_MODEL=false
: "${E2E_ADMIN_EMAIL:=e2e-admin@phishguard.test}"
: "${E2E_ADMIN_PASSWORD:?set E2E_ADMIN_PASSWORD to a throwaway password of 12+ characters}"
redis-cli -n 14 flushdb >/dev/null
cd "$repo/backend"
"$PY" - <<PY
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
url = make_url("$DB_URL")
eng = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
with eng.connect() as c:
    c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
    c.execute(text(f'CREATE DATABASE "{url.database}"'))
PY
"$PY" -m alembic upgrade head >/dev/null
printf '%s\n' "$E2E_ADMIN_PASSWORD" | "$PY" -m app.cli create-admin --email "$E2E_ADMIN_EMAIL" --name "E2E admin"
exec "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "${E2E_API_PORT:-8099}" --log-level warning
