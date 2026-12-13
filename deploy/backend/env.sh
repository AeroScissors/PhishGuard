# Sourced by the entrypoint and the `phishguard` wrapper: exports settings built
# from the generated secrets without printing them.
SECRETS_DIR="${PHISHGUARD_SECRETS_DIR:-/run/phishguard-secrets}"

read_secret() { [ -r "$SECRETS_DIR/$1" ] && tr -d '\r\n' < "$SECRETS_DIR/$1"; }

if [ -z "${PHISHGUARD_SECRET_KEY:-}" ]; then
  PHISHGUARD_SECRET_KEY="$(read_secret secret_key || true)"
  export PHISHGUARD_SECRET_KEY
fi
if [ -z "${PHISHGUARD_DATABASE_URL:-}" ]; then
  DB_PW="$(read_secret db_password || true)"
  [ -n "$DB_PW" ] || { echo "No database password found in $SECRETS_DIR" >&2; exit 1; }
  export PHISHGUARD_DATABASE_URL="postgresql+psycopg://phishguard:${DB_PW}@${PHISHGUARD_DB_HOST:-db}:5432/phishguard"
fi
if [ -z "${PHISHGUARD_REDIS_URL:-}" ]; then
  REDIS_PW="$(read_secret redis_password || true)"
  export PHISHGUARD_REDIS_URL="redis://:${REDIS_PW}@${PHISHGUARD_REDIS_HOST:-redis}:6379/0"
fi
unset DB_PW REDIS_PW 2>/dev/null || true

