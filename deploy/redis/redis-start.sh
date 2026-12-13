#!/bin/sh
# Starts Redis with the generated password, or checks it is answering.
# Redis is a cache only: nothing is persisted to disk.
set -eu
pw_file=/run/phishguard-secrets/redis_password

if [ "${1:-}" = "healthcheck" ]; then
  REDISCLI_AUTH="$(cat "$pw_file")" redis-cli --no-auth-warning ping | grep -q PONG
  exit $?
fi

umask 077
printf 'requirepass "%s"\n' "$(cat "$pw_file")" > /tmp/redis.conf
exec redis-server /tmp/redis.conf --appendonly no --save '' \
  --maxmemory 256mb --maxmemory-policy allkeys-lru
