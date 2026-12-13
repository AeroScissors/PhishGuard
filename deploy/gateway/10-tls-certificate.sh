#!/bin/sh
# nginx needs /etc/nginx/tls/tls.crt and tls.key. The one-shot `secrets` service
# creates a self-signed pair on first start unless you supplied your own
# (see docs/INSTALLATION.md, "Use your own certificate").
set -eu
if [ -s /etc/nginx/tls/tls.crt ] && [ -r /etc/nginx/tls/tls.key ]; then
  echo "phishguard: TLS certificate found"
  exit 0
fi
echo "phishguard: no readable TLS certificate in /etc/nginx/tls; run 'docker compose up secrets' or add tls.crt and tls.key" >&2
exit 1
