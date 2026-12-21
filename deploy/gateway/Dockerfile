# Builds the admin console and serves it with nginx, which also proxies /api to
# the backend and terminates TLS.
FROM node:22-bookworm-slim AS console
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
# Certificate authorities placed in deploy/certs (networks that inspect HTTPS)
# are trusted for this download only; see deploy/certs/README.md.
RUN --mount=type=bind,source=deploy/certs,target=/tmp/build-ca \
    set -eu; \
    extra=$(find /tmp/build-ca -maxdepth 1 -type f \( -name '*.crt' -o -name '*.pem' \)); \
    if [ -n "$extra" ]; then \
      echo "Trusting extra certificate authorities from deploy/certs for this download"; \
      cat $extra > /tmp/build-ca-bundle.pem; \
      export NODE_EXTRA_CA_CERTS=/tmp/build-ca-bundle.pem; \
    fi; \
    npm ci --no-audit --no-fund; \
    rm -f /tmp/build-ca-bundle.pem
COPY frontend/ ./
RUN npm run build

# Packages the browser extension so the console can offer it as a download.
FROM node:22-bookworm-slim AS extension
WORKDIR /src/extension
COPY extension/package.json extension/package-lock.json extension/.npmrc* ./
RUN --mount=type=bind,source=deploy/certs,target=/tmp/build-ca \
    set -eu; \
    extra=$(find /tmp/build-ca -maxdepth 1 -type f \( -name '*.crt' -o -name '*.pem' \)); \
    if [ -n "$extra" ]; then \
      echo "Trusting extra certificate authorities from deploy/certs for this download"; \
      cat $extra > /tmp/build-ca-bundle.pem; \
      export NODE_EXTRA_CA_CERTS=/tmp/build-ca-bundle.pem; \
    fi; \
    npm ci --no-audit --no-fund; \
    rm -f /tmp/build-ca-bundle.pem
COPY extension/ ./
RUN npm run package \
 && mkdir -p /out \
 && cp phishguard-extension-*.zip /out/phishguard-extension.zip

FROM nginxinc/nginx-unprivileged:1.27-alpine
USER root
RUN mkdir -p /etc/nginx/tls /etc/nginx/snippets && rm -f /etc/nginx/conf.d/default.conf
COPY deploy/gateway/nginx.conf /etc/nginx/conf.d/phishguard.conf
COPY deploy/gateway/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY deploy/gateway/phishguard-site.conf /etc/nginx/snippets/phishguard-site.conf
COPY deploy/gateway/10-tls-certificate.sh /docker-entrypoint.d/10-tls-certificate.sh
RUN chmod 0755 /docker-entrypoint.d/10-tls-certificate.sh
COPY --from=console /src/frontend/dist /usr/share/nginx/html
COPY --from=extension /out/phishguard-extension.zip /usr/share/nginx/html/downloads/phishguard-extension.zip
USER 101
EXPOSE 8080 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD wget -q -O /dev/null --no-check-certificate https://127.0.0.1:8443/healthz || exit 1
