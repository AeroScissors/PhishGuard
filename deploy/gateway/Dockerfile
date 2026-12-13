# Builds the admin console and serves it with nginx, which also proxies /api to
# the backend and terminates TLS.
FROM node:22-bookworm-slim AS console
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine
USER root
RUN mkdir -p /etc/nginx/tls /etc/nginx/snippets && rm -f /etc/nginx/conf.d/default.conf
COPY deploy/gateway/nginx.conf /etc/nginx/conf.d/phishguard.conf
COPY deploy/gateway/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY deploy/gateway/10-tls-certificate.sh /docker-entrypoint.d/10-tls-certificate.sh
RUN chmod 0755 /docker-entrypoint.d/10-tls-certificate.sh
COPY --from=console /src/frontend/dist /usr/share/nginx/html
USER 101
EXPOSE 8080 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD wget -q -O /dev/null --no-check-certificate https://127.0.0.1:8443/healthz || exit 1
