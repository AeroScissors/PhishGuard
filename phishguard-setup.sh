#!/usr/bin/env bash
# PhishGuard Setup for macOS and Linux. Starts PhishGuard in Docker, makes this
# computer trust its certificate, prepares the Chrome extension folder and opens
# the admin console. Run it from the PhishGuard folder:  ./phishguard-setup.sh
# Running it again is safe: your data is kept.
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
fail() { printf '\nPhishGuard Setup stopped: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install Docker Desktop (Mac) or Docker Engine with the Compose plugin (Linux), then run this again."
docker info >/dev/null 2>&1 || fail "Docker is not running (or you may not use it). Start Docker and run this again."
docker compose version >/dev/null 2>&1 || fail "The Docker Compose plugin ('docker compose') is missing."
command -v curl >/dev/null 2>&1 || fail "curl is not installed."
command -v unzip >/dev/null 2>&1 || fail "unzip is not installed."

if command -v sha256sum >/dev/null 2>&1; then
  path_hash="$(printf '%s' "$(pwd -P)" | sha256sum)"
else
  path_hash="$(printf '%s' "$(pwd -P)" | shasum -a 256)"
fi
project="phishguard-desktop-${path_hash:0:16}"
# A fixed port per folder, below the range systems hand out themselves, so a restart never moves it.
export PHISHGUARD_LOCAL_PORT=$((20000 + 16#${path_hash:0:4} % 10000))
compose=(docker compose -p "$project" -f docker-compose.yml -f docker-compose.desktop.yml)

cert="$(mktemp)"
zip="$(mktemp)"
trap 'rm -f "$cert" "$zip"' EXIT

step "1/5 Building and starting PhishGuard (the first run takes several minutes)"
say "Docker project: $project"
"${compose[@]}" up -d --build || fail "Docker could not start $project. If port $PHISHGUARD_LOCAL_PORT is in use, close the program using it. Otherwise check the container logs."
published="$("${compose[@]}" port gateway 8443)"
[[ "$published" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || fail "Could not find the local HTTPS port for $project."
url="https://localhost:${BASH_REMATCH[1]}"

step "2/5 Waiting for PhishGuard to be ready"
tries=0
# -k only for this local readiness probe; nothing secret is sent.
until curl -fsSk -o /dev/null "$url/api/v1/ready"; do
  tries=$((tries + 1))
  [ "$tries" -lt 100 ] || fail "PhishGuard did not become ready at $url within 5 minutes. Details: docker compose logs backend gateway"
  sleep 3
done
say "PhishGuard is running at $url"

step "3/5 Trusting PhishGuard's certificate"
"${compose[@]}" cp gateway:/etc/nginx/tls/tls.crt "$cert" >/dev/null || fail "Could not read the certificate from the gateway."
case "$(uname -s)" in
  Darwin)
    say "macOS asks for your password to add the certificate to the System keychain."
    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$cert" \
      || fail "The certificate was not added. Run this again and enter your password."
    say "Certificate trusted."
    ;;
  Linux)
    # Chrome on Linux reads trusted certificates from your own NSS database, so no sudo is needed.
    # shortcut: Chrome installed as a Snap or Flatpak keeps its own database; add the certificate there by hand.
    if command -v certutil >/dev/null 2>&1; then
      nss="sql:$HOME/.pki/nssdb"
      mkdir -p "$HOME/.pki/nssdb"
      [ -f "$HOME/.pki/nssdb/cert9.db" ] || certutil -d "$nss" -N --empty-password
      certutil -d "$nss" -D -n "PhishGuard local" >/dev/null 2>&1 || true  # replace an older one
      certutil -d "$nss" -A -t "P,," -n "PhishGuard local" -i "$cert"
      say "Certificate trusted. If Chrome is open, restart it."
    else
      say "certutil was not found, so Chrome will warn about the certificate."
      say "Install it (Debian/Ubuntu: sudo apt install libnss3-tools, Fedora: sudo dnf install nss-tools) and run this again."
    fi
    ;;
  *) say "Unknown system $(uname -s): trust the certificate yourself (see docs/INSTALLATION.md)." ;;
esac

step "4/5 Preparing the Chrome extension"
ext="$HOME/PhishGuard-extension"
"${compose[@]}" cp gateway:/usr/share/nginx/html/downloads/phishguard-extension.zip "$zip" >/dev/null \
  || fail "Could not read the extension from the gateway."
mkdir -p "$ext"
unzip -q -o "$zip" -d "$ext"  # same folder every time, so Chrome keeps the extension
say "Extension folder: $ext"

step "5/5 Opening the console"
token="$("${compose[@]}" exec -T backend phishguard setup-token 2>/dev/null | head -n 1 | tr -d '[:space:]')" || token=""
case "$token" in *[!A-Za-z0-9_-]*) token="" ;; esac
page="$url/"
if [ "${#token}" -ge 20 ]; then page="$url/local#token=$token"; fi
opened=no
if [ "$(uname -s)" = "Darwin" ]; then
  if open -a "Google Chrome" "$page" 2>/dev/null || open "$page" 2>/dev/null; then opened=yes; fi
else
  for b in google-chrome google-chrome-stable chromium chromium-browser xdg-open; do
    if command -v "$b" >/dev/null 2>&1; then "$b" "$page" >/dev/null 2>&1 & opened=yes; break; fi
  done
fi
if [ "$opened" = no ]; then say "Open this address in Chrome: $page"; fi

printf '\nPhishGuard is installed and running.\n'
say "One step is left: add the extension to Chrome (Chrome requires you to do this yourself)."
say "  1. In Chrome, open chrome://extensions and turn on Developer mode (top right)."
say "  2. Click Load unpacked and choose this folder: $ext"
say "  3. In the extension settings, use Connect to a different server, enter $url, and choose Connect with approval."
say "To stop PhishGuard: docker compose -p $project -f docker-compose.yml -f docker-compose.desktop.yml stop. To start it again: run this script."
