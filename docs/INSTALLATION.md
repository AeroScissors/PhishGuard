# Installation

PhishGuard runs as five Docker Compose services on one machine. It needs no GPU,
no paid service and no outbound internet unless you turn on threat feeds.

| Service | Image | Published ports |
| --- | --- | --- |
| `gateway` | built from `deploy/gateway/Dockerfile` (nginx) | 80 → redirect, 443 → console and API |
| `backend` | built from `deploy/backend/Dockerfile` (Python 3.12) | none |
| `db` | `postgres:16-bookworm` | none |
| `redis` | `redis:7-bookworm` | none |
| `secrets` | same image as backend; runs once at start and exits | none |

The database and Redis sit on an internal Docker network with no route out and
no published port.

## Requirements

- Docker Engine 24 or later with the Compose plugin (`docker compose version`).
  On Windows and macOS, Docker Desktop.
- Desktop Setup uses Compose 2.24.4 or later.
- 2 CPU cores, 4 GB RAM available to Docker, and at least 5 GB free disk.
- Ports 80 and 443 free on the host, or other ports set in `.env`.
- Internet access during the build (Docker Hub, PyPI, npm).

## Review on a Windows PC

Use this to try PhishGuard next to an installation you already have. It needs
Chrome and Docker Desktop with Docker Engine 28 or later. Windows does not ask
for permission, and your normal Chrome profile, its policy and the trusted
certificates stay as they are.

1. Extract the ZIP into a new folder and double-click `PhishGuard-Review.cmd`.
   The dashboard opens in its own Chrome window.
2. Keep the launcher window open. It shows the **Review console** address and the
   **Review extension folder**.
3. In the new Chrome window, open `chrome://extensions`, turn on **Developer
   mode**, choose **Load unpacked** and pick that extension folder.
4. The extension's settings open. Under **Connect to a different server**, paste
   the **Review console** address, then choose **Connect with approval** and
   **Approve and connect**. The popup shows **Protection active**.

Each extracted folder has its own Docker data, Chrome profile and extension copy.
The review console uses HTTP on `localhost`, for this PC only. Run the launcher
again to reopen the review, or run `.\PhishGuard-Review.cmd stop` to stop it and
keep its data.

## Install on macOS or Linux

Extract the PhishGuard ZIP and open a terminal in the **PhishGuard** folder.
You can also run these instructions from an existing source checkout.

```bash
bash ./phishguard-setup.sh
```

The script creates a Docker project for the extracted folder, waits for
PhishGuard, trusts its certificate, and copies the extension to
`~/PhishGuard-extension`. It opens a local console session without an account.
To require a password, use **Settings → Create an administrator**. Running
Setup again from the same folder keeps its data.

- **macOS:** the certificate goes into the System keychain
  (`sudo security add-trusted-cert`), so the script asks for your password.
- **Linux:** the certificate goes into your own Chrome certificate database
  (`~/.pki/nssdb`) with `certutil` (package `libnss3-tools` or `nss-tools`), so
  no `sudo` is needed. Chrome installed as a Snap or Flatpak keeps its own
  database; add the certificate there by hand.

Then load `~/PhishGuard-extension` unpacked in Chrome (`chrome://extensions`,
Developer mode, **Load unpacked**). In the extension settings, enter the
server address printed by Setup under **Connect to a different server** and
choose **Connect with approval**. Approve the browser in the console.

**By hand, or on a server without a desktop:**

These commands manage the server project named `phishguard`.

```bash
docker compose up -d --build
docker compose ps             # every service "healthy", secrets "exited (0)"
docker compose exec backend phishguard setup-token
```

Open `https://<server-name>/` in a browser, paste the setup token, and create the
first administrator (password at least 12 characters). The token works once and
is deleted when the administrator is created.

### If the build fails with a certificate error

On some company networks the build stops with `CERTIFICATE_VERIFY_FAILED`
(pip) or `SELF_SIGNED_CERT_IN_CHAIN` (npm). The network inspects HTTPS traffic
and re-signs it with its own certificate authority, which the build containers
do not trust. Ask your IT team for that CA certificate in PEM format, save it
as `deploy/certs/<any-name>.crt`, and run `docker compose up -d --build` again.
The certificate is used only while packages are downloaded; it is not added to
the running containers and is never committed (see `deploy/certs/README.md`).

If the build machine reaches the internet through an HTTP proxy, configure
Docker's own proxy settings (Docker Desktop: Settings → Resources → Proxies;
Linux: the daemon's `HTTP_PROXY` and `HTTPS_PROXY`), not the repository.

Python packages are installed at the exact versions in
`deploy/backend/constraints.txt`, so every build gets the same versions.

## Install on Windows

### With PhishGuard Setup (recommended)

Install Docker Desktop (WSL 2 backend) and Google Chrome, then double-click
`PhishGuard-Setup.cmd` in the PhishGuard folder. It runs
`installer/phishguard.ps1` and does the following, logging each step to
`%LOCALAPPDATA%\PhishGuard\phishguard.log`:

1. Starts Docker Desktop if needed. It uses a project name derived from the
   extracted folder and a fixed HTTPS port on `127.0.0.1` between 20000 and
   29999, worked out from the folder's path, so a restart never moves it.
   Different folders get different volumes and leave existing Compose projects
   intact. If another program already uses that port, Setup stops and names it:
   close that program, or extract the ZIP to a different folder.
2. Asks Windows for administrator permission once (choose **Yes**) to:
   - trust the gateway's self-signed certificate in the computer's Trusted Root
     store (skipped when it is already trusted), and
   - write the extension's Chrome policy under
     `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\mdpfickmnmjgcfeflmkbmalfogdclakj\policy`:
     `server_url` (this server) and `enrollment_code`, a single-use code that
     expires after 24 hours, created with
     `phishguard enrollment-code --replace` (which revokes Setup's earlier
     unused code).
   It then asks a running Chrome to re-read its policy
   (`chrome.exe --refresh-platform-policy`), so no restart is needed.
3. Downloads the extension package from the server and unpacks it to
   `%LOCALAPPDATA%\PhishGuard\Chrome extension`. The extension has a fixed ID
   (the `key` in its manifest), which the policy above is written for.
4. Adds `PhishGuard` to the sign-in apps (`HKCU\...\CurrentVersion\Run`) and a
   **PhishGuard** Start menu shortcut. At sign-in it starts Docker Desktop and
   PhishGuard in the background; the shortcut opens the console.
5. Opens the console in Chrome. Before an administrator exists, Setup uses a
   private link to open a local session. You can add the first administrator
   in **Settings**, which closes other local setup sessions and enables sign-in.

You then add the extension once: `chrome://extensions`, **Developer mode**,
**Load unpacked**, and the folder above. Chrome does not let a program install
an extension from outside the Chrome Web Store on a computer the organisation
does not manage (no `--load-extension` in Chrome 137 and later; self-hosted
force-install needs a domain-joined or cloud-managed browser), so this step
stays manual. The extension then enrols itself with the code from the policy.

If the permission prompt does not appear, look for a flashing shield on the
taskbar; when it is refused or times out, Setup stops without changing
Windows or Chrome. Run Setup again at any time to update or restart PhishGuard: a
browser that is already connected keeps its connection, and a browser revoked
in the console stays revoked. A code the server refuses is not tried again.

`PhishGuard-Setup.cmd uninstall` asks for permission first, then removes the
policy and certificate, stops the containers, and removes the sign-in entry,
shortcut and extension folder. Setup keeps the database and prints the command
for deleting that project's volumes. Remove the extension in `chrome://extensions`: until
then it warns before opening sites, because no server can check them.

### By hand

1. Install Docker Desktop with the WSL 2 backend and start it.
2. Extract the PhishGuard ZIP. In PowerShell, open the **PhishGuard** folder
   that contains `docker-compose.yml`. An existing source checkout also works.
3. Run:

   ```powershell
   docker compose up -d --build --wait
   docker compose exec backend phishguard setup-token
   ```

4. If IIS or another program already uses port 80 or 443, copy `.env.example` to
   `.env`, set `PHISHGUARD_HTTP_PORT` and `PHISHGUARD_HTTPS_PORT` (for example
   8080 and 8443), and run `docker compose up -d` again. Open
   `https://localhost:8443/`. The HTTP-to-HTTPS redirect assumes port 443, so with
   a custom port open the HTTPS address directly.

## What happens on first start

1. `secrets` creates, inside the `secrets` volume, a random database password, a
   random Redis password and a 64-character server secret. Files are readable
   only by the services that need them. Existing files are never replaced.
2. `secrets` creates a self-signed TLS certificate in the `tls` volume, unless a
   certificate is already there.
3. `db` and `redis` start with those passwords.
4. `backend` applies database migrations (`alembic upgrade head`), creates the
   one-time setup token, installs and registers both shipped models,
   `lr-baseline-v1` and `xgb-multisource-v1`, turns on `xgb-multisource-v1` in
   warnings-only mode (see "Trained models" in the [Developer guide](DEVELOPER_GUIDE.md#trained-models)), then
   starts the API.
5. `gateway` starts once the backend reports ready.

No password is stored in the repository, in `.env`, in image layers or in logs.

## Settings in `.env`

Copy `.env.example` to `.env`. Every value is optional.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PHISHGUARD_HOSTNAME` | `localhost` | Name in the self-signed certificate. Set it before the first start. |
| `PHISHGUARD_PUBLIC_URL` | empty | The address browsers use, for example `https://phishguard.example.com`. |
| `PHISHGUARD_HTTP_PORT` / `PHISHGUARD_HTTPS_PORT` | 80 / 443 | Host ports. |
| `PHISHGUARD_PHISHTANK_APP_KEY` | empty | Needed only if you turn on the PhishTank feed. |
| `PHISHGUARD_FEED_SCHEDULER_ENABLED` | `true` | `false` stops all feed downloads and the scheduled purge, for a fully offline install. |
| `PHISHGUARD_ACTIVATE_BUNDLED_MODEL` | `true` | On the first start, turn the trained model on in warnings-only mode (it can warn but never blocks). `false` starts on the rules alone. |

Everything else (thresholds, actions, timeouts, retention, feeds) is changed in
the console under Settings.

## Use your own certificate

Browsers and the extension only trust the server once its certificate is trusted.
For anything beyond a trial, use a certificate from your organisation's CA or a
public CA:

Put `tls.crt` (full chain) and `tls.key` in the current folder. The `tls` volume
is mounted read-only in the gateway, so copy them in with a throwaway container,
then restart the gateway:

```bash
docker run --rm -v phishguard_tls:/tls -v "$PWD:/in:ro" alpine \
  sh -c 'cp /in/tls.crt /tls/tls.crt && cp /in/tls.key /tls/tls.key && chown 101:101 /tls/* && chmod 0444 /tls/tls.crt && chmod 0400 /tls/tls.key'
docker compose restart gateway
```

To keep the self-signed certificate, export it and add it to the trusted root
store of each computer that will run the extension:

```bash
docker run --rm -v phishguard_tls:/tls:ro alpine cat /tls/tls.crt > phishguard-selfsigned.crt
```

On Windows, export only the public certificate and trust that certificate for
the current user (no global certificate-validation bypass):

```powershell
docker compose cp gateway:/etc/nginx/tls/tls.crt "$env:TEMP\phishguard-local-tls.crt"
Import-Certificate -FilePath "$env:TEMP\phishguard-local-tls.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

Verify the certificate belongs to this installation before accepting any trust
prompt. Open `https://localhost/`; Chrome should show the setup page without an
interstitial. Never export the TLS private key. A separate Chrome test profile
is recommended for acceptance testing; load the absolute `extension\dist`
folder using **Load unpacked**, not the extension ZIP.

## Install the browser extension

On the computer where PhishGuard Setup ran, load the folder Setup prepared
unpacked; the extension connects by itself. After `phishguard-setup.sh`, load
`~/PhishGuard-extension` unpacked and press **Connect**. Elsewhere see
[EXTENSION.md](EXTENSION.md). In short: download the ZIP from the console's
**Browser extension** page, load it unpacked, press **Connect** in the popup and
approve the browser in the console. For other servers use an enrolment code in
the extension's settings, or deploy both through browser policy.

## Check the install

```bash
curl -k https://localhost/api/v1/ready
PHISHGUARD_SMOKE_PASSWORD='<admin password>' \
  python3 scripts/smoke_test.py https://localhost --insecure --email <admin email>
```

The smoke test signs in, enrols a test device, checks three synthetic URLs,
reads the dashboard and checks that the shipped model is registered. With
`--model-cycle` it also activates the shipped model, checks a synthetic URL with
it and rolls back to rules. It uses only reserved test domains.

## Operations

| Task | Command |
| --- | --- |
| See logs | `docker compose logs -f backend gateway` |
| Upgrade | `git pull && docker compose up -d --build` (migrations run on start) |
| Back up the database | `docker compose exec db pg_dump -U phishguard -Fc phishguard > phishguard.dump` |
| Restore | `docker compose exec -T db pg_restore -U phishguard -d phishguard --clean < phishguard.dump` |
| Check a file of links, one per line | `docker compose exec -T backend phishguard check-links < sample-links.txt` |
| Refresh feeds now | `docker compose exec backend phishguard sync-feeds` |
| Purge data past retention now | `docker compose exec backend phishguard purge` |
| Register models copied into `/data/models` | `docker compose exec backend phishguard register-models` |
| Stop | `docker compose down` (data is kept) |
| Remove everything, including data and secrets | `docker compose down -v` |

Back up the `secrets` volume together with the database: the server secret is
needed to recognise existing device keys and enrolment codes.

## Managed and enterprise deployment

- Put PhishGuard behind your normal reverse proxy or load balancer if you have
  one. The backend trusts exactly one proxy hop (`PHISHGUARD_TRUSTED_PROXY_COUNT=1`,
  the bundled gateway). Add one per extra proxy that sets `X-Forwarded-For`.
- To use an external PostgreSQL or Redis, set `PHISHGUARD_DATABASE_URL` or
  `PHISHGUARD_REDIS_URL` on the backend service; the generated values are then
  not used.
- Browser policy deployment of the extension is described in
  [EXTENSION.md](EXTENSION.md#managed-deployment).
