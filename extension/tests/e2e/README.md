# Extension end-to-end tests (real Chromium)

These tests load the built, unpacked extension into a real Chromium and drive it
against a real PhishGuard API. They are separate from the mocked unit tests in
`tests/unit` (run with `npm test`).

Every hostname used is under the reserved `.test` TLD. Chromium maps `*.test`
to `127.0.0.1` with `--host-resolver-rules`, where a small local server answers.
No real website is contacted.

## Run

1. Local PostgreSQL and Redis must be running. The API helper wipes and
   recreates the `phishguard_e2e` database and Redis db 14.
2. Build the extension: `npm run build`.
3. Start the API (pick a throwaway password):

   ```bash
   export E2E_ADMIN_PASSWORD='a-throwaway-password-123'
   PYTHON=/path/to/venv/bin/python tests/e2e/run-backend.sh &
   ```

4. Run the tests. The link server listens on port 80, so the simplest way is the
   official Playwright image, which runs as root and bundles Chromium:

   ```bash
   docker run --rm --network host --ipc=host -v "$PWD/..:/repo" -w /repo/extension \
     -e E2E_ADMIN_PASSWORD mcr.microsoft.com/playwright:v1.59.0-noble npx playwright test
   ```

   On a machine with Chromium installed for Playwright you can instead run
   `E2E_SITE_PORT=80 npx playwright test` with permission to bind port 80.

## What is covered

Low-risk click, high-risk click (blocked, no continue, the page is never
requested), suspicious click with continue (no redirect loop), `target=_blank`,
Ctrl-click, middle-click, a link added after page load, a typed address, an
administrator block rule enforced by declarativeNetRequest, a server redirect to
a risky page, a false-positive report reaching the review queue, the server
being unreachable (labelled "not checked"), and verdicts appearing in history.

Not covered here: real Gmail, Outlook or Google Search pages (they need real
accounts and would contact real services), single-page-app route changes, and
other browsers. See `docs/BROWSER_LIMITATIONS.md`.
