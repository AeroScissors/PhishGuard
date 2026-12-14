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

### On Windows

Start the throwaway `phishguard-test-db` and `phishguard-test-redis` containers
shown in the [developer guide](../../../docs/DEVELOPER_GUIDE.md#development-and-tests),
build the extension, then in PowerShell:

```powershell
$env:E2E_ADMIN_PASSWORD = 'a-throwaway-password-123'
.\tests\e2e\run-backend.ps1     # in its own window; serves the API on port 8099
$env:E2E_SITE_PORT = '18080'      # in a second window, also with E2E_ADMIN_PASSWORD set
npx playwright test
```

## What is covered

Low-risk click, high-risk click (blocked, no continue, the page is never
requested), suspicious click with continue (no redirect loop), `target=_blank`,
Ctrl-click, middle-click, a link added after page load, a typed address, an
administrator block rule enforced by declarativeNetRequest, a server redirect to
a risky page, a false-positive report reaching the review queue, the server
being unreachable (labelled "not checked"), and verdicts appearing in history.

Added in the second review:

- a same-host search-results redirect wrapper (`/url?q=...`) is checked by its
  destination;
- Gmail-style and Outlook SafeLinks-style wrapped links on look-alike webmail
  pages, and a link opened by page script (`window.open`);
- every blocked attempt is recorded, including repeats and blocks enforced by
  declarativeNetRequest;
- continuing past a browser-enforced block opens the page once and the
  temporary session rule is removed afterwards;
- a slow check for an earlier page does not replace a newer page with a warning;
- a link still opens normally when extension messaging throws, rejects or
  refuses (simulated in a separate browser with a stand-in `chrome` object,
  because reloading an unpacked extension in headless Chromium unloads it).

Not covered here: real Gmail, Outlook or Google Search pages (they need real
accounts and would contact real services; the look-alike pages only copy the
link patterns), single-page-app route changes, and other browsers. See
`docs/BROWSER_LIMITATIONS.md`.
