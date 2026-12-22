# Browser extension

A Manifest V3 extension for Chrome and Microsoft Edge (Chromium 116 or later),
written in TypeScript in `extension/`.

## Build

```bash
cd extension
npm ci
npm run package        # builds dist/ and writes phishguard-extension-<version>.zip
```

`dist/` is the unpacked extension. The ZIP holds the same files.

## Browsing mode

By default the extension acts on the server's verdicts. A link the server
warns about or blocks shows the PhishGuard warning page, with the reasons,
before the page opens. The interstitial and browser-rule behavior described
below applies to this mode. If DNS cannot resolve a flagged address, the
warning page still appears.

An administrator chooses this for every browser in the console: **Settings →
What browsers do → When a link is flagged**. **Show the warning page** is the
default. **Show an alert only** lets pages open: after a flagged page opens, the
PhishGuard toolbar badge shows an exclamation mark, and the extension icon
shows the reasons and a way to report a mistake. If DNS cannot resolve the
address in that mode, Chrome keeps its error page, and the badge and reasons
still appear. Browsers pick the setting up at their next sync (every 10
minutes), or straight away when someone chooses **Refresh connection** in the
extension's settings.

While the administrator allows alert-only, a browser can still turn the
warning page on for itself: in the extension's settings select **Act on the
server’s warn and block verdicts**. While the administrator requires the
warning page, that choice is greyed out with a note.

Each verdict records what the browser did with it. In **Verdict history**, the
dashboard and reports, a warning or block that came from a browser in
alert-only mode is marked "alert only": the server flagged the link, but the
page opened. Checks made from the console, and from browsers that predate this
setting, carry no mark.

## With PhishGuard Setup (Windows)

On the computer where `PhishGuard-Setup.cmd` ran, open `chrome://extensions`,
turn on Developer mode, choose **Load unpacked** and pick
`%LOCALAPPDATA%\PhishGuard\Chrome extension`. Nothing else: Setup gave Chrome
the server address and a single-use enrolment code as policy for this
extension's fixed ID (`mdpfickmnmjgcfeflmkbmalfogdclakj`), and the extension
enrols itself, usually within seconds. See
[INSTALLATION.md](INSTALLATION.md#with-phishguard-setup-recommended).

After that it reconnects by itself: once a minute it retries an unreachable
server, and after a Chrome or Windows restart it keeps its key. A browser
revoked in the console is never re-enrolled automatically, even when Setup runs
again with a new code; an administrator approves it again with **Reconnect** in
the popup. A code the server refuses is remembered (as a hash) and not retried.
This happens when the extension is removed and added again, because Setup's code
works once. Open **PhishGuard** from the Start menu: the signed-in console on
this computer connects the browser with a new code. For a server on another
computer, the popup offers **Connect** with an administrator's approval.

## Install by hand (one browser)

1. Open `chrome://extensions` (or `edge://extensions`), turn on Developer mode,
   choose **Load unpacked** and pick `extension/dist` (or the unzipped
   `phishguard-extension.zip` from the console's **Browser extension** page).
2. For a server on this computer, open `https://localhost` and sign in as an
   administrator. The extension connects automatically, and its popup shows
   **Protection active** (see Browsing mode above). If you installed the
   extension while the console was open, reload the console once. An
   administrator can reconnect a revoked browser from the popup.
3. For another server, or without an administrator at the computer: open the
   extension's settings, **Connect to a different server**, enter the server
   address (`https://phishguard.example.com`) and either choose **Connect with
   approval** or enter an enrolment code from **Browser extension → Advanced**
   and a device name, and choose **Connect with code**.

The server address must be HTTPS, and its certificate must be trusted by the
computer (see [INSTALLATION.md](INSTALLATION.md#use-your-own-certificate)).
Plain HTTP is accepted only for `localhost`, for testing.

The toolbar icon shows the state: `SET` while the browser is not enrolled (no
protection), `!` when the last check failed (server unreachable, device revoked),
nothing when all is well. The popup says which.

## Managed deployment

The extension reads these keys from browser policy
(`storage.managed`, schema in `static/managed_schema.json`):

| Key | Meaning |
| --- | --- |
| `server_url` | HTTPS address of the PhishGuard server. When set, users cannot change or remove the enrolment. |
| `enrollment_code` | An enrolment code: multi-use from the console, or the single-use code PhishGuard Setup creates. The extension enrols itself when the code appears and retries every minute while the server cannot be reached; a code the server refuses is not retried. A revoked browser is not re-enrolled. |
| `device_name` | Optional name shown in the console. Defaults to the platform name. |
| `offline_behaviour` | `allow`, `warn` or `block` when the server cannot be reached. Overrides the server setting. |

Steps:

1. Create a multi-use enrolment code (for example 200 uses, 72 hours) in **Devices**.
2. Distribute the extension. Chrome and Edge can force-install an extension that
   is either published in their web stores or self-hosted as a CRX with an
   update manifest. Self-hosted force-install is only honoured on machines the
   organisation manages (on Windows: joined to a domain or enrolled in browser
   cloud management). Publishing to a store needs a developer account and
   acceptance of the store's terms, which is the organisation's decision.
3. Set the policy for the extension's ID:
   - Chrome on Windows (registry):
     `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<extension id>\policy`
     with string values `server_url`, `enrollment_code`, `device_name`.
   - Edge on Windows: the same under `HKLM\Software\Policies\Microsoft\Edge\3rdparty\extensions\<extension id>\policy`.
   - Google Admin console or Intune: paste the same keys as the extension's
     policy JSON, for example
     `{"server_url": {"Value": "https://phishguard.example.com"}, "enrollment_code": {"Value": "..."}}`.
   - Force-install with `ExtensionInstallForcelist`, so users cannot turn it off.
4. Revoke the multi-use code in the console when the rollout is finished.

The registry policy path was tested with PhishGuard Setup on Windows 11 Home and
Chrome 159 (`server_url` and `enrollment_code`, written under HKLM).
Force-install, Edge, Google Admin console and Intune have not been tested (no
managed browser was available).

## Permissions and why

| Permission | Used for |
| --- | --- |
| `storage` | Enrolment state, verdict cache, approvals (session storage), managed policy. |
| `declarativeNetRequest` | Administrator block rules enforced by the browser itself. |
| `webNavigation` | Fallback checks for navigations not started by a watched click (typed addresses, scripts, redirects). |
| `webRequest` | Seeing server redirects of top-level pages as they happen (`onBeforeRedirect`), so the destination is checked before it answers. Read-only: no blocking or changing of requests. |
| `alarms` | Sync configuration and block rules every 10 minutes. |
| host permissions `<all_urls>` | Content script on every page to see link clicks; reaching the self-hosted server without CORS; DNR redirects. |

No `tabs`, `history`, `cookies`, `webRequestBlocking` or `scripting` permission is
requested. The content script never changes pages; it only watches clicks.

## What is sent to the server

The URL of each link checked (full URL including query, so that the server can
see redirect parameters; the server stores it only after sanitising), the
trigger (click, typed address, redirect...), and the device key. Nothing about
the page the click came from is sent.

## How a link is handled

1. **Pointer down** on an outbound link: a check starts early (pre-fetch), so the
   answer is often ready by the time the click finishes.
2. **Click** (left, middle, Ctrl or Cmd, Shift, keyboard Enter): if the page has
   not handled the click itself, the default navigation is cancelled and the
   service worker opens the link in the intended place (same tab, new tab in
   front or behind, new window) after the check.
3. **Known redirectors** (Google `/url`, Outlook Safe Links, Facebook `l.php`) are
   unwrapped and the destination is checked.
4. **Admin block rules** are declarativeNetRequest redirect rules (up to 4500), so
   the browser sends the tab to the warning page without loading the site.
5. **Everything else** (typed addresses, bookmarks, links opened by scripts,
   pages that handle clicks themselves) is checked on `webNavigation.onBeforeNavigate`,
   and server redirects again on `onCommitted`. See
   [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md) for what this can and
   cannot stop.

Allow verdicts are cached in the extension (10 minutes by default, set on the
server). Warn and block verdicts are not cached. Each intercepted click makes
its own check so rapid attempts are recorded; a pointer prefetch can add a
separate record. The server sends a policy version
with each verdict and with the rule sync; when it changes (a list, setting,
feed or model change, or a temporary rule expiring) the extension clears its
cache.

Clicks on links to the same host as the current page are not intercepted,
unless the link is a known redirect wrapper (for example a search page's own
`/url?q=...`), which is checked by its destination. The navigation fallback
still checks every other same-host navigation.

If the content script cannot reach the background worker (the extension was
reloaded or updated while the page was open, or messaging fails), it lets the
link open normally instead of cancelling it. A check that finishes after the
user has already moved on to another page in the same tab is ignored.

When the user continues past a block that the browser enforces, a temporary
per-tab rule lets that page open once. It ends when the page has loaded, the
tab closes, or after 30 seconds. Blocks enforced by the browser are reported
to the server so they appear in the verdict history.

## Warning page

Shown for **Warn** and **Block**. It shows the hostname, risk level, the reasons,
and where the decision came from (administrator rule, threat feed, heuristic
rules or trained model). It offers:

- **Go back to safety** (closes the tab or goes back),
- **Report a mistake** (sent to the console's false-positive queue; reports are
  reviewed by an analyst before they count for anything),
- **Continue to site** only when policy allows: always for Warn; for Block only
  if the administrator turned that on, and never for an administrator block rule.

Continuing approves that URL in that tab for 30 seconds, so the warning cannot
loop, and is recorded on the server ("continued after a warning").

When the server cannot be reached the page says **"PhishGuard could not check
this link"** and the offline behaviour applies (warn by default). It never says
the link is safe.

## Tests

- Unit tests (vitest): URL parsing and unwrapping, DNR rule building, verdict
  mapping, offline verdicts. `npm test`.
- End-to-end tests (Playwright, real Chromium with the built extension loaded,
  real backend): see `tests/e2e/README.md` and [TEST_REPORT.md](TEST_REPORT.md).
