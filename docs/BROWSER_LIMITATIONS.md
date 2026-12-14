# Browser limitations

Manifest V3 extensions cannot pause a navigation while they ask a server. So how
well PhishGuard protects a link depends on how the link was opened. This page
says plainly which flows are stopped before the site is contacted, which are
caught after the navigation has started, and which were tested.

## Coverage by flow

| Flow | How it is handled | Site contacted before the warning? | Tested in real Chromium |
| --- | --- | --- | --- |
| Left click on a normal link | Click cancelled, checked, then opened | No | Yes |
| Same-site link through a known redirect wrapper (`/url?q=...`, Safe Links) | Checked by its destination, like a link to another site | No | Yes (look-alike pages) |
| `target=_blank` link | Same, opened in a new tab after the check | No | Yes |
| Ctrl/Cmd-click, middle click | Same, opened in a background tab after the check | No | Yes (both) |
| Link added to the page after load | Same as a normal click (clicks are watched on the window) | No | Yes |
| Administrator block rule (any flow) | declarativeNetRequest redirect to the warning page | No | Yes |
| Typed address, bookmark, address bar suggestion | `webNavigation.onBeforeNavigate` check, then the tab is sent to the warning page | **Possibly.** The request may already be on its way while the check runs. | Yes (typed address) |
| Server redirect (link to a safe page that redirects to a bad one) | Checked as soon as the redirect happens (`webRequest.onBeforeRedirect`), and again on `onCommitted` if that check did not warn | **Yes**, the request to the bad site is already sent, but the warning usually replaces it before its page renders | Yes, including a destination that takes 6 seconds to answer: the warning appears before it answers |
| Page handles the click itself (SPA routers, `window.open`, custom handlers) | Left to the page; top-level navigation caught by the fallback | Possibly | Yes for `window.open` on a look-alike webmail page; SPA routers no |
| In-page route changes with `history.pushState` | **Not checked.** No navigation happens, so there is nothing to check. Only same-site in practice. | n/a | Link present in the test page; not asserted |
| Links inside iframes that navigate only the frame | **Not checked.** Only top-level navigations are checked. | n/a | No |
| Right-click → Open link in new tab / window | Fallback check on the new tab's navigation | Possibly | No |
| Drag link to tab bar, links from other apps (email client, chat app) | Fallback check | Possibly | No |
| Downloads (`download` attribute, Alt-click) | **Not checked.** | n/a | No |
| `chrome://`, `file://`, `data:`, `javascript:` URLs | **Not checked** (only http and https). | n/a | Unit tested (refused) |

"Possibly" means: the browser may connect to the site, and the page may start
to render, before the warning page replaces it. A phishing page that the user
sees for a moment is replaced; anything typed in that moment is not protected.

## Webmail and search pages

Gmail, Outlook on the web and Google Search all rewrite or handle link clicks
themselves:

- Gmail sends clicks through `google.com/url?q=...` and Outlook through Safe
  Links (`*.safelinks.protection.outlook.com/?url=...`). PhishGuard unwraps these
  and checks the destination before the click goes through. This is tested on
  local look-alike pages that copy those link patterns.
- **Google Search has changed.** On 13 December 2026 a real, signed-out Google
  results page (loaded once from the test environment) linked results through
  `www.google.com/goto?url=<opaque token>`. The destination is encoded in the
  token, so the extension cannot read it at click time. The click opens
  Google's own page, which is allowed, and the destination is checked only when
  Google forwards the browser to it, by the fallback check (as for a typed
  address if Google forwards by script, as for a server redirect if it sends an
  HTTP redirect). Either way the destination site may start loading before the
  warning replaces it. Which of the two Google uses was not checked: the test
  environment's network does not allow direct requests to Google, and no result
  was clicked. Since 14 December 2026 the extension starts the check the moment
  the browser follows an HTTP redirect (`webRequest.onBeforeRedirect`), instead
  of waiting for the destination to answer, so if Google forwards by HTTP
  redirect the warning usually appears before the destination renders. MV3
  still cannot hold the request itself, so the destination is still contacted.
  This adds the `webRequest` permission (read-only; the extension does not
  block or change requests with it). Links
  that Google still sends through `/url?q=` are checked before the click.
- When the page cancels the click itself, PhishGuard does not interfere, so the
  page keeps working; the resulting navigation is checked by the fallback.

The content script never changes page content, link targets or event handlers,
which is how it avoids breaking these sites. **Real Gmail and Outlook on the
web were not tested**: that needs signed-in mailboxes, and no account was used.
Testing on those sites, signed in, with a few known-safe and known-bad test
links, is the first thing to do before a pilot.

## Other limits

- **Not enrolled = not protected.** Until enrolment finishes, links open
  without checks. The toolbar badge shows `SET`.
- **Extension unavailable.** If the extension has been reloaded or updated
  while a page was open, or messaging the background worker fails, throws or
  refuses, the content script lets the link open normally rather than leave the
  user stuck. The navigation is then checked by the fallback if the extension is
  running again. (Before the second review such a click was silently
  swallowed.)
- **Slow checks.** Each tab remembers its newest navigation. A check that
  finishes after the user has moved on to another page in the same tab is
  dropped, unless the tab is still on the same site.
- **Continuing past a browser-enforced block.** Continue adds a temporary
  per-tab rule that lets the page open once. The rule ends when that page has
  loaded, when the tab closes, or after 30 seconds, whichever comes first.
- **Repeated attempts.** Warn and block verdicts are not cached in the extension.
  Each intercepted click requests its own verdict, including rapid repeats;
  pointer prefetch can produce an additional record for that interaction.
  Allow verdicts keep the configured cache time for fallback checks. A change of
  policy on the server (rules, settings, model, feeds, or a temporary rule
  expiring) clears the extension's cache at its next check or rule sync.
- **Users can disable the extension** unless it is force-installed by policy.
- **Incognito** windows are covered only if the user or policy allows the
  extension there.
- **Other browsers.** Firefox and Safari are not supported. Only Chromium 116+
  was tested (Playwright's Chromium build, headless).
- **Declarative rules limit.** Up to 4500 block rules are pushed to the browser;
  larger block lists are still enforced by the server check, through the fallback.
- **Service worker restarts.** MV3 service workers stop when idle. State is
  kept in extension storage, so checks resume, but the first check after a
  restart can be slower.
