# Browser limitations

Manifest V3 extensions cannot pause a navigation while they ask a server. So how
well PhishGuard protects a link depends on how the link was opened. This page
says plainly which flows are stopped before the site is contacted, which are
caught after the navigation has started, and which were tested.

## Coverage by flow

| Flow | How it is handled | Site contacted before the warning? | Tested in real Chromium |
| --- | --- | --- | --- |
| Left click on a normal link | Click cancelled, checked, then opened | No | Yes |
| `target=_blank` link | Same, opened in a new tab after the check | No | Yes |
| Ctrl/Cmd-click, middle click | Same, opened in a background tab after the check | No | Yes (both) |
| Link added to the page after load | Same as a normal click (clicks are watched on the window) | No | Yes |
| Administrator block rule (any flow) | declarativeNetRequest redirect to the warning page | No | Yes |
| Typed address, bookmark, address bar suggestion | `webNavigation.onBeforeNavigate` check, then the tab is sent to the warning page | **Possibly.** The request may already be on its way while the check runs. | Yes (typed address) |
| Server redirect (link to a safe page that redirects to a bad one) | Re-checked on `onCommitted` with redirect qualifiers | **Yes.** The bad page has started loading. | Yes |
| Page handles the click itself (SPA routers, `window.open`, custom handlers) | Left to the page; top-level navigation caught by the fallback | Possibly | No |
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

- Google Search and Gmail often send clicks through `google.com/url?q=...`;
  Outlook through Safe Links (`*.safelinks.protection.outlook.com`). PhishGuard
  unwraps these and checks the destination.
- When the page cancels the click itself, PhishGuard does not interfere, so the
  page keeps working; the resulting navigation is checked by the fallback.

The content script never changes page content, link targets or event handlers,
which is how it avoids breaking these sites. **This has not been tested on the
real Gmail, Outlook or Google Search** (the tests use only synthetic `.test`
pages). Testing on those sites, signed in, is the first thing to do before a
pilot.

## Other limits

- **Not enrolled = not protected.** Until enrolment finishes, links open
  without checks. The toolbar badge shows `SET`.
- **Extension unavailable.** If the extension is reloaded or crashes while a
  click is pending, the content script opens the link without a check rather
  than leave the user stuck.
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
