# Chrome compatibility report

**Chrome follow-up:** The user manually loaded and enrolled PhishGuard 0.1.0.
Installed Chrome clicked a harmless loopback fixture, and the backend recorded
`suspicious`, `warn`, score `50`, source `heuristic`, and trigger `click` for
device `Local Chrome QA` (verdict `1a77fefc-74c2-436f-bcb5-cea801c7116b`).
The browser integration denied observation of the extension warning page.
This verifies enrolment and the click-to-verdict path. Warning visuals and
real-site compatibility remain unverified. The original run is recorded below.

Date: 14 December 2026. Source/status definitions: LOCAL_QA_REPORT.md.
**Partially supported. Installed Google Chrome admin-console checks passed;
actual Chrome extension and real-website acceptance remain open.**

## Browsers actually used

| Browser | Local evidence |
|---|---|
| Installed Google Chrome 159.0.8154.58 | Codex Chrome integration, real HTTPS console setup/onboarding, all admin pages, forms, policy rules, feedback approval, mode changes/rollback, fractional settings save/restore; screenshots ending `-chrome.png` |
| Playwright bundled Chromium / Chrome for Testing 147.0.7727.15 | Built PhishGuard MV3 extension loaded in persistent test context; 27 E2E cases passed on controlled .test pages; this is not installed Google Chrome |
| Bundled Chromium without extension | 18 live admin-console screenshots at 1366 and 390 px; no page overflow or pageerror; mobile monitoring URL column 220 px after fix |

Actual Chrome's viewport override reported success but the DOM remained 1905
px wide, including after reload. The override was reset. That attempted mobile
capture is explicitly named `chrome-viewport-override-not-applied.png`; mobile
coverage is from bundled Chromium instead. Initial full-page Chrome capture
timed out; subsequent normal viewport captures succeeded.

## Actual Chrome extension blocker

The extension was built as `extension/dist` and
`extension/phishguard-extension-0.1.0.zip`. Access to `chrome://extensions` was
rejected by the browser security policy, which explicitly prohibited raw CDP,
alternate surfaces or indirect workarounds for the same action. No such
workaround was attempted. The user was asked to load the unpacked folder in a
dedicated profile. Completion/enrolment has not been confirmed.

Actual Chrome permissions, service-worker lifecycle/errors, popup, backend
traffic and policy synchronization are therefore **Blocked by the environment**
pending installation. Equivalent controlled bundled-Chromium functional tests
passed, but do not close that acceptance gate.

## Real website matrix

| Site | With the PhishGuard extension in actual Chrome |
|---|---|
| Google Search | Not tested — manual extension installation pending |
| Gmail | Not tested — also requires dedicated test mailbox and permission |
| Outlook Web | Not tested — also requires dedicated test mailbox and permission |
| GitHub | Not tested — extension installation pending |
| Wikipedia | Not tested — extension installation pending |
| Google Docs / Drive | Not tested — no personal documents accessed |
| Microsoft documentation | Not tested — extension installation pending |
| Long legitimate public URLs | Not tested in actual Chrome; synthetic URL parsing and model checks only |

No claims about private signed-in services, layouts, lag or request volume on
those services are made. Synthetic Gmail/Outlook/search wrappers passed in the
bundled browser. They are local look-alikes, not the actual services.

## Navigation coverage

| Flow | Request can precede verdict? | Local evidence |
|---|---|---|
| Intercepted left click, dynamic link, target=_blank, Ctrl/middle click | No for the destination when content interception applies | Passed bundled E2E |
| Known transparent wrappers | No for the unwrapped destination when intercepted | Passed local search/webmail fixtures |
| Synced administrator DNR block | Browser blocks before request | Passed bundled E2E; repeated events recorded |
| Typed/address-bar-style navigation | Yes | Passed fallback E2E; not universal pre-navigation protection |
| Server redirects | Yes; destination may receive request before verdict | Passed redirect and slow-destination E2E |
| Page script/window.open | Possibly | Passed controlled scripted navigation |
| Normal same-host links | Click interception skipped; fallback after start | Partially supported by implementation; dedicated exhaustive flow test not performed |
| SPA history.pushState routes | No check | Partially supported: documented coverage gap |
| Frame-only iframe navigation, downloads | No check | Partially supported: documented coverage gaps |
| Context menu, external-app links, back/forward | Fallback may apply after start | Not tested locally as distinct flows |

The content script observes links and cancels supported clicks; it does not
rewrite page markup. Warn/block caching was removed and actual clicks receive
their own check; prefetch may add a separate record. Existing allow-cache and
periodic policy-sync limitations remain. This is not universal pre-navigation
protection.

Browser/server normalization differences were investigated with controlled
literal URLs (url-parity.json): browser escaping of `<` and query apostrophes
can change lexical feature values. The original 6,000-URL corpus was not in
this checkout and was not rerun. No feature-schema or trained-model behavior
was silently changed to conceal that limitation.
