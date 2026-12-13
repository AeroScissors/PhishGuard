# Final report

PhishGuard, `develop` branch, 13 December 2026. Nothing has been merged into
`main`. Test evidence is in [TEST_REPORT.md](TEST_REPORT.md); everything marked
complete below was built and exercised by at least one of those runs.

**This is not a production-readiness claim.** The detection rules have never
been measured on real data, no model exists, and several environments were not
tested (see "Unverified").

## Complete

| Area | What was delivered | Evidence |
|---|---|---|
| Repository | Monorepo, `develop` branch, one commit per component | Git history |
| Feature schema | 35 deterministic URL features, version 1.0.0, documented with exact names, order and types; the URL is never fetched | 98 detection tests |
| Heuristic engine | Weighted rules with feature, value, contribution and explanation per signal; configurable thresholds; risk levels separate from actions; low risk never presented as safe | Detection and backend tests |
| Provider interface | Heuristic, scikit-learn and test-only mock providers; mock refused in production | Detection and backend tests |
| Model registry | Manifest validation, SHA-256 check, skops only (pickle refused), schema compatibility, confirmed activation, rollback, deactivation, load-failure fallback, no model at start | Backend tests with `DummyClassifier` fixtures |
| API | Setup, sign-in with CSRF, roles, lockout, device enrolment, key rotation and revocation, checks, policy order, conflicts, cache with invalidation, rate limits, audit log, retention, reports, exports | 60 backend tests on PostgreSQL and Redis |
| Threat intelligence | PhishTank and OpenPhish providers, offline fixture feed, address checks, size limits; feeds off by default | 8 tests with fixtures |
| Browser extension | Clicks, new tabs, Ctrl and middle clicks, dynamic links, typed addresses, redirects, browser-enforced block rules, warning page without loops, false-positive reports, offline labelling | 14 unit tests, 12 real-Chromium end-to-end tests |
| Admin console | All pages listed in the brief; not-trained and "Training not configured" states; no fabricated metrics | 14 unit tests, render check of every page through the gateway |
| Deployment | Docker Compose with generated secrets and certificate, no exposed database, read-only containers, HTTPS gateway with security headers, smoke test | Fresh-clone build and smoke test passed |
| Model handover | Pipeline CLI (schema, featurise, manifest, check), dataset export from approved feedback, handover document | Pipeline tests, backend export tests |
| Documentation | README and the 12 documents in `docs/` | This folder |

## Partial

- **Retraining:** prepares labelled datasets only. Training is not built in
  (by design, per the brief) and shows "Training not configured" unless an
  external command is set.
- **Explanations for trained models:** coefficient or global-importance
  explanations work without extra packages; SHAP support is coded but `shap` is
  not in the default image and was not exercised.
- **Extension coverage:** the flows above work; single-page app navigation,
  iframes, the context menu, downloads and incognito are not handled specially
  or not tested. See [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md).
- **Sandbox:** design requirements written (`sandbox/README.md`); the feature is
  off and cannot be enabled, because its isolation could not be verified here.

## Unverified

- Detection quality on real traffic: no precision, recall or false positive
  rate is known.
- Real Gmail, Outlook web and Google search pages.
- Microsoft Edge and other Chromium browsers; managed installation by policy.
- Windows and macOS Docker hosts.
- Image builds on a machine with direct internet access (builds here needed a
  proxy workaround that is not in the repository).
- Live PhishTank and OpenPhish downloads.
- Performance under load; more than one application process.

## Deferred

- Training a model (out of scope; handover documented).
- The URL sandbox.
- Multi-factor sign-in and single sign-on for the console.
- Publishing the extension to the Chrome Web Store or Edge Add-ons, which needs
  the organisation's own developer account and acceptance of store terms.
- Enabling real threat feeds, whose terms are for the organisation to accept.

## Issues found and fixed during verification

- The brand list was missing from the repository because of an over-broad
  `.gitignore` rule; a fresh install would have failed every check. Fixed and
  re-verified from a fresh clone.
- API responses carried the console's Content Security Policy twice. The gateway
  now adds page headers only to console responses.
- The extension's unit test run also picked up the end-to-end spec, and its
  `test:e2e` script pointed at a missing config file. Both fixed.

## Before using in production

1. Run the extension against the real webmail and search sites your staff use.
2. Collect a few weeks of verdicts with Warn instead of Block, review false
   positives, and tune thresholds and allow lists.
3. Replace the self-signed certificate and deploy the extension by policy.
4. Decide on threat feeds and accept their terms if you want them.
5. Set up backups of the database and the secrets volume.
