# Acceptance checklist

> Later independent Windows results and remaining gates:
> [local acceptance checklist](../local-acceptance/FINAL_ACCEPTANCE_CHECKLIST.md).
> The checklist below records the earlier development run.

Every mandatory requirement of the original Cehpoint brief, checked against the
`develop` branch on 14 December 2026. Status words:

- **Done**: built and exercised by a test or a recorded run in
  [TEST_REPORT.md](TEST_REPORT.md).
- **Partial**: built, but part of it is missing or works only in some cases.
- **Not verified**: built, but this environment could not test it.
- **Deferred**: not built, by decision.
- **Changed**: the requirement was later changed by the product owner.

This is not a production-readiness claim. See "Before using in production" in
[FINAL_REPORT.md](FINAL_REPORT.md).

## Brief section 2: model training restriction

| Requirement | Status | Evidence |
|---|---|---|
| No training, no datasets, no fabricated metrics in the first phase | Changed | The product owner later asked for training (rounds 3 to 5). Every metric shown comes from a recorded run; the console labels manifest metrics as reported by the training run, not measured by PhishGuard |
| Heuristic scores never shown as probabilities | Done | `score_type` on every verdict; console and warning page label rule scores; format tests |
| "Not trained — heuristic protection active." until a model is active | Done | Status text in API, console header and dashboard; smoke test |

## Section 4: repository

| Requirement | Status | Evidence |
|---|---|---|
| Monorepo, dedicated branch, nothing pushed to `main` | Done | All work on `develop`; `main` unchanged |
| Logical commits | Done | Git history |

## Section 5: feature extraction

| Requirement | Status | Evidence |
|---|---|---|
| All listed features, public suffix list, IDN, IPv4/IPv6, malformed URLs | Done | 63 features, schema 1.1.0; 127 detection tests |
| Versioned schema shared with training | Done | `detection/`, schema JSON, training kit parity test; Chromium URL parity run (5,996 of 6,000 identical, 5,999 same decision) |
| Never visits the URL | Done | Detection code has no network calls; documented |

## Section 6: rule-based engine

| Requirement | Status | Evidence |
|---|---|---|
| Feature, value, contribution and explanation per signal | Done | Verdict detail "Why" table; detection tests |
| No single weak signal is decisive; signals combined | Done | Rule weights and tests |
| Low / Suspicious / High / Unknown, separate from Allow / Warn / Block | Done | API, Settings, tests |
| Configurable thresholds | Done | Settings page; backend tests |
| Low risk never presented as safe | Done | Warning page and console wording |
| Detection quality | Partial | Rules caught 11.4% of independent phishing at 0.55% legitimate warnings |

## Section 7: model integration

| Requirement | Status | Evidence |
|---|---|---|
| Heuristic, scikit-learn and test-only mock providers | Done | Provider tests; mock refused in production |
| Registry fields, compatibility validation, activation, rollback | Done | Backend tests; live verification 37 + 9 checks; fresh-install smoke test |
| No untrusted pickle or joblib; integrity checks | Done | skops trusted types, data-only tree JSON, checked XGBoost JSON, SHA-256 and verification samples on every load |
| Starts and works with no model | Done | Fresh install starts in heuristic mode |
| Mock never silently enabled | Done | Settings refuse to load with the mock in production |
| Recommended model and validated thresholds (round 6) | Done | `xgb-multisource-v1` bundled and recommended; setup panel applies 88.10 and 98.41 |
| Monitoring and warnings-only start, no silent blocking (round 6) | Done | Activation cannot choose blocking; blocking needs a second confirmed step; backend, console and end-to-end tests |
| Model meets 90% caught at under 1% legitimate warned | Partial | 67.1% at 1.50% on independent data (round-5 evaluation) |

## Section 8: REST API

| Requirement | Status | Evidence |
|---|---|---|
| Documented, versioned endpoints (check, feedback, health, verdicts, analytics, devices, policies, lists, models, reports, retraining) | Done | [API.md](API.md); route authorisation map |
| Device API keys (hashed), admin sign-in, roles, CSRF | Done | Backend tests |
| Validation, rate limiting, caching, pagination, filtering, structured errors | Done | Backend tests |
| Audit log; key revocation and rotation; health and readiness | Done | Backend tests; smoke test |
| Source of each decision distinguished | Done | `decision_source`, `detection_mode` on every verdict |
| Block over allow, conflicts shown, caches invalidated | Done | Backend tests; live verification in all three model modes |

## Section 9: threat intelligence

| Requirement | Status | Evidence |
|---|---|---|
| Modular providers (PhishTank, OpenPhish), scheduled and manual sync, storage, dedupe, timestamps, attribution, freshness, errors | Done | 8 tests with fixtures; dashboard freshness |
| Optional and offline-safe; fixtures labelled | Done | Feeds off by default; fixture labelled "synthetic" |
| Live PhishTank and OpenPhish downloads | Not verified | Not reachable from this environment; their terms are for the organisation to accept |

## Section 10: browser extension

| Requirement | Status | Evidence |
|---|---|---|
| MV3 extension, enrolment, checks before navigation for clicks, new tabs, modified clicks, dynamic links | Done | 27 real-Chromium end-to-end tests; 10 repeated runs with no failure |
| Warning page with host, risk, reasons, source, back, report, continue only if allowed | Done | End-to-end tests |
| Timeouts and outages never treated as a pass; offline behaviour configurable | Done | End-to-end tests |
| Declarative block rules synced | Done | End-to-end tests |
| Redirects and typed addresses | Partial | Checked as the navigation starts (redirects now at redirect time); the request may already be sent. [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md) |
| Does not break Gmail, Outlook Web, Google Search | Not verified | Look-alike pages tested; the real sites need signed-in accounts, and Google is not reachable here |
| Single-page apps, iframes, context menu, downloads | Partial | Documented as not checked or not tested |
| Minimal permissions | Done | Permissions table in [EXTENSION.md](EXTENSION.md); `webRequest` added this round, read-only |
| Edge and managed installation | Not verified | Documented only |

## Section 11: admin console

| Requirement | Status | Evidence |
|---|---|---|
| Dashboard, verdict history with detail, lists, false-positive review and export, devices, models, retraining, reports, settings | Done | 19 console unit tests; screenshots of every page at desktop and phone width (`final/screenshots/`) |
| Responsive and consistent | Done | Review this round found and fixed six layout or labelling defects; no page wider than the screen at 390 px |
| Never fake ML metrics; empty model state | Done | Metrics labelled by source; empty state tested |
| Retraining: datasets, CLI, job lifecycle, explicit approval to activate | Done | `phishguard retrain` tested on real data; activation needs confirmation |
| Console starts training jobs | Partial | Training runs from the server command line only |

## Section 12: sandbox

| Requirement | Status | Evidence |
|---|---|---|
| Disabled by default; not enabled without verified isolation | Done (feature deferred) | Settings shows it off; `sandbox/README.md` lists the isolation requirements |

## Section 13: security and privacy

| Requirement | Status | Evidence |
|---|---|---|
| Password hashing, sessions, HTTPS, CSRF, CORS, headers, validation, URL sanitising, retention | Done | Backend tests; gateway headers checked on the fresh install |
| No secrets in repository, logs or reports | Done | Generated secrets; scratch CA kept out of git |
| Code and dependency audit | Done | Ruff with security rules clean; pip-audit and npm audit clean |

## Section 14: installation

| Requirement | Status | Evidence |
|---|---|---|
| `git clone` + `docker compose up -d --build`; migrations, health checks, secure first admin | Done | Fresh clone, no-cache build, smoke test 30 of 30 |
| No exposed database or Redis ports; no hard-coded credentials | Done | Only the gateway publishes ports |
| Bundled trained model available without training | Done | Both models installed at start-up on the fresh install |
| Linux and Windows instructions; backups | Done (Windows not verified) | [INSTALLATION.md](INSTALLATION.md) |
| Extension ZIP, manual and managed deployment docs | Done | `phishguard-extension-0.1.0.zip`; [EXTENSION.md](EXTENSION.md) |

## Sections 15 to 18: testing, documentation, definition of done

| Item | Status | Evidence |
|---|---|---|
| Backend, extension, console and security tests run for real | Done | [TEST_REPORT.md](TEST_REPORT.md) |
| Mocked and real tests kept apart | Done | TEST_REPORT "Mocked versus real" |
| All 13 required documents | Done | `docs/` |
| Definition of done 1 to 15 | Done, except item 4 for real webmail and search sites (not verified) | This checklist |
