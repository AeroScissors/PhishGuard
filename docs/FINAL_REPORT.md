# Final report

PhishGuard, `develop` branch, 14 December 2026. Nothing has been merged into
`main`. Test evidence is in [TEST_REPORT.md](TEST_REPORT.md); everything marked
complete below was built and exercised by at least one of those runs.

**This is not a production-readiness claim.** No shipped model meets the
detection targets, the heuristic rules catch only a small share of phishing on
independent data, and several environments were not tested (see "Untested" and "Unverified").

## Fifth round: trained XGBoost model (13-14 December 2026)

### Tested

- Dataset from seven reachable public sources (URL text only), cleaned,
  deduplicated, capped per site, split by registrable domain, with independent
  sets that share no site with the training data.
- Logistic regression, random forest, extra trees, scikit-learn gradient
  boosting, histogram gradient boosting, XGBoost and LightGBM trained and
  compared on validation; XGBoost selected by a rule fixed in advance.
- Feature schema 1.1.0 (63 features) with exact training-serving parity;
  schema 1.0.0 models still load.
- `xgb-multisource-v1` shipped, registered, not active; plain-English
  per-link explanations from TreeSHAP; activation with the model's suggested
  thresholds (optional, audited); rollback.
- `phishguard retrain --algorithm xgboost` on real labelled URLs, with the
  comparison against the active model; never activates.
- Docker clean install and smoke test; all suites (see TEST_REPORT.md).

### Untested

- The XGBoost model with real Gmail, Outlook Web or Google Search.
- Docker on Windows or macOS.
- Real company traffic.

### Partial

- Detection targets not met: 67.1% of independent phishing caught at a 1.50%
  legitimate warning rate. The model is not activated by default.
- Kaggle, Mendeley, UCI, OpenPhish, PhishTank, Tranco and the Common Crawl
  index API could not be reached, so their data is not used.

### Deferred

- Activation decision for `xgb-multisource-v1` (product owner).
- Merge to `main`.

## Fourth round: tree models and lr-multisource-v2 review (13 December 2026)

### Tested

- **Tree models without pickle:** random forest, extra trees and gradient
  boosting are saved as `phishguard_tree_json`, which the server reads as data
  and evaluates in plain Python. XGBoost is saved as its own JSON model, whose
  structure is checked before it is loaded. Binary model files are refused, and
  the skops trusted-type list is unchanged. Every JSON model carries
  verification samples that are recomputed at registration, at activation and
  on every load, so a model whose file was changed or rewritten together with
  its hash is refused.
- **Explanations:** XGBoost verdicts use TreeSHAP values; the other tree models
  use per-tree path contributions (exact, but not SHAP). Logistic regression is
  unchanged. The 35-feature schema and the API are unchanged; the models list
  gains three additive fields.
- **Suggested thresholds:** chosen on validation sites only, shown in the
  console and never applied automatically.
- **Retraining:** `phishguard retrain --algorithm` covers all five algorithms
  with a train, validation and test split by site, and reports results by
  source and by URL shape. An XGBoost retrain ran inside the clean Docker install
  and was registered but not activated.
- **Training kit 2.0.0:** XGBoost by default, dataset audit, feature ablation,
  a choice for URLs without a scheme, and the Kaggle notebook updated; checked
  on synthetic data (see TEST_REPORT.md).
- **Evaluation of lr-multisource-v2:** see TEST_REPORT.md and
  `EVALUATION_AND_BIAS.md`. It warns on far fewer legitimate links than
  lr-baseline-v1, but catches less than half of the phishing list at 0.5.

### Untested

- A real Kaggle run of the kit and training on real data.
- Tree models with real Gmail, Outlook Web or Google Search.
- xgboost on macOS and Docker on Windows.

### Partial

- One end-to-end test is flaky (it failed in three slower runs and passed in
  the last two full runs); see TEST_REPORT.md.
- `model_pipeline` still writes manifests for skops models only; use the
  kit's `make_manifest.py` for tree models.

### Deferred

- Activating any model, which is the administrator's decision. lr-multisource-v2
  was not added or activated.
- HistGradientBoosting and LightGBM.
- Merging into `main`.

## Third round: lr-baseline-v1 model (13 December 2026)

### Tested

- **Model integration:** the `lr-baseline-v1` artifact matches its manifest
  hash and the feature schema, contains only trusted types, uses the server's
  pinned scikit-learn and skops versions, and passes the server's validation.
  Registration, activation, inference, explanations (`linear_contribution`),
  warnings and blocks, admin verdicts, cache invalidation and rollback are
  covered by backend tests, by two new end-to-end browser tests, and by the
  smoke test on a clean Docker install.
- **Clean install:** the model is in `models/`, copied into the image, checked
  again and registered at start-up, never activated. A no-cache Docker Compose
  build followed by the README's steps worked, and the smoke test activated the
  model, checked a link with it and rolled back.
- **Built-in retraining:** `phishguard retrain` trains a logistic regression from
  approved console feedback, enabled threat feeds and an optional base dataset,
  splits by site, writes measured metrics, and registers under a new id without
  activating. It ran inside the container on synthetic data.
- **Independent evaluation:** see TEST_REPORT.md. The model caught 94–96% of
  recent public phishing URLs but warned on 87–93% of a proxy set of real
  legitimate links, and on all of those with a path or query. The heuristic
  rules warned on 0.5–0.9% of the legitimate links and caught 12–13% of the
  phishing ones.

### Untested

- The model with real Gmail, Outlook Web or Google Search.
- Retraining on real feedback or a live feed; a Kaggle run of the kit.
- Evaluation against a recent, formally labelled legitimate URL dataset (none
  was reachable); the dates of the phishing list.

### Partial

- **Retraining** trains logistic regression only, from the server's command
  line. The console shows its jobs and the command but cannot start it.
- **The shipped model** is integrated but not recommended for production.

### Deferred

- A better model trained with legitimate deep links (the ML developer's next
  step), and the decision to activate any model in production.
- Merging into `main`.

## Second review (13 December 2026)

A second engineering and security review against the original brief. Every
fix below has a regression test that was run against the old code first and
failed there, except where noted. Details and numbers are in
[TEST_REPORT.md](TEST_REPORT.md).

### Tested and fixed

| Item | Finding | Fix |
|---|---|---|
| 1. Docker build on a clean computer | The build only worked here through changes outside the repository; Python dependencies were not pinned | Exact versions in `deploy/backend/constraints.txt`; a documented `deploy/certs/` folder for company HTTPS-inspection CAs. A clean copy built and passed the smoke test with only the network's CA added |
| 2. Messaging failure | When the content script could not reach the background worker (extension reloaded or updated, messaging throws or refuses), the click was cancelled and nothing happened | The link now opens normally and the fallback checks it. 2 of the 3 new tests failed before (rejects already worked) |
| 3. Same-site wrappers | A search page's own `/url?q=` link was not checked at click time because it pointed at the same site | Known wrappers are checked by destination |
| 3. Slow checks | A slow check for an earlier page could replace the page the user had moved on to with a warning | Each tab tracks its newest navigation; stale results are dropped unless the tab is still on that site |
| 3. Temporary allows | Continue past a browser-enforced block left the temporary rule in place indefinitely | The rule ends when the page loads, the tab closes or after 30 seconds; stale rules are swept every minute |
| 3. Temporary list rules | Cached verdicts on the server and block rules in browsers outlived a list rule's expiry | Cache time is capped at the next expiry; the rule version changes when a rule expires |
| 5. Policy changes and caches | Server-side changes already cleared the server cache; the extension's own cache did not know about them | The server publishes a policy version; the extension clears its cache when it changes. Backend tests cover the version; the extension side has no dedicated end-to-end test |
| 6. Blocked events in the console | Repeat attempts were hidden by the extension's cache, and blocks enforced by the browser were never recorded | Warn and block verdicts are cached 5 seconds at most; browser-enforced blocks are reported to the server |
| 4. Webmail and search | Look-alike Gmail-style and Outlook Safe Links pages, and a script-opened link, work | Tests added (these passed before too) |
| 7. Security and dependencies | No known vulnerable packages (pip-audit, npm audit); no secrets or personal data in the repository; security headers present; stored URLs sanitised | Privacy of URLs in transit and dependency checks documented in SECURITY.md |

### ML training kit

`ML_TRAINING_KIT.zip` (built by `scripts/build_ml_training_kit.py` from
`ml_training_kit/`) holds the server's own feature code copied unchanged with a
parity check, feature schema 1.0.0 as JSON, pinned dependencies,
`ML_TRAINING_HANDOVER.md`, `MODEL_INTEGRATION_SPEC.md` (artifact format,
manifest, registration and activation, explainability, retraining), an example
input, featurise / train / manifest / verify / predict scripts and a Kaggle CPU
notebook. It was tested in a fresh Python 3.12 environment with a constant-answer
fixture. **No model was trained and no metrics exist.**

### Untested

- Real Gmail and Outlook on the web: they need signed-in mailboxes, and no
  account was used. Only look-alike pages were tested.
- Real Google Search with the extension loaded. One results page was loaded
  without the extension and showed that results now use an opaque
  `/goto?url=` redirect, which the extension can only check after Google
  forwards the browser.
- The Kaggle notebook on Kaggle itself (its cells ran in a simulated layout).
- A Docker build on a network without HTTPS inspection.

### Partial

- Google's new `/goto` redirect is handled only by the after-navigation
  fallback.
- The extension's cache clearing on policy change has no end-to-end test.

### Deferred

- Model training and evaluation (by request).
- Merging into `main`.

## Complete

| Area | What was delivered | Evidence |
|---|---|---|
| Repository | Monorepo, `develop` branch, one commit per component | Git history |
| Feature schema | 35 deterministic URL features, version 1.0.0, documented with exact names, order and types; the URL is never fetched | 104 detection tests (including the training kit parity test) |
| Heuristic engine | Weighted rules with feature, value, contribution and explanation per signal; configurable thresholds; risk levels separate from actions; low risk never presented as safe | Detection and backend tests |
| Provider interface | Heuristic, scikit-learn and test-only mock providers; mock refused in production | Detection and backend tests |
| Model registry | Manifest validation, SHA-256 check, skops only (pickle refused), schema compatibility, confirmed activation, rollback, deactivation, load-failure fallback, no model at start | Backend tests with `DummyClassifier` fixtures |
| API | Setup, sign-in with CSRF, roles, lockout, device enrolment, key rotation and revocation, checks, policy order, conflicts, cache with invalidation, rate limits, audit log, retention, reports, exports | 68 backend tests on PostgreSQL and Redis |
| Threat intelligence | PhishTank and OpenPhish providers, offline fixture feed, address checks, size limits; feeds off by default | 8 tests with fixtures |
| Browser extension | Clicks, new tabs, Ctrl and middle clicks, dynamic links, typed addresses, redirects, same-site wrappers, browser-enforced block rules and their recording, warning page without loops, false-positive reports, offline labelling, messaging failures, stale checks | 26 unit tests, 22 real-Chromium end-to-end tests |
| Admin console | All pages listed in the brief; not-trained state and retraining jobs; no fabricated metrics | 14 unit tests, render check of every page through the gateway |
| Deployment | Docker Compose with generated secrets and certificate, no exposed database, read-only containers, HTTPS gateway with security headers, smoke test | Fresh-clone build and smoke test passed |
| Model handover | Pipeline CLI (schema, featurise, manifest, check), dataset export from approved feedback, handover document, ML training kit | Pipeline tests, backend export tests, kit tests |
| Documentation | README and the 12 documents in `docs/` | This folder |

## Partial

- **Retraining:** the console prepares labelled datasets; `phishguard retrain`
  trains and registers logistic regression models from the command line (third
  round).
- **Explanations for trained models:** coefficient or global-importance
  explanations work without extra packages; SHAP support is coded but `shap` is
  not in the default image and was not exercised.
- **Extension coverage:** the flows above work; Google Search's `/goto`
  redirect is checked only by the fallback; single-page app navigation,
  iframes, the context menu, downloads and incognito are not handled specially
  or not tested. See [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md).
- **Sandbox:** design requirements written (`sandbox/README.md`); the feature is
  off and cannot be enabled, because its isolation could not be verified here.

## Unverified

- Detection quality on real traffic: no precision, recall or false positive
  rate is known.
- Real Gmail and Outlook web pages; real Google Search with the extension loaded.
- Microsoft Edge and other Chromium browsers; managed installation by policy.
- Windows and macOS Docker hosts.
- Image builds on a network without HTTPS inspection.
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
