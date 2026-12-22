# Known limitations

What this release does not do, or does only partly. Each item says what it means
in practice.

## Detection

- **No shipped model meets the detection targets.** The best one,
  `xgb-multisource-v1`, caught 67.1% of phishing links on independent data
  while warning on 1.50% of legitimate links (targets: over 90% and under 1%).
  It catches far fewer phishing home pages (45.7%) than phishing links with a
  path (79.6%). A fresh install turns it on in warnings-only mode with a
  stricter threshold (98 instead of 88.10), which makes false warnings rarer
  (about 0.2% of ordinary legitimate pages) and catches about half of phishing
  links. See the [model card](MODEL_CARD.md#the-threshold-used-at-install).
  These figures come from the round-5 evaluation (written into the model's
  `metrics.json` by that run); PhishGuard shows them as reported and has no
  measurement on real company traffic. That run's full evaluation and dataset
  audit reports are not included in this package; `metrics.json` holds its
  figures. The later Round 6 comparison, on a different independent set,
  measured v1 at 65.7% of phishing links caught and 2.1% of legitimate links
  warned at the same threshold, and 4.6% of popular sites' home pages warned
  ([Round 6 results](../training/round6/README.md#results-and-release-gate)).
- **The XGBoost model warns on some popular and small legitimate sites.** On a
  hand-picked set of 116 hard legitimate links it warned on 10.3%, including
  Google Docs and Drive links, Zoom, Apple sign-in, a bank's online banking page
  and link shorteners, and on 12.4% of a set of developer links from GitHub
  lists (mostly small projects' API and documentation pages on new top-level
  domains). Those figures are at the suggested 88.10. Add such
  hosts to the allow list if you lower the threshold.
- **`lr-baseline-v1` is not fit for production.** It warned on 85.5% of the
  round-5 independent legitimate links, and on every one that had a path or
  query. It is kept for comparison only.
- **Several public data sources could not be reached** from the training
  environment (Kaggle, Mendeley, UCI, OpenPhish, PhishTank, the Tranco list and
  the Common Crawl index API), so the model was trained without them and its
  legitimate data leans on one Common Crawl snapshot.
- **The heuristic rules miss most phishing.** On the same evaluation they warned
  on only 12–13% of recent phishing URLs, with a false-positive rate of
  0.5–0.9%. Treat their scores as rule weights, not probabilities.
- **The legitimate evaluation sets are proxies.** No formally labelled
  legitimate URL dataset could be reached, so the independent sets are pages
  from a separate Common Crawl snapshot and links from curated GitHub lists.
  A page being crawled does not prove it is safe. The phishing lists' per-URL
  dates are not all known.
- **The URL is the only input.** PhishGuard never visits the page, so it cannot
  see page content, certificates, domain age or hosting. A clean-looking URL on a
  freshly registered domain, or a compromised legitimate site, will usually be
  rated low risk.
- **A low score is not a guarantee.** The console and the warning page say so.
- **Brand checks use a fixed list** (`brands.json`). Brands not on it get no
  look-alike protection. Editing the list changes feature values, which matters
  once a model is trained (see ML_TRAINING_HANDOVER.md).
- **False positives are likely** for URLs with long random-looking paths,
  login words on unusual domains, or high-abuse TLDs. Administrators can allow
  hosts, and users can report false positives.

## Browser extension

- **Chromium browsers only** (Chrome 116 or later). Only Chrome's bundled
  Chromium was tested. Edge, Brave and others were not.
- **Real Gmail and Outlook on the web were not tested** (they need signed-in
  mailboxes). Their link wrappers are unwrapped, and tested on local look-alike
  pages, but changes on those sites could break link interception there. The
  navigation fallback still checks the destination, after the request has
  started.
- **Google Search results now go through an opaque redirect**
  (`/goto?url=<token>`, seen on a real results page on 13 December 2026), so
  their destination is checked only after Google forwards the browser. If
  Google forwards with an HTTP redirect, the check now starts at the redirect
  (since 14 December 2026), usually before the destination renders; the request
  to the destination is still sent. Real Google Search was not tested with the
  extension. See BROWSER_LIMITATIONS.md.
- **Some navigations are checked only after the browser starts loading them:**
  typed addresses, bookmarks, links opened from other apps, redirects, and
  anything the click handler cannot see. A warning still replaces the page, but
  the site may already have received the request. Admin block rules are the
  exception: the browser enforces them before any request.
- **Not tested:** single-page app navigation, links inside iframes, the context
  menu "Open link in new tab", downloads, incognito windows.
- **The user can disable or remove the extension** unless it is force-installed
  by policy. Managed installation is documented but was not tested.
- **The full URL, including its query string, is sent to the PhishGuard
  server** so it can be analysed. The server stores only a sanitised form
  (query values and token-like path segments replaced by `[redacted]`) and a
  fingerprint. The full URL reaches the server's memory and passes through the
  gateway, which logs paths without query strings.
- **Not enrolled means not protected.** The badge shows `SET`, and no checks
  happen until enrolment.
- **The browser allows about 4,500 admin block rules** in the extension's
  dynamic rule set. Beyond that, extra rules are enforced by the server check
  only.

## Server and deployment

- **One application process** (`uvicorn --workers 1`). Throughput beyond a
  small organisation was not measured. No load tests were run.
- **When Redis is down**, caching is skipped and rate limits fall back to a
  per-process counter. Counts are not shared across workers or retained through
  a process restart; the supported deployment uses one worker.
- **No multi-factor sign-in or single sign-on** for the console. Passwords,
  lockout and short sessions only.
- **HTTP to HTTPS redirect assumes port 443.** With a custom HTTPS port,
  visitors on HTTP are sent to the default port; give users the full `https://`
  address instead.
- **Self-signed certificate by default.** Browsers and the extension will
  reject it until it is trusted or replaced (INSTALLATION.md shows both).
- **Windows Docker Desktop installation was locally verified** on 14 December
  2026, including migrations, secure setup, both models and a fresh-volume smoke
  run. Actual Chrome extension and real-site acceptance are still pending.
  See the [test report](TEST_REPORT.md). Native Windows
  POSIX-permission/symlink tests need the Linux runtime; macOS was not tested.
- **A build on a network without HTTPS inspection was not observed.** Here the
  build needed only the network's CA certificate in `deploy/certs/`, which is
  supported and documented.
- **No high availability, no automatic backups.** Backup and restore commands
  are documented.

## Threat feeds

- **PhishTank and OpenPhish were never contacted.** Parsers are tested with
  fixtures. Both feeds are off by default and their terms of use are for your
  organisation to accept.
- **Feed downloads use validated numeric addresses** for their connections,
  retain hostname-based TLS validation, and reject private answers and redirects.
  Environment proxies are not used by feed downloads; deployments that require
  an outbound proxy need a separately reviewed transport.
- **Only an exact URL match applies the feed action** (block by default). A
  match on the host name alone raises the risk to at least Suspicious, but not
  on trusted brand domains, so other paths on a phishing host are warned about
  rather than blocked.

## Models and retraining

- **The shipped model can over-warn on popular domains.** In the Round 6
  Majestic sample, v1 flagged 86.87% of the 716 retained .net home pages at its
  suggested warning threshold. V2 reduced warnings on that subset and
  increased them across the overall Majestic sample, so v2 was not shipped.
  This is one reason a fresh install uses a stricter threshold.
  [Round 6 results](../training/round6/README.md#results-and-release-gate)
- **Built-in retraining runs from the command line only.** `phishguard
  retrain` trains (five algorithms) and registers; the console shows the job but
  cannot start training. Console feedback alone is rarely enough to train on, so
  a base dataset is normally needed. On synthetic data it produces trivially
  perfect metrics, which says nothing about real performance.
- **Legacy threat-feed rows without original feature vectors are excluded from
  training exports** until the feed is synced again. New syncs capture features
  before URL redaction without storing the raw URL (migration 0005).
- **Three model formats load:** scikit-learn linear models in skops,
  scikit-learn trees in PhishGuard tree JSON, and XGBoost JSON. LightGBM,
  CatBoost, ONNX and `HistGradientBoostingClassifier` need a new engine (in
  round 5, LightGBM and histogram gradient boosting scored within 0.3 points of
  XGBoost on validation, so nothing was lost by not adding one)
  (MODEL_INTEGRATION.md). `phishguard-pipeline manifest` writes skops manifests
  only; use the kit's `make_manifest.py` for the other formats.
- **Tree path contributions are not SHAP values.** Random forest and gradient
  boosting models are explained with per-link path contributions, which add up
  to the score but can split credit unevenly between features that work
  together. XGBoost models get exact TreeSHAP values.
- **Suggested thresholds are applied only on request.** A model's recommended
  thresholds appear on the Models page and are applied by the setup panel, or
  when the administrator ticks the option while activating. Rolling back
  restores the thresholds in effect before that activation; switching models
  with **Activate** on another row does not.
- **Monitoring mode counts are this server's own records.** The "Model results
  on your traffic" panel counts verdicts stored with a model result; cached
  verdicts and checks made before activation are not scored retroactively.
  A link the model flags in monitoring mode is not proof of phishing.
- **Warnings-only mode still warns on false positives.** At the install
  threshold of 98 it warned on about 0.2% of independent legitimate pages and
  2% of home pages in a December 2026 crawl; at 88.10, on 1.50% of independent
  legitimate links. Employees see those warnings and can continue.
- **Verdict history shows a browser's name, not a signed-in person.** Staff do
  not sign in to the extension. An administrator can rename each browser to
  its user; on a shared computer the name covers everyone who uses it.
- **xgboost-cpu has no macOS wheel.** The server image is Linux; training on
  macOS needs the `xgboost` package of the same version.
- **Model metrics are not verified for externally trained models.** They come
  from the manifest. Built-in retraining writes metrics it measured itself.
- **The extension does not send fragments or user names and passwords**, so a
  model trained on raw URLs would see features at check time that differ from
  training. The ML training kit featurises in the extension's form by default.
- **SHAP for scikit-learn models needs an extra package** not included in the
  default image, and no scikit-learn tree model loads from skops anyway, so in
  practice it is unused. XGBoost's SHAP values need no extra package.

## Not included

- The optional URL sandbox (see `sandbox/README.md`).
- Email gateway scanning, takedown requests, and any reporting to third parties.
