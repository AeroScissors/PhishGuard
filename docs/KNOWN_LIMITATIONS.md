# Known limitations

What this release does not do, or does only partly. Each item says what it means
in practice.

## Detection

- **The shipped model is not fit for production.** `lr-baseline-v1` warned on
  87–93% of a set of real legitimate links, and on every one that had a path or
  query, while catching about 95% of recent phishing URLs. It is registered but
  not active. Retrain it with legitimate deep links before relying on it.
- **The heuristic rules miss most phishing.** On the same evaluation they warned
  on only 12–13% of recent phishing URLs, with a false-positive rate of
  0.5–0.9%. Treat their scores as rule weights, not probabilities.
- **The legitimate evaluation set is a proxy.** No recent, formally labelled
  legitimate URL dataset could be reached from the test environment, so it was
  built from links in curated GitHub lists (developer-heavy, 14% github.com).
  The phishing list's per-URL dates and overlap with the training data are not
  known.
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
  their destination is checked only by the fallback, after Google forwards the
  browser. See BROWSER_LIMITATIONS.md.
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
- **Rate limits are off when Redis is down**; checks continue without the cache.
- **No multi-factor sign-in or single sign-on** for the console. Passwords,
  lockout and short sessions only.
- **HTTP to HTTPS redirect assumes port 443.** With a custom HTTPS port,
  visitors on HTTP are sent to the default port; give users the full `https://`
  address instead.
- **Self-signed certificate by default.** Browsers and the extension will
  reject it until it is trusted or replaced (INSTALLATION.md shows both).
- **Tested on Linux only.** The Windows instructions follow Docker Desktop's
  normal behaviour but were not run.
- **A build on a network without HTTPS inspection was not observed.** Here the
  build needed only the network's CA certificate in `deploy/certs/`, which is
  supported and documented.
- **No high availability, no automatic backups.** Backup and restore commands
  are documented.

## Threat feeds

- **PhishTank and OpenPhish were never contacted.** Parsers are tested with
  fixtures. Both feeds are off by default and their terms of use are for your
  organisation to accept.
- **A DNS rebinding race remains possible** between the feed address check and
  the download. Only administrators can add feeds, which limits the exposure.
- **Only an exact URL match applies the feed action** (block by default). A
  match on the host name alone raises the risk to at least Suspicious, but not
  on trusted brand domains, so other paths on a phishing host are warned about
  rather than blocked.

## Models and retraining

- **Built-in retraining runs from the command line only.** `phishguard
  retrain` trains (five algorithms) and registers; the console shows the job but
  cannot start training. Console feedback alone is rarely enough to train on, so
  a base dataset is normally needed. On synthetic data it produces trivially
  perfect metrics, which says nothing about real performance.
- **Threat-feed rows in exported datasets are computed from sanitised URLs**,
  so some of their features differ from what the server computes at check time.
- **Three model formats load:** scikit-learn linear models in skops,
  scikit-learn trees in PhishGuard tree JSON, and XGBoost JSON. LightGBM,
  CatBoost, ONNX and `HistGradientBoostingClassifier` need a new engine
  (MODEL_INTEGRATION.md). `phishguard-pipeline manifest` writes skops manifests
  only; use the kit's `make_manifest.py` for the other formats.
- **Tree path contributions are not SHAP values.** Random forest and gradient
  boosting models are explained with per-link path contributions, which add up
  to the score but can split credit unevenly between features that work
  together. XGBoost models get exact TreeSHAP values.
- **Suggested thresholds are only shown.** A model's recommended thresholds
  appear on the Models page; the administrator has to set them in Settings.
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
