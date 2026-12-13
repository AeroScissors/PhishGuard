# Known limitations

What this release does not do, or does only partly. Each item says what it means
in practice.

## Detection

- **No trained model.** Every verdict comes from heuristic rules on the URL
  text. The rules have not been measured against a labelled dataset, so there is
  no known precision, recall or false positive rate. Treat scores as rule
  weights, not probabilities.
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

- **Training is not built in.** Retraining prepares a dataset; it says
  "Training not configured" unless an external command is set.
- **Threat-feed rows in exported datasets are computed from sanitised URLs**,
  so some of their features differ from what the server computes at check time.
- **Only scikit-learn models in skops format load.** Other libraries need a new
  provider (MODEL_INTEGRATION.md).
- **Model metrics are not verified.** They come from the manifest.
- **The extension does not send fragments or user names and passwords**, so a
  model trained on raw URLs would see features at check time that differ from
  training. The ML training kit featurises in the extension's form by default.
- **SHAP explanations need an extra package** not included in the default image.

## Not included

- The optional URL sandbox (see `sandbox/README.md`).
- Email gateway scanning, takedown requests, and any reporting to third parties.
