# Changelog

## 0.1.0 (2026-12-22)

The first release.

### Detection

- Checks the link's address only, without visiting the page: URL parsing, 63
  URL features (feature schema 1.1.0) and rule-based heuristics, each with a
  plain-English reason.
- Threat-intelligence feeds (OpenPhish, PhishTank and plain URL lists), with
  connections pinned to validated public addresses.
- Two trained models ship. `xgb-multisource-v1` is switched on at install in
  warnings-only mode: it decides and explains every link and warns from a score
  of 98. A link the rules rate High risk is flagged too. Neither blocks on its
  own. `lr-baseline-v1` is kept for comparison only. See the
  [model card](docs/MODEL_CARD.md).
- Tree models load from tree JSON or XGBoost JSON, with per-link explanations.
- The server also loads `xgboost_char_stack` models (XGBoost plus a character model
  run with numpy). The Round 8 and Round 9 candidates in that format failed
  their release gates and do not ship.
- `PhishGuard-Setup.cmd check` checks a text file of links in one go and prints
  each verdict with its reasons. `sample-links.txt` is included to try it.
- `phishguard retrain` trains a candidate from a base dataset and approved
  false-positive reports, and shows its metrics before it can be activated.
  Rolling back restores the previous model's thresholds.

### Browser extension

- A Manifest V3 extension checks clicked, opened, typed and redirected links
  before they open. A flagged link shows a warning page with the reasons, and
  administrator block rules are enforced by the browser itself.
- Server redirects are checked as they happen, before the destination answers.
- Each blocked attempt is recorded in the console, including blocks enforced
  by the browser.
- Staff can report a mistake from the warning page or the popup.
- Connects with an administrator's approval, or by itself with Windows Setup.

### Admin console

- Dashboard, verdict history with time, user or device and reasons, allow and block lists,
  false-positive review, reports with CSV export, devices, models and
  metrics, retraining, settings and the audit log.
- Settings → What browsers do → **When a link is flagged**: show the warning
  page (the default) or only an alert while the page opens. Verdicts from
  alert-only browsers are marked "alert only".
- **Rename** on a connected browser puts a person's name in verdict history.
- On the computer running PhishGuard, the console opens from the Start menu
  without an account until an administrator is created in Settings; after that,
  sign-in uses a username and password. A desktop install no longer asks for a
  setup token.

### Install

- Docker Compose with an nginx gateway.
- One-click Windows Setup, a setup script for macOS and Linux, and
  `PhishGuard-Review.cmd` for a separate review copy on Windows.
- Builds behind TLS-inspecting company networks with the company's CA.

### Defaults

- Flagged links show the warning page in every browser. An administrator can
  choose alert-only instead.
- An allow-list rule wins over a threat-feed match, so an allowed site is
  never blocked by a feed. A block-list rule for the same address still wins.

### Fixed before release

- Cached verdicts and browser rules no longer outlive temporary list rules.
- One history record per click, and rapid blocked clicks are all recorded.
- A DNS failure no longer clears the toolbar alert when Chrome retries the
  address.
- Each Setup folder keeps one fixed port, so protection continues after Docker
  or Windows restarts.
- A check that times out is sent once more before a page is interrupted.
- An extension that was removed and added again reconnects when the console is
  opened, instead of staying disconnected.
- Setup always shows how to add the extension, and no longer reports it as
  installed when it may not be.
- The extension shows a browser's new name after it is renamed in the console.
- Clearer wording for the model, the random-looking-name reason, the
  extension's server field, the devices page and the false-positive page.

### Known limitations

- No shipped model meets the detection targets. `xgb-multisource-v1` reaches
  F1 0.855 on its held-out test at its best threshold (target 0.92). At the
  stricter threshold used at install it catches about half of phishing links,
  with false warnings on about 0.2% of ordinary legitimate pages.
- The rules alone catch only about 11% of phishing on independent data.
- Sandboxed page analysis is not included.

See [Known limitations](docs/KNOWN_LIMITATIONS.md) for the full list.
