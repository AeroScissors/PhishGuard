# Test report

Results of the runs made on 13 December 2026 on the `develop` branch, on Linux
(x86-64, CPU only). Each number below comes from a run whose machine-readable
output is kept with the release notes (JUnit XML for pytest, JSON for Vitest and
Playwright). Nothing here was estimated.

All test data uses reserved or synthetic names (`.test`, `.example`,
`192.0.2.0/24`). No test contacts a real phishing site or a real threat feed.

## Second review (13 December 2026)

Runs made after the second engineering and security review, on the final
`develop` code. These numbers replace the first-round numbers in the summary
below where they differ.

| Suite | Result |
|---|---|
| Detection engine, including the ML training kit build and parity test | **104 passed**, 0 failed |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Backend API (real PostgreSQL and Redis), including 8 new regression tests | **68 passed**, 0 failed |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean; build OK |
| Admin console unit (Vitest), TypeScript check and production build | **14 passed**; typecheck clean; build OK |
| Extension end-to-end, real Chromium against a real backend | **22 passed**, 0 failed, 22.4 s |
| Ruff (`F`, `E9`, `B`) on all Python | clean |
| `npm audit` (extension and console, all dependencies) | 0 known vulnerabilities |
| `pip-audit` on `deploy/backend/constraints.txt` and the kit's requirements | no known vulnerabilities |
| Docker Compose clean install from the final commit (repository files plus the network's CA in `deploy/certs/`) | all services healthy; **smoke test: all 12 checks passed** (this rebuild reused Docker's layer cache) |

### Regression tests proved against the old code

Each new test was first run against the code before the fix:

- Backend, `backend/tests/test_review_regressions.py`: 5 of the 8 tests failed
  on the old code (cached verdicts and browser rules outliving temporary list
  rules, and blocks enforced in the browser not being recorded). All 8 pass now.
- Extension end-to-end: 7 of the 10 new tests failed on the old code: a
  same-site search wrapper was requested before being checked; repeated blocked
  attempts were not recorded; blocks enforced by the browser were not recorded;
  the temporary rule from Continue stayed in place; a slow check replaced a newer
  page with a warning; and a click was swallowed when messaging the extension
  threw or refused. The other 3 (two webmail look-alike pages and messaging that
  rejects) passed before and after, as expected. All 22 pass now. Logs:
  `review-2/e2e-new-tests-on-old-code.log` and `review-2/e2e-final-run.log` in
  the delivery folder.

The "messaging fails" tests run the built content script in a separate,
extension-free Chromium with a stand-in `chrome` object that throws, rejects
or refuses, because reloading an unpacked extension in headless Chromium
unloads it instead of leaving the old content script behind.

### ML training kit

`ML_TRAINING_KIT.zip` was built from the repository and unpacked into a new
folder with a fresh Python 3.12 virtual environment, installed only from the
kit's `requirements.txt`. In that environment:

- `check_parity.py` passed: 41 URLs, 35 features, schema 1.0.0, copied server
  files unchanged. After a one-line edit to a copied file it failed, as it
  should.
- `featurize.py` on the example input wrote 24 rows, identical to the shipped
  `example_features.csv`.
- `train_example.py` refused the 24-row example without `--allow-small`; with
  `--allow-small --dry-run` it showed a domain-grouped split with no shared
  domains. **No model was fitted.**
- With the `DummyClassifier` toolchain fixture (constant answers, not a model),
  `verify_artifact.py` passed, `predict_example.py` scored URLs, and
  `make_manifest.py` wrote and validated a manifest. A tampered artifact failed
  the SHA-256 check, a pickle file renamed `.skops` was refused, and a
  scikit-learn Pipeline loaded with explanation method `none`, as documented.
- The Kaggle notebook's code cells were run in order in a simulated
  `/kaggle` folder layout, with the fitting cell replaced by the fixture: kit
  discovery, version check, parity, featurising, the 0.5 and 0.8 threshold
  cell, the manifest cell's guard against placeholder text, prediction and
  packaging all worked. It was **not run on Kaggle itself**.

### Real webmail and search sites

- Google Search: one signed-out results page was loaded in a cloud browser.
  Results link through `www.google.com/goto?url=<opaque token>`, not
  `/url?q=`. The extension was not loaded in that browser and no result was
  clicked; see BROWSER_LIMITATIONS.md for what this means.
- Gmail and Outlook on the web: **not tested.** They need signed-in mailboxes,
  and no account was used. Only local look-alike pages with the same link
  patterns were tested.


| Suite | What it exercises | Result | Kind |
|---|---|---|---|
| Detection engine (`detection/`) | URL parsing, all 35 features, sanitising, heuristic rules, thresholds, provider interfaces, skops artifact checks (hash, pickle refusal, path traversal) | **98 passed**, 0 failed, 1.3 s | Unit |
| Threat intelligence (`threat_intelligence/`) | Feed parsers, fixture feed, refusal of private addresses and path escapes | **8 passed**, 0 failed | Unit, offline fixtures |
| Model pipeline (`model_pipeline/`) | Featurising CSVs, manifest creation and checking | **2 passed**, 0 failed | Unit |
| Backend API (`backend/`) | Setup, login, CSRF, roles, lockout, enrolment, device keys and rotation, checks, policy order, cache invalidation, lists, feedback, exports, models lifecycle, settings, audit, retention | **60 passed**, 0 failed, 1 warning, 17 s | Integration against real PostgreSQL 16 and Redis 7 |
| Extension unit (`extension/`, Vitest) | URL unwrapping, policy helpers, cache, message validation | **14 passed**, 0 failed; TypeScript build clean | Unit, browser APIs mocked |
| Admin console (`frontend/`, Vitest) | API client, CSRF header, formatting, setup, sign-in, Models, Retraining, Lists, Dashboard | **14 passed**, 0 failed; TypeScript build clean; production build OK | Unit, network mocked |
| Extension end-to-end (Playwright) | The built extension in real Chromium against a running backend | **12 passed**, 0 unexpected, 0 flaky, 8.8 s | Real browser, real backend |
| Docker Compose install | Fresh clone of `develop`, images built from scratch, smoke test | **All smoke checks passed** | Real containers |

The backend warning is a deprecation notice from pytest-asyncio about
`asyncio_default_fixture_loop_scope`; it does not affect results.

## Mocked versus real

- **Mocked:** extension unit tests mock the `chrome.*` APIs; console tests stub
  `fetch`. They check logic, not browser behaviour.
- **Real:** the backend tests use a real PostgreSQL and Redis. The end-to-end
  tests load the packaged extension into Playwright's Chromium (headless,
  persistent profile, Playwright 1.59 image) and click real links on test pages
  served locally, against a real backend with a real database. The mock
  detection provider is not used there; verdicts come from the heuristic rules.

## Extension end-to-end cases

All 12 passed:

1. A low-risk link opens normally.
2. A high-risk link is stopped before the page loads and cannot be continued.
3. A suspicious link shows a warning, and Continue opens the site once without a loop.
4. A `target=_blank` link shows the warning in the new tab.
5. Ctrl-click and middle-click are checked too.
6. A link added to the page after load is checked.
7. Typing a high-risk address in the address bar ends on the warning page.
8. An administrator block rule is enforced by the browser itself (declarativeNetRequest).
9. A safe link that redirects to a high-risk page is caught after the redirect.
10. A false-positive report reaches the console's review queue.
11. When the server is unreachable, the link is labelled as not checked (never as safe).
12. Checks are recorded in the verdict history.

## Docker Compose verification

Done twice: once on the working copy, and once on a fresh `git clone` of the
pushed branch with `--no-cache` builds.

- All services reached healthy; the one-shot secrets service exited 0.
- `/api/v1/ready` reported the database and Redis up and
  "Not trained — heuristic protection active."
- `scripts/smoke_test.py` passed every check: readiness, setup with the one-time
  token, sign-in with `Secure` and `HttpOnly` cookies, enrolment code, device
  enrolment, three checks with the expected risk levels, refusal of a wrong
  device key, and counts on the dashboard.
- Port 80 redirects with 308; the console carries the CSP and security headers;
  API docs return 404 in production.
- Secrets: generated once and kept across `down` and `up`; not present in
  `docker compose logs` or `docker inspect`; correct owners and modes; the Redis
  password is not on its command line; the database and Redis publish no ports;
  the backend's root file system is read-only.
- Replacing the self-signed certificate with your own, as described in
  INSTALLATION.md, was done and the new certificate was served.
- After sign-in, every console page (Dashboard, Verdict history, Lists,
  False-positive reports, Devices, Models, Retraining, Reports, Settings and the
  not-found page) was opened in Chromium through the gateway. All rendered with
  no browser console errors. Before sign-in the only error is the expected 401.
  This was a render check, not a test of every button on those pages; console
  behaviour is covered by the unit tests listed above and by the API tests.

### A bug this found

The first container smoke test failed: every check returned 500. The brand list
(`detection/phishguard_detection/data/brands.json`) had never been committed,
because a `.gitignore` rule for `data/` also matched the package folder. Local
editable installs hid it. The rule now matches only the top-level `/data/`, the
file is committed, and the fresh-clone run passed.

## Environment notes

- First round: the build machine's network inspects HTTPS, and images were
  built from a temporary copy with changes that were not in the repository.
  Second review: the repository now supports this case (`deploy/certs/`), and a
  clean copy of the repository built and passed the smoke test with nothing
  added but the network's CA certificate in that folder. A machine without HTTPS
  inspection was not available, so a build with that folder empty was not run.
- The end-to-end tests ran against a backend started directly with uvicorn, not
  against the Compose stack.

## Not tested

- Real Gmail and Outlook on the web (look-alike pages only), and clicking real
  Google Search results with the extension loaded.
- Single-page app navigation through the History API, iframes, the context menu
  "Open link in new tab", links opened from other apps, downloads.
- Microsoft Edge and other Chromium browsers; managed (policy) installation of
  the extension; the Chrome Web Store.
- Windows and macOS hosts for Docker Compose.
- Live PhishTank and OpenPhish feeds (no account or licence was used; parsers
  are tested with fixtures).
- A trained model end to end (none exists). Registration, activation and
  rollback are tested with scikit-learn `DummyClassifier` fixtures that give
  constant answers; they prove the loading path, not detection quality.
- Load, soak and multi-worker behaviour.
- The optional sandbox, which is not shipped.
