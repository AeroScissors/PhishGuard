# Test report

Results of the runs made on 13 December 2026 on the `develop` branch, on Linux
(x86-64, CPU only). Each number below comes from a run whose machine-readable
output is kept with the release notes (JUnit XML for pytest, JSON for Vitest and
Playwright). Nothing here was estimated.

All test data uses reserved or synthetic names (`.test`, `.example`,
`192.0.2.0/24`). No test contacts a real phishing site or a real threat feed.

## Summary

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

- The build machine reaches the internet only through a proxy that containers
  cannot use directly, and Alpine's package mirror was blocked. Images were built
  from a temporary copy with proxy settings added at build time; those additions
  are **not** in the repository. The repository's Dockerfiles avoid Alpine
  packages for this reason. A normal machine with direct internet access should
  not need any change, but that was not tested here.
- The end-to-end tests ran against a backend started directly with uvicorn, not
  against the Compose stack.

## Not tested

- Real Gmail, Outlook and Google search pages (their link wrapping is covered by
  unit tests only).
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
