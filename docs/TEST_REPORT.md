# Test report

Final runs on 14 December 2026, on Windows 11 with Docker Desktop and Google
Chrome, on the code in this branch. Every number below comes from a run, not an
estimate. The longer reports of earlier test rounds were removed to keep the
repository small; they are in the git history before this file was shortened.

All test data uses reserved or synthetic names (`.test`, `.example`,
`192.0.2.0/24`). No test contacts a real phishing site or a real threat feed.
How to run every suite: [Developer guide](DEVELOPER_GUIDE.md#development-and-tests).

## Automated tests

| Suite | Result |
|---|---|
| Python: detection engine, threat intelligence, model pipeline and backend API (real PostgreSQL 16 and Redis 7) | **270 passed**, 1 skipped |
| Ruff (repository `ruff.toml`) | clean |
| Admin console: Vitest and TypeScript check | **33 passed**; clean |
| Extension: Vitest and TypeScript check | **48 passed**; clean |
| Extension end to end: the built extension in real Chromium, clicking links on local test pages, against a real backend | **27 passed** |
| `scripts/smoke_test.py --model-cycle` on a fresh Docker install made by `phishguard-setup.sh` | **all checks passed** |

## Checked by hand on Windows and Chrome

- **PhishGuard Setup** on Windows 11 Home with Chrome: after **Load unpacked**
  the extension connected by itself, and the console's **Get started** page
  listed the browser. The popup showed "Protection active", and "Protection is
  not working" while the backend was stopped. It recovered about 15 seconds
  after the backend came back, and stayed connected after Chrome restarted. A
  simulated Windows sign-in started everything again. A revoked browser stayed
  revoked when Setup ran again; reconnecting it needed an administrator's
  approval.
- **Trained model at install:** a fresh install reported "Trained model active:
  xgb-multisource-v1@1.0.0 (monitoring only: heuristic rules decide)". Turning
  the model off, then restarting or reinstalling, keeps it off (backend test).
- **`phishguard-setup.sh`** was run under Git Bash on Windows against a
  throwaway install: start, readiness, extension folder, setup link. Its macOS
  Keychain and Linux NSS steps were not run on a real Mac or Linux desktop.

## Model results (independent data)

`scripts/evaluate_model.py` scored URL text only; nothing was visited.
"Warned" means Suspicious or High risk, which makes the extension warn or block.

| Detector | Phishing caught | Legitimate warned |
|---|---|---|
| `xgb-multisource-v1`, threshold 0.881 (its suggested setting) | 67.1% | 1.50% |
| `xgb-multisource-v1`, threshold 0.984 | 50.0% | 0.19% |
| Heuristic rules | 11.4% | 0.55% |
| `lr-baseline-v1`, threshold 0.5 | 95.8% | 85.5% |

The project targets (over 90% caught, under 1% legitimate warned) were not met,
which is why the model starts in monitoring-only mode. `lr-baseline-v1` warns on
nearly every legitimate link with a path or query, because the legitimate URLs
it was trained on are mostly home pages; it is kept only for comparison.

The independent data came from sites never used for training or tuning:
262,936 phishing URLs (Phishing.Database active list and destroylist) and
82,434 legitimate ones (Common Crawl pages and home pages, and curated GitHub
lists). A company's real traffic is different, so its false-warning rate may be
too: check the model's results on the **Models** page before letting it warn.

## Mocked versus real

- **Mocked:** extension unit tests mock the `chrome.*` APIs, and console tests
  stub `fetch`. They check logic, not browser behaviour.
- **Real:** backend tests use real PostgreSQL and Redis. End-to-end tests load
  the packaged extension into Playwright's Chromium and click real links against
  a real backend; verdicts there come from the heuristic rules.

## Not tested

- A completely clean computer with nothing from development on it.
- macOS and Linux desktops; Microsoft Edge and other Chromium browsers.
- Real Gmail, Outlook on the web and Google Search pages (look-alike test pages
  copy their link patterns instead).
- Live PhishTank and OpenPhish feeds (parsers are tested with fixtures).
- The administrator-approved part of uninstalling with PhishGuard Setup.
- Load, soak and multi-worker behaviour; the optional sandbox, which is not shipped.
