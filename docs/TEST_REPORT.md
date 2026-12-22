# Test report

The [automated tests](#automated-tests) and the
[release check](#release-check-22-december-2026) ran on 22 December 2026 on the
code of version 0.1.0, on Windows 11 with Docker Desktop. The checks by hand are
from 14 to 21 December 2026, before the trained model started warning by
default. Every number below comes from a run, not an
estimate. The longer reports of earlier test rounds were removed to keep the
repository small; they are in the git history before this file was shortened.

All test data uses reserved or synthetic names (`.test`, `.example`,
`192.0.2.0/24`). No test contacts a real phishing site or a real threat feed.
How to run every suite: [Developer guide](DEVELOPER_GUIDE.md#development-and-tests).

## Release check, 22 December 2026

The release ZIP was unpacked into an empty folder and installed as its own
Docker project with empty data, next to an existing install.

- It was ready 2 minutes 14 seconds after the build started, with no build cache.
  The base images were already on this computer, so a new computer takes longer.
- This check starts the same Docker project as Setup but skips Setup's
  administrator step. The fresh-user test below covers that step.
- `PhishGuard-Setup.cmd check` gave the result the README describes for
  `sample-links.txt`: 9 allowed, 7 warned. It also read a file of other links
  with a space in its name, a non-English address and a line that is not a link.
- The trained model was active in warnings-only mode, warning from 98.
- `scripts/smoke_test.py --model-cycle` passed all its checks and left the
  model as it found it.

An earlier build of the same day was also checked by hand:

- The README's test link gave a warning with 5 reasons, decided by the trained
  model. After an allow rule for its domain, the same link was allowed.
- A false-positive report reached the console's queue as pending, and verdict
  history showed the time, the name given to the browser, the action and the
  reason.

## Fresh-user test, 22 December 2026

A separate session installed the release ZIP on Windows 11 using only the
README, with no PhishGuard images, containers or build cache in Docker. The
extension connected 9 minutes 53 seconds after the ZIP was opened, including
the time spent waiting for a person. The console, example links, warning page,
mistake report, renaming, allow rule and block rule all passed. It found these
problems, which are now fixed:

- **Protection stopped after Docker restarted.** Docker gave the gateway a new
  port at each start, so the extension kept calling the old one and also
  stopped the console from opening. Setup now gives each folder a fixed port.
  Old and new installs were restarted three times side by side: the old one
  changed port every time, the new one never did and answered again.
- **One slow check interrupted a normal website.** One of 22 checks took over
  2.5 seconds; the others took 0.1 seconds or less. The cause of the stall is
  not known. A check that times out is now sent once more before the "could not
  check this link" page appears.
- **Setup said the extension was already in Chrome when it was not.** Setup now
  always shows the steps for adding it.
- Wording in the README and console about restarts, allow rules, the console's
  address, the example links and high scores on low-risk links.

After the fixes, Setup ran again on this install with its administrator prompt,
and the extension, added to a new Chrome profile, connected when the console was
opened. Not repeated since the fixes: a first-time Setup run, and restarting
Docker Desktop itself with Chrome connected.

## Reviewer QA retest

- A desktop Compose project started alongside the original `phishguard`
  project on Windows. The original database container stayed up with the same
  volume. The desktop project used its own empty volumes and a loopback HTTPS
  port.
- Chromium opened the local dashboard from the Setup link before creating an
  account. Creating an administrator in Settings kept that tab signed in,
  ended another local setup session, and enabled username and password sign-in.
- **29 Chromium end-to-end tests passed**, including the new DNS regression.
  Chrome showed its DNS error and the popup still received the flagged verdict.
  The reachable alert-only case and enforcement warnings also passed.
- **16 backend authentication tests**, **49 extension unit tests**, and
  **33 console unit tests** passed.

### DNS alert display follow-up

The next manual review recorded a high-risk DNS failure in history and saw no
badge or popup explanation. In Review A, a browser trace showed Chrome start
and abort another navigation to the same address about one second after the
verdict. PhishGuard had treated that retry as a new destination and cleared the
alert. The fix preserves the result through same-address retries and clears it
when the tab moves on or the destination loads successfully.

A manual Review A retest kept Chrome on `DNS_PROBE_FINISHED_NXDOMAIN`. The
toolbar badge and popup reasons were visible six seconds after the address-bar
navigation and again 74 seconds later, after switching away and back. No
refresh was used. Review A recorded a new high-risk verdict in history.

All 29 browser tests and 52 extension unit tests passed. The new Chromium
regression verifies that an aborted retry keeps the badge and popup alert,
without a duplicate verdict, and that the next page clears the alert. It failed
on the previous build because the badge disappeared after the retry.

### Windows reviewer launcher

The reviewer launcher ran from a fresh extraction of the release ZIP with
Docker Desktop and Chrome already installed. It opened stock Chrome in a new
profile. Computer use confirmed that the dashboard showed zero checks and that
Settings offered administrator creation without asking for credentials. The
existing Chrome policy, shared extension files and Windows startup entries
matched before and after this test. Review A and the legacy Docker databases
kept their container IDs, start times and volumes.

In a separate automated Chromium profile, the launcher’s unpacked extension
loaded with a different ID, completed the README’s approval flow and started
in alert-only mode. The reserved DNS failure produced one high-risk row. Its
badge and reasons remained 67 seconds later after a tab switch. The packaged
launcher was invoked from the command line for the test.

## Automated tests

| Suite | Result |
|---|---|
| Python: detection engine, threat intelligence, model pipeline and backend API (real PostgreSQL 16 and Redis 7) | **304 passed**, 1 skipped (needs Linux) |
| Ruff (repository `ruff.toml`) | clean, except 4 style notes in an old training notebook |
| Admin console: Vitest and TypeScript check | **36 passed**; clean |
| Extension: Vitest and TypeScript check | **57 passed**; clean |
| Extension end to end: the built extension in real Chromium, clicking links on local test pages, against a real backend | **30 passed** |
| `scripts/smoke_test.py --model-cycle` on a fresh Docker install of the release ZIP | **all checks passed** |

## Checked by hand on Windows and Chrome

- **PhishGuard Setup** on Windows 11 Home with Chrome: after **Load unpacked**
  the extension connected by itself, and the console's **Get started** page
  listed the browser. The popup showed "Protection active", and "Protection is
  not working" while the backend was stopped. It recovered about 15 seconds
  after the backend came back, and stayed connected after Chrome restarted. A
  simulated Windows sign-in started everything again. A revoked browser stayed
  revoked when Setup ran again; reconnecting it needed an administrator's
  approval.
- **Trained model at install:** a fresh install reports "Trained model active:
  xgb-multisource-v1@1.0.0 (warnings only: never blocks)". Turning
  the model off, then restarting or reinstalling, keeps it off (backend test).
- **`phishguard-setup.sh`** was run under Git Bash on Windows against a
  throwaway install: start, readiness, extension folder, setup link. Its macOS
  Keychain and Linux NSS steps were not run on a real Mac or Linux desktop.

- **Uninstall:** `PhishGuard-Setup.cmd uninstall` was run once on 22 December
  2026, on an install made by an earlier build. After the administrator prompt
  it removed the Chrome policy, its certificate, the containers, the sign-in
  entry, the shortcut and the extension folder, and kept the data.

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
which is why the model starts in warnings-only mode at a stricter threshold
([results at that threshold](MODEL_CARD.md#the-threshold-used-at-install)). `lr-baseline-v1` warns on
nearly every legitimate link with a path or query, because the legitimate URLs
it was trained on are mostly home pages; it is kept only for comparison.

The independent data came from sites never used for training or tuning:
262,936 phishing URLs (Phishing.Database active list and destroylist) and
82,434 legitimate ones (Common Crawl pages and home pages, and curated GitHub
lists). A company's real traffic is different, so its false-warning rate may be
too: check the model's results on the **Models** page before letting it block.

## Round 6 evaluation

The December 17 Colab GPU run completed with zero observed parity difference.
On the same independent URLs at a 0.9991% false-warning rate, the shipped v1
caught 57.92% of phishing URLs and the v2 candidate caught 49.67%. At the
models' suggested thresholds, their false-warning rates on the Majestic
sample were 4.60% and 9.24% respectively. V1 remains the shipped default.
[Full Round 6 results](../training/round6/README.md#results-and-release-gate)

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
- Load, soak and multi-worker behaviour; the optional sandbox, which is not shipped.
